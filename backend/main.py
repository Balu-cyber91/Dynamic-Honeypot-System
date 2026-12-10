"""
Main Backend Orchestrator

Connects the full end-to-end AI-Driven Dynamic Honeypot workflow:
Attacker -> Honeypot / Cowrie JSON Logs -> LogCollector -> CowrieSessionLogParser
-> FeatureExtractor -> Random Forest AttackPredictor -> Q-Cowrie StateMapper
-> AdaptiveDecisionEngine (QLearningEngine) -> DeceptionManager -> SQLite Storage.

Supports:
- `--mode ingest`: Incremental batch ingestion of Cowrie JSON logs into SQLite.
- `--mode daemon`: Live sandboxed SSH honeypot + real-time SQLite persistence + log tailing.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv

from adaptive_engine.decision_engine import AdaptiveDecisionEngine
from adaptive_engine.deception_manager import DeceptionManager
from backend.feature_extractor import FeatureExtractor
from backend.log_collector import LogCollector
from backend.log_parser import CowrieSessionLogParser, ParsedSession
from honeypot.ssh_honeypot import HoneypotRuntimeContext, start_honeypot_server
from honeypot.virtual_fs import VirtualFilesystem
from ml_engine.predict_attack import AttackPredictor
from storage.database import HoneypotDatabase

logger = logging.getLogger(__name__)


class HoneypotPipeline:
    """End-to-end orchestration pipeline for log ingestion and adaptive defense."""

    def __init__(
        self,
        log_path: str | Path = "logs/cowrie.json",
        collector_state_path: str | Path = "logs/collector_state.json",
        db_path: str | Path = "storage/honeypot.db",
        model_path: str | Path = "ml_engine/models/rf_attack_classifier.joblib",
        q_table_path: str | Path = "qcowrie/models/q_table.json",
        malicious_domains_path: str | Path = "qcowrie/data/malicious_domains.txt",
        honeyfs_overlay_dir: str | Path = "honeypot/honeyfs_overlay",
        confidence_threshold: float = 0.40,
        online_alpha: float = 0.01,
        enable_real_delays: bool = False,
    ) -> None:
        self.log_path = Path(log_path)
        self.collector = LogCollector(self.log_path, state_path=collector_state_path)
        self.parser = CowrieSessionLogParser(malicious_domains_file=malicious_domains_path)
        self.feature_extractor = FeatureExtractor(malicious_domains_file=str(malicious_domains_path))
        self.predictor = AttackPredictor(model_path=model_path, confidence_threshold=confidence_threshold)
        self.decision_engine = AdaptiveDecisionEngine(
            q_table_path=q_table_path,
            malicious_domains_path=malicious_domains_path,
            online_learning=True,
            online_alpha=online_alpha,
            enable_real_delays=enable_real_delays,
            persist_q_updates=True,
        )
        self.deception_manager = DeceptionManager(
            honeyfs_overlay_dir=honeyfs_overlay_dir,
            enable_real_delays=enable_real_delays,
        )
        self.db = HoneypotDatabase(db_path=db_path)
        self._session_vfs: Dict[str, VirtualFilesystem] = {}

    def _get_vfs(self, session_id: str) -> VirtualFilesystem:
        if session_id not in self._session_vfs:
            self._session_vfs[session_id] = VirtualFilesystem()
        return self._session_vfs[session_id]

    def process_session(self, session: ParsedSession) -> Dict[str, Any]:
        """Runs ML classification, Q-Learning decision, deception, and SQLite storage for a session."""
        feat_row = self.feature_extractor.extract_session_features(session)
        prediction = self.predictor.predict_from_features(feat_row)
        vfs = self._get_vfs(session.session_id)

        existing_sess = self.db.fetch_all(
            """
            SELECT total_commands, failed_logins, success_logins, is_closed
            FROM sessions WHERE session_id = ?
            """,
            (session.session_id,),
        )
        session_changed = (
            not existing_sess
            or int(existing_sess[0]["total_commands"]) != len(session.commands)
            or int(existing_sess[0]["failed_logins"]) != session.failed_logins
            or int(existing_sess[0]["success_logins"]) != session.success_logins
            or bool(existing_sess[0]["is_closed"]) != bool(session.is_closed)
        )

        # Ensure attacker and session exist before inserting child rows
        self.db.upsert_session(
            session_id=session.session_id,
            src_ip=session.src_ip,
            dst_port=session.dst_port,
            start_time=session.start_time,
            end_time=session.end_time,
            duration_seconds=session.duration_seconds,
            failed_logins=session.failed_logins,
            success_logins=session.success_logins,
            usernames_tried=session.usernames_tried,
            total_commands=len(session.commands),
            is_closed=session.is_closed,
            predicted_category=prediction.predicted_category,
            risk_level=prediction.risk_level,
            prediction_confidence=prediction.confidence,
            q_state=self.decision_engine.get_session_state(session.session_id).name,
            total_reward=0.0,
        )

        if session_changed:
            self.db.insert_prediction_and_classification(
                session_id=session.session_id,
                src_ip=session.src_ip,
                timestamp=session.end_time,
                predicted_category=prediction.predicted_category,
                raw_top_category=prediction.raw_top_category,
                risk_level=prediction.risk_level,
                confidence=prediction.confidence,
                is_low_confidence=prediction.is_low_confidence,
                probabilities=prediction.probabilities,
                features={k: v for k, v in feat_row.items() if k not in {"session_id", "src_ip", "start_time", "end_time"}},
            )

        cmd_events = [e for e in session.events if e.command]
        existing_decisions = self.db.fetch_all(
            "SELECT decision_id FROM q_learning_decisions WHERE session_id = ? LIMIT 1",
            (session.session_id,),
        )

        # If brute-force / login-only session without commands, record Q-decision & deception once
        if not cmd_events and not existing_decisions:
            decision = self.decision_engine.decide(session.session_id, prediction, command=None)
            deception = self.deception_manager.apply(decision, "", vfs)
            self.db.insert_q_decision_and_response(
                session_id=session.session_id,
                src_ip=session.src_ip,
                timestamp=session.end_time,
                command_text=f"[LOGIN_EVENTS failed={session.failed_logins} success={session.success_logins}]",
                previous_state=decision.previous_state.name,
                next_state=decision.next_state.name,
                observed_action=decision.observed_action.name,
                selected_action=decision.q_selected_action.name,
                q_value_before=decision.q_value_before,
                q_value_after=decision.q_value_after,
                reward=decision.reward,
                technique_id=decision.technique_id,
                mapping_reason=decision.mapping_reason,
                response_mode=deception.response_mode.name,
                deception_strategy=deception.strategy,
                mutations=deception.mutations_applied,
                applies_to_active_session=deception.applies_to_active_session,
                requires_new_cowrie_session=deception.requires_new_cowrie_session,
                delay_seconds=deception.delay_seconds,
                description=deception.description,
            )
        else:
            for idx, ev in enumerate(cmd_events):
                cmd_text = ev.command or ""
                inserted = self.db.insert_command(
                    session_id=session.session_id,
                    src_ip=session.src_ip,
                    timestamp=ev.timestamp,
                    command_text=cmd_text,
                    qcowrie_state=ev.qcowrie_state_name,
                    qcowrie_action=ev.qcowrie_action_name,
                    technique_id=ev.technique_id,
                    is_malicious_indicator=ev.is_malicious_indicator,
                    seq_idx=idx,
                )
                if not inserted:
                    continue

                decision = self.decision_engine.decide(session.session_id, prediction, command=cmd_text)
                deception = self.deception_manager.apply(decision, cmd_text, vfs)

                self.db.insert_q_decision_and_response(
                    session_id=session.session_id,
                    src_ip=session.src_ip,
                    timestamp=ev.timestamp,
                    command_text=cmd_text,
                    previous_state=decision.previous_state.name,
                    next_state=decision.next_state.name,
                    observed_action=decision.observed_action.name,
                    selected_action=decision.q_selected_action.name,
                    q_value_before=decision.q_value_before,
                    q_value_after=decision.q_value_after,
                    reward=decision.reward,
                    technique_id=decision.technique_id,
                    mapping_reason=decision.mapping_reason,
                    response_mode=deception.response_mode.name,
                    deception_strategy=deception.strategy,
                    mutations=deception.mutations_applied,
                    applies_to_active_session=deception.applies_to_active_session,
                    requires_new_cowrie_session=deception.requires_new_cowrie_session,
                    delay_seconds=deception.delay_seconds,
                    description=deception.description,
                )

        # Derive authoritative cumulative reward and latest Q-state from SQLite
        rew_rows = self.db.fetch_all(
            "SELECT COALESCE(SUM(reward), 0.0) AS total_rew FROM q_learning_decisions WHERE session_id = ?",
            (session.session_id,),
        )
        session_reward = float(rew_rows[0]["total_rew"]) if rew_rows else 0.0
        state_rows = self.db.fetch_all(
            "SELECT next_state FROM q_learning_decisions WHERE session_id = ? ORDER BY decision_id DESC LIMIT 1",
            (session.session_id,),
        )
        final_q_state = (
            str(state_rows[0]["next_state"])
            if state_rows
            else self.decision_engine.get_session_state(session.session_id).name
        )

        self.db.upsert_session(
            session_id=session.session_id,
            src_ip=session.src_ip,
            dst_port=session.dst_port,
            start_time=session.start_time,
            end_time=session.end_time,
            duration_seconds=session.duration_seconds,
            failed_logins=session.failed_logins,
            success_logins=session.success_logins,
            usernames_tried=session.usernames_tried,
            total_commands=len(session.commands),
            is_closed=session.is_closed,
            predicted_category=prediction.predicted_category,
            risk_level=prediction.risk_level,
            prediction_confidence=prediction.confidence,
            q_state=final_q_state,
            total_reward=session_reward,
        )

        return {
            "session_id": session.session_id,
            "src_ip": session.src_ip,
            "predicted_category": prediction.predicted_category,
            "confidence": prediction.confidence,
            "risk_level": prediction.risk_level,
            "q_state": final_q_state,
            "total_reward": session_reward,
        }

    def ingest_new_logs(self, reset_offset: bool = False) -> List[Dict[str, Any]]:
        """Collects newly appended Cowrie JSON log lines and processes each session."""
        if reset_offset:
            self.collector.reset_state()

        batch = self.collector.collect_new_lines()
        if not batch.lines:
            return []

        events = self.parser.parse_lines(batch.lines)
        if not events:
            return []

        sessions = self.parser.group_by_session(events)
        results = [self.process_session(sess) for sess in sessions.values()]
        self.db.log_system_event(
            component="backend.pipeline",
            severity="INFO",
            message=f"Ingested {len(batch.lines)} log lines across {len(results)} sessions.",
            details={"log_path": str(self.log_path), "sessions": len(results)},
        )
        return results


async def run_daemon(
    pipeline: HoneypotPipeline,
    host: str = "127.0.0.1",
    port: int = 2222,
    poll_interval: float = 2.0,
) -> None:
    """Runs the live sandboxed SSH honeypot + periodic incremental log ingestion loop."""

    def on_live_cmd(ev: Dict[str, Any]) -> None:
        # Periodically sync Cowrie logs immediately on live SSH command activity
        logger.info(
            "Live SSH [%s | %s] cmd=%r -> %s (conf=%.2f, mode=%s)",
            ev["session_id"],
            ev["src_ip"],
            ev["command"],
            ev["prediction"].predicted_category,
            ev["prediction"].confidence,
            ev["deception"].response_mode.name,
        )

    ctx = HoneypotRuntimeContext(
        log_path=pipeline.log_path,
        model_path=pipeline.predictor.model_path,
        q_table_path=pipeline.decision_engine.q_table_path or "qcowrie/models/q_table.json",
        malicious_domains_path="qcowrie/data/malicious_domains.txt",
        honeyfs_overlay_dir=pipeline.deception_manager.honeyfs_overlay_dir or "honeypot/honeyfs_overlay",
        on_command_event=on_live_cmd,
    )
    host_key_path = os.getenv("SSH_HOST_KEY_PATH", "logs/ssh_host_key")
    acceptor = await start_honeypot_server(host=host, port=port, ctx=ctx, host_key_path=host_key_path)
    pipeline.db.log_system_event(
        component="honeypot.ssh",
        severity="INFO",
        message=f"SSH Honeypot daemon listening on {host}:{port}",
    )

    try:
        while True:
            pipeline.ingest_new_logs()
            await asyncio.sleep(poll_interval)
    finally:
        acceptor.close()
        await acceptor.wait_closed()


async def run_log_tail(pipeline: HoneypotPipeline, poll_interval: float = 2.0) -> None:
    """Continuously tails Cowrie JSON logs (ideal alongside Dockerized Cowrie)."""
    pipeline.db.log_system_event(
        component="backend.tail",
        severity="INFO",
        message=f"Tailing Cowrie JSON logs at {pipeline.log_path}",
    )
    while True:
        pipeline.ingest_new_logs()
        await asyncio.sleep(poll_interval)


def main() -> None:
    load_dotenv()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")

    parser = argparse.ArgumentParser(description="AI-Dynamic-Honeypot Backend Orchestrator")
    parser.add_argument("--mode", choices=["ingest", "daemon", "tail"], default="ingest", help="Execution mode.")
    parser.add_argument("--logs", type=str, default=os.getenv("COWRIE_LOG_PATH", "logs/cowrie.json"))
    parser.add_argument(
        "--collector-state",
        type=str,
        default=os.getenv("COLLECTOR_STATE_PATH", "logs/collector_state.json"),
    )
    parser.add_argument("--db", type=str, default=os.getenv("DATABASE_PATH", "storage/honeypot.db"))
    parser.add_argument("--model", type=str, default=os.getenv("ML_MODEL_PATH", "ml_engine/models/rf_attack_classifier.joblib"))
    parser.add_argument("--q-table", type=str, default=os.getenv("QCOWRIE_Q_TABLE_PATH", "qcowrie/models/q_table.json"))
    parser.add_argument("--host", type=str, default=os.getenv("HONEYPOT_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("HONEYPOT_PORT", "2222")))
    parser.add_argument("--reset-offset", action="store_true", help="Re-read log file from offset 0.")
    args = parser.parse_args()

    pipeline = HoneypotPipeline(
        log_path=args.logs,
        collector_state_path=args.collector_state,
        db_path=args.db,
        model_path=args.model,
        q_table_path=args.q_table,
    )

    if args.mode == "ingest":
        results = pipeline.ingest_new_logs(reset_offset=args.reset_offset)
        print(f"Processed {len(results)} session(s) from '{args.logs}' into '{args.db}'.")
        for r in results:
            print(
                f"  - {r['session_id']} ({r['src_ip']}): {r['predicted_category']} "
                f"[conf={r['confidence']:.2f}, risk={r['risk_level']}, state={r['q_state']}, reward=+{r['total_reward']:.1f}]"
            )
    elif args.mode == "tail":
        try:
            asyncio.run(run_log_tail(pipeline))
        except KeyboardInterrupt:
            logger.info("Log tailer stopped by user.")
    else:
        try:
            asyncio.run(run_daemon(pipeline, host=args.host, port=args.port))
        except KeyboardInterrupt:
            logger.info("Honeypot daemon stopped by user.")


if __name__ == "__main__":
    main()
