"""
Main Backend Orchestrator

Connects the full end-to-end AI-Driven Dynamic Honeypot workflow:
Attacker -> Honeypot / Cowrie JSON Logs -> LogCollector -> CowrieSessionLogParser
-> FeatureExtractor -> Random Forest AttackPredictor -> Q-Cowrie StateMapper
-> AdaptiveDecisionEngine (QLearningEngine) -> DeceptionManager -> SQLite Storage.

Supports:
- `--mode ingest`: Incremental batch ingestion of Cowrie JSON logs into SQLite.
- `--mode daemon`: Live sandboxed SSH honeypot + inline SQLite persistence.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import asyncssh
from dotenv import load_dotenv

from adaptive_engine.decision_engine import AdaptiveDecisionEngine
from adaptive_engine.deception_manager import DeceptionActionResult, DeceptionManager
from backend.feature_extractor import FeatureExtractor
from backend.log_collector import LogCollector
from backend.log_parser import CowrieSessionLogParser, ParsedSession, parse_timestamp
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
        honeyfs_overlay_dir: str | Path | None = "honeypot/honeyfs_overlay",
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

    def process_live_event(self, line: str) -> Optional[DeceptionActionResult]:
        """Persist one event and return the exact virtual reply, without replaying the log."""
        event = self.parser.parse_line(line)
        if event is None:
            raise ValueError('Invalid live SSH event')
        session = self.parser.group_by_session([event])[event.session_id]
        if event.eventid == 'cowrie.login.success' and event.username:
            vfs = self._get_vfs(event.session_id)
            vfs.username = event.username
            vfs.cwd = '/root' if event.username == 'root' else f'/home/{event.username}'
        return self.process_session(session, live=True).get('reply')

    def process_session(self, session: ParsedSession, incremental: bool = True, *, live: bool = False) -> Dict[str, Any]:
        """Runs ML classification, Q-Learning decision, deception, and SQLite storage for a session."""
        reply = None
        vfs = self._get_vfs(session.session_id)

        existing_sess = self.db.fetch_all(
            """
            SELECT src_ip, dst_port, total_events, start_time, end_time, failed_logins, success_logins,
                   usernames_tried, total_commands, is_closed
            FROM sessions WHERE session_id = ?
            """,
            (session.session_id,),
        )
        prev = existing_sess[0] if existing_sess else None

        # Merge incremental poll batches with previously persisted session state
        # so multi-poll sessions (--mode tail) accumulate rather than overwrite.
        total_events = len(session.events)
        if prev is not None and incremental:
            total_events += int(prev['total_events'])
            # Later Cowrie records can omit connection metadata.
            if session.src_ip == '0.0.0.0':
                session.src_ip = prev['src_ip']
            session.dst_port = prev['dst_port']
            prev_cmds_rows = self.db.fetch_all(
                "SELECT command_text FROM commands WHERE session_id = ? ORDER BY command_id ASC",
                (session.session_id,),
            )
            prev_cmds = [str(r["command_text"]) for r in prev_cmds_rows]
            try:
                prev_users = json.loads(prev["usernames_tried"] or "[]")
            except (TypeError, json.JSONDecodeError):
                prev_users = []

            merged_start = str(prev["start_time"])
            prev_start_dt = parse_timestamp(prev["start_time"])
            new_start_dt = parse_timestamp(session.start_time)
            if prev_start_dt and new_start_dt and new_start_dt < prev_start_dt:
                merged_start = session.start_time

            merged_end = session.end_time
            prev_end_dt = parse_timestamp(prev["end_time"])
            new_end_dt = parse_timestamp(session.end_time)
            if prev_end_dt and new_end_dt and prev_end_dt > new_end_dt:
                merged_end = str(prev["end_time"])

            start_dt = parse_timestamp(merged_start)
            end_dt = parse_timestamp(merged_end)
            if start_dt and end_dt:
                merged_duration = round(max(0.0, (end_dt - start_dt).total_seconds()), 3)
            else:
                merged_duration = max(float(session.duration_seconds), 0.0)

            merged_failed = int(prev["failed_logins"]) + session.failed_logins
            merged_success = int(prev["success_logins"]) + session.success_logins
            merged_usernames = sorted(set(prev_users) | set(session.usernames_tried))
            merged_commands = prev_cmds + list(session.commands)
            merged_is_closed = bool(prev["is_closed"]) or session.is_closed
            session_changed = (
                session.failed_logins > 0
                or session.success_logins > 0
                or len(session.commands) > 0
                or (bool(prev["is_closed"]) != merged_is_closed)
            )
        else:
            merged_start = session.start_time
            merged_end = session.end_time
            merged_duration = session.duration_seconds
            merged_failed = session.failed_logins
            merged_success = session.success_logins
            merged_usernames = list(session.usernames_tried)
            merged_commands = list(session.commands)
            merged_is_closed = session.is_closed
            session_changed = (
                prev is None
                or int(prev["total_commands"]) != len(merged_commands)
                or int(prev["failed_logins"]) != merged_failed
                or int(prev["success_logins"]) != merged_success
                or bool(prev["is_closed"]) != merged_is_closed
            )

        cumulative_session = ParsedSession(
            session_id=session.session_id,
            src_ip=session.src_ip,
            dst_port=session.dst_port,
            start_time=merged_start,
            end_time=merged_end,
            duration_seconds=merged_duration,
            events=session.events,
            commands=merged_commands,
            usernames_tried=merged_usernames,
            failed_logins=merged_failed,
            success_logins=merged_success,
            is_closed=merged_is_closed,
        )

        feat_row = self.feature_extractor.extract_session_features(cumulative_session, total_events=total_events)
        prediction = self.predictor.predict_from_features(feat_row)

        # Ensure attacker and session exist before inserting child rows
        self.db.upsert_session(
            session_id=session.session_id,
            src_ip=session.src_ip,
            dst_port=session.dst_port,
            start_time=merged_start,
            end_time=merged_end,
            duration_seconds=merged_duration,
            failed_logins=merged_failed,
            success_logins=merged_success,
            usernames_tried=merged_usernames,
            total_commands=len(merged_commands),
            is_closed=merged_is_closed,
            predicted_category=prediction.predicted_category,
            risk_level=prediction.risk_level,
            prediction_confidence=prediction.confidence,
            q_state=self.decision_engine.get_session_state(session.session_id).name,
            total_reward=0.0,
            total_events=total_events,
        )

        if session_changed:
            self.db.insert_prediction_and_classification(
                session_id=session.session_id,
                src_ip=session.src_ip,
                timestamp=merged_end,
                predicted_category=prediction.predicted_category,
                raw_top_category=prediction.raw_top_category,
                risk_level=prediction.risk_level,
                confidence=prediction.confidence,
                is_low_confidence=prediction.is_low_confidence,
                probabilities=prediction.probabilities,
                features={k: v for k, v in feat_row.items() if k not in {"session_id", "src_ip", "start_time", "end_time"}},
            )

        cmd_events = [e for e in session.events if e.command]
        login_events = [
            e for e in session.events
            if e.eventid in ("cowrie.login.failed", "cowrie.login.success")
        ]
        existing_decisions = self.db.fetch_all(
            "SELECT decision_id FROM q_learning_decisions WHERE session_id = ? LIMIT 1",
            (session.session_id,),
        )

        # Record Q-decisions & adaptive responses for login events (when no commands) or first connect
        if not cmd_events and (login_events or (not live and not existing_decisions)):
            decision = self.decision_engine.decide(session.session_id, prediction, command=None)
            deception = self.deception_manager.apply(decision, "", vfs)
            users_label = ",".join(merged_usernames) if merged_usernames else "unknown"
            self.db.insert_q_decision_and_response(
                session_id=session.session_id,
                src_ip=session.src_ip,
                timestamp=merged_end,
                command_text=f"[LOGIN_EVENTS failed={merged_failed} success={merged_success} users={users_label}]",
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
            seen_pair_counts: Dict[tuple[str, str], int] = {}
            for ev in cmd_events:
                cmd_text = ev.command or ""
                pair_key = (ev.timestamp, cmd_text)
                occ_idx = seen_pair_counts.get(pair_key, 0)
                seen_pair_counts[pair_key] = occ_idx + 1
                inserted = self.db.insert_command(
                    session_id=session.session_id,
                    src_ip=session.src_ip,
                    timestamp=ev.timestamp,
                    command_text=cmd_text,
                    qcowrie_state=ev.qcowrie_state_name,
                    qcowrie_action=ev.qcowrie_action_name,
                    technique_id=ev.technique_id,
                    is_malicious_indicator=ev.is_malicious_indicator,
                    seq_idx=occ_idx,
                )
                if not inserted:
                    continue

                decision = self.decision_engine.decide(session.session_id, prediction, command=cmd_text)
                deception = self.deception_manager.apply(decision, cmd_text, vfs)
                if live:
                    reply = deception
                    reply.delay_seconds = min(3.0, max(0.0, reply.delay_seconds))
                    reply.description = '[Live virtual shell] ' + reply.description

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

        if merged_is_closed:
            self._session_vfs.pop(session.session_id, None)
            self.decision_engine.release_session(session.session_id)
            self.deception_manager.release_session(session.session_id)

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
            start_time=merged_start,
            end_time=merged_end,
            duration_seconds=merged_duration,
            failed_logins=merged_failed,
            success_logins=merged_success,
            usernames_tried=merged_usernames,
            total_commands=len(merged_commands),
            is_closed=merged_is_closed,
            predicted_category=prediction.predicted_category,
            risk_level=prediction.risk_level,
            prediction_confidence=prediction.confidence,
            q_state=final_q_state,
            total_reward=session_reward,
            total_events=total_events,
        )

        return {
            "session_id": session.session_id,
            "src_ip": session.src_ip,
            "predicted_category": prediction.predicted_category,
            "confidence": prediction.confidence,
            "risk_level": prediction.risk_level,
            "q_state": final_q_state,
            "total_reward": session_reward,
            **({"reply": reply} if live else {}),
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
        results = [
            self.process_session(sess, incremental=not reset_offset)
            for sess in sessions.values()
        ]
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
) -> None:
    """Handle SSH events inline; the separate JSONL is audit-only."""
    ctx = HoneypotRuntimeContext(log_path=pipeline.log_path, pipeline=pipeline)
    host_key_path = os.getenv("SSH_HOST_KEY_PATH", "logs/ssh_host_key")
    relay_path = os.getenv('GATEWAY_RELAY_PUBLIC_KEY')
    relay_key = asyncssh.read_public_key(relay_path) if relay_path is not None else None
    acceptor = await start_honeypot_server(host=host, port=port, ctx=ctx, host_key_path=host_key_path,
                                          gateway_public_key=relay_key)
    pipeline.db.log_system_event(
        component="honeypot.ssh",
        severity="INFO",
        message=f"SSH Honeypot daemon listening on {host}:{port}",
    )

    try:
        await acceptor.wait_closed()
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
        honeyfs_overlay_dir=None if args.mode == "daemon" else "honeypot/honeyfs_overlay",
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
