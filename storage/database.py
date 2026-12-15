"""
SQLite Database Module

Provides parameterized, transaction-safe CRUD operations and analytics queries
across attackers, sessions, commands, ML classifications, attack predictions,
Q-Learning decisions, adaptive deception responses, and system events.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

RISK_ORDER = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class HoneypotDatabase:
    """SQLite persistence layer for the AI-Dynamic-Honeypot."""

    def __init__(
        self,
        db_path: str | Path = "storage/honeypot.db",
        schema_path: str | Path = "storage/schema.sql",
    ) -> None:
        self.db_path = Path(db_path)
        self.schema_path = Path(schema_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.initialize()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA busy_timeout = 30000;")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> None:
        """Executes `schema.sql` idempotently to initialize tables and indexes."""
        schema_sql = self.schema_path.read_text(encoding="utf-8")
        with self.connection() as conn:
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(schema_sql)
            if 'total_events' not in {row['name'] for row in conn.execute('PRAGMA table_info(sessions)')}:
                # Two Compose services may open the same legacy database concurrently.
                conn.execute('BEGIN IMMEDIATE')
                if 'total_events' not in {row['name'] for row in conn.execute('PRAGMA table_info(sessions)')}:
                    conn.execute('ALTER TABLE sessions ADD COLUMN total_events INTEGER NOT NULL DEFAULT 0')
                    # Older rows lack exact event totals. Backfill only known activity.
                    conn.execute('UPDATE sessions SET total_events = total_commands + failed_logins + success_logins + is_closed')

    @staticmethod
    def _higher_risk(r1: str, r2: str) -> str:
        return r1 if RISK_ORDER.get(r1, 0) >= RISK_ORDER.get(r2, 0) else r2

    @staticmethod
    def _command_hash(session_id: str, timestamp: str, command_text: str, seq_idx: int = 0) -> str:
        raw = f"{session_id}|{timestamp}|{command_text}|{seq_idx}"
        return hashlib.sha256(raw.encode("utf-8", errors="replace")).hexdigest()

    def upsert_attacker(
        self,
        src_ip: str,
        seen_time: str,
        risk_level: str = "Low",
    ) -> None:
        with self.connection() as conn:
            existing = conn.execute(
                "SELECT first_seen, highest_risk_level FROM attackers WHERE src_ip = ?",
                (src_ip,),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO attackers (src_ip, first_seen, last_seen, total_sessions, total_commands, failed_logins, highest_risk_level)
                    VALUES (?, ?, ?, 0, 0, 0, ?)
                    """,
                    (src_ip, seen_time, seen_time, risk_level),
                )
            else:
                highest = self._higher_risk(existing["highest_risk_level"], risk_level)
                conn.execute(
                    """
                    UPDATE attackers
                    SET last_seen = ?, highest_risk_level = ?
                    WHERE src_ip = ?
                    """,
                    (seen_time, highest, src_ip),
                )

    def _recompute_attacker_totals(self, conn: sqlite3.Connection, src_ip: str) -> None:
        row = conn.execute(
            """
            SELECT COUNT(*) AS sess_cnt,
                   COALESCE(SUM(total_commands), 0) AS cmd_cnt,
                   COALESCE(SUM(failed_logins), 0) AS fail_cnt
            FROM sessions WHERE src_ip = ?
            """,
            (src_ip,),
        ).fetchone()
        if row is not None:
            conn.execute(
                """
                UPDATE attackers
                SET total_sessions = ?, total_commands = ?, failed_logins = ?
                WHERE src_ip = ?
                """,
                (int(row["sess_cnt"]), int(row["cmd_cnt"]), int(row["fail_cnt"]), src_ip),
            )

    def upsert_session(
        self,
        session_id: str,
        src_ip: str,
        dst_port: int,
        start_time: str,
        end_time: str,
        duration_seconds: float,
        failed_logins: int,
        success_logins: int,
        usernames_tried: List[str],
        total_commands: int,
        is_closed: bool,
        predicted_category: str,
        risk_level: str,
        prediction_confidence: float,
        q_state: str,
        total_reward: float,
        total_events: int = 0,
    ) -> None:
        now = _utc_now()
        with self.connection() as conn:
            existing = conn.execute(
                "SELECT highest_risk_level FROM attackers WHERE src_ip = ?",
                (src_ip,),
            ).fetchone()
            if existing is None:
                conn.execute(
                    """
                    INSERT INTO attackers (src_ip, first_seen, last_seen, total_sessions, total_commands, failed_logins, highest_risk_level)
                    VALUES (?, ?, ?, 0, 0, 0, ?)
                    """,
                    (src_ip, start_time, end_time, risk_level),
                )
            else:
                highest = self._higher_risk(existing["highest_risk_level"], risk_level)
                conn.execute(
                    "UPDATE attackers SET last_seen = ?, highest_risk_level = ? WHERE src_ip = ?",
                    (end_time, highest, src_ip),
                )

            conn.execute(
                """
                INSERT INTO sessions (
                    session_id, src_ip, dst_port, start_time, end_time,
                    duration_seconds, failed_logins, success_logins, usernames_tried,
                    total_commands, is_closed, predicted_category, risk_level,
                    prediction_confidence, q_state, total_reward, updated_at, total_events
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(session_id) DO UPDATE SET
                    start_time = excluded.start_time,
                    end_time = excluded.end_time,
                    total_events = excluded.total_events,
                    duration_seconds = excluded.duration_seconds,
                    failed_logins = excluded.failed_logins,
                    success_logins = excluded.success_logins,
                    usernames_tried = excluded.usernames_tried,
                    total_commands = excluded.total_commands,
                    is_closed = MAX(sessions.is_closed, excluded.is_closed),
                    predicted_category = excluded.predicted_category,
                    risk_level = excluded.risk_level,
                    prediction_confidence = excluded.prediction_confidence,
                    q_state = excluded.q_state,
                    total_reward = excluded.total_reward,
                    updated_at = excluded.updated_at
                """,
                (
                    session_id,
                    src_ip,
                    int(dst_port),
                    start_time,
                    end_time,
                    float(duration_seconds),
                    int(failed_logins),
                    int(success_logins),
                    json.dumps(usernames_tried),
                    int(total_commands),
                    1 if is_closed else 0,
                    predicted_category,
                    risk_level,
                    float(prediction_confidence),
                    q_state,
                    float(total_reward),
                    now,
                    total_events,
                ),
            )
            self._recompute_attacker_totals(conn, src_ip)

    def insert_command(
        self,
        session_id: str,
        src_ip: str,
        timestamp: str,
        command_text: str,
        qcowrie_state: str,
        qcowrie_action: str,
        technique_id: str,
        is_malicious_indicator: bool,
        seq_idx: int = 0,
    ) -> bool:
        """Inserts a command idempotently; returns True if newly inserted."""
        cmd_hash = self._command_hash(session_id, timestamp, command_text, seq_idx=seq_idx)
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT OR IGNORE INTO commands (
                    session_id, src_ip, timestamp, command_text,
                    qcowrie_state, qcowrie_action, technique_id,
                    is_malicious_indicator, command_hash
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    src_ip,
                    timestamp,
                    command_text,
                    qcowrie_state,
                    qcowrie_action,
                    technique_id,
                    1 if is_malicious_indicator else 0,
                    cmd_hash,
                ),
            )
            return cur.rowcount > 0

    def insert_prediction_and_classification(
        self,
        session_id: str,
        src_ip: str,
        timestamp: str,
        predicted_category: str,
        raw_top_category: str,
        risk_level: str,
        confidence: float,
        is_low_confidence: bool,
        probabilities: Dict[str, float],
        features: Dict[str, Any],
    ) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO attack_predictions (
                    session_id, src_ip, timestamp, predicted_category,
                    raw_top_category, risk_level, confidence, is_low_confidence
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    src_ip,
                    timestamp,
                    predicted_category,
                    raw_top_category,
                    risk_level,
                    float(confidence),
                    1 if is_low_confidence else 0,
                ),
            )
            conn.execute(
                """
                INSERT INTO ml_classifications (
                    session_id, timestamp, predicted_category,
                    confidence, risk_level, probabilities_json, features_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    timestamp,
                    predicted_category,
                    float(confidence),
                    risk_level,
                    json.dumps(probabilities),
                    json.dumps(features),
                ),
            )

    def insert_q_decision_and_response(
        self,
        session_id: str,
        src_ip: str,
        timestamp: str,
        command_text: str,
        previous_state: str,
        next_state: str,
        observed_action: str,
        selected_action: str,
        q_value_before: float,
        q_value_after: float,
        reward: float,
        technique_id: str,
        mapping_reason: str,
        response_mode: str,
        deception_strategy: str,
        mutations: List[str],
        applies_to_active_session: bool,
        requires_new_cowrie_session: bool,
        delay_seconds: float,
        description: str,
    ) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO q_learning_decisions (
                    session_id, timestamp, previous_state, next_state,
                    observed_action, selected_action, q_value_before,
                    q_value_after, reward, technique_id, mapping_reason
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    timestamp,
                    previous_state,
                    next_state,
                    observed_action,
                    selected_action,
                    float(q_value_before),
                    float(q_value_after),
                    float(reward),
                    technique_id,
                    mapping_reason,
                ),
            )
            conn.execute(
                """
                INSERT INTO adaptive_responses (
                    session_id, src_ip, timestamp, command_text,
                    response_mode, deception_strategy, mutations_json,
                    applies_to_active_session, requires_new_cowrie_session,
                    delay_seconds, description
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    session_id,
                    src_ip,
                    timestamp,
                    command_text,
                    response_mode,
                    deception_strategy,
                    json.dumps(mutations),
                    1 if applies_to_active_session else 0,
                    1 if requires_new_cowrie_session else 0,
                    float(delay_seconds),
                    description,
                ),
            )

    def log_system_event(
        self,
        component: str,
        severity: str,
        message: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO system_events (timestamp, component, severity, message, details_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (_utc_now(), component, severity, message, json.dumps(details or {})),
            )

    def fetch_all(self, query: str, params: tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        """Executes a read-only parameterized SQL query and returns dict rows."""
        with self.connection() as conn:
            rows = conn.execute(query, params).fetchall()
            return [dict(r) for r in rows]

    def get_overview_metrics(self) -> Dict[str, Any]:
        """Returns aggregate summary metrics for the dashboard and PDF reports."""
        with self.connection() as conn:
            sess_cnt = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()[0]
            ip_cnt = conn.execute("SELECT COUNT(DISTINCT src_ip) FROM attackers").fetchone()[0]
            cmd_cnt = conn.execute("SELECT COUNT(*) FROM commands").fetchone()[0]
            pred_cnt = conn.execute("SELECT COUNT(*) FROM attack_predictions").fetchone()[0]
            dec_cnt = conn.execute("SELECT COUNT(*) FROM q_learning_decisions").fetchone()[0]
            resp_cnt = conn.execute("SELECT COUNT(*) FROM adaptive_responses").fetchone()[0]
            avg_conf_row = conn.execute("SELECT AVG(confidence) FROM attack_predictions").fetchone()
            avg_conf = float(avg_conf_row[0]) if avg_conf_row[0] is not None else 0.0
            total_rew_row = conn.execute("SELECT COALESCE(SUM(reward), 0.0) FROM q_learning_decisions").fetchone()
            total_rew = float(total_rew_row[0]) if total_rew_row[0] is not None else 0.0
        return {
            "total_sessions": int(sess_cnt),
            "unique_attacker_ips": int(ip_cnt),
            "total_commands": int(cmd_cnt),
            "total_predictions": int(pred_cnt),
            "total_q_decisions": int(dec_cnt),
            "total_adaptive_responses": int(resp_cnt),
            "avg_confidence": round(avg_conf, 4),
            "total_q_reward": round(total_rew, 2),
        }
