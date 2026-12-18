"""
Defensive Cowrie Log Parser Module

Parses raw Cowrie JSON log records (including connection, login success/failure,
commands, downloads, and session closure), enriches commands with Q-Cowrie's
MITRE ATT&CK state/action taxonomy, and groups events by attacker session.

Safely handles malformed JSON, non-object lines, missing fields, and invalid
timestamps. Never retains plaintext passwords in structured records.
"""

from __future__ import annotations

import logging
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from q_cowrie.constants import ACTION_METADATA, AttackAction, AttackState, STATE_METADATA
from q_cowrie.log_parser import CowrieLogParser as QCowrieBaseParser

logger = logging.getLogger(__name__)


def parse_timestamp(ts: Any) -> Optional[datetime]:
    """Parses an ISO-8601 Cowrie timestamp string into a UTC-aware datetime."""
    if not ts or not isinstance(ts, str):
        return None
    cleaned = ts.strip()
    if not cleaned:
        return None
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


@dataclass
class ParsedEvent:
    """Normalized Cowrie event record."""

    timestamp: str
    parsed_time: Optional[datetime]
    session_id: str
    src_ip: str
    dst_port: int
    eventid: str
    username: Optional[str] = None
    login_success: Optional[bool] = None
    command: Optional[str] = None
    command_failed: bool = False
    url: Optional[str] = None
    qcowrie_state: int = int(AttackState.S0_RECONNAISSANCE)
    qcowrie_action: int = int(AttackAction.A1_SYSTEM_RECON)
    qcowrie_state_name: str = AttackState.S0_RECONNAISSANCE.name
    qcowrie_action_name: str = AttackAction.A1_SYSTEM_RECON.name
    technique_id: str = "T1082"
    is_malicious_indicator: bool = False
    raw_event: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ParsedSession:
    """Aggregated attacker session reconstructed from Cowrie events."""

    session_id: str
    src_ip: str
    dst_port: int
    start_time: str
    end_time: str
    duration_seconds: float
    events: List[ParsedEvent]
    commands: List[str]
    usernames_tried: List[str]
    failed_logins: int
    success_logins: int
    is_closed: bool


class CowrieSessionLogParser:
    """
    Parses raw Cowrie JSON log lines and groups them into chronological sessions.
    Reuses Q-Cowrie's `CowrieLogParser` for command state/action classification
    and malicious domain/payload indicator matching.
    """

    SUPPORTED_EVENTS = {
        "cowrie.session.connect",
        "cowrie.login.failed",
        "cowrie.login.success",
        "cowrie.command.input",
        "cowrie.command.failed",
        "cowrie.session.file_download",
        "cowrie.session.closed",
    }

    def __init__(self, malicious_domains_file: Optional[str | Path] = None) -> None:
        domains_str = str(malicious_domains_file) if malicious_domains_file else None
        self.qcowrie_parser = QCowrieBaseParser(malicious_domains_file=domains_str)

    def parse_line(self, line: str) -> Optional[ParsedEvent]:
        """Safely parses a single raw JSON log line into a `ParsedEvent`."""
        if not line or not isinstance(line, str):
            return None
        stripped = line.strip()
        if not stripped:
            return None

        try:
            payload = json.loads(stripped)
        except json.JSONDecodeError:
            logger.debug("Skipping malformed JSON log line")
            return None

        if not isinstance(payload, dict):
            logger.debug("Skipping non-dict JSON log entry.")
            return None

        eventid = str(payload.get("eventid") or "").strip()
        session_id = str(payload.get("session") or "").strip()
        if eventid not in self.SUPPORTED_EVENTS or not session_id:
            return None
        src_ip = str(payload.get("src_ip") or "").strip() or "0.0.0.0"

        raw_port = payload.get("dst_port", 2222)
        try:
            dst_port = int(raw_port)
        except (TypeError, ValueError):
            dst_port = 2222

        ts_raw = payload.get("timestamp")
        parsed_dt = parse_timestamp(ts_raw)
        timestamp = (
            ts_raw.strip()
            if isinstance(ts_raw, str) and ts_raw.strip()
            else datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        )

        # Strip sensitive authentication secrets before retaining raw_event metadata
        sanitized_raw = {k: v for k, v in payload.items() if k.lower() not in {"password", "pass", "secret"}}

        username = payload.get("username")
        username_str = str(username).strip() if username is not None and str(username).strip() else None

        login_success: Optional[bool] = None
        if eventid == "cowrie.login.success":
            login_success = True
        elif eventid == "cowrie.login.failed":
            login_success = False

        command: Optional[str] = None
        command_failed = False
        url: Optional[str] = None
        state = AttackState.S0_RECONNAISSANCE
        action = AttackAction.A1_SYSTEM_RECON
        is_malicious = False

        if eventid in ("cowrie.command.input", "cowrie.command.failed"):
            raw_cmd = payload.get("input")
            if isinstance(raw_cmd, str) and raw_cmd.strip():
                command = raw_cmd.strip()
                command_failed = eventid == "cowrie.command.failed"
                state, action = self.qcowrie_parser.classify_command(command)
                is_malicious = self.qcowrie_parser.is_malicious_url_or_payload(command)
        elif eventid == "cowrie.login.success":
            state = AttackState.S1_INITIAL_COMPROMISE
            action = AttackAction.A2_SSH_CONFIG
        elif eventid == "cowrie.session.file_download":
            raw_url = payload.get("url")
            url = str(raw_url).strip() if raw_url else None
            state = AttackState.S6_COMMAND_AND_CONTROL
            action = AttackAction.A4_EXECUTE_REMOTE_SCRIPTS
            if url:
                is_malicious = self.qcowrie_parser.is_malicious_url_or_payload(url)

        return ParsedEvent(
            timestamp=timestamp,
            parsed_time=parsed_dt,
            session_id=session_id,
            src_ip=src_ip,
            dst_port=dst_port,
            eventid=eventid,
            username=username_str,
            login_success=login_success,
            command=command,
            command_failed=command_failed,
            url=url,
            qcowrie_state=int(state),
            qcowrie_action=int(action),
            qcowrie_state_name=state.name,
            qcowrie_action_name=action.name,
            technique_id=STATE_METADATA[state]["technique_id"],
            is_malicious_indicator=is_malicious,
            raw_event=sanitized_raw,
        )

    def parse_lines(self, lines: Iterable[str]) -> List[ParsedEvent]:
        """Parses an iterable of raw JSON lines, ignoring malformed entries."""
        events: List[ParsedEvent] = []
        for line in lines:
            parsed = self.parse_line(line)
            if parsed is not None:
                events.append(parsed)
        return events

    def parse_file(self, filepath: str | Path) -> List[ParsedEvent]:
        """Reads and parses a Cowrie JSONL log file."""
        path = Path(filepath)
        if not path.exists():
            raise FileNotFoundError(f"Cowrie log file not found: {path}")
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            return self.parse_lines(fh)

    def group_by_session(self, events: Iterable[ParsedEvent]) -> Dict[str, ParsedSession]:
        """Groups parsed events chronologically into `ParsedSession` objects."""
        grouped: Dict[str, List[ParsedEvent]] = {}
        for ev in events:
            grouped.setdefault(ev.session_id, []).append(ev)

        sessions: Dict[str, ParsedSession] = {}
        for sess_id, sess_events in grouped.items():
            sess_events.sort(
                key=lambda e: (
                    e.parsed_time.timestamp() if e.parsed_time else 0.0,
                    e.timestamp,
                )
            )
            src_ip = next((e.src_ip for e in sess_events if e.src_ip != "0.0.0.0"), sess_events[0].src_ip)
            connect_event = next((e for e in sess_events if e.eventid == "cowrie.session.connect"), None)
            dst_port = (
                connect_event.dst_port
                if connect_event is not None
                else next((e.dst_port for e in sess_events if e.dst_port != 2222), sess_events[0].dst_port)
            )
            valid_events = [e for e in sess_events if e.parsed_time is not None]
            start_time = valid_events[0].timestamp if valid_events else sess_events[0].timestamp
            end_time = valid_events[-1].timestamp if valid_events else sess_events[-1].timestamp

            valid_times = [e.parsed_time for e in sess_events if e.parsed_time is not None]
            if len(valid_times) >= 2:
                duration = max(0.0, (max(valid_times) - min(valid_times)).total_seconds())
            else:
                duration = 0.0

            commands = [e.command for e in sess_events if e.command]
            usernames = sorted({e.username for e in sess_events if e.username})
            failed_logins = sum(1 for e in sess_events if e.eventid == "cowrie.login.failed")
            success_logins = sum(1 for e in sess_events if e.eventid == "cowrie.login.success")
            is_closed = any(e.eventid == "cowrie.session.closed" for e in sess_events)

            sessions[sess_id] = ParsedSession(
                session_id=sess_id,
                src_ip=src_ip,
                dst_port=dst_port,
                start_time=start_time,
                end_time=end_time,
                duration_seconds=round(duration, 3),
                events=sess_events,
                commands=commands,
                usernames_tried=usernames,
                failed_logins=failed_logins,
                success_logins=success_logins,
                is_closed=is_closed,
            )

        return sessions
