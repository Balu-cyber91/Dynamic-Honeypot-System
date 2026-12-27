"""Standalone, synchronous SQLite audit writer for SSH gateway events."""

import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path


# Only stable reason codes belong in the audit trail, never exception text or keys.
REASON_CODES = frozenset({
    'key_offered', 'key_rejected', 'unknown_key', 'unauthorized_key', 'invalid_signature', 'attempt_limit',
    'auth_failed', 'authentication_failed', 'unauthenticated', 'client_disconnected',
    'no_active_registration', 'no_verified_key',
    'key_verified', 'signed_auth', 'authorized_key', 'real_route', 'honeypot_route',
    'backend_authenticated', 'backend_connected', 'backend_unavailable', 'backend_timeout',
    'backend_auth_failed', 'host_key_mismatch', 'policy_denied', 'access_denied',
    'connection_closed', 'session_closed', 'timeout',
})


class GatewayAudit:
    def __init__(self, path: str | Path) -> None:
        self.path = Path(path).absolute()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db:
            mode = db.execute('PRAGMA journal_mode=DELETE').fetchone()[0]
            if mode != 'delete':
                raise sqlite3.OperationalError('Gateway audit requires rollback journaling')
            db.execute('''CREATE TABLE IF NOT EXISTS gateway_events (
                event_id INTEGER PRIMARY KEY,
                timestamp TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                src_ip TEXT NOT NULL,
                username TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('offered', 'rejected', 'failed', 'verified',
                    'connected', 'backend_failed', 'denied', 'closed')),
                route TEXT NOT NULL CHECK (route IN ('real', 'honeypot', 'none')),
                reason TEXT NOT NULL
            )''')

    def record(self, connection_id: str, src_ip: str, username: str, status: str,
               route: str, reason: str) -> None:
        """Commit one event; unrecognized reasons are stored as 'unspecified'."""
        safe_reason = reason if isinstance(reason, str) and reason in REASON_CODES else 'unspecified'
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('''INSERT INTO gateway_events
                (timestamp, connection_id, src_ip, username, status, route, reason)
                VALUES (?, ?, ?, ?, ?, ?, ?)''',
                (datetime.now(timezone.utc).isoformat(), connection_id, src_ip, username,
                 status, route, safe_reason))
