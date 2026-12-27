"""Administrator-owned SSH key registry. Only the management CLI opens it writable."""

import re
import sqlite3
from contextlib import closing
from pathlib import Path

import asyncssh


USERNAME = re.compile(r'[a-z_][a-z0-9_-]{0,31}')


class Registry:
    def __init__(self, path: Path, *, readonly: bool = False):
        self.path = Path(path).absolute()
        self.readonly = readonly
        if not readonly:
            with closing(self._open()) as db, db:
                db.execute('''CREATE TABLE IF NOT EXISTS trusted_keys (
                    fingerprint TEXT PRIMARY KEY, username TEXT NOT NULL,
                    public_key TEXT NOT NULL, registered_at TEXT DEFAULT CURRENT_TIMESTAMP,
                    revoked_at TEXT)''')
        else:
            # A missing registry must not look like an empty list of trusted users.
            self.entries()

    def _open(self):
        mode = 'ro' if self.readonly else 'rwc'
        return sqlite3.connect(f'{self.path.as_uri()}?mode={mode}', uri=True, timeout=1)

    def add(self, username: str, key: asyncssh.SSHKey) -> None:
        if not USERNAME.fullmatch(username) or username == 'root':
            raise ValueError('Use a non-root, lowercase POSIX account name (up to 32 characters)')
        public = key.export_public_key().decode().split()
        with closing(self._open()) as db, db:
            db.execute('INSERT INTO trusted_keys (fingerprint, username, public_key) VALUES (?, ?, ?)',
                       (key.get_fingerprint(), username, ' '.join(public[:2])))

    def revoke(self, username: str, fingerprint: str) -> None:
        with closing(self._open()) as db, db:
            result = db.execute('''UPDATE trusted_keys SET revoked_at=CURRENT_TIMESTAMP
                WHERE username=? AND fingerprint=? AND revoked_at IS NULL''', (username, fingerprint))
            if not result.rowcount:
                raise ValueError('No active key for that username and fingerprint')

    def entries(self):
        with closing(self._open()) as db:
            return db.execute('''SELECT username, fingerprint, registered_at, revoked_at
                FROM trusted_keys ORDER BY username, registered_at''').fetchall()

    def has_active_account(self, username: str) -> bool:
        """Only decides whether to request keys, never whether to grant real access."""
        if not USERNAME.fullmatch(username) or username == 'root':
            return False
        with closing(self._open()) as db:
            return db.execute('''SELECT 1 FROM trusted_keys WHERE username=?
                AND revoked_at IS NULL LIMIT 1''', (username,)).fetchone() is not None

    def matches(self, username: str, fingerprint: str) -> bool:
        if not fingerprint or not USERNAME.fullmatch(username) or username == 'root':
            return False
        with closing(self._open()) as db:
            return db.execute('''SELECT 1 FROM trusted_keys WHERE username=?
                AND fingerprint=? AND revoked_at IS NULL''', (username, fingerprint)).fetchone() is not None
