"""
Log Collector Module

Incrementally tails and collects Cowrie JSON log lines while tracking byte
offsets and line hashes to prevent duplicate processing across restarts and
handle log rotation or truncation safely.
"""

from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
import logging
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

logger = logging.getLogger(__name__)


@dataclass
class CollectedLogBatch:
    """Represents a batch of newly collected raw log lines from a log source."""

    source_path: str
    start_offset: int
    end_offset: int
    lines: List[str]


class LogCollector:
    """
    Incremental reader for Cowrie JSON-lines log files.

    Maintains persistent checkpoint state (byte offset + inode/size) and an
    in-memory deduplication window so the pipeline does not reprocess records
    on restarts.
    """

    def __init__(
        self,
        log_path: str | Path,
        state_path: Optional[str | Path] = None,
    ) -> None:
        self.log_path = Path(log_path)
        self.state_path = Path(state_path) if state_path else None
        self._offsets: Dict[str, Dict[str, int]] = {}
        self._seen_hashes: OrderedDict[str, None] = OrderedDict()
        self._load_state()

    def _load_state(self) -> None:
        if not self.state_path or not self.state_path.exists():
            return
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._offsets = data.get("offsets", {})
                seen = data.get("recent_hashes", [])
                if isinstance(seen, list):
                    self._seen_hashes = OrderedDict.fromkeys(h for h in seen[-5000:] if isinstance(h, str))
        except (OSError, json.JSONDecodeError) as exc:
            logger.warning("Failed to load collector state from %s: %s", self.state_path, exc)

    def _save_state(self) -> None:
        if not self.state_path:
            return
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "offsets": self._offsets,
                "recent_hashes": list(self._seen_hashes),
            }
            pending = self.state_path.with_suffix(self.state_path.suffix + '.tmp')
            pending.write_text(json.dumps(payload), encoding='utf-8')
            pending.replace(self.state_path)
        except OSError as exc:
            logger.warning("Failed to persist collector state to %s: %s", self.state_path, exc)

    @staticmethod
    def _line_digest(line: str) -> str:
        return hashlib.sha256(line.encode("utf-8", errors="replace")).hexdigest()

    def reset_state(self) -> None:
        """Resets tracked offsets and deduplication cache."""
        self._offsets.clear()
        self._seen_hashes.clear()
        self._save_state()

    def collect_new_lines(self, deduplicate: bool = True) -> CollectedLogBatch:
        """
        Reads only newly appended lines from `self.log_path`.

        Handles missing files, truncated/rotated files (where file size shrinks
        below the stored offset), and partial trailing lines without newline.
        """
        key = str(self.log_path.resolve())
        if not self.log_path.exists():
            return CollectedLogBatch(key, 0, 0, [])

        try:
            stat = self.log_path.stat()
        except OSError as exc:
            logger.error("Cannot stat log file %s: %s", self.log_path, exc)
            return CollectedLogBatch(key, 0, 0, [])

        prev = self._offsets.get(key, {"offset": 0, "inode": stat.st_ino})
        start_offset = int(prev.get("offset", 0))
        prev_inode = int(prev.get("inode", stat.st_ino))

        # Reset offset on log rotation (inode change) or truncation
        if stat.st_ino != prev_inode or stat.st_size < start_offset:
            logger.info("Detected log rotation or truncation for %s; resetting offset.", self.log_path)
            start_offset = 0

        if stat.st_size == start_offset:
            return CollectedLogBatch(key, start_offset, start_offset, [])

        collected: List[str] = []
        end_offset = start_offset
        try:
            with self.log_path.open("rb") as fh:
                fh.seek(start_offset)
                raw_chunk = fh.read()
                if not raw_chunk:
                    return CollectedLogBatch(key, start_offset, start_offset, [])

                # Only consume complete newline-terminated lines unless EOF has no trailing newline
                # on a static file; splitlines keeps behavior predictable for Cowrie JSONL.
                last_nl = raw_chunk.rfind(b"\n")
                if last_nl == -1:
                    # Wait for complete line unless caller explicitly reads static file
                    decoded = raw_chunk.decode("utf-8", errors="replace").strip()
                    if decoded.startswith("{") and decoded.endswith("}"):
                        end_offset = start_offset + len(raw_chunk)
                        candidates = [decoded]
                    else:
                        return CollectedLogBatch(key, start_offset, start_offset, [])
                else:
                    consumed = raw_chunk[: last_nl + 1]
                    end_offset = start_offset + len(consumed)
                    candidates = [
                        ln.strip()
                        for ln in consumed.decode("utf-8", errors="replace").splitlines()
                        if ln.strip()
                    ]
        except OSError as exc:
            logger.error("Failed reading log file %s: %s", self.log_path, exc)
            return CollectedLogBatch(key, start_offset, start_offset, [])

        for line in candidates:
            if deduplicate:
                digest = self._line_digest(line)
                if digest in self._seen_hashes:
                    continue
                self._seen_hashes[digest] = None
                if len(self._seen_hashes) > 5000:
                    self._seen_hashes.popitem(last=False)
            collected.append(line)

        self._offsets[key] = {"offset": end_offset, "inode": stat.st_ino}
        self._save_state()

        return CollectedLogBatch(
            source_path=key,
            start_offset=start_offset,
            end_offset=end_offset,
            lines=collected,
        )

    def read_all_lines(self) -> List[str]:
        """Reads all non-empty lines from the log file without modifying offset state."""
        if not self.log_path.exists():
            return []
        try:
            with self.log_path.open("r", encoding="utf-8", errors="replace") as fh:
                return [line.strip() for line in fh if line.strip()]
        except OSError as exc:
            logger.error("Failed reading full log file %s: %s", self.log_path, exc)
            return []
