"""Unit tests for Phase 3: Log Collection, Parsing, and Feature Extraction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from backend.feature_extractor import FEATURE_COLUMNS, FeatureExtractor
from backend.log_collector import LogCollector
from backend.log_parser import CowrieSessionLogParser


def test_log_collector_incremental_and_rotation(tmp_path: Path) -> None:
    log_file = tmp_path / "cowrie.json"
    state_file = tmp_path / "collector_state.json"

    line1 = json.dumps({"eventid": "cowrie.session.connect", "session": "s1", "src_ip": "1.1.1.1"})
    line2 = json.dumps({"eventid": "cowrie.command.input", "session": "s1", "input": "uname -a"})
    log_file.write_text(line1 + "\n" + line2 + "\n", encoding="utf-8")

    collector = LogCollector(log_file, state_file)
    batch1 = collector.collect_new_lines()
    assert len(batch1.lines) == 2

    # Second call with no changes yields nothing
    batch2 = collector.collect_new_lines()
    assert batch2.lines == []

    # Append a duplicate line and a new line; deduplication drops the duplicate
    line3 = json.dumps({"eventid": "cowrie.command.input", "session": "s1", "input": "whoami"})
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write(line2 + "\n" + line3 + "\n")

    # Recreate collector from persisted state file
    collector2 = LogCollector(log_file, state_file)
    batch3 = collector2.collect_new_lines()
    assert len(batch3.lines) == 1
    assert "whoami" in batch3.lines[0]

    # Simulate log truncation/rotation
    line4 = json.dumps({"eventid": "cowrie.session.connect", "session": "s2", "src_ip": "2.2.2.2"})
    log_file.write_text(line4 + "\n", encoding="utf-8")
    batch4 = collector2.collect_new_lines()
    assert len(batch4.lines) == 1
    assert "s2" in batch4.lines[0]


def test_log_parser_handles_malformed_and_groups_sessions(tmp_path: Path) -> None:
    log_file = tmp_path / "dirty_cowrie.json"
    lines = [
        "not json at all",
        "[1, 2, 3]",
        json.dumps({"timestamp": "bad-ts", "eventid": "cowrie.login.failed", "username": "root", "password": "secret", "session": "s1", "src_ip": "10.0.0.5"}),
        json.dumps({"timestamp": "2025-01-01T00:00:00Z", "eventid": "cowrie.session.connect", "session": "s1", "src_ip": "10.0.0.5", "dst_port": 2222}),
        json.dumps({"timestamp": "2025-01-01T00:00:05Z", "eventid": "cowrie.login.success", "username": "admin", "password": "pw", "session": "s1", "src_ip": "10.0.0.5"}),
        json.dumps({"timestamp": "2025-01-01T00:00:15Z", "eventid": "cowrie.command.input", "input": "uname -a", "session": "s1", "src_ip": "10.0.0.5"}),
        json.dumps({"timestamp": "2025-01-01T00:00:25Z", "eventid": "cowrie.session.closed", "session": "s1", "src_ip": "10.0.0.5"}),
        json.dumps({"eventid": ""}),  # missing eventid -> ignored
    ]
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    parser = CowrieSessionLogParser("qcowrie/data/malicious_domains.txt")
    assert parser.parse_line('{"eventid":"cowrie.login.failed"}') is None
    assert parser.parse_line('{"eventid":"cowrie.client.version","session":"s1"}') is None
    events = parser.parse_file(log_file)
    assert len(events) == 5
    # Verify passwords were stripped from raw_event
    for ev in events:
        assert "password" not in ev.raw_event

    sessions = parser.group_by_session(events)
    assert "s1" in sessions
    sess = sessions["s1"]
    assert sess.src_ip == "10.0.0.5"
    assert sess.dst_port == 2222
    assert sess.duration_seconds == 25.0
    assert sess.failed_logins == 1
    assert sess.success_logins == 1
    assert sess.commands == ["uname -a"]
    assert sess.usernames_tried == ["admin", "root"]
    assert sess.is_closed is True


def test_parse_sample_cowrie_and_extract_features() -> None:
    parser = CowrieSessionLogParser("qcowrie/data/malicious_domains.txt")
    events = parser.parse_file("qcowrie/data/sample_cowrie.json")
    sessions = parser.group_by_session(events)
    assert len(sessions) == 5

    extractor = FeatureExtractor("qcowrie/data/malicious_domains.txt")
    df = extractor.sessions_to_dataframe(list(sessions.values()))
    assert len(df) == 5
    for col in FEATURE_COLUMNS:
        assert col in df.columns

    # sess_001 includes curl http://miner.darknet.org and xmrig pool.minexmr.com and cron persistence
    s1_row = df[df["session_id"] == "sess_001"].iloc[0]
    assert s1_row["tool_transfer_cmd_count"] >= 1
    assert s1_row["resource_hijack_cmd_count"] >= 1
    assert s1_row["persistence_cmd_count"] >= 1
    assert s1_row["malicious_indicator_count"] >= 2
    assert s1_row["session_duration_sec"] > 0
