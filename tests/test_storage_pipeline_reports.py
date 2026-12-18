"""Unit and integration tests for Phase 7: SQLite Storage, Pipeline, Reports, and Dashboard."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from backend.main import HoneypotPipeline
from reports.report_generator import generate_honeypot_report
from storage.database import HoneypotDatabase


def test_live_command_uses_one_recorded_decision(tmp_path: Path) -> None:
    from honeypot.ssh_honeypot import HoneypotRuntimeContext

    log = tmp_path / 'audit.json'
    pipeline = HoneypotPipeline(
        log_path=log, db_path=tmp_path / 'live.db', collector_state_path=tmp_path / 'state.json',
        q_table_path=tmp_path / 'q.json', honeyfs_overlay_dir=None,
    )
    ctx = HoneypotRuntimeContext(log_path=log, pipeline=pipeline)
    session = {'session': 'live-test', 'src_ip': '192.0.2.1', 'dst_port': 2222}
    emit = ctx.json_logger.emit
    emit(dict(session, eventid='cowrie.session.connect'))
    emit(dict(session, eventid='cowrie.login.success', username='admin'))
    reply = emit(dict(session, eventid='cowrie.command.input', input='pwd'))
    assert reply is not None and reply.stdout.strip() == '/home/admin'
    rows = pipeline.db.fetch_all(
        "SELECT response_mode, description, delay_seconds FROM adaptive_responses WHERE command_text = 'pwd'"
    )
    assert rows == [{'response_mode': reply.response_mode.name, 'description': reply.description,
                     'delay_seconds': reply.delay_seconds}]
    assert reply.description.startswith('[Live virtual shell] ')
    assert 0 <= reply.delay_seconds <= 3
    emit(dict(session, eventid='cowrie.session.closed'))
    assert 'live-test' not in pipeline._session_vfs
    assert pipeline.db.fetch_all('SELECT total_events, total_commands FROM sessions') == [
        {'total_events': 4, 'total_commands': 1}
    ]
    assert len(log.read_text().splitlines()) == 4


def test_sqlite_pipeline_deduplication_and_persistence(tmp_path: Path) -> None:
    log_copy = tmp_path / "cowrie.json"
    shutil.copy("qcowrie/data/sample_cowrie.json", log_copy)
    state_file = tmp_path / "collector_state.json"
    db_file = tmp_path / "honeypot.db"
    overlay_dir = tmp_path / "overlay"

    pipeline = HoneypotPipeline(
        log_path=log_copy,
        collector_state_path=state_file,
        db_path=db_file,
        model_path="ml_engine/models/rf_attack_classifier.joblib",
        q_table_path="qcowrie/models/q_table.json",
        malicious_domains_path="qcowrie/data/malicious_domains.txt",
        honeyfs_overlay_dir=overlay_dir,
    )

    results1 = pipeline.ingest_new_logs()
    assert len(results1) == 5

    # Re-ingesting without new log lines yields nothing and creates no duplicates
    results2 = pipeline.ingest_new_logs()
    assert results2 == []

    # Even with reset_offset=True, existing session rewards/states remain preserved
    before_reward = pipeline.db.get_overview_metrics()["total_q_reward"]
    pipeline.ingest_new_logs(reset_offset=True)
    after_reward = pipeline.db.get_overview_metrics()["total_q_reward"]
    assert after_reward == before_reward

    # Simulate restart by creating a new pipeline instance pointing to same DB/state
    pipeline_restarted = HoneypotPipeline(
        log_path=log_copy,
        collector_state_path=state_file,
        db_path=db_file,
        model_path="ml_engine/models/rf_attack_classifier.joblib",
        q_table_path="qcowrie/models/q_table.json",
        malicious_domains_path="qcowrie/data/malicious_domains.txt",
        honeyfs_overlay_dir=overlay_dir,
    )
    assert pipeline_restarted.ingest_new_logs() == []

    overview = pipeline_restarted.db.get_overview_metrics()
    assert overview["total_sessions"] == 5
    assert overview["unique_attacker_ips"] == 5
    assert overview["total_commands"] == 25
    assert overview["total_predictions"] == 5
    assert overview["total_q_decisions"] == 25
    assert overview["total_adaptive_responses"] == 25
    assert overview["total_q_reward"] > 0

    # Verify PDF generation against populated DB
    pdf_path = tmp_path / "security_report.pdf"
    generated = generate_honeypot_report(
        db=pipeline_restarted.db,
        output_path=pdf_path,
        metrics_path="ml_engine/models/evaluation_metrics.json",
    )
    assert generated.exists()
    pdf_bytes = generated.read_bytes()
    assert pdf_bytes.startswith(b"%PDF-")
    assert len(pdf_bytes) > 1500


def test_incremental_multipoll_login_accumulation(tmp_path: Path) -> None:
    log_file = tmp_path / "cowrie.json"
    pipeline = HoneypotPipeline(
        log_path=log_file,
        collector_state_path=tmp_path / "state.json",
        db_path=tmp_path / "honeypot.db",
        honeyfs_overlay_dir=tmp_path / "overlay",
    )

    # Poll 1: connect only
    log_file.write_text(
        '{"timestamp": "2026-12-14T07:00:00Z", "eventid": "cowrie.session.connect", "session": "s_multi", "src_ip": "192.168.188.132", "dst_port": 2222}\n',
        encoding="utf-8",
    )
    pipeline.ingest_new_logs()

    # Poll 2: two failed login attempts
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write('{"timestamp": "2026-12-14T07:00:03Z", "eventid": "cowrie.login.failed", "username": "root", "session": "s_multi", "src_ip": "192.168.188.132"}\n')
        fh.write('{"timestamp": "2026-12-14T07:00:05Z", "eventid": "cowrie.login.failed", "username": "admin", "session": "s_multi", "src_ip": "192.168.188.132"}\n')
    pipeline.ingest_new_logs()

    # Poll 3: successful login + command
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write('{"timestamp": "2026-12-14T07:00:08Z", "eventid": "cowrie.login.success", "username": "root", "session": "s_multi"}\n')
        fh.write('{"timestamp": "2026-12-14T07:00:10Z", "eventid": "cowrie.command.input", "input": "uname -a", "session": "s_multi"}\n')
    pipeline.ingest_new_logs()

    sess_rows = pipeline.db.fetch_all("SELECT * FROM sessions WHERE session_id = ?", ("s_multi",))
    assert len(sess_rows) == 1
    assert sess_rows[0]["failed_logins"] == 2
    assert sess_rows[0]["success_logins"] == 1
    assert sess_rows[0]["total_commands"] == 1
    assert sess_rows[0]["duration_seconds"] == 10.0
    assert sess_rows[0]['total_events'] == 5
    features = pipeline.db.fetch_all('SELECT features_json FROM ml_classifications ORDER BY classification_id DESC LIMIT 1')
    assert json.loads(features[0]['features_json'])['total_events'] == 5
    assert pipeline.db.fetch_all('SELECT src_ip FROM commands') == [{'src_ip': '192.168.188.132'}]

    resp_rows = pipeline.db.fetch_all("SELECT command_text FROM adaptive_responses WHERE session_id = ? ORDER BY response_id ASC", ("s_multi",))
    assert any("failed=2" in r["command_text"] for r in resp_rows)
    assert any(r["command_text"] == "uname -a" for r in resp_rows)


def test_dashboard_login_only_session(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from streamlit.testing.v1 import AppTest

    db = HoneypotDatabase(db_path=tmp_path / 'login.db')
    monkeypatch.setenv('DATABASE_PATH', str(db.db_path))
    with db.connection() as conn:
        conn.execute("""INSERT INTO attackers (src_ip, first_seen, last_seen)
                        VALUES ('192.0.2.1', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)""")
        conn.execute("""INSERT INTO sessions (session_id, src_ip, start_time, end_time, updated_at, failed_logins)
                        VALUES ('login-only', '192.0.2.1', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, 3)""")
    app = AppTest.from_file(str(Path(__file__).resolve().parents[1] / 'dashboard/app.py'), default_timeout=15)
    app.run()
    assert not app.exception
    app.sidebar.radio[0].set_value('Live Attack Monitoring').run()
    assert not app.exception
    assert app.dataframe[0].value['failed_logins'].tolist() == [3]
    assert app.dataframe[0].value['session_id'].tolist() == ['login-only']
    app.text_input[0].set_value('192.0.2.2').run()
    assert not app.exception and not app.dataframe
    app.text_input[0].set_value('192.0.2.1').run()
    assert not app.exception
    assert app.dataframe[0].value['failed_logins'].tolist() == [3]


def test_precautions_correlate_failures_without_ml_label(tmp_path: Path) -> None:
    from dashboard.monitoring import FEEDS, session_precautions
    from ml_engine.preprocess import ATTACK_CATEGORIES

    db = HoneypotDatabase(db_path=tmp_path / 'precautions.db')
    with db.connection() as conn:
        for ip in ('192.0.2.1', '192.0.2.2'):
            conn.execute('INSERT INTO attackers (src_ip, first_seen, last_seen) VALUES (?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)', (ip,))
        for sid, ip, time in [('a', '192.0.2.1', '10:00:00'), ('b', '192.0.2.1', '10:03:00'),
                              ('other', '192.0.2.2', '10:05:00'), ('c', '192.0.2.1', '10:10:00'),
                              ('late', '192.0.2.1', '10:21:00')]:
            stamp = '2026-01-01T' + time + 'Z'
            conn.execute('''INSERT INTO sessions (session_id, src_ip, start_time, end_time, updated_at, failed_logins)
                            VALUES (?, ?, ?, ?, ?, 1)''', (sid, ip, stamp, stamp, stamp))
    rows = db.fetch_all(FEEDS['Precautions'])
    assert [r['session_id'] for r in rows] == ['c']
    assert '3 failures across 3 sessions' in session_precautions(rows[0])[0][0]
    for label in ATTACK_CATEGORIES:
        assert session_precautions(dict(predicted_category=label, failed_logins=0, success_logins=1))


def test_dashboard_renders_empty_and_populated_states(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from streamlit.testing.v1 import AppTest

    empty_db = tmp_path / "empty.db"
    HoneypotDatabase(db_path=empty_db, schema_path="storage/schema.sql")
    monkeypatch.setenv("DATABASE_PATH", str(empty_db))

    app_path = str(Path(__file__).resolve().parent.parent / "dashboard/app.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    assert not at.exception
    # Empty state is now rendered via custom HTML markdown, check markdown elements
    assert any("No Honeypot Sessions Recorded" in md.value for md in at.markdown)

    # Populate a DB and switch pages across all 9 pages
    pop_db = tmp_path / "populated.db"
    log_copy = tmp_path / "cowrie.json"
    shutil.copy("qcowrie/data/sample_cowrie.json", log_copy)
    pipeline = HoneypotPipeline(
        log_path=log_copy,
        collector_state_path=tmp_path / "state.json",
        db_path=pop_db,
        honeyfs_overlay_dir=tmp_path / "overlay",
    )
    pipeline.ingest_new_logs()

    monkeypatch.setenv("DATABASE_PATH", str(pop_db))
    at_pop = AppTest.from_file(app_path, default_timeout=15)
    at_pop.run()
    assert not at_pop.exception

    from dashboard.app import PAGES

    for page_name in PAGES:
        at_pop.sidebar.radio[0].set_value(page_name).run()
        assert not at_pop.exception, f"Dashboard raised exception on page '{page_name}': {at_pop.exception}"
