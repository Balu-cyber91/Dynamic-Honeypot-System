"""Unit and integration tests for Phase 7: SQLite Storage, Pipeline, Reports, and Dashboard."""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from backend.main import HoneypotPipeline
from reports.report_generator import generate_honeypot_report
from storage.database import HoneypotDatabase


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
