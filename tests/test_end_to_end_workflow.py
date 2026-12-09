"""End-to-end integration test (Phase 8): SSH Honeypot -> Logs -> ML -> Q-Learning -> Deception -> SQLite -> PDF -> Dashboard."""

from __future__ import annotations

import asyncio
from pathlib import Path

import asyncssh
import pytest

from backend.main import HoneypotPipeline
from honeypot.ssh_honeypot import HoneypotRuntimeContext, start_honeypot_server
from reports.report_generator import generate_honeypot_report


def test_complete_end_to_end_workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_file = tmp_path / "cowrie.json"
    state_file = tmp_path / "collector_state.json"
    db_file = tmp_path / "honeypot.db"
    overlay_dir = tmp_path / "honeyfs_overlay"
    key_file = tmp_path / "ssh_host_key"
    pdf_file = tmp_path / "e2e_report.pdf"

    async def _simulate_attacker() -> None:
        ctx = HoneypotRuntimeContext(
            log_path=log_file,
            model_path="ml_engine/models/rf_attack_classifier.joblib",
            q_table_path="qcowrie/models/q_table.json",
            malicious_domains_path="qcowrie/data/malicious_domains.txt",
            honeyfs_overlay_dir=overlay_dir,
        )
        acceptor = await start_honeypot_server(
            host="127.0.0.1",
            port=0,
            ctx=ctx,
            host_key_path=key_file,
        )
        port = acceptor.get_port()
        try:
            # 1. Failed login attempt (Brute Force telemetry)
            with pytest.raises(asyncssh.PermissionDenied):
                await asyncssh.connect(
                    "127.0.0.1", port=port, username="admin", password="bad", known_hosts=None
                )

            # 2. Multi-stage attacker session: Recon -> Check Decoy -> Miner Execution -> Check Throttled CPU
            async with asyncssh.connect(
                "127.0.0.1", port=port, username="root", password="toor", known_hosts=None
            ) as conn:
                async with conn.create_process() as proc:
                    out, _ = await proc.communicate(
                        "uname -a\n"
                        "lscpu\n"
                        "whoami\n"
                        "ls /opt\n"
                        "./xmrig -o pool.minexmr.com:443 -u 48ed\n"
                        "lscpu\n"
                        "exit\n"
                    )
                    assert "internal_ops" in out
                    assert "Could not resolve host" in out or "Host is unreachable" in out
                    assert "CPU(s):                          1" in out
        finally:
            acceptor.close()
            await acceptor.wait_closed()

    asyncio.run(_simulate_attacker())

    # 3. Run Backend Pipeline ingestion -> SQLite
    pipeline = HoneypotPipeline(
        log_path=log_file,
        collector_state_path=state_file,
        db_path=db_file,
        model_path="ml_engine/models/rf_attack_classifier.joblib",
        q_table_path="qcowrie/models/q_table.json",
        malicious_domains_path="qcowrie/data/malicious_domains.txt",
        honeyfs_overlay_dir=overlay_dir,
    )
    results = pipeline.ingest_new_logs()
    assert len(results) == 2  # failed-login session + interactive attack session

    overview = pipeline.db.get_overview_metrics()
    assert overview["total_sessions"] == 2
    assert overview["total_commands"] == 6
    assert overview["total_q_decisions"] >= 6
    assert overview["total_adaptive_responses"] >= 6
    assert overview["total_q_reward"] > 0

    # 4. Generate PDF report from SQLite
    report_path = generate_honeypot_report(
        db=pipeline.db,
        output_path=pdf_file,
        metrics_path="ml_engine/models/evaluation_metrics.json",
    )
    assert report_path.exists()
    assert report_path.read_bytes().startswith(b"%PDF-")

    # 5. Verify Dashboard reads the live SQLite results cleanly
    from streamlit.testing.v1 import AppTest

    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    app_path = str(Path(__file__).resolve().parent.parent / "dashboard/app.py")
    at = AppTest.from_file(app_path, default_timeout=15)
    at.run()
    assert not at.exception
