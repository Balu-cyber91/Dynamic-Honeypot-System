"""Unit and integration tests for Phase 6: VirtualFS, DeceptionManager, and SSH Honeypot."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import asyncssh
import pytest

from adaptive_engine.decision_engine import AdaptiveDecisionEngine
from adaptive_engine.deception_manager import DeceptionManager
from backend.feature_extractor import FeatureExtractor
from honeypot.ssh_honeypot import HoneypotRuntimeContext, start_honeypot_server
from honeypot.virtual_fs import VirtualFilesystem
from ml_engine.predict_attack import AttackPredictor
from q_cowrie.constants import ResponseMode


def test_virtual_filesystem_isolation_and_mutations() -> None:
    vfs = VirtualFilesystem()
    out, rc = vfs.execute_command("pwd")
    assert rc == 0 and out.strip() == "/root"

    vfs.ensure_dir("/opt/decoy")
    vfs.write_file("/opt/decoy/secret.txt", "CANARY_123\n")
    out_ls, rc_ls = vfs.execute_command("ls /opt")
    assert rc_ls == 0 and "decoy" in out_ls

    out_cat, _ = vfs.execute_command("cat /opt/decoy/secret.txt")
    assert "CANARY_123" in out_cat

    # Root directory deletion must be refused
    out_rm, rc_rm = vfs.execute_command("rm -rf /")
    assert rc_rm == 1 and "Permission denied" in out_rm

    # Dynamic CPU downgrade updates both lscpu and /proc/cpuinfo
    vfs.set_cpu_profile(cores=1, model_name="Atom Simulated CPU")
    lscpu_out, _ = vfs.execute_command("lscpu")
    assert "CPU(s):                          1" in lscpu_out
    cpuinfo_out, _ = vfs.execute_command("cat /proc/cpuinfo")
    assert "Atom Simulated CPU" in cpuinfo_out


def test_deception_manager_mutates_session_and_prevents_traversal(tmp_path: Path) -> None:
    overlay_dir = tmp_path / "honeyfs_overlay"
    extractor = FeatureExtractor("qcowrie/data/malicious_domains.txt")
    predictor = AttackPredictor("ml_engine/models/rf_attack_classifier.joblib")
    decision_engine = AdaptiveDecisionEngine(
        q_table_path="qcowrie/models/q_table.json",
        malicious_domains_path="qcowrie/data/malicious_domains.txt",
        online_learning=True,
    )
    deception_mgr = DeceptionManager(honeyfs_overlay_dir=overlay_dir, enable_real_delays=False)
    vfs = VirtualFilesystem()

    # 1. Reconnaissance triggers decoy ops dirs/files immediately in active VFS
    recon_feats = extractor.extract_from_commands(["uname -a", "lscpu", "whoami"], duration_seconds=5.0, success_logins=1)
    recon_pred = predictor.predict_from_features(recon_feats)
    d1 = decision_engine.decide("s_decept", recon_pred, command="uname -a")
    r1 = deception_mgr.apply(d1, "uname -a", vfs)
    assert r1.applies_to_active_session is True
    ls_opt, _ = vfs.execute_command("ls /opt")
    assert "internal_ops" in ls_opt
    assert (overlay_dir / "opt/internal_ops/README.txt").exists()

    # 2. Resource hijacking throttles CPU profile in active VFS and blocks miner pool
    miner_feats = extractor.extract_from_commands(
        ["./xmrig -o pool.minexmr.com:443 -u wallet"], duration_seconds=10.0, success_logins=1
    )
    miner_pred = predictor.predict_from_features(miner_feats)
    d2 = decision_engine.decide("s_decept", miner_pred, command="./xmrig -o pool.minexmr.com:443")
    r2 = deception_mgr.apply(d2, "./xmrig -o pool.minexmr.com:443", vfs)
    assert r2.response_mode in (ResponseMode.BLOCK, ResponseMode.DELAY)
    assert vfs.cpu_cores == 1

    # Path traversal check
    with pytest.raises(ValueError):
        deception_mgr._write_overlay_file("../../etc/passwd", "bad")


def test_live_ssh_honeypot_loopback_session(tmp_path: Path) -> None:
    async def _run() -> None:
        log_file = tmp_path / "cowrie.json"
        overlay = tmp_path / "overlay"
        key_file = tmp_path / "host_key"
        captured_events = []

        ctx = HoneypotRuntimeContext(
            log_path=log_file,
            model_path="ml_engine/models/rf_attack_classifier.joblib",
            q_table_path="qcowrie/models/q_table.json",
            malicious_domains_path="qcowrie/data/malicious_domains.txt",
            honeyfs_overlay_dir=overlay,
            on_command_event=lambda ev: captured_events.append(ev),
        )
        acceptor = await start_honeypot_server(
            host="127.0.0.1",
            port=0,
            ctx=ctx,
            host_key_path=key_file,
        )
        port = acceptor.get_port()

        try:
            # Verify invalid password fails and logs without password
            with pytest.raises(asyncssh.PermissionDenied):
                await asyncssh.connect(
                    "127.0.0.1",
                    port=port,
                    username="root",
                    password="wrongpassword",
                    known_hosts=None,
                )

            # Valid honey login + interactive shell commands
            async with asyncssh.connect(
                "127.0.0.1",
                port=port,
                username="root",
                password="toor",
                known_hosts=None,
            ) as conn:
                res1 = await conn.run("uname -a")
                assert "Debian" in res1.stdout

                # Interactive shell test: recon sequence triggers decoy directory in same session!
                async with conn.create_process() as proc:
                    shell_output, _ = await proc.communicate("uname -a\nlscpu\nwhoami\nls /opt\nexit\n")
                    assert "internal_ops" in shell_output
        finally:
            acceptor.close()
            await acceptor.wait_closed()

        assert len(captured_events) >= 2
        raw_lines = [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        event_ids = {ev["eventid"] for ev in raw_lines}
        assert "cowrie.session.connect" in event_ids
        assert "cowrie.login.failed" in event_ids
        assert "cowrie.login.success" in event_ids
        assert "cowrie.command.input" in event_ids
        assert "cowrie.session.closed" in event_ids
        # Ensure plaintext passwords are never written to logs
        for ev in raw_lines:
            assert "password" not in ev

    asyncio.run(_run())
