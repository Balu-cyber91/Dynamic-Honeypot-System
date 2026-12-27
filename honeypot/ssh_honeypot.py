"""
Sandboxed Local SSH Honeypot Server (Cowrie-Compatible JSON Logging + Live Adaptation)

Runs an AsyncSSH server bound to localhost (`127.0.0.1:2222` by default) that:
- Accepts SSH logins (recording failed and successful attempts in Cowrie JSON format).
- Maintains a per-session isolated `VirtualFilesystem` (never executes host commands).
- Feeds commands live into `FeatureExtractor`, `AttackPredictor`, `AdaptiveDecisionEngine`,
  and `DeceptionManager` so adaptive deception visibly modifies the live SSH session.
- Writes Cowrie-compatible JSONL logs (`logs/cowrie.json`) without storing raw passwords.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import logging
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional

import asyncssh

from adaptive_engine.decision_engine import AdaptiveDecisionEngine
from adaptive_engine.deception_manager import DeceptionActionResult, DeceptionManager

if TYPE_CHECKING:
    from backend.main import HoneypotPipeline
from backend.feature_extractor import FeatureExtractor
from honeypot.virtual_fs import VirtualFilesystem
from ml_engine.predict_attack import AttackPredictor

logger = logging.getLogger(__name__)

# Simulated weak honeypot credentials (explicitly fake lab defaults)
DEFAULT_HONEY_CREDS = {
    ("root", "toor"),
    ("root", "password123"),
    ("root", "123456"),
    ("admin", "admin"),
    ("user", "user123"),
}


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class CowrieJsonLogger:
    """Thread/async-safe Cowrie-compatible JSONL event writer."""

    def __init__(self, log_path: str | Path, pipeline: Optional[HoneypotPipeline] = None) -> None:
        self.pipeline = pipeline
        self.log_path = Path(log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    def emit(self, event: Dict[str, Any]) -> Optional[DeceptionActionResult]:
        payload = {"timestamp": _utc_iso(), **event}
        # Never persist raw password values
        payload.pop("password", None)
        line = json.dumps(payload)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")
        return self.pipeline.process_live_event(line) if self.pipeline else None


class HoneypotRuntimeContext:
    """Holds shared ML, Q-Learning, Deception, and Logging engines for SSH sessions."""

    def __init__(
        self,
        log_path: str | Path = "logs/cowrie.json",
        model_path: str | Path = "ml_engine/models/rf_attack_classifier.joblib",
        q_table_path: str | Path = "qcowrie/models/q_table.json",
        malicious_domains_path: str | Path = "qcowrie/data/malicious_domains.txt",
        honeyfs_overlay_dir: str | Path = "honeypot/honeyfs_overlay",
        hostname: str = "debian-srv",
        on_command_event: Optional[Callable[[Dict[str, Any]], None]] = None,
        pipeline: Optional[HoneypotPipeline] = None,
    ) -> None:
        self.hostname = hostname
        self.json_logger = CowrieJsonLogger(log_path, pipeline)
        self.pipeline = pipeline
        self.on_command_event = on_command_event
        if pipeline is not None:
            self.feature_extractor = pipeline.feature_extractor
            self.predictor = pipeline.predictor
            self.decision_engine = pipeline.decision_engine
            self.deception_manager = pipeline.deception_manager
            return
        self.feature_extractor = FeatureExtractor(str(malicious_domains_path))
        self.predictor = AttackPredictor(model_path=model_path)
        self.decision_engine = AdaptiveDecisionEngine(
            q_table_path=q_table_path,
            malicious_domains_path=malicious_domains_path,
            online_learning=True,
            enable_real_delays=False,
        )
        self.deception_manager = DeceptionManager(
            honeyfs_overlay_dir=honeyfs_overlay_dir,
            enable_real_delays=False,
            hostname=hostname,
        )



class HoneypotSSHServer(asyncssh.SSHServer):
    """AsyncSSH server implementation emulating a Cowrie SSH honeypot."""

    def __init__(self, ctx: HoneypotRuntimeContext, port: int,
                 gateway_public_key: Optional[asyncssh.SSHKey] = None) -> None:
        self.gateway_public_key = gateway_public_key
        self.logged = False
        self.ctx = ctx
        self.port = port
        self.session_id = f"ssh_{uuid.uuid4().hex[:12]}"
        self.src_ip = "127.0.0.1"
        self.username = "root"
        self.failed_logins = 0
        self.success_logins = 0
        self.usernames_tried: set[str] = set()
        self.start_ts = datetime.now(timezone.utc)
        self._conn: Optional[asyncssh.SSHServerConnection] = None
        self.vfs = VirtualFilesystem(hostname=ctx.hostname, username=self.username)
        self.commands_seen: List[str] = []

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        self._conn = conn
        setattr(conn, "_honeypot_server", self)
        peer = conn.get_extra_info("peername")
        if peer:
            self.src_ip = str(peer[0])
        if self.gateway_public_key is None:
            self._log_connection()

    def _log_connection(self) -> None:
        self.logged = True
        if self.ctx.pipeline is not None:
            self.vfs = self.ctx.pipeline._get_vfs(self.session_id)
        self.ctx.json_logger.emit(
            {
                "eventid": "cowrie.session.connect",
                "session": self.session_id,
                "src_ip": self.src_ip,
                "dst_port": self.port,
            }
        )

    def connection_lost(self, exc: Optional[Exception]) -> None:
        if not self.logged:
            return
        self.ctx.decision_engine.release_session(self.session_id)
        self.ctx.deception_manager.release_session(self.session_id)
        self.ctx.json_logger.emit(
            {
                "eventid": "cowrie.session.closed",
                "session": self.session_id,
                "src_ip": self.src_ip,
                "dst_port": self.port,
            }
        )

    def public_key_auth_supported(self) -> bool:
        return self.gateway_public_key is not None

    def validate_public_key(self, username: str, key: asyncssh.SSHKey) -> bool:
        if self.gateway_public_key is None or key != self.gateway_public_key:
            return False
        parts = username.split('|')
        if (len(parts) != 4 or parts[0] != 'gw1' or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', parts[1])
                or not re.fullmatch(r'[0-9a-f]{32}', parts[3])):
            return False
        try:
            ipaddress.ip_address(parts[2])
        except ValueError:
            return False
        return True

    def auth_completed(self) -> None:
        if self.gateway_public_key is None:
            return
        # The original peer metadata is part of the relay's signed SSH username.
        # Do not log probes, the Docker bridge IP or rejected relay connections.
        _, username, self.src_ip, self.session_id = self._conn.get_extra_info('username').split('|')
        self._log_connection()
        self._login_success(username)

    def password_auth_supported(self) -> bool:
        return self.gateway_public_key is None

    def _login_success(self, username: str) -> None:
        self.usernames_tried.add(username)
        self.username = self.vfs.username = username
        self.vfs.cwd = '/root' if username == 'root' else f'/home/{username}'
        self.success_logins += 1
        self.ctx.json_logger.emit({
            'eventid': 'cowrie.login.success', 'session': self.session_id,
            'src_ip': self.src_ip, 'dst_port': self.port, 'username': username,
        })

    def validate_password(self, username: str, password: str) -> bool:
        if self.gateway_public_key is not None:
            return False
        self.usernames_tried.add(username)
        if (username, password) in DEFAULT_HONEY_CREDS:
            self._login_success(username)
            return True

        self.failed_logins += 1
        self.ctx.json_logger.emit(
            {
                "eventid": "cowrie.login.failed",
                "session": self.session_id,
                "src_ip": self.src_ip,
                "dst_port": self.port,
                "username": username,
            }
        )
        return False


async def handle_ssh_client(
    process: asyncssh.SSHServerProcess,
    ctx: HoneypotRuntimeContext,
    port: int,
) -> None:
    """Interactive and non-interactive (`ssh host cmd`) shell handler."""
    conn = process.channel.get_connection()
    srv: Optional[HoneypotSSHServer] = getattr(conn, "_honeypot_server", None) if conn else None
    session_id = srv.session_id if srv else f"ssh_{uuid.uuid4().hex[:12]}"
    src_ip = srv.src_ip if srv else "127.0.0.1"
    username = srv.username if srv else "root"
    failed_logins = srv.failed_logins if srv else 0
    success_logins = srv.success_logins if srv else 1
    unique_users = len(srv.usernames_tried) if srv else 1
    start_ts = srv.start_ts if srv else datetime.now(timezone.utc)

    vfs = srv.vfs if srv else VirtualFilesystem(hostname=ctx.hostname, username=username)
    commands_seen = srv.commands_seen if srv else []

    async def process_command(cmd: str) -> str:
        if len(cmd) > 4096 or len(commands_seen) >= 200:
            return "Shell input limit reached.\n"
        commands_seen.append(cmd)
        reply = ctx.json_logger.emit(
            {
                "eventid": "cowrie.command.input",
                "session": session_id,
                "src_ip": src_ip,
                "dst_port": port,
                "input": cmd,
            }
        )
        if ctx.pipeline is not None:
            if reply is None:
                return ""
            if reply.delay_seconds:
                await asyncio.sleep(reply.delay_seconds)
            return reply.stdout
        duration = (datetime.now(timezone.utc) - start_ts).total_seconds()
        feats = ctx.feature_extractor.extract_from_commands(
            commands=commands_seen,
            duration_seconds=duration,
            failed_logins=failed_logins,
            success_logins=success_logins,
            unique_usernames=unique_users,
        )
        prediction = ctx.predictor.predict_from_features(feats)
        decision = ctx.decision_engine.decide(session_id, prediction, command=cmd)
        deception = ctx.deception_manager.apply(decision, cmd, vfs)

        if ctx.on_command_event:
            ctx.on_command_event(
                {
                    "session_id": session_id,
                    "src_ip": src_ip,
                    "command": cmd,
                    "prediction": prediction,
                    "decision": decision,
                    "deception": deception,
                }
            )
        return deception.stdout

    # Support single-command SSH exec (`ssh -p 2222 root@127.0.0.1 "uname -a"`)
    if process.command:
        out = await process_command(process.command)
        if out:
            process.stdout.write(out)
            await process.stdout.drain()
        process.exit(0)
        return

    prompt_prefix = "#" if username == "root" else "$"
    process.stdout.write(f"Debian GNU/Linux 11 ({ctx.hostname})\n")
    process.stdout.write(f"{username}@{ctx.hostname}:{vfs.cwd}{prompt_prefix} ")

    try:
        async for line in process.stdin:
            cmd = line.strip()
            if not cmd:
                process.stdout.write(f"{username}@{ctx.hostname}:{vfs.cwd}{prompt_prefix} ")
                continue
            if cmd in ("exit", "logout", "quit"):
                process.stdout.write("logout\n")
                break
            out = await process_command(cmd)
            if out:
                process.stdout.write(out)
            process.stdout.write(f"{username}@{ctx.hostname}:{vfs.cwd}{prompt_prefix} ")
        await process.stdout.drain()
    except asyncssh.BreakReceived:
        pass
    finally:
        process.exit(0)


def ensure_host_key(key_path: str | Path = "logs/ssh_host_key") -> Path:
    """Generates a local RSA host key if absent (stored inside `logs/`)."""
    path = Path(key_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        key = asyncssh.generate_private_key("ssh-rsa", key_size=2048)
        path.write_bytes(key.export_private_key())
        os.chmod(path, 0o600)
    return path


async def start_honeypot_server(
    host: str = "127.0.0.1",
    port: int = 2222,
    ctx: Optional[HoneypotRuntimeContext] = None,
    host_key_path: str | Path = "logs/ssh_host_key",
    gateway_public_key: Optional[asyncssh.SSHKey] = None,
) -> asyncssh.SSHAcceptor:
    """Starts the sandboxed SSH honeypot server on `host:port`."""
    runtime = ctx or HoneypotRuntimeContext()
    key_file = Path(host_key_path) if gateway_public_key is not None else ensure_host_key(host_key_path)

    def server_factory() -> HoneypotSSHServer:
        return HoneypotSSHServer(runtime, port, gateway_public_key)

    async def process_factory(process: asyncssh.SSHServerProcess) -> None:
        await handle_ssh_client(process, runtime, port)

    acceptor = await asyncssh.create_server(
        server_factory,
        host,
        port,
        server_host_keys=[str(key_file)],
        process_factory=process_factory,
        config=None, agent_forwarding=False, x11_forwarding=False,
        host_based_auth=False, gss_auth=False, gss_kex=False,
        password_auth=gateway_public_key is None, kbdint_auth=gateway_public_key is None,
        max_line_length=4096,
        login_timeout=30,
    )
    logger.info("Sandboxed SSH Honeypot listening on %s:%d", host, port)
    return acceptor
