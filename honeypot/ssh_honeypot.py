"""
Adaptive SSH Honeypot Server (Cowrie-Compatible JSON Logging + Live Adaptation)

The Docker backend serves a virtual shell on container port 2222. It:
- Accepts SSH logins (recording failed and successful attempts in Cowrie JSON format).
- Maintains a per-session isolated `VirtualFilesystem` (never executes host commands).
- Feeds commands live into `FeatureExtractor`, `AttackPredictor`, `AdaptiveDecisionEngine`,
  and `DeceptionManager` so adaptive deception visibly modifies the live SSH session.
- Writes Cowrie-compatible JSONL logs (`logs/cowrie.json`) without storing raw passwords.
"""

from __future__ import annotations

import asyncio
import json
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

    def __init__(self, ctx: HoneypotRuntimeContext, port: int) -> None:
        self.ctx = ctx
        self.port = port
        self.session_id = f"ssh_{uuid.uuid4().hex[:12]}"
        self.src_ip = "127.0.0.1"
        self.username = "root"
        self.failed_logins = 0
        self.success_logins = 0
        self.usernames_tried: set[str] = set()
        self.start_ts = datetime.now(timezone.utc)
        self.connected = False
        self.vfs: VirtualFilesystem
        self.commands_seen: List[str] = []

    def connection_made(self, conn: asyncssh.SSHServerConnection) -> None:
        conn.set_extra_info(honeypot_server=self)
        peer = conn.get_extra_info("peername")
        if peer:
            self.src_ip = str(peer[0])
        # Local Docker readiness checks read the server banner and disconnect.
        # Defer only loopback telemetry until an actual SSH authentication request.
        if self.src_ip not in ('127.0.0.1', '::1'):
            self._start_session()

    def begin_auth(self, username: str) -> bool:
        if not self.connected:
            self._start_session()
        return True

    def _start_session(self) -> None:
        self.vfs = (
            self.ctx.pipeline.session_filesystem(self.session_id)
            if self.ctx.pipeline
            else VirtualFilesystem(hostname=self.ctx.hostname, username=self.username)
        )
        self.connected = True
        self.ctx.json_logger.emit(
            {
                "eventid": "cowrie.session.connect",
                "session": self.session_id,
                "src_ip": self.src_ip,
                "dst_port": self.port,
            }
        )

    def connection_lost(self, exc: Optional[Exception]) -> None:
        if not self.connected:
            return
        self.connected = False
        try:
            self.ctx.json_logger.emit(
                {
                    "eventid": "cowrie.session.closed",
                    "session": self.session_id,
                    "src_ip": self.src_ip,
                    "dst_port": self.port,
                }
            )
        finally:
            if self.ctx.pipeline:
                self.ctx.pipeline.release_session(self.session_id)
            else:
                self.ctx.decision_engine.release_session(self.session_id)
                self.ctx.deception_manager.release_session(self.session_id)

    def password_auth_supported(self) -> bool:
        return True

    def validate_password(self, username: str, password: str) -> bool:
        self.usernames_tried.add(username)
        if (username, password) in DEFAULT_HONEY_CREDS:
            self.username = username
            self.vfs.username = username
            self.vfs.cwd = "/root" if username == "root" else f"/home/{username}"
            self.success_logins += 1
            self.ctx.json_logger.emit(
                {
                    "eventid": "cowrie.login.success",
                    "session": self.session_id,
                    "src_ip": self.src_ip,
                    "dst_port": self.port,
                    "username": username,
                }
            )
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
    srv: Optional[HoneypotSSHServer] = process.get_extra_info('honeypot_server')
    if not srv or not srv.connected or not srv.success_logins or process.subsystem:
        process.exit(1)
        return
    session_id, src_ip, username = srv.session_id, srv.src_ip, srv.username
    vfs, commands_seen = srv.vfs, srv.commands_seen

    async def process_command(cmd: str) -> str:
        if len(cmd) > 4096 or len(commands_seen) >= 200:
            return "Shell input limit reached.\n"
        cmd = cmd.strip()
        if not cmd:
            return ""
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
        duration = (datetime.now(timezone.utc) - srv.start_ts).total_seconds()
        feats = ctx.feature_extractor.extract_from_commands(
            commands=commands_seen,
            duration_seconds=duration,
            failed_logins=srv.failed_logins,
            success_logins=srv.success_logins,
            unique_usernames=len(srv.usernames_tried),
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
    if process.command is not None:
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
        with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'wb') as stream:
            stream.write(key.export_private_key())
    return path


async def start_honeypot_server(
    host: str = "127.0.0.1",
    port: int = 2222,
    ctx: Optional[HoneypotRuntimeContext] = None,
    host_key_path: str | Path = "logs/ssh_host_key",
) -> asyncssh.SSHAcceptor:
    """Starts the sandboxed SSH honeypot server on `host:port`."""
    runtime = ctx or HoneypotRuntimeContext()
    key_file = ensure_host_key(host_key_path)

    def server_factory() -> HoneypotSSHServer:
        return HoneypotSSHServer(runtime, port)

    async def process_factory(process: asyncssh.SSHServerProcess) -> None:
        await handle_ssh_client(process, runtime, port)

    acceptor = await asyncssh.create_server(
        server_factory,
        host,
        port,
        server_host_keys=[str(key_file)],
        process_factory=process_factory,
        config=None,
        agent_forwarding=False,
        x11_forwarding=False,
        host_based_auth=False,
        gss_auth=False,
        gss_kex=False,
        allow_scp=False,
        max_line_length=4096,
        login_timeout=30,
    )
    logger.info("Sandboxed SSH Honeypot listening on %s:%d", host, port)
    return acceptor
