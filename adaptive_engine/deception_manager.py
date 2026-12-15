"""
Dynamic Deception Manager

Translates Q-Learning + ML `AdaptiveDecision` directives into concrete,
isolated honeypot environment adaptations:
1. Active-session virtual filesystem mutations (`VirtualFilesystem`) and
   Q-Cowrie dynamic shell responses (`DeceptionResponseHandler`) that take
   effect immediately in the attacker's ongoing session.
2. Persistent `honeyfs_overlay/` synchronization for containerized Cowrie
   deployments (affecting new Cowrie sessions).

Strictly isolated: never alters host OS files, never exposes real secrets,
and never executes attacker payloads or commands on the host.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

from adaptive_engine.decision_engine import AdaptiveDecision
from honeypot.virtual_fs import VirtualFilesystem
from q_cowrie.constants import ResponseMode
from q_cowrie.response_handler import DeceptionResponseHandler

logger = logging.getLogger(__name__)


@dataclass
class DeceptionActionResult:
    """Audit record of adaptive deception mutations applied for a command/session."""

    session_id: str
    strategy: str
    response_mode: ResponseMode
    stdout: str
    delay_seconds: float
    mutations_applied: List[str] = field(default_factory=list)
    applies_to_active_session: bool = True
    requires_new_cowrie_session: bool = False
    description: str = ""


class DeceptionManager:
    """
    Applies safe dynamic deception strategies to isolated session environments
    and optionally syncs persistent decoy overlays for Cowrie Docker containers.
    """

    def __init__(
        self,
        honeyfs_overlay_dir: Optional[str | Path] = "honeypot/honeyfs_overlay",
        enable_real_delays: bool = False,
        hostname: str = "debian-srv",
    ) -> None:
        self.honeyfs_overlay_dir = Path(honeyfs_overlay_dir) if honeyfs_overlay_dir else None
        self.hostname = hostname
        self.response_handler = DeceptionResponseHandler(
            enable_real_delays=enable_real_delays,
            hostname=hostname,
        )
        self._applied_strategies: Dict[str, set[str]] = {}

    def release_session(self, session_id: str) -> None:
        self._applied_strategies.pop(session_id, None)

    def _write_overlay_file(self, rel_path: str, content: str) -> Optional[str]:
        """Writes a safe decoy file into the isolated `honeyfs_overlay/` directory."""
        if not self.honeyfs_overlay_dir:
            return None
        safe_rel = rel_path.lstrip("/")
        target = (self.honeyfs_overlay_dir / safe_rel).resolve()
        root = self.honeyfs_overlay_dir.resolve()
        # Prevent path traversal outside honeyfs_overlay_dir
        if root not in target.parents and target != root:
            raise ValueError(f"Blocked unsafe honeyfs overlay path: {rel_path}")
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return str(safe_rel)

    def _apply_filesystem_deception(
        self,
        vfs: VirtualFilesystem,
        decision: AdaptiveDecision,
    ) -> TupleResult:
        """Applies strategy-specific mutations to `vfs` (active session) & overlay."""
        strategy = decision.deception_strategy
        sess_applied = self._applied_strategies.setdefault(decision.session_id, set())
        mutations: List[str] = []
        wrote_overlay = False
        description = "Standard Debian 11 honeypot emulation."

        if strategy in sess_applied:
            return mutations, wrote_overlay, f"Strategy '{strategy}' already active in session."

        if strategy == "expose_decoy_hardware_and_dirs":
            vfs.ensure_dir("/opt/internal_ops")
            vfs.write_file(
                "/opt/internal_ops/README.txt",
                "Internal Ops Staging Node\nMaintainer: ops-team@example.invalid\n",
            )
            vfs.write_file(
                "/home/admin/notes.txt",
                "TODO: rotate staging canary key before Q4 audit.\nBackup path: /var/backups/\n",
            )
            vfs.write_file(
                "/var/backups/db_schema.sql",
                "-- Canary decoy schema (synthetic)\nCREATE TABLE users_canary (id INT, username VARCHAR(64));\n",
            )
            mutations.extend([
                "mkdir:/opt/internal_ops",
                "file:/opt/internal_ops/README.txt",
                "file:/home/admin/notes.txt",
                "file:/var/backups/db_schema.sql",
            ])
            if self._write_overlay_file("opt/internal_ops/README.txt", "Internal Ops Staging Node\n"):
                wrote_overlay = True
            description = "Staged decoy ops directory and synthetic backup notes in active virtual FS."

        elif strategy in ("throttle_and_stage_honeytokens", "stage_credible_home_and_ssh_decoys"):
            vfs.ensure_dir("/opt/app")
            vfs.write_file(
                "/opt/app/.env.example",
                "APP_ENV=staging\nDB_HOST=10.10.20.14\nCANARY_TOKEN=HONEY_CANARY_TOKEN_0001\n",
                permissions="rw-------",
            )
            vfs.write_file(
                "/home/admin/.bash_history",
                "ls -la /opt/app\ncat /opt/app/.env.example\nssh deploy@10.10.20.14\n",
            )
            mutations.extend([
                "file:/opt/app/.env.example",
                "file:/home/admin/.bash_history",
            ])
            if self._write_overlay_file(
                "opt/app/.env.example",
                "APP_ENV=staging\nCANARY_TOKEN=HONEY_CANARY_TOKEN_0001\n",
            ):
                wrote_overlay = True
            description = "Planted watermarked canary .env and decoy shell history."

        elif strategy == "plant_decoy_sudo_and_shadow_traps":
            vfs.ensure_dir("/opt/scripts")
            vfs.write_file(
                "/etc/sudoers.d/backup_ops",
                "# Simulated decoy sudoers rule\nadmin ALL=(ALL) NOPASSWD: /opt/scripts/backup.sh\n",
                permissions="r--r-----",
            )
            vfs.write_file(
                "/opt/scripts/backup.sh",
                "#!/bin/sh\necho 'Backup job simulated (honeypot trap)'\n",
                permissions="rwxr-xr-x",
            )
            mutations.extend([
                "file:/etc/sudoers.d/backup_ops",
                "file:/opt/scripts/backup.sh",
            ])
            description = "Planted decoy sudoers rule and trap script inside virtual FS."

        elif strategy == "intercept_payload_and_sinkhole_dns":
            vfs.ensure_dir("/tmp/.quarantine")
            vfs.write_file(
                "/tmp/.quarantine/notice.txt",
                "Network egress sinkholed by adaptive honeypot policy.\n",
            )
            mutations.append("dir:/tmp/.quarantine")
            description = "Sinkholed remote payload transfer using deceptive DNS/latency response."

        elif strategy == "quarantine_exec_and_taunt_or_delay":
            vfs.write_file(
                "/var/log/quarantine_alert.log",
                f"Quarantined execution attempt in session {decision.session_id}\n",
            )
            mutations.append("file:/var/log/quarantine_alert.log")
            description = "Quarantined suspected payload execution and applied adaptive response."

        elif strategy == "preserve_fake_cron_and_key_decoys":
            vfs.write_file(
                "/var/spool/cron/crontabs/root",
                "# Canary simulated crontab\n# m h dom mon dow command\n",
                append=True,
            )
            mutations.append("preserve:/var/spool/cron/crontabs/root")
            description = "Maintained simulated persistence files to observe follow-on TTPs."

        elif strategy == "throttle_cpu_profile_and_block_pool":
            vfs.set_cpu_profile(cores=1, model_name="Intel(R) Atom(TM) CPU C2350 @ 1.74GHz")
            mutations.append("cpu_profile:1_core_atom_throttled")
            description = "Downgraded virtual CPU profile to 1-core Atom and blocked mining pool egress."

        elif strategy == "plant_watermarked_decoy_secrets":
            vfs.write_file(
                "/var/backups/customer_canary_2025.sql.bak",
                "-- WATERMARKED HONEYPOT CANARY FILE\n-- Do not trust outside lab\n",
            )
            vfs.write_file(
                "/opt/app/canary_api_token.txt",
                "API_KEY=CANARY_HONEYPOT_KEY_99887766\n",
            )
            mutations.extend([
                "file:/var/backups/customer_canary_2025.sql.bak",
                "file:/opt/app/canary_api_token.txt",
            ])
            if self._write_overlay_file(
                "var/backups/customer_canary_2025.sql.bak",
                "-- WATERMARKED HONEYPOT CANARY FILE\n",
            ):
                wrote_overlay = True
            description = "Planted watermarked canary files for exfiltration tracking."

        sess_applied.add(strategy)
        return mutations, wrote_overlay, description

    def apply(
        self,
        decision: AdaptiveDecision,
        command: str,
        vfs: VirtualFilesystem,
    ) -> DeceptionActionResult:
        """
        Applies filesystem/environment mutations and executes shell command
        response generation through `VirtualFilesystem` + Q-Cowrie `DeceptionResponseHandler`.
        """
        mutations, wrote_overlay, description = self._apply_filesystem_deception(vfs, decision)
        mode = decision.response_mode

        delay_seconds = 0.0
        stdout = ""

        # Execute command safely inside virtual FS for ALLOW/DELAY unless it's a blocked/insulted action
        if mode == ResponseMode.BLOCK:
            _, stdout, meta = self.response_handler.respond(
                command=command,
                state=decision.next_state,
                action=decision.observed_action,
                forced_mode=ResponseMode.BLOCK,
            )
            delay_seconds = float(meta.get("delay_seconds", 0.0))
        elif mode == ResponseMode.INSULT:
            _, stdout, meta = self.response_handler.respond(
                command=command,
                state=decision.next_state,
                action=decision.observed_action,
                forced_mode=ResponseMode.INSULT,
            )
            delay_seconds = float(meta.get("delay_seconds", 0.0))
        else:
            # Check virtual FS first so mutations (dirs, files, CPU downgrade) are genuinely visible!
            vfs_res = vfs.execute_command(command)
            if vfs_res is not None:
                stdout, _ = vfs_res
                if mode == ResponseMode.DELAY:
                    _, delay_seconds = self.response_handler.generate_delay_response(command)
            else:
                _, stdout, meta = self.response_handler.respond(
                    command=command,
                    state=decision.next_state,
                    action=decision.observed_action,
                    forced_mode=mode,
                )
                delay_seconds = float(meta.get("delay_seconds", 0.0))

        return DeceptionActionResult(
            session_id=decision.session_id,
            strategy=decision.deception_strategy,
            response_mode=mode,
            stdout=stdout,
            delay_seconds=round(delay_seconds, 3),
            mutations_applied=mutations,
            applies_to_active_session=True,
            requires_new_cowrie_session=wrote_overlay,
            description=description,
        )


TupleResult = tuple[List[str], bool, str]
