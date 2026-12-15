"""
Feature Extraction Module

Converts parsed Cowrie attacker sessions and command sequences into structured
numerical feature vectors suitable for Random Forest attack classification.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence

import pandas as pd

from backend.log_parser import ParsedSession
from q_cowrie.log_parser import CowrieLogParser as QCowrieBaseParser

FEATURE_COLUMNS: List[str] = [
    "total_events",
    "total_commands",
    "unique_commands",
    "unique_command_ratio",
    "session_duration_sec",
    "command_frequency_per_min",
    "failed_login_count",
    "success_login_count",
    "login_failure_ratio",
    "unique_usernames_tried",
    "avg_command_length",
    "max_command_length",
    "recon_cmd_count",
    "initial_access_cmd_count",
    "privesc_cmd_count",
    "tool_transfer_cmd_count",
    "malware_deploy_cmd_count",
    "persistence_cmd_count",
    "resource_hijack_cmd_count",
    "exfiltration_cmd_count",
    "evasion_cmd_count",
    "malicious_indicator_count",
    "pipe_or_chain_count",
    "url_count",
    "benign_cmd_count",
]


class FeatureExtractor:
    """
    Extracts structured numerical and pattern-based cybersecurity features from
    Cowrie sessions or raw command/login summaries.
    """

    RECON_REGEX = re.compile(
        r"\b(uname|lscpu|lsb_release|hostname|uptime|whoami|id|ps|top|htop|free|ifconfig|ip\s+a|ip\s+addr|netstat|ss|df|lsblk|arp|route)\b"
        r"|/proc/(cpuinfo|meminfo|version|mounts)",
        re.IGNORECASE,
    )
    INITIAL_ACCESS_REGEX = re.compile(
        r"\b(ssh\s+|ssh-keyscan|sshd|telnet|nmap|nc\s+-zv|last|w\b|who\b|env\b|printenv|cat\s+/etc/issue|cat\s+/etc/hosts)\b",
        re.IGNORECASE,
    )
    PRIVESC_REGEX = re.compile(
        r"\b(sudo|su\s+|pkexec|doas|passwd|getcap|setuid|linpeas|lse\.sh)\b"
        r"|(/etc/shadow|/etc/sudoers|find\s+/\s+.*-perm|chmod\s+[u47]+s)",
        re.IGNORECASE,
    )
    TOOL_TRANSFER_REGEX = re.compile(
        r"\b(curl|wget|tftp|ftp|fetch|sftp|axel|aria2c)\b|\|\s*(sh|bash)\b",
        re.IGNORECASE,
    )
    MALWARE_DEPLOY_REGEX = re.compile(
        r"(chmod\s+(\+x|777|755)|/tmp/|/var/tmp/|\./[a-z0-9_.-]+|/dev/tcp/|bash\s+-i|nc\s+-e|mkfifo|botnet|bot\.arm|payload|dropper)",
        re.IGNORECASE,
    )
    PERSISTENCE_REGEX = re.compile(
        r"(crontab|/var/spool/cron|/etc/cron|authorized_keys|\buseradd\b|\badduser\b|\busermod\b|systemctl\s+enable|\.bashrc|\.profile|/etc/rc\.local|/etc/passwd)",
        re.IGNORECASE,
    )
    RESOURCE_HIJACK_REGEX = re.compile(
        r"(xmrig|minerd|cpuminer|cryptonight|stratum\+tcp|monero|minexmr|nanopool|coinhive|supportxmr|kworkerds|--donate-level|nice\s+-n\s+-?20|taskset.*miner)",
        re.IGNORECASE,
    )
    EXFILTRATION_REGEX = re.compile(
        r"(\b(tar|zip|gzip|mysqldump|pg_dump|base64|xxd)\b.*(/etc|/home|/root|/var|\.sql|\.env|id_rsa|shadow|backup)"
        r"|curl\s+.*(-F|-T|-X\s+POST|--data)"
        r"|\b(scp|rsync)\s+[^\s]+@[^\s]+:?"
        r"|cat\s+(/root/\.ssh/id_rsa|/etc/shadow|/app/\.env|.*\.sql))",
        re.IGNORECASE,
    )
    EVASION_REGEX = re.compile(
        r"(chattr\s+-[a-zA-Z]+|history\s+-c|bash_history|rm\s+-[rf]{1,2}\s+(/var/log|/root/\.bash_history)|ufw\s+disable|iptables\s+-F|setenforce\s+0|killall\s+-9\s+(rsyslogd|auditd|syslogd))",
        re.IGNORECASE,
    )
    BENIGN_REGEX = re.compile(
        r"^\s*(ls(\s+-l[a]?)?|pwd|cd(\s+[~./a-z0-9_-]+)?|date|cal|clear|exit|logout|help|echo\s+[a-z0-9 _'\"-]+|man\s+[a-z0-9_-]+)\s*$",
        re.IGNORECASE,
    )
    URL_REGEX = re.compile(r"(https?|ftp|stratum\+tcp)://[^\s]+", re.IGNORECASE)

    def __init__(self, malicious_domains_file: Optional[str] = None) -> None:
        self.qcowrie_parser = QCowrieBaseParser(malicious_domains_file=malicious_domains_file)

    def extract_from_commands(
        self,
        commands: Sequence[str],
        duration_seconds: float = 0.0,
        failed_logins: int = 0,
        success_logins: int = 0,
        unique_usernames: int = 0,
        total_events: Optional[int] = None,
    ) -> Dict[str, float]:
        """Extracts the canonical feature dict from a command sequence and session metadata."""
        clean_cmds = [c.strip() for c in commands if isinstance(c, str) and c.strip()]
        total_commands = len(clean_cmds)
        unique_commands = len(set(clean_cmds))
        unique_ratio = unique_commands / max(total_commands, 1)

        effective_duration = max(float(duration_seconds or 0.0), 0.0)
        freq_per_min = (total_commands / max(effective_duration, 1.0)) * 60.0 if total_commands > 0 else 0.0

        total_logins = failed_logins + success_logins
        login_failure_ratio = failed_logins / max(total_logins, 1)

        lengths = [len(c) for c in clean_cmds]
        avg_len = sum(lengths) / len(lengths) if lengths else 0.0
        max_len = max(lengths) if lengths else 0

        recon_cnt = 0
        init_cnt = 0
        privesc_cnt = 0
        transfer_cnt = 0
        malware_cnt = 0
        persist_cnt = 0
        hijack_cnt = 0
        exfil_cnt = 0
        evasion_cnt = 0
        malicious_cnt = 0
        pipe_cnt = 0
        url_cnt = 0
        benign_cnt = 0

        for cmd in clean_cmds:
            if self.RECON_REGEX.search(cmd):
                recon_cnt += 1
            if self.INITIAL_ACCESS_REGEX.search(cmd):
                init_cnt += 1
            if self.PRIVESC_REGEX.search(cmd):
                privesc_cnt += 1
            if self.TOOL_TRANSFER_REGEX.search(cmd):
                transfer_cnt += 1
            if self.MALWARE_DEPLOY_REGEX.search(cmd):
                malware_cnt += 1
            if self.PERSISTENCE_REGEX.search(cmd):
                persist_cnt += 1
            if self.RESOURCE_HIJACK_REGEX.search(cmd):
                hijack_cnt += 1
            if self.EXFILTRATION_REGEX.search(cmd):
                exfil_cnt += 1
            if self.EVASION_REGEX.search(cmd):
                evasion_cnt += 1
            if self.qcowrie_parser.is_malicious_url_or_payload(cmd):
                malicious_cnt += 1
            if any(op in cmd for op in ("|", "&&", ";", ">>", ">")):
                pipe_cnt += 1
            if self.URL_REGEX.search(cmd):
                url_cnt += 1
            if self.BENIGN_REGEX.match(cmd) and not self.qcowrie_parser.is_malicious_url_or_payload(cmd):
                benign_cnt += 1

        ev_count = total_events if total_events is not None else (total_commands + failed_logins + success_logins)

        return {
            "total_events": float(ev_count),
            "total_commands": float(total_commands),
            "unique_commands": float(unique_commands),
            "unique_command_ratio": round(float(unique_ratio), 4),
            "session_duration_sec": round(effective_duration, 3),
            "command_frequency_per_min": round(float(freq_per_min), 4),
            "failed_login_count": float(failed_logins),
            "success_login_count": float(success_logins),
            "login_failure_ratio": round(float(login_failure_ratio), 4),
            "unique_usernames_tried": float(unique_usernames),
            "avg_command_length": round(float(avg_len), 3),
            "max_command_length": float(max_len),
            "recon_cmd_count": float(recon_cnt),
            "initial_access_cmd_count": float(init_cnt),
            "privesc_cmd_count": float(privesc_cnt),
            "tool_transfer_cmd_count": float(transfer_cnt),
            "malware_deploy_cmd_count": float(malware_cnt),
            "persistence_cmd_count": float(persist_cnt),
            "resource_hijack_cmd_count": float(hijack_cnt),
            "exfiltration_cmd_count": float(exfil_cnt),
            "evasion_cmd_count": float(evasion_cnt),
            "malicious_indicator_count": float(malicious_cnt),
            "pipe_or_chain_count": float(pipe_cnt),
            "url_count": float(url_cnt),
            "benign_cmd_count": float(benign_cnt),
        }

    def extract_session_features(self, session: ParsedSession, *, total_events: Optional[int] = None) -> Dict[str, Any]:
        """Extracts features plus session identifiers from a `ParsedSession`."""
        features = self.extract_from_commands(
            commands=session.commands,
            duration_seconds=session.duration_seconds,
            failed_logins=session.failed_logins,
            success_logins=session.success_logins,
            unique_usernames=len(session.usernames_tried),
            total_events=len(session.events) if total_events is None else total_events,
        )
        return {
            "session_id": session.session_id,
            "src_ip": session.src_ip,
            "start_time": session.start_time,
            "end_time": session.end_time,
            **features,
        }

    def sessions_to_dataframe(self, sessions: Sequence[ParsedSession]) -> pd.DataFrame:
        """Converts multiple `ParsedSession` records into a structured DataFrame."""
        if not sessions:
            return pd.DataFrame(columns=["session_id", "src_ip", "start_time", "end_time", *FEATURE_COLUMNS])
        rows = [self.extract_session_features(s) for s in sessions]
        return pd.DataFrame(rows)

    @staticmethod
    def to_feature_vector(feature_dict: Dict[str, Any]) -> List[float]:
        """Orders a feature mapping into the canonical `FEATURE_COLUMNS` vector."""
        return [float(feature_dict.get(col, 0.0)) for col in FEATURE_COLUMNS]
