"""
Q-Cowrie: Log Parser and Preprocessing Module

Parses Cowrie JSON honeypot logs, extracts structured session sequences,
maps commands to MITRE ATT&CK States (S0-S7) and Tactical Actions (A1-A6),
and computes the empirical State Transition Probability Matrix P(s' | s, a)
according to Algorithms 1 & 2 in the Q-Cowrie research paper.
"""

import json
import re
import os
from typing import Dict, List, Tuple, Any, Optional
import numpy as np

from q_cowrie.constants import (
    AttackState,
    AttackAction,
    NUM_STATES,
    NUM_ACTIONS,
    STATE_METADATA,
    ACTION_METADATA,
)


class CowrieLogParser:
    """
    Parses and transforms Cowrie logs into structured attack trajectories
    and computes the empirical Markov Decision Process transition matrix.
    """

    def __init__(self, malicious_domains_file: Optional[str] = None):
        self.malicious_indicators = set()
        if malicious_domains_file and os.path.exists(malicious_domains_file):
            self.load_malicious_indicators(malicious_domains_file)
        else:
            # Default threat indicators
            self.malicious_indicators = {
                "miner", "xmrig", "minerd", "darknet", "pastebin",
                "pool.minexmr.com", "nanopool", "coinhive", "botnet", "bot.arm"
            }

        # Regex rules for action classification (A1-A6)
        self.recon_patterns = [
            r"\b(uname|lscpu|lsb_release|hostname|uptime|whoami|id|groups)\b",
            r"\b(cat|grep)\s+(/proc/cpuinfo|/proc/meminfo|/proc/version|/etc/issue|/etc/\*release)",
            r"\b(ifconfig|ip\s+a|ip\s+addr|netstat|ss|arp|route)\b",
            r"\b(ps|top|htop|pstree|free)\b",
            r"\b(ls|dir|find)\s+-(l|la|al|a)\b",
            r"\bcat\s+/proc/mounts\b",
        ]

        self.ssh_patterns = [
            r"(\.ssh/authorized_keys|\.ssh/id_rsa|sshd_config)",
            r"\b(ssh-keygen|ssh-keyscan|ssh\s+|scp\s+|sftp\s+)\b",
        ]

        self.modify_files_patterns = [
            r"(/etc/passwd|/etc/shadow|/etc/group|/etc/sudoers)",
            r"\b(useradd|usermod|userdel|groupadd|passwd)\b",
            r"(crontab|/var/spool/cron|/etc/cron\.)",
            r"\becho\s+.*>>\s*(/etc/|/var/spool/cron)",
            r"\b(chown|chgrp)\b",
            r"\b(sed|awk)\s+-i\b",
        ]

        self.remote_scripts_patterns = [
            r"\b(curl|wget|fetch|tftp|ftp)\b",
            r"\b(python|python3|perl|ruby|php)\s+-c\s+.*http",
            r"\b(sh|bash)\s+<(curl|wget)",
            r"\|\s*(sh|bash)\b",
        ]

        self.disable_security_patterns = [
            r"\bchattr\s+-[a-zA-Z]+\b",
            r"\b(ufw|iptables|firewalld|selinux)\b",
            r"\b(history\s+-c|rm\s+.*bash_history)\b",
            r"\brm\s+-[rf]{1,2}\s+(/var/log|/var/tmp|/tmp/\*)",
            r"\bkillall\s+-9\s+(auditd|rsyslogd|syslogd|journald)",
            r"\b(setenforce\s+0)\b",
        ]

        self.resource_manipulation_patterns = [
            r"(xmrig|minerd|cpuminer|cryptonight|stratum\+tcp|monero|minexmr|nanopool)",
            r"(nice\s+-n\s+-?20|nohup\s+\./|taskset).*miner",
            r"(\./bot\.|/tmp/bot|botnet)",
            r"killall\s+-9\s+.*(minerd|xmrig|kworkerds)",
        ]

    def load_malicious_indicators(self, filepath: str) -> None:
        """Loads domain names, IPs, and keywords from a threat indicators file."""
        with open(filepath, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    self.malicious_indicators.add(line.lower())

    def is_malicious_url_or_payload(self, cmd: str) -> bool:
        """Checks if a command references known malicious domains, IPs, or miner names."""
        cmd_lower = cmd.lower()
        return any(indicator in cmd_lower for indicator in self.malicious_indicators)

    def classify_command(self, cmd: str) -> Tuple[AttackState, AttackAction]:
        """
        Maps a command string to a MITRE ATT&CK State (S0-S7) and Tactical Action (A1-A6).
        Follows the taxonomy and rules in Tables 1, 2, and 4 of the Q-Cowrie paper.
        """
        cmd_clean = cmd.strip()
        cmd_lower = cmd_clean.lower()

        # 1. Remote Scripts / C2 Ingress Tool Transfer (A4 -> S6)
        for pat in self.remote_scripts_patterns:
            if re.search(pat, cmd_lower):
                return AttackState.S6_COMMAND_AND_CONTROL, AttackAction.A4_EXECUTE_REMOTE_SCRIPTS

        # 2. Resource Manipulation (A6 -> S5)
        for pat in self.resource_manipulation_patterns:
            if re.search(pat, cmd_lower):
                return AttackState.S5_RESOURCE_HIJACKING, AttackAction.A6_RESOURCE_MANIPULATION

        # 3. Disable Security Measures (A5 -> S4)
        for pat in self.disable_security_patterns:
            if re.search(pat, cmd_lower):
                return AttackState.S4_DEFENCE_EVASION, AttackAction.A5_DISABLE_SECURITY

        # 4. SSH Configuration (A2 -> S1)
        for pat in self.ssh_patterns:
            if re.search(pat, cmd_lower):
                return AttackState.S1_INITIAL_COMPROMISE, AttackAction.A2_SSH_CONFIG

        # 5. Modify System Files / Persistence / Privilege Escalation (A3 -> S2, S3, S7)
        for pat in self.modify_files_patterns:
            if re.search(pat, cmd_lower):
                if "cron" in cmd_lower or "authorized_keys" in cmd_lower:
                    return AttackState.S7_PERSISTENCE, AttackAction.A3_MODIFY_SYSTEM_FILES
                elif "sudo" in cmd_lower or "shadow" in cmd_lower or "passwd" in cmd_lower:
                    return AttackState.S3_PRIVILEGE_ESCALATION, AttackAction.A3_MODIFY_SYSTEM_FILES
                else:
                    return AttackState.S2_ESTABLISH_FOOTHOLD, AttackAction.A3_MODIFY_SYSTEM_FILES

        # 6. System Reconnaissance (A1 -> S0)
        for pat in self.recon_patterns:
            if re.search(pat, cmd_lower):
                return AttackState.S0_RECONNAISSANCE, AttackAction.A1_SYSTEM_RECON

        # Fallback heuristic classification
        if "chmod" in cmd_lower:
            return AttackState.S2_ESTABLISH_FOOTHOLD, AttackAction.A3_MODIFY_SYSTEM_FILES
        elif "rm " in cmd_lower:
            return AttackState.S4_DEFENCE_EVASION, AttackAction.A5_DISABLE_SECURITY
        elif "sudo" in cmd_lower or "su " in cmd_lower:
            return AttackState.S3_PRIVILEGE_ESCALATION, AttackAction.A3_MODIFY_SYSTEM_FILES

        # Default state and action
        return AttackState.S0_RECONNAISSANCE, AttackAction.A1_SYSTEM_RECON

    def parse_log_file(self, filepath: str) -> List[Dict[str, Any]]:
        """
        Algorithm 1: Parses raw Cowrie JSON log entries and enriches them
        with MITRE ATT&CK State and Action labels.
        """
        records = []
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"Log file not found: {filepath}")

        with open(filepath, "r", encoding="utf-8") as f:
            for line_idx, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                try:
                    event = json.loads(line)
                except json.JSONDecodeError:
                    continue

                event_id = event.get("eventid", "")
                session_id = event.get("session", "unknown_session")
                src_ip = event.get("src_ip", "0.0.0.0")
                timestamp = event.get("timestamp", "")
                dst_port = event.get("dst_port", 22)

                # We focus on command inputs and login events
                if event_id in ("cowrie.command.input", "cowrie.command.failed"):
                    cmd = event.get("input", "")
                    if not cmd:
                        continue
                    state, action = self.classify_command(cmd)
                    records.append({
                        "timestamp": timestamp,
                        "session": session_id,
                        "src_ip": src_ip,
                        "dst_port": dst_port,
                        "eventid": event_id,
                        "command": cmd,
                        "state": int(state),
                        "action": int(action),
                        "state_name": STATE_METADATA[state]["name"],
                        "action_name": ACTION_METADATA[action]["name"],
                        "technique_id": STATE_METADATA[state]["technique_id"],
                    })
                elif event_id == "cowrie.login.success":
                    records.append({
                        "timestamp": timestamp,
                        "session": session_id,
                        "src_ip": src_ip,
                        "dst_port": dst_port,
                        "eventid": event_id,
                        "command": "LOGIN_SUCCESS",
                        "state": int(AttackState.S1_INITIAL_COMPROMISE),
                        "action": int(AttackAction.A2_SSH_CONFIG),
                        "state_name": STATE_METADATA[AttackState.S1_INITIAL_COMPROMISE]["name"],
                        "action_name": ACTION_METADATA[AttackAction.A2_SSH_CONFIG]["name"],
                        "technique_id": STATE_METADATA[AttackState.S1_INITIAL_COMPROMISE]["technique_id"],
                    })

        return records

    def group_sessions(self, records: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
        """Groups parsed log events chronologically by session ID."""
        sessions: Dict[str, List[Dict[str, Any]]] = {}
        for r in records:
            sess_id = r["session"]
            sessions.setdefault(sess_id, []).append(r)
        
        # Sort each session's events by timestamp
        for sess_id in sessions:
            sessions[sess_id].sort(key=lambda x: x.get("timestamp", ""))
        return sessions

    def compute_transition_probabilities(
        self,
        records: List[Dict[str, Any]],
        laplace_smoothing: float = 0.05
    ) -> np.ndarray:
        """
        Algorithm 2: Computes empirical state transition probability tensor P(s' | s, a).
        Shape: [NUM_STATES, NUM_ACTIONS, NUM_STATES]
        
        P(s' | s, a) = Count(s, a -> s') / Count(s, a)
        Applies Laplace/prior smoothing to ensure non-zero transition distributions.
        """
        # transition_counts[s, a, s_prime]
        counts = np.zeros((NUM_STATES, NUM_ACTIONS, NUM_STATES), dtype=np.float64)
        sessions = self.group_sessions(records)

        for sess_id, events in sessions.items():
            if len(events) < 2:
                # If only 1 command in session, assume transition to self or next state
                if len(events) == 1:
                    s = events[0]["state"]
                    a = events[0]["action"]
                    counts[s, a, s] += 1.0
                continue

            for i in range(len(events) - 1):
                s_from = events[i]["state"]
                a = events[i]["action"]
                s_to = events[i + 1]["state"]
                counts[s_from, a, s_to] += 1.0

        # Construct transition probability matrix with smoothing
        prob_matrix = np.zeros((NUM_STATES, NUM_ACTIONS, NUM_STATES), dtype=np.float64)

        # Baseline lifecycle prior transition structure (if state-action pair has 0 counts)
        default_next_states = {
            AttackState.S0_RECONNAISSANCE: AttackState.S1_INITIAL_COMPROMISE,
            AttackState.S1_INITIAL_COMPROMISE: AttackState.S2_ESTABLISH_FOOTHOLD,
            AttackState.S2_ESTABLISH_FOOTHOLD: AttackState.S3_PRIVILEGE_ESCALATION,
            AttackState.S3_PRIVILEGE_ESCALATION: AttackState.S4_DEFENCE_EVASION,
            AttackState.S4_DEFENCE_EVASION: AttackState.S5_RESOURCE_HIJACKING,
            AttackState.S5_RESOURCE_HIJACKING: AttackState.S6_COMMAND_AND_CONTROL,
            AttackState.S6_COMMAND_AND_CONTROL: AttackState.S7_PERSISTENCE,
            AttackState.S7_PERSISTENCE: AttackState.S7_PERSISTENCE,
        }

        for s in range(NUM_STATES):
            for a in range(NUM_ACTIONS):
                total_transitions = np.sum(counts[s, a, :])
                if total_transitions > 0:
                    # Normalized empirical counts with light smoothing
                    smoothed = counts[s, a, :] + laplace_smoothing
                    prob_matrix[s, a, :] = smoothed / np.sum(smoothed)
                else:
                    # Prior distribution: higher likelihood towards expected lifecycle progression
                    prob_vector = np.ones(NUM_STATES, dtype=np.float64) * laplace_smoothing
                    expected_next = default_next_states.get(AttackState(s), AttackState.S0_RECONNAISSANCE)
                    prob_vector[int(expected_next)] += 1.0
                    # Self-loop probability
                    prob_vector[s] += 0.5
                    prob_matrix[s, a, :] = prob_vector / np.sum(prob_vector)

        return prob_matrix

    def save_transition_matrix(self, matrix: np.ndarray, filepath: str) -> None:
        """Serializes transition matrix to JSON format."""
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        data = {
            "num_states": NUM_STATES,
            "num_actions": NUM_ACTIONS,
            "matrix": matrix.tolist(),
            "state_labels": [s.name for s in AttackState],
            "action_labels": [a.name for a in AttackAction],
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    def load_transition_matrix(self, filepath: str) -> np.ndarray:
        """Loads transition matrix from a JSON file."""
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        matrix = np.array(data["matrix"], dtype=np.float64)
        return matrix
