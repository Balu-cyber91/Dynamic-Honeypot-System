"""
State Mapper Module

Maps the 10 supervised ML attack categories (plus optional command-level
context) onto Q-Cowrie's discrete 8-state MDP space (`AttackState`: S0-S7)
and 6 tactical action classes (`AttackAction`: A1-A6). Never passes arbitrary
string labels directly into the Q-table.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional, Tuple

from q_cowrie.constants import AttackAction, AttackState, STATE_METADATA
from q_cowrie.log_parser import CowrieLogParser as QCowrieBaseParser


@dataclass(frozen=True)
class MappedQCowrieState:
    """Validated mapping from an ML prediction to Q-Cowrie enums."""

    ml_category: str
    state: AttackState
    action: AttackAction
    technique_id: str
    technique_name: str
    tactic: str
    mapping_reason: str


# Canonical mapping table between the 10 ML categories and Q-Cowrie's S0-S7 / A1-A6.
# Note: Q-Cowrie defines 8 states (S0-S7) and 6 actions (A1-A6). Categories such as
# Brute Force -> S1 (External Remote Services), Malware Deployment -> S2 (Establish Foothold),
# and Data Exfiltration -> S4 (Defence Evasion / staging & covert transfer) are explicitly mapped
# to the closest valid Q-Cowrie MDP state.
ML_TO_QCOWRIE_MAP: Dict[str, Tuple[AttackState, AttackAction, str]] = {
    "Reconnaissance": (
        AttackState.S0_RECONNAISSANCE,
        AttackAction.A1_SYSTEM_RECON,
        "Discovery probing maps directly to S0 (T1082) / A1.",
    ),
    "Brute Force": (
        AttackState.S1_INITIAL_COMPROMISE,
        AttackAction.A2_SSH_CONFIG,
        "Credential brute-forcing targets SSH access, mapped to S1 (T1133) / A2.",
    ),
    "Initial Access": (
        AttackState.S1_INITIAL_COMPROMISE,
        AttackAction.A2_SSH_CONFIG,
        "Post-login SSH/environment entry maps to S1 (T1133) / A2.",
    ),
    "Privilege Escalation": (
        AttackState.S3_PRIVILEGE_ESCALATION,
        AttackAction.A3_MODIFY_SYSTEM_FILES,
        "Sudo/shadow/SUID escalation maps directly to S3 (T1059) / A3.",
    ),
    "Tool Transfer": (
        AttackState.S6_COMMAND_AND_CONTROL,
        AttackAction.A4_EXECUTE_REMOTE_SCRIPTS,
        "Remote payload retrieval (curl/wget) maps directly to S6 (T1105) / A4.",
    ),
    "Malware Deployment": (
        AttackState.S2_ESTABLISH_FOOTHOLD,
        AttackAction.A4_EXECUTE_REMOTE_SCRIPTS,
        "Staging and executing dropped payloads maps to S2 (T1546) / A4.",
    ),
    "Persistence": (
        AttackState.S7_PERSISTENCE,
        AttackAction.A3_MODIFY_SYSTEM_FILES,
        "Cron/SSH key/account persistence maps directly to S7 (T1098) / A3.",
    ),
    "Resource Hijacking": (
        AttackState.S5_RESOURCE_HIJACKING,
        AttackAction.A6_RESOURCE_MANIPULATION,
        "Cryptomining/CPU hijacking maps directly to S5 (T1496) / A6.",
    ),
    "Data Exfiltration": (
        AttackState.S4_DEFENCE_EVASION,
        AttackAction.A5_DISABLE_SECURITY,
        "Covert staging/exfiltration maps to S4 (T1562) / A5 within Q-Cowrie's 8-state MDP.",
    ),
    "Benign or Unknown Activity": (
        AttackState.S0_RECONNAISSANCE,
        AttackAction.A1_SYSTEM_RECON,
        "Benign or low-confidence activity safely defaults to baseline S0 / A1.",
    ),
}


class StateMapper:
    """Translates ML attack predictions and commands into valid Q-Cowrie states/actions."""

    def __init__(self, malicious_domains_file: Optional[str] = None) -> None:
        self.qcowrie_parser = QCowrieBaseParser(malicious_domains_file=malicious_domains_file)

    def map_prediction(
        self,
        ml_category: str,
        command: Optional[str] = None,
        confidence: float = 1.0,
        confidence_threshold: float = 0.40,
    ) -> MappedQCowrieState:
        """
        Maps an ML attack category (with safe fallback on unknown/low-confidence labels)
        into a validated `AttackState` (0..7) and `AttackAction` (0..5).
        """
        normalized = ml_category if ml_category in ML_TO_QCOWRIE_MAP else "Benign or Unknown Activity"
        if confidence < confidence_threshold:
            normalized = "Benign or Unknown Activity"

        state, action, reason = ML_TO_QCOWRIE_MAP[normalized]

        # When session-level ML prediction is early/baseline (Benign/Recon/Initial Access),
        # escalate immediately if the active command exhibits higher-severity Q-Cowrie TTPs.
        if command and command.strip() and normalized in (
            "Benign or Unknown Activity",
            "Reconnaissance",
            "Initial Access",
        ):
            cmd_state, cmd_action = self.qcowrie_parser.classify_command(command)
            if cmd_action in (
                AttackAction.A4_EXECUTE_REMOTE_SCRIPTS,
                AttackAction.A5_DISABLE_SECURITY,
                AttackAction.A6_RESOURCE_MANIPULATION,
            ) or cmd_state in (
                AttackState.S5_RESOURCE_HIJACKING,
                AttackState.S6_COMMAND_AND_CONTROL,
                AttackState.S7_PERSISTENCE,
            ):
                state, action = cmd_state, cmd_action
                reason = f"Escalated from session ML category '{normalized}' via active command Q-Cowrie taxonomy ({state.name})."

        meta = STATE_METADATA[state]
        return MappedQCowrieState(
            ml_category=normalized,
            state=state,
            action=action,
            technique_id=meta["technique_id"],
            technique_name=meta["technique_name"],
            tactic=meta["tactic"],
            mapping_reason=reason,
        )

    def is_malicious_command(self, command: str) -> bool:
        """Delegates threat-intel matching to Q-Cowrie's `CowrieLogParser`."""
        return self.qcowrie_parser.is_malicious_url_or_payload(command)
