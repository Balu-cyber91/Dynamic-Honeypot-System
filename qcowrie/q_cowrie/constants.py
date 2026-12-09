"""
Q-Cowrie: Constants and MITRE ATT&CK Mappings

Defines the 8 Discrete Attack States (S0-S7), 6 Tactical Actions (A1-A6),
Deception Response Modes, MITRE ATT&CK Framework metadata, Reward schema,
and custom Insult response mappings based on the Q-Cowrie research paper.
"""

from enum import Enum, IntEnum
from typing import Dict, List, Any


class AttackState(IntEnum):
    """
    8 Attack States representing the adversary lifecycle in cryptomining/botnet attacks.
    Mapped directly to MITRE ATT&CK Tactics (Table 1 in paper).
    """
    S0_RECONNAISSANCE = 0      # Initial Reconnaissance (T1082: System Information Discovery)
    S1_INITIAL_COMPROMISE = 1  # Initial Compromise (T1133: External Remote Services)
    S2_ESTABLISH_FOOTHOLD = 2  # Establish Foothold (T1546: Event-Triggered Execution)
    S3_PRIVILEGE_ESCALATION = 3# Privilege Escalation (T1059: Command and Scripting Interpreter)
    S4_DEFENCE_EVASION = 4     # Defence Evasion (T1562: Impair Defenses)
    S5_RESOURCE_HIJACKING = 5  # Resource Hijacking (T1496: Resource Hijacking)
    S6_COMMAND_AND_CONTROL = 6 # Command and Control (T1105: Ingress Tool Transfer)
    S7_PERSISTENCE = 7         # Persistence (T1098: Account Manipulation)


class AttackAction(IntEnum):
    """
    6 Tactical Actions executed by adversaries (Table 2 in paper).
    """
    A1_SYSTEM_RECON = 0        # A1: System Reconnaissance (uname, cpuinfo, lscpu, ps)
    A2_SSH_CONFIG = 1          # A2: SSH Configuration (.ssh/authorized_keys, sshd_config)
    A3_MODIFY_SYSTEM_FILES = 2 # A3: Modify System Files (/etc/shadow, /etc/passwd, crontabs)
    A4_EXECUTE_REMOTE_SCRIPTS = 3 # A4: Execute Remote Scripts (curl|sh, wget, python scripts)
    A5_DISABLE_SECURITY = 4    # A5: Disable Security Measures (chattr -ia, ufw, iptables)
    A6_RESOURCE_MANIPULATION = 5  # A6: Resource Manipulation (xmrig, minerd, miner execution)


class ResponseMode(IntEnum):
    """
    4 Deception Response Modes implemented by Q-Cowrie (Section 4.3 & 7.1.4).
    """
    ALLOW = 0   # Realistic successful output (e.g., HTTP 200 OK, valid command stdout)
    BLOCK = 1   # Deceptive failure feedback (e.g., DNS error, unable to resolve host)
    DELAY = 2   # Simulated system/network latency (3-5s randomized delay)
    INSULT = 3  # Targeted psychological taunt / honeypot engagement probe


# MITRE ATT&CK Technique Metadata Mapping (Table 4 in paper)
STATE_METADATA: Dict[AttackState, Dict[str, str]] = {
    AttackState.S0_RECONNAISSANCE: {
        "name": "Initial Reconnaissance",
        "technique_id": "T1082",
        "technique_name": "System Information Discovery",
        "tactic": "Discovery",
        "description": "Gathers host and environment information (OS type, CPU details, active services)."
    },
    AttackState.S1_INITIAL_COMPROMISE: {
        "name": "Initial Compromise",
        "technique_id": "T1133",
        "technique_name": "External Remote Services",
        "tactic": "Initial Access",
        "description": "Gains access by exploiting remote services or weak SSH configurations."
    },
    AttackState.S2_ESTABLISH_FOOTHOLD: {
        "name": "Establish Foothold",
        "technique_id": "T1546",
        "technique_name": "Event-Triggered Execution",
        "tactic": "Execution",
        "description": "Maintains presence on host by modifying startup scripts or temporary files."
    },
    AttackState.S3_PRIVILEGE_ESCALATION: {
        "name": "Privilege Escalation",
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
        "tactic": "Privilege Escalation",
        "description": "Escalates privileges using shell commands or interpreters to gain admin control."
    },
    AttackState.S4_DEFENCE_EVASION: {
        "name": "Defence Evasion",
        "technique_id": "T1562",
        "technique_name": "Impair Defenses",
        "tactic": "Defense Evasion",
        "description": "Attempts to disable security mechanisms, file attributes, or system logs."
    },
    AttackState.S5_RESOURCE_HIJACKING: {
        "name": "Resource Hijacking",
        "technique_id": "T1496",
        "technique_name": "Resource Hijacking",
        "tactic": "Impact",
        "description": "Misuses system resources (CPU/GPU) to perform cryptomining or botnet tasks."
    },
    AttackState.S6_COMMAND_AND_CONTROL: {
        "name": "Command and Control",
        "technique_id": "T1105",
        "technique_name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Downloads and executes external scripts to establish remote control or miner drops."
    },
    AttackState.S7_PERSISTENCE: {
        "name": "Persistence",
        "technique_id": "T1098",
        "technique_name": "Account Manipulation",
        "tactic": "Persistence",
        "description": "Ensures continued access via account manipulation or startup files."
    },
}

ACTION_METADATA: Dict[AttackAction, Dict[str, str]] = {
    AttackAction.A1_SYSTEM_RECON: {
        "name": "System Reconnaissance",
        "description": "Commands to gather OS, CPU, memory, process, or network details."
    },
    AttackAction.A2_SSH_CONFIG: {
        "name": "SSH Configuration",
        "description": "Commands modifying SSH configs, keys, or lateral connection attempts."
    },
    AttackAction.A3_MODIFY_SYSTEM_FILES: {
        "name": "Modify System Files",
        "description": "Access or modification of sensitive system files for privesc or persistence."
    },
    AttackAction.A4_EXECUTE_REMOTE_SCRIPTS: {
        "name": "Execute Remote Scripts",
        "description": "Downloading and executing remote scripts (curl, wget, sh payloads)."
    },
    AttackAction.A5_DISABLE_SECURITY: {
        "name": "Disable Security Measures",
        "description": "Commands that change file protections (chattr -ia) or disable firewalls/logs."
    },
    AttackAction.A6_RESOURCE_MANIPULATION: {
        "name": "Resource Manipulation",
        "description": "Initiating or managing cryptominers or high-intensity CPU/GPU tasks."
    },
}

# Tactical Severity Rewards (Table 3 in paper)
REWARD_HIGH = 5.0     # Malicious payload download/execution or mining
REWARD_MEDIUM = 2.0   # Environment and system reconnaissance
REWARD_LOW = 1.0      # File or permission modification
REWARD_ZERO = 0.0     # Otherwise / Neutral

# Target Insult Messages (Section 5.2 / Section 7.1.5 / Figure 11)
INSULT_RESPONSES: Dict[str, str] = {
    "chmod": "Changing permissions won't change your chances",
    "chattr": "Trying to modify files? Too bad it's not allowed",
    "rm": "Delete away; it's not like you'll succeed",
    "top": "Monitoring processes? Here's one: 'YOU' failed",
    "ps": "Monitoring processes? Here's one: 'YOU' failed",
    "free": "System resources? Better save some dignity instead",
    "lscpu": "System resources? Better save some dignity instead",
    "default": "Nice try, but that's not going to work"
}

# Number of states, actions, and response modes
NUM_STATES = len(AttackState)
NUM_ACTIONS = len(AttackAction)
NUM_RESPONSE_MODES = len(ResponseMode)
