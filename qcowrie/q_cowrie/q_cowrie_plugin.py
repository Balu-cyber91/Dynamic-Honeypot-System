"""
Q-Cowrie: Cowrie Honeypot Command Interceptor & Plugin

Provides seamless integration with Cowrie's command execution framework
(cowrie.shell.commands), real-time adversary state tracking across sessions,
Q-table policy querying, dynamic response generation, and online reinforcement learning.
"""

import time
import os
import json
import logging
from typing import Dict, List, Any, Optional, Tuple
import numpy as np

from q_cowrie.constants import (
    AttackState,
    AttackAction,
    ResponseMode,
    STATE_METADATA,
    ACTION_METADATA,
)
from q_cowrie.log_parser import CowrieLogParser
from q_cowrie.q_engine import QLearningEngine, CowrieMDPEnvironment
from q_cowrie.response_handler import DeceptionResponseHandler

logger = logging.getLogger("q_cowrie.plugin")


class AttackerSessionTracker:
    """Tracks state and command history for an active attacker session."""

    def __init__(self, session_id: str, src_ip: str):
        self.session_id = session_id
        self.src_ip = src_ip
        self.current_state = AttackState.S0_RECONNAISSANCE
        self.start_time = time.time()
        self.command_history: List[Dict[str, Any]] = []
        self.total_reward = 0.0

    def record_step(
        self,
        command: str,
        action: AttackAction,
        new_state: AttackState,
        response_mode: ResponseMode,
        reward: float
    ) -> None:
        """Records a completed transition step."""
        self.command_history.append({
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "command": command,
            "state_before": self.current_state.name,
            "action": action.name,
            "state_after": new_state.name,
            "response_mode": response_mode.name,
            "reward": reward,
        })
        self.current_state = new_state
        self.total_reward += reward


class QCowrieInterceptor:
    """
    Central Cowrie Hook and Interceptor engine.
    Intercepts shell commands, assesses attacker intent, queries Q-Learning policy,
    executes deceptive response, and performs online learning updates.
    """

    def __init__(
        self,
        q_table_path: Optional[str] = None,
        transition_matrix_path: Optional[str] = None,
        malicious_domains_path: Optional[str] = None,
        online_learning: bool = True,
        online_alpha: float = 0.01,
        enable_real_delays: bool = False
    ):
        self.parser = CowrieLogParser(malicious_domains_file=malicious_domains_path)
        self.response_handler = DeceptionResponseHandler(enable_real_delays=enable_real_delays)
        self.q_engine = QLearningEngine(alpha=online_alpha, gamma=0.95, epsilon=0.1)
        self.online_learning = online_learning

        # Load pre-trained models if provided
        if q_table_path and os.path.exists(q_table_path):
            self.q_engine.load_q_table(q_table_path)
            logger.info(f"Loaded pre-trained Q-table from {q_table_path}")
        else:
            logger.warning("No pre-trained Q-table loaded; running cold-start initialized.")

        # Active attacker sessions (session_id -> AttackerSessionTracker)
        self.sessions: Dict[str, AttackerSessionTracker] = {}

    def get_or_create_session(self, session_id: str, src_ip: str = "0.0.0.0") -> AttackerSessionTracker:
        """Retrieves or registers an active session tracker."""
        if session_id not in self.sessions:
            self.sessions[session_id] = AttackerSessionTracker(session_id, src_ip)
        return self.sessions[session_id]

    def intercept_command(
        self,
        session_id: str,
        command_line: str,
        src_ip: str = "0.0.0.0"
    ) -> Tuple[ResponseMode, str, Dict[str, Any]]:
        """
        Main interception hook called when an attacker inputs a shell command in Cowrie.

        Flow:
        1. Classify command into MITRE ATT&CK State (S_t) and Action (A_t)
        2. Detect known malicious payloads / mining domains
        3. Query Q-Table / learned policy to select deceptive response mode
        4. Generate deceptive stdout feedback (ALLOW, BLOCK, DELAY, INSULT)
        5. Compute transition reward & update Q-Table online (RL Feedback loop)
        """
        session = self.get_or_create_session(session_id, src_ip)
        current_state = session.current_state

        # Classify command
        next_state, action = self.parser.classify_command(command_line)
        is_malicious = self.parser.is_malicious_url_or_payload(command_line)

        # Select response mode via deception engine
        mode, stdout, meta = self.response_handler.respond(
            command=command_line,
            state=current_state,
            action=action,
            is_malicious=is_malicious
        )

        # Calculate reward for this transition
        # Using environment severity logic
        dummy_env = CowrieMDPEnvironment(np.zeros((8, 6, 8)))
        reward = dummy_env.calculate_reward(int(current_state), int(action), int(next_state))

        # Online Q-learning update (if enabled)
        if self.online_learning:
            new_q = self.q_engine.update(
                state=int(current_state),
                action=int(action),
                reward=reward,
                next_state=int(next_state)
            )
            meta["updated_q_value"] = new_q

        # Record step in session history
        session.record_step(
            command=command_line,
            action=action,
            new_state=next_state,
            response_mode=mode,
            reward=reward
        )

        meta["session_id"] = session_id
        meta["src_ip"] = src_ip
        meta["reward"] = reward
        meta["current_session_reward"] = session.total_reward
        meta["state"] = next_state.name
        meta["state_before"] = current_state.name
        meta["technique_id"] = STATE_METADATA[next_state]["technique_id"]
        meta["technique_name"] = STATE_METADATA[next_state]["technique_name"]

        return mode, stdout, meta

    def end_session(self, session_id: str) -> Optional[Dict[str, Any]]:
        """Cleans up and summarizes a closed attacker session."""
        session = self.sessions.pop(session_id, None)
        if not session:
            return None
        return {
            "session_id": session.session_id,
            "src_ip": session.src_ip,
            "duration_seconds": time.time() - session.start_time,
            "total_commands": len(session.command_history),
            "final_state": session.current_state.name,
            "total_reward": session.total_reward,
            "history": session.command_history,
        }
