"""
Q-Learning Decision Engine

Reuses Q-Cowrie's original `QLearningEngine` and `CowrieMDPEnvironment`
without duplicating the Q-learning engine. Connects ML attack classifications,
validated Q-Cowrie states, Q-table policy selection, online Bellman updates,
and deception strategy selection.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

import numpy as np

from adaptive_engine.state_mapper import MappedQCowrieState, StateMapper
from ml_engine.predict_attack import AttackPrediction
from q_cowrie.constants import ACTION_METADATA, AttackAction, AttackState, ResponseMode
from q_cowrie.q_engine import CowrieMDPEnvironment, QLearningEngine
from q_cowrie.response_handler import DeceptionResponseHandler

logger = logging.getLogger(__name__)


@dataclass
class AdaptiveDecision:
    """Complete decision record produced by the ML + Q-Learning integration layer."""

    session_id: str
    previous_state: AttackState
    next_state: AttackState
    observed_action: AttackAction
    q_selected_action: AttackAction
    q_value_before: float
    q_value_after: float
    reward: float
    response_mode: ResponseMode
    deception_strategy: str
    technique_id: str
    mapping_reason: str
    q_row_values: List[float]


# Maps (ML Category, ResponseMode) -> concrete adaptive deception strategy key
STRATEGY_MATRIX: Dict[str, str] = {
    "Reconnaissance": "expose_decoy_hardware_and_dirs",
    "Brute Force": "throttle_and_stage_honeytokens",
    "Initial Access": "stage_credible_home_and_ssh_decoys",
    "Privilege Escalation": "plant_decoy_sudo_and_shadow_traps",
    "Tool Transfer": "intercept_payload_and_sinkhole_dns",
    "Malware Deployment": "quarantine_exec_and_taunt_or_delay",
    "Persistence": "preserve_fake_cron_and_key_decoys",
    "Resource Hijacking": "throttle_cpu_profile_and_block_pool",
    "Data Exfiltration": "plant_watermarked_decoy_secrets",
    "Benign or Unknown Activity": "standard_debian_emulation",
}


class AdaptiveDecisionEngine:
    """
    Integrates Random Forest attack predictions with Q-Cowrie's `QLearningEngine`
    to select adaptive deception strategies and maintain online Q-learning.
    """

    def __init__(
        self,
        q_table_path: Optional[str | Path] = "qcowrie/models/q_table.json",
        malicious_domains_path: Optional[str | Path] = "qcowrie/data/malicious_domains.txt",
        online_learning: bool = True,
        online_alpha: float = 0.01,
        gamma: float = 0.95,
        epsilon: float = 0.10,
        enable_real_delays: bool = False,
        persist_q_updates: bool = False,
    ) -> None:
        self.q_table_path = Path(q_table_path) if q_table_path else None
        self.online_learning = online_learning
        self.persist_q_updates = persist_q_updates

        # Reuse Q-Cowrie's original QLearningEngine
        self.q_engine = QLearningEngine(alpha=online_alpha, gamma=gamma, epsilon=epsilon)
        if self.q_table_path and self.q_table_path.exists():
            self.q_engine.load_q_table(str(self.q_table_path))
            # Preserve configured online hyperparameters after loading offline weights
            self.q_engine.alpha = online_alpha
            self.q_engine.gamma = gamma
            self.q_engine.epsilon = epsilon
            logger.info("Loaded Q-Cowrie Q-table from %s", self.q_table_path)
        else:
            logger.warning("Q-table not found at %s; starting with zero-initialized Q-table.", self.q_table_path)

        # Single CowrieMDPEnvironment instance (seed=None avoids resetting global PRNGs)
        self._reward_env = CowrieMDPEnvironment(np.zeros((8, 6, 8)), seed=None)
        self.state_mapper = StateMapper(
            malicious_domains_file=str(malicious_domains_path) if malicious_domains_path else None
        )
        self.response_handler = DeceptionResponseHandler(enable_real_delays=enable_real_delays)

        # Track last known Q-Cowrie state per session
        self._session_states: Dict[str, AttackState] = {}

    def release_session(self, session_id: str) -> None:
        self._session_states.pop(session_id, None)

    def get_session_state(self, session_id: str) -> AttackState:
        """Returns the current Q-Cowrie state for `session_id` (defaults to S0)."""
        return self._session_states.get(session_id, AttackState.S0_RECONNAISSANCE)

    def _select_response_mode(
        self,
        prediction: AttackPrediction,
        mapped: MappedQCowrieState,
        q_selected_action: AttackAction,
        command: Optional[str],
    ) -> ResponseMode:
        """
        Combines ML risk/category, Q-table policy action, and threat intelligence
        to select one of Q-Cowrie's 4 `ResponseMode` values (ALLOW, BLOCK, DELAY, INSULT).
        """
        is_malicious = bool(command and self.state_mapper.is_malicious_command(command))
        cat = prediction.predicted_category

        if is_malicious or cat in ("Tool Transfer", "Resource Hijacking", "Data Exfiltration"):
            # Block dangerous egress/mining pools, or delay if Q-policy expects recon/transfer probe
            if q_selected_action in (AttackAction.A4_EXECUTE_REMOTE_SCRIPTS, AttackAction.A6_RESOURCE_MANIPULATION):
                return ResponseMode.BLOCK
            return ResponseMode.DELAY

        if cat == "Malware Deployment":
            if command and any(k in command.lower() for k in ("chmod", "rm ", "chattr")):
                return ResponseMode.INSULT
            return ResponseMode.BLOCK if is_malicious else ResponseMode.DELAY

        if cat in ("Privilege Escalation", "Persistence") and command:
            if any(k in command.lower() for k in ("chattr", "rm ", "chmod")):
                return ResponseMode.INSULT
            return ResponseMode.ALLOW

        if cat == "Brute Force":
            return ResponseMode.DELAY

        if cat == "Reconnaissance":
            # Allow early recon to keep attackers engaged; delay if Q-policy flags high-threat trajectory
            if q_selected_action == AttackAction.A6_RESOURCE_MANIPULATION and prediction.confidence >= 0.7:
                return ResponseMode.DELAY
            return ResponseMode.ALLOW

        return ResponseMode.ALLOW

    def decide(
        self,
        session_id: str,
        prediction: AttackPrediction,
        command: Optional[str] = None,
        explore: bool = False,
    ) -> AdaptiveDecision:
        """
        Maps an ML prediction to Q-Cowrie state, queries `QLearningEngine`,
        records Bellman TD update and reward, and returns an `AdaptiveDecision`.
        """
        prev_state = self.get_session_state(session_id)
        mapped = self.state_mapper.map_prediction(
            ml_category=prediction.predicted_category,
            command=command,
            confidence=prediction.confidence,
        )
        next_state = mapped.state
        observed_action = mapped.action

        # Query existing Q-table policy using validated integer state
        q_act_idx = self.q_engine.select_action(int(prev_state), explore=explore)
        q_selected_action = AttackAction(q_act_idx)

        # Compute reward using Q-Cowrie's reward schema
        reward = float(
            self._reward_env.calculate_reward(
                int(prev_state),
                int(observed_action),
                int(next_state),
            )
        )

        q_before = float(self.q_engine.q_table[int(prev_state), int(observed_action)])
        if self.online_learning:
            q_after = float(
                self.q_engine.update(
                    state=int(prev_state),
                    action=int(observed_action),
                    reward=reward,
                    next_state=int(next_state),
                )
            )
            if self.persist_q_updates and self.q_table_path:
                # Dashboard readers must see a complete policy, even during an update.
                pending = self.q_table_path.with_suffix(self.q_table_path.suffix + '.tmp')
                self.q_engine.save_q_table(str(pending))
                pending.replace(self.q_table_path)
        else:
            q_after = q_before

        self._session_states[session_id] = next_state

        response_mode = self._select_response_mode(
            prediction=prediction,
            mapped=mapped,
            q_selected_action=q_selected_action,
            command=command,
        )
        # Align deception strategy with escalated Q-Cowrie state when active command escalates beyond Recon
        effective_category = mapped.ml_category
        if next_state == AttackState.S5_RESOURCE_HIJACKING:
            effective_category = "Resource Hijacking"
        elif next_state == AttackState.S6_COMMAND_AND_CONTROL:
            effective_category = "Tool Transfer"
        elif next_state == AttackState.S7_PERSISTENCE:
            effective_category = "Persistence"

        strategy = STRATEGY_MATRIX.get(effective_category, "standard_debian_emulation")

        return AdaptiveDecision(
            session_id=session_id,
            previous_state=prev_state,
            next_state=next_state,
            observed_action=observed_action,
            q_selected_action=q_selected_action,
            q_value_before=round(q_before, 4),
            q_value_after=round(q_after, 4),
            reward=reward,
            response_mode=response_mode,
            deception_strategy=strategy,
            technique_id=mapped.technique_id,
            mapping_reason=mapped.mapping_reason,
            q_row_values=[round(float(v), 4) for v in self.q_engine.q_table[int(prev_state), :]],
        )

    def get_q_table_snapshot(self) -> Dict[str, Any]:
        """Returns Q-table matrix and optimal policy formatted for analytics/UI."""
        policy = self.q_engine.get_optimal_policy()
        return {
            "states": [s.name for s in AttackState],
            "actions": [a.name for a in AttackAction],
            "q_table": self.q_engine.q_table.tolist(),
            "optimal_policy": {
                AttackState(s).name: AttackAction(a).name for s, a in policy.items()
            },
            "action_descriptions": {a.name: ACTION_METADATA[a]["name"] for a in AttackAction},
        }
