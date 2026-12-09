"""
Q-Cowrie: MDP Simulation & Q-Learning Engine

Implements the offline Markov Decision Process (MDP) simulator to resolve
the honeypot cold-start problem, Bellman optimality equation updates,
reward calculations based on tactical severity, and online Q-table adaptation.
"""

import json
import os
import random
from typing import Dict, List, Tuple, Any, Optional
import numpy as np

from q_cowrie.constants import (
    AttackState,
    AttackAction,
    ResponseMode,
    NUM_STATES,
    NUM_ACTIONS,
    REWARD_HIGH,
    REWARD_MEDIUM,
    REWARD_LOW,
    REWARD_ZERO,
    STATE_METADATA,
    ACTION_METADATA,
)


class CowrieMDPEnvironment:
    """
    Simulated attacker-honeypot Markov Decision Process environment
    driven by the empirical transition probability matrix P(s' | s, a).
    """

    def __init__(self, transition_matrix: np.ndarray, seed: Optional[int] = 42):
        if seed is not None:
            np.random.seed(seed)
            random.seed(seed)
        self.transition_matrix = transition_matrix  # Shape: (8, 6, 8)
        self.current_state = int(AttackState.S0_RECONNAISSANCE)

    def reset(self) -> int:
        """Resets the environment to the initial reconnaissance state (S0)."""
        self.current_state = int(AttackState.S0_RECONNAISSANCE)
        return self.current_state

    def calculate_reward(self, state: int, action: int, next_state: int) -> float:
        """
        Tactical severity reward function R(s, a, s') based on Table 3 of the paper:
        - High (+5): Detection of downloads/execution of malicious payloads (A4, A6)
        - Medium (+2): System reconnaissance activities (A1)
        - Low (+1): File or permission modifications (A3, A5)
        - 0: Otherwise
        """
        act = AttackAction(action)
        if act in (AttackAction.A4_EXECUTE_REMOTE_SCRIPTS, AttackAction.A6_RESOURCE_MANIPULATION):
            return REWARD_HIGH
        elif act == AttackAction.A1_SYSTEM_RECON:
            return REWARD_MEDIUM
        elif act in (AttackAction.A3_MODIFY_SYSTEM_FILES, AttackAction.A5_DISABLE_SECURITY):
            return REWARD_LOW
        elif act == AttackAction.A2_SSH_CONFIG:
            return REWARD_LOW
        return REWARD_ZERO

    def step(self, action: int) -> Tuple[int, float, bool, Dict[str, Any]]:
        """
        Simulates one state transition in the MDP given action a.
        Returns: (next_state, reward, done, info)
        """
        state = self.current_state
        probabilities = self.transition_matrix[state, action, :]
        
        # Ensure valid probability distribution
        prob_sum = np.sum(probabilities)
        if prob_sum > 0:
            probs = probabilities / prob_sum
        else:
            probs = np.ones(NUM_STATES) / NUM_STATES

        next_state = int(np.random.choice(NUM_STATES, p=probs))
        reward = self.calculate_reward(state, action, next_state)
        self.current_state = next_state

        # Terminal condition: Reaching persistence (S7) or long attack chain
        done = (next_state == int(AttackState.S7_PERSISTENCE))
        info = {
            "state_from": state,
            "action_taken": action,
            "state_to": next_state,
            "reward": reward,
        }
        return next_state, reward, done, info


class QLearningEngine:
    """
    Q-Learning Agent capable of offline pre-training on empirical MDP simulations
    and online real-time adaptation during live Cowrie honeypot operation.
    """

    def __init__(
        self,
        alpha: float = 0.1,         # Learning rate (0.1 offline, 0.01 online)
        gamma: float = 0.9,         # Discount factor
        epsilon: float = 0.1,       # Exploration probability
        num_states: int = NUM_STATES,
        num_actions: int = NUM_ACTIONS,
    ):
        self.alpha = alpha
        self.gamma = gamma
        self.epsilon = epsilon
        self.num_states = num_states
        self.num_actions = num_actions

        # Initialize Q-table to zeros (Shape: [8, 6])
        self.q_table = np.zeros((self.num_states, self.num_actions), dtype=np.float64)

        # Training history metrics
        self.training_rewards: List[float] = []
        self.cumulative_reward_history: List[float] = []

    def select_action(self, state: int, explore: bool = True) -> int:
        """
        Epsilon-greedy action selection.
        If explore is False, always picks the greedy optimal action: argmax_a Q(s, a).
        """
        if explore and random.random() < self.epsilon:
            return random.randint(0, self.num_actions - 1)
        
        # Greedy selection with tie-breaking
        q_values = self.q_table[state, :]
        max_val = np.max(q_values)
        best_actions = np.where(q_values == max_val)[0]
        return int(np.random.choice(best_actions))

    def update(self, state: int, action: int, reward: float, next_state: int) -> float:
        """
        Performs standard Bellman temporal difference update:
        Q(s, a) = Q(s, a) + alpha * [ r + gamma * max_a' Q(s', a') - Q(s, a) ]
        """
        current_q = self.q_table[state, action]
        max_future_q = np.max(self.q_table[next_state, :])
        td_target = reward + self.gamma * max_future_q
        td_error = td_target - current_q
        new_q = current_q + self.alpha * td_error
        self.q_table[state, action] = new_q
        return new_q

    def train_offline(
        self,
        env: CowrieMDPEnvironment,
        episodes: int = 1000,
        max_steps: int = 100
    ) -> Dict[str, Any]:
        """
        Runs offline simulation on the MDP environment to pre-train the Q-table,
        solving the honeypot cold-start problem.
        """
        self.training_rewards = []
        cumulative_total = 0.0

        for episode in range(episodes):
            state = env.reset()
            episode_reward = 0.0

            for step in range(max_steps):
                action = self.select_action(state, explore=True)
                next_state, reward, done, _ = env.step(action)
                self.update(state, action, reward, next_state)

                episode_reward += reward
                state = next_state
                if done:
                    break

            cumulative_total += episode_reward
            self.training_rewards.append(episode_reward)
            self.cumulative_reward_history.append(cumulative_total)

        avg_reward = np.mean(self.training_rewards)
        std_reward = np.std(self.training_rewards)
        total_cumulative = np.sum(self.training_rewards)

        return {
            "episodes": episodes,
            "max_steps": max_steps,
            "total_cumulative_reward": float(total_cumulative),
            "average_reward_per_episode": float(avg_reward),
            "reward_std_dev": float(std_reward),
            "final_episode_rewards": self.training_rewards[-10:],
        }

    def get_optimal_policy(self) -> Dict[int, int]:
        """Returns the deterministic greedy policy pi*(s) = argmax_a Q(s, a)."""
        policy = {}
        for s in range(self.num_states):
            policy[s] = int(np.argmax(self.q_table[s, :]))
        return policy

    def save_q_table(self, filepath: str) -> None:
        """Saves Q-table and metadata to JSON file."""
        os.makedirs(os.path.dirname(filepath), exist_ok=True)
        data = {
            "alpha": self.alpha,
            "gamma": self.gamma,
            "epsilon": self.epsilon,
            "num_states": self.num_states,
            "num_actions": self.num_actions,
            "q_table": self.q_table.tolist(),
            "state_labels": [s.name for s in AttackState],
            "action_labels": [a.name for a in AttackAction],
            "optimal_policy": {s.name: AttackAction(self.get_optimal_policy()[s.value]).name for s in AttackState},
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)

    def load_q_table(self, filepath: str) -> None:
        """Loads Q-table from a JSON file."""
        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)
        self.alpha = data.get("alpha", self.alpha)
        self.gamma = data.get("gamma", self.gamma)
        self.epsilon = data.get("epsilon", self.epsilon)
        self.q_table = np.array(data["q_table"], dtype=np.float64)
