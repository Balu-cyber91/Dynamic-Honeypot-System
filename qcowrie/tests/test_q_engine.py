"""
Unit tests for Q-Cowrie MDP Simulation & Q-Learning Engine.
"""

import os
import numpy as np
import pytest

from q_cowrie.constants import (
    AttackState,
    AttackAction,
    NUM_STATES,
    NUM_ACTIONS,
    REWARD_HIGH,
    REWARD_MEDIUM,
    REWARD_LOW,
)
from q_cowrie.q_engine import CowrieMDPEnvironment, QLearningEngine


@pytest.fixture
def mock_env():
    # Uniform transition matrix
    matrix = np.ones((NUM_STATES, NUM_ACTIONS, NUM_STATES)) / NUM_STATES
    return CowrieMDPEnvironment(matrix, seed=42)


def test_reward_function(mock_env):
    # Malicious download / mining -> High (+5)
    r_high = mock_env.calculate_reward(0, int(AttackAction.A4_EXECUTE_REMOTE_SCRIPTS), 6)
    assert r_high == REWARD_HIGH

    r_miner = mock_env.calculate_reward(0, int(AttackAction.A6_RESOURCE_MANIPULATION), 5)
    assert r_miner == REWARD_HIGH

    # Reconnaissance -> Medium (+2)
    r_med = mock_env.calculate_reward(0, int(AttackAction.A1_SYSTEM_RECON), 0)
    assert r_med == REWARD_MEDIUM

    # File modification / security disable -> Low (+1)
    r_low = mock_env.calculate_reward(0, int(AttackAction.A3_MODIFY_SYSTEM_FILES), 2)
    assert r_low == REWARD_LOW


def test_q_table_update():
    engine = QLearningEngine(alpha=0.1, gamma=0.9, epsilon=0.0)
    # Initially 0
    assert engine.q_table[0, 0] == 0.0

    # Update with reward 5.0, next_state has max Q = 0.0
    new_q = engine.update(state=0, action=0, reward=5.0, next_state=1)
    # Q(0,0) = 0 + 0.1 * (5.0 + 0.9 * 0 - 0) = 0.5
    assert np.isclose(new_q, 0.5)
    assert np.isclose(engine.q_table[0, 0], 0.5)


def test_offline_training_convergence(mock_env):
    engine = QLearningEngine(alpha=0.1, gamma=0.9, epsilon=0.1)
    metrics = engine.train_offline(mock_env, episodes=500, max_steps=50)

    assert metrics["episodes"] == 500
    assert metrics["total_cumulative_reward"] > 0
    assert metrics["average_reward_per_episode"] > 0
    # Q-table must have non-zero learned values
    assert np.count_nonzero(engine.q_table) > 0


def test_save_and_load_q_table(mock_env, tmp_path):
    engine = QLearningEngine(alpha=0.1, gamma=0.9, epsilon=0.1)
    engine.train_offline(mock_env, episodes=100, max_steps=20)

    save_path = tmp_path / "q_table.json"
    engine.save_q_table(str(save_path))
    assert os.path.exists(str(save_path))

    new_engine = QLearningEngine()
    new_engine.load_q_table(str(save_path))

    assert np.allclose(engine.q_table, new_engine.q_table)
    assert new_engine.alpha == engine.alpha
