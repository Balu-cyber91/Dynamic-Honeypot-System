#!/usr/bin/env python3
"""
Q-Cowrie: Offline Training Runner

Parses raw Cowrie logs, builds the empirical Markov Decision Process transition matrix,
runs 1000 episodes of offline Q-learning simulation to solve the cold-start problem,
and exports the pre-trained Q-table and transition matrix.
"""

import os
import sys
import argparse
from tabulate import tabulate

from q_cowrie.constants import AttackState, AttackAction
from q_cowrie.log_parser import CowrieLogParser
from q_cowrie.q_engine import CowrieMDPEnvironment, QLearningEngine


def main():
    parser = argparse.ArgumentParser(description="Q-Cowrie Offline MDP & Q-Learning Training")
    parser.add_argument("--logs", type=str, default="data/sample_cowrie.json", help="Path to Cowrie JSON log file")
    parser.add_argument("--threat-intel", type=str, default="data/malicious_domains.txt", help="Threat indicators file")
    parser.add_argument("--q-output", type=str, default="models/q_table.json", help="Path to save trained Q-table")
    parser.add_argument("--matrix-output", type=str, default="models/transition_matrix.json", help="Path to save transition matrix")
    parser.add_argument("--episodes", type=int, default=1000, help="Number of simulation episodes (default: 1000)")
    parser.add_argument("--alpha", type=float, default=0.1, help="Learning rate (default: 0.1)")
    parser.add_argument("--gamma", type=float, default=0.9, help="Discount factor (default: 0.9)")
    parser.add_argument("--epsilon", type=float, default=0.1, help="Exploration rate (default: 0.1)")
    args = parser.parse_args()

    print("=" * 70)
    print("           Q-COWRIE: OFFLINE MDP & Q-LEARNING ENGINE           ")
    print("=" * 70)

    # 1. Parse Cowrie logs
    print(f"\n[*] Step 1: Ingesting Cowrie logs from '{args.logs}'...")
    log_parser = CowrieLogParser(malicious_domains_file=args.threat_intel)
    records = log_parser.parse_log_file(args.logs)
    print(f"[+] Successfully extracted {len(records)} MITRE-mapped command events.")

    # 2. Compute Transition Matrix
    print("\n[*] Step 2: Computing empirical State Transition Matrix P(s' | s, a)...")
    trans_matrix = log_parser.compute_transition_probabilities(records)
    log_parser.save_transition_matrix(trans_matrix, args.matrix_output)
    print(f"[+] Empirical Transition Matrix saved to '{args.matrix_output}'.")

    # 3. Initialize MDP Simulation Environment
    print("\n[*] Step 3: Initializing MDP Environment & Q-Learning Agent...")
    env = CowrieMDPEnvironment(trans_matrix)
    q_engine = QLearningEngine(
        alpha=args.alpha,
        gamma=args.gamma,
        epsilon=args.epsilon,
    )

    # 4. Run Offline Q-Learning Simulation
    print(f"[*] Step 4: Running {args.episodes} simulation episodes (Max Steps = 100)...")
    metrics = q_engine.train_offline(env, episodes=args.episodes, max_steps=100)

    print("\n" + "-" * 50)
    print("         OFFLINE TRAINING RESULTS & METRICS        ")
    print("-" * 50)
    print(f"Episodes Completed:            {metrics['episodes']}")
    print(f"Total Cumulative Reward:       {metrics['total_cumulative_reward']:.2f}")
    print(f"Average Reward / Episode:      {metrics['average_reward_per_episode']:.2f}")
    print(f"Standard Deviation of Reward:  {metrics['reward_std_dev']:.2f}")

    # 5. Display Learned Q-Table
    print("\n[*] Step 5: Learned Q-Table (State x Action):")
    headers = ["State"] + [a.name for a in AttackAction]
    table_data = []
    for s in AttackState:
        row = [s.name] + [f"{q_engine.q_table[s.value, a.value]:.2f}" for a in AttackAction]
        table_data.append(row)
    print(tabulate(table_data, headers=headers, tablefmt="grid"))

    # 6. Display Optimal Policy
    optimal_policy = q_engine.get_optimal_policy()
    policy_rows = []
    for s in AttackState:
        best_act = AttackAction(optimal_policy[s.value])
        policy_rows.append([s.name, best_act.name])
    print("\n[*] Extracted Optimal Defensive Policy pi*(s):")
    print(tabulate(policy_rows, headers=["State", "Optimal Action"], tablefmt="fancy_grid"))

    # 7. Save Q-Table
    q_engine.save_q_table(args.q_output)
    print(f"\n[+] Pre-trained Q-Table successfully exported to '{args.q_output}'.")
    print("[+] Cold-start problem resolved. Honeypot ready for live deployment!\n")


if __name__ == "__main__":
    main()
