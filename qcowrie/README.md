# Q-Cowrie: Adaptive Honeypot Framework Using Reinforcement Learning and Markov Decision Processes

Q-Cowrie is an adaptive, reinforcement learning-driven SSH and Telnet honeypot that extends the Cowrie honeypot architecture. By integrating Markov Decision Processes (MDP) mapped to the MITRE ATT&CK framework with Q-Learning, Q-Cowrie addresses the cold-start problem of reinforcement learning honeypots and dynamically generates context-aware deceptive responses against adversary probing, cryptomining, and botnet campaigns.

Based on the research paper:
> **Q-Cowrie: An adaptive honeypot to analyse attackers' behaviour**  
> *Maryam Var Naseri, Ian Welch, Junaid Haseeb, Masood Mansoori (2026)*  
> International Journal of Information Security, 25:60.  
> DOI: https://doi.org/10.1007/s10207-026-01221-5

---

## 1. Theoretical Framework & Mathematical Formulation

### 1.1 State Space ($S$)
The state space consists of eight discrete states ($S_0 - S_7$) mapping attacker lifecycle progression to MITRE ATT&CK Enterprise tactics and techniques:

| State | Name | MITRE Technique | Description |
| :--- | :--- | :--- | :--- |
| **$S_0$** | Initial Reconnaissance | `T1082: System Information Discovery` | Gathers OS, CPU, hardware, or network architecture details |
| **$S_1$** | Initial Compromise | `T1133: External Remote Services` | Breaches system via remote services or credential abuse |
| **$S_2$** | Establish Foothold | `T1546: Event-Triggered Execution` | Establishes presence via startup scripts or staged files |
| **$S_3$** | Privilege Escalation | `T1059: Command and Scripting Interpreter` | Attempts privilege expansion using shell interpreters or sudo |
| **$S_4$** | Defence Evasion | `T1562: Impair Defenses` | Disables security controls, removes logs, or clears history |
| **$S_5$** | Resource Hijacking | `T1496: Resource Hijacking` | Diverts compute cycles to cryptomining or botnet execution |
| **$S_6$** | Command and Control | `T1105: Ingress Tool Transfer` | Transfers remote payloads or scripts (`curl`, `wget`) |
| **$S_7$** | Persistence | `T1098: Account Manipulation` | Establishes persistent access via accounts or scheduled jobs |

### 1.2 Action Space ($A$)
The system observes six tactical adversary action classes:
- **$A_1$ (System Reconnaissance)**: Probing commands (`uname`, `lscpu`, `whoami`, `ps`, `top`, `ifconfig`, `cat /proc/cpuinfo`)
- **$A_2$ (SSH Configuration)**: Authentication manipulation (`.ssh/authorized_keys`, `sshd_config`, `ssh-keygen`)
- **$A_3$ (Modify System Files)**: System file tampering (`/etc/passwd`, `/etc/shadow`, `crontab`)
- **$A_4$ (Execute Remote Scripts)**: Tool ingress and execution (`curl <URL> | sh`, `wget <URL>`)
- **$A_5$ (Disable Security Measures)**: Defensive tampering (`chattr -ia`, `ufw disable`, `iptables -F`, `history -c`)
- **$A_6$ (Resource Manipulation)**: Mining execution and process management (`xmrig`, `minerd`, `nice -n -20`)

### 1.3 Transition Probability Matrix
Empirical transition probabilities $\hat{P}(s' \mid s, a)$ are computed from attack sessions extracted from baseline Cowrie logs:

$$\hat{P}(s' \mid s, a) = \frac{|\{t : S_t = s, A_t = a, S_{t+1} = s'\}|}{|\{t : S_t = s, A_t = a\}|}$$

Laplace smoothing is applied to preserve stochastic validity for sparse state-action transitions.

### 1.4 Tactical Severity Reward Function
The reward structure evaluates the defensive desirability of identifying and mitigating high-risk transitions:

$$R(s, a, s') = \begin{cases} 
+5.0 & \text{High severity: Detection of malicious tool downloads or mining execution } (A_4, A_6) \\
+2.0 & \text{Medium severity: System reconnaissance and environment probing } (A_1) \\
+1.0 & \text{Low severity: File or permission modification } (A_2, A_3, A_5) \\
0.0 & \text{Otherwise}
\end{cases}$$

### 1.5 Q-Learning Optimization & Cold-Start Mitigation
Standard Q-Learning honeypots suffer from arbitrary initializations. Q-Cowrie utilizes the empirically derived transition matrix in an offline MDP simulation to derive informed initial Q-values prior to live deployment:

$$Q(s, a) \leftarrow Q(s, a) + \alpha \left[ R(s, a, s') + \gamma \max_{a'} Q(s', a') - Q(s, a) \right]$$

- **Offline Simulation**: Learning rate $\alpha = 0.1$, Discount factor $\gamma = 0.9$, Exploration rate $\epsilon = 0.1$, $N = 1000$ episodes.
- **Online Deployment**: Learning rate $\alpha = 0.01$, Discount factor $\gamma = 0.95$, Exploration rate $\epsilon = 0.1$.

---

## 2. System Architecture

```
+-----------------------------------------------------------------------------------+
|                                Q-COWRIE ARCHITECTURE                              |
+-----------------------------------------------------------------------------------+
|                                                                                   |
|   +-----------------------+                                                       |
|   | Raw Cowrie JSON Logs  |                                                       |
|   +-----------+-----------+                                                       |
|               |                                                                   |
|               v                                                                   |
|   +---------------------------------------------------------------------------+   |
|   | 1. Log Parser & Feature Extractor (q_cowrie.log_parser)                   |   |
|   |    - Maps raw commands to MITRE States (S0-S7) & Actions (A1-A6)          |   |
|   |    - Reconstructs chronological session trajectories                      |   |
|   |    - Computes empirical State Transition Matrix P(s' | s, a)              |   |
|   +-------------------------------------+-------------------------------------+   |
|                                         |                                         |
|                                         v                                         |
|   +---------------------------------------------------------------------------+   |
|   | 2. Offline MDP & Q-Learning Engine (q_cowrie.q_engine)                    |   |
|   |    - Simulates attacker Markov chains across 1000 episodes                |   |
|   |    - Optimizes Bellman equations to eliminate cold-start vulnerability   |   |
|   |    - Exports pre-trained policy pi*(s) and Q-Table                        |   |
|   +-------------------------------------+-------------------------------------+   |
|                                         |                                         |
|                                         v                                         |
|   +---------------------------------------------------------------------------+   |
|   | 3. Dynamic Response & Deception Module (q_cowrie.response_handler)        |   |
|   |    - ALLOW:  Authentic Debian 11 stdout & realistic transfer throughput   |   |
|   |    - BLOCK:  Deceptive DNS errors ('nodename nor servname provided')      |   |
|   |    - DELAY:  3-5s artificial latency simulating host resource congestion  |   |
|   |    - INSULT: Targeted psychological taunts for administrative commands    |   |
|   +-------------------------------------+-------------------------------------+   |
|                                         |                                         |
|                                         v                                         |
|   +---------------------------------------------------------------------------+   |
|   | 4. Live Command Interceptor & Plugin (q_cowrie.q_cowrie_plugin)           |   |
|   |    - Intercepts Cowrie shell commands in real-time                        |   |
|   |    - Tracks active session states and transitions                         |   |
|   |    - Executes online Q-value updates (alpha = 0.01)                       |   |
|   +---------------------------------------------------------------------------+   |
|                                                                                   |
+-----------------------------------------------------------------------------------+
```

---

## 3. Directory Structure

```
QCowrie/
├── .gitignore                  # Git exclusion rules
├── pyproject.toml              # Packaging and build specification
├── requirements.txt            # Project dependencies
├── README.md                   # Technical documentation
├── q_cowrie/                   # Core implementation package
│   ├── __init__.py             # Public API exports
│   ├── constants.py            # MITRE states, actions, severity rewards, and response modes
│   ├── log_parser.py           # Log parsing, normalization, and transition matrix computation
│   ├── q_engine.py             # MDP environment simulator and Q-Learning engine
│   ├── response_handler.py     # Deceptive feedback generator (ALLOW, BLOCK, DELAY, INSULT)
│   └── q_cowrie_plugin.py      # Real-time Cowrie command interceptor and session tracker
├── data/                       # Datasets and threat intelligence
│   ├── sample_cowrie.json      # Structured Cowrie JSON logs for baseline training
│   └── malicious_domains.txt   # Known malicious mining pools and C2 indicator feed
├── models/                     # Serialized model weights and matrices
│   ├── q_table.json            # Pre-trained Q-table
│   └── transition_matrix.json  # Empirical transition probability matrix
├── tests/                      # Automated test suite
│   ├── __init__.py
│   ├── test_log_parser.py      # Tests for parser, regex classification, and matrix validation
│   ├── test_q_engine.py        # Tests for MDP simulation, Bellman updates, and convergence
│   ├── test_response_handler.py# Tests for deception modes, DNS error format, and taunts
│   └── test_plugin.py          # Integration tests for live interception and session state
└── scripts/                    # Command-line execution scripts
    ├── run_offline_training.py # Triggers offline MDP pre-training
    └── demo.py                 # Interactive demonstration and terminal emulation
```

---

## 4. Installation and Setup

### 4.1 Prerequisites
- Python 3.10 or higher
- Standard build tools

### 4.2 Installation

```bash
# Clone the repository
git clone https://github.com/shreyasmene06/QCowrie.git
cd QCowrie

# Create and activate a virtual environment
python3 -m venv venv
source venv/bin/activate

# Install the package in editable mode
pip install -e .
```

---

## 5. Usage & Execution

### 5.1 Offline MDP Training
Train the reinforcement learning agent offline to initialize the Q-table and eliminate the cold-start problem:

```bash
python scripts/run_offline_training.py \
    --logs data/sample_cowrie.json \
    --threat-intel data/malicious_domains.txt \
    --episodes 1000 \
    --alpha 0.1 \
    --gamma 0.9
```

Output:
- Generates `models/transition_matrix.json` (Empirical $P(s' \mid s, a)$).
- Generates `models/q_table.json` (Pre-trained Q-values and optimal policy $\pi^*$).

### 5.2 Interactive Simulation & Terminal Emulation
Simulate multi-stage cryptomining and botnet attack sequences, or launch an interactive attacker shell:

```bash
# Automated multi-stage attack sequence simulation
python scripts/demo.py

# Interactive terminal emulation mode
python scripts/demo.py --interactive
```

---

## 6. Deception Response Modes

| Mode | Trigger Conditions | Deceptive Response Output |
| :--- | :--- | :--- |
| **ALLOW** | Benign reconnaissance, valid network checks | Authentic Debian 11 command outputs (`uname`, `lscpu`, `ps aux`, `HTTP 200 OK` download progression) |
| **BLOCK** | Malicious URLs, C2 transfer, mining payloads | Realistic network-layer DNS failure: `Resolving <domain>... failed: nodename nor servname provided, or not known. wget: unable to resolve host address` |
| **DELAY** | System reconnaissance, resource queries | Injects 3–5 seconds of randomized execution latency to mimic server load |
| **INSULT** | Administrative probe commands (`chmod`, `chattr`, `rm -rf`, `top`, `free`) | Targeted psychological taunts (e.g., *"Changing permissions won't change your chances"*, *"Monitoring processes? Here's one: 'YOU' failed"*) |

---

## 7. Verification & Automated Testing

Run the test suite using `pytest`:

```bash
pytest tests/ -v
```

Test coverage includes:
- Command classification across 8 MITRE states and 6 tactical actions.
- Stochastic validity of transition probability matrix ($\sum_{s'} P(s' \mid s, a) = 1.0$).
- Bellman update correctness and Q-table convergence over 1000 simulation episodes.
- Deception output verification for ALLOW, BLOCK (DNS failure), DELAY, and INSULT responses.
- Real-time command interception and online learning session lifecycle tracking.

---

## 8. License

This project is distributed under the terms of the MIT License. See [LICENSE](LICENSE) for details.
