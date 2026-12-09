# Q-Cowrie Repository Analysis & Integration Architecture

**Source Repository:** `https://github.com/shreyasmene06/QCowrie` (cloned into `qcowrie/`)  
**Analysis Basis:** Direct inspection of every source, data, script, and test file in `qcowrie/`.

---

## 1. Original Repository Structure

```text
qcowrie/
├── .gitignore
├── LICENSE                         # MIT License (Copyright 2026 Shreyas Mene)
├── README.md                       # Research paper overview & architecture documentation
├── pyproject.toml                  # Package metadata (q-cowrie v0.1.0, Python >= 3.10)
├── requirements.txt                # numpy>=1.24.0, pytest>=7.0.0, tabulate>=0.9.0
├── data/
│   ├── malicious_domains.txt       # 15 threat indicators (mining pools, C2 domains/IPs)
│   └── sample_cowrie.json          # 40-line sample Cowrie JSON log (5 sessions: sess_001..005)
├── models/
│   └── .gitkeep                    # Target directory for transition_matrix.json & q_table.json
├── q_cowrie/
│   ├── __init__.py                 # Public exports
│   ├── constants.py                # AttackState (S0-S7), AttackAction (A1-A6), ResponseMode, rewards, insults
│   ├── log_parser.py               # CowrieLogParser: regex classifier & empirical P(s'|s,a)
│   ├── q_engine.py                 # CowrieMDPEnvironment & QLearningEngine
│   ├── response_handler.py         # DeceptionResponseHandler (ALLOW, BLOCK, DELAY, INSULT)
│   └── q_cowrie_plugin.py          # AttackerSessionTracker & QCowrieInterceptor
├── scripts/
│   ├── demo.py                     # Offline training + 9-step scripted stream + --interactive CLI
│   └── run_offline_training.py     # CLI runner for offline MDP Q-table pre-training
└── tests/
    ├── __init__.py
    ├── test_log_parser.py
    ├── test_plugin.py
    ├── test_q_engine.py
    └── test_response_handler.py
```

---

## 2. Verified Implementation Details (Source Code Audit)

### 2.1 State Definitions (`q_cowrie/constants.py`)
Confirmed `AttackState(IntEnum)` defines 8 discrete states (`S0`–`S7`) mapped to MITRE ATT&CK metadata in `STATE_METADATA`:

| Enum Member | Index | Name | MITRE Technique | Tactic |
| :--- | :--- | :--- | :--- | :--- |
| `S0_RECONNAISSANCE` | 0 | Initial Reconnaissance | `T1082` (System Information Discovery) | Discovery |
| `S1_INITIAL_COMPROMISE` | 1 | Initial Compromise | `T1133` (External Remote Services) | Initial Access |
| `S2_ESTABLISH_FOOTHOLD` | 2 | Establish Foothold | `T1546` (Event-Triggered Execution) | Execution |
| `S3_PRIVILEGE_ESCALATION` | 3 | Privilege Escalation | `T1059` (Command and Scripting Interpreter) | Privilege Escalation |
| `S4_DEFENCE_EVASION` | 4 | Defence Evasion | `T1562` (Impair Defenses) | Defense Evasion |
| `S5_RESOURCE_HIJACKING` | 5 | Resource Hijacking | `T1496` (Resource Hijacking) | Impact |
| `S6_COMMAND_AND_CONTROL` | 6 | Command and Control | `T1105` (Ingress Tool Transfer) | Command and Control |
| `S7_PERSISTENCE` | 7 | Persistence | `T1098` (Account Manipulation) | Persistence |

### 2.2 Action Definitions (`q_cowrie/constants.py`)
Confirmed `AttackAction(IntEnum)` defines 6 **adversary tactical actions** (`A1`–`A6`, 0-indexed `0`–`5`):
- `A1_SYSTEM_RECON = 0`
- `A2_SSH_CONFIG = 1`
- `A3_MODIFY_SYSTEM_FILES = 2`
- `A4_EXECUTE_REMOTE_SCRIPTS = 3`
- `A5_DISABLE_SECURITY = 4`
- `A6_RESOURCE_MANIPULATION = 5`

Separately, `ResponseMode(IntEnum)` defines 4 **defensive deception modes**:
- `ALLOW = 0`, `BLOCK = 1`, `DELAY = 2`, `INSULT = 3`.

### 2.3 Reward Calculation (`q_cowrie/q_engine.py`, `q_cowrie/constants.py`)
Confirmed in `CowrieMDPEnvironment.calculate_reward(state, action, next_state)`:
- `REWARD_HIGH = 5.0` for `A4_EXECUTE_REMOTE_SCRIPTS` and `A6_RESOURCE_MANIPULATION`.
- `REWARD_MEDIUM = 2.0` for `A1_SYSTEM_RECON`.
- `REWARD_LOW = 1.0` for `A2_SSH_CONFIG`, `A3_MODIFY_SYSTEM_FILES`, and `A5_DISABLE_SECURITY`.
- `REWARD_ZERO = 0.0` otherwise.

### 2.4 Q-Table & Q-Learning Implementation (`q_cowrie/q_engine.py`)
- `QLearningEngine` maintains `self.q_table` of shape `(8, 6)` (`np.float64`), initialized to zeros.
- `select_action(state, explore=True)` uses epsilon-greedy selection with uniform tie-breaking across maximal Q-values.
- `update(state, action, reward, next_state)` executes the Bellman temporal-difference update:
  `Q[s, a] += alpha * (reward + gamma * max(Q[s', :]) - Q[s, a])`.
- `train_offline(env, episodes=1000, max_steps=100)` simulates MDP episodes using the empirical `transition_matrix` of shape `(8, 6, 8)` computed by `CowrieLogParser.compute_transition_probabilities(..., laplace_smoothing=0.05)` to eliminate cold-start.
- `save_q_table` / `load_q_table` serialize weights and optimal policy `pi*(s)` to JSON.

### 2.5 Command Interception & Log Parsing (`log_parser.py`, `q_cowrie_plugin.py`)
- `CowrieLogParser.parse_log_file` reads JSON lines for `cowrie.command.input`, `cowrie.command.failed`, and `cowrie.login.success`. Note: it ignores `cowrie.login.failed`, `cowrie.session.connect`, `cowrie.session.closed`, and `cowrie.session.file_download`.
- `CowrieLogParser.classify_command` uses ordered regex pattern lists (`remote_scripts_patterns`, `resource_manipulation_patterns`, `disable_security_patterns`, `ssh_patterns`, `modify_files_patterns`, `recon_patterns`) and heuristic fallbacks, defaulting to `(S0_RECONNAISSANCE, A1_SYSTEM_RECON)`.
- `QCowrieInterceptor.intercept_command(session_id, command_line, src_ip)` provides an in-process Python hook and tracks active sessions via `AttackerSessionTracker`.

### 2.6 Filesystem Simulation & Gaps Identified vs. README
Inspecting the actual code revealed several critical gaps between conceptual descriptions and what is implemented in `qcowrie`:
1. **No real SSH/Telnet server or Cowrie runtime integration**: `qcowrie` has no dependency on `cowrie` or `twisted` (`requirements.txt` only lists `numpy`, `pytest`, `tabulate`). `QCowrieInterceptor` is a standalone Python class, not yet wired into an SSH daemon or Cowrie shell protocol.
2. **No virtual filesystem (`honeyfs`)**: `DeceptionResponseHandler.generate_allow_response` only returns static Debian 11 strings for ~10 hardcoded commands (`uname`, `lsb_release`, `whoami`, `id`, `lscpu`, `free`, `top`, `ps`, `ifconfig`/`ip a`, `wget`/`curl`) and returns `""` for filesystem commands (`ls`, `cat`, `cd`, `pwd`, `mkdir`, `echo`, etc.).
3. **Q-table is not queried for defensive response selection**: In `QCowrieInterceptor.intercept_command`, `self.q_engine.select_action` is never called; `DeceptionResponseHandler.select_response_mode` accepts an unused `q_action` parameter and selects `ALLOW`/`BLOCK`/`DELAY`/`INSULT` via `random.random()` heuristics. Meanwhile, `q_engine.update` learns `Q(S_t, A_t)` over the attacker's action space.
4. **PRNG reseeding side effect in `intercept_command`**: Line 133 of `q_cowrie_plugin.py` instantiates `CowrieMDPEnvironment(np.zeros((8, 6, 8)))` on every command, whose default `seed=42` resets global `numpy.random` and `random` seeds on every command interception.
5. **No persistence, ML classifier, feature extraction, or dashboard**: No SQLite storage, no supervised ML classifier, no brute-force / exfiltration / benign handling, and no Streamlit UI exist in the upstream repo.

---

## 3. Reusable Components vs. Proposed Architecture

### 3.1 Reused Unmodified from `qcowrie/`
We preserve `qcowrie/` intact (keeping its MIT license and existing tests passing) and directly import and reuse:
- `AttackState`, `AttackAction`, `ResponseMode`, `STATE_METADATA`, `ACTION_METADATA`, `INSULT_RESPONSES`, and reward constants from `q_cowrie.constants`.
- `CowrieLogParser` from `q_cowrie.log_parser` for baseline command regex classification, threat indicator loading, and empirical transition probability matrix computation.
- `QLearningEngine` and `CowrieMDPEnvironment` from `q_cowrie.q_engine` as the **single Q-Learning engine** (no duplicate Q-learning engine will be built).
- `DeceptionResponseHandler` from `q_cowrie.response_handler` for Debian 11 baseline stdout, DNS failure generation, latency injection, and taunt generation.
- `QCowrieInterceptor` from `q_cowrie.q_cowrie_plugin` (invoked carefully without breaking its existing API).

### 3.2 Proposed Extensions & Integration Layer
To satisfy all project objectives cleanly and safely:
1. **Honeypot & Cowrie Bridge (`honeypot/` + `docker/`)**:
   - Provide a Dockerized Cowrie deployment (`docker-compose.yml` + Cowrie `honeyfs`/config/hook mount) **and** a local sandboxed SSH honeypot daemon (`honeypot/ssh_honeypot.py` bound to `127.0.0.1:2222` by default) that writes authentic Cowrie JSON logs (`logs/cowrie.json`), embeds a stateful per-session virtual filesystem (`VirtualFilesystem` seeded with realistic Debian 11 directories/files), and integrates live with the adaptive engine.
   - This guarantees the system runs end-to-end both in Docker Cowrie deployments and locally without requiring privileged host access or an external Docker daemon.
2. **Log Collection, Parsing & Feature Extraction (`backend/`)**:
   - `log_collector.py`: Incremental, offset-tracked JSONL reader preventing duplicate processing across restarts.
   - `log_parser.py`: Defensive Cowrie JSON parser supporting connect, login success/failed, command input/failed, file download, and session close events, safely handling malformed lines and missing fields.
   - `feature_extractor.py`: Extracts session-level and command-window numerical/lexical features (duration, command frequency, failed logins, URL/miner/privesc/persistence/exfiltration/evasion indicators, entropy/shell-metacharacter ratios) for Random Forest classification.
3. **Supervised ML Engine (`ml_engine/`)**:
   - Separate synthetic dataset generator (`generate_synthetic_dataset.py`) producing clearly documented labelled training/evaluation data across all 10 required attack categories (plus support for external CSV datasets).
   - `preprocess.py`, `train_model.py`, `predict_attack.py`, `evaluate_model.py` using `RandomForestClassifier`, `joblib` persistence, confidence thresholding (`Benign or Unknown Activity` fallback for low-confidence predictions), and real evaluated metrics (accuracy, macro/weighted precision, recall, F1, confusion matrix).
4. **Q-Learning & Dynamic Adaptation (`adaptive_engine/`)**:
   - `state_mapper.py`: Explicit, deterministic mapping from the 10 ML attack categories + confidence/risk to Q-Cowrie's `AttackState` (`S0`–`S7`) and `AttackAction` (`A1`–`A6`).
   - `decision_engine.py`: Reuses Q-Cowrie's `QLearningEngine` to query `Q(state, *)`, select high-value Q-policy signals, update the Q-table online with reward feedback (without triggering the `seed=42` reset bug), and map `(ML category, confidence, Q-state, Q-action, Q-values)` to concrete deception strategies and `ResponseMode`.
   - `deception_manager.py`: Applies adaptations inside the isolated virtual filesystem (`VirtualFilesystem` / Cowrie `honeyfs` overlay) and shell response layer — e.g., creating decoy `.env`/config/backup directories, staging believable fake credentials/keys, adjusting simulated CPU/process info, or throttling/blocking malicious transfers — while documenting which mutations apply immediately in active sessions vs. new sessions.
5. **SQLite Storage (`storage/`)**:
   - `schema.sql` and `database.py` storing `attackers`, `sessions`, `commands`, `ml_classifications`, `attack_predictions`, `q_learning_decisions`, `adaptive_responses`, `system_events`, and `model_evaluations` with parameterized queries and transactions.
6. **Dashboard & PDF Reporting (`dashboard/app.py`, `reports/report_generator.py`)**:
   - 9-page interactive Streamlit + Plotly dashboard reading live from SQLite with proper empty states.
   - Automated PDF report generator using ReportLab summarizing sessions, attacker IPs, ML classifications, Q-learning decisions, deception actions, and risk analysis.
