# AI-Driven Dynamic SSH Honeypot

**College project review · Cowrie, Random Forest, Q-Learning and SQLite**

## 1. Abstract

An SSH honeypot can record a connection, several password attempts and a sequence of shell commands as separate events. An analyst still needs to determine which events belong together, what the activity suggests and how much confidence to place in that interpretation.

This project reconstructs SSH sessions from Cowrie logs, extracts 25 numerical features and uses a Random Forest to classify activity into ten categories. It then maps the classification to Q-Cowrie states and actions, updates a Q-table and records a proposed deception response. A Streamlit dashboard and PDF report make the evidence available for review.

**The main contribution is the integration of session reconstruction, classification and explainable decision records.** In default Docker mode, Cowrie controls SSH and the backend analyzes logs afterward. In the optional adaptive Docker mode, an AsyncSSH virtual shell replaces Cowrie and applies decisions before replying. Neither mode runs client commands in a host shell.

## 2. Problem statement and objectives

Consider a student who enters three incorrect passwords and disconnects. A command-only dashboard may show nothing because the student never reached a shell. Counting connections can also be misleading: a single connection can contain several login attempts.

The project addresses four questions:

1. **What happened?** Correlate authentication, command and connection events by session ID.
2. **What does it resemble?** Classify the accumulated activity and retain confidence and alternative class scores.
3. **How did the system decide?** Record the mapped state, observed action, selected action, reward and response strategy.
4. **Can a reviewer verify the explanation?** Connect dashboard summaries to session records and distinguish observed events from model predictions.

The scope is an authorized SSH laboratory. It does not include host intrusion prevention, attribution of real people or proof that a particular deception strategy reduces harm.

## 3. Architecture and data flow

```mermaid
flowchart TD
    A[Authorized SSH client on Kali] --> B[Cowrie on Linux Mint VM]
    B --> C[Shared Cowrie JSONL logs]
    C --> D[Collector and session parser]
    D --> E[25 numerical features]
    E --> F[Random Forest classification]
    F --> G[State mapping and Q-table update]
    G --> H[Response simulation]
    H --> I[SQLite records]
    H --> J[Selected decoy files in shared overlay]
    I --> K[Streamlit dashboard]
    I --> L[PDF security report]
    M[Saved model evaluation] --> K
    M --> L
```

### Live adaptive Docker mode

With `docker-compose.adaptive.yml` layered over the base file, only the backend and dashboard run. The backend receives SSH on container port 2222. `CowrieJsonLogger.emit()` writes an audit record and sends the same event to `HoneypotPipeline.process_live_event()`. The pipeline reconstructs cumulative features, predicts a class and selects a Q-Cowrie strategy. For each command, `DeceptionManager.apply()` generates a reply against that connection's virtual filesystem. The pipeline records that decision in SQLite and returns the reply to AsyncSSH without a second classification pass. The handler waits asynchronously for at most three seconds of policy delay. The audit log is not polled, preventing double counting. A crash between logging and persistence can still leave gaps.

The dashboard marks inline command decisions as **Live virtual shell**. This means reply generation, not confirmation of delivery. Session filesystem changes disappear on disconnect; historical evidence and learned Q-values persist. These changes do not alter the VM's hardware, firewall or real filesystem. See [VM deployment instructions](README.md#live-adaptive-ssh-on-the-linux-mint-vm).

### Default Cowrie Docker deployment

| Service | Responsibility | Interface |
|---|---|---|
| `cowrie` | Accepts SSH connections and emits events | VM TCP `22` → container TCP `2222` |
| `backend` | Runs `--mode tail`, processes new records and persists decisions | Reads `cowrie_logs` through `/app/logs` with a read-only mount |
| `dashboard` | Presents session evidence, model evaluation and reports | VM TCP `8501` → container TCP `8501` |

The backend and dashboard share `storage/honeypot.db`. The backend saves its log checkpoint in `storage/collector_state.json`. The dashboard also reads the Q-table and the saved evaluation report. These are different sources: a new SSH session can change observed counts without changing the model's test accuracy.

**Deployment boundary:** By default, Docker publishes both ports on all IPv4 interfaces. Set `DASHBOARD_BIND_IP=127.0.0.1` in `.env` for VM-only dashboard access. Use an isolated VM network and restrict dashboard access to trusted reviewers. Port 22 must be free on the VM. If it hosts administrative SSH, preserve console access and resolve the conflict before deployment. Docker does not require disabling SSH on the main computer.

## 4. Standard honeypot versus this project

The comparison baseline is **Cowrie configured for SSH emulation and JSON logging without this project's analytics backend**. Cowrie already supports interactive emulation, session identifiers, logging and integrations. The comparison does not assume every traditional honeypot is a passive logger.

| Question | Baseline Cowrie | This project in default Cowrie mode |
|---|---|---|
| Who answers the SSH client? | Cowrie | Cowrie, unchanged by the backend's response selection |
| How are failed passwords represented? | Individual authentication events associated with sessions | Events plus cumulative failed and successful login counts per session |
| How is activity interpreted? | An analyst or an external integration interprets the logs | A 25-feature classifier produces a category, score and risk label |
| Can a reviewer inspect the decision? | The baseline does not include this decision pipeline | SQLite stores the model output, state transition, reward and response strategy |
| Does a response label prove enforcement? | No such project-specific label | No. `BLOCK` is a recorded backend decision, not proof Cowrie blocked the client |
| How are results presented? | Configured log outputs and any additional tools | Nine dashboard pages and a downloadable PDF summary |
| What extra cost is introduced? | Fewer application components | Model maintenance, database writes, polling delay and more services to secure |

### Worked example A: Three failed passwords, no shell

The following is an **illustrative trace**, not a capture from the VM. All events share session `demo-01` and documentation IP `192.0.2.10`.

| Time (UTC) | Cowrie event | Failed attempts so far | Commands so far |
|---|---|---:|---:|
| 10:00:00 | `cowrie.session.connect` | 0 | 0 |
| 10:00:03 | `cowrie.login.failed` | 1 | 0 |
| 10:00:06 | `cowrie.login.failed` | 2 | 0 |
| 10:00:09 | `cowrie.login.failed` | 3 | 0 |
| 10:00:12 | `cowrie.session.closed` | 3 | 0 |

**Baseline:** The evidence is already in Cowrie's log. A reviewer groups the events by session ID, counts the failures and checks whether authentication succeeded.

**With the project:** The collector may receive these events across several polls. `HoneypotPipeline.process_session()` combines new login counts with the previously stored session. After all five events have been processed, the expected session summary is:

| Sessions | Source IPs | Failed logins | Successful logins | Commands | Duration |
|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 3 | 0 | 0 | 12 seconds |

The login failure ratio is `3 / max(3 + 0, 1) = 1.0`. The command frequency is zero. **Live Attack Monitoring → Logins** should show one row with three failures. **Commands** and **Attack Timeline** can correctly show no entries for this session. Three separate connections would normally produce three session IDs instead.

The failure count is an observation. **Brute Force** is a possible prediction, not a conclusion guaranteed by three failures. A user mistyping a password could produce the same trace.

### Worked example B: What makes the deception dynamic?

Suppose an authenticated session contains system-information queries followed by activity classified as **Resource Hijacking**. This is a conditional example, not a measured prediction.

1. The classifier assigns a category. The risk lookup maps Resource Hijacking to **Critical**.
2. The mapper associates it with `S5_RESOURCE_HIJACKING`, `A6_RESOURCE_MANIPULATION` and technique `T1496`.
3. The reward function assigns `+5` to observed action A6. The policy-selected action may be different.
4. The strategy `throttle_cpu_profile_and_block_pool` calls `VirtualFilesystem.set_cpu_profile()` to change the simulated CPU from four cores to one.
5. In the **Python simulator**, a subsequent allowed `lscpu` query can show one virtual core. The host CPU is not throttled.
6. In **default Cowrie mode**, the backend changes its own in-memory representation. The dashboard can show a strategy record, but this does not establish that the connected Cowrie client saw a different CPU or that any network traffic was blocked.

This distinction is the most important point to demonstrate accurately. Default Cowrie mode demonstrates adaptive **analysis and decision recording**. Adaptive Docker mode also applies those decisions to virtual shell replies.

## 5. Methodology

### 5.1 Collection and session reconstruction

Cowrie emits JSON Lines (JSONL): each line represents an event. `LogCollector.collect_new_lines()` tracks a byte offset, checks for rotation or truncation and uses SHA-256 line digests to suppress duplicates. `CowrieSessionLogParser.parse_line()` normalizes fields and removes selected top-level secret keys from the parsed metadata. `group_by_session()` orders events and derives login counts, usernames, duration and closure status.

The pipeline merges earlier session history with new batches. A **session** is identified by its session ID; a **source IP** may represent several sessions or several people behind one gateway. Session counts, command counts, prediction counts and response counts therefore need not match.

### 5.2 Feature engineering

`backend/feature_extractor.py` defines the feature order used by training and prediction. It converts variable-length activity into a fixed-size numeric vector.

| Group | Count | Features |
|---|---:|---|
| Activity and timing | 6 | `total_events`, `total_commands`, `unique_commands`, `unique_command_ratio`, `session_duration_sec`, `command_frequency_per_min` |
| Authentication | 4 | `failed_login_count`, `success_login_count`, `login_failure_ratio`, `unique_usernames_tried` |
| Command length | 2 | `avg_command_length`, `max_command_length` |
| Behavioral patterns | 9 | `recon_cmd_count`, `initial_access_cmd_count`, `privesc_cmd_count`, `tool_transfer_cmd_count`, `malware_deploy_cmd_count`, `persistence_cmd_count`, `resource_hijack_cmd_count`, `exfiltration_cmd_count`, `evasion_cmd_count` |
| Other indicators | 4 | `malicious_indicator_count`, `pipe_or_chain_count`, `url_count`, `benign_cmd_count` |
| **Total** | **25** | One vector per classification |

Pattern counts can overlap. A command can contribute to multiple features even though the classifier returns one final category. For example, 6 commands including 4 distinct strings over 30 seconds produce a uniqueness ratio of `4/6 ≈ 0.667` and a rate of `6/30 × 60 = 12` commands per minute.

**Incremental processing:** The backend stores a cumulative event count alongside commands and login counts. On upgrade, older records receive a lower-bound estimate from available counts because their complete event history was not stored.

### 5.3 Supervised learning: Random Forest

The demonstration dataset uses labelled command pools, randomized session metadata, overlapping behaviors and some label noise. The generator passes each simulated session through the feature extractor. The training pipeline aligns feature columns and replaces invalid or missing numeric values with zero.

| Training choice | Value or rationale |
|---|---|
| Algorithm | Random Forest, an ensemble of decision trees suited to tabular counts and ratios |
| Default configuration | 200 trees, maximum depth 16, balanced class weights, random seed 42 |
| Evaluation split | Stratified 75% training and 25% testing |
| Saved bundle | `ml_engine/models/rf_attack_classifier.joblib` stores the estimator, feature names, classes and training timestamp |
| Prediction | Average class probabilities across trees; select the highest-scoring class |
| Fallback | Below `0.40`, return `Benign or Unknown Activity` while retaining the raw top category and confidence |

An all-zero vector follows a separate guard that returns the baseline category with score `1.0`. This is a programmed default, not evidence that the model is certain an event is harmless. Likewise, a low-confidence fallback should be interpreted as **uncertain**, not verified benign.

### 5.4 Mapping the ten classes to Q-Cowrie

The mapper translates readable labels into the smaller state and action spaces expected by the Q-table. The following are project defaults, not universal MITRE ATT&CK equivalences.

| Predicted category | Risk | State | Observed action | Technique associated with state |
|---|---|---|---|---|
| Reconnaissance | Low | S0 | A1 | T1082 |
| Brute Force | Medium | S1 | A2 | T1133 |
| Initial Access | Medium | S1 | A2 | T1133 |
| Privilege Escalation | High | S3 | A3 | T1059 |
| Tool Transfer | High | S6 | A4 | T1105 |
| Malware Deployment | Critical | S2 | A4 | T1546 |
| Persistence | High | S7 | A3 | T1098 |
| Resource Hijacking | Critical | S5 | A6 | T1496 |
| Data Exfiltration | Critical | S4 | A5 | T1562 |
| Benign or Unknown Activity | Low | S0 | A1 | T1082 |

`StateMapper.map_prediction()` can use command context to escalate selected baseline categories. The mapping loses detail: Brute Force and Initial Access share S1/A2. For example, `T1133` describes External Remote Services, whereas MITRE identifies Brute Force separately as `T1110`. A mapped technique is a review aid, not independent confirmation of that technique.

### 5.5 Reinforcement learning and response selection

Q-Cowrie supplies a **Markov decision process** simulator and a tabular Q-learning engine. Offline training estimates a transition tensor with dimensions `8 × 6 × 8` (current state, action, next state). Each state-action pair has one learned value in the `8 × 6` Q-table, for **48 values**.

| Parameter | Offline training defaults | Online backend defaults |
|---|---:|---:|
| Learning rate α | 0.10 | 0.01 |
| Discount factor γ | 0.90 | 0.95 |
| Exploration parameter ε | 0.10 | 0.10 configured; `decide()` defaults to `explore=False` |
| Update schedule | 1,000 episodes, up to 100 steps each | As decisions are processed |

The system distinguishes three concepts:

- **Observed action:** The mapped activity, such as A1 for system reconnaissance or A6 for resource manipulation.
- **Selected action:** The Q-table's preferred action for the previous state. This is another activity enum, not a shell response.
- **Response mode:** `ALLOW`, `BLOCK`, `DELAY` or `INSULT`, chosen by rules that consider the prediction, indicators, command and selected action.

The online update applies to the **observed action**:

```text
Q_new(s,a) = Q_old(s,a) + α × [r + γ × max Q(s′,a′) − Q_old(s,a)]
```

**Numerical example:** If the current value is `2.00`, the reward is `5`, and the largest next-state value is `4.00`, then `2 + 0.01 × (5 + 0.95 × 4 − 2) = 2.068`. These numbers illustrate the formula, not a recorded session.

The reward is `+5` for A4/A6, `+2` for A1 and `+1` for A2/A3/A5. It encodes the severity assigned to activity, not whether deception worked. A higher cumulative reward can simply mean more activity. It does not establish that the system improved engagement or prevented compromise.

### 5.6 Deception strategies and their limits

`DeceptionManager.apply()` combines a strategy with a response mode. It tracks which strategies have already been applied to each simulated session. Examples include staging decoy notes, creating a synthetic backup, changing the virtual CPU profile and generating simulated failure messages.

Some strategies also write files into `honeypot/honeyfs_overlay/`. Compose mounts this under Cowrie's `honeyfs/opt/deception`, not at the root of the emulated filesystem. File visibility depends on Cowrie's filesystem metadata and should be tested separately. A successful file write is not proof that a remote user can see it. The default backend also disables real delays, so recorded delay values are not measurements of client latency.

## 6. Evaluation and interpretation

Source: [saved evaluation metrics](ml_engine/models/evaluation_metrics.json). The stored run used **900 training sessions and 300 held-out synthetic sessions**, with 30 test examples per category. These figures were read from the artifact, not obtained by retraining during this review.

| Metric | Saved result | Interpretation |
|---|---:|---|
| Accuracy | 95.67% | 287 of 300 test labels matched |
| Weighted precision | 95.91% | Across classes, how often predictions of each class were correct, weighted by support |
| Weighted recall | 95.67% | Across classes, how many true examples were recovered, weighted by support |
| Weighted F1 | 95.69% | Support-weighted mean of the per-class precision–recall harmonic means |

**What the average hides:** Tool Transfer had the lowest F1 at **88.89%**, followed by Initial Access at **91.23%**. Brute Force and Privilege Escalation each scored **100%** on just 30 examples. The largest recorded feature importance was maximum command length (`0.1124`). This suggests checking whether the model relies on the structure of the synthetic templates rather than behavior that generalizes.

**What the experiment does not establish:** Both splits come from the same generator, so similar command patterns may occur in training and testing. The saved scores evaluate classifier labels, not Docker event delivery, dashboard latency, confidence calibration or deception effectiveness. The evaluation also does not directly measure the deployed confidence fallback. A stronger evaluation would hold out entire command families and later test on independently labelled sessions from an authorized environment.

### 6.1 How to read Per-Class Evaluation Metrics

On **Machine Learning Performance → Per-Class Evaluation Metrics**, each row answers two different questions about one category: **How often was the model right when it chose this label?** And **how many sessions with this label did it find?** Overall accuracy cannot answer either question for an individual category.

To score one category, treat it as the target and group the other nine categories together. A **true positive (TP)** is a correct match. A **false positive (FP)** is a session from another category incorrectly assigned to the target. A **false negative (FN)** is a target session assigned to another category. Here, a false positive can be another attack type, not necessarily harmless activity.

| Dashboard column | Calculation | What it tells the reviewer |
|---|---|---|
| Precision | `TP / (TP + FP)` | Of all predictions carrying this label, what fraction were correct? Low precision means many incorrect assignments. |
| Recall | `TP / (TP + FN)` | Of all test sessions that actually belonged to this category, what fraction did the model find? Low recall means many missed cases. |
| F1-Score | `2 × TP / (2 × TP + FP + FN)` | The harmonic mean of precision and recall. A high score requires both to be high. |
| Support | `TP + FN` | Number of test sessions with this true label. It is a count, not a percentage or a live traffic total. |

### 6.2 Worked example: Why Tool Transfer has higher recall than precision

In the dashboard's confusion matrix, **rows are true labels** and **columns are predicted labels**. The diagonal contains correct matches. Read the Tool Transfer row to find misses and its column to find incorrect assignments.

| Evidence from the saved test run | Count |
|---|---:|
| Correctly identified as Tool Transfer (TP) | 28 |
| Actual Tool Transfer labelled Reconnaissance or Resource Hijacking (FN) | 1 + 1 = 2 |
| Initial Access, Malware Deployment or Resource Hijacking incorrectly labelled Tool Transfer (FP) | 2 + 2 + 1 = 5 |

The model found **28 of 30** actual Tool Transfer sessions, but it used that label **33 times**. Those different denominators explain the dashboard values:

| Metric | Calculation | Dashboard value | Percentage |
|---|---|---:|---:|
| Precision | `28 / 33` | 0.8485 | 84.85% |
| Recall | `28 / 30` | 0.9333 | 93.33% |
| F1-Score | `56 / (56 + 5 + 2)` | 0.8889 | 88.89% |
| Support | `28 + 2` | 30 | — |

**What should we investigate?** The model assigned the Tool Transfer label to five sessions from other categories and missed two actual transfers. A useful next step is to compare the misclassified Initial Access and Malware Deployment examples with correct transfers. Check whether shared command patterns explain the confusion, then evaluate any feature changes on fresh labelled data. The matrix identifies where to investigate, not the cause of the errors.

### 6.3 Where the numbers come from and what they change

1. During training, [`train_random_forest()`](ml_engine/train_model.py) fits the model on the training split and calls `clf.predict(X_test)` on the held-out sessions.
2. [`evaluate_predictions()`](ml_engine/evaluate_model.py) compares those predictions with the known labels using scikit-learn's `classification_report()` and `confusion_matrix()`. Undefined ratios are reported as zero. The training pipeline saves the results in `ml_engine/models/evaluation_metrics.json`.
3. [`page_ml_performance()`](dashboard/app.py) reads the saved `classification_report`, rounds the three scores to four decimal places and displays support as an integer. The PDF uses the overall evaluation summary.

**The table evaluates the model; it does not control the honeypot.** A new SSH login can change the monitoring feed, but it does not supply a verified label or recalculate these metrics. The table changes when the saved evaluation is updated. The Tool Transfer precision of 84.85% describes a group of test predictions, not the confidence of a new session. The deployed `0.40` fallback is applied separately during inference.

A **macro average** gives each category equal weight. A **weighted average** gives more weight to categories with greater support. They match in this evaluation because all ten categories have 30 test sessions each. On an imbalanced dataset, a high weighted average could hide poor recall for a rare but important category.

## 7. Important functions and source files

| Source | Function or method | Role in the workflow |
|---|---|---|
| [Collector](backend/log_collector.py) | `collect_new_lines()` | Reads new log records and advances the checkpoint |
| [Parser](backend/log_parser.py) | `parse_line()`, `group_by_session()` | Normalizes events and reconstructs session batches |
| [Orchestrator](backend/main.py) | `run_log_tail()`, `ingest_new_logs()`, `process_session()` | Polls, merges history, predicts and persists decisions |
| [Feature extractor](backend/feature_extractor.py) | `extract_session_features()`, `extract_from_commands()` | Computes the numeric inputs |
| [Preprocessing](ml_engine/preprocess.py) | `prepare_feature_matrix()` | Aligns feature order and handles missing values |
| [Training](ml_engine/train_model.py) | `train_random_forest()` | Fits and exports the classifier |
| [Evaluation](ml_engine/evaluate_model.py) | `evaluate_predictions()` | Computes the confusion matrix and class metrics |
| [Prediction](ml_engine/predict_attack.py) | `predict_from_features()` | Produces raw and final categories, probabilities and risk |
| [Mapping](adaptive_engine/state_mapper.py) | `map_prediction()` | Converts labels and command context into states and actions |
| [Decision engine](adaptive_engine/decision_engine.py) | `decide()`, `_select_response_mode()` | Queries the policy, updates Q-values and chooses the response |
| [Q-Cowrie](qcowrie/q_cowrie/q_engine.py) | `select_action()`, `update()`, `calculate_reward()` | Implements action selection, learning and reward calculation |
| [Deception](adaptive_engine/deception_manager.py) | `apply()`, `_write_overlay_file()` | Simulates responses and writes selected decoys |
| [Storage](storage/database.py) | `upsert_session()`, `insert_command()`, `get_overview_metrics()` | Stores session summaries, deduplicates commands and computes totals |
| [Monitoring](dashboard/monitoring.py) | `page_overview()`, `page_live_monitoring()` | Shows aggregate counts and refreshable feeds |
| [Dashboard](dashboard/app.py) | `main()`, `page_attacker_sessions()` | Routes pages and supports session inspection |
| [Reporting](reports/report_generator.py) | `generate_honeypot_report()` | Builds the PDF from SQLite and model metrics |

## 8. Database and dashboard

The [SQLite schema](storage/schema.sql) separates observations, predictions and decisions so an analyst can trace how a summary was produced.

| Table | Unit of information |
|---|---|
| `attackers` | Aggregate activity for a source IP; not a verified identity |
| `sessions` | Latest summary for one SSH session, including login counts |
| `commands` | A recorded command with state, action and technique metadata |
| `attack_predictions` | A prediction snapshot, raw top class, confidence and fallback flag |
| `ml_classifications` | Feature values and class probabilities for a classification |
| `q_learning_decisions` | State transition, observed and selected actions, Q-values and reward |
| `adaptive_responses` | Response mode, strategy, simulated changes and delay metadata |
| `system_events` | Application audit messages, not SSH authentication events |

### Which page answers which question?

| Page | Best use |
|---|---|
| Overview | Compare total sessions, source IPs, failed logins and elevated-risk sessions |
| Live Attack Monitoring | Switch between Logins, Commands and Responses; optionally poll SQLite every five seconds |
| Attacker Sessions | Filter by source IP, then inspect one session's commands, transitions and responses |
| Attack Classification | Compare raw predictions, confidence and fallback decisions |
| Machine Learning Performance | Inspect the saved test results, confusion matrix and feature importance |
| Q-Learning Analysis | Inspect the Q-table, preferred actions, transition flow and decision history |
| Dynamic Deception Activity | Review recorded response modes and strategy metadata |
| Attack Timeline | Examine commands over time by source IP or session |
| Reports and Analytics | Generate a PDF summary and inspect system audit messages |

The login feed covers the latest **100 sessions with authentication activity** matching the optional source IP filter. Its counters refer to the displayed rows. Overview totals cover the database. The login time column shows the last session event, not each password attempt's timestamp. Use protected raw logs if exact event timing is needed.

The PDF summarizes overall metrics, risk and classification, source IP activity, recent sessions, responses and model evaluation. It is not a complete packet capture or a full chronological transcript.

## 9. Suggested five-minute college demonstration

Use the existing Docker deployment on the Linux Mint VM. No local Python server is required for the presentation. See the [deployment guide](README.md) for setup.

| Time | Demonstration | Evidence to point out |
|---|---|---|
| 0:00–0:45 | Explain the problem and show the architecture | Cowrie collects events; the backend analyzes them; the dashboard reads SQLite |
| 0:45–1:45 | Open Live Attack Monitoring → Logins | Compare failed attempts and session counts using the worked example or authorized lab records |
| 1:45–2:30 | Filter Attacker Sessions by the lab IP | Show how a login-only session differs from a session with commands |
| 2:30–3:30 | Open Attack Classification and Q-Learning Analysis | Distinguish the predicted category, observed action, policy selection and reward |
| 3:30–4:15 | Open Dynamic Deception Activity | Explain which changes are simulated and which require Cowrie-side verification |
| 4:15–5:00 | Show model evaluation and the PDF summary | State the synthetic test size, accuracy and limitations |

**If unexpected activity appears:** Older setup versions imported five example sessions. The current setup makes that optional with `./setup.sh --demo`; it does not remove previous data. Compare timestamps and source IPs before attributing a record to Kali. Do not reset the database simply to clear the screen.

**If a login is missing:** First verify that the VM's port 22 is mapped to Cowrie rather than administrative SSH. Then check the Cowrie event, backend ingestion, shared SQLite database and dashboard refresh in that order. Do not display raw credentials or unredacted logs during a presentation.

## 10. Verification, risks and future work

The project contains **16 test functions across six project test modules** at the time of this review. This is a source inventory, not a claim that every test passed on the VM.

| Test area | What the code checks |
|---|---|
| [Log processing](tests/test_log_processing.py) | Incremental collection, rotation, malformed records, grouping and features |
| [ML](tests/test_ml_engine.py) | Dataset generation, training, inference, fallback and evaluation |
| [Adaptive decisions](tests/test_adaptive_decision.py) | Category mappings, state tracking and Q-value updates |
| [Dynamic adaptation](tests/test_dynamic_adaptation.py) | Virtual filesystem changes, overlay path checks and a loopback simulator session |
| [Storage and dashboard](tests/test_storage_pipeline_reports.py) | Persistence, multiple polls, login-only records, PDF output and dashboard navigation |
| [End-to-end workflow](tests/test_end_to_end_workflow.py) | Python SSH simulator through ingestion, SQLite, PDF and dashboard; not a Docker Cowrie integration test |

### Priorities for the next iteration

1. **Verify the deployed path.** Compare Cowrie event counts with SQLite and the dashboard across several polling intervals, log rotation and restarts. Measure event-to-display latency.
2. **Improve ingestion reliability.** The collector saves its checkpoint before the entire batch is persisted. A crash between those steps can skip records. Couple checkpoint advancement to successful processing and test recovery.
3. **Protect the dashboard and logs.** Restrict management access, minimize retention and treat raw Cowrie logs and command strings as sensitive. Removing selected password fields from parsed data does not sanitize the original files.
4. **Evaluate model generalization.** Measure per-class errors on independent data and report how often the classifier falls back to unknown.
5. **Evaluate adaptation separately.** Compare a fixed response policy against the adaptive policy under the same controlled conditions. Measure session duration, useful events per session and false interventions. Do not use accumulated reward alone as the outcome.

## 11. Viva questions and short answers

**Why combine Random Forest and Q-learning?** The classifier estimates which category best describes the evidence. The Q-table estimates values for state–action pairs. Rules combine these outputs with command context to select a response mode.

**Why use a Random Forest instead of a neural network?** The input is a small, structured set of counts and ratios. A forest is a practical baseline with feature importance and modest training requirements. No comparative experiment here establishes that it is the best model.

**Why are there ten classes but only eight states?** The supervised taxonomy is more detailed than the reused Q-Cowrie state space. Several categories share a state, so the project retains the original classification alongside the mapped state.

**Why might there be more predictions than sessions?** A session can generate several predictions as new activity is ingested. The session table stores its latest summary; the prediction table retains snapshots.

**Does 95.67% accuracy mean the honeypot stops 95.67% of attacks?** No. It means the stored model matched 287 of 300 synthetic test labels. The experiment did not measure prevention.

**What did this project add to Cowrie?** It connects Cowrie telemetry to a supervised classifier, Q-Cowrie decision logic, persistent session analytics, a monitoring interface and PDF reporting. The underlying SSH emulation and Q-learning engine are reused components.

## 12. Conclusion

The strongest demonstration is a traceable session: show the login evidence, explain how it became features, identify the model's prediction and inspect the recorded decision. The project makes those steps visible in one place. The next research question is whether applying the selected responses inside Docker Cowrie improves measurable outcomes compared with a fixed policy.

### References

- [Cowrie documentation](https://docs.cowrie.org/) — SSH emulation and event logging.
- [Q-Cowrie repository](https://github.com/shreyasmene06/QCowrie) and [bundled license](qcowrie/LICENSE) — reused reinforcement-learning implementation.
- [scikit-learn RandomForestClassifier](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html) — classifier behavior and parameters.
- [MITRE ATT&CK](https://attack.mitre.org/) — technique definitions and terminology.
- [Compose configuration](docker-compose.yml) and [Cowrie configuration](docker/cowrie.cfg) — deployment-specific ports, paths and service roles.
