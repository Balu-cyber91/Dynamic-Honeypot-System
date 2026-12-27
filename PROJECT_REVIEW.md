# AI-Driven Dynamic SSH Honeypot

**College project review | SSH monitoring, machine learning and adaptive deception**

## 1. Abstract and presentation guide

**Opening example:** Three failed SSH logins can produce zero shell commands. If you look only at the command timeline, you might think nothing happened. This project counts the login attempts, checks whether the pattern continues across connections, and shows which defensive checks an administrator can make. It can do that even when the classifier is uncertain.

The system reconstructs SSH sessions, converts each session into 25 numerical features and uses a Random Forest to estimate one of ten behavior categories. Q-Cowrie supplies a separate learning mechanism for state and action values. The dashboard brings together the recorded events, predictions, decisions and recommended precautions. An optional virtual shell can also change the response a connected lab client receives.

**Measured result:** The saved classifier matched **287 of 300 held-out synthetic sessions (95.67%)**. This measures agreement with generated labels. It does not measure the percentage of attacks prevented or the effectiveness of deception.

| Reviewer’s question | Where to look |
|---|---|
| What problem does this solve? | [Objectives](#2-problem-statement-and-objectives) and [comparison with Cowrie](#4-standard-honeypot-versus-this-project) |
| Which components run on the VM? | [System architecture](#3-system-architecture) |
| Where did the data come from? | [Dataset and features](#5-dataset-and-feature-engineering) |
| How does the algorithm learn and predict? | [Random Forest](#6-how-random-forest-works) and [Q-learning](#7-how-q-learning-influences-responses) |
| How reliable is the result? | [Evaluation](#8-evaluation-and-interpretation) |
| What should I show on screen? | [Five-minute demonstration](#11-five-minute-demonstration) and [viva questions](#13-viva-questions-and-short-answers) |

## 2. Problem statement and objectives

Consider a student who enters three incorrect passwords and disconnects. A command-only dashboard may show nothing because the student never reached a shell. Counting connections can also be misleading: a single connection can contain several login attempts.

The project addresses four questions:

1. **What happened?** Correlate authentication, command and connection events by session ID.
2. **What does it resemble?** Classify the accumulated activity and retain confidence and alternative class scores.
3. **How did the system decide?** Record the mapped state, observed action, selected action, reward and response strategy.
4. **Can a reviewer verify the explanation?** Connect dashboard summaries to session records and distinguish observed events from model predictions.

The scope is an authorized SSH laboratory. It does not include host intrusion prevention, attribution of real people or proof that a particular deception strategy reduces harm.

## 3. System architecture

In the existing modes, the authorized lab client connects to **port 2222** on the Linux Mint VM. The default Cowrie mode and optional adaptive shell use the same analysis pipeline and dashboard. The additional gateway mode in §3.3 puts a signed identity check in front of the adaptive shell. It requires a free gateway address and does not change Mint administrative SSH.

```mermaid
flowchart TD
    A[Lab SSH client] --> B{Which deployment is running?}
    B -->|Default| C[Cowrie answers the client]
    C --> D[JSONL log and incremental collector]
    B -->|Adaptive| E[AsyncSSH virtual shell]
    D --> F[Backend reconstructs the session]
    E -->|Inline event| F
    F --> G[25 features and Random Forest]
    G --> H[State mapping and Q-learning]
    H --> I[Deception manager]
    I -->|Adaptive mode only| J[Virtual reply to client]
    I --> K[SQLite session and decision records]
    K --> L[Dashboard on port 8501]
    K --> M[Cross-session login checks]
    M --> L
    N[Saved model evaluation] --> L
    L --> O[PDF report]
```

**How to read the diagram:** Follow the left branch to explain what happens after Cowrie logs an event. Follow the adaptive branch to explain how a command can change a virtual reply. At the bottom, the dashboard reads two different kinds of evidence: current session records from SQLite and historical test results from a JSON file. The precaution rules read login counts directly, so the classifier cannot suppress those checks.

### 3.1 Adaptive Docker mode: decisions before a reply

With `docker-compose.adaptive.yml` layered over the base file, only the backend and dashboard run. The backend receives SSH on container port 2222. `CowrieJsonLogger.emit()` writes an audit record and sends the same event to `HoneypotPipeline.process_live_event()`. The pipeline reconstructs cumulative features, predicts a class and selects a Q-Cowrie strategy. For each command, `DeceptionManager.apply()` generates a reply against that connection's virtual filesystem. The pipeline records that decision in SQLite and returns the reply to AsyncSSH without a second classification pass. The handler waits asynchronously for at most three seconds of policy delay. The audit log is not polled, preventing double counting. A crash between logging and persistence can still leave gaps.

The dashboard marks inline command decisions as **Live virtual shell**. This means reply generation, not confirmation of delivery. Session filesystem changes disappear on disconnect; historical evidence and learned Q-values persist. These changes do not alter the VM's hardware, firewall or real filesystem. See [VM deployment instructions](README.md#live-adaptive-ssh-on-the-linux-mint-vm).

### 3.2 Default Cowrie mode: analysis after the event

| Service | Responsibility | Interface |
|---|---|---|
| `cowrie` | Accepts SSH connections and emits events | VM TCP `2222` → container TCP `2222` |
| `backend` | Runs `--mode tail`, processes new records and persists decisions | Reads `cowrie_logs` through `/app/logs` with a read-only mount |
| `dashboard` | Presents session evidence, model evaluation and reports | VM TCP `8501` → container TCP `8501` |

The backend and dashboard share `storage/honeypot.db`. The backend saves its log checkpoint in `storage/collector_state.json`. The dashboard also reads the Q-table and the saved evaluation report. These are different sources: a new SSH session can change observed counts without changing the model's test accuracy.

**Deployment boundary:** By default, Docker publishes both ports on all IPv4 interfaces. Set `DASHBOARD_BIND_IP=127.0.0.1` in `.env` for VM-only dashboard access. Use an isolated VM network and restrict dashboard access to trusted reviewers. The honeypot uses VM port 2222 in both modes. Leave administrative SSH on port 22 unchanged.

### 3.3 Optional gateway: separate access control from behavior analysis

**Research question:** Can an SSH endpoint separate authorized sessions from decoy telemetry without relying on the connecting IP or the classifier? The proposed advantage is measurable: the same registered key should reach the same user account from two addresses, while another key at the same address must not inherit access.

```mermaid
flowchart TD
    A[SSH gateway on dedicated port 22] --> B[Check username and public-key registry]
    B -->|No active registration| H[Pinned adaptive decoy on 2222]
    B -->|Registered name| C[Allow public key retries]
    C -->|Matching key| D[AsyncSSH verifies signature]
    D -->|Invalid| C
    C -->|Guest method selected| H
    C -->|Client stops retrying without fallback| E[No backend access]
    D -->|Verified| F{Recheck registration}
    F -->|Active pair| G[Pinned private SSH server on 2223]
    F -->|Policy changed to deny| E
    G --> I[Matching non-root account and dedicated service key]
    H --> J[Decoy events and 25 features]
    J --> K[Random Forest and Q-Cowrie]
    C --> L[Separate gateway audit]
    E --> L
    F --> L
    L --> M[Dashboard Gateway feed]
    K --> N[Honeypot database and precautions]
```

**Authentication versus authorization.** Offering a public key is not proof of possession. AsyncSSH verifies a signature over the SSH session authentication request. The application checks the username and fingerprint against the registry again after verification and before relaying a channel. A rejected first offer does not force a registered user into the decoy. If there are no active keys for a name, the gateway admits only a guest to the virtual shell. For active names the client can switch to a prompt-free keyboard-interactive guest method after unsuccessful key attempts. This discards any prior key candidate. Clients that refuse that fallback may disconnect. A revoked key never authorizes real access. IP, risk and Q-values never authorize access.

**Two SSH connections, not transparent pass-through.** The gateway terminates the client connection. It pins the destination host key and uses a different gateway-generated credential per real backend account. Only the dedicated relay credential may pass the original IP, username and connection ID into the decoy. If either backend rejects authentication or host verification fails, the gateway does not try the other destination. It does not request user passwords or private keys. The gateway itself must be trusted because it handles plaintext session streams and holds backend service credentials.

**Data separation.** The operator registry and `gateway_events` audit database are independent of the eight honeypot tables. **Live Attack Monitoring → Gateway** distinguishes rejected key offers, unverified disconnects, verified decisions and successful backend connections. Real shell commands do not feed the classifier. Failed gateway offers are not converted into Cowrie password failures. A decoy login represents a virtual guest. The gateway signs the relay identity, but the original guest username is not verified. Check `connected` / `real` or `connected` / `honeypot` in the Gateway feed, not just the shell prompt. The existing 95.67% test accuracy says nothing about gateway security.

**Proposed experiment, not a measured result.** In a VM-only trial, record the intended identity, observed route, backend account, audit ID and presence of a decoy record for each test. Report unauthorized real connections divided by untrusted trials, real sessions present in decoy telemetry divided by authorized trials, authorized success rate, and median and p95 added connection latency versus direct access. Distinguish policy rejection from backend outage. A zero-error finite trial is not a security proof. Unknown names with unrelated keys may include legitimate typing errors, and registered names can be inferred from behavior. This mode does not capture password-only sessions or support every SSH channel type. Deployment and the test matrix are in the [gateway lab guide](docs/SSH_GATEWAY.md).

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

### 4.1 Main advantage: precautions even when the model is uncertain

The dashboard separates **what was observed** from **what was predicted**. [`session_precautions()`](dashboard/monitoring.py) combines the evidence below with a fixed list of defensive recommendations. These rules run when the dashboard reads the data. They do not retrain the classifier, change its score or modify the VM firewall.

| Evidence | What the reviewer sees | Suggested check |
|---|---|---|
| At least three failures in one session | Failed and successful login counts, even with zero commands | Check authentication logs and rate limits on the real service. |
| Both failed and successful logins in one session | The two counts, without assuming which happened first | Compare the activity with authorized access. A decoy login is not a login to the host. |
| At least three failures across two or more sessions from one IP in the rolling window | Total failures and number of contributing sessions | Compare usernames and timestamps; consider shared networks. |
| A classified behavior such as Persistence | The model label and a category-specific precaution | Compare scheduled tasks, services and authorized keys with a trusted baseline. |

In **Live Attack Monitoring → Precautions**, the dashboard checks authentication counts independently of the classifier. Compare three connections from the same IP, each with one failed login and last activity at 10:00, 10:03 and 10:06. A raw Cowrie log contains separate events. The third session’s dashboard entry highlights **three failures across three sessions** and recommends checking timestamps and usernames before restricting access. This still works if every individual prediction falls back to `Benign or Unknown Activity`.

The ten-minute window uses session last-event times and sums session totals, so it does not prove that every password attempt occurred inside ten minutes. Shared IPs are not proof of identity. Recommendations are fixed defensive checks, not automatic blocking or proof of compromise. This is an advantage over reading uncorrelated logs, not a claim that no other honeypot offers similar analysis.

### 4.2 Worked example: three failed passwords, no shell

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

### 4.3 Worked example: what changes in a virtual session?

Suppose an authenticated session contains system-information queries followed by activity classified as **Resource Hijacking**. This is a conditional example, not a measured prediction.

1. The classifier assigns a category. The risk lookup maps Resource Hijacking to **Critical**.
2. The mapper associates it with `S5_RESOURCE_HIJACKING`, `A6_RESOURCE_MANIPULATION` and technique `T1496`.
3. The reward function assigns `+5` to observed action A6. The policy-selected action may be different.
4. The strategy `throttle_cpu_profile_and_block_pool` calls `VirtualFilesystem.set_cpu_profile()` to change the simulated CPU from four cores to one.
5. In the **Python simulator**, a subsequent allowed `lscpu` query can show one virtual core. The host CPU is not throttled.
6. In **default Cowrie mode**, the backend changes its own in-memory representation. The dashboard can show a strategy record, but this does not establish that the connected Cowrie client saw a different CPU or that any network traffic was blocked.

This distinction is the most important point to demonstrate accurately. Default Cowrie mode demonstrates adaptive **analysis and decision recording**. Adaptive Docker mode also applies those decisions to virtual shell replies.

## 5. Dataset and feature engineering

### 5.1 Collection and session reconstruction

Cowrie emits JSON Lines (JSONL): each line represents an event. `LogCollector.collect_new_lines()` tracks a byte offset, checks for rotation or truncation and uses SHA-256 line digests to suppress duplicates. `CowrieSessionLogParser.parse_line()` normalizes fields and removes selected top-level secret keys from the parsed metadata. `group_by_session()` orders events and derives login counts, usernames, duration and closure status.

The pipeline merges earlier session history with new batches. A **session** is identified by its session ID; a **source IP** may represent several sessions or several people behind one gateway. Session counts, command counts, prediction counts and response counts therefore need not match.

### 5.2 Training data versus live data

**How to explain it in a viva:** “I use supervised learning to answer *what kind of activity does this session resemble?* Each training example represents one synthetic SSH session, summarized by 25 numbers and paired with one known label. A Random Forest learns to distinguish ten labels. During monitoring, the same extractor summarizes the evidence collected so far. A separate Q-learning engine and response rules use the prediction to decide how the virtual environment should respond.”

```mermaid
flowchart TD
    A[Labelled synthetic sessions] --> B[Shared feature extractor]
    B --> C[CSV with features and labels]
    C --> D[Validate and align columns]
    D --> E[Stratified split]
    E --> F[900 training rows]
    E --> G[300 test rows]
    F --> H[Fit Random Forest]
    H --> I[Saved model bundle]
    H --> J[Evaluate predictions]
    G --> J
    J --> K[Saved metrics for dashboard and PDF]
    L[Observed SSH events] --> M[Reconstruct session so far]
    M --> N[Same extractor and column alignment]
    N --> O[Predict class scores]
    I --> O
    O --> P[Confidence fallback and risk lookup]
    P --> Q[State mapping and adaptive decision]
```

### 5.3 Data sources and labels

| Data source | Unit of observation | Purpose |
|---|---|---|
| [Synthetic training CSV](ml_engine/dataset/synthetic_honeypot_sessions.csv) | One labelled session per row | Fit and evaluate the supervised classifier. The label is assigned by the generator, not verified by a human analyst. |
| [Q-Cowrie sample JSONL](qcowrie/data/sample_cowrie.json) | One event per line | Estimate transitions for offline Q-learning. This is a different input from the classifier CSV. |
| `storage/honeypot.db` | Sessions, commands, predictions and decisions | Store observations and model outputs. Predicted labels are not automatically reused as training labels. |
| `storage/samplehoneypot.db` | 100 staged demonstration sessions | Populate the dashboard for presentation. Its scores are illustrative, not results of the classifier evaluation. |

The saved CSV contains **1,200 rows × 27 columns**: 25 numeric predictors, one `label` target and one `data_source` field (`synthetic_demo`). Each of the ten classes in §7.1 has exactly **120 rows**. The learning task is **single-label multiclass classification**: a session can contain several kinds of behavior, but each row has one target. There is no separate eleventh class for uncertainty.

### 5.4 How synthetic sessions are generated

[`generate_dataset()`](ml_engine/generate_synthetic_dataset.py) uses a seeded pseudo-random generator (default `42`). For each class, `simulate_session_sample()` chooses a sequence from a class-specific pool of command **strings**. It does not run those commands. It samples authentication and timing fields, calls `extract_from_commands()`, adds the original label and source, then the generator shuffles all rows and writes the CSV.

| Generator branch | Failed logins | Successful logins | Distinct usernames | Duration in seconds |
|---|---:|---|---:|---:|
| Brute Force | 4–60 | 1 with 25% probability, otherwise 0 | 2–12 | 3–45 |
| Initial Access | 1–7 | 1 | 1–4 | 4–35 |
| Benign or Unknown Activity | 0–2 | 1 | 1 | 2–40 |
| Other seven classes | 0–5 | 1 | 1–3 | 6–180 |

The generator adds ordinary activity to non-Brute Force sequences with probability 45%. Some classes receive other overlapping behaviors with probabilities of 20–35%. In a separate 5% branch, it replaces the command sequence with one from a small set of alternative pools **without changing the target or metadata rules**. The replacement may even come from the same class, so 5% is not a measured mislabelling rate. The synthetic event count adds two events for connection and closure.

**A real row from the saved CSV:** Line 18, counting the header, is labelled `Brute Force`. It contains 18 failed logins, zero successes, 12 distinct usernames, 44.16 seconds and no commands. Its event count is `18 + 0 + 0 + 2 = 20`; failure ratio is `18 / 18 = 1`. All command-derived features are zero. This is the generator's label, not a claim that the model predicted this particular row correctly or that it belonged to the test split.

Compare that row with the three-failure example in §4. **Three failures are below the generator's minimum of four for Brute Force.** The dashboard should still count all three. The model has no hard rule that three failures must receive a particular label.

### 5.5 Feature extraction: what the 25 inputs mean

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

**How the counts are calculated.** The extractor trims surrounding whitespace and drops empty or non-string commands. Distinct commands use exact, case-sensitive strings. Most behavior matches use case-insensitive regular expressions. An individual pattern counter increments at most once per command, even if it matches twice. The independent counters are not percentages and need not sum to the command count.

| Positions in `FEATURE_COLUMNS` | Calculation or evidence |
|---|---|
| 1–4 | Count events, retained commands `C`, distinct command strings `U`, and `U / max(C, 1)`. Events also include supported non-command activity. |
| 5–6 | Duration `D` is nonnegative elapsed time in seconds. Rate is `60 × C / max(D, 1)`. The one-second floor avoids division by zero, but very short sessions can still show high rates. |
| 7–10 | Count failures `F`, successes `S`, `F / max(F + S, 1)` and distinct usernames. A zero ratio alone cannot distinguish no attempts from all successes. |
| 11–12 | Mean and maximum character lengths of trimmed commands. Both are zero when there are no commands. |
| 13–15 | Count commands matching system discovery, access-related activity or privilege-related patterns, respectively. A match describes text, not a successful action. |
| 16–18 | Count transfer, deployment and persistence indicators. Their patterns can overlap. |
| 19–21 | Count resource hijacking, data exfiltration and evasion indicators. Evasion is an input feature, not a separate prediction class. |
| 22–25 | Count commands flagged by Q-Cowrie's indicator check, containing chaining or redirection, containing a recognized URL, or matching a benign pattern without a malicious flag. `url_count` counts commands containing URLs, not individual addresses. |

**Work through a session by hand.** Suppose a 30-second session starts and closes, has one failed and one successful login for the same username, and contains `pwd`, `pwd`, `date`. It has 7 events, 3 commands and 2 unique strings. The uniqueness ratio is `2/3 = 0.6667`; the rate is `60 × 3 / 30 = 6` commands/minute; the failure ratio is `1/2 = 0.5`. Command lengths are 3, 3 and 4, so the mean is `3.333` and maximum is `4`. Assuming no indicator flags, the complete vector in the order above is:

```text
Activity and timing:  7, 3, 2, 0.6667, 30, 6
Authentication:       1, 1, 0.5, 1
Command lengths:      3.333, 4
Behavior counters:    0, 0, 0, 0, 0, 0, 0, 0, 0
Other indicators:     0, 0, 0, 3
```

This example explains the input, not a measured prediction. The forest receives counts and ratios, not raw command text, IP addresses, passwords, usernames or session IDs. It cannot distinguish two command orders that produce the same vector. The session history in SQLite retains information the model does not see.

### 5.6 Preprocessing: how a CSV becomes `X` and `y`

1. [`load_labelled_dataset()`](ml_engine/preprocess.py) checks that the file exists, contains rows and has a label column. It strips surrounding whitespace from labels and keeps only exact matches to the ten canonical classes. An invalid label is **dropped**, not converted to the benign class. No valid rows means an error.
2. `prepare_feature_matrix()` selects the expected feature names in order. It converts values to `float64`, fills missing columns with zeros and replaces nonnumeric values, missing values and positive or negative infinity with zero. Extra fields are ignored. A missing sensor can therefore look like an observed zero; validate schema changes before deployment.
3. `preprocess_dataset()` returns **`X`: 1,200 × 25 numeric values** and **`y`: 1,200 class strings** for this CSV. Neither `label` nor `data_source` is in `X`. This prevents feeding the answer or source tag directly into training.
4. The pipeline does not standardize features, tokenize command text, oversample classes or apply PCA. Trees compare individual columns against learned thresholds, so seconds and counts need not share a scale. The current cleaning rules use fixed constants, not averages estimated from test rows.

## 6. How Random Forest works

A **decision tree** is a sequence of questions about the features. A **Random Forest** trains many different trees and averages their predictions. Here the input is a session summary, not an individual password, an IP address or a raw command. The output is a score for each of ten classes.

### 6.1 Training: which rows are used?

[`train_random_forest()`](ml_engine/train_model.py) calls `train_test_split(..., stratify=y, test_size=0.25, random_state=42)`. Stratification preserves the label proportions: each class supplies 90 training and 30 test sessions. `X_train` has shape `(900, 25)` and `X_test` has shape `(300, 25)`. Only the training rows and labels enter `fit()`. The saved report represents **one held-out split**, not cross-validation or a separate real-world validation study.

| Training choice | Value or rationale |
|---|---|
| Algorithm | Random Forest, an ensemble of decision trees suited to tabular counts and ratios |
| Default configuration | 200 trees, maximum depth 16, balanced class weights, random seed 42 |
| Evaluation split | Stratified 75% training and 25% testing |
| Saved bundle | `ml_engine/models/rf_attack_classifier.joblib` stores the estimator, feature names, classes and training timestamp |
| Prediction | Average class probabilities across trees; select the highest-scoring class |
| Fallback | Below `0.40`, return `Benign or Unknown Activity` while retaining the raw top category and confidence |

### 6.2 How one decision tree learns a question

1. **Sample the rows.** Each tree draws a bootstrap sample from the 900 training rows. Sampling with replacement means some rows appear multiple times and others are absent from that tree.
2. **Consider different features.** At each split the default candidate count is `sqrt(25) = 5`. Randomizing both rows and candidate features helps prevent the trees from all learning the same questions.
3. **Compare thresholds.** The tree tests questions such as “Is the failed-login count at most 3.5?” against the labelled rows. It prefers a split that makes the child groups less mixed. The developer does not supply a fixed list of tree thresholds.
4. **Repeat and stop.** The tree continues until a stopping condition is met, such as a pure node, insufficient samples or depth 16. A terminal group is a **leaf**. Its weighted class proportions become the tree’s scores for future rows reaching that leaf.

#### Worked calculation: Gini impurity

Consider **eight invented training rows** representing just two classes. The following split illustrates the training algorithm; it is not a threshold extracted from the fitted model or the dashboard’s three-failure rule.

```mermaid
flowchart TD
    A[Eight rows: four Brute Force and four Initial Access] --> B{Failed logins at most 3.5?}
    B -->|Yes| C[One Brute Force and three Initial Access]
    B -->|No| D[Three Brute Force and one Initial Access]
    C --> E[Brute Force score 0.25]
    D --> F[Brute Force score 0.75]
```

Gini impurity measures how mixed the labels are: `Gini = 1 − Σ pᵢ²`, where `pᵢ` is the proportion of class `i` at a node. Assume equal weights in this example.

| Calculation | Result |
|---|---:|
| Parent: `1 − (4/8)² − (4/8)²` | 0.500 |
| Left child: `1 − (1/4)² − (3/4)²` | 0.375 |
| Right child: `1 − (3/4)² − (1/4)²` | 0.375 |
| Weighted child impurity: `(4/8 × 0.375) + (4/8 × 0.375)` | 0.375 |
| Improvement: `0.500 − 0.375` | **0.125** |

The split is useful because its children are less mixed than the parent. A different candidate with a larger reduction would be preferred. The implementation requires at least two samples to consider splitting a node. Balanced class weights are equal for this split because all ten classes have 90 training examples each. `n_jobs=-1` allows parallel computation.

### 6.3 How 200 trees produce one prediction

Imagine a new session with three failed logins. It follows the left branch in the example above. If that branch ends at a leaf, this tree gives Brute Force a score of `0.25`. Other trees may ask different questions about duration, login outcomes or command activity.

The table below uses **three illustrative trees and two classes** so the calculation can be checked by hand. The real forest uses 200 trees and ten classes.

| Class | Tree 1 | Tree 2 | Tree 3 | Mean score |
|---|---:|---:|---:|---:|
| Brute Force | 0.25 | 0.80 | 0.75 | `(0.25 + 0.80 + 0.75) / 3 = 0.60` |
| Initial Access | 0.75 | 0.20 | 0.25 | `(0.75 + 0.20 + 0.25) / 3 = 0.40` |

Brute Force wins with `0.60`. That is the **mean of the tree scores**, not the fraction of trees that chose it. Two of three hard votes would instead give `0.667`. Neither number is the saved model’s measured prediction for the login example in §4.

### 6.4 Runtime flow: from a score to a dashboard label

```mermaid
flowchart TD
    A[Align the 25 inputs] --> B{All inputs zero?}
    B -->|Yes| C[Return programmed baseline]
    B -->|No| D[Each tree returns ten class scores]
    D --> E[Average each class across 200 trees]
    E --> F[Keep raw winner and confidence]
    F --> G{Highest score below 0.40?}
    G -->|Yes| H[Flag uncertainty and use fallback label]
    G -->|No| I[Use winning class]
    H --> J[Look up risk from final label]
    I --> J
    C --> K[Return prediction record]
    J --> K
```

Three different numbers appear in this explanation. **3.5** is an invented tree split. **0.40** is the application’s default confidence threshold. **Three failures** is a dashboard precaution rule. Only the last of these triggers advice directly from the failure count.

### 6.5 Model files and prediction records

| Artifact | Contents and consumer |
|---|---|
| `ml_engine/models/rf_attack_classifier.joblib` | Fitted forest, feature order, class order and training timestamp. `AttackPredictor.load()` reads this bundle. Only load trusted Joblib files. |
| [Model metadata](ml_engine/models/model_metadata.json) | Model type, number of trees, columns, classes, dataset path, timestamp and summary scores. Useful for checking which model a report describes. |
| [Evaluation metrics](ml_engine/models/evaluation_metrics.json) | Test counts, aggregate scores, per-class report, confusion matrix and global feature importances. The dashboard reads these numbers; it does not retrain the model. |

`setup.sh` prepares the Random Forest only if the model bundle is missing or empty. Changing the CSV does **not** automatically update the classifier. After a deliberate retraining, keep the bundle, metadata and evaluation report from the same run together. The saved metadata and metrics share the timestamp `2026-12-09T09:30:40.969359Z`.

[`predict_from_features()`](ml_engine/predict_attack.py) builds a single-row DataFrame, aligns it to the saved column order, then pairs the `predict_proba()` results with the **bundle's class order**. The confusion matrix has its own `labels` order. Never interpret a numeric column position without its corresponding list of names.

| Example outcome | Raw top class | Highest score | Final class | Risk |
|---|---|---:|---|---|
| Accepted | Tool Transfer | 0.72 | Tool Transfer | High |
| Exactly at the default threshold | Initial Access | 0.40 | Initial Access | Medium |
| Uncertain | Tool Transfer | 0.37 | Benign or Unknown Activity | Low |

These scores are illustrative. The comparison uses the unrounded score and a strict `< 0.40` check. In the last row, `0.37` still describes the raw top class, **not** the probability of the fallback class. Risk is a fixed lookup from the final class, not a second trained model or a numeric risk score.

An all-zero vector follows a separate guard that returns the baseline category with score `1.0`. This is a programmed default, not evidence that the model is certain an event is harmless. Likewise, a low-confidence fallback should be interpreted as **uncertain**, not verified benign.

`HoneypotPipeline.process_session()` recomputes features from cumulative evidence. Default Cowrie mode can classify several events together in a polling batch; adaptive mode processes individual events inline. A live session can change category as evidence arrives. `sessions` holds its latest summary, `attack_predictions` retains the raw winner and fallback flag, and `ml_classifications` stores feature and probability snapshots. A new prediction does not rewrite the forest's learned splits.

## 7. How Q-learning influences responses

**Random Forest estimates a label. Q-learning updates a table of values. Response rules decide what to do.** The three steps share evidence, but optimize different things. The forest is not retrained by a Q-table update.

### 7.1 Mapping the ten classes to Q-Cowrie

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

### 7.2 Offline training and online updates

```mermaid
flowchart TD
    A[Sample Cowrie events] --> B[Estimate transition probabilities]
    B --> C[Offline simulation initializes Q-table]
    C --> D[Read values for previous session state]
    E[Class prediction and command context] --> F[Map observed action and next state]
    D --> G[Select preferred action]
    F --> H[Calculate reward for observed action]
    H --> I[Update observed state-action entry]
    I -->|Next decision| D
    G --> J[Apply response rules]
    F --> J
    J --> K[Record strategy and response mode]
```

**Different learning problem, different data.** The Random Forest learns from known class labels. The [offline Q-learning script](qcowrie/scripts/run_offline_training.py) instead parses sample Cowrie events, estimates next-state probabilities, saves `transition_matrix.json` and uses simulated episodes to initialize `q_table.json` in `qcowrie/models/`. The backend updates Q-values online, not the Random Forest. The classifier's 95.67% accuracy does not evaluate this policy.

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

### 7.3 Deception strategies and their limits

`DeceptionManager.apply()` combines a strategy with a response mode. It tracks which strategies have already been applied to each simulated session. Examples include staging decoy notes, creating a synthetic backup, changing the virtual CPU profile and generating simulated failure messages.

Some strategies also write files into `honeypot/honeyfs_overlay/`. Compose mounts this under Cowrie's `honeyfs/opt/deception`, not at the root of the emulated filesystem. File visibility depends on Cowrie's filesystem metadata and should be tested separately. A successful file write is not proof that a remote user can see it. The default backend also disables real delays, so recorded delay values are not measurements of client latency.

## 8. Evaluation and interpretation

Source: [saved evaluation metrics](ml_engine/models/evaluation_metrics.json). The stored run used **900 training sessions and 300 held-out synthetic sessions**, with 30 test examples per category. These figures were read from the artifact, not obtained by retraining during this review.

| Metric | Saved result | Interpretation |
|---|---:|---|
| Accuracy | 95.67% | 287 of 300 test labels matched |
| Weighted precision | 95.91% | Across classes, how often predictions of each class were correct, weighted by support |
| Weighted recall | 95.67% | Across classes, how many true examples were recovered, weighted by support |
| Weighted F1 | 95.69% | Support-weighted mean of the per-class precision–recall harmonic means |

**What the average hides:** Tool Transfer had the lowest F1 at **88.89%**, followed by Initial Access at **91.23%**. Brute Force and Privilege Escalation each scored **100%** on just 30 examples. The largest recorded feature importance was maximum command length (`0.1124`). This suggests checking whether the model relies on the structure of the synthetic templates rather than behavior that generalizes.

**What the experiment does not establish:** Both splits come from the same generator, so similar command patterns may occur in training and testing. The saved scores evaluate classifier labels, not Docker event delivery, dashboard latency, confidence calibration or deception effectiveness. The evaluation also does not directly measure the deployed confidence fallback. A stronger evaluation would hold out entire command families and later test on independently labelled sessions from an authorized environment.

### 8.1 How to read per-class evaluation metrics

On **Machine Learning Performance → Per-Class Evaluation Metrics**, each row answers two different questions about one category: **How often was the model right when it chose this label?** And **how many sessions with this label did it find?** Overall accuracy cannot answer either question for an individual category.

To score one category, treat it as the target and group the other nine categories together. A **true positive (TP)** is a correct match. A **false positive (FP)** is a session from another category incorrectly assigned to the target. A **false negative (FN)** is a target session assigned to another category. Here, a false positive can be another attack type, not necessarily harmless activity.

| Dashboard column | Calculation | What it tells the reviewer |
|---|---|---|
| Precision | `TP / (TP + FP)` | Of all predictions carrying this label, what fraction were correct? Low precision means many incorrect assignments. |
| Recall | `TP / (TP + FN)` | Of all test sessions that actually belonged to this category, what fraction did the model find? Low recall means many missed cases. |
| F1-Score | `2 × TP / (2 × TP + FP + FN)` | The harmonic mean of precision and recall. A high score requires both to be high. |
| Support | `TP + FN` | Number of test sessions with this true label. It is a count, not a percentage or a live traffic total. |

### 8.2 Worked example: why Tool Transfer has higher recall than precision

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

### 8.3 Where the numbers come from and what they change

1. During training, [`train_random_forest()`](ml_engine/train_model.py) fits the model on the training split and calls `clf.predict(X_test)` on the held-out sessions.
2. [`evaluate_predictions()`](ml_engine/evaluate_model.py) compares those predictions with the known labels using scikit-learn's `classification_report()` and `confusion_matrix()`. Undefined ratios are reported as zero. The training pipeline saves the results in `ml_engine/models/evaluation_metrics.json`.
3. [`page_ml_performance()`](dashboard/app.py) reads the saved `classification_report`, rounds the three scores to four decimal places and displays support as an integer. The PDF uses the overall evaluation summary.

**The table evaluates the model; it does not control the honeypot.** A new SSH login can change the monitoring feed, but it does not supply a verified label or recalculate these metrics. The table changes when the saved evaluation is updated. The Tool Transfer precision of 84.85% describes a group of test predictions, not the confidence of a new session. The deployed `0.40` fallback is applied separately during inference.

A **macro average** gives each category equal weight. A **weighted average** gives more weight to categories with greater support. They match in this evaluation because all ten categories have 30 test sessions each. On an imbalanced dataset, a high weighted average could hide poor recall for a rare but important category.

### 8.4 All ten classes in the saved evaluation

Each row has **30 true test examples**. Percentages below are rounded from `classification_report`, not from live sessions. One additional miss changes a class's recall by about `100 / 30 = 3.33` percentage points.

| Class | Precision | Recall | F1 | Correct / actual |
|---|---:|---:|---:|---:|
| Reconnaissance | 88.24% | 100.00% | 93.75% | 30 / 30 |
| Brute Force | 100.00% | 100.00% | 100.00% | 30 / 30 |
| Initial Access | 96.30% | 86.67% | 91.23% | 26 / 30 |
| Privilege Escalation | 100.00% | 100.00% | 100.00% | 30 / 30 |
| Tool Transfer | 84.85% | 93.33% | 88.89% | 28 / 30 |
| Malware Deployment | 96.43% | 90.00% | 93.10% | 27 / 30 |
| Persistence | 100.00% | 96.67% | 98.31% | 29 / 30 |
| Resource Hijacking | 96.67% | 96.67% | 96.67% | 29 / 30 |
| Data Exfiltration | 96.67% | 96.67% | 96.67% | 29 / 30 |
| Benign or Unknown Activity | 100.00% | 96.67% | 98.31% | 29 / 30 |

Reconnaissance illustrates why both metrics matter. The model found every actual example, but also assigned that label to four sessions from other classes: `30 / 34 = 88.24%` precision. Initial Access had the lowest recall, missing four of its 30 true examples. That is a different weakness from Tool Transfer's five false positives.

### 8.5 Feature importance and data quality

The five largest saved `feature_importances_` values are `max_command_length` (0.1124), `privesc_cmd_count` (0.0777), `exfiltration_cmd_count` (0.0640), `recon_cmd_count` (0.0634) and `avg_command_length` (0.0613). These are normalized contributions to impurity reduction across the forest. **0.1124 does not mean maximum length explains 11.24% of an individual prediction.** Importance can favor features with many possible split points, and correlated features can share importance. No per-session explanation method is implemented here.

A direct inspection of the saved CSV found the following:

| Observation | Why it matters |
|---|---|
| All 1,200 numeric feature rows are distinct and finite. | No exact duplicate vector was found, but rows can still share the same command template with different durations. |
| `evasion_cmd_count` is zero in every row. | The model cannot learn a split on this feature from this dataset. A live nonzero value does not mean the forest learned how to interpret it. |
| `unique_command_ratio` is 1.0 in 1,143 rows. | Most synthetic sessions have no repeated commands. The saved importance rounds to zero; repeated-command behavior is poorly represented. |
| All 35 zero-command rows are labelled Brute Force. | Real sessions may end without commands for many reasons. A connection-only event is not necessarily malicious. |
| 149 rows contain more distinct usernames than failed plus successful logins. | The generator samples these fields separately. Under one username per login, those combinations are inconsistent. Numeric cleanup alone does not fix them. |

**How to improve the experiment:** Generate login events first and derive username counts from them. Include ordinary disconnects, incomplete sessions and more diverse command patterns. Keep related templates and snapshots of the same session together when splitting data. Use a validation split to choose the confidence threshold, then compare raw and fallback-adjusted predictions on a separate test set. Report how often the classifier abstains, and evaluate independently labelled lab sessions before claiming real-world accuracy. These are proposed experiments, not completed results.

## 9. Important functions and source files

| Source | Function or method | Role in the workflow |
|---|---|---|
| [Collector](backend/log_collector.py) | `collect_new_lines()` | Reads new log records and advances the checkpoint |
| [Parser](backend/log_parser.py) | `parse_line()`, `group_by_session()` | Normalizes events and reconstructs session batches |
| [Orchestrator](backend/main.py) | `run_log_tail()`, `ingest_new_logs()`, `process_session()` | Polls, merges history, predicts and persists decisions |
| [Feature extractor](backend/feature_extractor.py) | `extract_session_features()`, `extract_from_commands()` | Computes the numeric inputs |
| [Dataset generator](ml_engine/generate_synthetic_dataset.py) | `simulate_session_sample()`, `generate_dataset()` | Creates labelled feature rows and writes a shuffled CSV |
| [Preprocessing](ml_engine/preprocess.py) | `load_labelled_dataset()`, `prepare_feature_matrix()`, `preprocess_dataset()` | Validates labels, aligns numeric columns and separates inputs from targets |
| [Training](ml_engine/train_model.py) | `train_random_forest()` | Fits and exports the classifier |
| [Evaluation](ml_engine/evaluate_model.py) | `evaluate_predictions()` | Computes the confusion matrix and class metrics |
| [Prediction](ml_engine/predict_attack.py) | `predict_from_features()` | Produces raw and final categories, probabilities and risk |
| [Mapping](adaptive_engine/state_mapper.py) | `map_prediction()` | Converts labels and command context into states and actions |
| [Decision engine](adaptive_engine/decision_engine.py) | `decide()`, `_select_response_mode()` | Queries the policy, updates Q-values and chooses the response |
| [Q-Cowrie](qcowrie/q_cowrie/q_engine.py) | `select_action()`, `update()`, `calculate_reward()` | Implements action selection, learning and reward calculation |
| [Deception](adaptive_engine/deception_manager.py) | `apply()`, `_write_overlay_file()` | Simulates responses and writes selected decoys |
| [Storage](storage/database.py) | `upsert_session()`, `insert_command()`, `get_overview_metrics()` | Stores session summaries, deduplicates commands and computes totals |
| [Registry](gateway/registry.py) | `add()`, `revoke()`, `has_active_account()`, `matches()` | Registers keys, retains revocations and checks exact active username/key pairs |
| [Gateway](gateway/server.py) | `validate_public_key()`, `auth_completed()`, `relay()` | Separates key eligibility, verified identity and pinned backend access |
| [Gateway audit](storage/gateway_audit.py) | `record()` | Stores routing events, not commands, credentials or ML rows |
| [Monitoring](dashboard/monitoring.py) | `page_overview()`, `page_live_monitoring()`, `gateway_snapshot()` | Shows aggregate counts and refreshable feeds |
| [Dashboard](dashboard/app.py) | `main()`, `page_attacker_sessions()` | Routes pages and supports session inspection |
| [Reporting](reports/report_generator.py) | `generate_honeypot_report()` | Builds the PDF from SQLite and model metrics |

## 10. Database and dashboard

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
| Live Attack Monitoring | Switch between Logins, Precautions, Commands and Responses; optionally poll SQLite every five seconds |
| Attacker Sessions | Filter by source IP, then inspect one session's commands, transitions and responses |
| Attack Classification | Compare raw predictions, confidence and fallback decisions |
| Machine Learning Performance | Inspect the saved test results, confusion matrix and feature importance |
| Q-Learning Analysis | Inspect the Q-table, preferred actions, transition flow and decision history |
| Dynamic Deception Activity | Review recorded response modes and strategy metadata |
| Attack Timeline | Examine commands over time by source IP or session |
| Reports and Analytics | Generate a PDF summary and inspect system audit messages |

The login feed covers the latest **100 sessions with authentication activity** matching the optional source IP filter. Its counters refer to the displayed rows. Overview totals cover the database. The login time column shows the last session event, not each password attempt's timestamp. Use protected raw logs if exact event timing is needed.

The PDF summarizes overall metrics, risk and classification, source IP activity, recent sessions, responses and model evaluation. It is not a complete packet capture or a full chronological transcript.

## 11. Five-minute demonstration

Use the existing Docker deployment on the Linux Mint VM. No local Python server is required for the presentation. See the [deployment guide](README.md) for setup.

| Time | Demonstration | Evidence to point out |
|---|---|---|
| 0:00–0:45 | Explain the problem and show the architecture | Cowrie collects events; the backend analyzes them; the dashboard reads SQLite |
| 0:45–1:45 | Open Live Attack Monitoring → Logins | Compare failed attempts and session counts using the worked example or authorized lab records |
| 1:45–2:30 | Open Live Attack Monitoring → Precautions and filter by the lab IP | Show the observed login count separately from the ML label and explain the suggested defensive check |
| 2:30–3:30 | Show the training CSV and the tree diagram in §6.2 | Point to one feature, trace a branch, then explain why the forest averages 200 scores per class. |
| 3:30–4:15 | Open Dynamic Deception Activity | Explain which changes are simulated and which require Cowrie-side verification |
| 4:15–5:00 | Open Machine Learning Performance | Show 287 correct out of 300. Explain one error using the Tool Transfer row and column. |

**If unexpected activity appears:** Older setup versions imported five example sessions. The current setup makes that optional with `./setup.sh --demo`; it does not remove previous data. Compare timestamps and source IPs before attributing a record to Kali. Do not reset the database simply to clear the screen.

**If a login is missing:** First verify that the VM's port 2222 is mapped to the selected honeypot and the lab client used that port rather than administrative SSH. Then check the Cowrie event, backend ingestion, shared SQLite database and dashboard refresh in that order. Do not display raw credentials or unredacted logs during a presentation.

## 12. Verification, risks and future work

These modules document what the tests are designed to check. They are not evidence that a particular VM deployment passed the tests.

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

## 13. Viva questions and short answers

**Why combine Random Forest and Q-learning?** The classifier estimates which category best describes the evidence. The Q-table estimates values for state–action pairs. Rules combine these outputs with command context to select a response mode.

**Why use a Random Forest instead of a neural network?** The input is a small, structured set of counts and ratios. A forest is a practical baseline with feature importance and modest training requirements. No comparative experiment here establishes that it is the best model.

**Why are there ten classes but only eight states?** The supervised taxonomy is more detailed than the reused Q-Cowrie state space. Several categories share a state, so the project retains the original classification alongside the mapped state.

**Why might there be more predictions than sessions?** A session can generate several predictions as new activity is ingested. The session table stores its latest summary; the prediction table retains snapshots.

**Does 95.67% accuracy mean the honeypot stops 95.67% of attacks?** No. It means the stored model matched 287 of 300 synthetic test labels. The experiment did not measure prevention.

**Where did the training data come from?** The project generated 120 synthetic sessions for each of ten classes. It did not train the Random Forest on the live database or the 100-session dashboard demonstration file.

**Why 27 CSV columns but only 25 features?** The other two columns are the target label and the data-source tag. Neither is an input to the model.

**If regular expressions already identify patterns, why use ML?** The expressions count observable patterns. The forest learns how those counts interact with authentication, timing and command statistics. The rules still limit what the model can observe, and the project has not established superiority over a rules-only baseline.

**Does the model learn from every new SSH session?** The session features and predictions change as evidence arrives, and the Q-table can update online. The fitted Random Forest stays fixed until explicitly retrained with labelled data.

**How can a model score 100% on Brute Force and still miss a real example?** That score covers only 30 synthetic test sessions. A shorter or incomplete session can differ from the training examples. Check the login counts separately from the predicted label.

**What did this project add to Cowrie?** It connects Cowrie telemetry to a supervised classifier, Q-Cowrie decision logic, persistent session analytics, a monitoring interface and PDF reporting. The underlying SSH emulation and Q-learning engine are reused components.

## 14. Conclusion

Return to the opening example. Three failed logins are **observations**. Brute Force is a **possible interpretation**. Checking authentication controls is a **precaution**. Whether a virtual reply changed is a separate question that depends on the deployment mode. Keeping those claims separate lets a reviewer verify what happened without having to trust a model label.

The next experiment should compare fixed and adaptive responses under the same lab conditions. Measure session duration, interactions with decoys and unnecessary interventions separately from classification accuracy.

### References

- [Cowrie documentation](https://docs.cowrie.org/) — SSH emulation and event logging.
- [Q-Cowrie repository](https://github.com/shreyasmene06/QCowrie) and [bundled license](qcowrie/LICENSE) — reused reinforcement-learning implementation.
- [scikit-learn RandomForestClassifier](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.RandomForestClassifier.html) — classifier behavior and parameters.
- [MITRE ATT&CK](https://attack.mitre.org/) — technique definitions and terminology.
- [Compose configuration](docker-compose.yml) and [Cowrie configuration](docker/cowrie.cfg) — deployment-specific ports, paths and service roles.
