# AI-Driven Dynamic Honeypot System (Q-Cowrie + Random Forest + SQLite)

An SSH honeypot for studying authentication attempts, shell activity, and adaptive deception. It groups events by SSH session, classifies behavior with a Random Forest, and records how [Q-Cowrie](https://github.com/shreyasmene06/QCowrie) updates its response policy. A Streamlit dashboard connects the original observations to predictions, decisions, and PDF reports.

The project supports two deployment modes. Choose one based on whether the experiment requires control over the replies an SSH client receives.

| Deployment detail | Cowrie (default) | Adaptive SSH |
|---|---|---|
| SSH endpoint | Cowrie | AsyncSSH virtual shell |
| Processing | The backend reads events from the Cowrie log. | The backend processes each command before returning a reply. |
| Effect on the session | Cowrie controls the shell. The backend records simulated responses. | The backend can change the reply and the session’s virtual filesystem. |
| Services | `cowrie`, `backend`, `dashboard` | `backend`, `dashboard` |
| Default SSH binding | `0.0.0.0:2222` | `127.0.0.1:2222` |

Both modes publish the honeypot on **TCP 2222** and the dashboard on **TCP 8501**. Neither requires changes to administrative SSH on port 22.

## Quick start

Use an isolated network where you have permission to collect SSH activity. The decoy accounts intentionally accept weak credentials. Never use real passwords or private keys to test the honeypot.

### Requirements

- Docker Engine, Docker Compose v2, and Bash. Adaptive SSH requires Compose **2.24.4 or later**.
- Available TCP ports `2222` and `8501` on the selected interfaces.
- Write access for container UID `1000` to `storage/`, `reports/generated/`, `honeypot/honeyfs_overlay/`, `ml_engine/models/`, and `qcowrie/models/`.

Run the following commands from the repository root. Docker provides the Python runtime and dependencies.

### 1. Restrict dashboard access

The dashboard has no built-in authentication. By default, Compose publishes it on all IPv4 interfaces. To limit access to the host, add this line to the project’s `.env` file before starting either mode:

```dotenv
DASHBOARD_BIND_IP=127.0.0.1
```

The default Cowrie service also listens on all IPv4 interfaces. Restrict access to the research network using the host’s network policy.

### 2. Prepare the database and models

```bash
./setup.sh
```

Run setup with the backend stopped. It builds the application image, initializes SQLite, and prepares any missing models in temporary containers. It does not start the SSH or dashboard services.

To populate the working database with five example sessions, run `./setup.sh --demo` **instead**. The imported records persist across restarts. Omit `--demo` when collecting a clean set of observations.

### 3. Start Cowrie

```bash
docker compose up --build -d
docker compose ps
docker compose port cowrie 2222
```

Open [http://127.0.0.1:8501](http://127.0.0.1:8501) on the host. To check event collection, connect to the decoy from an authorized client. Replace `HOST` with the address of the Docker host.

```bash
ssh -p 2222 -o PubkeyAuthentication=no -o PreferredAuthentications=password demo@HOST
```

Use a disposable test password, disconnect, and open **Live Attack Monitoring → Logins**. A failed attempt should appear even if the client never reached a shell. The backend reads the log periodically, so allow time for ingestion and dashboard refresh.

## Adaptive SSH

Use this mode to study how a response changes the rest of a session. It replaces the Cowrie endpoint with AsyncSSH; it does not modify a running Cowrie shell.

Complete the preparation step above. If Cowrie is running, stop it first:

```bash
docker compose down
```

Adaptive SSH listens on loopback by default. To accept connections from another system, set `HONEYPOT_BIND_IP` in `.env` to the Docker host’s private research-network address. This setting applies only to the adaptive endpoint.

```bash
docker compose -f docker-compose.yml -f docker-compose.adaptive.yml up --build -d
docker compose -f docker-compose.yml -f docker-compose.adaptive.yml ps
```

Only `backend` and `dashboard` should be running. The two SSH implementations use different host keys. When switching modes, verify the new fingerprint through a trusted channel before updating the client’s known-hosts entry for port 2222.

### Verify a live response

In an authorized decoy session, compare the first and last directory listings:

```text
ls /opt
uname -a
lscpu
ls /opt
```

If the engine selects the reconnaissance strategy, it can create `/opt/internal_ops` in that session. Compare the client output with the session ID and response history under **Dynamic Deception Activity**. The **Live virtual shell** label means the backend generated a reply; it does not confirm that the client received it.

The shell simulates commands rather than passing them to the host. It accepts up to 200 commands per connection, limits each command to 4,096 characters, and caps the added delay at three seconds. Virtual filesystem changes end with the connection. Session records and learned Q-values persist.

### Return to Cowrie

Use both Compose files when stopping the adaptive deployment:

```bash
docker compose -f docker-compose.yml -f docker-compose.adaptive.yml down
docker compose up -d
```

## How a session is processed

```mermaid
flowchart TD
    A[SSH client on port 2222] --> B{Active endpoint}
    B -->|Default| C[Cowrie JSON log]
    C --> D[Incremental log collector]
    B -->|Adaptive| E[AsyncSSH event handler]
    D --> F[Group events by session ID]
    E --> F
    F --> G[Extract 25 features]
    G --> H[Random Forest classification]
    H --> I[Q-Cowrie state mapping and policy update]
    I --> J[Select response and deception strategy]
    J -->|Adaptive only| K[Virtual shell reply]
    F --> L[(SQLite)]
    H --> L
    J --> L
    L --> M[Dashboard and PDF reports]
```

The [backend](backend/main.py) combines new events with the session’s earlier login counts, usernames, commands, and timestamps. A session can therefore have several predictions but only one current summary. The database retains earlier predictions so an analyst can see when the classification changed.

In Cowrie mode, the [collector](backend/log_collector.py) tracks its position in the JSON log. Selected strategies write decoy files to `honeypot/honeyfs_overlay/`. Whether a file appears in Cowrie depends on its emulated filesystem metadata. A recorded `BLOCK` decision does not establish that Cowrie refused a command.

In adaptive mode, the [SSH handler](honeypot/ssh_honeypot.py) uses the decision to generate the virtual reply. It also writes an audit log. The backend does not replay that log into SQLite.

### Classification

The [feature extractor](backend/feature_extractor.py) produces 25 numerical inputs from login outcomes, session duration, command frequency, command diversity, and indicators such as URLs or command chaining. A 200-tree Random Forest assigns scores to ten categories:

1. Benign or Unknown Activity
2. Brute Force
3. Data Exfiltration
4. Initial Access
5. Malware Deployment
6. Persistence
7. Privilege Escalation
8. Reconnaissance
9. Resource Hijacking
10. Tool Transfer

When the highest score falls below `0.40`, the [predictor](ml_engine/predict_attack.py) reports **Benign or Unknown Activity** and retains the original prediction for review. A low score does not establish that a session was harmless.

### Policy and responses

The [state mapper](adaptive_engine/state_mapper.py) translates the prediction and command context into Q-Cowrie’s eight states and six actions. The [decision engine](adaptive_engine/decision_engine.py) records the observed action, policy selection, reward, and Q-value before and after the update.

The six policy actions are distinct from the four shell response modes: **Allow**, **Block**, **Delay**, and **Insult**. The [deception manager](adaptive_engine/deception_manager.py) combines a response mode with a strategy, such as staging decoy files or changing the simulated CPU profile. Online updates change the Q-table, not the trained Random Forest.

## Model evaluation

The [synthetic dataset](ml_engine/dataset/synthetic_honeypot_sessions.csv) contains 1,200 labelled sessions, with 120 examples per category. Training used 900 sessions. The saved classifier correctly labelled 287 of the 300 held-out sessions.

| Metric | Held-out result |
|---|---:|
| Accuracy | 95.67% |
| Weighted precision | 95.91% |
| Weighted recall | 95.67% |
| Weighted F1 | 95.69% |

Both splits come from the same synthetic generator. These results measure agreement with its labels. They do not measure detection rates on independent traffic, the effectiveness of deception, or the number of attacks prevented.

See the [model metadata](ml_engine/models/model_metadata.json) for the ordered feature list and the [evaluation report](ml_engine/models/evaluation_metrics.json) for per-class scores and the confusion matrix.

## Dashboard and reporting

| Page | What to inspect |
|---|---|
| Overview | Session totals, source activity, login failures, and risk distribution |
| Live Attack Monitoring | Recent logins, commands, and responses filtered by source IP |
| Attacker Sessions | Authentication history and details for a specific session |
| Attack Classification | Predicted categories, confidence, and risk |
| Machine Learning Performance | Saved evaluation results, confusion matrix, and feature importance |
| Q-Learning Analysis | State transitions, rewards, and Q-values |
| Dynamic Deception Activity | Response strategies and the distinction between simulation and live replies |
| Attack Timeline | Command activity in chronological order |
| Reports and Analytics | PDF export and system events |

**Reading the login feed:** Three failed passwords in one connection produce one session row with three failures. If authentication never succeeds, the command timeline can be empty. The timestamp is the session’s last event, not the time of each password attempt. The feed shows up to 100 matching records and can refresh every five seconds. Its counters cover the displayed rows, while Overview covers the database.

## Storage and maintenance

| Location | Contents |
|---|---|
| `storage/honeypot.db` | Working database for sessions, commands, predictions, decisions, and system events |
| `storage/samplehoneypot.db` | Separate sample database; not loaded by default |
| `storage/collector_state.json` | Cowrie log checkpoint |
| `qcowrie/models/` | Transition matrix and mutable Q-table |
| `ml_engine/models/` | Random Forest bundle, metadata, and evaluation results |
| `honeypot/honeyfs_overlay/` | Decoy files prepared for Cowrie |
| `reports/generated/` | Generated PDF reports |
| `cowrie_logs` | Docker volume containing raw Cowrie logs |
| `adaptive_runtime` | Docker volume containing the adaptive SSH host key and audit log |

Raw Cowrie logs can contain submitted credentials. The parser removes selected secret fields from processed metadata, but it does not sanitize the original files. Commands and exported reports may also contain sensitive information. Restrict access, monitor disk usage, and set a retention period for collected data.

Before an upgrade, stop the active deployment and back up `storage/`, `qcowrie/models/`, and any required volumes. Keep the Cowrie checkpoint with its corresponding logs. Use `docker compose down` without `-v` to preserve named volumes. After updating the checkout, rebuild using the startup command for the selected mode.

## Troubleshooting

| Symptom | Check |
|---|---|
| SSH connection refused | Run `docker compose ps -a` and `docker compose port cowrie 2222` in default mode. Check for a port conflict or a stopped container. |
| Adaptive SSH works only on the host | Check `HONEYPOT_BIND_IP` in `.env`. The default is `127.0.0.1`. Recreate the adaptive services after changing it. |
| Login attempts are missing | Confirm the client used port `2222`, clear the source IP filter, and inspect **Logins** rather than **Commands**. Check `docker compose logs --tail=100 backend` for ingestion errors. |
| Sessions appear before testing | Compare timestamps and source addresses. Demo imports and records from earlier deployments remain in SQLite. |
| Recorded response differs from the client output | Check the response source. In default mode, Cowrie controls the client’s shell independently of the recorded decision. |
| Setup reports a permission error | Check ownership and write access for UID `1000` on the affected bind mount. |

The collector saves its offset before the entire batch reaches SQLite. If processing stops between those operations, the dashboard can have gaps. Preserve the raw logs and compare session IDs before attempting recovery.

## Tests

Build a disposable test image and run both suites without mounting deployment data or providing external network access:

```bash
docker build -f docker/Dockerfile.app -t honeypot-tests .
docker run --rm --network none honeypot-tests sh -ec '
  cd /app/qcowrie
  python scripts/run_offline_training.py
  python -m pytest tests
  cd /app
  python -m pytest tests
'
```

The [project tests](tests/) cover log ingestion, feature extraction, model training, Q-learning, virtual filesystem isolation, loopback SSH, SQLite persistence, dashboard navigation, and PDF generation. Verify published ports and client-visible responses separately on the deployed network.

## References

- [Cowrie documentation](https://docs.cowrie.org/) — SSH emulation and event logging
- [Q-Cowrie](https://github.com/shreyasmene06/QCowrie) — reinforcement learning implementation and [bundled license](qcowrie/LICENSE)
- [AsyncSSH documentation](https://asyncssh.readthedocs.io/) — SSH server and session APIs
- [SQLite schema](storage/schema.sql) — tables, relationships, and indexes
