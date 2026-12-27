# AI-Driven Dynamic Honeypot System (Q-Cowrie + Random Forest + SQLite)

An intelligent, modular SSH honeypot system built on [Q-Cowrie](https://github.com/shreyasmene06/QCowrie) that combines supervised Machine Learning (Random Forest), Q-Cowrie's tabular Q-Learning engine, dynamic virtual filesystem deception, SQLite persistence, interactive Streamlit/Plotly monitoring, and automated PDF reporting.

---

## Optional SSH gateway (Linux Mint lab)

For separate trusted and decoy paths on one SSH address, use the [gateway setup and test guide](docs/SSH_GATEWAY.md). This is a **third, opt-in mode**, not a replacement for either existing deployment. It requires a private SSH backend, per-user authorization and independently verified host keys. Do not disable Mint administrative SSH. Test with `GATEWAY_PORT=10022` on loopback first; only use port 22 on a free, dedicated interface.

| Endpoint in gateway mode | Purpose |
|---|---|
| Gateway `22` → unprivileged container `8022` | Only a valid signature for an active registered username/key pair can authorize real SSH. A shell prompt alone does not prove real access. |
| Private real server `2223` | Active username/key pair → same non-root account with its own gateway service credential. No password or agent forwarding. |
| Isolated adaptive backend `2222` | Names without active registrations enter the virtual shell without a key. Registered names may retry keys, then use a prompt-free keyboard-interactive fallback to the decoy. Password authentication stays disabled. |
| VM loopback `8501` | **Live Attack Monitoring → Gateway** reads a separate audit database. Only decoy activity goes into the normal session analysis. |

Confirm **Live Attack Monitoring → Gateway → `connected` / `real`** before trusting a session. Keyless guests appear as `connected` / `honeypot`. Clients that refuse the guest method may disconnect. This policy applies only at the gateway, not to Mint's own SSH service. This project never provisions the real server or changes host SSH settings. A failed backend connection or host-key mismatch is a failure, never a reason to switch destinations. See the guide for registration, revocation, key pinning, manual VM checks and rollback.

## Trusted-user registration and revocation

These steps apply **only to gateway mode**. Run `./gateway-admin.sh` from the project root on Linux Mint. The example uses the existing non-root account `bobu` on the private SSH server. `BOBU` in an SSH key comment is a label, not the account name.

### 1. Initialize the gateway on Mint (once)

Skip this step if the registry is already initialized. Follow the [private backend setup](docs/SSH_GATEWAY.md#3-prepare-isolated-infrastructure) first. Obtain the **real server's host public key** from its administrator, save it as `~/real_host.pub`, and compare its fingerprint with the server console over a trusted channel. Do not use the user's `project.pub` here.

```bash
ssh-keygen -lf ~/real_host.pub
./gateway-admin.sh init < ~/real_host.pub
./gateway-admin.sh host-key
```

`host-key` prints the gateway's own public host key. Give it to clients over a trusted channel so they can verify the gateway before connecting.

### 2. Prepare the user's public key on Kali

If `project` and `project.pub` already exist, **skip key generation**. Otherwise, run this in a private directory and choose a passphrase:

```bash
ssh-keygen -t ed25519 -f project -C "BOBU"
```

Display the public key's fingerprint on Kali:

```bash
ssh-keygen -lf project.pub
```

Transfer **only `project.pub`** to the Mint administrator as `~/project.pub` using a trusted management channel. Keep `project` (the private key) and its passphrase on Kali. Do not put either in the repository.

### 3. Register the key on Mint and authorize the backend account

Compare the first command's SHA256 fingerprint with the one shown on Kali. Confirm the key owner's identity before running `add`.

```bash
ssh-keygen -lf ~/project.pub
./gateway-admin.sh add bobu < ~/project.pub
./gateway-admin.sh list
```

`list` shows the username, fingerprint, registration time and status. Confirm the expected fingerprint is `active`. Use a lowercase account name of up to 32 characters. The registry rejects `root` and duplicate fingerprints.

**Registration alone does not create a server account.** `add` prints a separate gateway-generated public authorization line beginning with `restrict,pty`. Have the private server administrator append that complete line to **only** `bobu`'s `~/.ssh/authorized_keys` on the backend listening on port `2223`. Do not overwrite existing entries or change Mint's administrative SSH configuration. To retrieve the line again:

```bash
./gateway-admin.sh backend-key bobu
```

### 4. Verify a new connection from Kali

After [starting the gateway and pinning its host key](docs/SSH_GATEWAY.md#5-start-the-optional-mode-safely), replace `MINT_LAB_IP` with the gateway's private lab address. This example uses the pilot port `10022` and the dedicated known-hosts file from the guide. Use `22` only if the gateway is actually bound there.

```bash
ssh -p 10022 -i ./project -o IdentitiesOnly=yes -o ControlPath=none \
  -o PreferredAuthentications=publickey -o StrictHostKeyChecking=yes \
  -o UserKnownHostsFile=~/.ssh/mint_lab_known_hosts bobu@MINT_LAB_IP
```

In **Live Attack Monitoring → Gateway**, match the username, source IP, time and connection ID. Look for `verified` followed by `connected` / `real`. A shell prompt alone is not proof of real access. Do not enter secrets into an unverified session.

### 5. Revoke or rotate a key on Mint

Find the exact key with `list`. Replace the quoted placeholder with the **full client fingerprint**, including `SHA256:`. Do not use the gateway or backend host fingerprint.

```bash
./gateway-admin.sh list
./gateway-admin.sh revoke bobu 'SHA256:REPLACE_WITH_FULL_CLIENT_FINGERPRINT'
./gateway-admin.sh list
```

Confirm that the entry shows `revoked`. No gateway restart is needed for new connections. Reconnect using only the revoked key: the result must be a decoy session or a disconnect, never `connected` / `real`. **Revocation does not terminate existing shells.** For urgent removal, have the backend administrator end those sessions separately.

- **Rotate a key:** Register a new, independently verified `.pub` for `bobu`, verify a fresh real connection, then revoke the old fingerprint. Revoked fingerprints cannot be reused.
- **Remove a user's access:** Revoke every active fingerprint for that username and remove its gateway authorization line from the private backend. Other active keys remain valid until revoked.

## Docker quick start (default Cowrie mode)

Use a dedicated, isolated lab VM with Docker Engine and Compose v2. No host Python installation is needed. Run from the repository root. The application containers use UID 1000; ensure that user can write to `storage/`, `reports/generated/`, `honeypot/honeyfs_overlay/`, `ml_engine/models/` and `qcowrie/models/`.

1. Check that VM port **2222** is available. Leave administrative SSH on port 22 unchanged. After upgrading, recreate the containers and select port 2222 explicitly in your lab SSH client. Connections to port 22 will not appear in this honeypot.
2. The dashboard has no built-in authentication and defaults to all IPv4 interfaces. Restrict access to trusted machines. For VM-only access, set `DASHBOARD_BIND_IP=127.0.0.1` in the root `.env` before starting Compose.
3. For a fresh installation, run `./setup.sh` with the backend stopped. It builds the backend image, prepares missing models and initializes SQLite using temporary containers. It does not change host SSH settings or start listeners. Use `./setup.sh --demo` only if you want five sample sessions in your database.
4. Start the stack with `docker compose up --build -d`. Check `docker compose ps` and `docker compose logs --tail=50 backend`. The SSH service uses VM port 2222; open `http://<VM_IP>:8501` for monitoring.

**Upgrading:** Back up the database with the stack stopped. Rebuild with `docker compose up --build -d`. Existing databases gain a `sessions.total_events` column automatically. Old rows can only be backfilled from recorded commands, login counts and closure status. No database reset is required.

**Monitoring:** Live Attack Monitoring → Logins groups attempts by session. Three failed passwords in one connection can appear as a single row. Enter the exact source IP to filter before the latest 100 records are selected. Refresh polls SQLite, not the SSH server. Previously imported demo records are preserved.

## Behavior-based precautions

Open **Live Attack Monitoring → Precautions** and filter by the lab source IP. Unlike reading separate log entries, this view links observed login patterns to a recommended defensive check, even if the latest ML prediction is `Benign or Unknown Activity`.

- Three or more failures in one session, or a mix of failed and successful logins, prompts a review of authentication controls.
- Three or more failures across multiple sessions from one IP can also trigger guidance. The rolling ten-minute window uses session last-event times and counts all failures in those sessions, not exact attempt times. The same sessions may contribute to multiple windows.
- **Attacker Sessions → Session Detail Inspector** provides category-specific precautions for individual sessions. These are suggestions for the operator, not automatic blocks. A shared IP or a successful decoy login does not prove a real host was compromised.

## Live adaptive SSH on the Linux Mint VM

Use this **instead of** default Cowrie startup to change the connected client's virtual shell. Requires Compose 2.24.4+ and the models prepared by `./setup.sh`. It replaces the SSH endpoint with AsyncSSH, not a Cowrie plugin. Use only on an isolated lab network; the emulated accounts intentionally accept weak lab passwords. The host key differs from Cowrie's. Verify the endpoint before trusting a changed key.

1. Stop the default stack with `docker compose down` (never `-v` for an upgrade). Back up `storage/honeypot.db` while stopped. Leave administrative SSH unchanged.
2. Adaptive SSH binds to VM loopback by default. For access from another lab VM, set `HONEYPOT_BIND_IP` in the root `.env` to the **Mint VM's private lab interface IPv4 address**. Restrict the dashboard separately with `DASHBOARD_BIND_IP`. Port 2222 must be available on the selected address.
3. Run on Mint:

```bash
docker compose -f docker-compose.yml -f docker-compose.adaptive.yml up --build -d
docker compose -f docker-compose.yml -f docker-compose.adaptive.yml ps
```

Only `backend` and `dashboard` should run. Use both `-f` arguments for subsequent Compose operations. To switch back, run `docker compose -f docker-compose.yml -f docker-compose.adaptive.yml down`, then `docker compose up --build -d`.

Each command is classified with earlier activity. The policy changes a per-connection virtual filesystem and generates a reply. SQLite records the same decision. Delays use an asynchronous wait capped at three seconds. The shell does not execute host commands. Connections are limited to 200 processed commands of up to 4,096 characters each. The `adaptive_runtime` volume holds a separate SSH key and sensitive JSONL audit log. It is not automatically replayed. Monitor disk use. The backend writes to SQLite and the Q-table, so keep the deployment isolated.

**Verify:** In an authorized interactive lab session, compare `ls /opt` with a later listing after `uname -a` and `lscpu`. If the engine selects the reconnaissance strategy, it stages `/opt/internal_ops` in that session. Check **Dynamic Deception Activity → Live replies generated** and the session history. A recorded reply means it was generated, not necessarily delivered. Login events alone are not shell replies. Use the live database, not the sample.

## Architecture Overview (default Cowrie mode)

```text
Attacker (SSH Client)
  │
  ▼
Honeypot Layer (Docker `cowrie/cowrie` on host port 2222 → container port 2222)
  │  ├─ Emits Cowrie JSONL logs (shared volume; treat raw logs as sensitive)
  │  └─ Cowrie controls the connected SSH shell
  ▼
Log Processing (`backend/log_collector.py`, `log_parser.py`, `feature_extractor.py`)
  │  └─ Offset-tracked ingestion, password stripping, session grouping, 25 ML features
  ▼
Supervised ML (`ml_engine/preprocess.py`, `train_model.py`, `predict_attack.py`, `evaluate_model.py`)
  │  └─ Random Forest Classifier across 10 attack categories + confidence fallback
  ▼
Q-Cowrie State Mapping & RL (`adaptive_engine/state_mapper.py`, `decision_engine.py`)
  │  └─ Maps 10 ML categories -> Q-Cowrie `AttackState` (S0-S7) & `AttackAction` (A1-A6)
  │  └─ Reuses `q_cowrie.q_engine.QLearningEngine` for policy queries & online updates
  ▼
Dynamic Adaptation (`adaptive_engine/deception_manager.py`)
  │  ├─ Backend simulations: decoy dirs/files, canary tokens, 1-core CPU throttling,
  │  │  and Q-Cowrie `ALLOW`/`BLOCK`/`DELAY`/`INSULT` shell responses
  │  └─ Persistent Cowrie `honeyfs_overlay/` updates (visibility requires Cowrie verification)
  ▼
SQLite Storage (`storage/database.py`, `storage/schema.sql`)
  │  └─ 8 tables: `attackers`, `sessions`, `commands`, `attack_predictions`,
  │     `ml_classifications`, `q_learning_decisions`, `adaptive_responses`, `system_events`
  ▼
Monitoring & Reporting (`dashboard/app.py`, `reports/report_generator.py`)
     └─ 9-page Streamlit + Plotly dashboard & ReportLab PDF security reports
```

---

## Folder Structure

```text
Final_Project/
├── qcowrie/                    # Preserved upstream Q-Cowrie repository (MIT License)
├── honeypot/
│   ├── virtual_fs.py           # Sandboxed per-session Debian 11 virtual filesystem
│   ├── ssh_honeypot.py         # Live adaptive SSH endpoint and test simulator
│   └── honeyfs_overlay/        # Persistent decoy overlay for Cowrie Docker mounts
├── backend/
│   ├── log_collector.py        # Offset-tracked JSONL reader with deduplication
│   ├── log_parser.py           # Defensive Cowrie JSON parser & session grouper
│   ├── feature_extractor.py    # 25-feature extractor for ML classification
│   └── main.py                 # End-to-end CLI (`--mode ingest` / `tail` / `daemon`)
├── ml_engine/
│   ├── dataset/                # Synthetic demonstration CSV dataset
│   ├── models/                 # Trained Random Forest bundle & evaluation JSON
│   ├── generate_synthetic_dataset.py
│   ├── preprocess.py
│   ├── train_model.py
│   ├── predict_attack.py
│   └── evaluate_model.py
├── adaptive_engine/
│   ├── state_mapper.py         # 10 ML categories -> Q-Cowrie S0-S7 / A1-A6 mapping
│   ├── decision_engine.py      # Reuses Q-Cowrie `QLearningEngine` & reward schema
│   └── deception_manager.py    # Applies active-session & honeyfs_overlay adaptations
├── storage/
│   ├── schema.sql
│   └── database.py
├── dashboard/
│   └── app.py                  # 9-page Streamlit + Plotly dashboard
├── reports/
│   └── report_generator.py     # ReportLab PDF security report generator
├── docker/
│   ├── cowrie.cfg              # Cowrie container SSH & JSON logging configuration
│   ├── userdb.txt              # Lab honeypot accounts for Cowrie container
│   ├── Dockerfile.cowrie       # Distroless Cowrie image (COPY --chown, no shell RUN)
│   └── Dockerfile.app          # Python 3.12 runtime image for backend & dashboard
├── docs/
│   └── PROJECT_ANALYSIS.md     # Source-verified analysis of Q-Cowrie
├── tests/                      # Unit & end-to-end integration tests
├── Dockerfile                  # Root Dockerfile for standalone dashboard/app builds
├── .dockerignore               # Excludes .venv, .git, *.db, and runtime logs
├── docker-compose.yml          # Multi-container orchestration (cowrie, backend, dashboard)
├── requirements.txt
├── pytest.ini
├── .env.example
└── DEVELOPMENT_PROGRESS.md
```

---

## Docker operations

| Service | Role | Persistent data |
|---|---|---|
| `cowrie` | SSH emulation, host 2222 → container 2222 | Writes the `cowrie_logs` volume; reads the overlay |
| `backend` | Polls logs, classifies sessions and simulates responses | Writes SQLite, collector state, Q-table and overlay |
| `dashboard` | Streamlit analytics and PDF export | Reads SQLite and model artifacts; writes generated reports. No raw log mount. |

- Stop without deleting data: `docker compose down`.
- Rebuild only the dashboard: `docker compose up -d --build --no-deps dashboard`.
- Export a PDF from **Reports and Analytics**. Model evaluation comes from the saved synthetic test split, not live traffic.
- The collector saves its read position before the database finishes processing the batch. A crash during that interval can leave gaps in the dashboard. Preserve the original Cowrie logs for comparison.
- Docker log processing is not an inline enforcement mechanism. Recorded responses describe simulations, not proof of actions taken by Cowrie. Use the adaptive Compose override above for inline virtual replies.

## Testing

Run tests in an isolated container without the deployment's writable bind mounts. From the project root:

```bash
docker build -f docker/Dockerfile.app -t honeypot-tests .
docker run --rm --network none honeypot-tests sh -ec 'cd /app/qcowrie && python scripts/run_offline_training.py && python -m pytest tests && cd /app && python -m pytest tests'
```

### Test Coverage

| Test File | Coverage |
|-----------|----------|
| `test_log_processing.py` | LogCollector (incremental, rotation, dedup), LogParser, FeatureExtractor |
| `test_ml_engine.py` | End-to-end ML pipeline (generate → preprocess → train → evaluate → predict) |
| `test_adaptive_decision.py` | StateMapper (10 categories, fallbacks), DecisionEngine (Q-table reuse, online updates) |
| `test_dynamic_adaptation.py` | VirtualFS isolation, DeceptionManager mutations, live SSH loopback session |
| `test_end_to_end_workflow.py` | Full pipeline: SSH → logs → ML → Q-Learning → deception → SQLite → PDF → Dashboard |
| `test_storage_pipeline_reports.py` | SQLite deduplication, restart persistence, PDF generation, all 9 dashboard pages |
