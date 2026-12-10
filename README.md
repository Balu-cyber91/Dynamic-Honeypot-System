# AI-Driven Dynamic Honeypot System (Q-Cowrie + Random Forest + SQLite)

An intelligent, modular SSH honeypot system built on [Q-Cowrie](https://github.com/shreyasmene06/QCowrie) that combines supervised Machine Learning (Random Forest), Q-Cowrie's tabular Q-Learning engine, dynamic virtual filesystem deception, SQLite persistence, interactive Streamlit/Plotly monitoring, and automated PDF reporting.

---

## Architecture Overview

```text
Attacker (SSH Client)
  │
  ▼
Honeypot Layer (`honeypot/ssh_honeypot.py` on 127.0.0.1:2222 or Docker `cowrie/cowrie`)
  │  ├─ Emits Cowrie JSONL logs (`logs/cowrie.json`, passwords redacted)
  │  └─ Isolated per-session `VirtualFilesystem` (`honeypot/virtual_fs.py`)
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
  │  ├─ Active-session mutations: decoy dirs/files, canary tokens, 1-core CPU throttling,
  │  │  and Q-Cowrie `ALLOW`/`BLOCK`/`DELAY`/`INSULT` shell responses
  │  └─ Persistent Cowrie `honeyfs_overlay/` updates (applied to new Docker Cowrie sessions)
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
│   ├── ssh_honeypot.py         # Local AsyncSSH honeypot bound to 127.0.0.1:2222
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

## Setup & Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ./qcowrie -r requirements.txt
cp .env.example .env
```

### 1. Pre-train Q-Cowrie Q-Table (if not already generated)

```bash
cd qcowrie
python scripts/run_offline_training.py
cd ..
```

### 2. Generate Dataset & Train Random Forest Classifier

```bash
PYTHONPATH=. python -m ml_engine.generate_synthetic_dataset --samples-per-class 120
PYTHONPATH=. python -m ml_engine.train_model
```

> **Dataset Limitation Note:** `ml_engine/dataset/synthetic_honeypot_sessions.csv` is a **synthetically generated demonstration dataset** constructed from realistic Cowrie session command pools with multi-stage overlap. Evaluated metrics (`Accuracy: 0.9567`, `Weighted F1: 0.9569` on 300 held-out synthetic test samples) reflect this simulated corpus. You can pass any real labelled CSV dataset via `python -m ml_engine.train_model --dataset /path/to/labelled_sessions.csv`.

---

## Running the System

### Option A: Local Execution (Recommended for Safe Testing)

1. **Ingest sample Cowrie logs into SQLite:**
   ```bash
   PYTHONPATH=. python -m backend.main --mode ingest --logs qcowrie/data/sample_cowrie.json
   ```

2. **Start the live sandboxed SSH honeypot daemon (localhost only, port 2222):**
   ```bash
   PYTHONPATH=. python -m backend.main --mode daemon --host 127.0.0.1 --port 2222
   ```
   Test connecting locally using any SSH client (lab honey credentials: `root`/`toor` or `admin`/`admin`):
   ```bash
   ssh -p 2222 -o StrictHostKeyChecking=no root@127.0.0.1
   ```

3. **Launch the Streamlit monitoring dashboard:**
   ```bash
   streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501
   ```

### Option B: Docker & Docker Compose Deployment (Cowrie + Backend + Dashboard)

The repository includes a multi-container [docker-compose.yml](docker-compose.yml) setup with three isolated services on a private bridge network (`honeypot_net`):

| Container | Image / Dockerfile | Purpose | Ports & Mounts |
| :--- | :--- | :--- | :--- |
| `qcowrie-honeypot` (`cowrie`) | `docker/Dockerfile.cowrie` (`cowrie/cowrie:latest`) | Real Cowrie SSH honeypot emitting JSON logs | `127.0.0.1:2222:2222`; `cowrie_logs` volume, `docker/cowrie.cfg` (`:ro`), `docker/userdb.txt` (`:ro`), `./honeypot/honeyfs_overlay` |
| `qcowrie-backend` (`backend`) | `docker/Dockerfile.app` (`python:3.12-slim`) | Tails `cowrie.json` (`--mode tail`), runs Random Forest + Q-Learning + deception overlay, writes SQLite | `cowrie_logs` (`:ro`), `./storage`, `./honeypot/honeyfs_overlay`, `./reports`, `./qcowrie/models` |
| `qcowrie-dashboard` (`dashboard`) | `docker/Dockerfile.app` (`python:3.12-slim`) | Serves the 9-page Streamlit + Plotly dashboard & PDF generator | `127.0.0.1:8501:8501`; `./storage`, `cowrie_logs` (`:ro`), `./reports`, `./qcowrie/models`, `./ml_engine/models` |

#### Key Docker Configuration Details
- **Distroless Cowrie Image:** `cowrie/cowrie:latest` has no `/bin/sh` or shell utilities, so `docker/Dockerfile.cowrie` uses `COPY --chown=cowrie:cowrie` without any `RUN` commands.
- **Volume Permissions:** Cowrie runs as UID `999` and writes logs to the shared Docker volume `cowrie_logs`; `backend` and `dashboard` run as UID `1000` (matching standard Linux VM users), reading `/app/logs` read-only and writing `collector_state.json`, `honeypot.db`, and PDFs to `./storage` and `./reports`.
- **Security Hardening:** SSH (`2222`) and Streamlit (`8501`) bind strictly to `127.0.0.1`, Telnet is disabled in `docker/cowrie.cfg`, all services run non-root with `no-new-privileges:true`, and no sensitive host directories are mounted.

#### 1. Start the Docker Stack
Always run from the **repository root** (where `docker-compose.yml` is located):
```bash
cd Dynamic-Honeypot-System
docker compose -f docker-compose.yml up --build -d
```
*(Prefix with `sudo` if your user is not in the `docker` group.)*

#### 2. Verify Containers & Logs
```bash
docker compose ps
docker compose logs -f --tail=50
```

#### 3. Test an SSH Attack Against the Container
Connect locally to port `2222` (lab credentials in `docker/userdb.txt`: `root`/`toor`, `root`/`password123`, `admin`/`admin`, `user`/`user123`):
```bash
ssh -p 2222 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@127.0.0.1
```
*(Optional)* Ingest the included sample Cowrie logs into SQLite inside the running `backend` container:
```bash
docker compose exec backend python -m backend.main --mode ingest --logs qcowrie/data/sample_cowrie.json
```

#### 4. View Dashboard & Stop Stack
- Open **http://127.0.0.1:8501** in your browser.
- Stop containers while preserving `storage/honeypot.db` and `cowrie_logs`:
  ```bash
  docker compose down
  ```
  *(Use `docker compose down -v` if you also want to remove the `cowrie_logs` volume.)*

#### Standalone App Image Build
A root `Dockerfile` and `.dockerignore` are also provided if you want to build the Python app/dashboard image standalone:
```bash
docker build -t dynamic-honeypot-app .
```

---

## Dynamic Adaptation Scope: Active Session vs. New Session

- **Immediate (Active Session):** In `honeypot/ssh_honeypot.py` + `VirtualFilesystem`, directory creation (`/opt/internal_ops`, `/tmp/.quarantine`), decoy/canary file injection (`/opt/app/.env.example`, `/var/backups/customer_canary_2025.sql.bak`), simulated CPU profile downgrades (`lscpu` / `/proc/cpuinfo` reduced to 1 core on cryptomining detection), and Q-Cowrie `ALLOW` / `BLOCK` / `DELAY` / `INSULT` responses take effect **immediately** for subsequent commands in the active SSH session.
- **New Session (External Cowrie Container):** Persistent decoy files written to `honeypot/honeyfs_overlay/` are mounted into Dockerized `cowrie/cowrie` and appear when Cowrie initializes **new** SSH sessions.

---

## Automated Testing

Run both upstream Q-Cowrie tests and the full project test suite:

```bash
cd qcowrie && ../.venv/bin/pytest tests/ -v && cd ..
.venv/bin/pytest tests/ -v
```
