# AI-Driven Dynamic Honeypot System (Q-Cowrie + Random Forest + SQLite)

An intelligent, modular SSH honeypot system built on [Q-Cowrie](https://github.com/shreyasmene06/QCowrie) that combines supervised Machine Learning (Random Forest), Q-Cowrie's tabular Q-Learning engine, dynamic virtual filesystem deception, SQLite persistence, interactive Streamlit/Plotly monitoring, and automated PDF reporting.

---

## 🚀 Quick Start (Automated Setup)

**One-command setup** — runs all prerequisites (venv, dependencies, Q-table pre-training, ML model training, DB init, sample log ingestion):

```bash
./setup.sh
```

> **Requirements:** Python 3.10+, `git`, `docker` (for Option B). The script creates `.venv/`, installs deps, pre-trains the Q-Cowrie Q-table (offline MDP), trains the Random Forest on synthetic data, initializes SQLite, and ingests sample logs.

After setup completes, choose a run mode:

| Mode | Command | Access | Best For |
|------|---------|--------|----------|
| **Local (Option A)** | `PYTHONPATH=. python -m backend.main --mode daemon` + `streamlit run dashboard/app.py` | `ssh -p 22 root@127.0.0.1` (pw: `toor`) | Safe local testing, development |
| **Docker (Option B)** | `docker compose -f docker-compose.yml up --build -d` | Dashboard: `http://<HOST_IP>:8501` | Production-like, full Cowrie container |

---

## Architecture Overview

```text
Attacker (SSH Client)
  │
  ▼
Honeypot Layer (`honeypot/ssh_honeypot.py` on 0.0.0.0:22 or Docker `cowrie/cowrie` on 0.0.0.0:22)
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
│   ├── ssh_honeypot.py         # Local AsyncSSH honeypot (binds to 0.0.0.0:22 with --host 0.0.0.0)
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

## Setup & Installation (Manual)

If you prefer manual control or the automated script doesn't work for your environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ./qcowrie -r requirements.txt
cp .env.example .env
```

### 1. Pre-train Q-Cowrie Q-Table (Required — Cold-Start Problem)

The Q-Learning engine requires a pre-trained Q-table for effective deception decisions. This runs offline MDP simulation on empirical Cowrie transition probabilities.

```bash
cd qcowrie
python scripts/run_offline_training.py
cd ..
```

> **Output:** `qcowrie/models/q_table.json` — loaded by `AdaptiveDecisionEngine` at startup.

### 2. Generate Dataset & Train Random Forest Classifier

```bash
PYTHONPATH=. python -m ml_engine.generate_synthetic_dataset --samples-per-class 120
PYTHONPATH=. python -m ml_engine.train_model
```

> **Dataset Limitation Note:** `ml_engine/dataset/synthetic_honeypot_sessions.csv` is a **synthetically generated demonstration dataset** constructed from realistic Cowrie session command pools with multi-stage overlap. Evaluated metrics (`Accuracy: 0.9567`, `Weighted F1: 0.9569` on 300 held-out synthetic test samples) reflect this simulated corpus. **For production use, replace with real labelled Cowrie data:** `python -m ml_engine.train_model --dataset /path/to/labelled_sessions.csv`.

### 3. Initialize Database & Ingest Sample Logs (Optional)

```bash
PYTHONPATH=. python -m backend.main --mode ingest --logs qcowrie/data/sample_cowrie.json
```

This populates `storage/honeypot.db` with 5 sample sessions so the dashboard has data immediately.

---

## Running the System

### Option A: Local Execution (Recommended for Safe Testing)

> **Prerequisites:** Complete [Setup & Installation](#setup--installation-manual) first, or run `./setup.sh`.
>
> ⚠️ **Port 22 requires root privileges.** Run with `sudo` or use `setcap`:
> ```bash
> sudo PYTHONPATH=. python -m backend.main --mode daemon --host 0.0.0.0 --port 22
> # OR
> sudo setcap 'cap_net_bind_service=+ep' $(which python3)
> PYTHONPATH=. python -m backend.main --mode daemon --host 0.0.0.0 --port 22
> ```

1. **Start the live sandboxed SSH honeypot daemon (port 22):**
   ```bash
   PYTHONPATH=. python -m backend.main --mode daemon --host 0.0.0.0 --port 22
   ```
   Test connecting locally using any SSH client (lab honey credentials: `root`/`toor` or `admin`/`admin`):
   ```bash
   ssh -p 22 -o StrictHostKeyChecking=no root@127.0.0.1
   ```

2. **Launch the Streamlit monitoring dashboard (in a separate terminal):**
   ```bash
   streamlit run dashboard/app.py --server.address 0.0.0.0 --server.port 8501
   ```
   Open **http://<HOST_IP>:8501** in your browser (or `http://127.0.0.1:8501` locally).

3. **Optional: Tail live Cowrie logs into SQLite** (if running alongside Docker Cowrie):
   ```bash
   PYTHONPATH=. python -m backend.main --mode tail
   ```

### Option B: Docker & Docker Compose Deployment (Cowrie + Backend + Dashboard)

> ⚠️ **IMPORTANT: Disable host SSH on port 22 first** (the honeypot binds to host port 22):
> ```bash
> sudo systemctl stop ssh
> sudo systemctl disable ssh
> ```
> *You'll need console/VMware access to the VM after this, as real SSH will be unavailable.*

The repository includes a multi-container [docker-compose.yml](docker-compose.yml) setup with three isolated services on a private bridge network (`honeypot_net`):

| Container | Image / Dockerfile | Purpose | Ports & Mounts |
| :--- | :--- | :--- | :--- |
| `qcowrie-honeypot` (`cowrie`) | `docker/Dockerfile.cowrie` (`cowrie/cowrie:latest`) | Real Cowrie SSH honeypot emitting JSON logs | `0.0.0.0:22:2222`; `cowrie_logs` volume, `docker/cowrie.cfg` (`:ro`), `docker/userdb.txt` (`:ro`), `./honeypot/honeyfs_overlay` |
| `qcowrie-backend` (`backend`) | `docker/Dockerfile.app` (`python:3.12-slim`) | Tails `cowrie.json` (`--mode tail`), runs Random Forest + Q-Learning + deception overlay, writes SQLite | `cowrie_logs` (`:ro`), `./storage`, `./honeypot/honeyfs_overlay`, `./reports`, `./qcowrie/models` |
| `qcowrie-dashboard` (`dashboard`) | `docker/Dockerfile.app` (`python:3.12-slim`) | Serves the 9-page Streamlit + Plotly dashboard & PDF generator | `0.0.0.0:8501:8501`; `./storage`, `cowrie_logs` (`:ro`), `./reports`, `./qcowrie/models`, `./ml_engine/models` |

#### Key Docker Configuration Details
- **Distroless Cowrie Image:** `cowrie/cowrie:latest` has no `/bin/sh` or shell utilities, so `docker/Dockerfile.cowrie` uses `COPY --chown=cowrie:cowrie` without any `RUN` commands.
- **Volume Permissions:** Cowrie runs as UID `999` and writes logs to the shared Docker volume `cowrie_logs`; `backend` and `dashboard` run as UID `1000` (matching standard Linux VM users), reading `/app/logs` read-only and writing `collector_state.json`, `honeypot.db`, and PDFs to `./storage` and `./reports`.
- **Security Hardening:** SSH (host `22` → container `2222`) and Streamlit (`8501`) bind to `0.0.0.0`, Telnet is disabled in `docker/cowrie.cfg`, all services run non-root with `no-new-privileges:true`, and no sensitive host directories are mounted.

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
Connect to port `22` (lab credentials in `docker/userdb.txt`: `root`/`toor`, `root`/`password123`, `admin`/`admin`, `user`/`user123`):
```bash
ssh -p 22 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@<HOST_IP>
```
*(Optional)* Ingest the included sample Cowrie logs into SQLite inside the running `backend` container:
```bash
docker compose exec backend python -m backend.main --mode ingest --logs qcowrie/data/sample_cowrie.json
```

#### 4. View Dashboard & Stop Stack
- Open **http://<HOST_IP>:8501** in your browser (or `http://127.0.0.1:8501` locally).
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

## 🔧 Common Operations

### Generate PDF Security Report
```bash
PYTHONPATH=. python -c "
from reports.report_generator import generate_honeypot_report
from storage.database import HoneypotDatabase
generate_honeypot_report(HoneypotDatabase())
"
# Output: reports/generated/honeypot_security_report.pdf
```

### Ingest Custom Cowrie Logs
```bash
PYTHONPATH=. python -m backend.main --mode ingest --logs /path/to/cowrie.json
```

### Train on Real Labelled Data
```bash
PYTHONPATH=. python -m ml_engine.train_model --dataset /path/to/labelled_sessions.csv
```

### Reset Database & Collector State
```bash
rm storage/honeypot.db logs/collector_state.json
PYTHONPATH=. python -m backend.main --mode ingest --logs qcowrie/data/sample_cowrie.json --reset-offset
```

### View Q-Table Policy Snapshot
```bash
PYTHONPATH=. python -c "
from adaptive_engine.decision_engine import AdaptiveDecisionEngine
engine = AdaptiveDecisionEngine()
import json
print(json.dumps(engine.get_q_table_snapshot(), indent=2))
"

---

## Automated Testing

Run both upstream Q-Cowrie tests and the full project test suite:

```bash
# Upstream Q-Cowrie tests
cd qcowrie && ../.venv/bin/pytest tests/ -v && cd ..

# Project tests (log processing, ML engine, adaptive decisions, dynamic adaptation, E2E, storage/pipeline/reports)
.venv/bin/pytest tests/ -v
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
