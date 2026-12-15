# AI-Driven Dynamic Honeypot System (Q-Cowrie + Random Forest + SQLite)

An intelligent, modular SSH honeypot system built on [Q-Cowrie](https://github.com/shreyasmene06/QCowrie) that combines supervised Machine Learning (Random Forest), Q-Cowrie's tabular Q-Learning engine, dynamic virtual filesystem deception, SQLite persistence, interactive Streamlit/Plotly monitoring, and automated PDF reporting.

---

## Docker quick start

Use a dedicated, isolated lab VM with Docker Engine and Compose v2. No host Python installation is needed. Run from the repository root. The application containers use UID 1000; ensure that user can write to `storage/`, `reports/generated/`, `honeypot/honeyfs_overlay/`, `ml_engine/models/` and `qcowrie/models/`.

1. Check that VM port 22 is free. If it is your administrative SSH port, keep console access and change the Compose host port instead of disabling remote access.
2. The dashboard has no built-in authentication and defaults to all IPv4 interfaces. Restrict access to trusted machines. For VM-only access, set `DASHBOARD_BIND_IP=127.0.0.1` in the root `.env` before starting Compose.
3. For a fresh installation, run `./setup.sh` with the backend stopped. It builds the backend image, prepares missing models and initializes SQLite using temporary containers. It does not change host SSH settings or start listeners. Use `./setup.sh --demo` only if you want five sample sessions in your database.
4. Start the stack with `docker compose up --build -d`. Check `docker compose ps` and `docker compose logs --tail=50 backend`. The SSH service uses VM port 22; open `http://<VM_IP>:8501` for monitoring.

**Upgrading:** Back up the database with the stack stopped. Rebuild with `docker compose up --build -d`. Existing databases gain a `sessions.total_events` column automatically. Old rows can only be backfilled from recorded commands, login counts and closure status. No database reset is required.

**Monitoring:** Live Attack Monitoring → Logins groups attempts by session. Three failed passwords in one connection can appear as a single row. Enter the exact source IP to filter before the latest 100 records are selected. Refresh polls SQLite, not the SSH server. Previously imported demo records are preserved.

## Architecture Overview

```text
Attacker (SSH Client)
  │
  ▼
Honeypot Layer (Docker `cowrie/cowrie` on host port 22 → container port 2222)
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
│   ├── ssh_honeypot.py         # Local AsyncSSH honeypot (used for local development/testing)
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
| `cowrie` | SSH emulation, host 22 → container 2222 | Writes the `cowrie_logs` volume; reads the overlay |
| `backend` | Polls logs, classifies sessions and simulates responses | Writes SQLite, collector state, Q-table and overlay |
| `dashboard` | Streamlit analytics and PDF export | Reads SQLite and model artifacts; writes generated reports. No raw log mount. |

- Stop without deleting data: `docker compose down`.
- Rebuild only the dashboard: `docker compose up -d --build --no-deps dashboard`.
- Export a PDF from **Reports and Analytics**. Model evaluation comes from the saved synthetic test split, not live traffic.
- The collector saves its read position before the database finishes processing the batch. A crash during that interval can leave gaps in the dashboard. Preserve the original Cowrie logs for comparison.
- Docker log processing is not an inline enforcement mechanism. Recorded responses describe simulations, not proof of actions taken by Cowrie. The Python SSH simulator is retained for development tests.

See [the project review](PROJECT_REVIEW.md) for methodology, evaluation metrics and a demonstration walkthrough.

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
