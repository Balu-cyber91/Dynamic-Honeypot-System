#!/usr/bin/env bash
# Quick-start setup script for AI-Driven Dynamic Honeypot System
# Run from the repository root: ./setup.sh

set -euo pipefail

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_ROOT"

echo "=========================================="
echo "AI-Driven Dynamic Honeypot - Quick Setup"
echo "=========================================="
echo ""

# 1. Python virtual environment
echo "[1/6] Setting up Python virtual environment..."
if [[ ! -d ".venv" ]]; then
    python3 -m venv .venv
    echo "    Created .venv"
else
    echo "    .venv already exists"
fi
source .venv/bin/activate
pip install --upgrade pip >/dev/null
echo "    Virtual environment ready"

# 2. Install dependencies (including Q-Cowrie in editable mode)
echo "[2/6] Installing Python dependencies..."
pip install -e ./qcowrie -r requirements.txt >/dev/null
echo "    Dependencies installed"

# 3. Pre-train Q-Cowrie Q-Table (cold-start problem)
echo "[3/6] Pre-training Q-Cowrie Q-Table (offline MDP simulation)..."
if [[ ! -f "qcowrie/models/q_table.json" ]]; then
    cd qcowrie
    python scripts/run_offline_training.py
    cd ..
    echo "    Q-Table generated at qcowrie/models/q_table.json"
else
    echo "    Q-Table already exists, skipping"
fi

# 4. Generate synthetic dataset & train Random Forest
echo "[4/6] Generating synthetic dataset & training Random Forest classifier..."
if [[ ! -f "ml_engine/models/rf_attack_classifier.joblib" ]]; then
    PYTHONPATH=. python -m ml_engine.generate_synthetic_dataset --samples-per-class 120
    PYTHONPATH=. python -m ml_engine.train_model
    echo "    Model trained and saved to ml_engine/models/rf_attack_classifier.joblib"
else
    echo "    Model already exists, skipping"
fi

# 5. Initialize SQLite database (schema)
echo "[5/6] Initializing SQLite database..."
PYTHONPATH=. python -c "
from storage.database import HoneypotDatabase
db = HoneypotDatabase()
print('    Database initialized at storage/honeypot.db')
"

# 6. Ingest sample Cowrie logs (optional but recommended for immediate dashboard data)
echo "[6/6] Ingesting sample Cowrie logs into SQLite..."
if [[ -f "qcowrie/data/sample_cowrie.json" ]]; then
    PYTHONPATH=. python -m backend.main --mode ingest --logs qcowrie/data/sample_cowrie.json >/dev/null
    echo "    Sample logs ingested (5 sessions)"
else
    echo "    Sample log file not found, skipping"
fi

echo ""
echo "=========================================="
echo "Setup Complete!"
echo "=========================================="
echo ""
echo "Next steps:"
echo ""
echo "  Option A: Local execution (recommended for testing)"
echo "    1. Start SSH honeypot daemon (localhost:2222):"
echo "       PYTHONPATH=. python -m backend.main --mode daemon"
echo ""
echo "    2. In another terminal, launch dashboard:"
echo "       streamlit run dashboard/app.py --server.address 127.0.0.1 --server.port 8501"
echo ""
echo "    3. Test SSH connection:"
echo "       ssh -p 2222 -o StrictHostKeyChecking=no root@127.0.0.1"
echo "       (password: toor)"
echo ""
echo "  Option B: Docker Compose (full stack)"
echo "    docker compose -f docker-compose.yml up --build -d"
echo "    Dashboard: http://127.0.0.1:8501"
echo ""
echo "  Run tests:"
echo "    .venv/bin/pytest tests/ -v"
echo ""
echo "  Generate PDF report:"
echo "    PYTHONPATH=. python -c \"from reports.report_generator import generate_honeypot_report; from storage.database import HoneypotDatabase; generate_honeypot_report(HoneypotDatabase())\""
echo ""