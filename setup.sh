#!/usr/bin/env bash
# Prepare the Compose deployment without starting the SSH or dashboard services.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

if (( $# > 1 )) || [[ -n ${1:-} && $1 != --demo ]]; then
    echo 'Usage: ./setup.sh [--demo]' >&2
    exit 2
fi

docker compose version >/dev/null
running_backend=$(docker compose ps --status running -q backend)
if [[ -n $running_backend ]]; then
    echo 'Stop the backend before setup to avoid concurrent model and database writes.' >&2
    exit 1
fi
mkdir -p ml_engine/models qcowrie/models honeypot/honeyfs_overlay reports/generated
docker compose build backend
prepare() {
    docker compose run --rm --no-deps -T backend "$@"
}
if [[ ! -s qcowrie/models/q_table.json ]]; then
    prepare sh -ec 'cd /app/qcowrie && python scripts/run_offline_training.py'
fi
if [[ ! -s ml_engine/models/rf_attack_classifier.joblib ]]; then
    prepare sh -ec 'python -m ml_engine.generate_synthetic_dataset --samples-per-class 120 && python -m ml_engine.train_model'
fi
prepare python -c 'from storage.database import HoneypotDatabase; HoneypotDatabase()'
if [[ ${1:-} == --demo ]]; then
    prepare python -m backend.main --mode ingest --logs qcowrie/data/sample_cowrie.json --collector-state /app/storage/demo_state.json
fi

echo 'Setup complete. Check that VM port 2222 is free and dashboard access is restricted.'
echo 'Default mode on the lab VM: docker compose up --build -d'
echo 'Optional SSH gateway: follow docs/SSH_GATEWAY.md instead. No host SSH settings changed.'
