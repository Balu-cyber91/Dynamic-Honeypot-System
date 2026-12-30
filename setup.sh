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
mkdir -p ml_engine/models qcowrie/models reports/generated
docker compose build backend
prepare() {
    docker compose run --rm --no-deps -T backend "$@"
}
if [[ ! -s ml_engine/models/rf_attack_classifier.joblib ]]; then
    docker compose run --rm --no-deps -T -v "$PWD/ml_engine/models:/app/ml_engine/models:rw" \
        backend python -m ml_engine.train_model
fi
prepare sh docker/start-backend.sh --prepare
if [[ ${1:-} == --demo ]]; then
    prepare python -m backend.main --mode ingest --logs qcowrie/data/sample_cowrie.json --collector-state /app/storage/demo_state.json --no-overlay
fi

echo 'Setup complete. Check that VM port 2222 is free and dashboard access is restricted.'
echo 'Start on the lab VM: docker compose up --build -d'
