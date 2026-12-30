#!/bin/sh
set -eu
umask 077
for dir in storage qcowrie/models /app/adaptive; do
    if [ ! -w "$dir" ]; then
        echo "Cannot write $dir. Check the VM mount permissions for container UID 1000." >&2
        exit 1
    fi
done
if [ ! -s ml_engine/models/rf_attack_classifier.joblib ]; then
    echo 'Missing Random Forest bundle. Restore the tracked model or run ./setup.sh on the VM.' >&2
    exit 1
fi
if [ ! -s qcowrie/models/q_table.json ]; then
    echo 'Preparing the initial Q-table from the bundled Q-Cowrie sample.'
    python qcowrie/scripts/run_offline_training.py \
        --logs qcowrie/data/sample_cowrie.json \
        --threat-intel qcowrie/data/malicious_domains.txt \
        --matrix-output qcowrie/models/transition_matrix.json \
        --q-output qcowrie/models/q_table.json.tmp
    mv qcowrie/models/q_table.json.tmp qcowrie/models/q_table.json
fi
if [ "${1:-}" = '--prepare' ]; then
    exec python -c 'from storage.database import HoneypotDatabase; HoneypotDatabase()'
fi
exec python -m backend.main --mode daemon --host 0.0.0.0 --port 2222 --logs /app/adaptive/cowrie.json
