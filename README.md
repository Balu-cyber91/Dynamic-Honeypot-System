# AI-Driven Dynamic Honeypot System (Q-Cowrie + Random Forest + SQLite)

An SSH honeypot for an **isolated, authorized lab VM**. AsyncSSH answers on TCP **2222** with a virtual shell. It records login attempts even when nobody reaches a prompt. For commands, the backend uses the session history to choose and record a virtual response before returning it to the client.

There are two Docker services: `backend` and `dashboard`. Neither publishes port **22**, changes host SSH settings, nor routes logins to a real account. A successful login on 2222 means access to the simulation only. Do not expose this intentionally weak endpoint to the Internet or enter real credentials.

## Start on Linux Mint

Install Docker Engine and Docker Compose v2 on the VM. Run commands from the repository root. No host Python installation is needed. The containers run as UID 1000, which needs write access to `storage/`, `qcowrie/models/` and the report output directory `reports/generated/` (or its parent if absent).

1. Put Mint and the authorized client on an isolated lab network. Check `ip -br addr` on Mint. Make sure TCP 2222 and loopback TCP 8501 are available.
2. Optional: use `.env.example` as a template for `.env`. On a VM with multiple interfaces, set `HONEYPOT_BIND_IP` to **Mint's private lab IPv4 address**. The default `0.0.0.0` publishes on all IPv4 interfaces. An old setting of `127.0.0.1` prevents access from Kali. Keep `DASHBOARD_BIND_IP=127.0.0.1`: the dashboard has no login screen.
3. Start the deployment:

```bash
docker compose up --build -d
docker compose ps
```

Wait for both services to become healthy. Open **http://127.0.0.1:8501** in a browser **inside Mint**. The backend prepares a missing Q-table from the bundled Q-Cowrie sample before listening. That initialization does **not** add sample sessions to SQLite. Normal startup loads the tracked Random Forest; it does not retrain it.

**Optional preparation:** With the stack stopped, `./setup.sh` builds and prepares the database and missing models without starting listeners. If the classifier is missing it trains from the tracked CSV, replacing evaluation outputs. Use `./setup.sh --demo` instead only if you want sample events imported into the working database and processed by the decision engine. Demo records persist. Neither command is required for a normal fresh clone.

## Upgrade an existing VM

Stop the old project before switching versions. Check that any orphan containers belong to this project before removing them. Do not run two stacks on 2222.

1. Run `docker compose down --remove-orphans` in the project directory. **Do not use `-v`**: it can delete the host key and audit volume.
2. While stopped, back up `storage/` (including SQLite sidecar files if present), `qcowrie/models/`, `.env` and any required Docker volumes outside the repository. Keep the same Compose project name to reuse the volume.
3. Update the checkout. Review `.env` and clear obsolete `COMPOSE_FILE` overrides. Check `docker compose config --services` lists only `backend` and `dashboard`.
4. Run `docker compose up --build -d --remove-orphans`. Existing session history is retained; a missing `sessions.total_events` column is added automatically.

Switching from a different SSH implementation may change the host key. On Mint, obtain the new fingerprint from the running backend:

```bash
docker compose exec -T backend python -c "import asyncssh; print(asyncssh.read_private_key('/app/adaptive/ssh_host_key').get_fingerprint())"
```

Compare it with the client's prompt using a trusted channel. Do not bypass host-key checking. Only replace an old entry for the verified `[Mint-IP]:2222` endpoint, never the administrative SSH entry.

## Verify from the lab client

Replace `MINT_LAB_IP` with the Mint VM's lab address, not Kali's address or `localhost`.

```bash
ssh -p 2222 -o PreferredAuthentications=password -o PubkeyAuthentication=no admin@MINT_LAB_IP
```

- **Login-only check:** Enter three incorrect disposable passwords in one connection. In **Live Attack Monitoring → Logins**, refresh and check the source address. Expect one session with three failures, not three commands. A client may stop earlier or reconnect; count actual prompts and session IDs.
- **Virtual shell check:** Reconnect using the simulation-only pair `admin` / `admin`. Try `pwd`, `whoami` and `uname -a`, then `exit`. Compare Commands and Responses for that session. The policy may alter a reply. A live marker means a reply was generated, not that the client received it.
- **Persistence check:** Restart with `docker compose restart backend`, wait for health and verify that history remains. New SSH sessions get fresh virtual filesystems.

### If port 2222 appears closed

Run on Mint:

```bash
docker compose ps -a
docker compose port backend 2222
docker compose logs --tail=80 backend dashboard
docker compose config
```

- **Exited or restarting:** Check the first error for a port conflict, missing classifier or unwritable bind mount. Check directory ownership against UID 1000. Do not disable host SSH or make directories world-writable.
- **Healthy but unreachable:** The health probe checks an SSH banner *inside* the container, not the path from Kali. Verify the published address, the VM network adapter and lab firewall policy. A private address must belong to Mint. After changing `.env`, recreate with `docker compose up -d --force-recreate`. Do not open the port to public networks.
- **Connected but no logins:** Check the explicit `-p 2222`, refresh the login feed and clear filters. TCP probes can create connections without an authentication attempt. Internal loopback banner checks are excluded. Dashboard health checks only verify Streamlit HTTP availability.
- **Unexpected sessions:** Check timestamps, historical imports and source addresses. The login feed shows the latest 100 matching sessions with authentication activity; Overview includes historical records. Multiple predictions can belong to one session.

## Workflow

```mermaid
flowchart TD
    A[Lab client on TCP 2222] --> B[AsyncSSH backend]
    B --> C[JSONL audit and inline session processing]
    C --> D[25 numerical features]
    D --> E[Random Forest: 10 categories]
    E --> F[Q-Cowrie: 8 states and 6 actions]
    F --> G[Response rules and virtual filesystem]
    G -->|Virtual reply| B
    C --> H[(SQLite)]
    G --> H
    F --> I[Persistent Q-table]
    H --> J[Streamlit on Mint port 8501]
    I --> J
    J --> K[PDF report]
```

[AsyncSSH](honeypot/ssh_honeypot.py) formats Cowrie-compatible events. The [pipeline](backend/main.py) processes them directly, without polling or replaying its audit file. It merges earlier logins and commands by connection ID. Separate `ingest` and `tail` modes remain available for compatible external logs; never import the live audit stream into the same database.

The [classifier](ml_engine/predict_attack.py) estimates Reconnaissance, Brute Force, Initial Access, Privilege Escalation, Tool Transfer, Malware Deployment, Persistence, Resource Hijacking, Data Exfiltration, or Benign or Unknown Activity. Scores below 0.40 fall back to Benign or Unknown Activity. The [synthetic dataset](ml_engine/dataset/synthetic_honeypot_sessions.csv) has 1,200 rows, 120 per class. The saved 200-tree forest trained on 900 rows and matched **287/300 (95.67%)** held-out synthetic labels. [Evaluation metrics](ml_engine/models/evaluation_metrics.json) do not measure real-world detection or attack prevention.

[Q-Cowrie](qcowrie/) updates state-action values online, not the forest. The [decision engine](adaptive_engine/decision_engine.py) and [deception manager](adaptive_engine/deception_manager.py) combine policy and response rules to Allow, Block, Delay or Insult. These four virtual responses are distinct from the six Q-actions. Simulated files and system information can change during the connection. Commands are not passed to a host shell. Delays are capped at three seconds; processing is limited to 200 commands per connection and 4,096 characters per command.

## Dashboard and evidence

- **Overview**, **Live Attack Monitoring** and **Attacker Sessions** show activity, logins, precautions and session details.
- **Attack Classification** and **Machine Learning Performance** distinguish live predictions from saved evaluation metrics.
- **Q-Learning Analysis**, **Dynamic Deception Activity** and **Attack Timeline** show decisions, simulated changes and commands.
- **Reports and Analytics** generates a PDF and displays system events.

**Precautions** checks observed behavior independently of the model. For example, three failed logins across separate sessions from one IP within a ten-minute window can merit review even when each prediction is uncertain. Correlation uses session activity times, not exact per-attempt times. Shared IPs and address changes limit attribution. Advice is not automatic firewall enforcement.

## Persistence and privacy

| Location | Contents |
|---|---|
| `storage/honeypot.db` | Working SQLite history, predictions, decisions and responses |
| `storage/samplehoneypot.db` | Separate demonstration database, not loaded by default |
| `qcowrie/models/` | Transition matrix and mutable Q-table; use one backend writer |
| `ml_engine/models/` | Classifier and evaluation artifacts, read-only in normal deployment |
| `adaptive_runtime` volume | SSH host key and `/app/adaptive/cowrie.json` audit stream |
| `reports/generated/` | Generated PDF reports |

The live logger omits password fields, but commands, IPs and usernames can contain sensitive information. Protect volumes, backups and exports. Monitor disk space and establish a retention policy. SQLite and audit writes are separate; a crash can leave incomplete records. Stop with `docker compose down`.

## Optional automated checks — lab VM only

Use a disposable image without deployment mounts or external network access. The tests include loopback SSH and model training; they do not verify reachability from another VM.

```bash
docker build -t honeypot-tests .
docker run --rm --network none honeypot-tests sh -ec 'cd /app/qcowrie && python scripts/run_offline_training.py && python -m pytest tests && cd /app && python -m pytest tests'
```
