# Optional SSH gateway: Linux Mint lab guide

The gateway is an additional deployment mode. The existing Cowrie and direct adaptive modes still run without it. **Do not disable or move Mint's administrative SSH service.** Use the VM console and a dedicated lab interface. If anything already owns TCP 22 on the intended address, keep using the high-port pilot. No script here edits `/etc/ssh`, firewall rules, system accounts or host `authorized_keys`.

## 1. Boundaries and behavior

| Listener | Who can reach it in this mode | Purpose |
|---|---|---|
| Gateway host `22` → container `8022` | Selected host interface; defaults to loopback | AsyncSSH requires a registered signed key for real access; guest access is decoy-only. Use `10022` for the first pilot. |
| `real-ssh:2223` | Dedicated administrator-managed private Docker network | Existing, separate lab SSH server. **Not supplied, changed or published by this stack.** |
| `backend:2222` | Internal `decoy_private` network, no host port | Adaptive virtual SSH server. Requires a signed relay identity; its standalone password accounts are disabled here. |
| `127.0.0.1:8501` | Mint console browser | Dashboard, including the optional Gateway feed. It has no built-in login. |

The gateway does not let a client choose a network destination. It supports one interactive shell or exec request per connection, not SSH forwarding, SFTP, agent forwarding, X11 or multiplexed shell sessions. A new channel requires a new connection. Use `ControlMaster=no` and `ControlPath=none` when testing different keys. An authorized real account can do whatever that account is permitted to do on the backend; restrict those accounts and network egress separately.

| Client evidence | Decision |
|---|---|
| Registered username + active registered key + valid signature | Recheck policy and connect as the same named real account, using that account's gateway service key. |
| No active keys for this username (unknown, root or fully revoked) | Start a guest session on the decoy without requesting a client key. No real route exists for this connection. |
| Active username + wrong, revoked, unsigned or missing key | Reject incorrect offers and let the client try more keys. If it selects keyboard-interactive, grant **only** a virtual shell without asking any questions or requesting a password. |
| Client refuses the fallback method, exceeds the offer limit or uses a malformed name | Disconnect rather than relax real authentication. SSH clients choose the authentication methods they try. |
| Bad backend host key, failed backend authentication or unreachable backend | Fail closed. No automatic fallback from one backend to the other. |

For real access, both SSH hops use AsyncSSH signature verification. For guests, the original username is an unverified claim; the second hop uses the dedicated gateway relay key. A guest can see a shell prompt with no private key. **Never infer that this is the real server.** Do not type secrets into a virtual shell. The client retains its private key. The gateway generates independent service credentials and pins both server host keys. A signed relay username carries the original source IP, username and connection ID to the decoy. It uses the address seen by the gateway, which can reflect NAT. The IP is not an access grant. The Gateway feed and decoy session use the same connection ID for correlation.

## 2. Test first on the Mint VM only

Use disposable keys and an unprivileged test account on a separate lab backend. Follow sections 3–5 using the high-port pilot, then manually verify the scenarios in section 7. Keep the gateway isolated until the routing, backend authentication and network isolation checks pass.

## 3. Prepare isolated infrastructure

1. Use Docker Compose **2.24.4 or newer** and a checkout owned by the lab user (container UID 1000). Keep the checkout and `.gateway/` private. Do not use world-writable permissions. Check `id -u`, `docker compose version` and `ss -ltn` from the VM console.
2. Stop the previous project deployment with its own Compose file set. Back up `storage/honeypot.db` and Q-table while stopped. Run `./setup.sh` if preparing a fresh checkout. Do not use `--demo` for measurements.
3. Arrange a dedicated, isolated **lab** SSH server on a second Docker network. The server must already support key-only logins as individual unprivileged accounts on port `2223`. Do not use Mint's management sshd, a public SSH host, a shared administrator account, a Docker socket mount or host networking. For a fresh lab network, the administrator can create it with `docker network create --internal honeypot_real_private` and attach only the dedicated server under the DNS alias `real-ssh`. Do not publish `2223` to the host. With an existing network, verify `docker network inspect honeypot_real_private` shows `Internal: true` and only the expected members. The Compose overlay references the network as external and does not create or secure it for you.
4. Verify the real server's SSH host **public** key and SHA256 fingerprint using the server console or another independent trusted channel. Copy only that public line into `~/real_host.pub` on Mint. Never use an unverified network scan as the trust source. Prefer Ed25519. Use distinct keys for each host, user and service.
5. Set only these deployment settings in the root `.env` for the pilot (merge with existing settings, do not overwrite unrelated values):

```dotenv
GATEWAY_BIND_IP=127.0.0.1
GATEWAY_PORT=10022
GATEWAY_REAL_NETWORK=honeypot_real_private
GATEWAY_REAL_HOST=real-ssh
GATEWAY_REAL_PORT=2223
```

The gateway service reads these through Compose interpolation. The gateway layer must be last. Keep `GATEWAY_REAL_HOST` an administrator-controlled name on the private network. A missing external network, uninitialized keys or occupied port must be fixed before deployment; do not work around this by exposing a backend.

## 4. Initialize the gateway and register a user

On Mint, initialize once. The admin helper builds the small gateway image, then runs a non-networked administration container. Its service keys stay under `.gateway/`, excluded from Git and the Docker build context. The registry stores public lines, SHA256 fingerprints, usernames and registration/revocation dates. The command refuses a different real-host pin on subsequent initialization.

```bash
ssh-keygen -lf ~/real_host.pub
./gateway-admin.sh init < ~/real_host.pub
./gateway-admin.sh host-key
```

**On the trusted user's device**, generate a new key with a passphrase, using a new filename. Never send the private file to the administrator. Transfer only `mint_lab_alice.pub` to the administrator and compare its fingerprint independently.

```bash
ssh-keygen -t ed25519 -f ~/.ssh/mint_lab_alice -C alice-lab
ssh-keygen -lf ~/.ssh/mint_lab_alice.pub
```

**On Mint**, after independently verifying the user and the key:

```bash
ssh-keygen -lf ~/mint_lab_alice.pub
./gateway-admin.sh add alice < ~/mint_lab_alice.pub
./gateway-admin.sh list
./gateway-admin.sh backend-key alice
```

`add` accepts one plain OpenSSH public line, not a private key or `authorized_keys` options. Use lowercase POSIX-style names matching `[a-z_][a-z0-9_-]{0,31}`. Registration rejects `root`; also exclude privileged, service and administrative accounts by policy. Never register a key for more than one account.

`add` and `backend-key` print a **gateway-generated public authorization line**, beginning `restrict,pty`. Have the real-server administrator install that line for **alice only** in her dedicated lab backend account. It is not Alice's client public key. Do not replace existing administrative files or give this line to another account. Restrict that server to key authentication from its private interface and disable forwarding. Repeat separately for every user. The gateway will not automatically provision a real account. A missing authorization line is expected to produce `backend_failed`, not a decoy session.

## 5. Start the optional mode safely

For convenience, define this shell function in the current Mint terminal. Recreate it after opening a new terminal.

```bash
gw() {
  docker compose -f docker-compose.yml -f docker-compose.adaptive.yml -f docker-compose.gateway.yml "$@"
}
gw config --quiet
gw config --services
gw up --build -d
gw ps
```

Expected services: `backend`, `gateway`, `dashboard`. Only the gateway and the loopback dashboard should have published ports. Check that the backend has no host mapping and the decoy is not attached to `honeypot_real_private`. The default and adaptive modes must not run concurrently with this mode. Docker startup order is not a readiness test; wait for the backend to finish loading the model before connecting.

For the **loopback pilot**, use an authorized test client on Mint. For a separate client VM, bind only to Mint's private lab address, recreate the gateway with `gw up -d gateway`, and use that address instead of `127.0.0.1` in both the host pin and the SSH command. Keep `10022` until the pilot passes. Never expose a management or public network to the test gateway.

Pin the gateway host key on the client using the verified output of `./gateway-admin.sh host-key`. For the loopback example, save that single public line as `~/gateway_host.pub` on the client. Use a new, dedicated known-hosts file, not your management SSH configuration.

```bash
mkdir -p ~/.ssh
printf '[127.0.0.1]:10022 ' > ~/.ssh/mint_lab_known_hosts
cat ~/gateway_host.pub >> ~/.ssh/mint_lab_known_hosts
ssh -p 10022 -o IdentitiesOnly=yes -o ControlPath=none -o ForwardAgent=no \
    -o StrictHostKeyChecking=yes -o UserKnownHostsFile=~/.ssh/mint_lab_known_hosts \
    -i ~/.ssh/mint_lab_alice alice@127.0.0.1 pwd
```

For the requested final configuration **only on a dedicated free address**, set `GATEWAY_PORT=22` and `GATEWAY_BIND_IP` to the private lab address, then `gw up -d gateway`. For port 22 OpenSSH uses the bare hostname/address in the known-hosts file, not `[address]:10022`. Verify the host pin again. If Mint administrative SSH already binds all interfaces, keep the high port or use a separate dedicated VM. Do not stop sshd.

## 6. Revocation, rotation and rollback

- `./gateway-admin.sh list` shows account, fingerprint, registration time and revocation state. Use the full `SHA256:...` fingerprint from that output.
- `./gateway-admin.sh revoke alice 'SHA256:REPLACE_WITH_FULL_FINGERPRINT'` disables that key. Revoked entries are retained. A revoked key cannot grant real access; the client may still receive a decoy shell. Registry changes apply on subsequent checks without restarting the gateway. **Already-open shells are not automatically killed.** In an emergency stop the gateway with `gw stop gateway` and terminate any surviving backend sessions through the server administrator.
- To rotate a user key, verify and `add` a new `.pub` for the same account, test it, then revoke the previous fingerprint. The per-account service key stays the same. To retire an account revoke every client key and remove its dedicated service authorization from the real backend. Client revocation alone cannot mitigate a stolen gateway service key.
- Back up `.gateway/` securely, encrypted and separately from telemetry. The gateway holds service private keys, never the client's private key. If the real host key changes, stop the gateway and independently verify the replacement before replacing `.gateway/config/real_host.pub`. Recreate the gateway. Never disable pinning.
- To roll back: `gw down` without `-v`, then `docker compose up --build -d` for the original Cowrie mode. The separate admin SSH service and external backend network are not modified.

## 7. Evidence and acceptance criteria

Open `http://127.0.0.1:8501` on Mint, then **Live Attack Monitoring → Gateway**. Filter by source IP. Counts cover all matching history; the table shows the newest 100 events. For new events, `verified` / `real` means the registered key and signature were accepted. A guest instead has `connected` / `honeypot` with reason `no_active_registration` or `no_verified_key`. The decoy's virtual login is not authentication to a real user account. `connected` means the second SSH hop authenticated, not that a command succeeded. `rejected` counts rejected key offers, including unsigned probes, and a retry can still succeed. `failed` counts connections closed before authentication, including cancellations. AsyncSSH does not expose every bad signature as a distinct application callback. `backend_failed` and its reason indicate backend problems. Keep verified records and failed attempts separate when reporting results.

For the loopback pilot, after pinning the gateway key as in section 5, compare these **separate connections** using a disposable registered account. The first selects the guest method and the second presents the registered key. Do not type any secrets into either shell. Check the route and reason in the dashboard and verify the real server's independent account logs.

```bash
ssh -p 10022 -o ControlPath=none -o PubkeyAuthentication=no -o PreferredAuthentications=keyboard-interactive -o StrictHostKeyChecking=yes -o UserKnownHostsFile=~/.ssh/mint_lab_known_hosts alice@127.0.0.1 pwd
ssh -p 10022 -o ControlPath=none -o IdentitiesOnly=yes -o PreferredAuthentications=publickey -o StrictHostKeyChecking=yes -o UserKnownHostsFile=~/.ssh/mint_lab_known_hosts -i ~/.ssh/mint_lab_alice alice@127.0.0.1 pwd
```

| VM scenario | Expected evidence, not a claim of a completed trial |
|---|---|
| Active registered pair, repeated from two different source addresses | Both reach only the corresponding real account. No new honeypot sessions or model predictions. |
| Wrong key followed by the correct key for the registered name | Rejected offer followed by verified and connected for the same connection ID. |
| Unknown name, with or without a key | `connected` / `honeypot` with `no_active_registration`. No real account access. |
| Active username, no usable key, keyboard-interactive enabled | `connected` / `honeypot` with `no_verified_key`. No password prompt. |
| Revoked key only, incorrect username or disabled guest method | Decoy or disconnect, never `connected` / `real`. |
| Simultaneous trusted and decoy connections | Separate IDs and outcomes; only the decoy produces classifier snapshots and Q-decisions. |
| Backend credential rejected or pinned key mismatched | Failure on that route only, no fallback. Use disposable fixtures, not production credential changes. |
| Isolation | Check both network memberships, no published ports on either backend, denied SSH forwarding and no real server command records for the decoy test. |

`gateway_events` is stored in `.gateway/audit/gateway.db`, mounted read-only in the dashboard. Registry and service keys are not mounted there. Real commands, passwords and key material are not audit fields. The existing decoy command log and database can still contain arbitrary text entered in a virtual shell. Never type real secrets in the lab. Protect audit usernames and IPs, define retention and monitor disk usage.

**Limitations:** This is a terminating proxy, not end-to-end SSH encryption between the client and the private server. The gateway is a privileged trust boundary. The distinct treatment of known names can reveal registration status; mistyped unknown identities can enter the decoy. Guest admission does not collect passwords. For active names, clients restricted to public-key authentication will disconnect if no valid key is offered; clients preferring keyboard-interactive first can enter the decoy before offering a key. Use public-key first for legitimate access. Interpreting every unregistered user as an attacker would bias the research. No routing decision depends on a model score, IP allowlist or a username alone.
