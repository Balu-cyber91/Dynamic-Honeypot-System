"""Only signed, registered keys can reach real SSH. Guest sessions are decoy-only."""

import asyncio
from dataclasses import dataclass
import os
from pathlib import Path
import sqlite3
import uuid

import asyncssh

from gateway.registry import Registry, USERNAME
from storage.gateway_audit import GatewayAudit


@dataclass(frozen=True)
class Endpoint:
    host: str
    port: int
    host_public_key: asyncssh.SSHKey
    key_dir: Path


class GatewaySession(asyncssh.SSHServer):
    def __init__(self, registry: Registry, audit: GatewayAudit):
        self.registry = registry
        self.audit = audit
        self.connection_id = uuid.uuid4().hex
        self.username = ''
        self.fingerprint = ''
        self.route = 'none'
        self.decoy_reason = ''
        self.offers = 0
        self.started = False
        self.backend = None
        self.disconnected = False

    def connection_made(self, conn):
        self.conn = conn
        self.src_ip = conn.get_extra_info('peername')[0]
        conn.set_extra_info(gateway_session=self)

    def record(self, status, reason):
        self.audit.record(self.connection_id, self.src_ip, self.username, status, self.route, reason)

    def connection_lost(self, exc):
        self.disconnected = True
        if self.backend:
            self.backend.abort()
        if self.route == 'none':
            self.record('failed', 'unauthenticated')
        else:
            self.record('closed', 'connection_closed')

    def begin_auth(self, username):
        self.username = username if USERNAME.fullmatch(username) else '<invalid>'
        self.fingerprint = ''
        self.decoy_reason = ''
        if self.username == '<invalid>':
            self.record('denied', 'policy_denied')
            self.conn.abort()
            return True
        if not self.registry.has_active_account(username):
            # Completing SSH without user authentication is safe only on this
            # decoy-only path. Never upgrade it if a key is registered later.
            self.decoy_reason = 'no_active_registration'
            return False
        return True

    def public_key_auth_supported(self):
        return True

    def kbdint_auth_supported(self):
        return True

    def get_kbdint_challenge(self, username, lang, submethods):
        # SSH has no 'last key' notification. Let the client exhaust its keys
        # before selecting this password-free guest method. Forget unsigned probes.
        self.fingerprint = ''
        if username != self.username or not USERNAME.fullmatch(username):
            return False
        self.decoy_reason = 'no_verified_key'
        return True

    def validate_public_key(self, username, key):
        # AsyncSSH may call this for an unsigned probe. Do not grant a route here.
        self.fingerprint = ''
        self.offers += 1
        if self.offers > 24:
            self.record('denied', 'attempt_limit')
            self.conn.abort()
            return False
        fingerprint = key.get_fingerprint()
        if (self.decoy_reason or username != self.username or
                not self.registry.matches(username, fingerprint)):
            self.record('rejected', 'unauthorized_key')
            return False
        self.fingerprint = fingerprint
        return True

    def auth_completed(self):
        if self.conn.get_extra_info('username') != self.username or self.route != 'none':
            self.conn.abort()
            return
        if self.decoy_reason:
            self.route = 'honeypot'
            return
        # Public key is the only remaining method. AsyncSSH has now verified
        # possession, not merely accepted an unsigned key offer.
        if not self.registry.matches(self.username, self.fingerprint):
            self.record('denied', 'policy_denied')
            self.conn.abort()
            return
        self.route = 'real'
        self.record('verified', 'authorized_key')

    def authorized(self):
        if self.disconnected:
            return False
        if self.route == 'honeypot':
            return bool(self.decoy_reason) and not self.fingerprint
        return (self.route == 'real' and not self.decoy_reason and
                self.registry.matches(self.username, self.fingerprint))

    async def relay(self, process, real: Endpoint, honeypot: Endpoint):
        if self.started or process.subsystem or not self.authorized():
            self.record('denied', 'policy_denied')
            process.exit(1)
            return
        self.started = True
        if self.route == 'real':
            endpoint = real
            account = self.username
            key_path = endpoint.key_dir / account
        else:
            endpoint = honeypot
            # Only the dedicated relay credential can assert this identity to the decoy.
            account = f'gw1|{self.username}|{self.src_ip}|{self.connection_id}'
            key_path = endpoint.key_dir / 'relay'

        try:
            if key_path.stat().st_mode & 0o077:
                raise PermissionError('Unsafe gateway service key permissions')
            service_key = asyncssh.read_private_key(key_path)
            async with asyncssh.connect(
                endpoint.host, endpoint.port, username=account, config=None,
                known_hosts=([endpoint.host_public_key], [], []), client_keys=[service_key],
                agent_path=None, agent_forwarding=False, preferred_auth='publickey',
                password_auth=False, kbdint_auth=False, host_based_auth=False,
                gss_auth=False, gss_kex=False, disable_trivial_auth=True,
                connect_timeout=10, login_timeout=10, encoding=None,
            ) as backend:
                self.backend = backend
                if not self.authorized():
                    self.record('denied', 'policy_denied')
                    process.exit(1)
                    return
                self.record('connected', self.decoy_reason or 'backend_authenticated')
                # Native SSH stream redirection preserves backpressure, terminal signals
                # and binary output. Never spawn a shell or forward client environment.
                peer = await backend.create_process(
                    process.command, term_type=process.term_type, term_size=process.term_size,
                    stdin=process.stdin, stdout=process.stdout, stderr=process.stderr,
                    encoding=None, request_pty=bool(process.term_type),
                )
                await peer.wait_closed()
                status = peer.exit_status
                process.exit(status if status is not None and status >= 0 else 1)
                return
        except asyncssh.HostKeyNotVerifiable:
            reason = 'host_key_mismatch'
        except asyncssh.PermissionDenied:
            reason = 'backend_auth_failed'
        except asyncio.TimeoutError:
            reason = 'backend_timeout'
        except (asyncssh.Error, OSError, ValueError, sqlite3.Error):
            reason = 'backend_unavailable'
        finally:
            self.backend = None
        if not self.disconnected:
            self.record('backend_failed', reason)
            process.exit(1)


async def start_gateway(host: str, port: int, host_key: asyncssh.SSHKey, registry: Registry,
                        audit: GatewayAudit, real: Endpoint, honeypot: Endpoint):
    if real.host_public_key == honeypot.host_public_key:
        raise ValueError('The backend and decoy must have distinct host keys')

    async def handle(process):
        session = process.get_extra_info('gateway_session')
        await session.relay(process, real, honeypot)

    return await asyncssh.create_server(
        lambda: GatewaySession(registry, audit), host, port, server_host_keys=[host_key],
        process_factory=handle, encoding=None, line_editor=False, config=None,
        password_auth=False, kbdint_auth=True, public_key_auth=True, host_based_auth=False,
        gss_auth=False, gss_kex=False, agent_forwarding=False, x11_forwarding=False,
        login_timeout=30, allow_scp=False,
    )


async def main():
    os.umask(0o077)
    root = Path('/registry')
    real = Endpoint(os.getenv('GATEWAY_REAL_HOST', 'real-ssh'), int(os.getenv('GATEWAY_REAL_PORT', '2223')),
                    asyncssh.read_public_key(root / 'real_host.pub'), root / 'accounts')
    decoy = Endpoint('backend', 2222, asyncssh.read_public_key(root / 'decoy_host.pub'), root)
    server = await start_gateway('0.0.0.0', 8022, asyncssh.read_private_key(root / 'gateway_host'),
                                 Registry(root / 'registry.db', readonly=True),
                                 GatewayAudit('/audit/gateway.db'), real, decoy)
    async with server:
        await server.wait_closed()


if __name__ == '__main__':
    asyncio.run(main())
