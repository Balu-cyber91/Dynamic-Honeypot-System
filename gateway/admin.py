"""Offline administrator commands. Standard input accepts one OpenSSH public line only."""

import argparse
import os
from pathlib import Path
import sqlite3
import sys

import asyncssh

from gateway.registry import Registry, USERNAME


def read_public():
    line = sys.stdin.buffer.read(16385).strip()
    if len(line) > 16384 or b'\n' in line or not line.startswith((b'ssh-ed25519 ', b'ssh-rsa ', b'ecdsa-sha2-')):
        raise ValueError('Expected one plain OpenSSH public key (.pub), without authorized_keys options')
    return asyncssh.import_public_key(line).convert_to_public()


def provision(path: Path):
    if not path.exists():
        key = asyncssh.generate_private_key('ssh-ed25519')
        with path.open('xb') as output:
            output.write(key.export_private_key())
    return asyncssh.read_private_key(path).export_public_key()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    commands.add_parser('init', help='Read verified real SSH host public key from stdin')
    commands.add_parser('list')
    commands.add_parser('host-key')
    for name in ('add', 'revoke', 'backend-key'):
        sub = commands.add_parser(name)
        sub.add_argument('username')
        if name == 'revoke':
            sub.add_argument('fingerprint')
    args = parser.parse_args()
    os.umask(0o077)
    base = Path('/state')
    config, decoy = base / 'config', base / 'decoy'
    accounts = config / 'accounts'
    registry_path = config / 'registry.db'
    if args.action == 'init':
        pin = read_public().export_public_key()
        for path in (config, accounts, decoy, base / 'audit'):
            path.mkdir(mode=0o700, exist_ok=True)
        pin_path = config / 'real_host.pub'
        if pin_path.exists() and asyncssh.read_public_key(pin_path) != asyncssh.import_public_key(pin):
            raise ValueError('Real host pin changed. Verify out of band; refusing automatic replacement.')
        pin_path.write_bytes(pin)
        (config / 'gateway_host.pub').write_bytes(provision(config / 'gateway_host'))
        (config / 'decoy_host.pub').write_bytes(provision(decoy / 'host'))
        (decoy / 'relay.pub').write_bytes(provision(config / 'relay'))
        Registry(registry_path)
        print('Gateway host public key:')
        print((config / 'gateway_host.pub').read_text().strip())
        return
    if not registry_path.is_file():
        raise ValueError('Run init first')
    registry = Registry(registry_path)
    if args.action == 'list':
        for name, fingerprint, created, revoked in registry.entries():
            print(name, fingerprint, created, 'revoked ' + revoked if revoked else 'active')
    elif args.action == 'host-key':
        print((config / 'gateway_host.pub').read_text().strip())
    elif args.action == 'revoke':
        registry.revoke(args.username, args.fingerprint)
    else:
        user = args.username
        if not USERNAME.fullmatch(user) or user == 'root':
            raise ValueError('Invalid or privileged username')
        if args.action == 'add':
            key = read_public()
            public = provision(accounts / user)
            registry.add(user, key)
        else:
            if not any(name == user and not revoked for name, _, _, revoked in registry.entries()):
                raise ValueError('No active registration')
            public = asyncssh.read_private_key(accounts / user).export_public_key()
        # Only this gateway-generated public credential goes on the real backend.
        print('restrict,pty ' + public.decode().strip() + ' gateway-' + user)


if __name__ == '__main__':
    try:
        main()
    except sqlite3.IntegrityError:
        sys.exit('Fingerprint already registered or revoked. Use a new key.')
    except (ValueError, OSError, sqlite3.Error) as error:
        sys.exit(str(error))
