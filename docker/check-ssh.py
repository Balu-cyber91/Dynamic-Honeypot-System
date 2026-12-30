"""Docker readiness probe: require an SSH identification line, not just an open TCP port."""

import socket

with socket.create_connection(('127.0.0.1', 2222), timeout=3) as client:
    with client.makefile('rb') as stream:
        banner = stream.readline(256)
        if not banner.startswith(b'SSH-2.0-') or not banner.endswith(b'\n'):
            raise SystemExit('Port 2222 did not return an SSH-2.0 banner')
