"""
Isolated Virtual Filesystem (Sandboxed Debian 11 HoneyFS)

Maintains a completely in-memory POSIX-like filesystem per attacker session.
Never reads from or writes to the host operating system. Supports dynamic
deception mutations (decoy directories, canary configs, dynamic CPU/system
profiles) that take effect immediately during an active SSH session.
"""

from __future__ import annotations

import posixpath
import shlex
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple


@dataclass
class VirtualNode:
    """Represents a virtual file or directory inside the sandboxed honeyfs."""

    is_dir: bool
    content: str = ""
    permissions: str = "rwxr-xr-x"
    owner: str = "root"
    modified_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%b %d %H:%M")
    )


class VirtualFilesystem:
    """
    In-memory virtual filesystem emulating a Debian 11 host for a single
    honeypot session.
    """

    def __init__(self, hostname: str = "debian-srv", username: str = "root") -> None:
        self.hostname = hostname
        self.username = username
        self.cwd = "/root" if username == "root" else f"/home/{username}"
        self.cpu_cores = 4
        self.cpu_model = "Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz"
        self.nodes: Dict[str, VirtualNode] = {}
        self.command_history: List[str] = []
        self._seed_debian_baseline()

    def _seed_debian_baseline(self) -> None:
        dirs = [
            "/", "/root", "/root/.ssh", "/home", "/home/admin", "/home/admin/.ssh",
            "/etc", "/etc/ssh", "/etc/cron.d", "/etc/sudoers.d", "/opt",
            "/tmp", "/var", "/var/tmp", "/var/log", "/var/backups",
            "/var/spool", "/var/spool/cron", "/var/spool/cron/crontabs", "/proc",
        ]
        for d in dirs:
            self.nodes[d] = VirtualNode(is_dir=True, permissions="rwxr-xr-x")

        self.nodes["/etc/issue"] = VirtualNode(
            is_dir=False, content="Debian GNU/Linux 11 \\n \\l\n", permissions="rw-r--r--"
        )
        self.nodes["/etc/hostname"] = VirtualNode(
            is_dir=False, content=f"{self.hostname}\n", permissions="rw-r--r--"
        )
        self.nodes["/etc/hosts"] = VirtualNode(
            is_dir=False,
            content=f"127.0.0.1\tlocalhost\n127.0.1.1\t{self.hostname}\n",
            permissions="rw-r--r--",
        )
        self.nodes["/etc/passwd"] = VirtualNode(
            is_dir=False,
            content=(
                "root:x:0:0:root:/root:/bin/bash\n"
                "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
                "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
                "sshd:x:108:65534::/run/sshd:/usr/sbin/nologin\n"
                "admin:x:1000:1000:Admin User:/home/admin:/bin/bash\n"
            ),
            permissions="rw-r--r--",
        )
        self.nodes["/etc/shadow"] = VirtualNode(
            is_dir=False,
            content=(
                "root:*:19300:0:99999:7:::\n"
                "admin:!:19300:0:99999:7:::\n"
            ),
            permissions="rw-r-----",
        )
        self.nodes["/etc/ssh/sshd_config"] = VirtualNode(
            is_dir=False,
            content="Port 2222\nPermitRootLogin yes\nPasswordAuthentication yes\n",
            permissions="rw-r--r--",
        )
        self.nodes["/root/README.txt"] = VirtualNode(
            is_dir=False,
            content="Debian 11 Maintenance Server - Internal Staging\n",
            permissions="rw-r--r--",
        )
        self.nodes["/var/log/auth.log"] = VirtualNode(
            is_dir=False,
            content="Feb 12 10:00:01 debian-srv sshd[789]: Server listening on 0.0.0.0 port 2222.\n",
            permissions="rw-r-----",
        )
        self._refresh_proc_files()

    def _refresh_proc_files(self) -> None:
        cpu_blocks = []
        for idx in range(self.cpu_cores):
            cpu_blocks.append(
                f"processor\t: {idx}\n"
                f"vendor_id\t: GenuineIntel\n"
                f"model name\t: {self.cpu_model}\n"
                f"cpu MHz\t\t: 2399.996\n"
                f"cache size\t: 35840 KB\n"
            )
        self.nodes["/proc/cpuinfo"] = VirtualNode(
            is_dir=False, content="\n".join(cpu_blocks), permissions="r--r--r--"
        )
        self.nodes["/proc/meminfo"] = VirtualNode(
            is_dir=False,
            content="MemTotal:        8388608 kB\nMemFree:         5550080 kB\nMemAvailable:    6802432 kB\n",
            permissions="r--r--r--",
        )
        self.nodes["/proc/version"] = VirtualNode(
            is_dir=False,
            content="Linux version 5.10.0-19-amd64 (debian-kernel@lists.debian.org)\n",
            permissions="r--r--r--",
        )

    def resolve_path(self, raw_path: str) -> str:
        """Resolves a relative, `~`, or absolute path inside the virtual FS."""
        cleaned = raw_path.strip()
        if cleaned == "~" or cleaned.startswith("~/"):
            home = "/root" if self.username == "root" else f"/home/{self.username}"
            cleaned = home + cleaned[1:]
        if not cleaned.startswith("/"):
            cleaned = posixpath.join(self.cwd, cleaned)
        norm = posixpath.normpath(cleaned)
        return "/" if not norm.startswith("/") else norm

    def ensure_dir(self, path: str) -> str:
        """Creates a virtual directory and any missing parent directories."""
        norm = self.resolve_path(path)
        parts = [p for p in norm.split("/") if p]
        cur = ""
        for part in parts:
            cur += "/" + part
            if cur not in self.nodes:
                self.nodes[cur] = VirtualNode(is_dir=True, permissions="rwxr-xr-x")
        return norm

    def write_file(self, path: str, content: str, append: bool = False, permissions: str = "rw-r--r--") -> str:
        """Creates or updates a virtual file safely in memory."""
        norm = self.resolve_path(path)
        parent = posixpath.dirname(norm)
        if parent and parent != "/":
            self.ensure_dir(parent)
        if append and norm in self.nodes and not self.nodes[norm].is_dir:
            self.nodes[norm].content += content
        else:
            self.nodes[norm] = VirtualNode(is_dir=False, content=content, permissions=permissions)
        return norm

    def set_cpu_profile(self, cores: int, model_name: str) -> None:
        """Dynamically updates virtual CPU specs reflected in `/proc/cpuinfo` and `lscpu`."""
        self.cpu_cores = max(1, int(cores))
        self.cpu_model = model_name
        self._refresh_proc_files()

    def list_dir(self, path: Optional[str] = None, long_fmt: bool = False, show_all: bool = False) -> Tuple[str, int]:
        target = self.resolve_path(path or self.cwd)
        node = self.nodes.get(target)
        if node is None:
            return f"ls: cannot access '{path or target}': No such file or directory\n", 2
        if not node.is_dir:
            name = posixpath.basename(target)
            if long_fmt:
                return f"-{node.permissions} 1 {node.owner} {node.owner} {len(node.content)} {node.modified_at} {name}\n", 0
            return f"{name}\n", 0

        prefix = "/" if target == "/" else target + "/"
        children: List[Tuple[str, VirtualNode]] = []
        for p, n in sorted(self.nodes.items()):
            if p == target or not p.startswith(prefix):
                continue
            rel = p[len(prefix):]
            if "/" not in rel:
                if not show_all and rel.startswith("."):
                    continue
                children.append((rel, n))

        if not long_fmt:
            return ("  ".join(name for name, _ in children) + ("\n" if children else "")), 0

        lines = [f"total {len(children) * 4}"]
        for name, cnode in children:
            kind = "d" if cnode.is_dir else "-"
            size = 4096 if cnode.is_dir else len(cnode.content)
            lines.append(f"{kind}{cnode.permissions} 1 {cnode.owner} {cnode.owner} {size:6d} {cnode.modified_at} {name}")
        return "\n".join(lines) + "\n", 0

    def execute_command(self, raw_cmd: str) -> Optional[Tuple[str, int]]:
        """
        Handles filesystem/shell commands inside the virtual FS.
        Returns `(stdout, exit_code)` if handled by VirtualFilesystem, or `None`
        to defer to Q-Cowrie's response handler.
        """
        cmd_str = raw_cmd.strip()
        if not cmd_str:
            return "", 0
        self.command_history.append(cmd_str)

        # Handle simple redirection (`echo '...' > file` or `>> file`)
        if ">>" in cmd_str or ">" in cmd_str:
            sep = ">>" if ">>" in cmd_str else ">"
            left, right = cmd_str.split(sep, 1)
            target = right.strip().split()[0] if right.strip() else ""
            if target and left.strip().lower().startswith("echo "):
                text = left.strip()[5:].strip().strip("'\"") + "\n"
                self.write_file(target, text, append=(sep == ">>"))
                return "", 0

        try:
            tokens = shlex.split(cmd_str)
        except ValueError:
            tokens = cmd_str.split()
        if not tokens:
            return "", 0

        prog = tokens[0].lower()
        args = tokens[1:]

        if prog == "pwd":
            return f"{self.cwd}\n", 0

        if prog == "cd":
            dest = args[0] if args else "~"
            resolved = self.resolve_path(dest)
            node = self.nodes.get(resolved)
            if node and node.is_dir:
                self.cwd = resolved
                return "", 0
            return f"bash: cd: {dest}: No such file or directory\n", 1

        if prog in ("ls", "dir"):
            long_fmt = any(a.startswith("-") and "l" in a for a in args)
            show_all = any(a.startswith("-") and "a" in a for a in args)
            paths = [a for a in args if not a.startswith("-")]
            return self.list_dir(paths[0] if paths else self.cwd, long_fmt=long_fmt, show_all=show_all)

        if prog == "cat":
            if not args:
                return "", 0
            outputs = []
            for p in args:
                resolved = self.resolve_path(p)
                node = self.nodes.get(resolved)
                if node is None:
                    outputs.append(f"cat: {p}: No such file or directory\n")
                elif node.is_dir:
                    outputs.append(f"cat: {p}: Is a directory\n")
                else:
                    outputs.append(node.content)
            return "".join(outputs), 0

        if prog == "mkdir":
            for a in args:
                if not a.startswith("-"):
                    self.ensure_dir(a)
            return "", 0

        if prog == "touch":
            for a in args:
                if not a.startswith("-"):
                    resolved = self.resolve_path(a)
                    if resolved not in self.nodes:
                        self.write_file(resolved, "")
            return "", 0

        if prog == "rm":
            targets = [a for a in args if not a.startswith("-")]
            recursive = any(a.startswith("-") and "r" in a for a in args)
            for t in targets:
                resolved = self.resolve_path(t)
                if resolved in ("/", "/etc", "/bin", "/usr"):
                    return f"rm: cannot remove '{t}': Permission denied\n", 1
                if resolved in self.nodes:
                    if self.nodes[resolved].is_dir and not recursive:
                        return f"rm: cannot remove '{t}': Is a directory\n", 1
                    prefix = resolved + "/"
                    to_del = [k for k in self.nodes if k == resolved or k.startswith(prefix)]
                    for k in to_del:
                        del self.nodes[k]
            return "", 0

        if prog == "chmod":
            return "", 0

        if prog == "find":
            root_arg = args[0] if args and not args[0].startswith("-") else self.cwd
            base = self.resolve_path(root_arg)
            prefix = "/" if base == "/" else base + "/"
            matches = [
                p for p in sorted(self.nodes.keys())
                if p == base or p.startswith(prefix)
            ]
            return ("\n".join(matches) + "\n") if matches else "", 0

        if prog == "history":
            lines = [f"  {i:3d}  {c}" for i, c in enumerate(self.command_history, 1)]
            return "\n".join(lines) + "\n", 0

        if prog == "echo":
            return " ".join(args) + "\n", 0

        if prog == "lscpu":
            return (
                "Architecture:                    x86_64\n"
                f"CPU(s):                          {self.cpu_cores}\n"
                f"On-line CPU(s) list:             0-{max(self.cpu_cores - 1, 0)}\n"
                "Vendor ID:                       GenuineIntel\n"
                f"Model name:                      {self.cpu_model}\n"
            ), 0

        return None

    def snapshot_summary(self) -> Dict[str, int | List[str]]:
        """Returns a compact summary of virtual filesystem paths."""
        files = sorted(p for p, n in self.nodes.items() if not n.is_dir)
        dirs = sorted(p for p, n in self.nodes.items() if n.is_dir)
        return {
            "cwd": self.cwd,
            "cpu_cores": self.cpu_cores,
            "directory_count": len(dirs),
            "file_count": len(files),
            "files": files,
        }
