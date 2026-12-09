"""
Q-Cowrie: Deception & Dynamic Response Module

Implements context-aware dynamic response generation across 4 deception modes:
ALLOW, BLOCK, DELAY, and INSULT, emulating realistic Debian 11 environments,
DNS resolution errors, simulated hardware latency, and psychological engagement taunts.
"""

import time
import random
import re
from typing import Dict, Any, Tuple, Optional

from q_cowrie.constants import (
    AttackState,
    AttackAction,
    ResponseMode,
    INSULT_RESPONSES,
)


class DeceptionResponseHandler:
    """
    Generates dynamic, context-aware responses to adversary actions based on
    Q-Learning policy and deception strategies.
    """

    def __init__(
        self,
        enable_real_delays: bool = True,
        min_delay: float = 3.0,
        max_delay: float = 5.0,
        hostname: str = "debian-srv",
        username: str = "root"
    ):
        self.enable_real_delays = enable_real_delays
        self.min_delay = min_delay
        self.max_delay = max_delay
        self.hostname = hostname
        self.username = username

        # System profile emulations (Debian 11 Bullseye)
        self.system_uname = f"Linux {self.hostname} 5.10.0-19-amd64 #1 SMP Debian 5.10.149-2 (2022-10-21) x86_64 GNU/Linux"
        self.lsb_release = "Distributor ID:\tDebian\nDescription:\tDebian GNU/Linux 11 (bullseye)\nRelease:\t11\nCodename:\tbullseye"

    def select_response_mode(
        self,
        state: AttackState,
        action: AttackAction,
        is_malicious_target: bool = False,
        q_action: Optional[int] = None
    ) -> ResponseMode:
        """
        Determines the deceptive response mode based on threat context:
        - If malicious URL / Miner download / high risk -> BLOCK (or DELAY)
        - If targeted management probe (chmod, top, rm) and in foothold/evasion -> INSULT (experimental probe)
        - If probing / recon in early states -> ALLOW (build trust) or DELAY
        """
        # Malicious ingress or resource manipulation is blocked or delayed to prevent compromise
        if is_malicious_target or action == AttackAction.A6_RESOURCE_MANIPULATION:
            # 70% chance to block with DNS error, 30% to delay
            return ResponseMode.BLOCK if random.random() < 0.75 else ResponseMode.DELAY

        # Sensitive command provocation
        if action in (AttackAction.A5_DISABLE_SECURITY, AttackAction.A3_MODIFY_SYSTEM_FILES):
            # Probe attacker skills via insult or allow partial execution
            if random.random() < 0.35:
                return ResponseMode.INSULT
            return ResponseMode.ALLOW

        # Reconnaissance actions
        if action == AttackAction.A1_SYSTEM_RECON:
            # Inject latency occasionally to simulate busy server
            if random.random() < 0.25:
                return ResponseMode.DELAY
            return ResponseMode.ALLOW

        return ResponseMode.ALLOW

    def generate_allow_response(self, command: str) -> str:
        """Emulates realistic command stdout on a Debian 11 server."""
        cmd = command.strip()
        cmd_lower = cmd.lower()

        if "uname" in cmd_lower:
            return self.system_uname + "\n"

        if "lsb_release" in cmd_lower:
            return self.lsb_release + "\n"

        if "whoami" in cmd_lower:
            return f"{self.username}\n"

        if "id" in cmd_lower:
            return "uid=0(root) gid=0(root) groups=0(root)\n"

        if "lscpu" in cmd_lower or "/proc/cpuinfo" in cmd_lower:
            return (
                "Architecture:                    x86_64\n"
                "CPU op-mode(s):                  32-bit, 64-bit\n"
                "Byte Order:                      Little Endian\n"
                "Address sizes:                   39 bits physical, 48 bits virtual\n"
                "CPU(s):                          4\n"
                "On-line CPU(s) list:             0-3\n"
                "Thread(s) per core:              1\n"
                "Core(s) per socket:              4\n"
                "Socket(s):                       1\n"
                "Vendor ID:                       GenuineIntel\n"
                "Model name:                      Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz\n"
                "CPU MHz:                         2399.996\n"
                "BogoMIPS:                        4799.99\n"
            )

        if "free" in cmd_lower:
            return (
                "               total        used        free      shared  buff/cache   available\n"
                "Mem:            8192        1204        5420          45        1568        6643\n"
                "Swap:           2048           0        2048\n"
            )

        if cmd_lower == "top" or cmd_lower.startswith("top "):
            return (
                "top - 12:00:01 up 14 days,  3:22,  1 user,  load average: 0.15, 0.08, 0.02\n"
                "Tasks: 112 total,   1 running, 111 sleeping,   0 stopped,   0 zombie\n"
                "%Cpu(s):  1.2 us,  0.5 sy,  0.0 ni, 98.1 id,  0.2 wa,  0.0 hi,  0.0 si,  0.0 st\n"
                "MiB Mem :   8192.0 total,   5420.0 free,   1204.0 used,   1568.0 buff/cache\n"
                "MiB Swap:   2048.0 total,   2048.0 free,      0.0 used.   6643.0 avail Mem\n\n"
                "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
                "      1 root      20   0  168344  11456   8420 S   0.0   0.1   0:02.15 systemd\n"
                "    612 root      20   0   14508   3200   2800 S   0.0   0.0   0:00.45 cron\n"
                "    789 root      20   0   12180   7120   5900 S   0.0   0.1   0:00.82 sshd\n"
                "   1025 root      20   0   18420   4100   3200 R   0.0   0.1   0:00.01 top\n"
            )

        if "ps" in cmd_lower:
            return (
                "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
                "root         1  0.0  0.1 168344 11456 ?        Ss   10:00   0:02 /sbin/init\n"
                "root       340  0.0  0.2  34520 18240 ?        Ss   10:00   0:00 /lib/systemd/systemd-journald\n"
                "root       612  0.0  0.0  14508  3200 ?        Ss   10:00   0:00 /usr/sbin/cron -f\n"
                "root       789  0.0  0.0  12180  7120 ?        Ss   10:01   0:00 sshd: root@pts/0\n"
                "root      1024  0.0  0.0   8420  3100 pts/0    R+   10:05   0:00 ps aux\n"
            )

        if "ifconfig" in cmd_lower or "ip a" in cmd_lower or "ip addr" in cmd_lower:
            return (
                "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
                "        inet 192.168.1.105  netmask 255.255.255.0  broadcast 192.168.1.255\n"
                "        inet6 fe80::5054:ff:fe12:3456  prefixlen 64  scopeid 0x20<link>\n"
                "        ether 52:54:00:12:34:56  txqueuelen 1000  (Ethernet)\n"
                "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
                "        inet 127.0.0.1  netmask 255.0.0.0\n"
            )

        if "wget" in cmd_lower or "curl" in cmd_lower:
            url_match = re.search(r"https?://[^\s]+", cmd)
            url = url_match.group(0) if url_match else "http://example.com/asset"
            filename = url.split("/")[-1] or "index.html"
            return (
                f"--{time.strftime('%Y-%m-%d %H:%M:%S')}--  {url}\n"
                f"Resolving {url.split('/')[2]}... 93.184.216.34\n"
                f"Connecting to {url.split('/')[2]}|93.184.216.34|:80... connected.\n"
                f"HTTP request sent, awaiting response... 200 OK\n"
                f"Length: 1198483 (1.1M) [text/plain]\n"
                f"Saving to: '{filename}'\n\n"
                f"{filename}          100%[===================>]   1.14M  5.12MB/s    in 0.2s\n\n"
                f"{time.strftime('%Y-%m-%d %H:%M:%S')} (5.12 MB/s) - '{filename}' saved [1198483/1198483]\n"
            )

        # Default standard execution response
        return ""

    def generate_block_response(self, command: str) -> str:
        """
        Generates realistic deceptive failure feedback such as DNS resolution errors
        (Table 7 in paper: 'nodename nor servname provided, or not known').
        """
        cmd_lower = command.lower()
        url_match = re.search(r"https?://([^\s/:]+)", command)
        domain = url_match.group(1) if url_match else "malicious-host.org"

        if "wget" in cmd_lower:
            return (
                f"--{time.strftime('%Y-%m-%d %H:%M:%S')}--  http://{domain}/\n"
                f"Resolving {domain}... failed: nodename nor servname provided, or not known.\n"
                f"wget: unable to resolve host address '{domain}'\n"
            )
        elif "curl" in cmd_lower:
            return f"curl: (6) Could not resolve host: {domain}\n"
        elif "ping" in cmd_lower:
            return f"ping: {domain}: Name or service not known\n"
        else:
            return f"bash: connection to '{domain}' failed: Host is unreachable\n"

    def generate_delay_response(self, command: str) -> Tuple[str, float]:
        """
        Injects randomized execution delay (3-5s) to mimic network/system latency,
        then returns realistic command feedback (Table 8 in paper).
        """
        delay_duration = random.uniform(self.min_delay, self.max_delay)
        if self.enable_real_delays:
            time.sleep(delay_duration)

        # Return realistic delayed output
        output = self.generate_allow_response(command)
        if not output and ("wget" in command.lower() or "curl" in command.lower()):
            output = self.generate_block_response(command)
        return output, delay_duration

    def generate_insult_response(self, command: str) -> str:
        """
        Generates targeted psychological insult / engagement taunt
        mapped to specific management commands (Section 5.2 / Section 7.1.5).
        """
        cmd_lower = command.lower()
        if "chmod" in cmd_lower:
            return INSULT_RESPONSES["chmod"] + "\n"
        elif "chattr" in cmd_lower:
            return INSULT_RESPONSES["chattr"] + "\n"
        elif "rm " in cmd_lower:
            return INSULT_RESPONSES["rm"] + "\n"
        elif "top" in cmd_lower:
            return INSULT_RESPONSES["top"] + "\n"
        elif "ps" in cmd_lower:
            return INSULT_RESPONSES["ps"] + "\n"
        elif "free" in cmd_lower or "lscpu" in cmd_lower:
            return INSULT_RESPONSES["free"] + "\n"
        return INSULT_RESPONSES["default"] + "\n"

    def respond(
        self,
        command: str,
        state: AttackState,
        action: AttackAction,
        is_malicious: bool = False,
        forced_mode: Optional[ResponseMode] = None
    ) -> Tuple[ResponseMode, str, Dict[str, Any]]:
        """
        Main response entrypoint. Decides deception mode and executes response generation.
        Returns: (response_mode, response_stdout, metadata)
        """
        mode = forced_mode if forced_mode is not None else self.select_response_mode(
            state, action, is_malicious_target=is_malicious
        )

        metadata: Dict[str, Any] = {
            "mode": mode.name,
            "delay_seconds": 0.0,
            "command": command,
            "state": state.name,
            "action": action.name,
        }

        if mode == ResponseMode.ALLOW:
            stdout = self.generate_allow_response(command)
        elif mode == ResponseMode.BLOCK:
            stdout = self.generate_block_response(command)
        elif mode == ResponseMode.DELAY:
            stdout, delay_sec = self.generate_delay_response(command)
            metadata["delay_seconds"] = delay_sec
        elif mode == ResponseMode.INSULT:
            stdout = self.generate_insult_response(command)
        else:
            stdout = ""

        return mode, stdout, metadata
