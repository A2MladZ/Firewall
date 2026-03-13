"""
firewall_controller.py

Provides a simple cross-platform interface to block IP addresses using
system firewall tools.

- On Linux: uses `iptables` to drop packets from the offending IP.
- On Windows: uses `netsh advfirewall` to add a blocking rule.

Note: These commands usually require administrator / root privileges.
Run the Python process with the appropriate permissions.
"""

from __future__ import annotations

import platform
import subprocess
from typing import Set


class FirewallController:
    """
    Very small wrapper to block IPs on the host system.
    """

    def __init__(self) -> None:
        self._blocked_ips: Set[str] = set()
        self._os = platform.system().lower()

    def is_blocked(self, ip: str) -> bool:
        return ip in self._blocked_ips

    def block_ip(self, ip: str) -> bool:
        """
        Attempt to block the given IP.

        Returns True if the command executed (not necessarily that it succeeded),
        False if blocking is not supported on this OS.
        """
        if self.is_blocked(ip):
            return True

        if "linux" in self._os:
            cmd = ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"]
        elif "windows" in self._os:
            # Uses Windows Advanced Firewall (requires admin PowerShell / cmd)
            rule_name = f"AIFirewallBlock_{ip}"
            cmd = [
                "netsh",
                "advfirewall",
                "firewall",
                "add",
                "rule",
                f"name={rule_name}",
                "dir=in",
                "action=block",
                f"remoteip={ip}",
            ]
        else:
            # Unsupported OS (macOS, etc): only record as "blocked" in memory
            self._blocked_ips.add(ip)
            return False

        try:
            subprocess.run(cmd, check=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self._blocked_ips.add(ip)
            return True
        except Exception:
            # If command fails for any reason, we at least mark it as blocked in memory
            self._blocked_ips.add(ip)
            return False

