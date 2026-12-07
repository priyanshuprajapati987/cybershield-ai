from __future__ import annotations

import ctypes
import ipaddress
import re
import subprocess
from typing import Dict


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _validate_ip(ip: str) -> str:
    ip = ip.strip()
    ipaddress.ip_address(ip)  # raises ValueError if invalid
    return ip


def _rule_name(ip: str) -> str:
    safe = re.sub(r"[^a-zA-Z0-9_.-]", "_", ip)
    return f"CyberShield_Block_{safe}"


def block_ip(ip: str) -> Dict[str, object]:
    """Block an IP using Windows Firewall (requires admin). Defensive/local use."""
    try:
        ip = _validate_ip(ip)
    except ValueError:
        return {"ok": False, "error": f"Invalid IP address: {ip}"}

    if not is_admin():
        return {"ok": False, "error": "Administrator privileges required to modify firewall rules."}

    name = _rule_name(ip)
    # remove existing then add (idempotent)
    subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"], capture_output=True, text=True)
    cmd = [
        "netsh", "advfirewall", "firewall", "add", "rule",
        f"name={name}", "dir=out", "action=block", f"remoteip={ip}", "enable=yes",
    ]
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        msg = (r.stderr or r.stdout or "").strip()
        return {"ok": False, "error": msg or "Failed to add firewall rule.", "rule": name}
    return {"ok": True, "rule": name, "ip": ip, "message": f"Blocked outbound traffic to {ip}."}


def unblock_ip(ip: str) -> Dict[str, object]:
    """Remove a CyberShield firewall block rule for an IP (requires admin)."""
    try:
        ip = _validate_ip(ip)
    except ValueError:
        return {"ok": False, "error": f"Invalid IP address: {ip}"}

    if not is_admin():
        return {"ok": False, "error": "Administrator privileges required to modify firewall rules."}

    name = _rule_name(ip)
    r = subprocess.run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"], capture_output=True, text=True)
    out = (r.stdout or r.stderr or "").strip()
    if r.returncode != 0:
        return {"ok": False, "error": out or "Failed to remove firewall rule.", "rule": name}
    return {"ok": True, "rule": name, "ip": ip, "message": out or f"Removed block rule for {ip}."}
