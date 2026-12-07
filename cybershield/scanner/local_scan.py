from __future__ import annotations

import platform
import socket
from typing import Any, Dict, List

from cybershield.monitor.network_monitor import get_listening_ports


COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    80: "HTTP",
    135: "RPC",
    139: "NetBIOS",
    443: "HTTPS",
    445: "SMB",
    3389: "RDP",
    5900: "VNC",
}


def quick_local_scan() -> Dict[str, Any]:
    """Quick local security snapshot for the current device (authorized/own device)."""
    host = "127.0.0.1"
    hostname = socket.gethostname()
    listening = get_listening_ports(limit=100)
    open_ports: List[Dict[str, Any]] = []
    if listening and isinstance(listening[0], dict) and "error" in listening[0]:
        open_ports = listening
    else:
        for item in listening:
            port = item.get("port")
            open_ports.append(
                {
                    "port": port,
                    "service": COMMON_PORTS.get(port, "unknown"),
                    "process": item.get("process"),
                    "address": item.get("address"),
                }
            )

    findings: List[Dict[str, str]] = []
    risky = {23: "Telnet open - insecure, disable if not needed.",
             445: "SMB listening - ensure firewall is not exposing it publicly.",
             3389: "RDP listening - use strong auth/VPN, do not expose publicly."}
    seen = set()
    if open_ports and "error" not in open_ports[0]:
        for p in open_ports:
            port = p.get("port")
            if port in risky and port not in seen:
                findings.append({"level": "warning", "message": risky[port]})
                seen.add(port)
    if not findings:
        findings.append({"level": "info", "message": "No common high-risk ports flagged by quick scan."})

    return {
        "host": host,
        "hostname": hostname,
        "platform": platform.platform(),
        "listening_ports": open_ports[:30],
        "findings": findings,
        "note": "Quick local scan only. Deeper scans require explicit authorization and admin context.",
    }
