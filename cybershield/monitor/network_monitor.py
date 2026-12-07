from __future__ import annotations

import socket
from typing import Any, Dict, List

import psutil


def _addr(addr: Any) -> str:
    if not addr:
        return "-"
    ip = getattr(addr, "ip", "")
    port = getattr(addr, "port", "")
    if ip in ("::", "0.0.0.0", ""):
        ip = "*"
    return f"{ip}:{port}"


def get_connections(limit: int = 50) -> List[Dict[str, Any]]:
    """Return active network connections (best-effort, local device only)."""
    results: List[Dict[str, Any]] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return [{"error": "Access denied. Run as Administrator for full connection details."}]
    except Exception as e:  # pragma: no cover
        return [{"error": f"Could not read connections: {e}"}]

    for c in conns:
        if c.status == psutil.CONN_LISTEN:
            continue
        pid = c.pid
        proc_name = "-"
        if pid:
            try:
                proc_name = psutil.Process(pid).name()
            except Exception:
                proc_name = "-"
        results.append(
            {
                "pid": pid,
                "process": proc_name,
                "laddr": _addr(c.laddr),
                "raddr": _addr(c.raddr),
                "status": c.status,
            }
        )
    # show established first
    results.sort(key=lambda x: (0 if x.get("status") == "ESTABLISHED" else 1, str(x.get("process", ""))))
    return results[:limit]


def get_listening_ports(limit: int = 50) -> List[Dict[str, Any]]:
    """Return listening ports on this device."""
    items: List[Dict[str, Any]] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return [{"error": "Access denied. Run as Administrator for full listening port details."}]
    except Exception as e:  # pragma: no cover
        return [{"error": f"Could not read listening ports: {e}"}]

    for c in conns:
        if c.status != psutil.CONN_LISTEN:
            continue
        proc_name = "-"
        if c.pid:
            try:
                proc_name = psutil.Process(c.pid).name()
            except Exception:
                proc_name = "-"
        port = getattr(c.laddr, "port", None)
        items.append(
            {
                "pid": c.pid,
                "process": proc_name,
                "address": getattr(c.laddr, "ip", ""),
                "port": port,
                "proto": "tcp" if c.type == socket.SOCK_STREAM else "udp",
            }
        )
    items.sort(key=lambda x: (x.get("port") or 0, str(x.get("process", ""))))
    return items[:limit]
