from __future__ import annotations

from typing import Any, Dict, List

import psutil


def get_processes(limit: int = 20) -> List[Dict[str, Any]]:
    """Return top processes by CPU (quick snapshot)."""
    procs: List[Dict[str, Any]] = []
    # prime cpu_percent
    for p in psutil.process_iter(["pid", "name"]):
        try:
            p.cpu_percent(None)
        except Exception:
            pass
    psutil.cpu_percent(interval=0.1)
    for p in psutil.process_iter(["pid", "name", "username", "memory_percent"]):
        try:
            info = p.info
            cpu = p.cpu_percent(None)
            procs.append(
                {
                    "pid": info.get("pid"),
                    "name": info.get("name") or "-",
                    "user": info.get("username") or "-",
                    "cpu_percent": round(cpu, 2),
                    "mem_percent": round(float(info.get("memory_percent") or 0.0), 2),
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    procs.sort(key=lambda x: (x["cpu_percent"], x["mem_percent"]), reverse=True)
    return procs[:limit]


def get_top_network_processes(limit: int = 10) -> List[Dict[str, Any]]:
    """Heuristic: processes with the most active inet connections."""
    counts: Dict[int, Dict[str, Any]] = {}
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return [{"error": "Access denied. Run as Administrator for full process-network view."}]
    except Exception as e:
        return [{"error": f"Could not inspect process connections: {e}"}]

    for c in conns:
        if not c.pid:
            continue
        entry = counts.setdefault(c.pid, {"pid": c.pid, "name": "-", "connections": 0, "remote_hosts": set()})
        entry["connections"] += 1
        if c.raddr:
            entry["remote_hosts"].add(getattr(c.raddr, "ip", ""))

    for pid, entry in counts.items():
        try:
            entry["name"] = psutil.Process(pid).name()
        except Exception:
            entry["name"] = "-"
        entry["remote_hosts"] = len([h for h in entry["remote_hosts"] if h])
    items = list(counts.values())
    items.sort(key=lambda x: (x["connections"], x["remote_hosts"]), reverse=True)
    return items[:limit]
