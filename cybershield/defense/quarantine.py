"""Defensive containment: stop a process, quarantine a file (with restore).

Safety rules (protecting the user's OWN device only):
- every action requires explicit confirmation in the CLI
- system directories are refused for quarantine
- critical/system PIDs are refused for termination
- every action is logged locally (audit trail)
"""
from __future__ import annotations

import hashlib
import json
import re
import shutil
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import psutil

PROJECT_ROOT = Path(__file__).resolve().parents[2]
QUARANTINE_DIR = PROJECT_ROOT / "quarantine"
RECORD_FILE = QUARANTINE_DIR / "quarantine.jsonl"

PROTECTED_PIDS = {0, 1, 2, 3, 4}  # System/Idle and friends
SYSTEM_PREFIXES = (
    r"c:\windows\system32",
    r"c:\windows\syswow64",
    r"c:\windows\winsxs",
    r"c:\windows\servicing",
    r"c:\windows\boot",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
)


def _now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _log(entry: Dict[str, Any], record_file: Path = RECORD_FILE) -> None:
    try:
        record_file.parent.mkdir(parents=True, exist_ok=True)
        with record_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    try:
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
    except Exception:
        return ""
    return h.hexdigest()


def _safe_name(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", name).strip("._") or "file"
    return cleaned[:120]


def is_system_path(path: Path) -> bool:
    p = str(path).lower()
    return any(p.startswith(prefix) for prefix in SYSTEM_PREFIXES)


def stop_process(pid: int, force: bool = True) -> Dict[str, Any]:
    """Terminate a process on this device (defensive containment)."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return {"ok": False, "error": f"Invalid PID: {pid}"}
    if pid in PROTECTED_PIDS or pid <= 0:
        return {"ok": False, "error": f"PID {pid} is protected (system process). Refusing."}
    try:
        proc = psutil.Process(pid)
    except psutil.NoSuchProcess:
        return {"ok": False, "error": f"No process with PID {pid}."}
    except psutil.AccessDenied:
        return {"ok": False, "error": f"Access denied for PID {pid}. Run as Administrator."}

    name = proc.name()
    try:
        if force:
            proc.kill()
        else:
            proc.terminate()
        gone, alive = psutil.wait_procs([proc], timeout=5)
        ok = not alive
    except psutil.NoSuchProcess:
        ok = True
    except Exception as e:
        return {"ok": False, "error": str(e)}

    entry = {"time": _now(), "action": "stop_process", "pid": pid, "name": name, "ok": ok}
    _log(entry)
    if ok:
        return {"ok": True, "pid": pid, "name": name, "message": f"Stopped {name} (pid {pid})."}
    return {"ok": False, "pid": pid, "name": name, "error": f"{name} (pid {pid}) is still running."}


def quarantine_file(path: str, reason: str = "", dest_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Move a suspicious file into the local quarantine folder (restorable)."""
    src = Path(path).expanduser()
    dest_dir = Path(dest_dir) if dest_dir else QUARANTINE_DIR
    if not src.exists():
        return {"ok": False, "error": f"Not found: {src}"}
    if src.is_dir():
        return {"ok": False, "error": "Only files can be quarantined (not folders)."}
    if is_system_path(src):
        return {"ok": False, "error": f"Refusing to quarantine a system path: {src}"}

    try:
        dest_dir.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        digest = sha256_of(src)[:12]
        target = dest_dir / f"{stamp}_{_safe_name(src.name)}.{digest}.quarantined"
        if target.exists():
            target = dest_dir / f"{stamp}_{_safe_name(src.name)}.{digest}.{int(time.time()*1000)}.quarantined"
        shutil.move(str(src), str(target))
    except PermissionError:
        return {"ok": False, "error": "Permission denied (file may be in use or protected)."}
    except Exception as e:
        return {"ok": False, "error": str(e)}

    item_id = target.name
    entry = {
        "id": item_id,
        "time": _now(),
        "action": "quarantine",
        "original_path": str(src),
        "quarantined_path": str(target),
        "size": target.stat().st_size if target.exists() else 0,
        "sha256": digest,
        "reason": reason,
    }
    _log(entry, _record_path(dest_dir))
    return {
        "ok": True,
        "id": item_id,
        "original_path": str(src),
        "quarantined_path": str(target),
        "message": f"Quarantined: {src.name}",
    }


def _record_path(dest_dir: Path) -> Path:
    return Path(dest_dir) / "quarantine.jsonl"


def list_quarantine(dest_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    dest_dir = Path(dest_dir) if dest_dir else QUARANTINE_DIR
    record = _record_path(dest_dir)
    items: List[Dict[str, Any]] = []
    if not record.exists():
        return items
    with record.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except Exception:
                continue
    return items


def restore(item_id: str, dest_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Restore a quarantined file back to its original path."""
    dest_dir = Path(dest_dir) if dest_dir else QUARANTINE_DIR
    item_id = Path(item_id).name  # prevent traversal
    target = dest_dir / item_id
    if not target.exists():
        return {"ok": False, "error": f"Not in quarantine: {item_id}"}

    original = None
    for item in reversed(list_quarantine(dest_dir)):
        if item.get("id") == item_id:
            original = item.get("original_path")
            break
    if not original:
        return {"ok": False, "error": "No original path recorded for this item."}

    dest = Path(original)
    if dest.exists():
        return {"ok": False, "error": f"Original path already exists: {dest}"}
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(target), str(dest))
    except Exception as e:
        return {"ok": False, "error": str(e)}

    _log({"time": _now(), "action": "restore", "id": item_id, "original_path": original}, _record_path(dest_dir))
    return {"ok": True, "id": item_id, "path": original, "message": f"Restored to {original}"}


def suggestions_from_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Map risk findings to concrete, safe CLI actions (one-click style)."""
    out: List[Dict[str, str]] = []
    for f in findings or []:
        if not isinstance(f, dict):
            continue
        title = str(f.get("title", ""))
        action = str(f.get("action", ""))
        m = re.search(r"Port (\d+)", title)
        if m:
            port = m.group(1)
            out.append({"finding": title, "command": f"block <ip>", "hint": f"Port {port}: restrict it in Windows Firewall for the offending remote IP."})
            continue
        if "signature" in title.lower():
            out.append({"finding": title, "command": "verify", "hint": "Check the binary path, then quarantine the file if unknown."})
            continue
        if "connection count" in title.lower():
            out.append({"finding": title, "command": "netproc", "hint": "Identify the process, then `stop <pid>` if it is not expected."})
            continue
        out.append({"finding": title, "command": "risk", "hint": action or "Review the finding."})
    return out
