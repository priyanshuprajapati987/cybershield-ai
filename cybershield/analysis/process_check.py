"""Verify Windows process signatures (defensive check for unsigned/suspicious binaries).

Uses PowerShell's Get-AuthenticodeSignature (batched + parallel), with an
in-memory and on-disk cache so the service loop stays fast.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Dict, Iterable, List

import psutil

CACHE_TTL = 3600  # seconds
CACHE_PATH = Path(__file__).resolve().parents[2] / "reports" / ".sigcache.json"
_LOCK = threading.Lock()

# path -> (status, checked_at)
_CACHE: Dict[str, tuple] = {}
_DISK_LOADED = False

_PS_TEMPLATE = (
    "$paths = @({paths}); "
    "foreach ($p in $paths) {{ "
    "  if (-not (Test-Path -LiteralPath $p)) {{ Write-Output ($p + '|NOT_FOUND'); continue }}; "
    "  $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction SilentlyContinue; "
    "  if ($null -eq $s) {{ Write-Output ($p + '|UNKNOWN') }} "
    "  else {{ Write-Output ($p + '|' + $s.Status) }} "
    "}}"
)

RISKY_STATUSES = {
    "HashMismatch": ("high", 20, "Signature does not match the file content (possible tampering)."),
    "NotTrusted": ("medium", 12, "Signature is not trusted by the system."),
    "UnknownError": ("medium", 10, "Signature status could not be verified."),
    "NotSigned": ("medium", 8, "Binary is unsigned (common for malware, but also for many legit tools)."),
}


def _powershell() -> str:
    return shutil.which("powershell") or "powershell.exe"


def _parse_output(output: str) -> Dict[str, str]:
    results: Dict[str, str] = {}
    for line in output.splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        path, _, status = line.rpartition("|")
        path = path.strip()
        if not path:
            continue
        results[path] = status.strip()
    return results


def _load_disk_cache() -> None:
    global _DISK_LOADED
    with _LOCK:
        if _DISK_LOADED:
            return
        _DISK_LOADED = True
        try:
            if CACHE_PATH.exists():
                data = json.loads(CACHE_PATH.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for path, item in data.items():
                        if isinstance(item, list) and len(item) == 2:
                            _CACHE[path] = (str(item[0]), float(item[1]))
        except Exception:
            pass


def _save_disk_cache() -> None:
    try:
        CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        payload = {p: [st, ts] for p, (st, ts) in _CACHE.items()}
        tmp = CACHE_PATH.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload), encoding="utf-8")
        tmp.replace(CACHE_PATH)
    except Exception:
        pass


def _check_chunk(paths: List[str]) -> Dict[str, str]:
    quoted = ",".join("'" + p.replace("'", "''") + "'" for p in paths)
    cmd = _PS_TEMPLATE.format(paths=quoted)
    try:
        out = subprocess.run(
            [_powershell(), "-NoProfile", "-NonInteractive", "-Command", cmd],
            capture_output=True, text=True, timeout=25,
        )
        return _parse_output(out.stdout or "")
    except Exception:
        return {}


def check_signatures(paths: Iterable[str]) -> Dict[str, str]:
    """Return {path: signature_status}. Cached (memory + disk), chunked, parallel."""
    _load_disk_cache()
    now = time.time()
    unique: List[str] = []
    results: Dict[str, str] = {}
    for p in paths:
        if not p or p in results:
            continue
        cached = _CACHE.get(p)
        if cached and now - cached[1] < CACHE_TTL:
            results[p] = cached[0]
        else:
            unique.append(p)

    if unique:
        chunks = [unique[i:i + 4] for i in range(0, len(unique), 4)]
        parsed: Dict[str, str] = {}
        with ThreadPoolExecutor(max_workers=min(4, len(chunks))) as pool:
            for part in pool.map(_check_chunk, chunks):
                parsed.update(part)
        for p in unique:
            status = parsed.get(p, "UNKNOWN")
            results[p] = status
            _CACHE[p] = (status, now)
        _save_disk_cache()
    return results


def process_path(pid: int) -> str:
    try:
        return psutil.Process(pid).exe() or ""
    except Exception:
        return ""


def check_pids(pids: Iterable[int]) -> Dict[int, Dict[str, str]]:
    """Return {pid: {'path': ..., 'signature': ...}} for the given pids."""
    pid_paths: Dict[int, str] = {}
    for pid in pids:
        if not pid:
            continue
        path = process_path(pid)
        if path:
            pid_paths[pid] = path
    sigs = check_signatures(pid_paths.values())
    out: Dict[int, Dict[str, str]] = {}
    for pid, path in pid_paths.items():
        out[pid] = {"path": path, "signature": sigs.get(path, "UNKNOWN")}
    return out


def findings_for(top_network_processes: List[dict]) -> List[dict]:
    """Risk findings for network-active processes with risky signature status."""
    pids = []
    for p in top_network_processes:
        if isinstance(p, dict) and p.get("pid"):
            pids.append(int(p["pid"]))
    if not pids:
        return []
    details = check_pids(pids[:20])
    name_by_pid = {
        int(p["pid"]): p.get("name", "?")
        for p in top_network_processes if isinstance(p, dict) and p.get("pid")
    }
    findings: List[dict] = []
    for pid, info in details.items():
        status = info.get("signature", "UNKNOWN")
        risk = RISKY_STATUSES.get(status)
        if not risk:
            continue
        level, points, reason = risk
        findings.append(
            {
                "level": level,
                "points": points,
                "title": f"{name_by_pid.get(pid, '?')} signature: {status}",
                "detail": f"{reason} Path: {info.get('path', '?')}",
                "action": "Verify the publisher; if unknown, isolate the process and scan it.",
            }
        )
    return findings
