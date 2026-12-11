"""File Integrity Monitor (FIM): detect tampering with CyberShield's own files.

Defensive, local-only and strictly READ-ONLY towards the watched files:
critical project files are fingerprinted (SHA-256 + size + mtime) into a
baseline JSON, and later runs report anything modified / added / deleted
since that baseline. This protects the security tool ITSELF from being
silently altered.

The only file this module ever writes is the baseline itself (atomic:
tmp file + ``os.replace``). Watched files are never modified, never
deleted, never quarantined by this module — detection only.

Typical use::

    create_baseline()   # `fim init`  - record the trusted state
    audit()             # `fim check` - compare current state to baseline

Public functions never raise: every failure is reported as
``{"ok": False, "error": ...}`` (findings() returns a list instead).
"""
from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_BASELINE_PATH = PROJECT_ROOT / "data" / "fim_baseline.json"

_BASELINE_LOCK = threading.Lock()
_MAX_FINDINGS = 8
_CHUNK = 65536
# directories never watched (venv / caches / generated output / git meta)
_SKIP_DIRS = {"__pycache__", ".venv", ".git", "data", "reports", "quarantine"}


# --------------------------------------------------------------------------- #
# Helpers (read-only; every per-file error skips that file, not the run)
# --------------------------------------------------------------------------- #
def _key(path: Path) -> str:
    try:
        return os.path.abspath(str(path))
    except Exception:
        return str(path)


def _rel(path: Path) -> str:
    """Repo-relative posix path; absolute posix fallback outside the repo."""
    try:
        return path.resolve().relative_to(PROJECT_ROOT).as_posix()
    except Exception:
        pass
    try:
        return Path(os.path.abspath(str(path))).as_posix()
    except Exception:
        return str(path).replace("\\", "/")


def _from_rel(key: str) -> Path:
    """Rebuild the on-disk path for a stored baseline key."""
    try:
        p = Path(key)
        if p.is_absolute():
            return p
    except (TypeError, ValueError):
        pass
    return PROJECT_ROOT / str(key)


def _fingerprint(path: Path) -> Optional[Dict[str, Any]]:
    """sha256 + size + mtime of a file, or None when unreadable."""
    try:
        h = hashlib.sha256()
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(_CHUNK), b""):
                h.update(chunk)
        st = path.stat()
    except (OSError, ValueError):
        return None
    return {"sha256": h.hexdigest(), "size": int(st.st_size), "mtime": float(st.st_mtime)}


def _walk_files(root: Path) -> List[Path]:
    """All regular files under ``root``, skipping never-watched directories."""
    out: List[Path] = []
    try:
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for name in filenames:
                out.append(Path(dirpath) / name)
    except OSError:
        pass
    return out


def _collect(paths: Sequence[Any]) -> List[Path]:
    """Expand + dedupe watch paths (files kept, dirs walked, others skipped)."""
    out: Dict[str, Path] = {}
    for raw in paths:
        try:
            p = Path(raw)
        except (TypeError, ValueError):
            continue
        try:
            if p.is_dir():
                candidates = _walk_files(p)
            elif p.is_file():
                candidates = [p]
            else:
                continue  # missing / special entry -> skipped safely
        except OSError:
            continue
        for c in candidates:
            out.setdefault(_key(c), c)
    return sorted(out.values(), key=str)


def _default_watch_paths() -> List[Path]:
    """Critical files that protect the tool itself (deterministic order):

    - every ``*.py`` under ``cybershield/`` (recursive, no ``__pycache__``)
    - ``scripts/*.py``
    - repo-root ``config.json`` and ``run_service.cmd`` (when present)

    Never watches ``.venv/``, ``data/``, ``reports/``, ``quarantine/``, ``.git/``.
    """
    out: List[Path] = []
    pkg = PROJECT_ROOT / "cybershield"
    if pkg.is_dir():
        try:
            for dirpath, dirnames, filenames in os.walk(pkg):
                dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
                for name in filenames:
                    if name.endswith(".py"):
                        out.append(Path(dirpath) / name)
        except OSError:
            pass
    scripts = PROJECT_ROOT / "scripts"
    if scripts.is_dir():
        try:
            out.extend(p for p in scripts.glob("*.py") if p.is_file())
        except OSError:
            pass
    for name in ("config.json", "run_service.cmd"):
        p = PROJECT_ROOT / name
        try:
            if p.is_file():
                out.append(p)
        except OSError:
            continue
    seen: set = set()
    unique: List[Path] = []
    for p in out:
        k = _key(p)
        if k in seen:
            continue
        seen.add(k)
        unique.append(p)
    return sorted(unique, key=str)


def _as_int(value: Any) -> Optional[int]:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- #
# Baseline: create (the only write this module performs)
# --------------------------------------------------------------------------- #
def create_baseline(
    paths: Optional[Sequence[Path]] = None,
    baseline_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Fingerprint every watched file and write the baseline atomically.

    Unreadable files are skipped (``count`` reflects written entries).
    Never raises.
    """
    try:
        bp = Path(baseline_path) if baseline_path is not None else DEFAULT_BASELINE_PATH
        watch = _collect(list(paths)) if paths is not None else _collect(_default_watch_paths())
        entries: Dict[str, Any] = {}
        for f in watch:
            fp = _fingerprint(f)
            if fp is None:
                continue  # unreadable file: skip it, keep the run going
            entries[_rel(f)] = fp
        data = {
            "version": 1,
            "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
            "root": str(PROJECT_ROOT),
            "files": entries,
        }
        tmp = bp.parent / f".{bp.name}.{os.getpid()}.tmp"
        try:
            with _BASELINE_LOCK:
                bp.parent.mkdir(parents=True, exist_ok=True)
                with tmp.open("w", encoding="utf-8", newline="\n") as f:
                    json.dump(data, f, ensure_ascii=False, indent=2, sort_keys=True)
                    f.write("\n")
                os.replace(tmp, bp)
        except Exception:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
            raise
        return {"ok": True, "count": len(entries), "path": str(bp)}
    except Exception as e:
        return {"ok": False, "error": str(e) or e.__class__.__name__}


# --------------------------------------------------------------------------- #
# Verify: compare current state against the baseline (read-only)
# --------------------------------------------------------------------------- #
def verify(
    paths: Optional[Sequence[Path]] = None,
    baseline_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Compare watched files to the baseline.

    Returns ``{"ok": True, "clean", "scanned", "changed", "added", "removed"}``
    with entries sorted by path, or ``{"ok": False, "error": ...}``.
    Never raises (missing / corrupted baseline included).
    """
    try:
        bp = Path(baseline_path) if baseline_path is not None else DEFAULT_BASELINE_PATH
        try:
            with _BASELINE_LOCK:
                raw = bp.read_text(encoding="utf-8")
        except FileNotFoundError:
            return {"ok": False, "error": "no baseline — run `fim init` first"}
        except OSError as e:
            return {"ok": False, "error": f"cannot read baseline: {e}"}

        try:
            data = json.loads(raw)
            if not isinstance(data, dict):
                raise ValueError("root is not an object")
            files = data.get("files")
            if not isinstance(files, dict):
                raise ValueError("missing 'files' mapping")
            for key, value in files.items():
                if not isinstance(key, str) or not isinstance(value, dict):
                    raise ValueError("malformed entry")
                if not isinstance(value.get("sha256"), str):
                    raise ValueError("entry without sha256")
        except Exception as e:
            return {"ok": False, "error": f"corrupted baseline: {e}"}

        watch = _collect(list(paths)) if paths is not None else _collect(_default_watch_paths())
        current: Dict[str, Dict[str, Any]] = {}
        for f in watch:
            fp = _fingerprint(f)
            if fp is not None:
                current[_rel(f)] = fp

        changed: List[Dict[str, Any]] = []
        removed: List[Dict[str, Any]] = []
        for key in sorted(files):
            old = files[key]
            new = current.get(key)
            if new is not None:
                # same path on disk: only a sha256 difference counts as changed
                if new["sha256"] != old["sha256"]:
                    changed.append(
                        {
                            "path": key,
                            "status": "changed",
                            "old_sha": old["sha256"],
                            "new_sha": new["sha256"],
                            "old_size": _as_int(old.get("size")),
                            "new_size": new["size"],
                        }
                    )
                continue
            # not hashed now: gone from disk -> removed; unreadable -> skipped
            try:
                exists = _from_rel(key).exists()
            except OSError:
                exists = False
            if not exists:
                removed.append(
                    {
                        "path": key,
                        "status": "removed",
                        "old_sha": old["sha256"],
                        "new_sha": None,
                        "old_size": _as_int(old.get("size")),
                        "new_size": None,
                    }
                )

        added: List[Dict[str, Any]] = [
            {
                "path": key,
                "status": "added",
                "old_sha": None,
                "new_sha": current[key]["sha256"],
                "old_size": None,
                "new_size": current[key]["size"],
            }
            for key in sorted(set(current) - set(files))
        ]

        changed.sort(key=lambda e: e["path"])
        removed.sort(key=lambda e: e["path"])
        clean = not (changed or added or removed)
        return {
            "ok": True,
            "clean": clean,
            "scanned": len(current),
            "changed": changed,
            "added": added,
            "removed": removed,
        }
    except Exception as e:
        return {"ok": False, "error": str(e) or e.__class__.__name__}


# --------------------------------------------------------------------------- #
# Findings (same shape as analysis/risk.py)
# --------------------------------------------------------------------------- #
def findings(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Turn verify() output into repo-standard findings.

    Strongest first (changed high/25 -> removed medium/15 -> added low/5),
    deduped by path, capped at 8. Returns [] for a failed verify.
    """
    try:
        if not isinstance(result, dict) or not result.get("ok"):
            return []
        out: List[Dict[str, Any]] = []
        seen: set = set()

        def _take(entry: Any) -> Optional[str]:
            if not isinstance(entry, dict):
                return None
            path = str(entry.get("path") or "")
            if not path or path in seen:
                return None
            seen.add(path)
            return path

        for entry in result.get("changed") or []:
            path = _take(entry)
            if path is None:
                continue
            old_sha = str(entry.get("old_sha") or "")[:12]
            new_sha = str(entry.get("new_sha") or "")[:12]
            out.append(
                {
                    "level": "high",
                    "points": 25,
                    "title": f'Integrity: "{path}" modified since baseline',
                    "detail": (
                        f"SHA-256 changed from {old_sha}... to {new_sha}... "
                        f"(size {entry.get('old_size')} -> {entry.get('new_size')} bytes) "
                        f"since the baseline was recorded."
                    ),
                    "action": (
                        "First verify if the change is YOURS (git diff / you edited it). "
                        "If it is not, treat as tampering: re-check with `risk`, consider "
                        f"`quarantine` on the file, restore from git (`git checkout -- {path}`), "
                        "then re-baseline with `fim init`."
                    ),
                }
            )

        for entry in result.get("removed") or []:
            path = _take(entry)
            if path is None:
                continue
            old_sha = str(entry.get("old_sha") or "")[:12]
            out.append(
                {
                    "level": "medium",
                    "points": 15,
                    "title": f'Integrity: "{path}" deleted since baseline',
                    "detail": (
                        f"File was fingerprinted in the baseline (sha256 {old_sha}..., "
                        f"size {entry.get('old_size')} bytes) but is gone from disk."
                    ),
                    "action": (
                        f"Restore it (`git checkout -- {path}`) — a security tool losing "
                        "its own files is suspicious; re-baseline with `fim init` if the "
                        "removal was intended."
                    ),
                }
            )

        for entry in result.get("added") or []:
            path = _take(entry)
            if path is None:
                continue
            new_sha = str(entry.get("new_sha") or "")[:12]
            out.append(
                {
                    "level": "low",
                    "points": 5,
                    "title": f'Integrity: new file "{path}" not in baseline',
                    "detail": (
                        f"Appeared after the baseline (sha256 {new_sha}..., "
                        f"size {entry.get('new_size')} bytes) and was never fingerprinted."
                    ),
                    "action": "Review the new file; if it is legit, re-baseline with `fim init`.",
                }
            )

        return out[:_MAX_FINDINGS]
    except Exception:
        return []


# --------------------------------------------------------------------------- #
# Audit: one-call verify + findings
# --------------------------------------------------------------------------- #
def audit(
    paths: Optional[Sequence[Path]] = None,
    baseline_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """verify() + findings() in one call (never raises)."""
    try:
        res = verify(paths=paths, baseline_path=baseline_path)
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error", "verify failed"), "findings": []}
        return {
            "ok": True,
            "clean": res["clean"],
            "scanned": res["scanned"],
            "changed_count": len(res["changed"]),
            "removed_count": len(res["removed"]),
            "added_count": len(res["added"]),
            "findings": findings(res),
        }
    except Exception as e:
        return {"ok": False, "error": str(e) or e.__class__.__name__, "findings": []}
