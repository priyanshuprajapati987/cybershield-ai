"""Multi-device registry for the local CyberShield dashboard.

Keeps a small JSON registry of devices (PC now, Android later) at the
repo-root ``data/devices.json`` plus a shared local API token in
``data/devices.token``. Local-only (no cloud), thread-safe (module lock),
written atomically, and it never raises: failures come back as
``{"ok": False, "error": ...}`` dicts.

Defensive / authorized use only.
"""
from __future__ import annotations

import hmac
import json
import os
import secrets
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

# Repo root: cybershield/dashboard/devices.py -> parents[2]
_DATA_DIR = Path(__file__).resolve().parents[2] / "data"

_LOCK = threading.Lock()

DEVICE_TYPES = ("pc", "android", "other")
OFFLINE_AFTER_SECONDS = 90  # a device is offline if it has not reported for this long


# --------------------------------------------------------------------------- #
# internals (call only while holding _LOCK)
# --------------------------------------------------------------------------- #
def _devices_path() -> Path:
    return _DATA_DIR / "devices.json"


def _token_path() -> Path:
    return _DATA_DIR / "devices.token"


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_iso(value: Any) -> Optional[datetime]:
    """Parse an ISO-8601 timestamp; returns None when it is missing/garbage."""
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _load_unlocked() -> Dict[str, Any]:
    """Read the registry; a missing/corrupt file simply reads as empty."""
    try:
        path = _devices_path()
        if not path.exists():
            return {"devices": []}
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:  # noqa: BLE001 - never raise on bad data
        return {"devices": []}
    if not isinstance(data, dict) or not isinstance(data.get("devices"), list):
        return {"devices": []}
    data["devices"] = [
        d for d in data["devices"] if isinstance(d, dict) and d.get("id")
    ]
    return data


def _save_unlocked(data: Dict[str, Any]) -> Optional[str]:
    """Atomic write (tmp file + os.replace). Returns an error string or None."""
    try:
        path = _devices_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        os.replace(tmp, path)
        return None
    except Exception as exc:  # noqa: BLE001 - never raise
        return str(exc)


def _new_device(name: str, dev_type: str, note: str) -> Dict[str, Any]:
    return {
        "id": secrets.token_urlsafe(9),
        "name": name,
        "type": dev_type,
        "last_seen": _now_iso(),
        "online": True,
        "status": {},
        "note": note,
    }


# --------------------------------------------------------------------------- #
# public API
# --------------------------------------------------------------------------- #
def list_devices() -> List[Dict[str, Any]]:
    """All registered devices (copies). Never raises."""
    try:
        with _LOCK:
            data = _load_unlocked()
        return [dict(d) for d in data["devices"]]
    except Exception:  # noqa: BLE001
        return []


def add_device(name: Any, type: str = "pc", note: Any = "") -> Dict[str, Any]:
    """Register a device. Returns {"ok": True, "device": {...}} or an error dict."""
    clean_name = name.strip() if isinstance(name, str) else ""
    if not clean_name:
        return {"ok": False, "error": "device name is required"}
    if type not in DEVICE_TYPES:
        return {
            "ok": False,
            "error": "type must be one of: " + ", ".join(DEVICE_TYPES),
        }
    device = _new_device(clean_name[:80], type, str(note or "")[:200])
    try:
        with _LOCK:
            data = _load_unlocked()
            data["devices"].append(device)
            error = _save_unlocked(data)
        if error:
            return {"ok": False, "error": "could not save registry: " + error}
        return {"ok": True, "device": dict(device)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


def remove_device(device_id: Any) -> Dict[str, Any]:
    """Delete a device by id. ``not_found`` is set when the id is unknown."""
    if not isinstance(device_id, str) or not device_id:
        return {"ok": False, "error": "device_id is required"}
    try:
        with _LOCK:
            data = _load_unlocked()
            kept = [d for d in data["devices"] if d.get("id") != device_id]
            if len(kept) == len(data["devices"]):
                return {
                    "ok": False,
                    "error": "unknown device: " + device_id,
                    "not_found": True,
                }
            data["devices"] = kept
            error = _save_unlocked(data)
        if error:
            return {"ok": False, "error": "could not save registry: " + error}
        return {"ok": True, "removed": device_id}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


def record_status(device_id: Any, status: Any) -> Dict[str, Any]:
    """Store a status report, refresh ``last_seen`` and mark the device online."""
    if not isinstance(device_id, str) or not device_id:
        return {"ok": False, "error": "device_id is required"}
    if not isinstance(status, dict):
        return {"ok": False, "error": "status must be a JSON object"}
    try:
        # snapshot through JSON so the stored value is always serialisable
        snapshot = json.loads(json.dumps(status, ensure_ascii=False))
    except Exception:  # noqa: BLE001
        return {"ok": False, "error": "status must be JSON-serialisable"}
    try:
        with _LOCK:
            data = _load_unlocked()
            for device in data["devices"]:
                if device.get("id") != device_id:
                    continue
                device["status"] = snapshot
                device["last_seen"] = _now_iso()
                device["online"] = True
                error = _save_unlocked(data)
                if error:
                    return {"ok": False, "error": "could not save registry: " + error}
                return {"ok": True, "device": dict(device)}
        return {
            "ok": False,
            "error": "unknown device: " + str(device_id),
            "not_found": True,
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc)}


def device_health(
    devices: Optional[List[Dict[str, Any]]] = None,
    offline_after_seconds: float = OFFLINE_AFTER_SECONDS,
) -> List[Dict[str, Any]]:
    """Device copies with ``online`` recomputed from ``last_seen`` age.

    ``devices`` may be supplied to avoid re-reading the registry.
    """
    if devices is None:
        devices = list_devices()
    now = datetime.now(timezone.utc)
    healthy: List[Dict[str, Any]] = []
    for raw in devices:
        device = dict(raw) if isinstance(raw, dict) else {}
        seen = _parse_iso(device.get("last_seen"))
        if seen is None:
            device["online"] = False
            device["last_seen_age_seconds"] = None
        else:
            age = (now - seen).total_seconds()
            device["last_seen_age_seconds"] = int(age)
            device["online"] = age <= offline_after_seconds
        healthy.append(device)
    return healthy


def summary(devices: Optional[List[Dict[str, Any]]] = None) -> Dict[str, int]:
    """Counts of total / online / offline devices. Never raises."""
    try:
        health = device_health(devices)
        online = sum(1 for d in health if d.get("online"))
        return {"total": len(health), "online": online, "offline": len(health) - online}
    except Exception:  # noqa: BLE001
        return {"total": 0, "online": 0, "offline": 0}


def generate_token() -> str:
    """Fresh local API token (never stored automatically)."""
    return secrets.token_urlsafe(32)


def get_token() -> str:
    """Persisted token from ``data/devices.token`` (created on first use)."""
    with _LOCK:
        path = _token_path()
        try:
            current = path.read_text(encoding="utf-8").strip()
        except OSError:
            current = ""
        if not current:
            current = generate_token()
            try:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(current, encoding="utf-8")
            except OSError:
                return current
        return current


def check_token(provided: Any) -> bool:
    """Constant-time compare against ``data/devices.token`` (created on first use)."""
    if not isinstance(provided, str) or not provided:
        return False
    try:
        with _LOCK:
            path = _token_path()
            try:
                current = path.read_text(encoding="utf-8").strip()
            except OSError:
                current = ""
            if not current:
                current = generate_token()
                try:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(current, encoding="utf-8")
                except OSError:
                    return False
        return hmac.compare_digest(provided, current)
    except Exception:  # noqa: BLE001
        return False
