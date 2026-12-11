"""Local risk-score history (time series) for the dashboard trend chart.

Defensive / local-only: each reading is one JSON line appended to
`reports/risk_history.jsonl` at the repo root — nothing ever leaves the
device. Every public function returns an ``{"ok": bool, ...}`` dict and
never raises (repo convention); callers can pass an explicit ``path``
so tests never touch the real file.
"""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parents[2]
HISTORY_PATH = PROJECT_ROOT / "reports" / "risk_history.jsonl"

# Appends can race (service loop + dashboard); serialize file access.
_LOCK = threading.Lock()

# Safety cap when a function must read the file itself.
_MAX_READINGS = 5000


def _resolve(path: Optional[Path]) -> Path:
    return Path(path) if path is not None else HISTORY_PATH


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _clamp_score(value: Any) -> int:
    """Coerce to int and clamp into 0..100 (raises ValueError if not numeric)."""
    score = int(round(float(value)))
    return max(0, min(100, score))


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def record_reading(reading: Dict[str, Any], path: Optional[Path] = None) -> Dict[str, Any]:
    """Append one risk reading (thread-safe, append mode, never raises).

    Returns ``{"ok": True, "time", "score"}`` or ``{"ok": False, "error"}``.
    """
    if not isinstance(reading, dict):
        return {"ok": False, "error": "reading must be a dict"}
    try:
        score = _clamp_score(reading.get("score"))
    except (TypeError, ValueError):
        return {"ok": False, "error": "score must be a number between 0 and 100"}
    time_value = reading.get("time")
    if not isinstance(time_value, str) or not time_value.strip():
        time_value = _now_iso()
    entry: Dict[str, Any] = {"time": time_value, "score": score}
    level = reading.get("level")
    if isinstance(level, str) and level.strip():
        entry["level"] = level
    alerts = reading.get("alerts")
    if alerts is not None:
        try:
            entry["alerts"] = max(0, int(alerts))
        except (TypeError, ValueError):
            pass  # optional field: drop rather than fail
    line = json.dumps(entry, ensure_ascii=False)
    try:
        target = _resolve(path)
        with _LOCK:
            target.parent.mkdir(parents=True, exist_ok=True)
            with target.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
    except Exception as exc:
        return {"ok": False, "error": str(exc) or exc.__class__.__name__}
    return {"ok": True, "time": entry["time"], "score": score}


def read_history(limit: int = 96, path: Optional[Path] = None) -> Dict[str, Any]:
    """Last ``limit`` readings in chronological order (corrupt lines skipped)."""
    try:
        cap = int(limit)
    except (TypeError, ValueError):
        cap = 96
    if cap < 1:
        return {"ok": True, "readings": []}
    target = _resolve(path)
    items: List[Dict[str, Any]] = []
    try:
        with _LOCK:
            if target.exists():
                raw = target.read_text(encoding="utf-8", errors="replace")
            else:
                raw = ""
    except OSError as exc:
        return {"ok": False, "error": str(exc) or exc.__class__.__name__}
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue  # corrupt line -> skip
        if isinstance(obj, dict):
            items.append(obj)
    return {"ok": True, "readings": items[-cap:]}


def trend(
    readings: Optional[List[Dict[str, Any]]] = None, buckets: int = 24
) -> Dict[str, Any]:
    """Downsample to at most ``buckets`` points for charting.

    Returns ``{"ok": True, "points": [{"time": str, "score": int}, ...]}``
    in chronological order; scores are coerced and clamped to 0..100.
    """
    try:
        cap = int(buckets)
    except (TypeError, ValueError):
        cap = 24
    if cap < 1:
        cap = 1
    if readings is None:
        res = read_history(limit=_MAX_READINGS)
        readings = res.get("readings") if res.get("ok") else []
    points: List[Dict[str, Any]] = []
    for item in readings or []:
        if not isinstance(item, dict):
            continue
        try:
            score = _clamp_score(item.get("score"))
        except (TypeError, ValueError):
            continue  # unusable reading -> skip
        time_value = item.get("time")
        points.append(
            {"time": time_value if isinstance(time_value, str) else "", "score": score}
        )
    n = len(points)
    if n == 0:
        return {"ok": True, "points": []}
    if n <= cap:
        return {"ok": True, "points": points}
    if cap == 1:
        indices = [n - 1]
    else:
        # evenly pick first..last, deduped, chronological
        indices = sorted({round(i * (n - 1) / (cap - 1)) for i in range(cap)})
    return {"ok": True, "points": [points[i] for i in indices]}


def daily_summary(path: Optional[Path] = None, days: int = 14) -> Dict[str, Any]:
    """Per-UTC-day min/max/avg score; at most the last ``days`` days."""
    res = read_history(limit=_MAX_READINGS, path=path)
    if not res.get("ok"):
        return {"ok": False, "error": res.get("error", "read failed")}
    try:
        keep = max(1, int(days))
    except (TypeError, ValueError):
        keep = 14
    by_day: Dict[str, Dict[str, Any]] = {}
    for item in res.get("readings") or []:
        if not isinstance(item, dict):
            continue
        time_value = item.get("time")
        if not isinstance(time_value, str) or not time_value:
            continue
        try:
            day = datetime.fromisoformat(time_value).date().isoformat()
            score = _clamp_score(item.get("score"))
        except (TypeError, ValueError):
            continue
        slot = by_day.get(day)
        if slot is None:
            by_day[day] = {"min": score, "max": score, "total": score, "count": 1}
        else:
            slot["min"] = min(slot["min"], score)
            slot["max"] = max(slot["max"], score)
            slot["total"] += score
            slot["count"] += 1
    out: List[Dict[str, Any]] = []
    for day in sorted(by_day)[-keep:]:
        slot = by_day[day]
        count = slot["count"]
        avg = int((slot["total"] + count // 2) // count)  # nearest int, half up
        out.append(
            {"date": day, "min": slot["min"], "max": slot["max"],
             "avg": avg, "count": count}
        )
    return {"ok": True, "days": out}
