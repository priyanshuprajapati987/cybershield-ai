"""Security Digest — last N hours of local activity as ONE HTML file.

Defensive / local-only / stdlib only. `reports/alerts.jsonl` aur risk
history padhi jati hai, phir `reports/digest-YYYYMMDD-HHMM.html` me
atomic write hota hai (tmp file + `os.replace` — same pattern as
`defense/integrity.py`). Report self-contained hai: koi CDN, koi webfont,
koi `<link>`/`<script src>` nahi — sirf inline `<style>`.

Repo convention: public functions kabhi raise nahi karte — sab kuch
try/except me wrap hokar `{"ok": bool, ...}` dict return karta hai.
Alerts/process names arbitrary hote hain, isliye HTML me sab kuch
`html.escape` se escape hota hai.
"""
from __future__ import annotations

import html
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from cybershield.analysis import history

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_ALERTS_PATH = PROJECT_ROOT / "reports" / "alerts.jsonl"

# Severity levels — hamesha all 5 keys present (0 default).
LEVELS = ("critical", "high", "medium", "low", "info")
_LEVEL_COLORS = {
    "critical": "#e74c3c",
    "high": "#e74c3c",
    "medium": "#f39c12",
    "low": "#3498db",
    "info": "#3498db",
}
_OK_COLOR = "#2ecc71"

_RECENT_CAP = 10        # "recent" alerts ka hard cap
_HISTORY_LIMIT = 2000   # 24h worth of readings comfortably cover karta hai


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _esc(value: Any) -> str:
    """HTML-escape (None -> em-dash). Alert messages me arbitrary text hota hai."""
    text = "—" if value is None else str(value)
    return html.escape(text, quote=True)


def _parse_iso(value: Any) -> Optional[datetime]:
    """ISO-8601 string -> aware datetime; garbage -> None (kabhi raise nahi)."""
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        dt = datetime.fromisoformat(value.strip())
    except (TypeError, ValueError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)  # naive -> UTC assume
    return dt


def _clamp_score(value: Any) -> Optional[int]:
    try:
        score = int(round(float(value)))
    except (TypeError, ValueError):
        return None
    return max(0, min(100, score))


# --------------------------------------------------------------------------- #
# 1. build_data
# --------------------------------------------------------------------------- #
def build_data(
    hours: int = 24,
    alerts_path: Optional[Path] = None,
    history_path: Optional[Path] = None,
    daily_days: int = 14,
) -> Dict[str, Any]:
    """Digest ke liye sab data ikattha karo (never raises).

    Window rule: `time >= now - hours` wali rows hi count hoti hain.
    Unparseable time wali row skip ho jati hai, corrupt JSONL line bhi.
    Missing files -> empty data, ``ok`` True rehta hai.

    Returns ``{"ok": True, "generated_at", "period_hours", "alerts",
    "risk"}`` ya ``{"ok": False, "error"}``.
    """
    try:
        try:
            period = int(hours)
        except (TypeError, ValueError):
            period = 24
        if period < 1:
            period = 1
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=period)

        # ---- alerts.jsonl ---- #
        target = (
            Path(alerts_path) if alerts_path is not None else DEFAULT_ALERTS_PATH
        )
        try:
            raw = target.read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            raw = ""  # missing file -> empty data, ok stays True
        except OSError as exc:
            return {"ok": False, "error": str(exc) or exc.__class__.__name__}

        rows: List[Any] = []  # (parsed_time, time_str, level, message)
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue  # corrupt line -> skip, never crash
            if not isinstance(obj, dict):
                continue
            when = _parse_iso(obj.get("time"))
            if when is None or when < cutoff:
                continue  # unparseable / outside window -> skip
            level = obj.get("level")
            if not isinstance(level, str) or level.strip() not in LEVELS:
                level = "info"
            else:
                level = level.strip().lower()
            message = obj.get("message")
            if not isinstance(message, str):
                message = "" if message is None else str(message)
            rows.append((when, str(obj.get("time")), level, message))
        rows.sort(key=lambda r: r[0])  # chronological

        by_level: Dict[str, int] = {lvl: 0 for lvl in LEVELS}
        for _, _, lvl, _ in rows:
            by_level[lvl] += 1
        recent = [
            {"time": t_str, "level": lvl, "message": msg}
            for _, t_str, lvl, msg in rows[-_RECENT_CAP:]
        ]

        # ---- risk history ---- #
        res = history.read_history(limit=_HISTORY_LIMIT, path=history_path)
        if not res.get("ok"):
            return {"ok": False, "error": res.get("error", "history read failed")}

        scores_24h: List[int] = []
        latest: Optional[int] = None
        latest_level: Optional[str] = None
        for item in res.get("readings") or []:
            if not isinstance(item, dict):
                continue
            when = _parse_iso(item.get("time"))
            if when is None:
                continue  # unparseable time -> skip row
            score = _clamp_score(item.get("score"))
            if score is None:
                continue  # unusable score -> skip row
            if when >= cutoff:
                scores_24h.append(score)
            latest = score  # file order = chronological, last valid = latest
            lvl = item.get("level")
            latest_level = lvl.strip() if isinstance(lvl, str) and lvl.strip() else None

        avg_24h: Optional[int] = None
        max_24h: Optional[int] = None
        if scores_24h:
            avg_24h = int(round(sum(scores_24h) / len(scores_24h)))
            max_24h = max(scores_24h)

        daily = history.daily_summary(days=daily_days, path=history_path)
        if not daily.get("ok"):
            return {"ok": False, "error": daily.get("error", "daily summary failed")}

        return {
            "ok": True,
            "generated_at": now.isoformat(),
            "period_hours": period,
            "alerts": {
                "total": len(rows),
                "by_level": by_level,
                "recent": recent,
            },
            "risk": {
                "latest": latest,
                "latest_level": latest_level,
                "avg_24h": avg_24h,
                "max_24h": max_24h,
                "daily": daily.get("days") or [],
            },
        }
    except Exception as exc:
        return {"ok": False, "error": str(exc) or exc.__class__.__name__}


# --------------------------------------------------------------------------- #
# 2. render_html
# --------------------------------------------------------------------------- #
_CSS = """
:root{--bg:#121212;--card:#1e1e1e;--text:#e0e0e0;--muted:#9e9e9e;--line:#2c2c2c;--ok:#2ecc71}
*{box-sizing:border-box}
body{margin:0;padding:24px;background:var(--bg);color:var(--text);
font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
line-height:1.5}
main{max-width:960px;margin:0 auto;display:grid;gap:16px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px}
h1{margin:0 0 6px;font-size:22px}
h2{margin:0 0 12px;font-size:14px;text-transform:uppercase;letter-spacing:.06em;color:#bdbdbd}
.meta{margin:0;color:var(--muted);font-size:13px}
.kpis{display:flex;flex-wrap:wrap;gap:16px}
.kpi{flex:1 1 220px}
.klabel{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.num{font-size:30px;font-weight:700;margin-top:4px}
.sub{margin-top:6px}
.chip{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;
font-weight:600;color:#fff;margin:6px 6px 0 0}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-size:12px;text-transform:uppercase}
tbody tr:last-child td{border-bottom:none}
.bar{display:inline-block;width:140px;height:8px;background:var(--line);
border-radius:4px;overflow:hidden;vertical-align:middle;margin-right:8px}
.bar i{display:block;height:8px;background:var(--ok)}
ul.alerts{list-style:none;margin:0;padding:0}
ul.alerts li{display:flex;gap:10px;align-items:baseline;padding:8px 0;
border-bottom:1px solid var(--line);font-size:14px}
ul.alerts li:last-child{border-bottom:none}
.time{color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
font-size:12px;white-space:nowrap}
.msg{word-break:break-word}
.muted{color:var(--muted)}
footer{color:var(--muted);font-size:12px;text-align:center}
"""

_EMPTY_CELL = '<tr><td colspan="3" class="muted">No data yet.</td></tr>'


def _chip(level: str, label: str) -> str:
    color = _LEVEL_COLORS.get(level, "#3498db")
    return f'<span class="chip" style="background:{color}">{_esc(label)}</span>'


def _render_body(data: Dict[str, Any], extras: Optional[List[Dict[str, Any]]]) -> str:
    alerts = data.get("alerts") if isinstance(data.get("alerts"), dict) else {}
    risk = data.get("risk") if isinstance(data.get("risk"), dict) else {}

    try:
        total = int(alerts.get("total") or 0)
    except (TypeError, ValueError):
        total = 0
    by_level = (
        alerts.get("by_level") if isinstance(alerts.get("by_level"), dict) else {}
    )
    recent = alerts.get("recent") if isinstance(alerts.get("recent"), list) else []
    daily = risk.get("daily") if isinstance(risk.get("daily"), list) else []

    # ---- KPI: by-level chips ---- #
    chips: List[str] = []
    for lvl in LEVELS:
        try:
            n = int(by_level.get(lvl) or 0)
        except (TypeError, ValueError):
            n = 0
        chips.append(_chip(lvl, f"{lvl} {n}"))

    latest_level = risk.get("latest_level")
    latest_sub = ""
    if isinstance(latest_level, str) and latest_level.strip():
        latest_sub = _chip(latest_level.strip().lower(), latest_level.strip())

    # ---- Daily risk table ---- #
    day_rows: List[str] = []
    for day in daily:
        if not isinstance(day, dict):
            continue
        try:
            avg = max(0, min(100, int(day.get("avg") or 0)))
        except (TypeError, ValueError):
            avg = 0
        day_rows.append(
            "<tr>"
            f"<td>{_esc(day.get('date'))}</td>"
            f"<td>{_esc(day.get('min'))} – {_esc(day.get('max'))}</td>"
            f'<td><span class="bar"><i style="width:{avg}%"></i></span>'
            f"<b>{_esc(day.get('avg'))}</b></td>"
            "</tr>"
        )
    if not day_rows:
        day_rows.append(_EMPTY_CELL)

    # ---- Recent alerts (sab message escape!) ---- #
    alert_items: List[str] = []
    for item in recent:
        if not isinstance(item, dict):
            continue
        level = item.get("level")
        level = level if isinstance(level, str) else "info"
        alert_items.append(
            "<li>"
            f'<span class="time">{_esc(item.get("time"))}</span>'
            f"{_chip(level.strip().lower(), level.strip() or 'info')}"
            f'<span class="msg">{_esc(item.get("message"))}</span>'
            "</li>"
        )
    if not alert_items:
        alert_items.append('<li class="muted">No alerts in this period.</li>')

    # ---- Extras: simple label/value cards ---- #
    extra_sections: List[str] = []
    for extra in extras or []:
        if not isinstance(extra, dict):
            continue
        rows_html: List[str] = []
        for row in extra.get("rows") or []:
            if not isinstance(row, dict):
                continue
            rows_html.append(
                f"<tr><td>{_esc(row.get('label'))}</td>"
                f"<td>{_esc(row.get('value'))}</td></tr>"
            )
        if not rows_html:
            rows_html.append('<tr><td colspan="2" class="muted">No data.</td></tr>')
        extra_sections.append(
            f'<section class="card"><h2>{_esc(extra.get("title") or "")}</h2>'
            f'<table><tbody>{"".join(rows_html)}</tbody></table></section>'
        )

    period = data.get("period_hours", 24)
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>CyberShield AI — Security Digest</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        "<main>",
        '<header class="card">',
        "<h1>CyberShield AI — Security Digest</h1>",
        f'<p class="meta">Generated {_esc(data.get("generated_at"))}'
        f" · Period: last {_esc(period)}h</p>",
        "</header>",
        '<section class="kpis">',
        '<div class="card kpi"><div class="klabel">Alerts</div>'
        f'<div class="num">{_esc(total)}</div></div>',
        '<div class="card kpi"><div class="klabel">Risk (latest · avg · max)</div>'
        f'<div class="num">{_esc(risk.get("latest"))} · '
        f'{_esc(risk.get("avg_24h"))} · {_esc(risk.get("max_24h"))}</div>'
        f'<div class="sub">{latest_sub}</div></div>',
        '<div class="card kpi"><div class="klabel">By level</div>'
        f'<div>{"".join(chips)}</div></div>',
        "</section>",
        '<section class="card"><h2>Daily risk</h2><table>',
        "<thead><tr><th>Date</th><th>Min – Max</th><th>Avg</th></tr></thead>",
        f'<tbody>{"".join(day_rows)}</tbody>',
        "</table></section>",
        '<section class="card"><h2>Recent alerts</h2>',
        f'<ul class="alerts">{"".join(alert_items)}</ul>',
        "</section>",
    ]
    parts.extend(extra_sections)
    parts += [
        '<footer class="card">CyberShield AI · local-only report — '
        "generated from this device, nothing leaves it.</footer>",
        "</main>",
        "</body>",
        "</html>",
    ]
    return "\n".join(parts)


def render_html(
    data: Dict[str, Any], extras: Optional[List[Dict[str, Any]]] = None
) -> str:
    """build_data() ka output -> single self-contained HTML5 string.

    Koi external asset nahi (no `<script src>`, no `<link>`, no CDN/webfont).
    Public function hai, isliye kabhi raise nahi karta — failure pe minimal
    fallback page return hota hai.
    """
    try:
        return _render_body(data if isinstance(data, dict) else {}, extras)
    except Exception as exc:  # pragma: no cover — defensive fallback
        err = html.escape(str(exc) or exc.__class__.__name__)
        return (
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>"
            '<meta charset="utf-8">'
            "<title>CyberShield AI — Security Digest</title></head>\n"
            "<body><h1>CyberShield AI — Security Digest</h1>"
            f"<p>Render failed: {err}</p></body>\n</html>\n"
        )


# --------------------------------------------------------------------------- #
# 3. generate
# --------------------------------------------------------------------------- #
def generate(
    hours: int = 24,
    out_dir: Optional[Path] = None,
    extras: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """build_data + render_html + atomic write (never raises).

    File: ``out_dir or PROJECT_ROOT/"reports"`` me
    ``digest-YYYYMMDD-HHMM.html`` (local time). Atomic: tmp file +
    ``os.replace`` (same pattern as defense/integrity.py).

    Returns ``{"ok": True, "path", "bytes"}`` ya ``{"ok": False, "error"}``.
    """
    try:
        data = build_data(hours=hours)
        if not data.get("ok"):
            return {"ok": False, "error": data.get("error", "build_data failed")}
        page = render_html(data, extras=extras)

        target_dir = Path(out_dir) if out_dir is not None else PROJECT_ROOT / "reports"
        stamp = datetime.now().strftime("%Y%m%d-%H%M")  # local time
        name = f"digest-{stamp}.html"
        target = target_dir / name
        tmp = target_dir / f".{name}.{os.getpid()}.tmp"
        try:
            target_dir.mkdir(parents=True, exist_ok=True)
            with tmp.open("w", encoding="utf-8", newline="\n") as fh:
                fh.write(page)
            os.replace(tmp, target)
        except Exception:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
            raise
        return {"ok": True, "path": str(target), "bytes": len(page.encode("utf-8"))}
    except Exception as exc:
        return {"ok": False, "error": str(exc) or exc.__class__.__name__}
