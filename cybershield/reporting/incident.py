"""Incident report — ek self-contained HTML report jo sab kuch jodta hai.

Defensive / local-only / stdlib only. Ye `digest` jaisa hi hai par **incident
focus**: alerts + risk score + Windows Security eventlog + FIM integrity +
quarantine actions + blocklist hits — sab ek `reports/incident-YYYYMMDD-HHMM.html`
me (atomic write, tmp + `os.replace`).

Report fully self-contained hai: koi CDN, koi `<script src>`, koi `<link>` —
sirf inline `<style>`. Har message `html.escape` se escape hota hai.

Repo convention: public functions kabhi raise nahi karte — sab kuch
try/except me wrap hokar `{"ok": bool, ...}` dict return karta hai.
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

LEVELS = ("critical", "high", "medium", "low", "info")

_LEVEL_COLORS = {
    "critical": "#e74c3c",
    "high": "#e67e22",
    "medium": "#f39c12",
    "low": "#3498db",
    "info": "#95a5a6",
    "ok": "#2ecc71",
}


def _esc(value: Any) -> str:
    return html.escape(str(value if value is not None else ""))


def _parse_iso(raw: Any) -> Optional[datetime]:
    if not isinstance(raw, str) or not raw:
        return None
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _clamp_score(value: Any) -> Optional[int]:
    try:
        s = int(round(float(value)))
    except (TypeError, ValueError):
        return None
    return max(0, min(100, s))


# --------------------------------------------------------------------------- #
# 1. build_data — har section best-effort, kabhi raise nahi
# --------------------------------------------------------------------------- #
def build_data(
    hours: int = 24,
    alerts_path: Optional[Path] = None,
    history_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Incident data banao: alerts + risk + eventlog + fim + quarantine + blocklist.

    Har source fail ho to uska section ``{"ok": False, "error"}`` ho jata hai,
    baaki report phir bhi banti hai.
    """
    try:
        try:
            period = max(1, min(int(hours), 24 * 30))
        except (TypeError, ValueError):
            period = 24
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=period)
        alerts_p = Path(alerts_path) if alerts_path else DEFAULT_ALERTS_PATH
        hist_p = Path(history_path) if history_path else history.HISTORY_PATH

        # ---- alerts ---- #
        rows: List[Dict[str, Any]] = []
        try:
            raw = alerts_p.read_text(encoding="utf-8", errors="replace") if alerts_p.exists() else ""
        except OSError:
            raw = ""
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if not isinstance(obj, dict):
                continue
            when = _parse_iso(obj.get("time"))
            if when is None or when < cutoff:
                continue
            level = obj.get("level")
            level = level.strip().lower() if isinstance(level, str) and level.strip() else "info"
            if level not in LEVELS:
                level = "info"
            rows.append(
                {
                    "time": obj.get("time") if isinstance(obj.get("time"), str) else "",
                    "level": level,
                    "message": str(obj.get("message") or ""),
                }
            )
        by_level = {lvl: 0 for lvl in LEVELS}
        for r in rows:
            by_level[r["level"]] += 1

        # ---- risk (history) ---- #
        risk: Dict[str, Any] = {
            "latest": None,
            "latest_level": None,
            "avg_period": None,
            "max_period": None,
        }
        try:
            res = history.read_history(limit=5000, path=hist_p)
            readings = res.get("readings") if res.get("ok") else []
            scores: List[int] = []
            latest: Optional[int] = None
            latest_level: Optional[str] = None
            for item in readings or []:
                if not isinstance(item, dict):
                    continue
                when = _parse_iso(item.get("time"))
                score = _clamp_score(item.get("score"))
                if when is None or score is None:
                    continue
                if when >= cutoff:
                    scores.append(score)
                latest = score
                lvl = item.get("level")
                latest_level = lvl.strip() if isinstance(lvl, str) and lvl.strip() else None
            risk["latest"] = latest
            risk["latest_level"] = latest_level
            if scores:
                risk["avg_period"] = int(round(sum(scores) / len(scores)))
                risk["max_period"] = max(scores)
        except Exception:
            pass

        # ---- eventlog (Windows Security) ---- #
        eventlog: Dict[str, Any] = {"ok": False, "error": "not available", "findings": []}
        try:
            from cybershield.analysis import eventlog as el_mod

            el_res = el_mod.audit(hours=period)
            if isinstance(el_res, dict):
                eventlog = {
                    "ok": bool(el_res.get("ok")),
                    "error": el_res.get("error"),
                    "findings": el_res.get("findings") or [],
                    "counts": el_res.get("counts") or {},
                }
        except Exception as exc:
            eventlog = {"ok": False, "error": str(exc), "findings": []}

        # ---- FIM ---- #
        fim: Dict[str, Any] = {"ok": False, "error": "not available", "findings": []}
        try:
            from cybershield.defense import integrity as fim_mod

            fim_res = fim_mod.audit()
            if isinstance(fim_res, dict):
                fim = {
                    "ok": bool(fim_res.get("ok")),
                    "error": fim_res.get("error"),
                    "clean": fim_res.get("clean"),
                    "scanned": fim_res.get("scanned", 0),
                    "changed_count": fim_res.get("changed_count", 0),
                    "removed_count": fim_res.get("removed_count", 0),
                    "added_count": fim_res.get("added_count", 0),
                    "findings": fim_res.get("findings") or [],
                }
        except Exception as exc:
            fim = {"ok": False, "error": str(exc), "findings": []}

        # ---- quarantine (containment actions) ---- #
        quarantine: Dict[str, Any] = {"ok": False, "items": []}
        try:
            from cybershield.defense import quarantine as q_mod

            items = q_mod.list_quarantine()
            if isinstance(items, list):
                quarantine = {"ok": True, "items": items[-20:]}
        except Exception as exc:
            quarantine = {"ok": False, "items": [], "error": str(exc)}

        # ---- blocklist ---- #
        blocklist: Dict[str, Any] = {"ok": False, "entries": 0}
        try:
            from cybershield.threats import blocklist as bl_mod

            st = bl_mod.status()
            if isinstance(st, dict):
                blocklist = {
                    "ok": True,
                    "entries": st.get("entries", 0),
                    "last_updated": st.get("last_updated"),
                }
        except Exception as exc:
            blocklist = {"ok": False, "entries": 0, "error": str(exc)}

        # ---- policy (allow/deny rules) ---- #
        policy: Dict[str, Any] = {"ok": False, "total": 0}
        try:
            from cybershield.defense import policy as pol_mod

            st = pol_mod.status()
            if isinstance(st, dict):
                policy = {
                    "ok": bool(st.get("ok")),
                    "total": st.get("total", 0),
                    "allow": st.get("allow") or {},
                    "deny": st.get("deny") or {},
                    "error": st.get("error"),
                }
        except Exception as exc:
            policy = {"ok": False, "total": 0, "error": str(exc)}

        total_findings = (
            len(eventlog.get("findings") or [])
            + len(fim.get("findings") or [])
        )

        return {
            "ok": True,
            "generated_at": now.isoformat(),
            "period_hours": period,
            "alerts": {
                "total": len(rows),
                "by_level": by_level,
                "recent": rows[-50:],  # last 50 chronological
            },
            "risk": risk,
            "eventlog": eventlog,
            "fim": fim,
            "quarantine": quarantine,
            "blocklist": blocklist,
            "policy": policy,
            "finding_count": total_findings,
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
.kpi{flex:1 1 200px}
.klabel{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.06em}
.num{font-size:30px;font-weight:700;margin-top:4px}
.sub{margin-top:6px;font-size:13px;color:var(--muted)}
.chip{display:inline-block;padding:3px 10px;border-radius:999px;font-size:12px;
font-weight:600;color:#fff;margin:6px 6px 0 0}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:8px 6px;border-bottom:1px solid var(--line)}
th{color:var(--muted);font-size:12px;text-transform:uppercase}
tbody tr:last-child td{border-bottom:none}
ul.findings{list-style:none;margin:0;padding:0}
ul.findings li{display:flex;gap:10px;align-items:baseline;padding:8px 0;
border-bottom:1px solid var(--line);font-size:14px}
ul.findings li:last-child{border-bottom:none}
.time{color:var(--muted);font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
font-size:12px;white-space:nowrap}
.msg{word-break:break-word}
.muted{color:var(--muted)}
.ok-text{color:var(--ok)}
footer{color:var(--muted);font-size:12px;text-align:center}
"""


def _chip(level: str, label: str) -> str:
    color = _LEVEL_COLORS.get(level, "#3498db")
    return f'<span class="chip" style="background:{color}">{_esc(label)}</span>'


def _render_findings(findings: List[Dict[str, Any]], empty_msg: str) -> str:
    items: List[str] = []
    for f in findings:
        if not isinstance(f, dict):
            continue
        level = f.get("level")
        level = level if isinstance(level, str) else "info"
        items.append(
            "<li>"
            f'{_chip(level.strip().lower(), level.strip() or "info")}'
            f'<span class="msg"><b>{_esc(f.get("title"))}</b><br>'
            f'<span class="muted">{_esc(f.get("detail"))}</span><br>'
            f'<span class="muted">→ {_esc(f.get("action"))}</span></span>'
            "</li>"
        )
    if not items:
        return f'<p class="muted">{_esc(empty_msg)}</p>'
    return f'<ul class="findings">{"".join(items)}</ul>'


def _render_body(data: Dict[str, Any]) -> str:
    alerts = data.get("alerts") if isinstance(data.get("alerts"), dict) else {}
    risk = data.get("risk") if isinstance(data.get("risk"), dict) else {}
    eventlog = data.get("eventlog") if isinstance(data.get("eventlog"), dict) else {}
    fim = data.get("fim") if isinstance(data.get("fim"), dict) else {}
    quarantine = data.get("quarantine") if isinstance(data.get("quarantine"), dict) else {}
    blocklist = data.get("blocklist") if isinstance(data.get("blocklist"), dict) else {}
    policy = data.get("policy") if isinstance(data.get("policy"), dict) else {}

    try:
        total = int(alerts.get("total") or 0)
    except (TypeError, ValueError):
        total = 0
    by_level = alerts.get("by_level") if isinstance(alerts.get("by_level"), dict) else {}
    recent = alerts.get("recent") if isinstance(alerts.get("recent"), list) else []

    chips: List[str] = []
    for lvl in LEVELS:
        try:
            n = int(by_level.get(lvl) or 0)
        except (TypeError, ValueError):
            n = 0
        chips.append(_chip(lvl, f"{lvl} {n}"))

    # KPI: risk
    latest = risk.get("latest")
    latest_level = risk.get("latest_level")
    risk_sub = ""
    if isinstance(latest_level, str) and latest_level.strip():
        risk_sub = _chip(latest_level.strip().lower(), latest_level.strip())

    # alerts table
    alert_items: List[str] = []
    for item in recent:
        if not isinstance(item, dict):
            continue
        level = item.get("level")
        level = level if isinstance(level, str) else "info"
        when = str(item.get("time") or "").replace("T", " ")[:19]
        alert_items.append(
            "<li>"
            f'<span class="time">{_esc(when)}</span>'
            f'{_chip(level.strip().lower(), level.strip() or "info")}'
            f'<span class="msg">{_esc(item.get("message"))}</span>'
            "</li>"
        )
    if not alert_items:
        alert_items.append('<li class="muted">No alerts in this period.</li>')

    # quarantine table
    q_rows: List[str] = []
    for item in quarantine.get("items") or []:
        if not isinstance(item, dict):
            continue
        q_rows.append(
            "<tr>"
            f'<td>{_esc(item.get("time"))}</td>'
            f"<td>{_esc(item.get('action'))}</td>"
            f"<td>{_esc(item.get('original_path') or item.get('id'))}</td>"
            "</tr>"
        )
    if not q_rows:
        q_rows.append('<tr><td colspan="3" class="muted">No containment actions.</td></tr>')

    # status rows (blocklist + policy)
    status_rows = [
        f"<tr><td>Threat blocklist</td><td>{_esc(blocklist.get('entries', 0))} entries"
        + (
            f" · updated {_esc(blocklist.get('last_updated'))}"
            if blocklist.get("last_updated")
            else ""
        )
        + "</td></tr>",
        f"<tr><td>Policy rules</td><td>{_esc(policy.get('total', 0))} total"
        + (
            f" (deny {sum((policy.get('deny') or {}).values())})"
            if policy.get("deny")
            else ""
        )
        + "</td></tr>",
    ]
    if fim.get("ok"):
        status_rows.append(
            f"<tr><td>File integrity</td><td class=\"{'ok-text' if fim.get('clean') else ''}\">"
            + (
                "clean"
                if fim.get("clean")
                else f"{fim.get('changed_count', 0)} changed / {fim.get('removed_count', 0)} removed"
            )
            + f" · {fim.get('scanned', 0)} files watched</td></tr>"
        )

    finding_count = data.get("finding_count", 0)
    period = data.get("period_hours", 24)

    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<title>CyberShield AI — Incident Report</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        "<main>",
        '<header class="card">',
        "<h1>CyberShield AI — Incident Report</h1>",
        f'<p class="meta">Generated {_esc(data.get("generated_at"))}'
        f" · Period: last {_esc(period)}h · Findings: {_esc(finding_count)}</p>",
        "</header>",
        '<section class="kpis">',
        '<div class="card kpi"><div class="klabel">Alerts</div>'
        f'<div class="num">{_esc(total)}</div>'
        f'<div class="sub">{"".join(chips)}</div></div>',
        '<div class="card kpi"><div class="klabel">Risk (latest · avg · max)</div>'
        f'<div class="num">{_esc(latest)} · {_esc(risk.get("avg_period"))} · '
        f'{_esc(risk.get("max_period"))}</div>'
        f'<div class="sub">{risk_sub}</div></div>',
        '<div class="card kpi"><div class="klabel">Security events (eventlog)</div>'
        f'<div class="num">{_esc(len(eventlog.get("findings") or []))}</div>'
        f'<div class="sub">{_esc(eventlog.get("error") or ("ok" if eventlog.get("ok") else "n/a"))}</div></div>',
        "</section>",
        '<section class="card"><h2>Recent alerts</h2>',
        f'<ul class="findings">{"".join(alert_items)}</ul>',
        "</section>",
        '<section class="card"><h2>Security event findings</h2>',
        _render_findings(
            eventlog.get("findings") or [],
            eventlog.get("error") or "No suspicious security events.",
        ),
        "</section>",
        '<section class="card"><h2>File integrity (FIM)</h2>',
        _render_findings(
            fim.get("findings") or [],
            "Integrity OK — no changes since baseline."
            if fim.get("clean")
            else (fim.get("error") or "No integrity data (run `fim init` first)."),
        ),
        "</section>",
        '<section class="card"><h2>Containment actions (quarantine)</h2><table>',
        "<thead><tr><th>Time</th><th>Action</th><th>Target</th></tr></thead>",
        f"<tbody>{''.join(q_rows)}</tbody>",
        "</table></section>",
        '<section class="card"><h2>Protection status</h2><table><tbody>',
        "".join(status_rows),
        "</tbody></table></section>",
        '<footer class="card">CyberShield AI · local-only incident report — '
        "generated from this device, nothing leaves it.</footer>",
        "</main>",
        "</body>",
        "</html>",
    ]
    return "\n".join(parts)


def render_html(data: Dict[str, Any]) -> str:
    """build_data() ka output -> single self-contained HTML5 string (kabhi raise nahi)."""
    try:
        return _render_body(data if isinstance(data, dict) else {})
    except Exception as exc:  # pragma: no cover — defensive fallback
        err = html.escape(str(exc) or exc.__class__.__name__)
        return (
            "<!DOCTYPE html>\n<html lang=\"en\">\n<head>"
            '<meta charset="utf-8">'
            "<title>CyberShield AI — Incident Report</title></head>\n"
            "<body><h1>CyberShield AI — Incident Report</h1>"
            f"<p>Render failed: {err}</p></body>\n</html>\n"
        )


# --------------------------------------------------------------------------- #
# 3. generate
# --------------------------------------------------------------------------- #
def generate(
    hours: int = 24,
    out_dir: Optional[Path] = None,
    alerts_path: Optional[Path] = None,
    history_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """build_data + render_html + atomic write (never raises).

    File: ``out_dir or PROJECT_ROOT/"reports"`` me
    ``incident-YYYYMMDD-HHMM.html`` (local time).

    Returns ``{"ok": True, "path", "bytes"}`` ya ``{"ok": False, "error"}``.
    """
    try:
        data = build_data(hours=hours, alerts_path=alerts_path, history_path=history_path)
        if not data.get("ok"):
            return {"ok": False, "error": data.get("error", "build_data failed")}
        page = render_html(data)

        target_dir = Path(out_dir) if out_dir is not None else PROJECT_ROOT / "reports"
        stamp = datetime.now().strftime("%Y%m%d-%H%M")
        name = f"incident-{stamp}.html"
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
