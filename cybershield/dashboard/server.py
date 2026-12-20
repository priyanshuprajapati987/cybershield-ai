"""Local-only web dashboard: single-page HTML + JSON API on 127.0.0.1.

Defensive / authorized use only: it renders THIS device's own risk report,
alerts and protection status. No remote binding by default, no external
assets (fully offline), read-only — it never changes anything on the device.
"""
from __future__ import annotations

import json
import socket
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from cybershield.analysis import history
from cybershield.agent import installer, service
from cybershield.console import force_utf8_output
from cybershield.dashboard import devices
from cybershield.monitor.network_monitor import get_connections, get_listening_ports

INDEX_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CyberShield AI — Local Dashboard</title>
<style>
  :root {
    --bg: #0d1117; --panel: #161b22; --border: #2d333b;
    --text: #e6edf3; --muted: #8b949e;
    --ok: #2ecc71; --low: #3498db; --medium: #f1c40f;
    --high: #e67e22; --critical: #e74c3c;
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body {
    background: var(--bg); color: var(--text); min-height: 100vh;
    font-family: "Segoe UI", system-ui, -apple-system, sans-serif;
    padding: 24px;
  }
  header {
    display: flex; justify-content: space-between; align-items: baseline;
    flex-wrap: wrap; gap: 8px; margin-bottom: 20px;
  }
  header h1 { font-size: 22px; font-weight: 600; }
  header h1 span { color: var(--muted); font-weight: 400; font-size: 14px; }
  #updated { color: var(--muted); font-size: 13px; }
  .grid {
    display: grid; gap: 16px;
    grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
  }
  .card {
    background: var(--panel); border: 1px solid var(--border);
    border-radius: 10px; padding: 18px;
  }
  .card h2 {
    font-size: 13px; text-transform: uppercase; letter-spacing: 0.08em;
    color: var(--muted); margin-bottom: 14px; font-weight: 600;
  }
  .wide { grid-column: 1 / -1; }
  .gauge { display: flex; align-items: center; gap: 18px; }
  .score {
    font-size: 46px; font-weight: 700; line-height: 1; min-width: 90px;
    text-align: center; padding: 14px 10px; border-radius: 10px;
    background: #0d1117; border: 2px solid var(--border);
  }
  .gauge-meta { flex: 1; }
  .sev {
    display: inline-block; font-size: 13px; font-weight: 700;
    text-transform: uppercase; padding: 4px 12px; border-radius: 999px;
    background: #21262d; margin-bottom: 10px;
  }
  .bar {
    height: 10px; background: #21262d; border-radius: 999px; overflow: hidden;
  }
  .bar > div { height: 100%; border-radius: 999px; transition: width 0.4s; }
  .stats { display: flex; gap: 24px; }
  .stat b { font-size: 30px; font-weight: 700; display: block; }
  .stat span { color: var(--muted); font-size: 12px; }
  ul { list-style: none; }
  li { padding: 8px 0; border-top: 1px solid var(--border); font-size: 14px; }
  li:first-child { border-top: none; }
  .tag {
    display: inline-block; font-size: 11px; font-weight: 700;
    text-transform: uppercase; padding: 2px 8px; border-radius: 4px;
    background: #21262d; margin-right: 8px;
  }
  .muted { color: var(--muted); }
  .detail { color: var(--muted); font-size: 13px; margin-top: 4px; }
  .chips { display: flex; flex-wrap: wrap; gap: 6px; }
  .chip {
    background: #21262d; border: 1px solid var(--border); border-radius: 6px;
    padding: 4px 9px; font-size: 12px; color: var(--text);
  }
  .empty { color: var(--muted); font-size: 14px; padding: 6px 0; }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th {
    text-align: left; color: var(--muted); font-size: 11px; font-weight: 600;
    text-transform: uppercase; letter-spacing: 0.08em;
    padding: 6px 8px; border-bottom: 1px solid var(--border);
  }
  td {
    padding: 9px 8px; border-top: 1px solid var(--border);
    vertical-align: top;
  }
  .dot {
    display: inline-block; width: 9px; height: 9px; border-radius: 50%;
    margin-right: 6px; vertical-align: middle; background: #6e7681;
  }
  .dot.on {
    background: var(--ok); box-shadow: 0 0 6px rgba(46, 204, 113, 0.8);
  }
  .add-form {
    display: flex; flex-wrap: wrap; gap: 8px; margin-top: 16px;
    align-items: center;
  }
  .add-form input, .add-form select {
    background: #0d1117; border: 1px solid var(--border); color: var(--text);
    border-radius: 6px; padding: 7px 10px; font-size: 13px;
  }
  .add-form input:focus, .add-form select:focus {
    outline: none; border-color: var(--low);
  }
  .add-form button {
    background: #238636; border: 1px solid #2ea043; color: #fff;
    border-radius: 6px; padding: 7px 14px; font-size: 13px; font-weight: 600;
    cursor: pointer;
  }
  .add-form button:hover { background: #2ea043; }
  #add-msg { font-size: 12px; }
  #dev-summary { color: var(--text); font-weight: 400; text-transform: none; }
</style>
</head>
<body>
<header>
  <h1>&#128737;&#65039; CyberShield AI <span>&mdash; local dashboard</span></h1>
  <div id="updated">loading&hellip;</div>
</header>

<div class="grid">
  <div class="card">
    <h2>Risk score</h2>
    <div class="gauge">
      <div class="score" id="score">&mdash;</div>
      <div class="gauge-meta">
        <span class="sev" id="severity">&mdash;</span>
        <div class="bar"><div id="bar" style="width:0%"></div></div>
        <div class="detail" id="risk-note"></div>
      </div>
    </div>
  </div>

  <div class="card">
    <h2>Risk trend</h2>
    <svg id="trend-svg" viewBox="0 0 300 70" preserveAspectRatio="none"
         style="width:100%;height:70px;display:block"></svg>
    <div class="detail" id="trend-note">no history yet</div>
  </div>

  <div class="card">
    <h2>Daily risk</h2>
    <ul id="daily-list"><li class="empty">no data yet</li></ul>
  </div>

  <div class="card">
    <h2>Device activity</h2>
    <div class="stats">
      <div class="stat"><b id="conns">&mdash;</b><span>connections</span></div>
      <div class="stat"><b id="ports">&mdash;</b><span>listening ports</span></div>
    </div>
    <div class="chips" id="port-list" style="margin-top:14px"></div>
  </div>

  <div class="card">
    <h2>Protection</h2>
    <ul id="protection"><li class="empty">loading&hellip;</li></ul>
  </div>

  <div class="card">
    <h2>Top findings</h2>
    <ul id="findings"><li class="empty">loading&hellip;</li></ul>
  </div>

  <div class="card wide">
    <h2>Recent alerts</h2>
    <ul id="alerts"><li class="empty">loading&hellip;</li></ul>
  </div>

  <div class="card wide">
    <h2>Devices <span id="dev-summary">loading&hellip;</span></h2>
    <table>
      <thead>
        <tr>
          <th>Device</th><th>Type</th><th>Last seen</th><th>Status</th>
        </tr>
      </thead>
      <tbody id="devices-body">
        <tr><td colspan="4" class="empty">loading&hellip;</td></tr>
      </tbody>
    </table>
    <form class="add-form" id="add-device-form">
      <input id="dev-name" type="text" placeholder="device name" maxlength="80" required>
      <select id="dev-type">
        <option value="pc">pc</option>
        <option value="android">android</option>
        <option value="other">other</option>
      </select>
      <input id="dev-note" type="text" placeholder="note (optional)" maxlength="200">
      <input id="dev-token" type="password" placeholder="local token (data/devices.token)">
      <button type="submit">Add device</button>
      <span id="add-msg" class="muted"></span>
    </form>
  </div>
</div>

<script>
var COLORS = {ok:"#2ecc71", low:"#3498db", medium:"#f1c40f", high:"#e67e22", critical:"#e74c3c"};

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c];
  });
}
function color(sev) { return COLORS[sev] || "#8b949e"; }
function setText(id, text) { document.getElementById(id).textContent = text; }
function tag(level) {
  return '<span class="tag" style="color:' + color(level) + '">' + esc(level) + '</span>';
}

function renderTrend(d) {
  var pts = (d.history && d.history.points) || [];
  var svg = document.getElementById("trend-svg");
  if (!pts.length) { svg.innerHTML = ""; setText("trend-note", "no history yet"); return; }
  var w = 300, h = 70, n = pts.length, lx = 0, ly = 0;
  var coords = pts.map(function (p, i) {
    var x = n === 1 ? w : i * w / (n - 1);
    var y = h - 3 - Math.max(0, Math.min(100, Number(p.score) || 0)) * (h - 6) / 100;
    lx = x; ly = y;
    return x.toFixed(1) + "," + y.toFixed(1);
  }).join(" ");
  svg.innerHTML = '<polyline points="' + coords +
    '" fill="none" stroke="#3498db" stroke-width="2" vector-effect="non-scaling-stroke"/>' +
    '<circle cx="' + lx.toFixed(1) + '" cy="' + ly.toFixed(1) + '" r="3" fill="#3498db"/>';
  setText("trend-note", n + (n === 1 ? " reading" : " readings") +
    " \u00b7 latest " + (Number(pts[n - 1].score) || 0) + "/100");
}

function renderDaily(d) {
  var el = document.getElementById("daily-list");
  var days = (d.daily && d.daily.days) || [];
  if (!days.length) { el.innerHTML = '<li class="empty">no data yet</li>'; return; }
  el.innerHTML = days.map(function (x) {
    var avg = Math.max(0, Math.min(100, Number(x.avg) || 0));
    var c = avg >= 45 ? "#e74c3c" : avg >= 25 ? "#f39c12" : "#2ecc71";
    return '<li style="padding:5px 0">' +
      '<div style="display:flex;justify-content:space-between;font-size:12px">' +
      "<b>" + esc(x.date) + '</b><span class="muted">' + esc(x.min) + "&ndash;" +
      esc(x.max) + " avg " + esc(x.avg) + "</span></div>" +
      '<div class="bar" style="margin-top:4px"><div style="width:' + avg +
      "%;background:" + c + '"></div></div></li>';
  }).join("");
}

function render(d) {
  // Risk
  var risk = d.risk || {};
  if (risk.error) {
    setText("score", "?");
    setText("severity", "unavailable");
    setText("risk-note", "error: " + risk.error);
  } else {
    var sev = risk.severity || "ok";
    setText("score", String(risk.score));
    setText("severity", sev);
    var sevEl = document.getElementById("severity");
    sevEl.style.color = color(sev);
    sevEl.style.border = "1px solid " + color(sev);
    var bar = document.getElementById("bar");
    bar.style.width = Math.max(0, Math.min(100, risk.score || 0)) + "%";
    bar.style.background = color(sev);
    var n = (risk.findings || []).length;
    setText("risk-note", n + (n === 1 ? " finding" : " findings"));
  }

  // Findings
  var fl = document.getElementById("findings");
  var findings = (risk.findings || []).slice(0, 8);
  if (risk.error) {
    fl.innerHTML = '<li class="empty">risk data unavailable</li>';
  } else if (!findings.length) {
    fl.innerHTML = '<li class="empty">No findings — device looks clean.</li>';
  } else {
    fl.innerHTML = findings.map(function (f) {
      return "<li>" + tag(f.level) + "<b>" + esc(f.title) + "</b>" +
        '<div class="detail">' + esc(f.detail || "") +
        (f.action ? " &middot; " + esc(f.action) : "") + "</div></li>";
    }).join("");
  }

  // Alerts
  var al = document.getElementById("alerts");
  var alerts = (d.alerts || []).slice().reverse().slice(0, 12);
  if (!Array.isArray(d.alerts)) {
    al.innerHTML = '<li class="empty">alerts unavailable</li>';
  } else if (!alerts.length) {
    al.innerHTML = '<li class="empty">No alerts yet.</li>';
  } else {
    al.innerHTML = alerts.map(function (a) {
      var when = esc(String(a.time || "").replace("T", " ").slice(0, 19));
      return "<li>" + tag(a.level || "info") + esc(a.message || "") +
        '<div class="detail">' + when +
        (a.suggest ? " &middot; " + esc(a.suggest) : "") + "</div></li>";
    }).join("");
  }

  // Protection
  var pl = document.getElementById("protection");
  var prot = d.protection || {};
  if (prot.error) {
    pl.innerHTML = '<li class="empty">protection status unavailable</li>';
  } else {
    var installed = prot.installed === true;
    pl.innerHTML =
      "<li>" + tag(installed ? "ok" : "medium") + "auto-start: <b>" +
      (installed ? "enabled" : "not installed") + "</b></li>" +
      '<li class="muted">startup entry: ' + esc(prot.startup_entry || "-") + "</li>" +
      '<li class="muted">project: ' + esc(prot.project_root || "-") + "</li>";
  }

  // Counts + port chips
  setText("conns", typeof d.connections_count === "number" ? String(d.connections_count) : "?");
  var ports = Array.isArray(d.listening_ports) ? d.listening_ports : [];
  setText("ports", String(ports.length));
  var chips = document.getElementById("port-list");
  if (ports.length) {
    chips.innerHTML = ports.slice(0, 14).map(function (p) {
      return '<span class="chip">' + esc(p.port) + "/" + esc(p.proto || "?") +
        " &middot; " + esc(p.process || "?") + "</span>";
    }).join("") + (ports.length > 14
      ? '<span class="chip">+' + (ports.length - 14) + " more</span>" : "");
  } else {
    chips.innerHTML = '<span class="empty">no listening ports reported</span>';
  }

  renderTrend(d);
  renderDaily(d);
  setText("updated", "updated " + String(d.generated_at || "").replace("T", " ").slice(0, 19));
}

function fmtAge(sec) {
  if (sec == null) return "never";
  if (sec < 60) return sec + "s ago";
  if (sec < 3600) return Math.floor(sec / 60) + "m ago";
  if (sec < 86400) return Math.floor(sec / 3600) + "h ago";
  return Math.floor(sec / 86400) + "d ago";
}

function statusChips(status) {
  var keys = status && typeof status === "object" ? Object.keys(status) : [];
  if (!keys.length) return '<span class="muted">no report yet</span>';
  return keys.slice(0, 5).map(function (k) {
    var v = status[k];
    if (v !== null && typeof v === "object") v = JSON.stringify(v);
    return '<span class="chip">' + esc(k) + ": " + esc(String(v).slice(0, 60)) + "</span>";
  }).join("") + (keys.length > 5
    ? '<span class="chip">+' + (keys.length - 5) + " more</span>" : "");
}

function renderDevices(d) {
  var list = Array.isArray(d.devices) ? d.devices : [];
  var sum = d.summary || {};
  setText("dev-summary",
    (sum.online || 0) + " online / " + (sum.total || 0) + " total");
  var body = document.getElementById("devices-body");
  if (!list.length) {
    body.innerHTML =
      '<tr><td colspan="4" class="empty">No devices registered yet.</td></tr>';
    return;
  }
  body.innerHTML = list.map(function (dev) {
    var on = dev.online === true;
    var when = dev.last_seen
      ? String(dev.last_seen).replace("T", " ").slice(0, 19) : "-";
    var age = fmtAge(dev.last_seen_age_seconds);
    return "<tr>" +
      '<td><b>' + esc(dev.name || "?") + "</b>" +
      (dev.note ? '<div class="detail">' + esc(dev.note) + "</div>" : "") + "</td>" +
      '<td><span class="tag">' + esc(dev.type || "other") + "</span></td>" +
      '<td class="muted">' + esc(when) +
      (age === "never" ? "" : ' <span class="detail">(' + esc(age) + ")</span>") +
      "</td>" +
      '<td><span class="dot ' + (on ? "on" : "off") + '"></span>' +
      (on ? "online" : "offline") +
      '<div class="chips" style="margin-top:6px">' +
      statusChips(dev.status) + "</div></td>" +
      "</tr>";
  }).join("");
}

function refresh() {
  fetch("/api/status").then(function (r) { return r.json(); })
    .then(render)
    .catch(function (e) { setText("updated", "update failed: " + e); });
  fetch("/api/devices").then(function (r) { return r.json(); })
    .then(renderDevices)
    .catch(function () { setText("dev-summary", "devices unavailable"); });
}
refresh();
setInterval(refresh, 5000);

document.getElementById("add-device-form").addEventListener("submit", function (ev) {
  ev.preventDefault();
  var msg = document.getElementById("add-msg");
  msg.textContent = "adding\u2026";
  fetch("/api/devices", {
    method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({
      name: document.getElementById("dev-name").value,
      type: document.getElementById("dev-type").value,
      note: document.getElementById("dev-note").value,
      token: document.getElementById("dev-token").value
    })
  }).then(function (r) {
    return r.json().then(function (j) { return {code: r.status, body: j}; });
  }).then(function (res) {
    if (res.body && res.body.ok) {
      msg.textContent = "added \u2713";
      document.getElementById("dev-name").value = "";
      document.getElementById("dev-note").value = "";
      refresh();
    } else {
      msg.textContent = "failed: " +
        ((res.body && res.body.error) || ("HTTP " + res.code));
    }
  }).catch(function (e) { msg.textContent = "error: " + e; });
});
</script>
</body>
</html>
"""


def build_payload() -> Dict[str, Any]:
    """JSON-serialisable dashboard snapshot. Each section fails independently."""
    payload: Dict[str, Any] = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }
    snap: Dict[str, Any] = {}
    try:
        snap = service.take_snapshot()
        payload["risk"] = service.evaluate_snapshot(snap)
    except Exception as exc:  # noqa: BLE001 - one bad section must not break the page
        payload["risk"] = {"error": str(exc)}
    try:
        payload["alerts"] = service.recent_alerts(20)
    except Exception as exc:
        payload["alerts"] = {"error": str(exc)}
    try:
        payload["protection"] = installer.status()
    except Exception as exc:
        payload["protection"] = {"error": str(exc)}
    try:
        conns = snap.get("connections")
        if not isinstance(conns, list):
            conns = get_connections(limit=200)
        payload["connections_count"] = len(
            [c for c in conns if isinstance(c, dict) and "error" not in c]
        )
    except Exception as exc:
        payload["connections_count"] = {"error": str(exc)}
    try:
        ports = snap.get("listening")
        if not isinstance(ports, list):
            ports = get_listening_ports(limit=100)
        payload["listening_ports"] = [
            p for p in ports if isinstance(p, dict) and "error" not in p
        ]
    except Exception as exc:
        payload["listening_ports"] = {"error": str(exc)}
    try:
        # Sparkline data: last ~48 readings downsampled to trend points.
        hist = history.read_history(limit=48)
        hist_readings = hist.get("readings") if hist.get("ok") else []
        payload["history"] = history.trend(hist_readings, buckets=48)
    except Exception as exc:
        payload["history"] = {"ok": False, "points": [], "error": str(exc)}
    try:
        daily = history.daily_summary()
        if not isinstance(daily, dict) or not isinstance(daily.get("days"), list):
            daily = {"ok": False, "days": []}
    except Exception:
        daily = {"ok": False, "days": []}
    payload["daily"] = daily
    return payload


def _json_body(raw_body: bytes) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Decode a JSON object body; returns (body, error)."""
    if not raw_body:
        return None, "JSON body required"
    try:
        body = json.loads(raw_body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None, "invalid JSON body"
    if not isinstance(body, dict):
        return None, "JSON object body required"
    return body, None


def route_api(
    method: str, target: str, raw_body: bytes = b""
) -> Optional[Tuple[int, Dict[str, Any]]]:
    """Socket-free JSON API routing (shared by the handler and unit tests).

    Returns ``(status_code, payload)`` for known API routes, or ``None`` when
    the path/method is not one of ours (caller falls back to HTML/404).
    Never raises.
    """
    try:
        parsed = urlparse(target)
        path = parsed.path
        token_query = parse_qs(parsed.query).get("token", [""])[0]

        if path == "/api/devices":
            if method == "GET":
                return 200, {
                    "devices": devices.device_health(),
                    "summary": devices.summary(),
                }
            if method == "POST":
                body, error = _json_body(raw_body)
                if error:
                    return 400, {"ok": False, "error": error}
                if not devices.check_token(body.get("token")):
                    return 401, {"ok": False, "error": "missing or invalid token"}
                name = body.get("name")
                if not isinstance(name, str) or not name.strip():
                    return 400, {"ok": False, "error": "name is required"}
                result = devices.add_device(
                    name,
                    type=body.get("type", "pc"),
                    note=body.get("note", ""),
                )
                if not result.get("ok"):
                    return 400, {"ok": False, "error": result.get("error", "add failed")}
                return 200, {"ok": True, "device": result["device"]}
            return None

        if path == "/api/history" and method == "GET":
            raw_limits = parse_qs(parsed.query).get("limit", ["96"])
            try:
                limit = int(raw_limits[0])
            except (TypeError, ValueError, IndexError):
                limit = 96
            limit = max(1, min(500, limit))  # default 96, cap 500
            result = history.read_history(limit=limit)
            if not result.get("ok"):
                return 500, {"ok": False,
                             "error": result.get("error", "read failed"),
                             "readings": [], "trend": {"points": []}}
            readings = result.get("readings") or []
            return 200, {"ok": True, "readings": readings,
                         "trend": history.trend(readings)}

        if path == "/api/alerts" and method == "GET":
            if not devices.check_token(token_query):
                return 401, {"ok": False, "error": "missing or invalid token"}
            qs = parse_qs(parsed.query)
            try:
                limit = int(qs.get("limit", ["50"])[0])
            except (TypeError, ValueError, IndexError):
                limit = 50  # default 50, hard cap 200
            limit = max(1, min(200, limit))
            items = service.recent_alerts(500)  # fetch room for `since` filtering
            if not isinstance(items, list):
                items = []
            since = qs.get("since", [""])[0]
            if since:
                try:
                    datetime.fromisoformat(since)  # must be a plausible ISO stamp
                except (TypeError, ValueError):
                    since = ""  # unusable filter: ignore it rather than fail
            if since:
                try:
                    items = [a for a in items
                             if isinstance(a, dict)
                             and str(a.get("time", "")) >= since]
                except Exception:
                    pass  # filtering blew up: serve unfiltered rather than fail
            return 200, {"ok": True, "alerts": items[-limit:]}

        if path == "/api/blocklist" and method == "GET":
            # Android protect mode ke liye: local blocklist (IP entries) taaki
            # phone apne level pe connections check kar sake (token-authed).
            if not devices.check_token(token_query):
                return 401, {"ok": False, "error": "missing or invalid token"}
            try:
                from cybershield.threats import blocklist as bl_mod

                entries = sorted(bl_mod.load_blocklist())
                st = bl_mod.status()
                return 200, {
                    "ok": True,
                    "entries": entries,
                    "count": len(entries),
                    "last_updated": st.get("last_updated"),
                }
            except Exception as exc:  # noqa: BLE001
                return 500, {"ok": False, "error": str(exc)}

        if path == "/api/ingest" and method == "POST":
            body, error = _json_body(raw_body)
            if error:
                return 400, {"ok": False, "error": error}
            if not devices.check_token(body.get("token")):
                return 401, {"ok": False, "error": "missing or invalid token"}
            device_id = body.get("device_id")
            status = body.get("status")
            if not isinstance(device_id, str) or not device_id.strip():
                return 400, {"ok": False, "error": "device_id is required"}
            if not isinstance(status, dict):
                return 400, {"ok": False, "error": "status must be a JSON object"}
            result = devices.record_status(device_id, status)
            if not result.get("ok"):
                return 400, {"ok": False, "error": result.get("error", "ingest failed")}
            return 200, {"ok": True}

        prefix = "/api/devices/"
        if method == "DELETE" and path.startswith(prefix):
            device_id = path[len(prefix):]
            if not device_id or "/" in device_id:
                return None
            if not devices.check_token(token_query):
                return 401, {"ok": False, "error": "missing or invalid token"}
            result = devices.remove_device(device_id)
            if not result.get("ok"):
                if result.get("not_found"):
                    return 404, {"ok": False, "error": result.get("error", "not found")}
                return 400, {"ok": False, "error": result.get("error", "remove failed")}
            return 200, {"ok": True}

        return None
    except Exception as exc:  # noqa: BLE001 - route logic must never crash the server
        return 500, {"ok": False, "error": str(exc)}


class _DashboardHandler(BaseHTTPRequestHandler):
    """Serves the embedded page at / and JSON at /api/*; everything else 404."""

    def do_GET(self) -> None:  # noqa: N802 - required by BaseHTTPRequestHandler
        path = urlparse(self.path).path
        if path == "/":
            self._send(200, "text/html; charset=utf-8", INDEX_HTML.encode("utf-8"))
        elif path == "/api/status":
            try:
                body = json.dumps(build_payload(), ensure_ascii=False).encode("utf-8")
                self._send(200, "application/json; charset=utf-8", body)
            except Exception as exc:  # pragma: no cover - defensive
                self._send(500, "application/json; charset=utf-8",
                           json.dumps({"error": str(exc)}).encode("utf-8"))
        else:
            self._dispatch("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch("POST")

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch("DELETE")

    def _dispatch(self, method: str) -> None:
        raw_body = b""
        if method == "POST":
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except (TypeError, ValueError):
                length = 0
            if 0 < length <= 1_000_000:
                raw_body = self.rfile.read(length)
        result = route_api(method, self.path, raw_body)
        if result is None:
            self._send(404, "text/plain; charset=utf-8", b"404 Not Found")
            return
        code, payload = result
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self._send(code, "application/json; charset=utf-8", body)

    def _send(self, code: int, content_type: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: Any) -> None:
        """Quiet by default (the page auto-refreshes every 5s)."""
        return


def _lan_ip() -> str:
    """Best-effort local LAN IP (no packets actually sent)."""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("10.255.255.255", 1))  # unreachable by design -> picks route
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        return "127.0.0.1"


def run_dashboard(host: str = "127.0.0.1", port: int = 8787) -> None:
    """Serve the local dashboard until Ctrl+C. Local-only unless host overridden."""
    force_utf8_output()
    server = ThreadingHTTPServer((host, port), _DashboardHandler)
    if host in ("127.0.0.1", "localhost"):
        print(f"🛡️  CyberShield dashboard: http://127.0.0.1:{port}/")
        print("   Local only (127.0.0.1) — Ctrl+C to stop.")
    else:
        lan_ip = _lan_ip()
        print(f"🛡️  CyberShield dashboard: http://{lan_ip}:{port}/")
        print(f"   ⚠️  LAN mode — devices on your network can reach it (bind {host}).")
        print("   Ingest/add API needs the token; stop with Ctrl+C.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n🛑 Dashboard stopped.")
    finally:
        server.server_close()
