"""Local-only web dashboard: single-page HTML + JSON API on 127.0.0.1.

Defensive / authorized use only: it renders THIS device's own risk report,
alerts and protection status. No remote binding by default, no external
assets (fully offline), read-only — it never changes anything on the device.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict
from urllib.parse import urlparse

from cybershield.agent import installer, service
from cybershield.console import force_utf8_output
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

  setText("updated", "updated " + String(d.generated_at || "").replace("T", " ").slice(0, 19));
}

function refresh() {
  fetch("/api/status").then(function (r) { return r.json(); })
    .then(render)
    .catch(function (e) { setText("updated", "update failed: " + e); });
}
refresh();
setInterval(refresh, 5000);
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
    return payload


class _DashboardHandler(BaseHTTPRequestHandler):
    """Serves the embedded page at / and JSON at /api/status; everything else 404."""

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
            self._send(404, "text/plain; charset=utf-8", b"404 Not Found")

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


def run_dashboard(host: str = "127.0.0.1", port: int = 8787) -> None:
    """Serve the local dashboard until Ctrl+C. Local device only (no remote bind)."""
    force_utf8_output()
    server = ThreadingHTTPServer((host, port), _DashboardHandler)
    url = f"http://{host}:{port}/"
    print(f"🛡️  CyberShield dashboard: {url}")
    print("   Local only (127.0.0.1) — Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n🛑 Dashboard stopped.")
    finally:
        server.server_close()
