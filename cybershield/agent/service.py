"""Background protection agent: continuous monitoring + alerts.

Defensive / authorized use only: it watches THIS device and writes local alerts.
Auto-block stays OFF by default (config.auto_block); alerts suggest a command.
"""
from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from cybershield.analysis.history import record_reading
from cybershield.analysis.risk import score_snapshot
from cybershield.config import load_config
from cybershield.console import force_utf8_output
from cybershield.monitor.network_monitor import get_connections, get_listening_ports
from cybershield.monitor.process_monitor import get_top_network_processes

ALERTS_DIR = Path(__file__).resolve().parents[2] / "reports"
ALERTS_PATH = ALERTS_DIR / "alerts.jsonl"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _conn_key(c: Dict[str, Any]) -> tuple:
    return (c.get("pid"), c.get("process"), c.get("laddr"), c.get("raddr"), c.get("status"))


def record_alert(alert: Dict[str, Any]) -> None:
    ALERTS_DIR.mkdir(parents=True, exist_ok=True)
    with ALERTS_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(alert, ensure_ascii=False) + "\n")


def recent_alerts(limit: int = 20) -> List[Dict[str, Any]]:
    if not ALERTS_PATH.exists():
        return []
    items: List[Dict[str, Any]] = []
    with ALERTS_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except Exception:
                continue
    return items[-limit:]


def take_snapshot() -> Dict[str, Any]:
    listening = get_listening_ports(limit=100)
    conns = get_connections(limit=200)
    top_net = get_top_network_processes(limit=15)
    if listening and isinstance(listening[0], dict) and "error" in listening[0]:
        listening = []
    if conns and isinstance(conns[0], dict) and "error" in conns[0]:
        conns = []
    if top_net and isinstance(top_net[0], dict) and "error" in top_net[0]:
        top_net = []
    return {
        "listening": listening,
        "connections": conns,
        "top_net": top_net,
        "taken_at": _now(),
    }


def evaluate_snapshot(snap: Dict[str, Any], new_conns: Optional[List[Dict[str, Any]]] = None) -> Dict[str, Any]:
    cfg = load_config()
    extra: List[Dict[str, Any]] = []
    if cfg.check_signatures and snap.get("top_net"):
        try:
            from cybershield.analysis.process_check import findings_for
            extra = findings_for(snap["top_net"])
        except Exception:
            extra = []
    # Local threat blocklist: active + new connections ko blocklist se match karo
    # (read-only; cache khali ho to findings_for_connections turant [] return karta hai)
    try:
        from cybershield.threats.blocklist import findings_for_connections
        all_conns = list(snap.get("connections") or []) + list(new_conns or [])
        extra.extend(findings_for_connections(all_conns))
    except Exception:
        pass
    # Allow/deny policy engine: apne configured DENY rules se match karo
    # (data/policy.json khali/missing ho to koi finding nahi — best-effort)
    try:
        from cybershield.defense.policy import findings_for_connections as policy_findings
        all_conns = list(snap.get("connections") or []) + list(new_conns or [])
        extra.extend(policy_findings(all_conns))
    except Exception:
        pass
    report = score_snapshot(
        listening=snap["listening"],
        new_connections=new_conns or [],
        top_network_processes=snap["top_net"],
        allowlist=cfg.allowlist_ips,
        extra_findings=extra,
    )
    return report.to_dict()


def _emit(level: str, message: str, extra: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    alert = {
        "time": _now(),
        "level": level,
        "message": message,
    }
    if extra:
        alert.update(extra)
    record_alert(alert)
    # Tray "Pause alerts" → log stays complete, but no console/toast noise.
    try:
        from cybershield.agent.tray import is_paused
        if is_paused():
            return alert
    except Exception:
        pass
    icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "ℹ️"}.get(level, "•")
    print(f"{icon} [{level.upper()}] {message}")
    if level in {"high", "critical"} and load_config().toast_alerts:
        try:
            from cybershield.notify import toast
            toast(f"CyberShield: {level.upper()}", message)
        except Exception:
            pass
    return alert


def run_service(interval: Optional[int] = None, max_cycles: int = 0) -> None:
    """Run the background monitor. max_cycles=0 -> until Ctrl+C."""
    force_utf8_output()
    cfg = load_config()
    interval = max(3, int(interval or cfg.poll_seconds))
    print(f"🛡️  CyberShield service started (interval {interval}s). Ctrl+C to stop.")
    print("    Auto-block:", "ON" if cfg.auto_block else "OFF (alerts only, safe mode)")
    print(f"    Alerts file: {ALERTS_PATH}\n")

    snap = take_snapshot()
    risk = evaluate_snapshot(snap)
    print(f"Baseline risk: {risk['score']}/100 ({risk['severity']})")
    for f in risk["findings"][:5]:
        print(f"  - {f['level']}: {f['title']}")
    print()

    seen = {_conn_key(c) for c in snap["connections"]}
    last_score = risk["score"]
    last_severity = risk["severity"] if risk["score"] >= 45 else "ok"
    last_alert_ts = time.time()
    cycles = 0
    try:
        while True:
            time.sleep(interval)
            cycles += 1
            snap = take_snapshot()
            current = snap["connections"]
            new_items = []
            current_keys = set()
            for c in current:
                k = _conn_key(c)
                current_keys.add(k)
                if k not in seen:
                    new_items.append(c)
            seen = current_keys

            risk = evaluate_snapshot(snap, new_conns=new_items)
            score = risk["score"]
            try:
                record_reading({
                    "score": score,
                    "level": risk.get("severity"),
                    "alerts": len(risk.get("findings") or []),
                })
            except Exception:
                pass  # history must NEVER break the service

            # Alerts: only on meaningful changes to avoid noise
            safe_ports = {80, 443, 53, 853, 8080, 8443, 8888}
            for c in new_items:
                raddr = str(c.get("raddr") or "-")
                remote_ip = raddr.split(":")[0] if ":" in raddr else raddr
                if remote_ip in (cfg.allowlist_ips or []) or remote_ip in {"-", "*"}:
                    continue
                # Ignore routine web/DNS traffic (browsers, system DNS)
                try:
                    remote_port = int(raddr.rsplit(":", 1)[1])
                except (IndexError, ValueError):
                    remote_port = 0
                proc = c.get("process") or "-"
                if remote_port in safe_ports:
                    continue
                _emit(
                    "low",
                    f"New connection: {proc} (pid {c.get('pid')}) -> {raddr}",
                    {"pid": c.get("pid"), "process": proc, "remote": raddr,
                     "suggest": f"block {remote_ip}"},
                )

            # Risk alerts: only when severity worsens, or every 10 min (avoid toast spam)
            sev = risk["severity"]
            order = {"ok": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
            now_ts = time.time()
            worsened = order.get(sev, 0) > order.get(last_severity or "ok", 0)
            due = now_ts - last_alert_ts >= 600
            if score >= 45 and (worsened or due):
                top = risk["findings"][0] if risk["findings"] else {}
                _emit(
                    sev,
                    f"Risk score {score}/100 — {top.get('title', 'multiple findings')}",
                    {"score": score, "severity": sev},
                )
                last_severity, last_alert_ts = sev, now_ts
            elif score < 45:
                last_severity, last_alert_ts = "ok", 0.0
            last_score = score

            if max_cycles and cycles >= max_cycles:
                print("\n(service stopped after max cycles)")
                return
    except KeyboardInterrupt:
        print("\n🛑 CyberShield service stopped.")
