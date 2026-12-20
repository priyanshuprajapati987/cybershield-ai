from __future__ import annotations

import json
import platform
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from cybershield.console import force_utf8_output
from cybershield.agent.brain import ask_jarvis
from cybershield.config import load_config, save_default_config
from cybershield.defense.firewall import block_ip, is_admin, unblock_ip

try:
    from cybershield.monitor.network_monitor import get_connections, get_listening_ports
    from cybershield.monitor.process_monitor import get_processes, get_top_network_processes
    from cybershield.monitor.watch import watch_connections
    from cybershield.scanner.local_scan import quick_local_scan
except ModuleNotFoundError as e:
    missing = getattr(e, "name", "dependency")
    raise SystemExit(
        f"Missing dependency: {missing}. Install requirements first: pip install -r requirements.txt"
    )

BANNER = r"""
  ____      _               ____  _     _      _     _      _    ___ 
 / ___|   _| |__   ___ _ __/ ___|| |__ (_) ___| | __| |    / \  |_ _|
| |  | | | | '_ \ / _ \ '__\___ \| '_ \| |/ _ \ |/ _` |   / _ \  | | 
| |__| |_| | |_) |  __/ |   ___) | | | | |  __/ | (_| |  / ___ \ | | 
 \____\__, |_.__/ \___|_|  |____/|_| |_|_|\___|_|\__,_| /_/   \_\___|
      |___/  Local-first Cyber Defense Agent (MVP)
"""


def _print_table(rows: list[dict[str, Any]], columns: list[str], max_rows: int = 20) -> None:
    if not rows:
        print("(no data)")
        return
    if isinstance(rows[0], dict) and "error" in rows[0]:
        print(f"⚠️  {rows[0]['error']}")
        return
    rows = rows[:max_rows]
    widths = {c: len(c) for c in columns}
    for r in rows:
        for c in columns:
            widths[c] = max(widths[c], len(str(r.get(c, ""))))
    header = "  ".join(c.ljust(widths[c]) for c in columns)
    sep = "  ".join("-" * widths[c] for c in columns)
    print(header)
    print(sep)
    for r in rows:
        print("  ".join(str(r.get(c, "")).ljust(widths[c]) for c in columns))


def cmd_status() -> Dict[str, Any]:
    cfg = load_config()
    return {
        "hostname": socket.gethostname(),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "is_admin": is_admin(),
        "time_utc": datetime.now(timezone.utc).isoformat(),
        "ollama_model": cfg.ollama_model,
        "auto_block": cfg.auto_block,
    }


def _context_snapshot(include_risk: bool = True) -> Dict[str, Any]:
    ctx: Dict[str, Any] = {
        "status": cmd_status(),
        "listening_ports": get_listening_ports(limit=30),
        "connections": get_connections(limit=30),
        "top_network_processes": get_top_network_processes(limit=10),
        "local_scan": quick_local_scan(),
    }
    if include_risk:
        try:
            from cybershield.agent.service import evaluate_snapshot, recent_alerts
            ctx["risk"] = evaluate_snapshot(
                {
                    "listening": ctx["listening_ports"],
                    "connections": ctx["connections"],
                    "top_net": ctx["top_network_processes"],
                }
            )
            ctx["recent_alerts"] = recent_alerts(5)
        except Exception:
            pass
    return ctx


def cmd_report() -> Path:
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "status": cmd_status(),
        "listening_ports": get_listening_ports(limit=50),
        "connections": get_connections(limit=50),
        "top_processes": get_processes(limit=15),
        "top_network_processes": get_top_network_processes(limit=10),
        "local_scan": quick_local_scan(),
    }
    reports_dir = Path(__file__).resolve().parents[2] / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)
    name = f"report-{datetime.now().strftime('%Y%m%d-%H%M%S')}.json"
    path = reports_dir / name
    path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    return path


def handle(command: str, parts: Optional[List[str]] = None) -> bool:
    """Run one CLI command. ``parts`` = pre-split argv (keeps quoted words
    like ``"My PC"`` intact); interactive mode splits ``command`` itself."""
    raw = command.strip()
    if not raw:
        return True
    if parts:
        parts = list(parts)
    else:
        import shlex
        try:
            # quotes preserve multi-word names: devices add "My PC" pc
            # (posix=False keeps Windows backslashes intact)
            parts = shlex.split(raw, posix=False)
            parts = [
                w[1:-1] if len(w) >= 2 and w[0] == w[-1] and w[0] in "\"'" else w
                for w in parts
            ]
        except ValueError:
            parts = raw.split()  # unbalanced quote -> best effort
    if not parts:
        return True
    cmd = parts[0].lower()
    args = parts[1:]

    if cmd in {"exit", "quit"}:
        print("👋 Bye. Stay safe.")
        return False
    if cmd == "help":
        print("Commands:")
        print("  status                 - system snapshot")
        print("  connections            - active network connections")
        print("  ports                  - listening ports")
        print("  processes              - top processes (CPU/mem)")
        print("  netproc                - processes with most network connections")
        print("  scan local             - quick local security checks")
        print("  risk                   - risk score + findings (0-100)")
        print("  verify                 - check signatures of network-active processes")
        print("  service [seconds]      - background monitor with alerts (Ctrl+C to stop)")
        print("  alerts [n]             - show last n alerts (default 10)")
        print("  watch [seconds]        - watch NEW connections in real time (Ctrl+C to stop)")
        print("  ask <question>         - ask Jarvis (uses local Ollama if available, else rules)")
        print("  brain                  - show Jarvis/Ollama brain status")
        print("  explain                - explain the latest alert in simple words")
        print("  actions                - one-click action suggestions for current findings")
        print("  stop <pid>             - stop a suspicious process (asks confirmation)")
        print("  quarantine <path>      - move a file into local quarantine (restorable)")
        print("  q-list / q-restore <id>- list / restore quarantined files")
        print("  dashboard [port] [--lan] - local web dashboard (default 127.0.0.1:8787; --lan = phone access)")
        print("  blocklist [update|check <host>] - local threat blocklist (update = user-initiated)")
        print("  autorun [entries]      - audit auto-start entries (read-only; entries = full list)")
        print("  fim [init]             - file integrity monitor (init = baseline; default = verify)")
        print("  eventlog [hours]       - audit Security log: failed logins/user changes (needs Admin)")
        print("  digest [hours] [open]  - HTML security digest report (alerts + risk + status cards)")
        print("  incident [hours] [open]- HTML incident report (alerts+eventlog+FIM+quarantine)")
        print("  policy [list|add|remove|check] - allow/deny rules (process/domain/ip)")
        print("  secrets [path]         - scan own files for hardcoded secrets (masked output)")
        print("  devices [add|remove|token]      - multi-device registry (Android ready)")
        print("  tray [port]            - system-tray icon (needs: pip install pystray Pillow)")
        print("  (any other sentence)   - natural language question, e.g. 'abhi risk kya hai?'")
        print("  block <ip>             - block outbound IP via Windows Firewall (asks confirmation)")
        print("  unblock <ip>           - remove CyberShield block rule")
        print("  report                 - save JSON report to reports/")
        print("  config                 - create/show config.json")
        print("  install [task]         - auto-start protection at login (hidden; task = Scheduled Task too)")
        print("  uninstall              - remove auto-start protection")
        print("  protect                - show protection/auto-start status")
        print("  help                   - show this help")
        print("  exit                   - quit")
        return True
    if cmd == "status":
        s = cmd_status()
        for k, v in s.items():
            print(f"{k}: {v}")
        if not s["is_admin"]:
            print("⚠️  Not running as Administrator. Scans work, but firewall block/unblock needs admin.")
        return True
    if cmd == "connections":
        rows = get_connections(limit=30)
        _print_table(rows, ["pid", "process", "laddr", "raddr", "status"])
        return True
    if cmd == "ports":
        rows = get_listening_ports(limit=40)
        _print_table(rows, ["proto", "address", "port", "pid", "process"])
        return True
    if cmd == "processes":
        rows = get_processes(limit=15)
        _print_table(rows, ["pid", "name", "cpu_percent", "mem_percent", "user"])
        return True
    if cmd == "netproc":
        rows = get_top_network_processes(limit=15)
        _print_table(rows, ["pid", "name", "connections", "remote_hosts"])
        return True
    if cmd == "scan" and (len(args) == 0 or args[0].lower() == "local"):
        result = quick_local_scan()
        print(f"Host: {result['hostname']} ({result['host']})")
        print(f"Platform: {result['platform']}")
        print("\nFindings:")
        for f in result["findings"]:
            icon = "⚠️" if f["level"] == "warning" else "✅"
            print(f"  {icon} {f['message']}")
        print("\nListening ports (sample):")
        ports = result.get("listening_ports", [])
        _print_table(ports if ports else [], ["port", "service", "process", "address"], max_rows=20)
        return True
    if cmd == "risk":
        from cybershield.agent.service import evaluate_snapshot, take_snapshot
        report = evaluate_snapshot(take_snapshot())
        sev_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "ok": "✅"}.get(
            report["severity"], "•"
        )
        print(f"{sev_icon} Risk score: {report['score']}/100  ({report['severity']})")
        if not report["findings"]:
            print("No findings.")
        for f in report["findings"]:
            print(f"  [{f['level'].upper():8}] {f['title']}")
            print(f"             {f['detail']}")
            if f.get("action"):
                print(f"             → {f['action']}")
        return True
    if cmd == "verify":
        from cybershield.analysis.process_check import check_pids
        from cybershield.monitor.process_monitor import get_top_network_processes
        print("Checking signatures of network-active processes...")
        top = get_top_network_processes(limit=15)
        pids = [int(p["pid"]) for p in top if isinstance(p, dict) and p.get("pid")][:15]
        names = {int(p["pid"]): p.get("name", "?") for p in top if isinstance(p, dict)}
        details = check_pids(pids)
        rows = [
            {
                "pid": pid,
                "name": names.get(pid, "?"),
                "signature": info.get("signature", "?"),
                "path": info.get("path", "-"),
            }
            for pid, info in details.items()
        ]
        _print_table(rows, ["pid", "name", "signature", "path"], max_rows=15)
        risky = [r for r in rows if r["signature"] in {"NotSigned", "NotTrusted", "HashMismatch", "UNKNOWN", "NOT_FOUND"}]
        print(f"\n{len(risky)} process(es) need a closer look." if risky else "\nAll checked processes are signed & valid.")
        return True
    if cmd == "alerts":
        from cybershield.agent.service import recent_alerts
        n = 10
        if args:
            try:
                n = max(1, int(args[0]))
            except ValueError:
                print("Usage: alerts [n]")
                return True
        rows = recent_alerts(n)
        if not rows:
            print("(no alerts yet — run `service` to start monitoring)")
            return True
        for a in rows:
            print(f"[{a.get('time', '')[:19]}] {str(a.get('level', '')).upper():8} {a.get('message', '')}")
            if a.get("suggest"):
                print(f"            → suggestion: {a['suggest']}")
        return True
    if cmd == "service":
        seconds = 0
        if args:
            try:
                seconds = max(3, int(args[0]))
            except ValueError:
                print("Usage: service [seconds]")
                return True
        from cybershield.agent.service import run_service
        run_service(interval=seconds or None)
        return True
    if cmd == "watch":
        seconds = 5
        if args:
            try:
                seconds = max(2, int(args[0]))
            except ValueError:
                print("Usage: watch [seconds]")
                return True
        watch_connections(interval=seconds)
        return True
    if cmd == "ask":
        question = raw[len(parts[0]):].strip()
        if not question:
            print("Usage: ask <question>")
            return True
        print("🤖 Thinking locally...")
        ctx = _context_snapshot()
        answer = ask_jarvis(question, ctx)
        print("\n" + answer + "\n")
        return True
    if cmd == "block":
        if not args:
            print("Usage: block <ip>")
            return True
        ip = args[0]
        confirm = input(f"Block outbound traffic to {ip}? (yes/no): ").strip().lower()
        if confirm not in {"y", "yes"}:
            print("Cancelled.")
            return True
        res = block_ip(ip)
        print(("✅ " if res.get("ok") else "❌ ") + str(res.get("message") or res.get("error")))
        return True
    if cmd == "unblock":
        if not args:
            print("Usage: unblock <ip>")
            return True
        ip = args[0]
        res = unblock_ip(ip)
        print(("✅ " if res.get("ok") else "❌ ") + str(res.get("message") or res.get("error")))
        return True
    if cmd == "report":
        path = cmd_report()
        print(f"✅ Report saved: {path}")
        return True
    if cmd == "config":
        path = save_default_config()
        print(f"✅ Config: {path}")
        print(json.dumps(load_config().__dict__, indent=2))
        return True
    if cmd in {"install", "uninstall"}:
        from cybershield.agent import installer
        if cmd == "install":
            use_task = bool(args) and args[0].lower() in {"task", "--task", "scheduled"}
            res = installer.install(task=use_task)
        else:
            res = installer.uninstall()
        print(("✅ " if res.get("ok") else "❌ ") + str(res.get("message") or res.get("error")))
        for key in ("startup_entry", "launcher", "task", "removed"):
            if res.get(key):
                print(f"   {key}: {res[key]}")
        if res.get("task_error"):
            print(f"   task_error: {res['task_error']}")
        if res.get("note"):
            print(f"   note: {res['note']}")
        return True
    if cmd == "protect":
        from cybershield.agent import installer
        st = installer.status()
        print(f"auto-start installed: {st['installed']}")
        print(f"  startup entry: {st['startup_entry']} (exists={st['entry_exists']})")
        print(f"  launcher:      exists={st['launcher_exists']}")
        print(f"  scheduled task: {st['task_name']} (installed={st['task_installed']})")
        print(f"  project root:  {st['project_root']}")
        return True
    if cmd == "brain":
        from cybershield.agent.brain import ollama_status
        st = ollama_status()
        print("Ollama:", "✅ available" if st["available"] else "❌ not detected (rule-based fallback active)")
        print(f"  url:    {st['url']}")
        print(f"  model:  {st.get('model') or '-'}")
        if st.get("models"):
            print(f"  models: {', '.join(st['models'][:8])}")
        if st.get("error"):
            print(f"  error:  {st['error']}")
        return True
    if cmd == "explain":
        from cybershield.agent.brain import explain_alert
        from cybershield.agent.service import recent_alerts
        alerts = recent_alerts(3)
        if not alerts:
            print("(no alerts yet — start `service` first)")
            return True
        a = alerts[-1]
        print(f"🔔 Alert: [{a.get('level', '?')}] {a.get('message', '')}")
        if a.get("suggest"):
            print(f"   suggestion: {a['suggest']}")
        print("\n🤖 Explaining locally...\n")
        print(explain_alert(a, _context_snapshot()) + "\n")
        return True
    if cmd in {"stop", "quarantine", "q-list", "q-restore", "actions"}:
        from cybershield.defense import quarantine as q
        if cmd == "stop":
            if not args:
                print("Usage: stop <pid>")
                return True
            name = "-"
            try:
                import psutil as _ps
                name = _ps.Process(int(args[0])).name()
            except Exception:
                pass
            confirm = input(f"Stop process {name} (pid {args[0]})? (yes/no): ").strip().lower()
            if confirm not in {"y", "yes"}:
                print("Cancelled.")
                return True
            res = q.stop_process(int(args[0]))
            print(("✅ " if res.get("ok") else "❌ ") + str(res.get("message") or res.get("error")))
            return True
        if cmd == "quarantine":
            if not args:
                print("Usage: quarantine <full-path-to-file>")
                return True
            path = " ".join(args)
            confirm = input(f"Quarantine this file? {path} (yes/no): ").strip().lower()
            if confirm not in {"y", "yes"}:
                print("Cancelled.")
                return True
            res = q.quarantine_file(path, reason="manual")
            print(("✅ " if res.get("ok") else "❌ ") + str(res.get("message") or res.get("error")))
            if res.get("id"):
                print(f"   id: {res['id']}  (restore with: q-restore {res['id']})")
            return True
        if cmd == "q-list":
            items = q.list_quarantine()
            if not items:
                print("(quarantine is empty)")
                return True
            rows = [
                {"id": i.get("id", "?")[:40], "time": str(i.get("time", ""))[:19],
                 "file": Path(str(i.get("original_path", "?"))).name, "size": i.get("size", 0)}
                for i in items[-20:]
            ]
            _print_table(rows, ["id", "time", "file", "size"], max_rows=20)
            return True
        if cmd == "q-restore":
            if not args:
                print("Usage: q-restore <id>   (see q-list)")
                return True
            res = q.restore(args[0])
            print(("✅ " if res.get("ok") else "❌ ") + str(res.get("message") or res.get("error")))
            return True
        if cmd == "actions":
            from cybershield.agent.service import evaluate_snapshot, take_snapshot
            report = evaluate_snapshot(take_snapshot())
            sugg = q.suggestions_from_findings(report.get("findings", []))
            if not sugg:
                print("✅ No findings — no actions needed.")
                return True
            print(f"One-click actions for {len(sugg)} finding(s):\n")
            for i, s in enumerate(sugg, 1):
                print(f"  {i}. {s['finding']}")
                print(f"     → {s['command']}   ({s['hint']})")
            return True
    if cmd == "dashboard":
        port = 8787
        lan = False
        for a in args:
            if a.lower() in {"--lan", "lan"}:
                lan = True
            else:
                try:
                    port = int(a)
                except ValueError:
                    print("Usage: dashboard [port] [--lan]")
                    return True
        from cybershield.dashboard import run_dashboard
        run_dashboard(host="0.0.0.0" if lan else "127.0.0.1", port=port)
        return True
    if cmd == "blocklist":
        from cybershield.threats import blocklist as bl
        sub = (args[0].lower() if args else "status")
        if sub == "update":
            print("⬇️  Updating blocklist from public threat feeds (user-initiated)...")
            res = bl.update_blocklist()
            if res.get("ok"):
                print(f"✅ Updated: {res.get('added', 0)} new, {res.get('total', 0)} total entries.")
            else:
                print(f"⚠️  Update incomplete: {res.get('error') or 'no source reachable'}")
            for s in res.get("sources_ok", []):
                print(f"   ✅ {s}")
            for f in res.get("sources_failed", []):
                print(f"   ❌ {f.get('source') or f.get('name')}: {f.get('error', '?')}")
            if not res.get("ok") and not res.get("sources_ok"):
                print("   (network chahiye — offline machine pe local cache hi kaam karega)")
            return True
        if sub == "check" and len(args) >= 2:
            target = args[1]
            res = bl.check_host(target)
            if res.get("blocked"):
                print(f"🔴 BLOCKED: {target} matches blocklist entry '{res.get('entry')}' (source: {res.get('source')})")
            else:
                print(f"✅ Clean: {target} is not in the local blocklist.")
            return True
        # default: status
        st = bl.status()
        print(f"blocklist entries: {st['entries']}")
        print(f"  path:         {st['path']}")
        print(f"  last updated: {st['last_updated'] or 'never'}")
        print("  sources:")
        for s in st["sources"]:
            mark = "✅" if s.get("enabled", True) else "⚪"
            print(f"    {mark} {s.get('name')} ({s.get('type')})")
        print("\nRefresh: `blocklist update`  |  Test: `blocklist check <ip|host>`")
        return True
    if cmd == "devices":
        from cybershield.dashboard import devices as dev
        sub = (args[0].lower() if args else "list")
        if sub == "add":
            if len(args) < 2:
                print("Usage: devices add <name> [pc|android|other] [note]")
                return True
            rest = args[1:]
            # name = words before an optional type token; note = words after it
            # (type token only at index >= 1, so a device literally named "pc" works)
            dev_type, type_idx = "pc", None
            for i in range(1, len(rest)):
                if rest[i].lower() in dev.DEVICE_TYPES:
                    dev_type, type_idx = rest[i].lower(), i
                    break
            if type_idx is None:
                name, note = " ".join(rest), ""
            else:
                name = " ".join(rest[:type_idx]).strip()
                note = " ".join(rest[type_idx + 1:]).strip()
            if not name:
                print("Usage: devices add <name> [pc|android|other] [note]")
                return True
            res = dev.add_device(name, type=dev_type, note=note)
            if res.get("ok"):
                d = res["device"]
                print(f"✅ Added device {d['name']} (id={d['id']}, type={d['type']})")
            else:
                print(f"❌ {res.get('error')}")
            return True
        if sub == "remove" and len(args) >= 2:
            res = dev.remove_device(args[1])
            print(("✅ " if res.get("ok") else "❌ ") + str(res.get("message") or res.get("error")))
            return True
        if sub == "token":
            tok = dev.get_token()
            print(f"🔑 Device API token (data/devices.token): {tok}")
            print("   POST /api/ingest  {token, device_id, status}  — Android client yahi use karega.")
            return True
        # default: list
        health = dev.device_health()
        sm = dev.summary()
        if not health:
            print("No devices registered yet. Add one: `devices add \"My PC\"`")
            return True
        print(f"Devices: {sm['total']} total — {sm['online']} online, {sm['offline']} offline\n")
        for d in health:
            mark = "🟢" if d.get("online") else "⚪"
            risk = (d.get("status") or {}).get("risk", "-")
            print(f"  {mark} {d.get('name')} [{d.get('type')}] id={d.get('id')} risk={risk} last_seen={d.get('last_seen') or 'never'}")
        print("\nCommands: devices add <name> | devices remove <id> | devices token")
        return True
    if cmd == "autorun":
        from cybershield.analysis import autorun as ar
        if args and args[0].lower() in {"entries", "list"}:
            res = ar.list_entries()
            if not res.get("ok"):
                print(f"❌ {res.get('error') or 'scan failed'}")
                return True
            _print_table(
                res.get("entries", []), ["name", "source", "command", "location"]
            )
            return True
        res = ar.audit()
        if not res.get("ok"):
            print(f"❌ {res.get('error') or 'scan failed'}")
            return True
        entries = res.get("entries", [])
        finds = res.get("findings", [])
        print(f"Auto-start entries scanned: {res.get('scanned', len(entries))}")
        if not entries:
            print("  (kuch nahi mila — registry/folder read ho sakti hai?)")
            return True
        # group by source for a compact view
        by_src: Dict[str, int] = {}
        for e in entries:
            by_src[e.get("source", "?")] = by_src.get(e.get("source", "?"), 0) + 1
        for src, n in sorted(by_src.items()):
            print(f"  {src}: {n}")
        if not finds:
            print("\n✅ No suspicious autorun entries found (read-only audit).")
            return True
        print(f"\n⚠️  {len(finds)} suspicious entr(y/ies):")
        for i, f in enumerate(finds, 1):
            icon = {"high": "🔴", "medium": "🟡", "low": "🔵"}.get(f.get("level"), "•")
            print(f"  {i}. {icon} [{f.get('level', '?').upper()} +{f.get('points', 0)}] {f.get('title')}")
            print(f"     {f.get('detail')}")
            print(f"     → {f.get('action')}")
        print("\n(read-only audit — kuch delete nahi hota. Full view: `autorun` entries list)")
        return True
    if cmd == "fim":
        from cybershield.defense import integrity as fim
        if args and args[0].lower() in {"init", "baseline"}:
            res = fim.create_baseline()
            if res.get("ok"):
                print(f"✅ Baseline created: {res['count']} files -> {res['path']}")
                print("   (legit edits ke baad dobara `fim init` se re-baseline karo)")
            else:
                print(f"❌ {res.get('error')}")
            return True
        res = fim.audit()
        if not res.get("ok"):
            print(f"❌ {res.get('error')}")
            if "baseline" in str(res.get("error", "")).lower():
                print("   Pehle baseline banao: `fim init`")
            return True
        if res.get("clean"):
            print(f"✅ Integrity OK — {res.get('scanned')} files match the baseline.")
            return True
        print(
            f"⚠️  Integrity mismatch: {res.get('changed_count')} changed, "
            f"{res.get('removed_count')} removed, {res.get('added_count')} added "
            f"(of {res.get('scanned')} scanned)\n"
        )
        for i, f in enumerate(res.get("findings", []), 1):
            icon = {"high": "🔴", "medium": "🟡", "low": "🔵"}.get(f.get("level"), "•")
            print(f"  {i}. {icon} [{f.get('level', '?').upper()} +{f.get('points', 0)}] {f.get('title')}")
            print(f"     {f.get('detail')}")
            print(f"     → {f.get('action')}")
        return True
    if cmd == "eventlog":
        from cybershield.analysis import eventlog as el
        hours = 24
        for a in args:
            try:
                hours = max(1, min(int(a), 24 * 30))
                break
            except ValueError:
                continue
        res = el.audit(hours=hours)
        if not res.get("ok"):
            print(f"❌ {res.get('error')}")
            return True
        counts = res.get("counts", {})
        entries = res.get("entries", [])
        finds = res.get("findings", [])
        print(f"Security events (last {hours}h): {len(entries)}")
        if counts:
            for eid, n in sorted(counts.items(), key=lambda kv: -kv[1]):
                label = {4625: "failed logons", 4720: "user created",
                         4732: "added to group", 1102: "audit log CLEARED"}.get(eid, "?")
                print(f"  Event {eid} ({label}): {n}")
        else:
            print("  (koi matching event nahi — Security log me 4625/4720/4732/1102 nahi mile)")
        if not finds:
            print("\n✅ No suspicious security events found (read-only audit).")
            return True
        print(f"\n⚠️  {len(finds)} finding(s):")
        for i, f in enumerate(finds, 1):
            icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}.get(f.get("level"), "•")
            print(f"  {i}. {icon} [{f.get('level', '?').upper()} +{f.get('points', 0)}] {f.get('title')}")
            print(f"     {f.get('detail')}")
            print(f"     → {f.get('action')}")
        return True
    if cmd == "digest":
        from cybershield.reporting import generate
        hours = 24
        for a in args:
            try:
                hours = max(1, min(int(a), 24 * 30))
                break
            except ValueError:
                continue
        # ek page ka poora overview — best-effort har status card
        extras: List[Dict[str, Any]] = []
        try:
            from cybershield.threats.blocklist import status as _bl
            st = _bl()
            extras.append({"title": "Threat blocklist", "rows": [
                {"label": "Entries", "value": str(st.get("entries", 0))},
                {"label": "Last updated", "value": st.get("last_updated") or "never"},
            ]})
        except Exception:
            pass
        try:
            from cybershield.analysis import autorun as _ar
            a_res = _ar.audit()
            extras.append({"title": "Autorun audit", "rows": [
                {"label": "Entries scanned", "value": str(a_res.get("scanned", 0))},
                {"label": "Suspicious", "value": str(len(a_res.get("findings", [])))},
            ]})
        except Exception:
            pass
        try:
            from cybershield.defense import integrity as _fim
            f_res = _fim.audit()
            extras.append({"title": "File integrity (FIM)", "rows": [
                {"label": "Status", "value": "clean" if f_res.get("clean") else (
                    f"{f_res.get('changed_count', 0)} changed / {f_res.get('removed_count', 0)} removed"
                    if f_res.get("ok") else str(f_res.get("error", "?")))},
                {"label": "Files watched", "value": str(f_res.get("scanned", 0))},
            ]})
        except Exception:
            pass
        try:
            from cybershield.agent import installer as _ins
            p_st = _ins.status()
            extras.append({"title": "Protection", "rows": [
                {"label": "Auto-start", "value": "installed" if p_st.get("installed") else "not installed"},
                {"label": "Scheduled task", "value": "yes" if p_st.get("task_installed") else "no"},
            ]})
        except Exception:
            pass
        try:
            from cybershield.dashboard import devices as _dev
            sm = _dev.summary()
            extras.append({"title": "Devices", "rows": [
                {"label": "Total", "value": str(sm.get("total", 0))},
                {"label": "Online", "value": str(sm.get("online", 0))},
            ]})
        except Exception:
            pass
        res = generate(hours=hours, extras=extras)
        if not res.get("ok"):
            print(f"❌ {res.get('error')}")
            return True
        print(f"📋 Digest ready: {res['path']}  ({res['bytes']} bytes, last {hours}h)")
        if any(a.lower() == "open" for a in args):
            import webbrowser
            webbrowser.open("file:///" + str(res["path"]).replace("\\", "/"))
            print("   Browser me khola ja raha hai...")
        else:
            print("   Open karne ke liye: `digest open` (ya file directly kholo)")
        return True
    if cmd == "incident":
        from cybershield.reporting import incident as inc
        hours = 24
        for a in args:
            try:
                hours = max(1, min(int(a), 24 * 30))
                break
            except ValueError:
                continue
        res = inc.generate(hours=hours)
        if not res.get("ok"):
            print(f"❌ {res.get('error')}")
            return True
        print(f"🧾 Incident report ready: {res['path']}  ({res['bytes']} bytes, last {hours}h)")
        print("   (alerts + risk + eventlog + FIM + quarantine + blocklist + policy — sab ek jagah)")
        if any(a.lower() == "open" for a in args):
            import webbrowser
            webbrowser.open("file:///" + str(res["path"]).replace("\\", "/"))
            print("   Browser me khola ja raha hai...")
        else:
            print("   Open karne ke liye: `incident open` (ya file directly kholo)")
        return True
    if cmd == "policy":
        from cybershield.defense import policy as pol
        sub = (args[0].lower() if args else "list")
        if sub in ("add", "remove") and len(args) >= 4:
            side, kind, value = args[1].lower(), args[2].lower(), args[3]
            res = (pol.add_rule if sub == "add" else pol.remove_rule)(side, kind, value)
            icon = "✅" if res.get("ok") else "❌"
            print(f"{icon} {res.get('message') or res.get('error')}")
            return True
        if sub == "check" and len(args) >= 2:
            target = args[1]
            # process ya host? dot/IP wala host hai, warna process
            import re as _re
            is_host = bool(_re.search(r"[.\d]", target))
            res = pol.check_host(target) if is_host else pol.check_process(target)
            verdict = res.get("verdict", "unknown")
            icon = {"deny": "🔴", "allow": "🟢"}.get(verdict, "⚪")
            print(f"{icon} {target} -> {verdict}"
                  + (f" (rule: {res.get('matched')})" if res.get("matched") else ""))
            return True
        if sub == "help" or (sub in ("add", "remove") and len(args) < 4):
            print("Usage:")
            print("  policy                          - list rules + status")
            print("  policy add deny ip 1.2.3.4      - add rule (allow|deny, processes|domains|ips)")
            print("  policy add allow domain example.com")
            print("  policy remove deny ip 1.2.3.4   - remove a rule")
            print("  policy check 1.2.3.4            - verdict for host/process (deny > allow)")
            return True
        st = pol.status()
        if not st.get("ok"):
            print(f"❌ {st.get('error')}")
            return True
        print(f"policy: {st['total']} rule(s)  ({st['path']})")
        for side in ("allow", "deny"):
            for kind in ("processes", "domains", "ips"):
                n = st[side][kind]
                if n:
                    print(f"  {side:5} {kind:10}: {n}")
        if st["total"] == 0:
            print("  (khali — `policy add deny ip <ip>` se shuru karo)")
        else:
            print("\nVerify: `policy check <host|process>`  |  Edit: `policy add/remove ...`")
        return True
    if cmd == "secrets":
        from cybershield.scanner import secrets as sec
        paths = [a for a in args if a.lower() != "open"] or None
        res = sec.scan(paths=paths)
        if not res.get("ok"):
            print(f"❌ {res.get('error')}")
            return True
        finds = res.get("findings", [])
        print(f"🔐 Secrets scan: {res['scanned']} file(s) scanned, "
              f"{res['files_flagged']} flagged, {len(finds)} finding(s)")
        if not finds:
            print("✅ No hardcoded secrets found (read-only scan, values never shown).")
            return True
        for i, f in enumerate(finds, 1):
            icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}.get(f.get("level"), "•")
            print(f"  {i}. {icon} [{f.get('level', '?').upper()} +{f.get('points', 0)}] {f.get('title')}")
            print(f"     {f.get('detail')}")
            print(f"     → {f.get('action')}")
        print("\n(Values masked hain — rotate the credential, then remove it from the file.)")
        return True
    if cmd == "tray":
        from cybershield.agent.tray import run_tray, tray_available
        if not tray_available():
            print("⚠️  Tray icon ke liye pystray + Pillow chahiye: pip install pystray Pillow")
            return True
        port = 8787
        for a in args:
            try:
                port = int(a)
                break
            except ValueError:
                continue
        print(f"🔘 Tray icon on (dashboard port {port}). Right-click for menu. Ctrl+C to stop.")
        run_tray(port=port)
        return True

    # Natural language: unknown input with spaces/'?' goes straight to Jarvis
    if load_config().natural_commands and (" " in raw or raw.endswith("?")):
        print("🤖 Jarvis...")
        ctx = _context_snapshot()
        print("\n" + ask_jarvis(raw, ctx) + "\n")
        return True

    print("❌ Unknown command. Type 'help'.")
    return True


def _force_utf8_output() -> None:
    """Windows consoles often default to cp1252 which cannot print emoji."""
    force_utf8_output()


def _redirect_service_output() -> None:
    """pythonw has no console: send service output to reports/service.log."""
    log = Path(__file__).resolve().parents[2] / "reports" / "service.log"
    try:
        log.parent.mkdir(parents=True, exist_ok=True)
        sys.stdout = log.open("a", encoding="utf-8", errors="replace")  # type: ignore[assignment]
        sys.stderr = sys.stdout
    except Exception:
        pass


def main() -> None:
    argv = sys.argv[1:]

    if "--service" in argv:
        if sys.stdout is None:
            _redirect_service_output()
        _force_utf8_output()
        save_default_config()
        from cybershield.agent.service import run_service
        run_service()
        return
    if "--install" in argv or "--uninstall" in argv:
        _force_utf8_output()
        from cybershield.agent import installer
        res = installer.install() if "--install" in argv else installer.uninstall()
        print(("✅ " if res.get("ok") else "❌ ") + str(res.get("message") or res.get("error")))
        return

    _force_utf8_output()
    save_default_config()

    # Run a single command from argv (scripting mode), e.g.
    #   python -m cybershield.agent.cli dashboard 8787
    if argv:
        try:
            handle(" ".join(argv), parts=argv)
        except (EOFError, KeyboardInterrupt):
            print()
        return

    print(BANNER)
    print("Type 'help' for commands. Defensive/local-device use only.\n")
    while True:
        try:
            cmd = input("cybershield> ")
        except (EOFError, KeyboardInterrupt):
            print("\n👋 Bye.")
            break
        if not handle(cmd):
            break


if __name__ == "__main__":
    main()
