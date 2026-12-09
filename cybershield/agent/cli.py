from __future__ import annotations

import json
import platform
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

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


def handle(command: str) -> bool:
    raw = command.strip()
    if not raw:
        return True
    parts = raw.split()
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
        print("  dashboard [port]       - local web dashboard (default http://127.0.0.1:8787)")
        print("  (any other sentence)   - natural language question, e.g. 'abhi risk kya hai?'")
        print("  block <ip>             - block outbound IP via Windows Firewall (asks confirmation)")
        print("  unblock <ip>           - remove CyberShield block rule")
        print("  report                 - save JSON report to reports/")
        print("  config                 - create/show config.json")
        print("  install                - auto-start protection at login (hidden)")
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
        res = installer.install() if cmd == "install" else installer.uninstall()
        print(("✅ " if res.get("ok") else "❌ ") + str(res.get("message") or res.get("error")))
        for key in ("startup_entry", "launcher", "removed"):
            if res.get(key):
                print(f"   {key}: {res[key]}")
        if res.get("note"):
            print(f"   note: {res['note']}")
        return True
    if cmd == "protect":
        from cybershield.agent import installer
        st = installer.status()
        print(f"auto-start installed: {st['installed']}")
        print(f"  startup entry: {st['startup_entry']} (exists={st['entry_exists']})")
        print(f"  launcher:      exists={st['launcher_exists']}")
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
        if args:
            try:
                port = int(args[0])
            except ValueError:
                print("Usage: dashboard [port]")
                return True
        from cybershield.dashboard import run_dashboard
        run_dashboard(port=port)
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
            handle(" ".join(argv))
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
