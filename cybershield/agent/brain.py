from __future__ import annotations

import json
import urllib.request
from typing import Any, Dict, List, Optional

from cybershield.config import load_config

KNOWN_COMMANDS = {
    "status", "connections", "ports", "processes", "netproc", "scan", "risk",
    "verify", "service", "alerts", "watch", "ask", "block", "unblock", "report",
    "config", "install", "uninstall", "protect", "help", "exit", "quit", "brain",
    "explain", "blocklist", "devices", "tray", "autorun", "fim", "eventlog", "digest",
}


def looks_like_command(text: str) -> bool:
    """True when the input starts with a known CLI command."""
    parts = text.strip().split()
    return bool(parts) and parts[0].lower() in KNOWN_COMMANDS


def ollama_status() -> Dict[str, Any]:
    """Check local Ollama: reachable? which models? which one will we use?"""
    cfg = load_config()
    base = cfg.ollama_url.rsplit("/api/", 1)[0]
    try:
        with urllib.request.urlopen(base + "/api/tags", timeout=2) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        models = [m.get("name") for m in data.get("models", []) if m.get("name")]
        wanted = cfg.ollama_model.split(":")[0]
        chosen = None
        for m in models:
            if m.split(":")[0] == wanted:
                chosen = m
                break
        if not chosen and models:
            chosen = models[0]
        return {"available": True, "url": base, "models": models, "model": chosen or cfg.ollama_model}
    except Exception as e:
        return {"available": False, "url": base, "models": [], "model": None, "error": str(e)}


def _context_block(context: Dict[str, Any]) -> str:
    """Compact, readable device context for the LLM (keeps prompts small)."""
    scan = context.get("local_scan") or {}
    risk = context.get("risk") or {}
    findings = risk.get("findings") or scan.get("findings") or []
    alerts = context.get("recent_alerts") or []
    lines = [
        f"Host: {context.get('status', {}).get('hostname', '?')} / {context.get('status', {}).get('platform', '?')}",
        f"Risk score: {risk.get('score', 'n/a')}/100 ({risk.get('severity', 'n/a')})",
        f"Admin: {context.get('status', {}).get('is_admin', False)}",
        "Top findings:",
    ]
    for f in findings[:8]:
        if isinstance(f, dict):
            lines.append(f"  - [{f.get('level', '?')}] {f.get('title', '')} :: {f.get('detail', '')}")
    if alerts:
        lines.append("Recent alerts:")
        for a in alerts[-5:]:
            lines.append(f"  - [{a.get('level', '?')}] {a.get('message', '')}")
    return "\n".join(lines)


def _rule_based_answer(question: str, context: Dict[str, Any]) -> str:
    q = question.lower()
    scan = context.get("local_scan") or {}
    findings = scan.get("findings") or []
    conns = context.get("connections") or []
    ports = context.get("listening_ports") or []
    risk = context.get("risk") or {}
    warn = [f["message"] for f in findings if f.get("level") == "warning"]

    if any(k in q for k in ["risk", "khatra", "danger", "safe", "secure", "risk kya"]):
        lines = []
        if risk:
            lines.append(f"📊 Risk score: {risk.get('score')}/100 ({risk.get('severity')})")
        if warn:
            lines.append("⚠️ Findings:")
            lines.extend([f"  - {w}" for w in warn])
        else:
            lines.append("✅ Quick scan me koi common high-risk port flag nahi hua.")
        lines.append(f"- Active connections (sample): {len([c for c in conns if isinstance(c, dict) and 'error' not in c])}")
        lines.append(f"- Listening ports (sample): {len([p for p in ports if isinstance(p, dict) and 'error' not in p])}")
        lines.append("Next: `risk` dekho, phir `verify` chalao.")
        return "\n".join(lines)

    if any(k in q for k in ["block", "kaise", "how"]):
        return (
            "🛡️ Block karne ka safe tareeka:\n"
            "- Pehle `connections` ya `netproc` se suspicious IP identify karo.\n"
            "- Confirm karo ki IP apka known service nahi hai.\n"
            "- Phir `block <ip>` chalao (Admin terminal chahiye).\n"
            "- Galti se block ho jaye to `unblock <ip>`."
        )

    if any(k in q for k in ["port", "listening"]):
        return (
            "🔎 Listening ports = aapke device par kaunse services incoming connections accept kar rahe hain. "
            "Zaroori na ho to service/firewall restrict karo. Public exposure avoid karo (RDP/SMB especially)."
        )

    if any(k in q for k in ["install", "auto start", "startup", "background"]):
        return (
            "⚙️ Auto-start protection:\n"
            "- `install` — har login par hidden service start (Startup folder).\n"
            "- `protect` — status check.\n"
            "- `uninstall` — hata do."
        )

    if any(k in q for k in ["alert", "notification"]):
        return (
            "🔔 Alerts dekhne ke liye: `alerts 10`.\n"
            "- `reports/alerts.jsonl` me sab save hote hain.\n"
            "- High/critical par Windows toast milta hai (throttled)."
        )

    return (
        "Main CyberShield local agent hoon. Main aapke device ka network/process status dekh sakta hoon, "
        "risk explain kar sakta hoon, aur suspicious IP block karne me help kar sakta hoon (admin + confirmation ke saath).\n"
        f"Commands: `risk`, `scan local`, `verify`, `connections`, `alerts`. "
        f"Abhi quick findings: {len(warn)} warning(s)."
    )


def ask_jarvis(question: str, context: Dict[str, Any]) -> str:
    """Try local Ollama first; fallback to rule-based explanation. No cloud required."""
    status = ollama_status()
    cfg = load_config()

    if status["available"] and status.get("model"):
        prompt = (
            "You are CyberShield AI, a local-first defensive cybersecurity assistant running on the "
            "user's own device. Rules: (1) only help protect devices the user owns, (2) never give "
            "hacking/offense instructions, (3) be concise, practical, (4) reply in the same language "
            "the user wrote (Hinglish allowed), (5) when suggesting actions, use the exact CLI "
            "commands in backticks.\n\n"
            f"Device context:\n{_context_block(context)}\n\n"
            f"User question: {question}\n\n"
            "Answer in a few lines. If action is risky, say confirm first."
        )
        payload = {"model": status["model"], "prompt": prompt, "stream": False}
        try:
            req = urllib.request.Request(
                cfg.ollama_url,
                data=json.dumps(payload).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            answer = (data.get("response") or "").strip()
            if answer:
                return answer + f"\n\n(local LLM: Ollama · {status['model']})"
        except Exception:
            pass
    return _rule_based_answer(question, context) + "\n\n(rule-based fallback; Ollama not detected)"


def explain_alert(alert: Dict[str, Any], context: Dict[str, Any]) -> str:
    """Explain one alert in simple words (Hinglish-friendly)."""
    msg = str(alert.get("message", ""))
    level = str(alert.get("level", "info"))
    question = (
        f"Explain this security alert in simple Hinglish, 3-4 lines: what it means, "
        f"how worried to be (level={level}), and the exact safe next step.\nAlert: {msg}"
    )
    if suggest := alert.get("suggest"):
        question += f"\nSuggested command: {suggest}"
    return ask_jarvis(question, context)
