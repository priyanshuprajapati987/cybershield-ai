from __future__ import annotations

import json
import urllib.request
from typing import Any, Dict, List

from cybershield.config import load_config


def _rule_based_answer(question: str, context: Dict[str, Any]) -> str:
    q = question.lower()
    lines: List[str] = []
    findings = ((context.get("local_scan") or {}).get("findings") or [])
    conns = context.get("connections") or []
    ports = context.get("listening_ports") or []

    if any(k in q for k in ["risk", "khatra", "danger", "safe", "secure"]):
        warn = [f["message"] for f in findings if f.get("level") == "warning"]
        if warn:
            lines.append("⚠️ Risk found:")
            lines.extend([f"- {w}" for w in warn])
        else:
            lines.append("✅ Quick scan me koi common high-risk port flag nahi hua.")
        lines.append(f"- Active connections (sample): {len([c for c in conns if isinstance(c, dict) and 'error' not in c])}")
        lines.append(f"- Listening ports (sample): {len([p for p in ports if isinstance(p, dict) and 'error' not in p])}")
        lines.append("Tip: Unknown remote IP dikhe to pehle identify karo, phir block karo.")
        return "\n".join(lines)

    if any(k in q for k in ["block", "kaise", "how"]):
        return (
            "🛡️ Block karne ka safe tareeka:\n"
            "- Pehle `connections` ya `netproc` se suspicious IP identify karo.\n"
            "- Confirm karo IP apka known service nahi hai.\n"
            "- Phir `block <ip>` chalao (Admin PowerShell chahiye).\n"
            "- Galti se block ho jaye to `unblock <ip>`."
        )

    if any(k in q for k in ["port", "listening"]):
        return (
            "🔎 Listening ports ka matlab: aapke device par kaunse services incoming connections accept kar rahe hain. "
            "Agar port zaroori nahi hai to service/service firewall restrict karo. Public exposure avoid karo (RDP/SMB especially)."
        )

    warn = [f["message"] for f in findings if f.get("level") == "warning"]
    return (
        "Main CyberShield local agent hoon. Main aapke device ka network/process status dekh sakta hoon, "
        "risk explain kar sakta hoon, aur suspicious IP block karne me help kar sakta hoon (admin + confirmation ke saath).\n"
        f"Current quick findings: {len(warn)} warning(s). `scan local` ya `report` try karo."
    )


def ask_jarvis(question: str, context: Dict[str, Any]) -> str:
    """Try local Ollama first; fallback to rule-based explanation. No cloud required."""
    cfg = load_config()
    prompt = (
        "You are CyberShield AI, a local-first defensive cybersecurity assistant. "
        "Only help with protecting the user's own devices. Never provide hacking/offensive instructions. "
        "Be concise and practical.\n\n"
        f"User question: {question}\n\n"
        f"Device context (JSON): {json.dumps(context, ensure_ascii=False)[:6000]}\n\n"
        "Answer clearly. If action is risky, recommend confirmation."
    )
    payload = {"model": cfg.ollama_model, "prompt": prompt, "stream": False}
    try:
        req = urllib.request.Request(
            cfg.ollama_url,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
        answer = (data.get("response") or "").strip()
        if answer:
            return answer + "\n\n(local LLM: Ollama)"
    except Exception:
        pass
    return _rule_based_answer(question, context) + "\n\n(rule-based fallback; Ollama not detected)"
