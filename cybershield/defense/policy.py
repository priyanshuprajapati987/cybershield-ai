"""Allow/Deny policy engine — declarative connection rules (own device only).

`data/policy.json` (gitignored) me rules rehti hain:

    {"allow": {"processes": [...], "domains": [...], "ips": [...]},
     "deny":  {"processes": [...], "domains": [...], "ips": [...]}}

Verdict: **deny > allow > unknown** (deny hamesha jeet-ta hai — safety first).
Matching: IP exact + CIDR, domain exact + subdomain (parent match), process
case-insensitive exact.

Engine sirf rules padhta hai aur **findings** deta hai — auto-block OFF
rehta hai (config.auto_block); blocking aap confirmation se karte ho.
Public functions kabhi raise nahi karte (repo convention): hamesha
``{"ok": bool, ...}`` / list return hota hai.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_POLICY_PATH = PROJECT_ROOT / "data" / "policy.json"

_LOCK = threading.Lock()

SIDES = ("allow", "deny")
KINDS = ("processes", "domains", "ips")
_MAX_FINDINGS = 8
_MAX_RULES = 500  # per side/kind — safety cap


def _resolve(path: Optional[Path]) -> Path:
    return Path(path) if path is not None else DEFAULT_POLICY_PATH


# CLI-friendly singular aliases -> internal plural kind names
_KIND_ALIASES = {"ip": "ips", "domain": "domains", "process": "processes"}


def _kind_name(kind: str) -> Optional[str]:
    kind = str(kind or "").lower().strip()
    if kind in KINDS:
        return kind
    return _KIND_ALIASES.get(kind)


def _empty_policy() -> Dict[str, List[str]]:
    return {side: {kind: [] for kind in KINDS} for side in SIDES}


def _clean_list(value: Any) -> List[str]:
    """Sanitize one rule list: strings only, trimmed, deduped, capped."""
    if not isinstance(value, (list, tuple)):
        return []
    out: List[str] = []
    for item in value:
        if not isinstance(item, str):
            continue
        v = item.strip()
        if v and v not in out:
            out.append(v)
    return out[:_MAX_RULES]


def _normalize(raw: Any) -> Dict[str, List[str]]:
    """JSON object -> valid policy shape (har side/kind hamesha present)."""
    pol = _empty_policy()
    if not isinstance(raw, dict):
        return pol
    for side in SIDES:
        block = raw.get(side)
        if not isinstance(block, dict):
            continue
        for kind in KINDS:
            pol[side][kind] = _clean_list(block.get(kind))
    return pol


# --------------------------------------------------------------------------- #
# Load / save (atomic write, never raises out of public API)
# --------------------------------------------------------------------------- #
def load_policy(path: Optional[Path] = None) -> Dict[str, Any]:
    """Policy padho. Missing file -> default empty policy, ok=True.

    Corrupted JSON -> ``{"ok": False, "error"}`` (galat rules chalne se
    behtar hai error dikhe — service khali policy treat karti hai).
    """
    target = _resolve(path)
    try:
        if not target.exists():
            return {"ok": True, "policy": _empty_policy(), "path": str(target)}
        raw = json.loads(target.read_text(encoding="utf-8"))
        return {"ok": True, "policy": _normalize(raw), "path": str(target)}
    except json.JSONDecodeError:
        return {
            "ok": False,
            "error": f"corrupted policy file: {target} (fix ya delete karo)",
            "policy": _empty_policy(),
            "path": str(target),
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": str(exc) or exc.__class__.__name__,
            "policy": _empty_policy(),
            "path": str(target),
        }


def save_policy(policy: Any, path: Optional[Path] = None) -> Dict[str, Any]:
    """Policy atomically write karo (tmp + os.replace). Never raises."""
    target = _resolve(path)
    try:
        data = _normalize(policy)
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.parent / f".{target.name}.{os.getpid()}.tmp"
        try:
            with tmp.open("w", encoding="utf-8", newline="\n") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2, sort_keys=True)
                fh.write("\n")
            os.replace(tmp, target)
        except Exception:
            try:
                if tmp.exists():
                    tmp.unlink()
            except OSError:
                pass
            raise
        return {"ok": True, "path": str(target)}
    except Exception as exc:
        return {"ok": False, "error": str(exc) or exc.__class__.__name__}


def add_rule(
    side: str, kind: str, value: str, path: Optional[Path] = None
) -> Dict[str, Any]:
    """Ek rule add karo (``side``: allow|deny, ``kind``: processes|domains|ips)."""
    side = str(side or "").lower().strip()
    kind = _kind_name(kind)
    value = str(value or "").strip()
    if side not in SIDES:
        return {"ok": False, "error": f"side must be one of: {', '.join(SIDES)}"}
    if kind is None:
        return {"ok": False, "error": f"kind must be one of: {', '.join(KINDS)}"}
    if not value:
        return {"ok": False, "error": "value is required"}
    if kind == "ips":
        if not _valid_ip_rule(value):
            return {"ok": False, "error": f"not a valid IP/CIDR: {value}"}
    elif kind == "domains":
        if not re.fullmatch(r"[A-Za-z0-9.-]+", value) or "." not in value:
            return {"ok": False, "error": f"not a valid domain: {value}"}
    loaded = load_policy(path)
    if not loaded.get("ok"):
        return loaded  # corrupted file: pehle fix karne ko bolo
    policy = loaded["policy"]
    if value.lower() in [v.lower() for v in policy[side][kind]]:
        return {"ok": True, "message": f"already present: {side} {kind} '{value}'", "unchanged": True}
    policy[side][kind].append(value)
    saved = save_policy(policy, path)
    if not saved.get("ok"):
        return saved
    return {"ok": True, "message": f"added {side} {kind}: {value}", "path": saved.get("path")}


def remove_rule(
    side: str, kind: str, value: str, path: Optional[Path] = None
) -> Dict[str, Any]:
    """Ek rule hatao (case-insensitive match)."""
    side = str(side or "").lower().strip()
    kind = _kind_name(kind)
    value = str(value or "").strip()
    if side not in SIDES or kind is None:
        return {"ok": False, "error": "invalid side/kind"}
    loaded = load_policy(path)
    if not loaded.get("ok"):
        return loaded
    policy = loaded["policy"]
    before = len(policy[side][kind])
    policy[side][kind] = [v for v in policy[side][kind] if v.lower() != value.lower()]
    if len(policy[side][kind]) == before:
        return {"ok": False, "error": f"not found: {side} {kind} '{value}'"}
    saved = save_policy(policy, path)
    if not saved.get("ok"):
        return saved
    return {"ok": True, "message": f"removed {side} {kind}: {value}"}


# --------------------------------------------------------------------------- #
# Matching (pure helpers)
# --------------------------------------------------------------------------- #
def _valid_ip_rule(value: str) -> bool:
    try:
        if "/" in value:
            ipaddress.ip_network(value, strict=False)
        else:
            ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _match_ip(entries: List[str], value: str) -> Optional[str]:
    """Exact IP ya CIDR me value -> matched rule string, else None."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    for entry in entries:
        try:
            if "/" in entry:
                if ip in ipaddress.ip_network(entry, strict=False):
                    return entry
            elif ipaddress.ip_address(entry) == ip:
                return entry
        except ValueError:
            continue
    return None


def _match_domain(entries: List[str], value: str) -> Optional[str]:
    """Domain exact ya parent (subdomain) match -> rule string, else None.

    Entry ``example.com`` host ``sub.example.com`` ko match karta hai
    (parent-suffix match), par ``notexample.com`` ko NAHI.
    """
    v = str(value or "").strip().lower().rstrip(".")
    if not v:
        return None
    for entry in entries:
        e = entry.strip().lower().rstrip(".")
        if not e:
            continue
        if v == e or v.endswith("." + e):
            return entry
    return None


def _match_process(entries: List[str], value: str) -> Optional[str]:
    """Process name case-insensitive exact match -> rule string, else None."""
    v = str(value or "").strip().lower()
    if not v:
        return None
    for entry in entries:
        if entry.strip().lower() == v:
            return entry
    return None


def _verdict(policy: Dict[str, Any], side_hit: Optional[str]) -> Dict[str, Any]:
    if side_hit is None:
        return {"verdict": "unknown", "matched": None, "side": None}
    side, kind, entry = side_hit
    return {"verdict": side, "matched": entry, "side": side, "kind": kind}


def check_host(
    host: str, policy: Optional[Dict[str, Any]] = None, path: Optional[Path] = None
) -> Dict[str, Any]:
    """Host (IP ya domain) ka verdict: allow / deny / unknown. Never raises."""
    raw = str(host or "").strip()
    if policy is None:
        loaded = load_policy(path)
        policy = loaded.get("policy") or _empty_policy()
    deny_hit = allow_hit = None
    # IP ya CIDR? (domain me ":" nahi hota)
    is_ip = False
    try:
        if "/" in raw:
            ipaddress.ip_network(raw, strict=False)
            is_ip = True
        else:
            ipaddress.ip_address(raw)
            is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        m = _match_ip(policy["deny"]["ips"], raw)
        if m:
            deny_hit = ("deny", "ips", m)
        m = _match_ip(policy["allow"]["ips"], raw)
        if m:
            allow_hit = ("allow", "ips", m)
    else:
        m = _match_domain(policy["deny"]["domains"], raw)
        if m:
            deny_hit = ("deny", "domains", m)
        m = _match_domain(policy["allow"]["domains"], raw)
        if m:
            allow_hit = ("allow", "domains", m)
    # deny > allow (safety first)
    hit = deny_hit or allow_hit
    res = _verdict(policy, hit)
    res["value"] = raw
    res["category"] = "ip" if is_ip else "domain"
    return res


def check_process(
    name: str, policy: Optional[Dict[str, Any]] = None, path: Optional[Path] = None
) -> Dict[str, Any]:
    """Process name ka verdict: allow / deny / unknown. Never raises."""
    raw = str(name or "").strip()
    if policy is None:
        loaded = load_policy(path)
        policy = loaded.get("policy") or _empty_policy()
    hit = None
    m = _match_process(policy["deny"]["processes"], raw)
    if m:
        hit = ("deny", "processes", m)
    else:
        m = _match_process(policy["allow"]["processes"], raw)
        if m:
            hit = ("allow", "processes", m)
    res = _verdict(policy, hit)
    res["value"] = raw
    res["category"] = "process"
    return res


def check_connection(
    conn: Any, policy: Optional[Dict[str, Any]] = None, path: Optional[Path] = None
) -> Dict[str, Any]:
    """Connection dict (process + raddr) ka combined verdict. Never raises."""
    out: Dict[str, Any] = {"verdict": "unknown", "matched": None, "side": None}
    try:
        if not isinstance(conn, dict):
            return out
        if policy is None:
            loaded = load_policy(path)
            policy = loaded.get("policy") or _empty_policy()
        proc = str(conn.get("process") or "")
        raddr = str(conn.get("raddr") or conn.get("remote") or "")
        # "1.2.3.4:443" / "[::1]:443" / "2001:db8::1:443" sab se host nikalo
        host = raddr.strip()
        if host.startswith("["):  # [::1]:443
            host = host[1:].split("]", 1)[0]
        elif host.count(":") == 1:  # 1.2.3.4:443 ya v4-mapped
            host = host.split(":", 1)[0]
        elif host.count(":") > 1:
            # bare IPv6 (port alag nahi) — last hisaag port ho sakta hai,
            # par policy sirf IP match karti hai: pura hi rehne do
            pass
        host = host.strip()
        p_res = check_process(proc, policy=policy) if proc else None
        h_res = check_host(host, policy=policy) if host else None
        # deny wins; phir allow; warna unknown
        for res in (p_res, h_res):
            if res and res.get("verdict") == "deny":
                out = dict(res)
                out["process"] = proc
                out["host"] = host
                return out
        for res in (p_res, h_res):
            if res and res.get("verdict") == "allow":
                out = dict(res)
                out["process"] = proc
                out["host"] = host
                return out
        out["process"] = proc
        out["host"] = host
        return out
    except Exception:
        return out


# --------------------------------------------------------------------------- #
# Findings (same shape as analysis/risk.py) — service integration
# --------------------------------------------------------------------------- #
def findings_for_connections(
    connections: Any, policy: Optional[Dict[str, Any]] = None, path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """Deny-matched connections -> high/20 findings (max 8, deduped). Never raises."""
    findings: List[Dict[str, Any]] = []
    try:
        if not connections:
            return findings
        if policy is None:
            loaded = load_policy(path)
            if not loaded.get("ok"):
                return findings  # corrupted policy -> koi false finding nahi
            policy = loaded.get("policy") or _empty_policy()
        # khali policy -> kuch match hi nahi hoga (fast exit)
        if not any(policy[side][kind] for side in SIDES for kind in KINDS):
            return findings
        seen: Set[str] = set()
        for conn in connections:
            if not isinstance(conn, dict):
                continue
            res = check_connection(conn, policy=policy)
            if res.get("verdict") != "deny":
                continue
            key = str(res.get("matched") or "").lower()
            if not key or key in seen:
                continue
            seen.add(key)
            kind = res.get("kind") or "host"
            matched = str(res.get("matched") or "")
            proc = str(conn.get("process") or "unknown")
            pid = conn.get("pid")
            raddr = str(conn.get("raddr") or res.get("host") or "")
            findings.append(
                {
                    "level": "high",
                    "points": 20,
                    "title": f"Policy deny match: {matched} ({kind.rstrip('s')})",
                    "detail": (
                        f"Connection {proc} (pid {pid}) -> {raddr} matches your "
                        f"policy DENY rule '{matched}' ({kind}). This is your own "
                        f"configured rule — verify whether it should be active."
                    ),
                    "action": (
                        f"Expected? Remove with `policy remove deny {kind.rstrip('s')} "
                        f"{matched}`. Unexpected? Keep it blocked: `block "
                        f"{res.get('host') or matched}` (own device, confirmation se)."
                    ),
                }
            )
            if len(findings) >= _MAX_FINDINGS:
                break
        return findings
    except Exception:
        return []


# --------------------------------------------------------------------------- #
# Status (CLI)
# --------------------------------------------------------------------------- #
def status(path: Optional[Path] = None) -> Dict[str, Any]:
    """Rule counts + file path. Never raises."""
    loaded = load_policy(path)
    policy = loaded.get("policy") or _empty_policy()
    counts = {
        side: {kind: len(policy[side][kind]) for kind in KINDS} for side in SIDES
    }
    total = sum(counts[s][k] for s in SIDES for k in KINDS)
    out: Dict[str, Any] = {
        "ok": bool(loaded.get("ok")),
        "path": loaded.get("path") or str(_resolve(path)),
        "allow": counts["allow"],
        "deny": counts["deny"],
        "total": total,
    }
    if not loaded.get("ok"):
        out["error"] = loaded.get("error", "load failed")
    return out
