"""Windows Security event-log auditor — apne hi device ka read-only audit.

Ye module sirf DEKHTA hai (defensive, authorized use only): `wevtutil.exe`
se Security log ke 4 security-relevant event types padhta hai aur unhe
risk findings me badalta hai (shape analysis/risk.py / autorun.py jaisa):

* 4625 = failed logon, 4720 = local user account created,
  4732 = member added to a local group, 1102 = audit log cleared.

* Kuch bhi MODIFY/delete NAHI hota — sirf `wevtutil qe` (query) chalta hai.
* Security log aam taur par Admin chahiye — access-denied gracefully handle
  hota hai (Hinglish error message ke saath), koi exception bahar nahi aata.
* wevtutil missing ho (non-Windows / stripped image) to bhi module chalta
  hai: ok=True + khali entries.
* Sab kuch stdlib hai (subprocess + xml.etree), no third-party deps.

Public API: DEFAULT_EVENT_IDS, query(), findings(), audit().
"""
from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

# Sirf ye 4 defensive event types padhe jaate hain.
DEFAULT_EVENT_IDS = (4625, 4720, 4732, 1102)

# event_id -> level_hint (query() ke har entry par).
_LEVEL_HINTS: Dict[int, str] = {
    1102: "critical",
    4720: "high",
    4732: "high",
    4625: "medium",
}
_DEFAULT_LEVEL_HINT = "low"

_MAX_FINDINGS = 8
_DEFAULT_LIMIT = 50
_MAX_LIMIT = 200
_MAX_HOURS = 24 * 365
_TIMEOUT_SECONDS = 20
_MSG_MAX = 300

_ACCESS_DENIED_ERROR = (
    "Security log padhne ke liye Admin terminal chahiye (access denied)"
)

_XML_DECL_RE = re.compile(r"<\?xml[\s\S]*?\?>", re.IGNORECASE)
_EVENT_BLOCK_RE = re.compile(r"<Event\b[\s\S]*?</Event\s*>", re.IGNORECASE)
_ISO_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d+))?\s*(Z|[+-]\d{2}:?\d{2})?$"
)


# --------------------------------------------------------------------------- #
# Small internal helpers
# --------------------------------------------------------------------------- #
def _local(tag: Any) -> str:
    """XML namespace hatao: '{uri}Event' -> 'Event'."""
    return str(tag or "").split("}")[-1]


def _attr(el: ET.Element, name: str) -> str:
    """Element ka (namespace-free) attribute value nikalo — "" agar missing."""
    for key, value in el.attrib.items():
        if _local(key) == name:
            return str(value or "").strip()
    return ""


def _to_text(raw: Any) -> str:
    """Subprocess output ko text me badalo (bytes/str/None, kabhi raise nahi)."""
    if raw is None:
        return ""
    if isinstance(raw, bytes):
        if raw.startswith((b"\xff\xfe", b"\xfe\xff")):  # UTF-16 BOM
            try:
                return raw.decode("utf-16")
            except (UnicodeDecodeError, LookupError):
                pass
        elif b"\x00" in raw[:400]:  # BOM-less UTF-16 (kuch locales)
            try:
                return raw.decode("utf-16-le")
            except (UnicodeDecodeError, LookupError):
                pass
        return raw.decode("utf-8", errors="replace")
    return str(raw)


def _clamp(value: Any, lo: int, hi: int, default: int) -> int:
    """Int ko [lo, hi] me clamp karo (garbage par default)."""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return default
    return max(lo, min(hi, v))


def _short_error(text: Any, limit: int = 200) -> str:
    """Pehli non-empty line, capped — chhota human-readable error."""
    for line in _to_text(text).splitlines():
        line = line.strip()
        if line:
            return line[:limit]
    return ""


def _iso_utc(raw: Any) -> str:
    """wevtutil SystemTime ('...Z', 7-digit fraction) -> ISO-8601 UTC.

    Parse na ho to raw string hi lautao (kabhi raise nahi).
    """
    s = str(raw or "").strip()
    if not s:
        return ""
    m = _ISO_RE.match(s)
    if not m:
        return s
    base, frac, tz = m.group(1), m.group(2) or "", m.group(3)
    try:
        dt = datetime.strptime(base, "%Y-%m-%dT%H:%M:%S")
        micro = int((frac + "000000")[:6]) if frac else 0
        dt = dt.replace(microsecond=micro)
        if not tz or tz == "Z":
            dt = dt.replace(tzinfo=timezone.utc)
        else:
            sign = 1 if tz[0] == "+" else -1
            digits = tz[1:].replace(":", "")
            offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:4]))
            dt = dt.replace(tzinfo=timezone(sign * offset))
        return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    except Exception:
        return s


def _message(event_id: int, pairs: List[Tuple[str, str]]) -> str:
    """EventData pairs se short message banao (<= 300 chars).

    4625 ke liye TargetUserName + IpAddress hamesha pehle (cap ke baad bhi
    dikhenge), phir baaki pairs 'Name=Value' ke roop me.
    """
    parts: List[str] = []
    used: set = set()
    if event_id == 4625:
        for want in ("TargetUserName", "IpAddress"):
            for key, value in pairs:
                if key and key.lower() == want.lower() and value:
                    parts.append(f"{key}={value}")
                    used.add(key.lower())
                    break
    for key, value in pairs:
        if not value:
            continue
        if key:
            if key.lower() in used:
                continue
            used.add(key.lower())
            parts.append(f"{key}={value}")
        else:
            parts.append(value)  # bina naam ke Data element
    return " | ".join(parts)[:_MSG_MAX]


def _event_entry(event_el: ET.Element) -> Optional[Dict[str, Any]]:
    """Ek <Event> element se entry nikalo (None agar EventID hi nahi)."""
    event_id: Optional[int] = None
    system_time = ""
    record = ""
    pairs: List[Tuple[str, str]] = []
    for el in event_el.iter():
        tag = _local(el.tag)
        if tag == "EventID" and event_id is None:
            try:
                event_id = int(str(el.text or "").strip())
            except (TypeError, ValueError):
                event_id = None
        elif tag == "TimeCreated" and not system_time:
            system_time = _attr(el, "SystemTime")
        elif tag in ("EventRecordID", "RecordNumber") and not record:
            record = str(el.text or "").strip()
        elif tag == "Data":
            pairs.append((_attr(el, "Name"), str(el.text or "").strip()))
    if event_id is None:
        return None
    return {
        "event_id": event_id,
        "time": _iso_utc(system_time),
        "record": record,
        "message": _message(event_id, pairs),
        "level_hint": _LEVEL_HINTS.get(event_id, _DEFAULT_LEVEL_HINT),
    }


def _parse_events(xml_text: str) -> List[Dict[str, Any]]:
    """wevtutil XML stream -> entries (kabhi raise nahi; kharab part skip).

    wevtutil kai alag-alag <Event> documents ek ke baad ek likhta hai —
    hum sabko ek synthetic root me wrap karke parse karte hain; agar parse
    fail ho (malformed XML) to per-event blocks me fallback karte hain.
    """
    if not xml_text or not str(xml_text).strip():
        return []
    text = str(xml_text).lstrip("\ufeff").strip()
    idx = text.find("<")
    if idx < 0:
        return []
    text = _XML_DECL_RE.sub("", text[idx:])
    parsed: List[ET.Element] = []
    try:
        root = ET.fromstring(f"<cybershield_events>{text}</cybershield_events>")
        parsed = [el for el in root.iter() if _local(el.tag) == "Event"]
    except ET.ParseError:
        for block in _EVENT_BLOCK_RE.findall(text):
            try:
                el = ET.fromstring(block)
            except ET.ParseError:
                continue  # ek kharab event dusri ko nahi todti
            if _local(el.tag) == "Event":
                parsed.append(el)
    entries: List[Dict[str, Any]] = []
    for el in parsed:
        try:
            entry = _event_entry(el)
        except Exception:
            continue
        if entry:
            entries.append(entry)
    return entries


def _normalize_ids(event_ids: Any) -> List[int]:
    """event_ids ko clean int list me badalo (deduped, order preserved)."""
    if event_ids is None:
        seq: List[Any] = list(DEFAULT_EVENT_IDS)
    elif isinstance(event_ids, (int, str)):
        seq = [event_ids]
    else:
        try:
            seq = list(event_ids)
        except TypeError:
            return []
    out: List[int] = []
    for value in seq:
        try:
            i = int(value)
        except (TypeError, ValueError):
            continue
        if i > 0 and i not in out:
            out.append(i)
    return out


def _build_cmd(event_ids: Sequence[int], limit: int, hours: int) -> List[str]:
    """wevtutil query command (read-only `qe`)."""
    id_or = " or ".join(f"EventID={i}" for i in event_ids)
    window_ms = int(hours) * 3600 * 1000
    xpath = f"*[System[({id_or}) and TimeCreated[timediff(@SystemTime)<={window_ms}]]]"
    return [
        "wevtutil.exe",
        "qe",
        "Security",
        f"/q:{xpath}",
        f"/c:{limit}",
        "/f:xml",
        "/rd:true",
    ]


def _run_wevtutil(cmd: List[str]) -> Dict[str, Any]:
    """subprocess.run ka chhota wrapper — tests ise mock karte hain.

    Returns {"returncode": int, "stdout": str, "stderr": str}.
    FileNotFoundError / TimeoutExpired yahan se propagate hote hain
    (query() unhe gracefully handle karta hai).
    """
    proc = subprocess.run(cmd, capture_output=True, timeout=_TIMEOUT_SECONDS)
    return {
        "returncode": int(getattr(proc, "returncode", 1) or 0),
        "stdout": _to_text(getattr(proc, "stdout", "")),
        "stderr": _to_text(getattr(proc, "stderr", "")),
    }


def _finding(level: str, points: int, title: str, detail: str, action: str) -> Dict[str, Any]:
    """Repo-standard finding shape (risk.py / autorun.py jaisa)."""
    return {
        "level": level,
        "points": points,
        "title": title,
        "detail": detail,
        "action": action,
    }


def _field(message: str, name: str) -> str:
    """'Name=Value | ...' message se ek field ki value nikalo ("" agar nahi)."""
    want = name.lower()
    for chunk in str(message or "").split(" | "):
        key, sep, val = chunk.partition("=")
        if sep and key.strip().lower() == want:
            return val.strip()
    return ""


def _recent_targets(events: List[Dict[str, Any]], max_items: int = 5) -> Tuple[List[str], List[str]]:
    """4625 entries se recent usernames/IPs (order-preserving dedupe)."""
    users: List[str] = []
    ips: List[str] = []
    for e in events:
        msg = str(e.get("message") or "")
        user = _field(msg, "TargetUserName")
        ip = _field(msg, "IpAddress")
        if user and user not in {"-", "*"} and user not in users:
            users.append(user)
        if ip and ip not in {"-", "*", "::1"} and ip not in ips:
            ips.append(ip)
    return users[:max_items], ips[:max_items]


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def query(
    event_ids: Sequence[int] = DEFAULT_EVENT_IDS, limit: int = 50, hours: int = 24
) -> Dict[str, Any]:
    """Security log se recent events padho (read-only, kabhi raise nahi karta).

    Returns {"ok": True, "entries": [...], "count": n} jahan entry =
    {"event_id", "time" (ISO-8601 UTC), "record", "message", "level_hint"}.

    * Access denied (exit 5 / "denied") -> ok=False + Hinglish admin error.
    * wevtutil missing ya zero events -> ok=True + khali entries.
    * Baaki failures -> ok=False + short error.
    """
    try:
        ids = _normalize_ids(event_ids)
        if not ids:
            return {"ok": True, "entries": [], "count": 0}
        lim = _clamp(limit, 1, _MAX_LIMIT, _DEFAULT_LIMIT)
        hrs = _clamp(hours, 1, _MAX_HOURS, 24)
        cmd = _build_cmd(ids, lim, hrs)
        try:
            res = _run_wevtutil(cmd)
        except FileNotFoundError:
            # wevtutil hi nahi installed -> khali result, audit chalta rahe.
            return {"ok": True, "entries": [], "count": 0}
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "error": f"wevtutil {_TIMEOUT_SECONDS}s me complete nahi hua (timeout)",
            }
        if not isinstance(res, dict):
            res = {}
        stdout = _to_text(res.get("stdout"))
        stderr = _to_text(res.get("stderr"))
        try:
            rc = int(res.get("returncode") or 0)
        except (TypeError, ValueError):
            rc = 1
        if rc != 0:
            combined = f"{stdout}\n{stderr}"
            if rc == 5 or "denied" in combined.lower():
                return {"ok": False, "error": _ACCESS_DENIED_ERROR}
            return {
                "ok": False,
                "error": _short_error(stderr)
                or _short_error(stdout)
                or f"wevtutil failed (exit {rc})",
            }
        entries = _parse_events(stdout)  # malformed XML -> graceful empty
        return {"ok": True, "entries": entries, "count": len(entries)}
    except Exception as ex:  # last-resort guard — public API kabhi raise nahi
        return {"ok": False, "error": _short_error(str(ex)) or "eventlog query failed"}


def findings(entries: List[Dict[str, Any]], hours: int = 24) -> List[Dict[str, Any]]:
    """Event entries ko defensive heuristics se flag karo.

    Max 8 findings, strongest first, identical titles deduped (count title
    me hi jata hai — ek finding per event nahi). Kabhi raise nahi karta.
    """
    try:
        items = [e for e in (entries or []) if isinstance(e, dict)]
        by_id: Dict[int, List[Dict[str, Any]]] = {}
        for e in items:
            try:
                eid = int(e.get("event_id"))
            except (TypeError, ValueError):
                continue
            by_id.setdefault(eid, []).append(e)
        hrs = _clamp(hours, 1, _MAX_HOURS, 24)
        candidates: List[Dict[str, Any]] = []

        # --- 4625: failed logons (count-based) ----------------------------- #
        failed = by_id.get(4625, [])
        n_failed = len(failed)
        if n_failed >= 10:
            users, ips = _recent_targets(failed)
            detail = f"{n_failed} failed logon events (4625) in the last {hrs}h."
            if users:
                detail += " Recent users: " + ", ".join(users) + "."
            if ips:
                detail += " Recent IPs: " + ", ".join(ips) + "."
            if not users and not ips:
                detail += " Username/IP details messages me capture nahi hua."
            candidates.append(
                _finding(
                    "medium",
                    15,
                    f"Brute-force pattern: {n_failed} failed logons in {hrs}h",
                    detail,
                    "Verify the source IP/user, enable Account Lockout policy, "
                    "aur `risk`/`connections` se us IP ko check karo.",
                )
            )
        elif n_failed >= 1:
            users, ips = _recent_targets(failed)
            detail = f"{n_failed} failed logon event(s) (4625) in the last {hrs}h."
            if users:
                detail += " Users: " + ", ".join(users) + "."
            if ips:
                detail += " IPs: " + ", ".join(ips) + "."
            candidates.append(
                _finding(
                    "low",
                    5,
                    f"{n_failed} failed logon(s) in {hrs}h",
                    detail,
                    "Verify ye aapke apne tests the; unknown usernames ko investigate karo.",
                )
            )

        # --- 4720: new local user account (per distinct name) ------------- #
        created = by_id.get(4720, [])
        if created:
            counts: Dict[str, int] = {}
            first: Dict[str, Dict[str, Any]] = {}
            for e in created:
                name = _field(str(e.get("message") or ""), "TargetUserName") or "unknown"
                counts[name] = counts.get(name, 0) + 1
                first.setdefault(name, e)
            for name, cnt in counts.items():
                e = first[name]
                when = str(e.get("time") or "unknown time")
                rec = str(e.get("record") or "")
                extra = f" ({cnt} events)" if cnt > 1 else ""
                candidates.append(
                    _finding(
                        "high",
                        25,
                        f"New local user account created: {name}",
                        f"Security event 4720 ne account '{name}' banaya — {when}"
                        + (f", record {rec}" if rec else "")
                        + f".{extra}",
                        "Verify ki aapne ye account banaya tha; unknown account = "
                        "investigate karo aur disable karne par bhi vichar karo.",
                    )
                )

        # --- 4732: member added to privileged local group (single) -------- #
        group_adds = by_id.get(4732, [])
        if group_adds:
            e = group_adds[0]
            msg = str(e.get("message") or "")
            member = _field(msg, "MemberName") or "unknown member"
            group = _field(msg, "GroupName") or "local group"
            when = str(e.get("time") or "unknown time")
            rec = str(e.get("record") or "")
            extra = f" ({len(group_adds)} events)" if len(group_adds) > 1 else ""
            candidates.append(
                _finding(
                    "high",
                    25,
                    "Account added to a privileged local group",
                    f"Security event 4732: '{member}' added to group '{group}' — {when}"
                    + (f", record {rec}" if rec else "")
                    + f".{extra}",
                    "Confirm ki member expected hai; unexpected admin add = serious — "
                    "turant verify karo.",
                )
            )

        # --- 1102: audit log cleared (single, strongest) ------------------- #
        clears = by_id.get(1102, [])
        if clears:
            e = clears[0]
            when = str(e.get("time") or "unknown time")
            rec = str(e.get("record") or "")
            extra = f" ({len(clears)} events)" if len(clears) > 1 else ""
            candidates.append(
                _finding(
                    "critical",
                    30,
                    "Security audit log was CLEARED",
                    f"Security event 1102: audit log clear hua — {when}"
                    + (f", record {rec}" if rec else "")
                    + f".{extra}",
                    "Kisi ne trail clear ki — verify karo kisne/kab; apne own device "
                    "par isko suspicious treat karo.",
                )
            )

        # dedupe by title (strongest rehne do) -> strongest first -> cap 8.
        by_title: Dict[str, Dict[str, Any]] = {}
        for f in candidates:
            title = str(f.get("title") or "")
            old = by_title.get(title)
            if old is None or int(f.get("points") or 0) > int(old.get("points") or 0):
                by_title[title] = f
        ordered = sorted(
            by_title.values(), key=lambda f: int(f.get("points") or 0), reverse=True
        )
        return ordered[:_MAX_FINDINGS]
    except Exception:
        return []


def audit(hours: int = 24, limit: int = 50) -> Dict[str, Any]:
    """query + findings ka combined read-only audit.

    Returns {"ok", "entries", "findings", "counts": {event_id: n}}.
    Query fail ho to {"ok": False, "error", "findings": [], "counts": {}}.
    """
    try:
        res = query(limit=limit, hours=hours)
        if not isinstance(res, dict) or not res.get("ok"):
            return {
                "ok": False,
                "error": str((res or {}).get("error") or "eventlog query failed"),
                "entries": [],
                "findings": [],
                "counts": {},
            }
        entries = [e for e in (res.get("entries") or []) if isinstance(e, dict)]
        counts: Dict[int, int] = {}
        for e in entries:
            try:
                eid = int(e.get("event_id"))
            except (TypeError, ValueError):
                continue
            counts[eid] = counts.get(eid, 0) + 1
        return {
            "ok": True,
            "entries": entries,
            "findings": findings(entries, hours=hours),
            "counts": counts,
        }
    except Exception as ex:  # last-resort guard — public API kabhi raise nahi
        return {
            "ok": False,
            "error": str(ex) or ex.__class__.__name__,
            "entries": [],
            "findings": [],
            "counts": {},
        }
