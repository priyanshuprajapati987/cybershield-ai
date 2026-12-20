"""CyberShield Android agent — local-only status reporter for the PC dashboard.

Termux (ya kisi bhi Android Python) pe chalne wala chhota agent:
  * device ka status collect karta hai (battery, temp, network, uptime)
  * simple local risk score (0-100) nikalta hai
  * PC ke dashboard ko `POST /api/ingest` se bhejta hai (token-auth)

Koi cloud NAHI, koi account NAHI — sirf tera PC (LAN) hi hub hai.
Stdlib only, kabhi crash nahi karta: har collector best-effort hai.

First-time setup:
  python agent.py --register --pc http://<PC-LAN-IP>:8787 --token <devices-token>
  python agent.py                 # continuous reporting
  python agent.py --once          # single report (test)
  python agent.py --check         # config + connectivity check
  python agent.py --protect       # network protection: connections vs blocklist

Network protection (``--protect``): phone ke active connections (``/proc/net/tcp*``
— root nahi chahiye) ko PC ke threat blocklist se check karta hai. Match mile to
Termux notification + PC pe report jaata hai. **Honest scope:** bina root ke
doosre apps ke connections BLOCK nahi ho sakte — ye monitor + alert hai
(detective control), preventive nahi.

Defensive / authorized use only — ye tera apna device report karta hai.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import socket
import struct
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

AGENT_NAME = "cybershield-android"
DEFAULT_CONFIG = Path(__file__).resolve().parent / "config.json"
DEFAULT_BLOCKLIST_CACHE = Path(__file__).resolve().parent / "blocklist.cache.json"
DEFAULT_PC = "http://127.0.0.1:8787"
DEFAULT_INTERVAL = 60  # seconds between reports
REQUEST_TIMEOUT = 8  # seconds


# --------------------------------------------------------------------------- #
# Config (android/config.json — token yahan save hota hai, gitignored)
# --------------------------------------------------------------------------- #
def load_cfg(path: Path = DEFAULT_CONFIG) -> Dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_cfg(cfg: Dict[str, Any], path: Path = DEFAULT_CONFIG) -> None:
    try:
        path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
    except OSError:
        pass  # best-effort — config optional hai


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _force_utf8_output() -> None:
    """Windows consoles cp1252 hote hain — emoji print karne ke liye."""
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[union-attr]
    except Exception:
        pass


# --------------------------------------------------------------------------- #
# Collectors — best-effort, har ek best-effort (Android + Windows dono safe)
# --------------------------------------------------------------------------- #
def _read_text(path: str) -> Optional[str]:
    try:
        return Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def read_battery() -> Dict[str, Any]:
    """Battery via sysfs (root-free) -> dumpsys fallback (Termux me chalta hai)."""
    out: Dict[str, Any] = {"percent": None, "charging": None, "temp_c": None}

    cap = _read_text("/sys/class/power_supply/battery/capacity")
    if cap and cap.isdigit():
        out["percent"] = int(cap)
    status = _read_text("/sys/class/power_supply/battery/status")
    if status:
        out["charging"] = status.lower() in {"charging", "full"}
    temp = _read_text("/sys/class/power_supply/battery/temp")
    if temp and temp.lstrip("-").isdigit():
        out["temp_c"] = round(int(temp) / 10.0, 1)

    if out["percent"] is None or out["temp_c"] is None:
        # dumpsys fallback (Android shell)
        try:
            import subprocess
            r = subprocess.run(
                ["dumpsys", "battery"], capture_output=True, text=True, timeout=2
            )
            for line in (r.stdout or "").splitlines():
                line = line.strip()
                if line.startswith("level:") and out["percent"] is None:
                    v = line.split(":", 1)[1].strip()
                    if v.isdigit():
                        out["percent"] = int(v)
                elif line.startswith("temperature:") and out["temp_c"] is None:
                    v = line.split(":", 1)[1].strip()
                    if v.isdigit():
                        out["temp_c"] = round(int(v) / 10.0, 1)
                elif line.startswith("status:") and out["charging"] is None:
                    # 2 = Charging, 5 = Full
                    v = line.split(":", 1)[1].strip()
                    if v.isdigit():
                        out["charging"] = int(v) in (2, 5)
        except Exception:
            pass
    return out


def read_thermal() -> Optional[float]:
    """Max thermal-zone temp (milli-Celsius) -> deg C. None if unavailable."""
    best: Optional[float] = None
    try:
        for zone in Path("/sys/class/thermal").glob("thermal_zone*/temp"):
            v = _read_text(str(zone))
            if v and v.lstrip("-").isdigit():
                c = int(v) / 1000.0
                if best is None or c > best:
                    best = round(c, 1)
    except Exception:
        return None
    return best


def read_network() -> str:
    """Default-route interface se wifi/cellular/none. Best-effort."""
    raw = _read_text("/proc/net/route")
    if not raw:
        return "unknown"
    for line in raw.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "00000000":
            iface = parts[0]
            if iface.startswith(("wlan", "ap", "swlan")):
                return "wifi"
            if iface.startswith(("rmnet", "ccemni", "clat", "ccmni")):
                return "cellular"
            return "other"
    return "none"


def read_uptime() -> Optional[float]:
    raw = _read_text("/proc/uptime")
    if raw:
        try:
            return round(float(raw.split()[0]), 0)
        except (ValueError, IndexError):
            return None
    return None


def local_risk(battery: Dict[str, Any], temp_c: Optional[float], network: str) -> int:
    """Simple defensive risk score (0-100, zyada = risky). Local rules only."""
    score = 0
    pct = battery.get("percent")
    charging = battery.get("charging")

    if network in ("none",):
        score += 30
    if pct is not None and charging is False:
        if pct <= 5:
            score += 40
        elif pct <= 15:
            score += 30
    temps = [t for t in (battery.get("temp_c"), temp_c) if t is not None]
    hot = max(temps) if temps else None
    if hot is not None:
        if hot >= 45:
            score += 35
        elif hot >= 42:
            score += 20
    return max(0, min(100, score))


def risk_level(score: int) -> str:
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    if score >= 15:
        return "low"
    return "ok"


def collect_status() -> Dict[str, Any]:
    """Ek complete status snapshot (PC ko bhejne ke liye). Kabhi raise nahi."""
    try:
        battery = read_battery()
        temp = read_thermal()
        network = read_network()
        score = local_risk(battery, temp, network)
        return {
            "agent": AGENT_NAME,
            "ts": _now(),
            "risk": score,
            "level": risk_level(score),
            "battery_percent": battery.get("percent"),
            "charging": battery.get("charging"),
            "battery_temp_c": battery.get("temp_c"),
            "thermal_max_c": temp,
            "network": network,
            "uptime_s": read_uptime(),
        }
    except Exception as e:  # noqa: BLE001 — collector kabhi crash nahi karta
        return {"agent": AGENT_NAME, "ts": _now(), "risk": 0, "level": "ok", "error": str(e)}


# --------------------------------------------------------------------------- #
# PC API (LAN only — dashboard apna hi hai)
# --------------------------------------------------------------------------- #
def _post(url: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=body, headers={"Content-Type": "application/json"}, method="POST"
    )
    with urllib.request.urlopen(req, timeout=REQUEST_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace") or "{}")


def _get(url: str) -> Dict[str, Any]:
    with urllib.request.urlopen(url, timeout=REQUEST_TIMEOUT) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace") or "{}")


def report_once(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Ek status report bhejo. {"ok": False, "error"} on failure — raise nahi."""
    pc = str(cfg.get("pc_url") or DEFAULT_PC).rstrip("/")
    token = cfg.get("token") or ""
    device_id = cfg.get("device_id") or ""
    if not token or not device_id:
        return {"ok": False, "error": "config incomplete — pehle `--register` chalao"}
    status = collect_status()
    try:
        res = _post(
            pc + "/api/ingest",
            {"token": token, "device_id": device_id, "status": status},
        )
        if res.get("ok"):
            return {"ok": True, "status": status}
        return {"ok": False, "error": str(res.get("error") or "ingest rejected"), "status": status}
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return {"ok": False, "error": "token invalid hai — `--register` dobara chalao"}
        if e.code == 404:
            return {"ok": False, "error": "device PC registry me nahi — `--register` chalao"}
        return {"ok": False, "error": f"HTTP {e.code}: {e.reason}"}
    except urllib.error.URLError as e:
        return {"ok": False, "error": f"PC reachable nahi ({pc}): {e.reason}"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)}


def register(cfg: Dict[str, Any], name: str = "Android") -> Dict[str, Any]:
    """PC pe device add karo aur device_id + token config me save karo."""
    pc = str(cfg.get("pc_url") or DEFAULT_PC).rstrip("/")
    token = cfg.get("token") or ""
    if not token:
        return {"ok": False, "error": "token chahiye (`python -m cybershield.agent.cli devices token`)"}
    try:
        res = _post(
            pc + "/api/devices",
            {"token": token, "name": name, "type": "android", "note": "termux agent"},
        )
    except urllib.error.URLError as e:
        return {"ok": False, "error": f"PC reachable nahi ({pc}): {e.reason}"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)}
    if not res.get("ok"):
        return {"ok": False, "error": str(res.get("error") or "register failed")}
    device_id = str(res.get("device", {}).get("id") or "")
    if not device_id:
        return {"ok": False, "error": "PC se device_id nahi mila"}
    cfg["device_id"] = device_id
    save_cfg(cfg)
    return {"ok": True, "device_id": device_id, "pc_url": pc}


def fetch_alerts(cfg: Dict[str, Any], since: str = "", limit: int = 20) -> Dict[str, Any]:
    """PC se naye alerts lao (token-authed GET /api/alerts). Never raises."""
    pc = str(cfg.get("pc_url") or DEFAULT_PC).rstrip("/")
    token = str(cfg.get("token") or "")
    if not token:
        return {"ok": False, "error": "token missing — `--register` chalao"}
    q = f"token={urllib.parse.quote(token)}&limit={int(limit)}"
    if since:
        q += f"&since={urllib.parse.quote(since)}"
    try:
        return _get(f"{pc}/api/alerts?{q}")
    except urllib.error.HTTPError as e:
        if e.code == 401:
            return {"ok": False, "error": "token invalid — `--register` dobara chalao"}
        return {"ok": False, "error": f"HTTP {e.code}: {e.reason}"}
    except urllib.error.URLError as e:
        return {"ok": False, "error": f"PC reachable nahi ({pc}): {e.reason}"}
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e)}


def _notify(title: str, message: str) -> bool:
    """Termux notification bhejo (agar termux-notification available hai)."""
    try:
        import subprocess
        subprocess.run(
            ["termux-notification", "--title", title, "--content", message[:280],
             "--id", "cybershield-alert", "--priority", "high"],
            capture_output=True, timeout=5,
        )
        return True
    except Exception:
        return False


def run_alert_watch(cfg: Dict[str, Any], interval: int) -> None:
    """PC ke high/critical alerts ko phone pe lao (poll loop, crash-free).

    Pehla run baseline set karta hai (purane alerts notify NAHI hote);
    uske baad sirf naye alerts notify hote hain. State config me save hota hai
    (last_alert_time) taaki restart pe dobara notify na ho.
    """
    since = str(cfg.get("last_alert_time") or "")
    first = not since
    print(f"🔔 Alert watch -> {cfg.get('pc_url') or DEFAULT_PC} (interval {interval}s, Ctrl+C = stop)")
    while True:
        res = fetch_alerts(cfg, since=since, limit=30)
        if not res.get("ok"):
            print(f"  ❌ {res.get('error')}")
        else:
            alerts = res.get("alerts") or []
            if first and alerts:
                # baseline: sirf latest time yaad karo, purane alerts mat dikhao
                since = str(alerts[-1].get("time") or "")
                cfg["last_alert_time"] = since
                save_cfg(cfg)
                first = False
                print(f"  ℹ️  {len(alerts)} existing alert(s) seen — baseline set, ab sirf naye notify honge.")
            else:
                new_count = 0
                for a in alerts:
                    t = str(a.get("time") or "")
                    if t:
                        since = t
                    level = str(a.get("level") or "info")
                    msg = str(a.get("message") or "")
                    if level in ("high", "critical"):
                        new_count += 1
                        icon = "🚨" if level == "critical" else "⚠️"
                        shown = _notify(f"CyberShield {level.upper()}", msg)
                        print(f"  {icon} [{level}] {msg}" + (" (notification sent)" if shown else ""))
                    else:
                        print(f"  • [{level}] {msg}")
                if since:
                    cfg["last_alert_time"] = since
                    save_cfg(cfg)
                if new_count == 0 and alerts:
                    print(f"  ℹ️  {len(alerts)} alert(s), koi high/critical nahi.")
                first = False
        time.sleep(max(10, interval))


# --------------------------------------------------------------------------- #
# Network protection (--protect): connections vs PC threat blocklist
# Honest scope: bina root ke doosre apps ke connections block nahi hote —
# ye MONITOR + ALERT hai (detective control), preventive nahi.
# --------------------------------------------------------------------------- #
def _hex_ip_v4(hex_str: str) -> Optional[str]:
    """/proc/net/tcp ka hex IP -> dotted IPv4 (little-endian), None if bad."""
    try:
        if len(hex_str) != 8:
            return None
        return socket.inet_ntoa(struct.pack("<L", int(hex_str, 16)))
    except (ValueError, OSError, struct.error):
        return None


def _hex_ip_v6(hex_str: str) -> Optional[str]:
    """/proc/net/tcp6 ka 32-hex IP -> IPv6 string (4 little-endian words)."""
    try:
        if len(hex_str) != 32:
            return None
        raw = bytes.fromhex(hex_str)
        words = b"".join(raw[i : i + 4][::-1] for i in range(0, 16, 4))
        return socket.inet_ntop(socket.AF_INET6, words)
    except (ValueError, OSError):
        return None


def _normalize_ip(ip: str) -> str:
    """IPv4-mapped IPv6 (::ffff:1.2.3.4) ko plain IPv4 me badalo."""
    try:
        addr = ipaddress.ip_address(ip)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return ip


def parse_proc_net(text: str, proto: str = "tcp") -> List[Dict[str, Any]]:
    """`/proc/net/tcp` ya `tcp6` ka content parse karo (pure, testable).

    Har line se {proto, laddr, lport, raddr, rport, state} nikalta hai.
    LISTEN (0A) aur khali remote entries skip hoti hain. Kabhi raise nahi.
    """
    out: List[Dict[str, Any]] = []
    if not text:
        return out
    try:
        for line in text.splitlines()[1:]:  # header skip
            parts = line.split()
            if len(parts) < 4:
                continue
            laddr_part, raddr_part, state = parts[1], parts[2], parts[3]
            if state == "0A":  # LISTEN — koi remote hi nahi
                continue
            for field, addr_field in ((laddr_part, "laddr"), (raddr_part, "raddr")):
                if ":" not in field:
                    continue
                hex_ip, hex_port = field.rsplit(":", 1)
                try:
                    port = int(hex_port, 16)
                except ValueError:
                    port = 0
                if len(hex_ip) == 8:
                    ip = _hex_ip_v4(hex_ip)
                elif len(hex_ip) == 32:
                    ip = _hex_ip_v6(hex_ip)
                else:
                    ip = None
                if addr_field == "laddr":
                    laddr, lport = ip or "", port
                else:
                    raddr, rport = ip or "", port
            # remote khali / unspecified skip
            if not raddr or raddr in ("0.0.0.0", "::", "0:0:0:0:0:0:0:0"):
                continue
            if not laddr:
                laddr, lport = "", 0
            out.append(
                {
                    "proto": proto,
                    "laddr": laddr,
                    "lport": lport,
                    "raddr": _normalize_ip(raddr),
                    "rport": rport,
                    "state": state,
                }
            )
    except Exception:
        return out
    return out


def read_local_connections() -> List[Dict[str, Any]]:
    """Phone ke active connections padho (`/proc/net/tcp` + `tcp6`).

    Android/Linux pe root nahi chahiye (read-only procfs). Windows/GUI pe
    ye files nahi hotin -> khali list (protect mode no-op ho jata hai).
    """
    out: List[Dict[str, Any]] = []
    for fname, proto in (("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp6")):
        raw = _read_text(fname)
        if raw:
            out.extend(parse_proc_net(raw, proto=proto))
    return out


def load_blocklist_cache(path: Path = DEFAULT_BLOCKLIST_CACHE) -> List[str]:
    """PC se aayi hui blocklist ka local cache (offline fallback)."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, list):
            return [str(x) for x in data if isinstance(x, str)][:5000]
        if isinstance(data, dict) and isinstance(data.get("entries"), list):
            return [str(x) for x in data["entries"] if isinstance(x, str)][:5000]
    except Exception:
        pass
    return []


def save_blocklist_cache(
    entries: Iterable[str], path: Path = DEFAULT_BLOCKLIST_CACHE
) -> None:
    try:
        path.write_text(
            json.dumps({"entries": sorted(set(entries)), "ts": _now()}),
            encoding="utf-8",
        )
    except OSError:
        pass  # best-effort


def fetch_blocklist(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """PC se blocklist lao (GET /api/blocklist, token-authed).

    PC reachable nahi to cache fallback. Returns
    ``{"ok": bool, "entries": [...], "source": "pc"|"cache"|"none"}``.
    """
    pc = str(cfg.get("pc_url") or DEFAULT_PC).rstrip("/")
    token = str(cfg.get("token") or "")
    if token:
        try:
            res = _get(f"{pc}/api/blocklist?token={urllib.parse.quote(token)}")
            if res.get("ok") and isinstance(res.get("entries"), list):
                entries = [str(e) for e in res["entries"] if isinstance(e, str)]
                save_blocklist_cache(entries)
                return {"ok": True, "entries": entries, "source": "pc"}
        except Exception:
            pass  # offline -> cache fallback
    cached = load_blocklist_cache()
    if cached:
        return {"ok": True, "entries": cached, "source": "cache"}
    return {"ok": False, "entries": [], "source": "none",
            "error": "blocklist unavailable (PC offline aur cache khali)"}


def check_ip(ip: str, entries: Iterable[str]) -> Optional[str]:
    """IP ko entries (exact + CIDR) se check karo -> matched entry ya None."""
    try:
        addr = ipaddress.ip_address(_normalize_ip(str(ip or "")))
    except ValueError:
        return None
    for entry in entries:
        entry = str(entry).strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                if addr in ipaddress.ip_network(entry, strict=False):
                    return entry
            elif ipaddress.ip_address(entry) == addr:
                return entry
        except ValueError:
            continue  # domain entries phone pe match nahi hote (IP-only check)
    return None


def check_connections(
    connections: List[Dict[str, Any]], entries: Iterable[str]
) -> Dict[str, Any]:
    """Active connections ko blocklist se check karo (never raises).

    Returns ``{"ok", "checked", "entries", "hits": [{raddr, rport, proto}]}``.
    """
    try:
        entries = [str(e) for e in entries]
        hits: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for conn in connections or []:
            if not isinstance(conn, dict):
                continue
            ip = str(conn.get("raddr") or "")
            if not ip or ip in seen:
                continue
            matched = check_ip(ip, entries)
            if matched:
                seen.add(ip)
                hits.append(
                    {
                        "raddr": ip,
                        "rport": conn.get("rport"),
                        "proto": conn.get("proto"),
                        "matched": matched,
                    }
                )
        return {
            "ok": True,
            "checked": len(connections or []),
            "entries": len(entries),
            "hits": hits,
        }
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e), "checked": 0, "entries": 0, "hits": []}


def protect_snapshot(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Ek protect pass: blocklist (pc/cache) + connections + hits. Never raises."""
    try:
        bl = fetch_blocklist(cfg)
        conns = read_local_connections()
        res = check_connections(conns, bl.get("entries") or [])
        res["blocklist_source"] = bl.get("source")
        if not bl.get("ok"):
            res["ok"] = False
            res["error"] = bl.get("error")
        return res
    except Exception as e:  # noqa: BLE001
        return {"ok": False, "error": str(e), "checked": 0, "entries": 0, "hits": []}


def run_protect(cfg: Dict[str, Any], interval: int) -> None:
    """Protect monitor loop (crash-free): naye hits pe notify + print.

    Har cycle me blocklist re-fetch hoti hai (PC pe blocklist update ho to
    phone ko bhi pata chale). Session me ek hi baar notify hota hai per IP.
    """
    notified: Set[str] = set()
    print(f"🛡️  Protect mode -> blocklist from {cfg.get('pc_url') or DEFAULT_PC} "
          f"(interval {interval}s, Ctrl+C = stop)")
    print("   Scope: monitor + alert (root ke bina block nahi hota).")
    while True:
        snap = protect_snapshot(cfg)
        if not snap.get("ok"):
            print(f"  ❌ {snap.get('error')}")
        else:
            hits = snap.get("hits") or []
            fresh = [h for h in hits if h.get("raddr") not in notified]
            for h in fresh:
                notified.add(str(h.get("raddr")))
                ip = h.get("raddr")
                shown = _notify(
                    "CyberShield protect: threat IP active",
                    f"{ip}:{h.get('rport')} ({h.get('proto')}) matches blocklist "
                    f"entry '{h.get('matched')}'",
                )
                print(f"  🚨 HIT {ip}:{h.get('rport')} -> {h.get('matched')}"
                      + (" (notification sent)" if shown else ""))
            if not hits:
                print(f"  [{_now()[11:19]}] ✅ {snap.get('checked')} conn(s), "
                      f"{snap.get('entries')} entries, 0 hits "
                      f"(src={snap.get('blocklist_source')})")
            elif not fresh:
                print(f"  [{_now()[11:19]}] ⚠️  {len(hits)} known hit(s) active "
                      f"(already notified)")
        time.sleep(max(10, interval))


def check(cfg: Dict[str, Any]) -> Dict[str, Any]:
    """Config + connectivity test (register/report ke bina)."""
    pc = str(cfg.get("pc_url") or DEFAULT_PC).rstrip("/")
    out: Dict[str, Any] = {
        "pc_url": pc,
        "has_token": bool(cfg.get("token")),
        "device_id": cfg.get("device_id") or None,
        "sample": collect_status(),
    }
    try:
        _get(pc + "/api/devices")
        out["pc_reachable"] = True
    except Exception as e:  # noqa: BLE001
        out["pc_reachable"] = False
        out["error"] = str(e)
    out["ok"] = bool(out["pc_reachable"] and cfg.get("token") and cfg.get("device_id"))
    return out


# --------------------------------------------------------------------------- #
# Main loop
# --------------------------------------------------------------------------- #
def run_loop(cfg: Dict[str, Any], interval: int) -> None:
    print(f"🤖 CyberShield Android agent -> {cfg.get('pc_url') or DEFAULT_PC}")
    print(f"   device_id={cfg.get('device_id')}  interval={interval}s  (Ctrl+C = stop)")
    fails = 0
    while True:
        res = report_once(cfg)
        if res.get("ok"):
            s = res.get("status", {})
            fails = 0
            print(
                f"  [{_now()[11:19]}] ✅ risk={s.get('risk')} "
                f"batt={s.get('battery_percent')}% net={s.get('network')} "
                f"temp={s.get('thermal_max_c') or s.get('battery_temp_c')}C"
            )
        else:
            fails += 1
            print(f"  [{_now()[11:19]}] ❌ {res.get('error')} (fail#{fails})")
        time.sleep(max(10, interval))


def main(argv: Optional[list] = None) -> int:
    _force_utf8_output()
    ap = argparse.ArgumentParser(description="CyberShield Android agent (local-only)")
    ap.add_argument("--pc", help="PC dashboard URL, e.g. http://192.168.1.5:8787")
    ap.add_argument("--token", help="devices API token (PC: `devices token`)")
    ap.add_argument("--device-id", help="existing device id (skip register)")
    ap.add_argument("--name", default="Android", help="device name at register")
    ap.add_argument("--interval", type=int, default=DEFAULT_INTERVAL, help="seconds between reports")
    ap.add_argument("--config", default=str(DEFAULT_CONFIG), help="config.json path")
    ap.add_argument("--once", action="store_true", help="single report, then exit")
    ap.add_argument("--check", action="store_true", help="connectivity/config check only")
    ap.add_argument("--register", action="store_true", help="register this device on the PC")
    ap.add_argument("--alerts", action="store_true", help="watch PC alerts -> termux notifications")
    ap.add_argument("--protect", action="store_true",
                    help="network protection: active connections vs PC blocklist (monitor + alert)")
    args = ap.parse_args(argv)

    cfg_path = Path(args.config)
    cfg = load_cfg(cfg_path)
    if args.pc:
        cfg["pc_url"] = args.pc.rstrip("/")
    if args.token:
        cfg["token"] = args.token
    if args.device_id:
        cfg["device_id"] = args.device_id

    if args.register:
        res = register(cfg, name=args.name)
        if res.get("ok"):
            print(f"✅ Registered! device_id={res['device_id']} (config: {cfg_path})")
            return 0
        print(f"❌ {res.get('error')}")
        return 1

    if args.check:
        out = check(cfg)
        print(json.dumps(out, indent=2, default=str))
        return 0 if out.get("ok") else 1

    if args.alerts:
        if not cfg.get("token"):
            print("⚠️  Token chahiye — PC pe `devices token` aur phir `--register` chalao.")
            return 1
        try:
            run_alert_watch(cfg, max(10, args.interval))
        except KeyboardInterrupt:
            print("\n👋 Alert watch stopped.")
        return 0

    if args.protect:
        if not cfg.get("token"):
            print("⚠️  Token chahiye — PC pe `devices token` aur phir `--register` chalao.")
            return 1
        try:
            run_protect(cfg, max(10, args.interval))
        except KeyboardInterrupt:
            print("\n👋 Protect mode stopped.")
        return 0

    if not cfg.get("device_id") or not cfg.get("token"):
        print("⚠️  Pehle register karo:\n"
              f"  python agent.py --register --pc http://<PC-IP>:8787 --token <devices-token>")
        return 1

    if args.once:
        res = report_once(cfg)
        print(("✅ " if res.get("ok") else "❌ ") + str(res.get("error") or json.dumps(res.get("status", {}), default=str)))
        return 0 if res.get("ok") else 1

    try:
        run_loop(cfg, max(10, args.interval))
    except KeyboardInterrupt:
        print("\n👋 Agent stopped.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
