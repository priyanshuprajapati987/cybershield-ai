"""Local threat blocklist for the user's OWN device (defensive use only).

Entries live in `data/blocklist.txt` at the repo root, one per line:
an IP address, a domain, or a CIDR-ish host. `#` starts a comment and,
for provenance, every entry written by `update_blocklist` is annotated
with the source it came from (`1.2.3.4 # feodotracker`).

Downloading is strictly USER-INITIATED: nothing in this module fetches
anything on import — you must call `update_blocklist()` explicitly.

`DEFAULT_SOURCES` only lists well-known PUBLIC threat-intel feeds that
are safe for defensive IP/domain blocking (malware C2 / payload hosts).
No offensive features: this module only answers "is this host a known
threat?" so the local firewall/monitoring can react.
"""
from __future__ import annotations

import ipaddress
import os
import re
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CACHE_PATH = PROJECT_ROOT / "data" / "blocklist.txt"

# Public, defensive-only threat intel feeds (safe for blocking on own device).
DEFAULT_SOURCES: List[Dict[str, Any]] = [
    {
        # abuse.ch exports need a free Auth-Key since 2026-10-21 (auth.abuse.ch).
        # `{auth_key}` update ke waqt substitute hota hai (env/data file se).
        "name": "urlhaus-hosts",
        "url": "https://urlhaus-api.abuse.ch/v2/files/exports/{auth_key}/hostfile.txt",
        "type": "hosts",  # hosts format -> domains
        "enabled": True,
    },
    {
        "name": "feodotracker",
        "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
        "type": "ips",  # plain IPv4 list
        "enabled": True,
    },
    {
        "name": "stevenblack-hosts",
        "url": "https://raw.githubusercontent.com/stevenblack/hosts/master/hosts",
        "type": "hosts",  # domains, large
        "enabled": True,
    },
]

# hosts-file lines we accept the domain part of
_HOSTS_PREFIXES = {"0.0.0.0", "127.0.0.1"}
# never block these (they are us / the machine itself)
_SKIP = {
    "",
    "localhost",
    "0.0.0.0",
    "127.0.0.1",
    "::1",
    "broadcasthost",
    "local",
    "ip6-localhost",
    "ip6-loopback",
}
_MAX_DOWNLOAD_BYTES = 64 * 1024 * 1024  # 64 MiB safety cap per feed
_MAX_FINDINGS = 10
_USER_AGENT = "CyberShieldAI/1.0 (local defensive blocklist; user-initiated update)"
AUTH_KEY_ENV = "ABUSECH_AUTH_KEY"
AUTH_KEY_FILE = PROJECT_ROOT / "data" / "abusech.key"


def _auth_key() -> str:
    """Free abuse.ch Auth-Key: env var > data/abusech.key file ("" = missing)."""
    key = os.environ.get(AUTH_KEY_ENV, "").strip()
    if key:
        return key
    try:
        return AUTH_KEY_FILE.read_text(encoding="utf-8").strip()
    except OSError:
        return ""


# --------------------------------------------------------------------------- #
# Normalization / parsing (pure, no network, no filesystem)
# --------------------------------------------------------------------------- #
def _valid_domain(v: str) -> bool:
    if not v or len(v) > 253:
        return False
    for label in v.split("."):
        if not label or len(label) > 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not re.fullmatch(r"[a-z0-9-]+", label):
            return False
    return True


def normalize_entry(value: Any) -> str:
    """Normalize one candidate entry; returns ``""`` when it must be skipped."""
    if value is None:
        return ""
    v = str(value).split("#", 1)[0].strip().lower()
    if v.startswith("*."):  # wildcard host -> apex form
        v = v[2:]
    v = v.rstrip(".").strip()
    if not v or v in _SKIP or any(ch.isspace() for ch in v):
        return ""
    if "/" in v:  # CIDR-ish entry
        try:
            return str(ipaddress.ip_network(v, strict=False))
        except ValueError:
            return ""
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        pass
    return v if _valid_domain(v) else ""


def parse_hosts(text: str) -> Set[str]:
    """Parse hosts-file content -> set of domains (after ``0.0.0.0 ``/``127.0.0.1 ``)."""
    out: Set[str] = set()
    if not text:
        return out
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2 or parts[0] not in _HOSTS_PREFIXES:
            continue
        entry = normalize_entry(parts[1])
        if entry:
            out.add(entry)
    return out


def parse_ips(text: str) -> Set[str]:
    """Parse a plain IP list -> set of IPv4 addresses (garbage/IPv6 skipped)."""
    out: Set[str] = set()
    if not text:
        return out
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        token = line.split()[0]
        try:
            ip = ipaddress.ip_address(token)
        except ValueError:
            continue
        if ip.version == 4:
            out.add(str(ip))
    return out


# --------------------------------------------------------------------------- #
# Cache file I/O (atomic write, never raises out of public API)
# --------------------------------------------------------------------------- #
def _read_cache(path: Path) -> Dict[str, str]:
    """Read cache file -> ordered {entry: source_name} (source may be ``""``)."""
    out: Dict[str, str] = {}
    try:
        raw = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return out
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        entry_part, _, comment = line.partition("#")
        entry = normalize_entry(entry_part)
        if not entry or entry in out:
            continue
        comment = comment.strip()
        out[entry] = comment.split()[0] if comment else ""
    return out


def _write_cache(path: Path, entries: Dict[str, str]) -> None:
    """Atomically write the cache (tmp file + os.replace). Raises on failure."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.parent / f".{path.name}.{os.getpid()}.tmp"
    try:
        lines = [f"{e} # {s}" if s else e for e, s in entries.items()]
        data = ("\n".join(lines) + "\n") if lines else ""
        with tmp.open("w", encoding="utf-8", newline="\n") as f:
            f.write(data)
        os.replace(tmp, path)
    except Exception:
        try:
            if tmp.exists():
                tmp.unlink()
        except OSError:
            pass
        raise


# --------------------------------------------------------------------------- #
# In-memory index (invalidated on file mtime change)
# --------------------------------------------------------------------------- #
@dataclass
class _Index:
    entries: Set[str] = field(default_factory=set)
    sources: Dict[str, str] = field(default_factory=dict)  # entry -> source name
    networks: List[Tuple[Any, str]] = field(default_factory=list)  # (network, source)


_CACHE: Dict[Tuple[str, int], _Index] = {}


def _path_key(path: Path) -> str:
    try:
        return os.path.abspath(str(path))
    except Exception:
        return str(path)


def _invalidate(path: Path) -> None:
    key = _path_key(path)
    for k in [k for k in _CACHE if k[0] == key]:
        _CACHE.pop(k, None)


def _load_index(cache_path: Optional[Path] = None) -> _Index:
    path = Path(cache_path) if cache_path else DEFAULT_CACHE_PATH
    key = _path_key(path)
    try:
        mtime = path.stat().st_mtime_ns
    except OSError:
        mtime = -1
    cached = _CACHE.get((key, mtime))
    if cached is not None:
        return cached
    by_entry = _read_cache(path)
    networks: List[Tuple[Any, str]] = []
    for entry, source in by_entry.items():
        if "/" in entry:
            try:
                networks.append((ipaddress.ip_network(entry, strict=False), source))
            except ValueError:
                continue
    idx = _Index(entries=set(by_entry), sources=by_entry, networks=networks)
    for k in [k for k in _CACHE if k[0] == key]:  # drop stale copies
        _CACHE.pop(k, None)
    _CACHE[(key, mtime)] = idx
    return idx


def load_blocklist(cache_path: Optional[Path] = None) -> Set[str]:
    """Return the current blocklist entries (memory-cached, mtime revalidated)."""
    return set(_load_index(cache_path).entries)


# --------------------------------------------------------------------------- #
# Public API: status / checks
# --------------------------------------------------------------------------- #
def status(cache_path: Optional[Path] = None) -> Dict[str, Any]:
    """Path, entry count, last-updated timestamp (file mtime) and known sources."""
    path = Path(cache_path) if cache_path else DEFAULT_CACHE_PATH
    entries = 0
    last_updated: Optional[str] = None
    try:
        st = path.stat()
        entries = len(_load_index(path).entries)
        last_updated = time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(st.st_mtime))
    except OSError:
        pass
    return {
        "path": str(path),
        "entries": entries,
        "last_updated": last_updated,
        "sources": [dict(s) for s in DEFAULT_SOURCES],
    }


def _match_ip(idx: _Index, value: str) -> Optional[Tuple[str, str]]:
    """Return (matched_entry, source) for an IP, else None (exact + CIDR)."""
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    key = str(ip)
    if key in idx.entries:
        return key, idx.sources.get(key, "")
    for net, source in idx.networks:
        try:
            if ip in net:
                return str(net), source
        except (TypeError, ValueError):  # version mismatch etc.
            continue
    return None


def _match_domain(idx: _Index, value: str) -> Optional[Tuple[str, str]]:
    """Return (matched_entry, source) for a domain or one of its parents, else None."""
    v = normalize_entry(value)
    if not v or "/" in v:
        return None
    labels = v.split(".")
    for i in range(len(labels)):
        candidate = ".".join(labels[i:])
        if candidate in idx.entries:
            return candidate, idx.sources.get(candidate, "")
    return None


def check_ip(ip: str, cache_path: Optional[Path] = None) -> Dict[str, Any]:
    """Check one IP against the local blocklist (never raises)."""
    raw = str(ip or "").strip()
    idx = _load_index(cache_path)
    matched = _match_ip(idx, normalize_entry(raw) or raw)
    return {
        "value": normalize_entry(raw) or raw,
        "blocked": matched is not None,
        "category": "ip",
    }


def check_domain(domain: str, cache_path: Optional[Path] = None) -> Dict[str, Any]:
    """Check one domain against the local blocklist (sub-domains count too)."""
    raw = str(domain or "").strip()
    value = normalize_entry(raw) or raw
    idx = _load_index(cache_path)
    matched = _match_domain(idx, value)
    return {"value": value, "blocked": matched is not None, "category": "domain"}


def _looks_like_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _strip_host_port(host: str) -> str:
    """Strip ``:port`` / ``[v6]:port`` decoration from a host string."""
    h = str(host or "").strip()
    if not h:
        return ""
    if h.startswith("["):  # [2001:db8::1]:443
        end = h.find("]")
        if end != -1:
            return h[1:end].strip()
    if _looks_like_ip(h):
        return h
    if h.count(":") == 1:
        left, _, right = h.rpartition(":")
        if right.isdigit() and left:
            return left.strip()
    if h.count(":") > 1 and h.rsplit(":", 1)[-1].isdigit():
        candidate = h.rsplit(":", 1)[0]
        if _looks_like_ip(candidate):
            return candidate
    return h


def check_host(host: str, cache_path: Optional[Path] = None) -> Dict[str, Any]:
    """Auto-detect IP vs domain (port/brackets stripped) and check the blocklist."""
    raw = str(host or "").strip()
    cleaned = _strip_host_port(raw)
    if _looks_like_ip(cleaned):
        res = check_ip(cleaned, cache_path)
    else:
        res = check_domain(cleaned, cache_path)
    return {"value": res["value"], "blocked": res["blocked"], "category": res["category"]}


# --------------------------------------------------------------------------- #
# User-initiated update (the ONLY network code, never called on import)
# --------------------------------------------------------------------------- #
def _fetch_text(url: str, timeout: int) -> str:
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = resp.read(_MAX_DOWNLOAD_BYTES)
    return data.decode("utf-8", errors="replace")


def update_blocklist(
    sources: Optional[Sequence[Dict[str, Any]]] = None,
    timeout: int = 20,
    max_entries: int = 200000,
    cache_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """USER-INITIATED refresh of the local blocklist from public threat feeds.

    Fetches each enabled source, parses it, merges with the existing cache,
    dedupes, caps at ``max_entries`` and writes atomically. Every per-source
    error is captured — this function never raises.
    """
    path = Path(cache_path) if cache_path else DEFAULT_CACHE_PATH
    sources_ok: List[str] = []
    sources_failed: List[Dict[str, str]] = []
    try:
        srcs: List[Dict[str, Any]] = (
            list(sources) if sources is not None else [dict(s) for s in DEFAULT_SOURCES]
        )
    except Exception:
        srcs = []
    try:
        existing = _read_cache(path)
    except Exception:
        existing = {}

    fetched: Dict[str, str] = {}
    for src in srcs:
        if not isinstance(src, dict) or not src.get("enabled", True):
            continue
        name = str(src.get("name") or src.get("url") or "source")
        url = str(src.get("url") or "")
        stype = str(src.get("type") or "ips").lower()
        try:
            if not url:
                raise ValueError("missing url")
            if "{auth_key}" in url:
                key = _auth_key()
                if not key:
                    raise ValueError(
                        "Auth-Key chahiye (free: https://auth.abuse.ch/) — "
                        f"env {AUTH_KEY_ENV} ya {AUTH_KEY_FILE.name} me daalo"
                    )
                url = url.replace("{auth_key}", key)
            text = _fetch_text(url, timeout)
            entries = parse_hosts(text) if stype == "hosts" else parse_ips(text)
            if not entries:
                raise ValueError("no usable entries parsed")
            sources_ok.append(name)
            for entry in entries:  # first source keeps attribution
                fetched.setdefault(entry, name)
        except Exception as e:
            sources_failed.append(
                {"source": name, "error": str(e) or e.__class__.__name__}
            )

    def _result(ok: bool, added: int, total: int) -> Dict[str, Any]:
        return {
            "ok": ok,
            "added": added,
            "total": total,
            "sources_ok": sources_ok,
            "sources_failed": sources_failed,
            "path": str(path),
        }

    if not sources_ok:
        return _result(False, 0, len(existing))

    merged = dict(existing)
    for entry, source in fetched.items():
        if entry not in merged:
            merged[entry] = source
    try:
        cap = max(1, int(max_entries))
    except (TypeError, ValueError):
        cap = 200000
    if len(merged) > cap:
        merged = dict(list(merged.items())[:cap])

    added = len(set(merged) - set(existing))
    if merged != existing or not path.exists():
        try:
            _write_cache(path, merged)
        except Exception:
            return _result(False, 0, len(existing))
    _invalidate(path)
    return _result(True, added, len(merged))


# --------------------------------------------------------------------------- #
# Findings (same shape as analysis/risk.py)
# --------------------------------------------------------------------------- #
_CONN_HOST_KEYS = ("raddr", "remote_ip", "remote_host", "peer", "destination", "host")


def _connection_host(conn: Dict[str, Any]) -> str:
    for key in _CONN_HOST_KEYS:
        value = conn.get(key)
        if value is None:
            continue
        value = str(value).strip()
        if value and value not in {"-", "*"}:
            return value
    return ""


def findings_for_connections(
    connections: List[Any], cache_path: Optional[Path] = None
) -> List[Dict[str, Any]]:
    """One high/20-point finding per blocked remote host (max 10, deduped)."""
    findings: List[Dict[str, Any]] = []
    if not connections:
        return findings
    idx = _load_index(cache_path)
    if not idx.entries:
        return findings
    seen: Set[str] = set()
    for conn in connections:
        if not isinstance(conn, dict):
            continue
        host = _connection_host(conn)
        cleaned = _strip_host_port(host)
        if not cleaned:
            continue
        matched = _match_ip(idx, cleaned) if _looks_like_ip(cleaned) else _match_domain(idx, cleaned)
        if matched is None:
            continue
        key = cleaned.lower()
        if key in seen:
            continue
        seen.add(key)
        entry, source = matched
        source = source or "blocklist"
        proc = str(conn.get("process") or "unknown")
        pid = conn.get("pid")
        findings.append(
            {
                "level": "high",
                "points": 20,
                "title": f"Blocked-host connection: {cleaned} ({source})",
                "detail": (
                    f"Remote host {cleaned} matches local threat blocklist entry "
                    f"'{entry}' (source: {source}). Process {proc} (pid {pid}) "
                    f"connected to {conn.get('raddr') or cleaned}."
                ),
                "action": (
                    f"Verify process {proc}; block with `block {cleaned}` if "
                    f"unexpected (outbound, own device only)."
                ),
            }
        )
        if len(findings) >= _MAX_FINDINGS:
            break
    return findings
