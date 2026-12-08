from __future__ import annotations

import time
from typing import Dict, Set, Tuple

from cybershield.monitor.network_monitor import get_connections
from cybershield.config import load_config
from cybershield.console import force_utf8_output


def _conn_key(c: dict) -> Tuple:
    return (c.get("pid"), c.get("process"), c.get("laddr"), c.get("raddr"), c.get("status"))


def watch_connections(interval: int = 5, max_cycles: int = 0) -> None:
    """Watch for NEW outbound connections. Defensive monitoring only.
    max_cycles=0 means run until Ctrl+C.
    """
    force_utf8_output()
    cfg = load_config()
    interval = max(2, int(interval or cfg.poll_seconds))
    print(f"👁️  Watching connections every {interval}s. Press Ctrl+C to stop.")
    seen: Set[Tuple] = set()
    # baseline
    for c in get_connections(limit=200):
        if isinstance(c, dict) and "error" not in c:
            seen.add(_conn_key(c))
    print(f"Baseline loaded: {len(seen)} connections. New connections will be shown.\n")

    cycles = 0
    try:
        while True:
            time.sleep(interval)
            cycles += 1
            current = get_connections(limit=200)
            if current and isinstance(current[0], dict) and "error" in current[0]:
                print(f"⚠️  {current[0]['error']}")
                return
            new_items = []
            current_keys: Set[Tuple] = set()
            for c in current:
                k = _conn_key(c)
                current_keys.add(k)
                if k not in seen:
                    new_items.append(c)
            # update seen to avoid memory growth but keep recent baseline
            seen = current_keys
            for c in new_items:
                raddr = str(c.get("raddr", "-"))
                remote_ip = raddr.split(":")[0] if ":" in raddr else raddr
                flag = " "
                if remote_ip and remote_ip not in ("-", "*") and remote_ip not in (cfg.allowlist_ips or []):
                    flag = "🆕"
                print(f"{flag} NEW  pid={c.get('pid')} proc={c.get('process')} {c.get('laddr')} -> {raddr} [{c.get('status')}]")
            if not new_items:
                print(".", end="", flush=True)
            if max_cycles and cycles >= max_cycles:
                print("\n(done)")
                return
    except KeyboardInterrupt:
        print("\n🛑 Watch stopped.")
