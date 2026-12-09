"""Smoke test: boots the dashboard on an ephemeral port, fetches / and /api/status.

Run:  python scripts/smoke_dashboard.py
"""
from __future__ import annotations

import json
import sys
import threading
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cybershield.dashboard.server import run_dashboard  # noqa: E402
from cybershield.dashboard import build_payload  # noqa: E402


def main() -> int:
    # 1) payload sanity (no server)
    payload = build_payload()
    required = {"generated_at", "risk", "alerts", "protection", "connections_count", "listening_ports"}
    missing = required - set(payload)
    if missing:
        print(f"FAIL: payload missing keys: {missing}")
        return 1
    risk = payload.get("risk") or {}
    print(f"payload OK: risk={risk.get('score')}/100 ({risk.get('severity')}), "
          f"alerts={len(payload.get('alerts') or [])}, "
          f"installed={payload.get('protection', {}).get('installed')}")

    # 2) serve on a test port in a thread
    port = 8891
    t = threading.Thread(target=lambda: run_dashboard(host="127.0.0.1", port=port), daemon=True)
    t.start()

    import time
    for _ in range(30):
        time.sleep(0.2)
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=5) as r:
                if r.status == 200:
                    break
        except Exception:
            continue
    else:
        print("FAIL: server did not come up")
        return 1

    with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/status", timeout=20) as r:
        data = json.loads(r.read().decode("utf-8"))
    print(f"GET /api/status -> 200, risk={data.get('risk', {}).get('score')}/100, "
          f"alerts={len(data.get('alerts') or [])}")

    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=20) as r:
        html = r.read().decode("utf-8", errors="replace")
    ok_html = "CyberShield" in html and "fetch(" in html
    print(f"GET / -> {len(html)} bytes, looks-like-dashboard={ok_html}")

    code = None
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/nope", timeout=5)
    except urllib.error.HTTPError as e:
        code = e.code
    print(f"GET /nope -> {code}")
    return 0 if (ok_html and code == 404) else 1


if __name__ == "__main__":
    sys.exit(main())
