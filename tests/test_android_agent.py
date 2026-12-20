"""Tests for the Android agent (runs on Windows too — collectors degrade gracefully)."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

_SPEC = importlib.util.spec_from_file_location(
    "cs_android_agent", Path(__file__).resolve().parents[1] / "android" / "agent.py"
)
agent = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(agent)  # type: ignore[union-attr]
# Test runner ka stdout cp1252 hota hai — emoji prints ko safe banayo
agent._force_utf8_output()


class CollectorTests(unittest.TestCase):
    def test_collect_status_shape_never_raises(self):
        st = agent.collect_status()
        for key in ("agent", "ts", "risk", "level"):
            self.assertIn(key, st)
        self.assertEqual(st["agent"], "cybershield-android")
        self.assertTrue(0 <= st["risk"] <= 100)
        self.assertIn(st["level"], {"ok", "low", "medium", "high"})

    def test_local_risk_rules(self):
        # no network -> +30
        self.assertEqual(agent.local_risk({"percent": 80, "charging": True}, None, "none"), 30)
        # critical battery, not charging -> +40
        self.assertEqual(agent.local_risk({"percent": 3, "charging": False}, None, "wifi"), 40)
        # low battery not charging -> +30
        self.assertEqual(agent.local_risk({"percent": 10, "charging": False}, None, "wifi"), 30)
        # charging low battery -> no battery penalty
        self.assertEqual(agent.local_risk({"percent": 10, "charging": True}, None, "wifi"), 0)
        # overheating -> +35 (>=45C)
        self.assertEqual(agent.local_risk({"percent": 80, "charging": True}, 46.0, "wifi"), 35)
        # battery temp counts too
        self.assertEqual(
            agent.local_risk({"percent": 80, "charging": True, "temp_c": 43.0}, None, "wifi"), 20
        )
        # everything bad caps at 100
        self.assertEqual(
            agent.local_risk({"percent": 2, "charging": False, "temp_c": 50.0}, 50.0, "none"), 100
        )

    def test_risk_level_thresholds(self):
        self.assertEqual(agent.risk_level(0), "ok")
        self.assertEqual(agent.risk_level(14), "ok")
        self.assertEqual(agent.risk_level(15), "low")
        self.assertEqual(agent.risk_level(39), "low")
        self.assertEqual(agent.risk_level(40), "medium")
        self.assertEqual(agent.risk_level(69), "medium")
        self.assertEqual(agent.risk_level(70), "high")
        self.assertEqual(agent.risk_level(100), "high")

    def test_read_battery_never_raises_on_windows(self):
        b = agent.read_battery()  # sysfs missing -> dumpsys missing -> nulls
        self.assertIn("percent", b)
        self.assertIn("charging", b)
        self.assertIn("temp_c", b)

    def test_read_network_never_raises(self):
        self.assertIn(agent.read_network(), {"wifi", "cellular", "other", "none", "unknown"})


class ConfigTests(unittest.TestCase):
    def test_load_missing_returns_empty(self):
        self.assertEqual(agent.load_cfg(Path("Z:/definitely/missing.json")), {})

    def test_save_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "config.json"
            agent.save_cfg({"pc_url": "http://1.2.3.4:8787", "token": "t", "device_id": "d"}, p)
            cfg = agent.load_cfg(p)
            self.assertEqual(cfg["device_id"], "d")
            self.assertTrue(p.exists())


class ApiTests(unittest.TestCase):
    def test_report_without_config_fails_gracefully(self):
        res = agent.report_once({"pc_url": "http://127.0.0.1:1", "token": "", "device_id": ""})
        self.assertFalse(res["ok"])
        self.assertIn("register", res["error"])

    def test_report_unreachable_pc_never_raises(self):
        res = agent.report_once(
            {"pc_url": "http://127.0.0.1:1", "token": "x", "device_id": "y"}
        )
        self.assertFalse(res["ok"])
        self.assertTrue(res["error"])

    def test_register_without_token_fails_gracefully(self):
        res = agent.register({"pc_url": "http://127.0.0.1:1", "token": ""})
        self.assertFalse(res["ok"])

    def test_check_shape(self):
        out = agent.check({"pc_url": "http://127.0.0.1:1", "token": "t", "device_id": "d"})
        for key in ("pc_url", "has_token", "device_id", "sample", "pc_reachable", "ok"):
            self.assertIn(key, out)
        self.assertFalse(out["pc_reachable"])
        self.assertFalse(out["ok"])

    def test_ingest_success_roundtrip_with_mock(self):
        # mock the transport AND save_cfg — real config.json ko kabhi mat chhoo
        calls = []

        def fake_post(url, payload):
            calls.append((url, payload))
            if url.endswith("/api/devices"):
                return {"ok": True, "device": {"id": "dev-1"}}
            return {"ok": True}

        orig_post, orig_save = agent._post, agent.save_cfg
        agent._post = fake_post
        agent.save_cfg = lambda cfg, path=None: None  # disk write mock
        try:
            cfg = {"pc_url": "http://pc:8787", "token": "tok"}
            res = agent.register(cfg, name="MyDroid")
            self.assertTrue(res["ok"], res)
            self.assertEqual(cfg["device_id"], "dev-1")
            r2 = agent.report_once(cfg)
            self.assertTrue(r2["ok"], r2)
        finally:
            agent._post, agent.save_cfg = orig_post, orig_save
        # second call was the ingest with token+device_id+status
        self.assertTrue(calls[1][0].endswith("/api/ingest"))
        body = calls[1][1]
        self.assertEqual(body["token"], "tok")
        self.assertEqual(body["device_id"], "dev-1")
        self.assertIn("risk", body["status"])


class AlertWatchTests(unittest.TestCase):
    def test_fetch_alerts_without_token(self):
        res = agent.fetch_alerts({"pc_url": "http://127.0.0.1:1", "token": ""})
        self.assertFalse(res["ok"])
        self.assertIn("token", res["error"])

    def test_fetch_alerts_unreachable_pc(self):
        res = agent.fetch_alerts({"pc_url": "http://127.0.0.1:1", "token": "t"})
        self.assertFalse(res["ok"])
        self.assertTrue(res["error"])

    def test_fetch_alerts_happy_path_with_mock(self):
        orig = agent._get

        def fake_get(url):
            self.assertIn("/api/alerts?", url)
            self.assertIn("token=t", url)
            self.assertIn("since=2026", url)
            return {"ok": True, "alerts": [{"time": "2026-12-11T10:00:00", "level": "high", "message": "x"}]}

        agent._get = fake_get
        try:
            res = agent.fetch_alerts({"pc_url": "http://pc:8787", "token": "t"}, since="2026-12-11T10:00:00")
        finally:
            agent._get = orig
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["alerts"]), 1)

    def test_notify_never_raises_without_termux(self):
        # Windows pe termux-notification nahi hai -> False, no exception
        self.assertFalse(agent._notify("t", "m"))

    def test_alert_watch_first_run_sets_baseline_without_notify(self):
        # mock: alerts milte hain, pehla run baseline set kare, purane notify NAHI ho
        calls = {"notify": 0, "sleeps": 0}
        orig_fetch, orig_notify, orig_save = agent.fetch_alerts, agent._notify, agent.save_cfg

        def fake_fetch(cfg, since="", limit=20):
            return {"ok": True, "alerts": [
                {"time": "2026-12-11T10:00:00", "level": "high", "message": "old alert"},
                {"time": "2026-12-11T10:05:00", "level": "critical", "message": "old critical"},
            ]}

        def fake_notify(t, m):
            calls["notify"] += 1
            return True

        def fake_save(cfg, path=None):
            calls["saved"] = cfg.get("last_alert_time")

        def fake_sleep(s):
            calls["sleeps"] += 1
            raise KeyboardInterrupt  # ek iteration ke baad stop

        agent.fetch_alerts, agent._notify, agent.save_cfg = fake_fetch, fake_notify, fake_save
        orig_sleep = agent.time.sleep
        agent.time.sleep = fake_sleep
        try:
            cfg: Dict[str, Any] = {"pc_url": "http://pc:8787", "token": "t"}
            try:
                agent.run_alert_watch(cfg, 10)
            except KeyboardInterrupt:
                pass
        finally:
            agent.fetch_alerts, agent._notify, agent.save_cfg = orig_fetch, orig_notify, orig_save
            agent.time.sleep = orig_sleep
        # baseline set, purane alerts notify nahi hue
        self.assertEqual(calls["notify"], 0)
        self.assertEqual(cfg.get("last_alert_time"), "2026-12-11T10:05:00")
        self.assertEqual(calls.get("saved"), "2026-12-11T10:05:00")
        self.assertEqual(calls["sleeps"], 1)

    def test_alert_watch_notifies_new_high_alert(self):
        calls = {"notify": [], "saved": None}
        orig_fetch, orig_notify, orig_save = agent.fetch_alerts, agent._notify, agent.save_cfg
        state = {"n": 0}

        def fake_fetch(cfg, since="", limit=20):
            state["n"] += 1
            if state["n"] == 1:
                return {"ok": True, "alerts": [{"time": "2026-12-11T09:00:00", "level": "low", "message": "seed"}]}
            return {"ok": True, "alerts": [
                {"time": "2026-12-11T09:01:00", "level": "critical", "message": "new crit"},
                {"time": "2026-12-11T09:02:00", "level": "info", "message": "new info"},
            ]}

        def fake_notify(t, m):
            calls["notify"].append((t, m))
            return True

        def fake_save(cfg, path=None):
            calls["saved"] = cfg.get("last_alert_time")

        agent.fetch_alerts, agent._notify, agent.save_cfg = fake_fetch, fake_notify, fake_save

        def fake_sleep(s):
            if state["n"] >= 2:
                raise KeyboardInterrupt
            return None

        orig_sleep = agent.time.sleep
        agent.time.sleep = fake_sleep
        try:
            cfg: Dict[str, Any] = {"pc_url": "http://pc:8787", "token": "t",
                                   "last_alert_time": "2026-12-11T09:00:00"}
            try:
                agent.run_alert_watch(cfg, 10)
            except KeyboardInterrupt:
                pass
        finally:
            agent.fetch_alerts, agent._notify, agent.save_cfg = orig_fetch, orig_notify, orig_save
            agent.time.sleep = orig_sleep
        # sirf critical wala notify hua, info nahi
        self.assertEqual(len(calls["notify"]), 1)
        self.assertIn("CRITICAL", calls["notify"][0][0])
        self.assertEqual(cfg.get("last_alert_time"), "2026-12-11T09:02:00")
        self.assertEqual(calls["saved"], "2026-12-11T09:02:00")


# --------------------------------------------------------------------------- #
# Network protection (--protect)
# --------------------------------------------------------------------------- #
# Sample /proc/net/tcp (header + rows). IPv4 hex = little-endian:
#   0100007F -> 127.0.0.1, 06060606 -> 6.6.6.6, 08080808 -> 8.8.8.8
PROC_NET_TCP = """\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 06060606:1B6C 01 00000000:00000000 00:00000000 00000000     0        0 12345 1 0000000000000000 100 0 0 10 0
   1: 0100007F:1F90 08080808:01BB 01 00000000:00000000 00:00000000 00000000     0        0 12346 1 0000000000000000 100 0 0 10 0
   2: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12347 1 0000000000000000 100 0 0 10 0
   3: 0100007F:1F90 00000000:0000 01 00000000:00000000 00:00000000 00000000     0        0 12348 1 0000000000000000 100 0 0 10 0
"""

# tcp6: IPv4-mapped ::ffff:6.6.6.6 (words little-endian) — 06060606 in word4
PROC_NET_TCP6 = """\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:1F90 0000000000000000FFFF000006060606:1B6C 01 00000000:00000000 00:00000000 00000000     0        0 12349 1 0000000000000000 100 0 0 10 0
"""


class ProtectParseTests(unittest.TestCase):
    def test_hex_ip_v4(self):
        self.assertEqual(agent._hex_ip_v4("0100007F"), "127.0.0.1")
        self.assertEqual(agent._hex_ip_v4("06060606"), "6.6.6.6")
        self.assertIsNone(agent._hex_ip_v4("zz"))
        self.assertIsNone(agent._hex_ip_v4("123"))

    def test_hex_ip_v6_mapped(self):
        ip = agent._hex_ip_v6("0000000000000000FFFF000006060606")
        self.assertIsNotNone(ip)
        self.assertEqual(agent._normalize_ip(ip), "6.6.6.6")

    def test_normalize_ip_v4_passthrough(self):
        self.assertEqual(agent._normalize_ip("8.8.8.8"), "8.8.8.8")

    def test_parse_proc_net_filters(self):
        conns = agent.parse_proc_net(PROC_NET_TCP, proto="tcp")
        remotes = {(c["raddr"], c["rport"]) for c in conns}
        # LISTEN (0A) row skipped; remote 0.0.0.0 row skipped
        self.assertIn(("6.6.6.6", 7020), remotes)
        self.assertIn(("8.8.8.8", 443), remotes)
        self.assertEqual(len(conns), 2)

    def test_parse_proc_net_tcp6(self):
        conns = agent.parse_proc_net(PROC_NET_TCP6, proto="tcp6")
        self.assertEqual(len(conns), 1)
        self.assertEqual(conns[0]["raddr"], "6.6.6.6")
        self.assertEqual(conns[0]["rport"], 7020)

    def test_parse_proc_net_never_raises(self):
        for bad in ("", None, "garbage\nlines\nwithout\nenough", "x"):
            self.assertEqual(agent.parse_proc_net(bad), [])  # type: ignore[arg-type]

    def test_read_local_connections_never_raises(self):
        # Windows pe /proc missing -> empty list, no exception
        self.assertIsInstance(agent.read_local_connections(), list)


class ProtectBlocklistTests(unittest.TestCase):
    def test_check_ip_exact_and_cidr(self):
        entries = ["6.6.6.6", "10.0.0.0/8"]
        self.assertEqual(agent.check_ip("6.6.6.6", entries), "6.6.6.6")
        self.assertEqual(agent.check_ip("10.1.2.3", entries), "10.0.0.0/8")
        self.assertIsNone(agent.check_ip("8.8.8.8", entries))

    def test_check_ip_ignores_domain_entries(self):
        self.assertIsNone(agent.check_ip("6.6.6.6", ["evil.example"]))

    def test_check_ip_junk_never_raises(self):
        for bad in ("", "not-an-ip", None, "999.999.999.999"):
            self.assertIsNone(agent.check_ip(bad, ["6.6.6.6"]))  # type: ignore[arg-type]

    def test_check_connections_hits(self):
        conns = agent.parse_proc_net(PROC_NET_TCP, proto="tcp")
        res = agent.check_connections(conns, ["6.6.6.6"])
        self.assertTrue(res["ok"])
        self.assertEqual(res["checked"], 2)
        self.assertEqual(len(res["hits"]), 1)
        self.assertEqual(res["hits"][0]["raddr"], "6.6.6.6")
        self.assertEqual(res["hits"][0]["matched"], "6.6.6.6")

    def test_check_connections_clean(self):
        conns = agent.parse_proc_net(PROC_NET_TCP, proto="tcp")
        res = agent.check_connections(conns, ["9.9.9.9"])
        self.assertTrue(res["ok"])
        self.assertEqual(res["hits"], [])

    def test_check_connections_never_raises(self):
        self.assertFalse(agent.check_connections(None, None)["ok"] is None)  # shape
        res = agent.check_connections(["junk"], ["6.6.6.6"])  # type: ignore[list-item]
        self.assertTrue(res["ok"])
        self.assertEqual(res["hits"], [])

    def test_blocklist_cache_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bl.json"
            agent.save_blocklist_cache(["6.6.6.6", "8.8.8.8"], p)
            entries = agent.load_blocklist_cache(p)
            self.assertEqual(sorted(entries), ["6.6.6.6", "8.8.8.8"])

    def test_blocklist_cache_missing_and_corrupt(self):
        self.assertEqual(agent.load_blocklist_cache(Path("Z:/nope.json")), [])
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bl.json"
            p.write_text("{broken", encoding="utf-8")
            self.assertEqual(agent.load_blocklist_cache(p), [])

    def test_fetch_blocklist_falls_back_to_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bl.json"
            agent.save_blocklist_cache(["6.6.6.6"], p)
            orig = agent.load_blocklist_cache
            agent.load_blocklist_cache = lambda path=p: ["6.6.6.6"]
            try:
                # unreachable PC + token present -> cache fallback
                res = agent.fetch_blocklist({"pc_url": "http://127.0.0.1:1", "token": "t"})
            finally:
                agent.load_blocklist_cache = orig
            self.assertTrue(res["ok"])
            self.assertEqual(res["source"], "cache")
            self.assertEqual(res["entries"], ["6.6.6.6"])

    def test_fetch_blocklist_no_token_no_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            orig = agent.load_blocklist_cache
            agent.load_blocklist_cache = lambda path=None: []
            try:
                res = agent.fetch_blocklist({"pc_url": "http://127.0.0.1:1", "token": ""})
            finally:
                agent.load_blocklist_cache = orig
            self.assertFalse(res["ok"])
            self.assertEqual(res["source"], "none")
            self.assertIn("error", res)

    def test_protect_snapshot_never_raises(self):
        res = agent.protect_snapshot({"pc_url": "http://127.0.0.1:1", "token": ""})
        for key in ("ok", "checked", "entries", "hits"):
            self.assertIn(key, res)


if __name__ == "__main__":
    unittest.main()
