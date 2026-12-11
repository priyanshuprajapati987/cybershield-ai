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
        # mock the transport: register saves device_id, report sends status
        calls = []

        def fake_post(url, payload):
            calls.append((url, payload))
            if url.endswith("/api/devices"):
                return {"ok": True, "device": {"id": "dev-1"}}
            return {"ok": True}

        orig = agent._post
        agent._post = fake_post
        try:
            with tempfile.TemporaryDirectory() as tmp:
                agent.DEFAULT_CONFIG = Path(tmp) / "config.json"
                cfg = {"pc_url": "http://pc:8787", "token": "tok"}
                res = agent.register(cfg, name="MyDroid")
                self.assertTrue(res["ok"], res)
                self.assertEqual(cfg["device_id"], "dev-1")
                r2 = agent.report_once(cfg)
                self.assertTrue(r2["ok"], r2)
        finally:
            agent._post = orig
            agent.DEFAULT_CONFIG = Path(__file__).resolve().parents[1] / "android" / "config.json"
        # second call was the ingest with token+device_id+status
        self.assertTrue(calls[1][0].endswith("/api/ingest"))
        body = calls[1][1]
        self.assertEqual(body["token"], "tok")
        self.assertEqual(body["device_id"], "dev-1")
        self.assertIn("risk", body["status"])


if __name__ == "__main__":
    unittest.main()
