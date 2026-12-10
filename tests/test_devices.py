"""Tests for the multi-device registry (temp data dir, no server, no network)."""
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cybershield.dashboard import devices as dev


class DeviceRegistryTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self._old_dir = dev._DATA_DIR
        dev._DATA_DIR = Path(self._tmp.name)

    def tearDown(self):
        dev._DATA_DIR = self._old_dir
        self._tmp.cleanup()

    def test_add_list_remove(self):
        res = dev.add_device("My PC", type="pc", note="desk")
        self.assertTrue(res["ok"], res)
        devs = dev.list_devices()
        self.assertEqual(len(devs), 1)
        self.assertEqual(devs[0]["name"], "My PC")
        self.assertEqual(devs[0]["type"], "pc")

        rid = res["device"]["id"]
        rm = dev.remove_device(rid)
        self.assertTrue(rm["ok"], rm)
        self.assertEqual(dev.list_devices(), [])

    def test_invalid_type_rejected(self):
        res = dev.add_device("Bad", type="toaster")
        self.assertFalse(res["ok"])

    def test_remove_missing(self):
        res = dev.remove_device("nope-123")
        self.assertFalse(res["ok"])

    def test_record_status_marks_online(self):
        rid = dev.add_device("Phone", type="android")["device"]["id"]
        rec = dev.record_status(rid, {"risk": 12})
        self.assertTrue(rec["ok"], rec)
        health = dev.device_health()
        self.assertEqual(health[0]["online"], True)
        self.assertEqual(health[0]["status"]["risk"], 12)

    def test_stale_device_marks_offline(self):
        rid = dev.add_device("Old PC")["device"]["id"]
        # backdate last_seen beyond the threshold
        old = (datetime.now(timezone.utc) - timedelta(seconds=300)).isoformat()
        data = dev._load_unlocked()
        for d in data["devices"]:
            if d["id"] == rid:
                d["last_seen"] = old
        dev._save_unlocked(data)
        health = dev.device_health()
        self.assertEqual(health[0]["online"], False)
        sm = dev.summary()
        self.assertEqual(sm["total"], 1)
        self.assertEqual(sm["offline"], 1)
        self.assertEqual(sm["online"], 0)

    def test_record_status_unknown_device(self):
        res = dev.record_status("ghost", {"x": 1})
        self.assertFalse(res["ok"])

    def test_token_roundtrip(self):
        # get_token() persists; check_token() compares against the stored one
        tok = dev.get_token()
        self.assertTrue(len(tok) >= 16)
        self.assertEqual(dev.get_token(), tok)  # stable across calls
        self.assertTrue(dev.check_token(tok))
        self.assertFalse(dev.check_token("wrong-token"))
        self.assertFalse(dev.check_token(""))
        # generate_token() is a fresh random value (not the stored one)
        self.assertNotEqual(dev.generate_token(), tok)

    def test_summary_empty(self):
        sm = dev.summary()
        self.assertEqual(sm, {"total": 0, "online": 0, "offline": 0})


if __name__ == "__main__":
    unittest.main()
