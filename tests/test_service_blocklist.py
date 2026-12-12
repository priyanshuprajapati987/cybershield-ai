"""Tests: blocklist findings wired into the service's evaluate_snapshot."""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cybershield.agent.service import evaluate_snapshot
from cybershield.threats.blocklist import _write_cache


def _snap(conns):
    return {"listening": [], "connections": conns, "top_net": [], "taken_at": "2026-01-01T00:00:00+00:00"}


class BlocklistIntegrationTests(unittest.TestCase):
    def test_blocked_host_connection_raises_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "blocklist.txt"
            _write_cache(cache, {"6.6.6.6": "feodotracker"})
            with mock.patch("cybershield.threats.blocklist.DEFAULT_CACHE_PATH", cache):
                report = evaluate_snapshot(
                    _snap([{"pid": 9, "process": "bad.exe",
                            "laddr": "10.0.0.2:1", "raddr": "6.6.6.6:4444"}])
                )
        self.assertIn("findings", report)
        titles = [f["title"] for f in report["findings"]]
        self.assertTrue(any("6.6.6.6" in t for t in titles), titles)
        hit = next(f for f in report["findings"] if "6.6.6.6" in f["title"])
        self.assertEqual(hit["level"], "high")
        self.assertGreaterEqual(hit["points"], 20)

    def test_clean_connection_no_blocklist_finding(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "blocklist.txt"
            _write_cache(cache, {"6.6.6.6": "feodotracker"})
            with mock.patch("cybershield.threats.blocklist.DEFAULT_CACHE_PATH", cache):
                report = evaluate_snapshot(
                    _snap([{"pid": 9, "process": "ok.exe",
                            "laddr": "10.0.0.2:1", "raddr": "93.184.216.34:443"}])
                )
        titles = [f["title"] for f in report.get("findings", [])]
        self.assertFalse(any("Blocked-host" in t for t in titles), titles)

    def test_missing_cache_never_crashes(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "does-not-exist.txt"
            with mock.patch("cybershield.threats.blocklist.DEFAULT_CACHE_PATH", cache):
                report = evaluate_snapshot(
                    _snap([{"pid": 1, "process": "x", "laddr": "0.0.0.0:1", "raddr": "1.1.1.1:53"}])
                )
        self.assertIn("score", report)
        self.assertIn("findings", report)

    def test_new_conns_also_matched(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp) / "blocklist.txt"
            _write_cache(cache, {"evil.example": "urlhaus"})
            with mock.patch("cybershield.threats.blocklist.DEFAULT_CACHE_PATH", cache):
                report = evaluate_snapshot(
                    _snap([]),
                    new_conns=[{"pid": 3, "process": "curl.exe",
                                "laddr": "10.0.0.2:5", "raddr": "evil.example:80"}],
                )
        titles = [f["title"] for f in report.get("findings", [])]
        self.assertTrue(any("evil.example" in t for t in titles), titles)


if __name__ == "__main__":
    unittest.main()
