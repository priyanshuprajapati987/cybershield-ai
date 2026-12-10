"""Tests for the local threat blocklist (no real network)."""
import tempfile
import unittest
from pathlib import Path

from cybershield.threats.blocklist import (
    check_domain,
    check_host,
    check_ip,
    findings_for_connections,
    normalize_entry,
    parse_hosts,
    parse_ips,
    status,
    update_blocklist,
    _write_cache,
)


class ParseTests(unittest.TestCase):
    def test_parse_hosts_format(self):
        text = (
            "# comment\n"
            "0.0.0.0 evil.example\n"
            "127.0.0.1 malware.example\n"
            "0.0.0.0 localhost\n"
            "0.0.0.0 0.0.0.0\n"
        )
        got = parse_hosts(text)
        self.assertIn("evil.example", got)
        self.assertIn("malware.example", got)
        self.assertNotIn("localhost", got)

    def test_parse_ips_format(self):
        text = "# hdr\n1.2.3.4\nnot-an-ip\n5.6.7.8:8080\n127.0.0.1\n"
        got = parse_ips(text)
        self.assertIn("1.2.3.4", got)
        self.assertIn("127.0.0.1", got)
        # strict parser: non-plain-IP tokens (ports, hostnames) are skipped
        self.assertNotIn("5.6.7.8", got)
        self.assertNotIn("not-an-ip", got)

    def test_normalize(self):
        self.assertEqual(normalize_entry("  EVIL.Example  "), "evil.example")
        self.assertEqual(normalize_entry("1.2.3.4"), "1.2.3.4")
        self.assertEqual(normalize_entry(""), "")
        self.assertEqual(normalize_entry("not a host"), "")


class UpdateTests(unittest.TestCase):
    def test_unreachable_source_fails_gracefully(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blocklist.txt"
            res = update_blocklist(
                sources=[{"name": "dead", "url": "http://127.0.0.1:1/x.txt", "type": "ips"}],
                timeout=1,
                cache_path=path,
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["sources_ok"], [])
            self.assertEqual(len(res["sources_failed"]), 1)

    def test_disabled_source_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blocklist.txt"
            res = update_blocklist(
                sources=[{"name": "off", "url": "http://127.0.0.1:1/x", "type": "ips", "enabled": False}],
                timeout=1,
                cache_path=path,
            )
            self.assertFalse(res["ok"])  # nothing fetched at all
            self.assertEqual(res["sources_failed"], [])

    def test_status_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "blocklist.txt"
            st = status(cache_path=path)
            self.assertIn("path", st)
            self.assertIn("entries", st)
            self.assertIn("sources", st)


class LookupTests(unittest.TestCase):
    def _cache(self, tmp: str) -> Path:
        path = Path(tmp) / "blocklist.txt"
        _write_cache(path, {"1.2.3.4": "feodotracker", "bad.example": "urlhaus"})
        return path

    def test_check_ip_hit_and_miss(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._cache(tmp)
            hit = check_ip("1.2.3.4", cache_path=path)
            miss = check_ip("9.9.9.9", cache_path=path)
            self.assertTrue(hit["blocked"])
            self.assertFalse(miss["blocked"])

    def test_check_domain_hit(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._cache(tmp)
            self.assertTrue(check_domain("bad.example", cache_path=path)["blocked"])
            self.assertFalse(check_domain("good.example", cache_path=path)["blocked"])

    def test_check_host_autodetect_and_port_strip(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._cache(tmp)
            self.assertTrue(check_host("1.2.3.4:4444", cache_path=path)["blocked"])
            self.assertTrue(check_host("BAD.example", cache_path=path)["blocked"])
            self.assertFalse(check_host("ok.example", cache_path=path)["blocked"])

    def test_findings_shape(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self._cache(tmp)
            conns = [
                {"pid": 5, "process": "x.exe", "laddr": "10.0.0.2:1", "raddr": "1.2.3.4:4444"},
                {"pid": 6, "process": "y.exe", "laddr": "10.0.0.2:1", "raddr": "9.9.9.9:80"},
            ]
            findings = findings_for_connections(conns, cache_path=path)
            self.assertEqual(len(findings), 1)
            f = findings[0]
            for key in ("level", "points", "title", "detail", "action"):
                self.assertIn(key, f)
            self.assertIn("1.2.3.4", f["title"])


if __name__ == "__main__":
    unittest.main()
