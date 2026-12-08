"""Smoke tests for the risk scoring engine (run: python -m unittest discover -s tests)."""
import unittest

from cybershield.analysis.risk import score_listening_ports, score_new_connections, score_snapshot


class RiskTests(unittest.TestCase):
    def test_exposed_rdp_scores_high(self):
        findings = score_listening_ports(
            [{"port": 3389, "address": "0.0.0.0", "process": "svchost.exe"}]
        )
        self.assertTrue(any("3389" in f.title for f in findings))
        self.assertGreaterEqual(sum(f.points for f in findings), 20)

    def test_loopback_service_is_not_flagged(self):
        findings = score_listening_ports(
            [{"port": 3389, "address": "127.0.0.1", "process": "svchost.exe"}]
        )
        self.assertEqual(findings, [])

    def test_unknown_port_ignored(self):
        self.assertEqual(
            score_listening_ports([{"port": 49777, "address": "0.0.0.0", "process": "app.exe"}]),
            [],
        )

    def test_new_connection_to_unknown_host(self):
        findings = score_new_connections(
            [{"pid": 1, "process": "evil.exe", "laddr": "1.2.3.4:5", "raddr": "9.9.9.9:4444"}],
            allowlist=[],
        )
        self.assertEqual(len(findings), 1)
        self.assertIn("9.9.9.9", findings[0].title)

    def test_allowlisted_connection_ignored(self):
        findings = score_new_connections(
            [{"pid": 1, "process": "x", "laddr": "-", "raddr": "10.0.0.5:443"}],
            allowlist=["10.0.0.5"],
        )
        self.assertEqual(findings, [])

    def test_score_is_capped_and_severity_mapped(self):
        listening = [
            {"port": p, "address": "0.0.0.0", "process": "s"}
            for p in (23, 21, 445, 3389, 5900, 5985, 22, 135, 139)
        ]
        report = score_snapshot(listening)
        self.assertLessEqual(report.score, 100)
        self.assertEqual(report.severity, "critical")

    def test_clean_device_is_ok(self):
        report = score_snapshot([{"port": 49777, "address": "127.0.0.1", "process": "x"}])
        self.assertEqual(report.score, 0)
        self.assertEqual(report.severity, "ok")


if __name__ == "__main__":
    unittest.main()
