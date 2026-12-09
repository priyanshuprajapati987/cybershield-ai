"""Unit tests for the local dashboard payload (no server is started).

Run: python -m unittest tests.test_dashboard -v
"""
import json
import unittest

from cybershield.dashboard import build_payload


class DashboardPayloadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.payload = build_payload()

    def test_top_level_keys_present(self) -> None:
        for key in (
            "generated_at",
            "risk",
            "alerts",
            "protection",
            "connections_count",
            "listening_ports",
        ):
            self.assertIn(key, self.payload)

    def test_payload_is_json_serialisable(self) -> None:
        json.dumps(self.payload)  # must not raise

    def test_generated_at_is_iso_string(self) -> None:
        self.assertIsInstance(self.payload["generated_at"], str)
        # round-trips as ISO-8601
        from datetime import datetime

        datetime.fromisoformat(self.payload["generated_at"])

    def test_risk_section_shape(self) -> None:
        risk = self.payload["risk"]
        self.assertNotIn("error", risk)
        self.assertIsInstance(risk["score"], int)
        self.assertGreaterEqual(risk["score"], 0)
        self.assertLessEqual(risk["score"], 100)
        self.assertIsInstance(risk["severity"], str)
        self.assertIsInstance(risk["findings"], list)
        for finding in risk["findings"]:
            for field in ("level", "points", "title"):
                self.assertIn(field, finding)

    def test_alerts_is_a_list(self) -> None:
        self.assertIsInstance(self.payload["alerts"], list)
        for alert in self.payload["alerts"]:
            self.assertIsInstance(alert, dict)

    def test_protection_section(self) -> None:
        protection = self.payload["protection"]
        self.assertNotIn("error", protection)
        self.assertIn("installed", protection)
        self.assertIn("startup_entry", protection)
        self.assertIn("project_root", protection)

    def test_connections_count_is_non_negative_int(self) -> None:
        count = self.payload["connections_count"]
        self.assertIsInstance(count, int)
        self.assertGreaterEqual(count, 0)

    def test_listening_ports_is_a_list_of_dicts(self) -> None:
        ports = self.payload["listening_ports"]
        self.assertIsInstance(ports, list)
        for port in ports:
            self.assertIsInstance(port, dict)
            self.assertIn("port", port)

    def test_payload_builds_fast(self) -> None:
        import time

        start = time.monotonic()
        build_payload()
        self.assertLess(time.monotonic() - start, 2.0)


if __name__ == "__main__":
    unittest.main()
