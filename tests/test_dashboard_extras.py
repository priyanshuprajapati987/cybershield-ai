"""Tests for the token-authed /api/alerts feed and the Daily risk card.

Route-level tests call ``route_api`` directly (no server, no sockets) and
patch every file touch (token dir, alert source, history path) into temp
locations — the real ``data/`` and ``reports/`` files are never touched.

Run: python -m unittest tests.test_dashboard_extras -v
"""
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cybershield.analysis import history
from cybershield.dashboard import devices
from cybershield.dashboard.server import INDEX_HTML, build_payload, route_api

# Synthetic feed: chronological, most recent last (matches alerts.jsonl order).
ALERTS = [
    {"time": "2026-01-01T00:00:00+00:00", "level": "low", "message": "one"},
    {"time": "2026-01-02T00:00:00+00:00", "level": "medium", "message": "two"},
    {"time": "2026-01-03T00:00:00+00:00", "level": "high", "message": "three"},
    {"time": "2026-01-04T00:00:00+00:00", "level": "critical", "message": "four"},
]


class AlertsRouteTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-alerts-")
        self.addCleanup(tmp.cleanup)
        # keep check_token() away from the real data/devices.token
        self._old_dir = devices._DATA_DIR
        devices._DATA_DIR = Path(tmp.name)
        self.addCleanup(setattr, devices, "_DATA_DIR", self._old_dir)
        self.token = devices.get_token()  # created inside the temp dir
        # never read the real reports/alerts.jsonl
        patcher = mock.patch(
            "cybershield.agent.service.recent_alerts", return_value=list(ALERTS)
        )
        self.recent = patcher.start()
        self.addCleanup(patcher.stop)

    def _get(self, query: str = ""):
        return route_api("GET", "/api/alerts" + query)

    def test_missing_token_401(self) -> None:
        code, payload = self._get()
        self.assertEqual(code, 401)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"], "missing or invalid token")

    def test_wrong_token_401(self) -> None:
        code, payload = self._get("?token=definitely-not-the-token")
        self.assertEqual(code, 401)
        self.assertFalse(payload["ok"])
        self.assertEqual(payload["error"], "missing or invalid token")

    def test_valid_token_200_chronological(self) -> None:
        code, payload = self._get("?token=" + self.token)
        self.assertEqual(code, 200)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["alerts"], ALERTS)  # most recent last
        json.dumps(payload)  # JSON-serialisable

    def test_since_excludes_older_alerts(self) -> None:
        code, payload = self._get(
            "?token=" + self.token + "&since=2026-01-03T00:00:00%2B00:00"
        )
        self.assertEqual(code, 200)
        self.assertEqual(
            [a["message"] for a in payload["alerts"]], ["three", "four"]
        )

    def test_since_unparseable_is_ignored(self) -> None:
        code, payload = self._get("?token=" + self.token + "&since=not-a-timestamp")
        self.assertEqual(code, 200)
        self.assertEqual(len(payload["alerts"]), len(ALERTS))  # filter dropped

    def test_limit_caps_the_list(self) -> None:
        code, payload = self._get("?token=" + self.token + "&limit=2")
        self.assertEqual(code, 200)
        self.assertEqual(
            [a["message"] for a in payload["alerts"]], ["three", "four"]
        )

    def test_limit_bad_value_falls_back_to_default(self) -> None:
        for query in ("?token=" + self.token + "&limit=abc",
                      "?token=" + self.token + "&limit="):
            code, payload = self._get(query)
            self.assertEqual(code, 200, msg=query)
            self.assertEqual(len(payload["alerts"]), len(ALERTS), msg=query)

    def test_limit_hard_cap_200(self) -> None:
        self.recent.return_value = [
            {"time": f"2026-02-{(i // 24) % 28 + 1:02d}T{i % 24:02d}:00:00+00:00",
             "level": "low", "message": str(i)}
            for i in range(250)
        ]
        code, payload = self._get("?token=" + self.token + "&limit=999")
        self.assertEqual(code, 200)
        self.assertEqual(len(payload["alerts"]), 200)
        # chronological tail preserved (most recent last)
        self.assertEqual(payload["alerts"][-1]["message"], "249")

    def test_wrong_method_is_not_ours(self) -> None:
        self.assertIsNone(route_api("POST", "/api/alerts"))

    def test_recent_alerts_failure_returns_500(self) -> None:
        self.recent.side_effect = RuntimeError("boom")
        code, payload = self._get("?token=" + self.token)
        self.assertEqual(code, 500)
        self.assertFalse(payload["ok"])
        self.assertIn("error", payload)


class DailyPayloadTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-daily-")
        self.addCleanup(tmp.cleanup)
        self._old_path = history.HISTORY_PATH
        history.HISTORY_PATH = Path(tmp.name) / "risk_history.jsonl"
        self.addCleanup(setattr, history, "HISTORY_PATH", self._old_path)

    def test_build_payload_has_daily_key_and_is_serialisable(self) -> None:
        payload = build_payload()  # must not raise
        self.assertIn("daily", payload)
        json.dumps(payload)

    def test_daily_summary_shape_from_temp_history(self) -> None:
        rows = [
            ("2026-03-01T10:00:00+00:00", 30),
            ("2026-03-01T15:00:00+00:00", 70),
            ("2026-03-02T09:00:00+00:00", 50),
        ]
        for when, score in rows:
            history.record_reading({"score": score, "time": when})
        payload = build_payload()
        daily = payload["daily"]
        self.assertTrue(daily["ok"])
        days = daily["days"]
        self.assertEqual(len(days), 2)
        for day in days:
            for key in ("date", "min", "max", "avg", "count"):
                self.assertIn(key, day)
            for key in ("min", "max", "avg"):
                self.assertIsInstance(day[key], int)
        self.assertEqual(
            (days[0]["date"], days[0]["min"], days[0]["max"],
             days[0]["avg"], days[0]["count"]),
            ("2026-03-01", 30, 70, 50, 2),
        )
        self.assertEqual(
            (days[1]["date"], days[1]["min"], days[1]["max"],
             days[1]["avg"], days[1]["count"]),
            ("2026-03-02", 50, 50, 50, 1),
        )
        json.dumps(payload)  # still JSON-serialisable

    def test_daily_failure_is_ok_false_empty_days(self) -> None:
        with mock.patch.object(
            history, "daily_summary", side_effect=RuntimeError("boom")
        ):
            payload = build_payload()
        self.assertEqual(payload["daily"], {"ok": False, "days": []})


class IndexHtmlTests(unittest.TestCase):
    def test_daily_risk_card_marker_present(self) -> None:
        self.assertIn("Daily risk", INDEX_HTML)
        self.assertIn("daily-list", INDEX_HTML)
        self.assertIn("renderDaily", INDEX_HTML)
        self.assertIn('renderDaily(d)', INDEX_HTML)  # hooked into render()


if __name__ == "__main__":
    unittest.main()
