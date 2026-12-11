"""Unit tests for the local risk-score history and the /api/history route.

Run: python -m unittest tests.test_history -v
"""
import json
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

from cybershield.analysis import history
from cybershield.dashboard.server import route_api


class HistoryFileTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-history-")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "risk_history.jsonl"

    def test_record_and_read_roundtrip(self) -> None:
        res = history.record_reading(
            {"score": 42, "level": "medium", "alerts": 3}, path=self.path
        )
        self.assertTrue(res["ok"])
        self.assertEqual(res["score"], 42)
        out = history.read_history(path=self.path)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["readings"]), 1)
        reading = out["readings"][0]
        self.assertEqual(reading["score"], 42)
        self.assertEqual(reading["level"], "medium")
        self.assertEqual(reading["alerts"], 3)
        datetime.fromisoformat(reading["time"])  # ISO-8601, must not raise
        # exactly one valid JSON line on disk
        lines = self.path.read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 1)
        json.loads(lines[0])

    def test_record_auto_time_and_clamps_score(self) -> None:
        high = history.record_reading({"score": 150}, path=self.path)
        self.assertTrue(high["ok"])
        self.assertEqual(high["score"], 100)
        datetime.fromisoformat(high["time"])  # time auto-filled
        low = history.record_reading({"score": -5}, path=self.path)
        self.assertTrue(low["ok"])
        self.assertEqual(low["score"], 0)
        scores = [r["score"] for r in history.read_history(path=self.path)["readings"]]
        self.assertEqual(scores, [100, 0])

    def test_read_chronological_order_and_limit(self) -> None:
        for i in range(10):
            history.record_reading(
                {"score": i, "time": f"2026-01-01T00:{i:02d}:00+00:00"},
                path=self.path,
            )
        out = history.read_history(limit=4, path=self.path)
        self.assertTrue(out["ok"])
        self.assertEqual([r["score"] for r in out["readings"]], [6, 7, 8, 9])
        times = [r["time"] for r in out["readings"]]
        self.assertEqual(times, sorted(times))  # chronological

    def test_corrupt_line_skipped(self) -> None:
        good1 = json.dumps({"time": "2026-01-01T00:00:00+00:00", "score": 10})
        good2 = json.dumps({"time": "2026-01-01T00:01:00+00:00", "score": 20})
        self.path.write_text(
            good1 + "\n" + "{not json at all!!\n\n" + good2 + "\n", encoding="utf-8"
        )
        out = history.read_history(path=self.path)
        self.assertTrue(out["ok"])
        self.assertEqual([r["score"] for r in out["readings"]], [10, 20])

    def test_missing_file_read_is_ok_empty(self) -> None:
        out = history.read_history(path=self.path)
        self.assertTrue(out["ok"])
        self.assertEqual(out["readings"], [])

    def test_record_bad_input_never_raises(self) -> None:
        for bad in ({"score": "abc"}, {"score": None}, {"nope": 1}, "dict?", None, [1]):
            res = history.record_reading(bad, path=self.path)  # must not raise
            self.assertFalse(res["ok"], msg=repr(bad))
            self.assertIn("error", res)
        self.assertFalse(self.path.exists())  # nothing bad was written

    def test_record_failure_returns_ok_false(self) -> None:
        # a directory where the file should be -> OSError captured, no raise
        blocked = self.path
        blocked.mkdir(parents=True, exist_ok=True)
        res = history.record_reading({"score": 10}, path=blocked)
        self.assertFalse(res["ok"])
        self.assertIn("error", res)


class TrendTests(unittest.TestCase):
    def test_trend_empty(self) -> None:
        self.assertEqual(history.trend([]), {"ok": True, "points": []})

    def test_trend_caps_at_buckets_and_clamps_scores(self) -> None:
        base = datetime(2026, 1, 1, 0, 0, 0)
        readings = [
            {
                "time": base.replace(
                    minute=i % 60, hour=i // 60
                ).isoformat() + "+00:00",
                "score": (i * 13) % 130 - 15,  # deliberately out of range
            }
            for i in range(100)
        ]
        out = history.trend(readings, buckets=10)
        self.assertTrue(out["ok"])
        points = out["points"]
        self.assertLessEqual(len(points), 10)
        self.assertGreater(len(points), 1)
        for p in points:
            self.assertIn("time", p)
            self.assertIsInstance(p["score"], int)
            self.assertGreaterEqual(p["score"], 0)
            self.assertLessEqual(p["score"], 100)
        times = [p["time"] for p in points]
        self.assertEqual(times, sorted(times))  # chronological
        self.assertEqual(points[0]["time"], readings[0]["time"])  # first kept
        self.assertEqual(points[-1]["time"], readings[-1]["time"])  # last kept

    def test_trend_keeps_all_when_under_buckets(self) -> None:
        readings = [
            {"time": "2026-01-01T00:00:00+00:00", "score": 5},
            {"time": "2026-01-01T00:01:00+00:00", "score": 50},
            {"time": "2026-01-01T00:02:00+00:00", "score": 95},
        ]
        out = history.trend(readings, buckets=24)
        self.assertEqual([p["score"] for p in out["points"]], [5, 50, 95])

    def test_trend_skips_unusable_scores(self) -> None:
        readings = [
            {"time": "a", "score": 10},
            {"time": "b", "score": "abc"},
            {"time": "c", "score": 20},
        ]
        out = history.trend(readings, buckets=24)
        self.assertTrue(out["ok"])
        self.assertEqual([p["score"] for p in out["points"]], [10, 20])


class DailySummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-history-")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "risk_history.jsonl"

    def test_grouping_by_utc_day(self) -> None:
        rows = [
            ("2026-03-01T10:00:00+00:00", 10),
            ("2026-03-01T15:00:00+00:00", 30),
            ("2026-03-02T09:00:00+00:00", 50),
            ("2026-03-02T23:00:00+00:00", 70),
            ("2026-03-03T01:00:00+00:00", 100),
        ]
        for when, score in rows:
            history.record_reading({"score": score, "time": when}, path=self.path)
        out = history.daily_summary(path=self.path)
        self.assertTrue(out["ok"])
        days = out["days"]
        self.assertEqual([d["date"] for d in days],
                         ["2026-03-01", "2026-03-02", "2026-03-03"])
        self.assertEqual(
            (days[0]["min"], days[0]["max"], days[0]["avg"], days[0]["count"]),
            (10, 30, 20, 2),
        )
        self.assertEqual(
            (days[1]["min"], days[1]["max"], days[1]["avg"], days[1]["count"]),
            (50, 70, 60, 2),
        )
        self.assertEqual(
            (days[2]["min"], days[2]["max"], days[2]["avg"], days[2]["count"]),
            (100, 100, 100, 1),
        )

    def test_daily_summary_capped_at_14_days(self) -> None:
        for day in range(20):
            history.record_reading(
                {"score": day, "time": f"2026-01-{day + 1:02d}T00:00:00+00:00"},
                path=self.path,
            )
        out = history.daily_summary(path=self.path)
        self.assertTrue(out["ok"])
        self.assertEqual(len(out["days"]), 14)
        self.assertEqual(out["days"][-1]["date"], "2026-01-20")  # most recent kept

    def test_daily_summary_missing_file(self) -> None:
        out = history.daily_summary(path=self.path)
        self.assertTrue(out["ok"])
        self.assertEqual(out["days"], [])


class ApiHistoryRouteTests(unittest.TestCase):
    """route_api is a pure-ish helper (tests/test_dashboard.py pattern)."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-history-")
        self.addCleanup(tmp.cleanup)
        # point the default path at a temp file so the route reads test data
        self._old_path = history.HISTORY_PATH
        history.HISTORY_PATH = Path(tmp.name) / "risk_history.jsonl"
        self.addCleanup(setattr, history, "HISTORY_PATH", self._old_path)

    def test_history_route_shape_and_limit(self) -> None:
        for i in range(6):
            history.record_reading({"score": i * 10, "level": "ok"})
        code, payload = route_api("GET", "/api/history?limit=3")
        self.assertEqual(code, 200)
        self.assertTrue(payload["ok"])
        self.assertEqual(len(payload["readings"]), 3)
        self.assertEqual([r["score"] for r in payload["readings"]], [30, 40, 50])
        self.assertIsInstance(payload["trend"], dict)
        points = payload["trend"]["points"]
        self.assertIsInstance(points, list)
        self.assertLessEqual(len(points), 3)
        for p in points:
            self.assertIn("time", p)
            self.assertGreaterEqual(p["score"], 0)
            self.assertLessEqual(p["score"], 100)

    def test_history_route_default_and_bad_limit(self) -> None:
        for target in ("/api/history", "/api/history?limit=abc",
                       "/api/history?limit=-5", "/api/history?limit=99999"):
            code, payload = route_api("GET", target)
            self.assertEqual(code, 200, msg=target)
            self.assertTrue(payload["ok"], msg=target)
            self.assertIsInstance(payload["readings"], list)
            self.assertIsInstance(payload["trend"]["points"], list)
            self.assertLessEqual(len(payload["readings"]), 500)

    def test_history_route_wrong_method_is_not_ours(self) -> None:
        self.assertIsNone(route_api("POST", "/api/history"))


class DashboardPayloadHistoryTests(unittest.TestCase):
    def test_build_payload_contains_history_points(self) -> None:
        from cybershield.dashboard import build_payload

        payload = build_payload()  # must not raise
        hist = payload.get("history")
        self.assertIsInstance(hist, dict)
        self.assertIsInstance(hist.get("points"), list)
        for p in hist["points"]:
            self.assertIn("time", p)
            self.assertGreaterEqual(p["score"], 0)
            self.assertLessEqual(p["score"], 100)
        json.dumps(payload)  # still JSON-serialisable


if __name__ == "__main__":
    unittest.main()
