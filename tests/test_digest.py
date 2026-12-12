"""Unit tests for the security digest (cybershield.reporting.digest).

Every path is a tempfile — the real ``reports/`` directory is never
written to (only read-free, fully patched / temp-seeded).

Run: python -m unittest tests.test_digest -v
"""
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cybershield.analysis import history
from cybershield.reporting import digest

# 12 in-window alerts — all 5 levels covered (critical 3, high 3, medium 2,
# low 2, info 2). Index 5 carries an XSS payload to prove HTML escaping.
IN_WINDOW_LEVELS = [
    "critical", "high", "medium", "low", "info",
    "critical", "high", "medium", "low", "info",
    "critical", "high",
]
XSS_INDEX = 5
XSS_PAYLOAD = "<script>alert(1)</script>"


def _empty_data():
    return {
        "ok": True,
        "generated_at": "2026-12-12T00:00:00+00:00",
        "period_hours": 24,
        "alerts": {
            "total": 0,
            "by_level": {lvl: 0 for lvl in digest.LEVELS},
            "recent": [],
        },
        "risk": {
            "latest": None,
            "latest_level": None,
            "avg_24h": None,
            "max_24h": None,
            "daily": [],
        },
    }


def _seed(root: Path):
    """Write a temp alerts.jsonl + risk_history.jsonl; return (alerts, history)."""
    now = datetime.now(timezone.utc)
    alerts_path = root / "alerts.jsonl"
    history_path = root / "risk_history.jsonl"

    lines = []
    for i, lvl in enumerate(IN_WINDOW_LEVELS):
        when = (now - timedelta(minutes=120 - i)).isoformat()
        if i == XSS_INDEX:
            msg = f"{XSS_PAYLOAD} suspicious.exe #{i}"
        else:
            msg = f"{lvl} event {i}"
        lines.append(json.dumps({"time": when, "level": lvl, "message": msg}))
        if i == XSS_INDEX:
            lines.append("{corrupt line in the middle!!")  # must be skipped
    # old alert, outside the 24h window -> excluded
    lines.append(json.dumps({
        "time": (now - timedelta(hours=48)).isoformat(),
        "level": "critical",
        "message": "ancient alert",
    }))
    # unparseable timestamp -> skipped
    lines.append(json.dumps({
        "time": "not-a-timestamp",
        "level": "high",
        "message": "bad time",
    }))
    alerts_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # history: one old reading (48h) + four in-window readings + junk
    history.record_reading(
        {"score": 99, "level": "critical",
         "time": (now - timedelta(hours=48)).isoformat()},
        path=history_path,
    )
    for i, score in enumerate([10, 20, 30, 40]):
        when = (now - timedelta(hours=3) + timedelta(minutes=20 * i)).isoformat()
        history.record_reading(
            {"score": score, "level": "medium" if score == 40 else "ok",
             "time": when},
            path=history_path,
        )
    with history_path.open("a", encoding="utf-8") as fh:
        fh.write("{broken history line\n")
        # unparseable time -> must be skipped (would become "latest" otherwise)
        fh.write(json.dumps({"time": "nope", "score": 77, "level": "high"}) + "\n")
    return alerts_path, history_path


class BuildDataTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-digest-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.alerts_path, self.history_path = _seed(self.root)
        self.data = digest.build_data(
            alerts_path=self.alerts_path, history_path=self.history_path
        )

    def test_ok_shape_and_generated_at(self) -> None:
        self.assertTrue(self.data["ok"], self.data)
        self.assertEqual(self.data["period_hours"], 24)
        datetime.fromisoformat(self.data["generated_at"])  # must not raise
        self.assertEqual(set(self.data["alerts"]["by_level"]), set(digest.LEVELS))

    def test_alerts_total_and_by_level_counts(self) -> None:
        alerts = self.data["alerts"]
        # 12 in-window; old alert + corrupt line + bad-time alert excluded
        self.assertEqual(alerts["total"], 12)
        self.assertEqual(
            alerts["by_level"],
            {"critical": 3, "high": 3, "medium": 2, "low": 2, "info": 2},
        )
        # all five keys present with int values (0 default behaviour)
        for lvl in digest.LEVELS:
            self.assertIn(lvl, alerts["by_level"])
            self.assertIsInstance(alerts["by_level"][lvl], int)

    def test_recent_capped_at_10_and_chronological(self) -> None:
        recent = self.data["alerts"]["recent"]
        self.assertEqual(len(recent), 10)  # capped
        times = [datetime.fromisoformat(a["time"]) for a in recent]
        self.assertEqual(times, sorted(times))  # chronological
        # last 10 of the 12 in-window alerts (oldest two dropped)
        self.assertEqual(recent[0]["message"], "medium event 2")
        self.assertEqual(recent[-1]["message"], "high event 11")
        for a in recent:
            self.assertEqual(set(a), {"time", "level", "message"})

    def test_risk_latest_avg_max_and_daily(self) -> None:
        risk = self.data["risk"]
        self.assertEqual(risk["latest"], 40)  # bad-time "nope" row skipped
        self.assertEqual(risk["latest_level"], "medium")
        # in-window scores: 10, 20, 30, 40 (old 99 excluded)
        self.assertEqual(risk["avg_24h"], 25)
        self.assertEqual(risk["max_24h"], 40)
        daily = risk["daily"]
        self.assertIsInstance(daily, list)
        self.assertGreaterEqual(len(daily), 2)  # today-ish + 48h-ago day
        dates = [d["date"] for d in daily]
        self.assertEqual(dates, sorted(dates))
        for d in daily:
            for key in ("date", "min", "max", "avg", "count"):
                self.assertIn(key, d)

    def test_missing_files_ok_true_with_zeros(self) -> None:
        missing = self.root / "does-not-exist"
        data = digest.build_data(
            alerts_path=missing / "alerts.jsonl",
            history_path=missing / "risk_history.jsonl",
        )
        self.assertTrue(data["ok"], data)
        self.assertEqual(data["alerts"]["total"], 0)
        self.assertEqual(data["alerts"]["recent"], [])
        for lvl in digest.LEVELS:
            self.assertEqual(data["alerts"]["by_level"][lvl], 0)
        self.assertIsNone(data["risk"]["latest"])
        self.assertIsNone(data["risk"]["latest_level"])
        self.assertIsNone(data["risk"]["avg_24h"])
        self.assertIsNone(data["risk"]["max_24h"])
        self.assertEqual(data["risk"]["daily"], [])

    def test_hours_window_excludes_older_rows(self) -> None:
        # everything seeded is >= ~1.8h old -> hours=1 keeps only junk out
        data = digest.build_data(
            hours=1,
            alerts_path=self.alerts_path,
            history_path=self.history_path,
        )
        self.assertTrue(data["ok"], data)
        self.assertEqual(data["period_hours"], 1)
        self.assertEqual(data["alerts"]["total"], 0)
        self.assertEqual(data["alerts"]["recent"], [])
        self.assertIsNone(data["risk"]["avg_24h"])
        self.assertIsNone(data["risk"]["max_24h"])
        # latest is independent of the window (last valid reading)
        self.assertEqual(data["risk"]["latest"], 40)

    def test_corrupt_datetime_inputs_never_raise(self) -> None:
        alerts = self.root / "bad-alerts.jsonl"
        history_path = self.root / "bad-history.jsonl"
        alerts.write_text(
            "totally broken line\n"
            + json.dumps({"time": 42, "level": "high", "message": "x"}) + "\n"
            + json.dumps({"time": "yesterday-ish", "level": "low"}) + "\n"
            + json.dumps({"level": "info", "message": "no time at all"}) + "\n",
            encoding="utf-8",
        )
        history_path.write_text(
            "nope\n"
            + json.dumps({"time": "not a date", "score": 10}) + "\n"
            + json.dumps({"score": 20}) + "\n",
            encoding="utf-8",
        )
        data = digest.build_data(alerts_path=alerts, history_path=history_path)
        self.assertTrue(data["ok"], data)
        self.assertEqual(data["alerts"]["total"], 0)
        self.assertEqual(data["alerts"]["recent"], [])
        self.assertIsNone(data["risk"]["latest"])
        self.assertIsNone(data["risk"]["avg_24h"])
        self.assertEqual(data["risk"]["daily"], [])
        # rendering this empty/garbage-derived data must not raise either
        page = digest.render_html(data)
        self.assertIn("Security Digest", page)


class RenderHtmlTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-digest-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        alerts_path, history_path = _seed(root)
        self.data = digest.build_data(
            alerts_path=alerts_path, history_path=history_path
        )
        self.assertTrue(self.data["ok"], self.data)
        self.page = digest.render_html(self.data)

    def test_required_sections_present(self) -> None:
        for needle in ("Security Digest", "Daily risk", "Recent alerts"):
            self.assertIn(needle, self.page)

    def test_alert_messages_html_escaped(self) -> None:
        self.assertNotIn(XSS_PAYLOAD, self.page)  # raw payload never lands
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", self.page)
        self.assertIn("suspicious.exe", self.page)  # but text still readable

    def test_no_external_assets(self) -> None:
        low = self.page.lower()
        self.assertNotIn("<script src", low)
        self.assertNotIn("<link ", low)
        self.assertNotIn("http://", low)
        self.assertNotIn("https://", low)
        # fully inline: one <style> block, zero external references
        self.assertIn("<style>", self.page)

    def test_severity_colors_and_dark_theme(self) -> None:
        self.assertIn("#121212", self.page)   # background
        self.assertIn("#1e1e1e", self.page)   # cards
        self.assertIn("#e74c3c", self.page)   # critical/high
        self.assertIn("#f39c12", self.page)   # medium
        self.assertIn("#3498db", self.page)   # low/info
        self.assertIn("#2ecc71", self.page)   # ok / bars

    def test_extras_card_rendered(self) -> None:
        page = digest.render_html(
            self.data,
            extras=[{
                "title": "Integrity (FIM)",
                "rows": [
                    {"label": "Scanned files", "value": "128"},
                    {"label": "Changed", "value": "0"},
                ],
            }],
        )
        self.assertIn("Integrity (FIM)", page)
        self.assertIn("Scanned files", page)
        self.assertIn("128", page)

    def test_extras_values_escaped_too(self) -> None:
        page = digest.render_html(
            self.data,
            extras=[{
                "title": "Notes",
                "rows": [{"label": "n", "value": "<b>bold</b>"}],
            }],
        )
        self.assertNotIn("<b>bold</b>", page)
        self.assertIn("&lt;b&gt;bold&lt;/b&gt;", page)

    def test_empty_data_renders(self) -> None:
        page = digest.render_html(_empty_data())
        self.assertIn("Security Digest", page)
        self.assertIn("Daily risk", page)
        self.assertIn("Recent alerts", page)
        low = page.lower()
        self.assertNotIn("http://", low)
        self.assertNotIn("https://", low)


class GenerateTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-digest-")
        self.addCleanup(tmp.cleanup)
        self.out_dir = Path(tmp.name) / "reports"

    def test_generate_writes_file(self) -> None:
        with mock.patch.object(digest, "build_data", return_value=_empty_data()):
            res = digest.generate(out_dir=self.out_dir)
        self.assertTrue(res["ok"], res)
        path = Path(res["path"])
        self.assertTrue(path.is_file())
        self.assertGreater(res["bytes"], 0)
        self.assertTrue(path.name.startswith("digest-"))
        self.assertTrue(path.name.endswith(".html"))
        text = path.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("<!DOCTYPE html"))
        self.assertIn("Security Digest", text)
        # atomic write: no tmp leftovers
        self.assertEqual(
            [p.name for p in self.out_dir.iterdir()], [path.name]
        )

    def test_generate_never_raises_on_empty_data(self) -> None:
        with mock.patch.object(digest, "build_data", return_value=_empty_data()):
            res = digest.generate(
                out_dir=self.out_dir,
                extras=[{"title": "Extra", "rows": [{"label": "L", "value": "V"}]}],
            )
        self.assertTrue(res["ok"], res)
        text = Path(res["path"]).read_text(encoding="utf-8")
        self.assertIn("Extra", text)
        self.assertIn("<!DOCTYPE html", text)

    def test_generate_bad_hours_and_unusable_outdir(self) -> None:
        # unusable out_dir (a file, not a directory) -> ok False, no raise
        blocker = self.out_dir.parent / "blocker.txt"
        blocker.write_text("not a dir", encoding="utf-8")
        with mock.patch.object(digest, "build_data", return_value=_empty_data()):
            res = digest.generate(hours="abc", out_dir=blocker)
        self.assertFalse(res["ok"])
        self.assertIn("error", res)

    def test_generate_propagates_build_failure(self) -> None:
        with mock.patch.object(
            digest, "build_data", return_value={"ok": False, "error": "boom"}
        ):
            res = digest.generate(out_dir=self.out_dir)
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "boom")
        self.assertFalse(self.out_dir.exists())  # nothing was written


if __name__ == "__main__":
    unittest.main()
