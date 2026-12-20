"""Unit tests for the incident report (cybershield.reporting.incident).

Temp paths only — the real ``reports/`` directory is never written to.

Run: python -m unittest tests.test_incident -v
"""
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from cybershield.reporting import incident


def _empty_data():
    return {
        "ok": True,
        "generated_at": "2026-12-20T00:00:00+00:00",
        "period_hours": 24,
        "alerts": {
            "total": 0,
            "by_level": {lvl: 0 for lvl in incident.LEVELS},
            "recent": [],
        },
        "risk": {"latest": None, "latest_level": None,
                 "avg_period": None, "max_period": None},
        "eventlog": {"ok": False, "error": "not available", "findings": []},
        "fim": {"ok": False, "error": "not available", "findings": []},
        "quarantine": {"ok": False, "items": []},
        "blocklist": {"ok": False, "entries": 0},
        "policy": {"ok": False, "total": 0},
        "finding_count": 0,
    }


def _seed(root: Path):
    """Temp alerts.jsonl + risk_history.jsonl banao -> (alerts_path, history_path)."""
    now = datetime.now(timezone.utc)
    alerts_path = root / "alerts.jsonl"
    history_path = root / "risk_history.jsonl"

    lines = []
    for i, lvl in enumerate(["critical", "high", "medium", "low", "info"] * 2):
        when = (now - timedelta(minutes=30 - i * 5)).isoformat()
        msg = ("<script>alert(1)</script> evil.exe" if i == 0 else f"{lvl} event {i}")
        lines.append(json.dumps({"time": when, "level": lvl, "message": msg}))
    # old alert (outside window) + corrupt line
    lines.append(json.dumps({
        "time": (now - timedelta(hours=48)).isoformat(),
        "level": "critical",
        "message": "ancient",
    }))
    lines.append("{broken!!")
    alerts_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    history.record_reading(
        {"score": 55, "level": "medium",
         "time": (now - timedelta(hours=48)).isoformat()},
        path=history_path,
    )
    for score in (10, 40, 70):
        history.record_reading(
            {"score": score, "level": "ok" if score < 40 else "medium",
             "time": (now - timedelta(hours=1)).isoformat()},
            path=history_path,
        )
    return alerts_path, history_path


# history import for _seed (mirrors digest tests)
from cybershield.analysis import history  # noqa: E402


class BuildDataTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-incident-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.alerts_path, self.history_path = _seed(self.root)
        self.data = incident.build_data(
            alerts_path=self.alerts_path, history_path=self.history_path
        )

    def test_ok_shape(self) -> None:
        self.assertTrue(self.data["ok"], self.data)
        self.assertEqual(self.data["period_hours"], 24)
        datetime.fromisoformat(self.data["generated_at"])  # must not raise
        for key in ("alerts", "risk", "eventlog", "fim",
                    "quarantine", "blocklist", "policy"):
            self.assertIn(key, self.data)

    def test_alerts_count_and_levels(self) -> None:
        alerts = self.data["alerts"]
        self.assertEqual(alerts["total"], 10)  # 5 old? no: 10 in-window
        self.assertEqual(
            alerts["by_level"],
            {"critical": 2, "high": 2, "medium": 2, "low": 2, "info": 2},
        )

    def test_risk_latest_and_avg(self) -> None:
        risk = self.data["risk"]
        self.assertEqual(risk["latest"], 70)  # last valid reading
        # in-window scores: 10, 40, 70 (55 is 48h old)
        self.assertEqual(risk["avg_period"], 40)
        self.assertEqual(risk["max_period"], 70)

    def test_missing_files_ok(self) -> None:
        data = incident.build_data(
            alerts_path=self.root / "nope.jsonl",
            history_path=self.root / "nope-history.jsonl",
        )
        self.assertTrue(data["ok"], data)
        self.assertEqual(data["alerts"]["total"], 0)
        self.assertEqual(data["alerts"]["recent"], [])
        self.assertIsNone(data["risk"]["latest"])

    def test_bad_hours_clamped(self) -> None:
        data = incident.build_data(
            hours="abc",
            alerts_path=self.alerts_path,
            history_path=self.history_path,
        )
        self.assertTrue(data["ok"])
        self.assertEqual(data["period_hours"], 24)  # fallback


class RenderHtmlTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-incident-")
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        alerts_path, history_path = _seed(root)
        self.data = incident.build_data(
            alerts_path=alerts_path, history_path=history_path
        )
        self.page = incident.render_html(self.data)

    def test_sections_present(self) -> None:
        for needle in ("Incident Report", "Recent alerts",
                       "Security event findings", "File integrity",
                       "Containment actions", "Protection status"):
            self.assertIn(needle, self.page)

    def test_xss_escaped(self) -> None:
        self.assertNotIn("<script>alert(1)</script>", self.page)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", self.page)

    def test_no_external_assets(self) -> None:
        low = self.page.lower()
        self.assertNotIn("<script src", low)
        self.assertNotIn("<link ", low)
        self.assertNotIn("http://", low)
        self.assertNotIn("https://", low)
        self.assertIn("<style>", self.page)

    def test_empty_data_renders(self) -> None:
        page = incident.render_html(_empty_data())
        self.assertIn("Incident Report", page)
        self.assertIn("No alerts in this period", page)

    def test_garbage_data_never_raises(self) -> None:
        page = incident.render_html({"ok": True, "alerts": "not-a-dict"})
        self.assertIn("Incident Report", page)


class GenerateTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-incident-")
        self.addCleanup(tmp.cleanup)
        self.out_dir = Path(tmp.name) / "reports"

    def test_generate_writes_file(self) -> None:
        with mock.patch.object(incident, "build_data", return_value=_empty_data()):
            res = incident.generate(out_dir=self.out_dir)
        self.assertTrue(res["ok"], res)
        path = Path(res["path"])
        self.assertTrue(path.is_file())
        self.assertGreater(res["bytes"], 0)
        self.assertTrue(path.name.startswith("incident-"))
        self.assertTrue(path.name.endswith(".html"))
        text = path.read_text(encoding="utf-8")
        self.assertTrue(text.startswith("<!DOCTYPE html"))
        # atomic: no tmp leftovers
        self.assertEqual([p.name for p in self.out_dir.iterdir()], [path.name])

    def test_generate_propagates_build_failure(self) -> None:
        with mock.patch.object(
            incident, "build_data", return_value={"ok": False, "error": "boom"}
        ):
            res = incident.generate(out_dir=self.out_dir)
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "boom")

    def test_generate_unusable_outdir(self) -> None:
        blocker = self.out_dir.parent / "blocker.txt"
        blocker.write_text("not a dir", encoding="utf-8")
        with mock.patch.object(incident, "build_data", return_value=_empty_data()):
            res = incident.generate(out_dir=blocker)
        self.assertFalse(res["ok"])
        self.assertIn("error", res)


if __name__ == "__main__":
    unittest.main()
