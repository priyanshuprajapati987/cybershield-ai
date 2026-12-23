"""CLI dispatch tests for Batch-5 commands: help, policy, secrets, incident.

Hermetic by design (see issue #2):
- policy uses a temp policy file (DEFAULT_POLICY_PATH patched) — never the
  real data/policy.json
- secrets scans only a planted temp dir — never the repo
- incident patches generate at the dispatch boundary — nothing is written
  to reports/
"""

from __future__ import annotations

import io
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from cybershield.agent import cli
from cybershield.defense import policy as pol
from cybershield.reporting import incident as inc


def _run(cmd: str, parts=None) -> str:
    """Run one CLI command with stdout captured; returns printed text."""
    buf = io.StringIO()
    with redirect_stdout(buf):
        cli.handle(cmd, parts)
    return buf.getvalue()


class TestHelpDispatch(unittest.TestCase):
    def test_help_lists_batch5_commands(self) -> None:
        out = _run("help")
        self.assertIn("incident", out)
        self.assertIn("policy", out)
        self.assertIn("secrets", out)


class TestPolicyDispatch(unittest.TestCase):
    """policy add/check/remove roundtrip on a temp policy path."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.policy_path = Path(self._tmp.name) / "policy.json"
        patcher = mock.patch.object(pol, "DEFAULT_POLICY_PATH", self.policy_path)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_add_check_remove_roundtrip(self) -> None:
        out = _run("policy add deny ip 1.2.3.4")
        self.assertIn("✅", out)
        self.assertTrue(self.policy_path.exists(), "add must write the temp policy file")

        out = _run("policy")
        self.assertIn("1 rule(s)", out)

        out = _run("policy check 1.2.3.4")
        self.assertIn("1.2.3.4 -> deny", out)

        out = _run("policy remove deny ip 1.2.3.4")
        self.assertIn("✅", out)

        out = _run("policy")
        self.assertIn("0 rule(s)", out)

        out = _run("policy check 1.2.3.4")
        self.assertNotIn("-> deny", out)

    def test_check_prints_verdict(self) -> None:
        out = _run("policy check 8.8.8.8")
        self.assertIn("8.8.8.8 ->", out)

    def test_add_missing_args_shows_usage(self) -> None:
        out = _run("policy add deny")
        self.assertIn("Usage:", out)


class TestSecretsDispatch(unittest.TestCase):
    def test_planted_token_found_and_value_masked(self) -> None:
        token = "ghp_" + "aB3dE5fG7hI9jK1lM2nO4pQ6rS8tU0vW2xY4zA6bC8"
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "app_config.txt").write_text(
                f'# staging credential\nAPI_TOKEN = "{token}"\n', encoding="utf-8"
            )
            out = _run("secrets", ["secrets", td])
        self.assertIn("Secrets scan:", out)
        self.assertIn("1 finding(s)", out)
        self.assertNotIn(token, out)  # value must never be shown
        self.assertIn("masked", out.lower())

    def test_clean_dir_reports_no_findings(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            (Path(td) / "notes.txt").write_text("nothing secret here\n", encoding="utf-8")
            out = _run("secrets", ["secrets", td])
        self.assertIn("0 finding(s)", out)
        self.assertIn("No hardcoded secrets", out)


class TestIncidentDispatch(unittest.TestCase):
    def test_generates_and_prints_report_path(self) -> None:
        fake_path = "C:/fake/reports/incident-20260101-0000.html"
        with mock.patch.object(
            inc, "generate", return_value={"ok": True, "path": fake_path, "bytes": 42}
        ) as gen:
            out = _run("incident 48")
        gen.assert_called_once_with(hours=48)
        self.assertIn("Incident report ready", out)
        self.assertIn(fake_path, out)

    def test_failure_prints_error(self) -> None:
        with mock.patch.object(
            inc, "generate", return_value={"ok": False, "error": "boom"}
        ):
            out = _run("incident")
        self.assertIn("❌", out)
        self.assertIn("boom", out)


if __name__ == "__main__":
    unittest.main()
