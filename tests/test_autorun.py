"""Tests for the read-only Startup/Autorun auditor (no real registry reads)."""
import unittest
from unittest.mock import patch

from cybershield.analysis import autorun

_FINDING_KEYS = {"level", "points", "title", "detail", "action"}
_LEVELS = {"high", "medium", "low"}


def _entry(name, command, location="C:\\Test", source="registry"):
    return {"name": name, "command": command, "location": location, "source": source}


class AutorunFindingsTests(unittest.TestCase):
    def test_benign_entry_produces_no_high_finding(self):
        # Program Files ka signed-looking app — exist karta hai maan kar chalo.
        benign = _entry(
            "ExampleApp",
            '"C:\\Program Files\\Example App\\app.exe" --silent',
            location="HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        )
        with patch.object(autorun, "_target_exists", return_value=True):
            fs = autorun.findings([benign])
        self.assertFalse([f for f in fs if f["level"] == "high"], fs)

    def test_temp_path_entry_gets_high_finding(self):
        temp = _entry(
            "EvilUpdater",
            "C:\\Users\\bob\\AppData\\Local\\Temp\\evil.exe",
            location="HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        )
        fs = autorun.findings([temp])
        highs = [f for f in fs if f["level"] == "high"]
        self.assertTrue(highs, fs)
        self.assertTrue(all(f["points"] >= 20 for f in highs), highs)
        self.assertIn("EvilUpdater", highs[0]["title"])

    def test_encoded_powershell_flagged_high(self):
        enc = _entry(
            "SneakyPS",
            "powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAEcAZQB0AC0ASQB0AGUAbQA= ",
            location="HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        )
        fs = autorun.findings([enc])
        highs = [f for f in fs if f["level"] == "high"]
        self.assertTrue(highs, fs)
        self.assertTrue(all(f["points"] >= 20 for f in highs), highs)

    def test_missing_target_file_flagged_high(self):
        missing = _entry(
            "GhostApp",
            '"C:\\Program Files\\CyberShieldNoSuchApp\\missing.exe"',
            location="HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        )
        fs = autorun.findings([missing])
        highs = [f for f in fs if f["level"] == "high"]
        self.assertTrue(highs, fs)
        self.assertTrue(any("missing" in f["title"].lower() for f in highs), highs)

    def test_findings_cap_and_shape(self):
        noisy = [
            _entry(f"TempThing{i}", f"C:\\Temp\\thing{i}.exe", location="HKCU\\Run")
            for i in range(20)
        ]
        fs = autorun.findings(noisy)
        self.assertGreater(len(fs), 0)
        self.assertLessEqual(len(fs), 8)
        for f in fs:
            self.assertTrue(_FINDING_KEYS.issubset(f.keys()), f)
            self.assertIn(f["level"], _LEVELS)
            self.assertIsInstance(f["points"], int)
            self.assertGreater(f["points"], 0)
            self.assertTrue(f["title"])
            self.assertTrue(f["detail"])
            self.assertTrue(f["action"])
            # read-only audit — kabhi auto-delete recommend nahi
            self.assertNotIn("delete automatically", f["action"].lower())

    def test_findings_dedupe_identical_titles(self):
        dup = _entry("EvilUpdater", "C:\\Temp\\evil.exe", location="HKCU\\Run")
        fs = autorun.findings([dup, dict(dup), dict(dup)])
        titles = [f["title"] for f in fs]
        self.assertEqual(len(titles), len(set(titles)))
        self.assertEqual(len(fs), 1)

    def test_own_launcher_listed_but_never_flagged(self):
        own = _entry(
            "CyberShieldAI",
            'wscript "C:\\Users\\bob\\AppData\\Local\\Temp\\CyberShieldAI.vbs"',
            location="C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup",
            source="startup-user",
        )
        with patch.object(autorun, "_registry_run_entries", return_value=[]), patch.object(
            autorun, "_startup_folder_entries", return_value=[own]
        ):
            res = autorun.list_entries()
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["entries"]), 1)  # list to hua
        self.assertEqual(autorun.findings(res["entries"]), [])  # flag nahi hua

    def test_garbage_entries_never_raise(self):
        self.assertEqual(autorun.findings([{"nope": 1}, "junk", None, 42]), [])
        # entries=None -> readers chalte hain; readers fail ho to bhi raise nahi
        with patch.object(
            autorun, "_registry_run_entries", side_effect=OSError("boom")
        ), patch.object(
            autorun, "_startup_folder_entries", side_effect=OSError("boom")
        ):
            self.assertEqual(autorun.findings(None), [])


class AutorunListAndAuditTests(unittest.TestCase):
    def test_audit_returns_ok_with_entries_and_findings(self):
        entries = [
            _entry("ExampleApp", '"C:\\Windows\\System32\\notepad.exe"', location="HKCU\\Run"),
            _entry("TempThing", "C:\\Temp\\thing.exe", location="HKCU\\Run"),
        ]
        with patch.object(autorun, "_registry_run_entries", return_value=entries), patch.object(
            autorun, "_startup_folder_entries", return_value=[]
        ):
            res = autorun.audit()
        self.assertTrue(res["ok"])
        self.assertEqual(res["scanned"], len(res["entries"]))
        self.assertEqual(len(res["entries"]), 2)
        self.assertIsInstance(res["findings"], list)
        self.assertGreaterEqual(len(res["findings"]), 1)  # temp wala flag hua

    def test_reader_failure_is_graceful_never_raises(self):
        # winreg import failure / padhna fail -> module chup-chaap khali scan de.
        with patch.object(
            autorun, "_registry_run_entries", side_effect=OSError("winreg missing")
        ), patch.object(
            autorun, "_startup_folder_entries", side_effect=OSError("access denied")
        ):
            res = autorun.list_entries()
            combined = autorun.audit()
        self.assertIsInstance(res, dict)
        self.assertIn("ok", res)
        self.assertTrue(res["ok"])  # partial failure bhi ok=True + entries=[]
        self.assertEqual(res["entries"], [])
        self.assertTrue(combined["ok"])
        self.assertEqual(combined["entries"], [])
        self.assertEqual(combined["scanned"], 0)

    def test_registry_reader_handles_missing_winreg(self):
        with patch.object(autorun, "winreg", None):
            self.assertEqual(autorun._registry_run_entries(), [])

    def test_registry_reader_dedupes_views(self):
        # HKLM 32/64 views se aayi same entry ek baar hi dikhegi.
        e = _entry("SameApp", "C:\\Windows\\System32\\same.exe", location="HKLM\\Run")
        with patch.object(autorun, "_registry_run_entries", return_value=[e, dict(e), dict(e)]), patch.object(
            autorun, "_startup_folder_entries", return_value=[]
        ):
            res = autorun.list_entries()
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["entries"]), 1)


if __name__ == "__main__":
    unittest.main()
