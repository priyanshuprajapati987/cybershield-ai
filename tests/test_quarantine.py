"""Tests for defensive containment helpers (quarantine / stop / suggestions)."""
import tempfile
import unittest
from pathlib import Path

from cybershield.defense.quarantine import (
    is_system_path,
    list_quarantine,
    quarantine_file,
    restore,
    stop_process,
    suggestions_from_findings,
    _safe_name,
)


class QuarantineTests(unittest.TestCase):
    def test_system_paths_refused(self):
        self.assertTrue(is_system_path(Path(r"C:\Windows\System32\evil.exe")))
        self.assertTrue(is_system_path(Path(r"C:\Program Files\App\app.exe")))
        self.assertFalse(is_system_path(Path(r"D:\downloads\suspicious.exe")))
        # temp folders are allowed (malware often drops there)
        self.assertFalse(is_system_path(Path(r"C:\Windows\Temp\drop.exe")))

    def test_safe_name_strips_traversal(self):
        self.assertNotIn("..", _safe_name("../../etc/passwd"))
        self.assertNotIn("/", _safe_name("a/b/c.exe"))
        self.assertEqual(_safe_name(""), "file")

    def test_quarantine_and_restore_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = tmp_path / "suspicious.bin"
            src.write_bytes(b"hello")
            dest = tmp_path / "q"

            res = quarantine_file(str(src), reason="unit test", dest_dir=dest)
            self.assertTrue(res["ok"], res)
            self.assertFalse(src.exists())
            self.assertTrue(Path(res["quarantined_path"]).exists())
            self.assertTrue(res["quarantined_path"].endswith(".quarantined"))

            items = list_quarantine(dest)
            self.assertEqual(len(items), 1)
            self.assertEqual(items[0]["original_path"], str(src))

            back = restore(res["id"], dest_dir=dest)
            self.assertTrue(back["ok"], back)
            self.assertTrue(src.exists())
            self.assertEqual(src.read_bytes(), b"hello")

    def test_quarantine_missing_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = quarantine_file(str(Path(tmp) / "nope.exe"), dest_dir=Path(tmp) / "q")
            self.assertFalse(res["ok"])

    def test_quarantine_refuses_system_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            # fake system path check (real C:\Windows exists on this machine)
            res = quarantine_file(r"C:\Windows\System32\notepad.exe", dest_dir=Path(tmp))
            self.assertFalse(res["ok"])
            self.assertIn("system path", res["error"].lower())

    def test_stop_protected_pid_refused(self):
        res = stop_process(0)
        self.assertFalse(res["ok"])
        self.assertIn("protected", res["error"])

    def test_stop_nonexistent_pid(self):
        res = stop_process(999999999)
        self.assertFalse(res["ok"])

    def test_suggestions_map_to_commands(self):
        out = suggestions_from_findings(
            [
                {"title": "Port 445 (System) exposed", "action": "restrict"},
                {"title": "evil.exe signature: NotSigned", "action": "check"},
                {"title": "chrome.exe has very high connection count (61)", "action": "look"},
                {"title": "something else", "action": "review"},
            ]
        )
        self.assertEqual(len(out), 4)
        self.assertEqual(out[0]["command"], "block <ip>")
        self.assertEqual(out[1]["command"], "verify")
        self.assertEqual(out[2]["command"], "netproc")
        self.assertEqual(out[3]["command"], "risk")


if __name__ == "__main__":
    unittest.main()
