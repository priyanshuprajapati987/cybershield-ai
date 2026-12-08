"""Tests for process signature parsing/caching (no PowerShell needed)."""
import unittest

from cybershield.analysis.process_check import _parse_output, RISKY_STATUSES


class ProcessCheckTests(unittest.TestCase):
    def test_parse_output_single(self):
        out = r"C:\Windows\System32\svchost.exe|Valid" + "\n"
        self.assertEqual(_parse_output(out), {r"C:\Windows\System32\svchost.exe": "Valid"})

    def test_parse_output_multiple_and_windows_paths(self):
        out = (
            r"C:\Program Files (x86)\App\app.exe|NotSigned" + "\n"
            r"C:\Users\x\AppData\Local\Temp\evil.exe|HashMismatch" + "\n"
            "\n"
        )
        parsed = _parse_output(out)
        self.assertEqual(len(parsed), 2)
        self.assertEqual(parsed[r"C:\Users\x\AppData\Local\Temp\evil.exe"], "HashMismatch")

    def test_parse_ignores_garbage_lines(self):
        self.assertEqual(_parse_output("no pipe here\n|onlypipe\n"), {})

    def test_risky_statuses_have_points(self):
        for status, (level, points, reason) in RISKY_STATUSES.items():
            self.assertIn(level, {"high", "medium", "low"})
            self.assertGreater(points, 0)
            self.assertTrue(reason)


if __name__ == "__main__":
    unittest.main()
