"""Unit tests for the secret exposure scanner (cybershield.scanner.secrets).

Scan paths are tempdirs — the real project tree is never modified (read-only
scanner anyway) and real files never get flagged.

Run: python -m unittest tests.test_secrets -v
"""
import tempfile
import unittest
from pathlib import Path

from cybershield.scanner import secrets as sec

# Well-known fake-but-shaped values (never real credentials).
AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"  # 4 + 16 = 20 chars
GITHUB_TOKEN = "ghp_" + "a" * 36
GOOGLE_KEY = "AIza" + "B" * 35
PRIVATE_KEY = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQ...\n-----END RSA PRIVATE KEY-----"
PASSWORD_LINE = 'password = "SuperSecret123"'
DB_URL = 'DATABASE_URL = "postgres://appuser:Str0ngPw@db.example:5432/app"'


class MaskTests(unittest.TestCase):
    def test_mask_never_shows_full_value(self) -> None:
        masked = sec.mask_value("SuperSecret123456")
        self.assertNotIn("SuperSecret123456", masked)
        self.assertIn("chars", masked)

    def test_mask_short_value_fully_hidden(self) -> None:
        self.assertEqual(sec.mask_value("short"), "***")
        self.assertEqual(sec.mask_value(""), "***")


class ScanTextTests(unittest.TestCase):
    def test_aws_key_detected_and_masked(self) -> None:
        finds = sec.scan_text(f'key = "{AWS_KEY}"', source="cfg.py")
        self.assertEqual(len(finds), 1)
        f = finds[0]
        self.assertEqual(f["level"], "high")
        self.assertIn("AWS access key", f["title"])
        self.assertNotIn(AWS_KEY, f["detail"])  # full value never shown
        self.assertIn("cfg.py", f["detail"])
        for key in ("level", "points", "title", "detail", "action"):
            self.assertIn(key, f)

    def test_github_token_detected(self) -> None:
        finds = sec.scan_text(f"token: {GITHUB_TOKEN}", source="x.py")
        self.assertTrue(any("GitHub" in f["title"] for f in finds))

    def test_google_key_detected(self) -> None:
        finds = sec.scan_text(f"api_key = '{GOOGLE_KEY}'", source="x.py")
        self.assertTrue(any("Google" in f["title"] for f in finds))

    def test_private_key_detected_critical(self) -> None:
        finds = sec.scan_text(PRIVATE_KEY, source="id_rsa")
        self.assertEqual(len(finds), 1)
        self.assertEqual(finds[0]["level"], "critical")
        self.assertNotIn("MIIEpAIBAAKCAQ", finds[0]["detail"])

    def test_hardcoded_password_detected(self) -> None:
        finds = sec.scan_text(PASSWORD_LINE, source="config.ini")
        self.assertEqual(len(finds), 1)
        self.assertIn("password", finds[0]["title"].lower())
        self.assertNotIn("SuperSecret123", finds[0]["detail"])

    def test_db_connection_string_detected(self) -> None:
        finds = sec.scan_text(DB_URL, source="settings.py")
        self.assertEqual(len(finds), 1)
        self.assertNotIn("Str0ngPw", finds[0]["detail"])

    def test_clean_text_no_findings(self) -> None:
        clean = 'API_KEY = os.environ["API_KEY"]\nPASSWORD = getpass()\n'
        self.assertEqual(sec.scan_text(clean, source="ok.py"), [])

    def test_placeholder_values_not_flagged(self) -> None:
        junk = 'password = "changeme"\napi_key = "placeholder"\n'
        self.assertEqual(sec.scan_text(junk, source="junk.py"), [])

    def test_per_file_finding_cap(self) -> None:
        text = "\n".join(f'password = "ValueNum{i}12345"' for i in range(30))
        finds = sec.scan_text(text, source="many.py")
        self.assertLessEqual(len(finds), sec._MAX_PER_FILE)

    def test_empty_and_junk_inputs_never_raise(self) -> None:
        for bad in ("", None, 12345):
            self.assertIsInstance(sec.scan_text(bad, source="x"), list)  # type: ignore[arg-type]


class ScanTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-secrets-")
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def _write(self, rel: str, content: str) -> Path:
        p = self.root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def test_scan_finds_secrets_in_files(self) -> None:
        self._write("app.py", 'API_KEY = "ghp_' + "b" * 36 + '"\n')
        self._write("clean.py", "print('hello')\n")
        res = sec.scan(paths=[self.root])
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["files_flagged"], 1)
        self.assertEqual(len(res["findings"]), 1)
        self.assertGreaterEqual(res["scanned"], 2)
        # relative source path, not absolute leak
        self.assertIn("app.py", res["findings"][0]["title"])

    def test_skip_dirs_not_scanned(self) -> None:
        self._write("sub/__pycache__/junk.py", f'password = "SkipMe12345"\n')
        self._write("data/secret.txt", f'password = "SkipMe12345"\n')
        res = sec.scan(paths=[self.root])
        self.assertTrue(res["ok"])
        self.assertEqual(res["findings"], [])

    def test_binary_files_skipped(self) -> None:
        p = self.root / "blob.bin"
        p.write_bytes(b"\x00\x01\x02password = 'x'" * 10)
        res = sec.scan(paths=[self.root])
        self.assertTrue(res["ok"])
        self.assertEqual(res["findings"], [])

    def test_missing_path_ok(self) -> None:
        res = sec.scan(paths=[self.root / "does-not-exist"])
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["findings"], [])

    def test_default_scan_never_raises(self) -> None:
        # repo root scan — real files, must not raise (read-only)
        res = sec.scan()
        self.assertIn("ok", res)
        self.assertIsInstance(res["findings"], list)

    def test_max_findings_cap(self) -> None:
        for i in range(20):
            self._write(f"f{i}.py", f'password = "CapTest{i}12345"\n')
        res = sec.scan(paths=[self.root], max_findings=5)
        self.assertTrue(res["ok"])
        self.assertLessEqual(len(res["findings"]), 5)


if __name__ == "__main__":
    unittest.main()
