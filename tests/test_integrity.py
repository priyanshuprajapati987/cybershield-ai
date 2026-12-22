"""Tests for the File Integrity Monitor (cybershield.defense.integrity).

Everything runs on temporary directory trees: `paths` and `baseline_path`
are always passed explicitly, so the real repo baseline
(data/fim_baseline.json) is never created or touched.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cybershield.defense.integrity import (
    DEFAULT_BASELINE_PATH,
    PROJECT_ROOT,
    _default_watch_paths,
    audit,
    create_baseline,
    findings,
    verify,
)


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class IntegrityTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.baseline = self.root / "state" / "fim_baseline.json"
        self.alpha_bytes = b"print('alpha')\n"
        self.beta_bytes = b"print('beta')\n"
        self.alpha = self.root / "alpha.py"
        self.beta = self.root / "beta.py"
        self.alpha.write_bytes(self.alpha_bytes)
        self.beta.write_bytes(self.beta_bytes)
        self.paths = [self.alpha, self.beta]

    # ------------------------------------------------------------------ #
    # 1. create + verify clean roundtrip
    # ------------------------------------------------------------------ #
    def test_create_and_verify_clean_roundtrip(self):
        res = create_baseline(paths=self.paths, baseline_path=self.baseline)
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["count"], 2)
        self.assertEqual(res["path"], str(self.baseline))
        self.assertTrue(self.baseline.exists())  # mkdir parents worked

        data = json.loads(self.baseline.read_text(encoding="utf-8"))
        self.assertEqual(len(data["files"]), 2)
        for key in data["files"]:
            self.assertNotIn("\\", key)  # posix style
        alpha_keys = [k for k in data["files"] if k.endswith("alpha.py")]
        self.assertEqual(len(alpha_keys), 1)
        entry = data["files"][alpha_keys[0]]
        self.assertEqual(entry["sha256"], _sha(self.alpha_bytes))
        self.assertEqual(entry["size"], len(self.alpha_bytes))
        self.assertIn("mtime", entry)

        v = verify(paths=self.paths, baseline_path=self.baseline)
        self.assertTrue(v["ok"], v)
        self.assertTrue(v["clean"], v)
        self.assertEqual(v["scanned"], 2)
        self.assertEqual(v["changed"], [])
        self.assertEqual(v["added"], [])
        self.assertEqual(v["removed"], [])

    # ------------------------------------------------------------------ #
    # 2. modified file -> changed with correct old/new sha
    # ------------------------------------------------------------------ #
    def test_modified_file_detected_as_changed(self):
        self.assertTrue(create_baseline(paths=self.paths, baseline_path=self.baseline)["ok"])
        tampered = b"print('tampered')\n"
        self.alpha.write_bytes(tampered)

        v = verify(paths=self.paths, baseline_path=self.baseline)
        self.assertTrue(v["ok"], v)
        self.assertFalse(v["clean"])
        self.assertEqual(len(v["changed"]), 1)
        e = v["changed"][0]
        self.assertEqual(e["status"], "changed")
        self.assertTrue(e["path"].endswith("alpha.py"))
        self.assertEqual(e["old_sha"], _sha(self.alpha_bytes))
        self.assertEqual(e["new_sha"], _sha(tampered))
        self.assertEqual(e["old_size"], len(self.alpha_bytes))
        self.assertEqual(e["new_size"], len(tampered))
        self.assertEqual(v["added"], [])
        self.assertEqual(v["removed"], [])

    # ------------------------------------------------------------------ #
    # 3. new file -> added
    # ------------------------------------------------------------------ #
    def test_new_file_detected_as_added(self):
        self.assertTrue(create_baseline(paths=self.paths, baseline_path=self.baseline)["ok"])
        gamma = self.root / "gamma.py"
        gamma_bytes = b"# new file\n"
        gamma.write_bytes(gamma_bytes)

        v = verify(paths=[self.alpha, self.beta, gamma], baseline_path=self.baseline)
        self.assertTrue(v["ok"], v)
        self.assertFalse(v["clean"])
        self.assertEqual(len(v["added"]), 1)
        e = v["added"][0]
        self.assertEqual(e["status"], "added")
        self.assertTrue(e["path"].endswith("gamma.py"))
        self.assertIsNone(e["old_sha"])
        self.assertIsNone(e["old_size"])
        self.assertEqual(e["new_sha"], _sha(gamma_bytes))
        self.assertEqual(e["new_size"], len(gamma_bytes))
        self.assertEqual(v["changed"], [])
        self.assertEqual(v["removed"], [])

    # ------------------------------------------------------------------ #
    # 4. delete file -> removed
    # ------------------------------------------------------------------ #
    def test_deleted_file_detected_as_removed(self):
        self.assertTrue(create_baseline(paths=self.paths, baseline_path=self.baseline)["ok"])
        self.beta.unlink()

        v = verify(paths=self.paths, baseline_path=self.baseline)
        self.assertTrue(v["ok"], v)
        self.assertFalse(v["clean"])
        self.assertEqual(len(v["removed"]), 1)
        e = v["removed"][0]
        self.assertEqual(e["status"], "removed")
        self.assertTrue(e["path"].endswith("beta.py"))
        self.assertEqual(e["old_sha"], _sha(self.beta_bytes))
        self.assertEqual(e["old_size"], len(self.beta_bytes))
        self.assertIsNone(e["new_sha"])
        self.assertIsNone(e["new_size"])
        self.assertEqual(v["changed"], [])
        self.assertEqual(v["added"], [])
        self.assertEqual(v["scanned"], 1)  # only alpha still hashable

    # ------------------------------------------------------------------ #
    # 5. missing baseline -> helpful error, never raises
    # ------------------------------------------------------------------ #
    def test_missing_baseline_reports_helpful_error(self):
        missing = self.root / "never" / "baseline.json"
        v = verify(paths=self.paths, baseline_path=missing)
        self.assertFalse(v["ok"])
        self.assertEqual(v["error"], "no baseline — run `fim init` first")

        a = audit(paths=self.paths, baseline_path=missing)
        self.assertFalse(a["ok"])
        self.assertIn("error", a)
        self.assertEqual(a["findings"], [])

    # ------------------------------------------------------------------ #
    # 6. corrupted baseline JSON -> ok=False, no raise
    # ------------------------------------------------------------------ #
    def test_corrupted_baseline_never_raises(self):
        self.baseline.parent.mkdir(parents=True, exist_ok=True)
        self.baseline.write_text("{ this is not json", encoding="utf-8")
        v = verify(paths=self.paths, baseline_path=self.baseline)  # must not raise
        self.assertFalse(v["ok"])
        self.assertIn("error", v)

        # valid JSON but wrong structure is also refused
        self.baseline.write_text(json.dumps({"files": "nope"}), encoding="utf-8")
        v2 = verify(paths=self.paths, baseline_path=self.baseline)
        self.assertFalse(v2["ok"])
        self.assertIn("error", v2)

        a = audit(paths=self.paths, baseline_path=self.baseline)
        self.assertFalse(a["ok"])
        self.assertEqual(a["findings"], [])

    # ------------------------------------------------------------------ #
    # 7. findings shape + levels
    # ------------------------------------------------------------------ #
    def test_findings_shape_and_levels(self):
        self.assertTrue(create_baseline(paths=self.paths, baseline_path=self.baseline)["ok"])
        tampered = b"changed content\n"
        self.alpha.write_bytes(tampered)
        self.beta.unlink()
        gamma = self.root / "gamma.py"
        gamma_bytes = b"# new\n"
        gamma.write_bytes(gamma_bytes)

        v = verify(paths=[self.alpha, self.beta, gamma], baseline_path=self.baseline)
        self.assertTrue(v["ok"], v)
        fs = findings(v)
        self.assertEqual(len(fs), 3)
        for f in fs:
            self.assertEqual(
                set(f), {"level", "points", "title", "detail", "action"}
            )
            self.assertIsInstance(f["points"], int)
            self.assertTrue(f["title"])
            self.assertTrue(f["detail"])
            self.assertTrue(f["action"])

        changed_f, removed_f, added_f = fs
        # changed -> high / >= 20
        self.assertEqual(changed_f["level"], "high")
        self.assertGreaterEqual(changed_f["points"], 20)
        self.assertIn("modified since baseline", changed_f["title"])
        self.assertIn("alpha.py", changed_f["title"])
        self.assertIn(_sha(self.alpha_bytes)[:12], changed_f["detail"])
        self.assertIn(_sha(tampered)[:12], changed_f["detail"])
        self.assertIn(str(len(self.alpha_bytes)), changed_f["detail"])
        self.assertIn("git checkout", changed_f["action"])
        self.assertIn("fim init", changed_f["action"])
        self.assertIn("git diff", changed_f["action"])
        # removed -> medium
        self.assertEqual(removed_f["level"], "medium")
        self.assertIn("deleted since baseline", removed_f["title"])
        self.assertIn("beta.py", removed_f["title"])
        # added -> low
        self.assertEqual(added_f["level"], "low")
        self.assertIn("not in baseline", added_f["title"])
        self.assertIn("gamma.py", added_f["title"])
        # failed / empty verify -> no findings, never raises
        self.assertEqual(findings({"ok": False, "error": "x"}), [])
        self.assertEqual(findings({}), [])

    # ------------------------------------------------------------------ #
    # 7b. cap at 8, strongest first
    # ------------------------------------------------------------------ #
    def test_findings_capped_at_eight(self):
        files = []
        for i in range(10):
            p = self.root / f"m{i}.py"
            p.write_bytes(f"# v1 file {i}\n".encode())
            files.append(p)
        self.assertTrue(create_baseline(paths=files, baseline_path=self.baseline)["ok"])
        for p in files:
            p.write_bytes(b"# tampered\n")

        v = verify(paths=files, baseline_path=self.baseline)
        self.assertTrue(v["ok"], v)
        self.assertEqual(len(v["changed"]), 10)
        fs = findings(v)
        self.assertEqual(len(fs), 8)
        self.assertLessEqual(len(fs), 8)
        for f in fs:
            self.assertEqual(f["level"], "high")
            self.assertEqual(f["points"], 25)

    # ------------------------------------------------------------------ #
    # 8. unreadable file skipped without crash
    # ------------------------------------------------------------------ #
    def test_unreadable_file_skipped(self):
        self.assertTrue(create_baseline(paths=self.paths, baseline_path=self.baseline)["ok"])

        real_open = Path.open

        def guard(path_self, *args, **kwargs):
            if path_self.name == "beta.py":
                raise PermissionError("simulated lock")
            return real_open(path_self, *args, **kwargs)

        with mock.patch.object(Path, "open", guard):
            # verify: beta exists on disk but cannot be hashed -> skipped, not flagged
            v = verify(paths=self.paths, baseline_path=self.baseline)
            self.assertTrue(v["ok"], v)
            self.assertEqual(v["scanned"], 1)
            self.assertTrue(v["clean"], v)
            self.assertEqual(v["changed"], [])
            self.assertEqual(v["removed"], [])

            # create: unreadable file is skipped, count reflects written entries
            c2 = create_baseline(paths=self.paths, baseline_path=self.root / "b2.json")
            self.assertTrue(c2["ok"], c2)
            self.assertEqual(c2["count"], 1)

    # ------------------------------------------------------------------ #
    # 9. audit() shape + clean happy path
    # ------------------------------------------------------------------ #
    def test_audit_happy_path(self):
        self.assertTrue(create_baseline(paths=self.paths, baseline_path=self.baseline)["ok"])
        a = audit(paths=self.paths, baseline_path=self.baseline)
        self.assertEqual(
            set(a),
            {
                "ok",
                "clean",
                "scanned",
                "changed_count",
                "removed_count",
                "added_count",
                "findings",
            },
        )
        self.assertTrue(a["ok"])
        self.assertTrue(a["clean"])
        self.assertEqual(a["scanned"], 2)
        self.assertEqual(a["changed_count"], 0)
        self.assertEqual(a["removed_count"], 0)
        self.assertEqual(a["added_count"], 0)
        self.assertEqual(a["findings"], [])

        self.alpha.write_bytes(b"changed\n")
        b = audit(paths=self.paths, baseline_path=self.baseline)
        self.assertTrue(b["ok"])
        self.assertFalse(b["clean"])
        self.assertEqual(b["changed_count"], 1)
        self.assertEqual(len(b["findings"]), 1)
        self.assertEqual(b["findings"][0]["level"], "high")

    # ------------------------------------------------------------------ #
    # 10. same sha but different mtime -> still clean
    # ------------------------------------------------------------------ #
    def test_mtime_only_change_is_clean(self):
        self.assertTrue(create_baseline(paths=self.paths, baseline_path=self.baseline)["ok"])
        # touch alpha to a clearly different timestamp without touching content
        os.utime(self.alpha, (1_500_000_000, 1_500_000_000))

        v = verify(paths=self.paths, baseline_path=self.baseline)
        self.assertTrue(v["ok"], v)
        self.assertTrue(v["clean"], v)
        self.assertEqual(v["changed"], [])

    # ------------------------------------------------------------------ #
    # Extras: default watch set + baseline constant (read-only checks)
    # ------------------------------------------------------------------ #
    def test_default_watch_paths(self):
        paths = _default_watch_paths()
        self.assertTrue(paths)
        self.assertTrue(all(p.exists() for p in paths))
        self.assertTrue(any("cybershield" in p.parts for p in paths))
        self.assertTrue(any(p.suffix == ".py" for p in paths))
        # config.json is gitignored (machine-local) — fresh checkouts (CI) don't
        # have it; assert the watch set matches what actually exists on disk.
        cfg = PROJECT_ROOT / "config.json"
        self.assertEqual(
            any(p.name == "config.json" for p in paths), cfg.is_file()
        )
        skip = {"__pycache__", ".venv", ".git", "data", "reports", "quarantine"}
        for p in paths:
            self.assertFalse(skip & set(p.parts), p)
        # deterministic order
        self.assertEqual(paths, _default_watch_paths())

    def test_default_baseline_path_constant(self):
        self.assertEqual(DEFAULT_BASELINE_PATH, PROJECT_ROOT / "data" / "fim_baseline.json")
        self.assertEqual(DEFAULT_BASELINE_PATH.parent.name, "data")


if __name__ == "__main__":
    unittest.main()
