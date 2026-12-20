"""Unit tests for the allow/deny policy engine (cybershield.defense.policy).

All file IO goes through tempfile policy paths — the real ``data/policy.json``
is never touched.

Run: python -m unittest tests.test_policy -v
"""
import json
import tempfile
import unittest
from pathlib import Path

from cybershield.defense import policy


def _conn(process="bad.exe", raddr="6.6.6.6:4444", pid=9):
    return {"pid": pid, "process": process, "laddr": "10.0.0.2:1",
            "raddr": raddr, "status": "ESTABLISHED"}


class LoadSaveTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-policy-")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "policy.json"

    def test_missing_file_gives_empty_policy(self) -> None:
        res = policy.load_policy(self.path)
        self.assertTrue(res["ok"])
        for side in policy.SIDES:
            for kind in policy.KINDS:
                self.assertEqual(res["policy"][side][kind], [])

    def test_save_and_load_roundtrip(self) -> None:
        raw = {"allow": {"processes": ["chrome.exe"], "domains": [], "ips": []},
               "deny": {"processes": [], "domains": ["evil.example"],
                        "ips": ["6.6.6.6", "10.0.0.0/8"]}}
        saved = policy.save_policy(raw, self.path)
        self.assertTrue(saved["ok"], saved)
        res = policy.load_policy(self.path)
        self.assertTrue(res["ok"])
        self.assertEqual(res["policy"]["allow"]["processes"], ["chrome.exe"])
        self.assertEqual(res["policy"]["deny"]["ips"], ["6.6.6.6", "10.0.0.0/8"])
        self.assertEqual(res["policy"]["deny"]["domains"], ["evil.example"])
        # disk pe valid JSON
        on_disk = json.loads(self.path.read_text(encoding="utf-8"))
        self.assertEqual(on_disk["deny"]["ips"], ["6.6.6.6", "10.0.0.0/8"])

    def test_corrupted_json_reports_error(self) -> None:
        self.path.write_text("{not json!!", encoding="utf-8")
        res = policy.load_policy(self.path)
        self.assertFalse(res["ok"])
        self.assertIn("error", res)
        # empty policy still returned (service treat kare khali)
        self.assertEqual(res["policy"]["deny"]["ips"], [])

    def test_junk_values_normalized_out(self) -> None:
        self.path.write_text(json.dumps({
            "allow": {"processes": ["ok.exe", 42, None, "  ", "ok.exe"],
                      "domains": "not-a-list"},
            "deny": "nope",
        }), encoding="utf-8")
        res = policy.load_policy(self.path)
        self.assertTrue(res["ok"])
        self.assertEqual(res["policy"]["allow"]["processes"], ["ok.exe"])
        self.assertEqual(res["policy"]["allow"]["domains"], [])
        self.assertEqual(res["policy"]["deny"]["ips"], [])


class AddRemoveTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-policy-")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "policy.json"

    def test_add_and_remove_ip_rule(self) -> None:
        res = policy.add_rule("deny", "ip", "6.6.6.6", path=self.path)
        self.assertTrue(res["ok"], res)
        # add_rule ke baad check verdict deny
        self.assertEqual(policy.check_host("6.6.6.6", path=self.path)["verdict"], "deny")
        res = policy.remove_rule("deny", "ip", "6.6.6.6", path=self.path)
        self.assertTrue(res["ok"], res)
        self.assertEqual(policy.check_host("6.6.6.6", path=self.path)["verdict"], "unknown")

    def test_add_duplicate_is_unchanged(self) -> None:
        policy.add_rule("deny", "domain", "evil.example", path=self.path)
        res = policy.add_rule("deny", "domain", "EVIL.EXAMPLE", path=self.path)
        self.assertTrue(res["ok"])
        self.assertTrue(res.get("unchanged"))
        st = policy.status(path=self.path)
        self.assertEqual(st["deny"]["domains"], 1)

    def test_invalid_side_kind_value_rejected(self) -> None:
        self.assertFalse(policy.add_rule("block", "ip", "1.2.3.4", path=self.path)["ok"])
        self.assertFalse(policy.add_rule("deny", "hosts", "1.2.3.4", path=self.path)["ok"])
        self.assertFalse(policy.add_rule("deny", "ip", "not-an-ip", path=self.path)["ok"])
        self.assertFalse(policy.add_rule("deny", "domain", "no dots", path=self.path)["ok"])
        self.assertFalse(policy.add_rule("deny", "ip", "", path=self.path)["ok"])
        self.assertFalse(self.path.exists())  # kuch bhi save nahi hua

    def test_remove_missing_rule_errors(self) -> None:
        res = policy.remove_rule("deny", "ip", "9.9.9.9", path=self.path)
        self.assertFalse(res["ok"])
        self.assertIn("error", res)

    def test_status_counts(self) -> None:
        policy.add_rule("deny", "ip", "6.6.6.6", path=self.path)
        policy.add_rule("allow", "process", "chrome.exe", path=self.path)
        policy.add_rule("allow", "domain", "example.com", path=self.path)
        st = policy.status(path=self.path)
        self.assertTrue(st["ok"])
        self.assertEqual(st["total"], 3)
        self.assertEqual(st["deny"]["ips"], 1)
        self.assertEqual(st["allow"]["processes"], 1)
        self.assertEqual(st["allow"]["domains"], 1)


class CheckTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-policy-")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "policy.json"
        policy.save_policy({
            "allow": {"processes": ["chrome.exe"], "domains": ["example.com"],
                      "ips": ["10.0.0.0/8"]},
            "deny": {"processes": ["malware.exe"], "domains": ["evil.example"],
                     "ips": ["6.6.6.6"]},
        }, self.path)

    def test_deny_ip_exact(self) -> None:
        res = policy.check_host("6.6.6.6", path=self.path)
        self.assertEqual(res["verdict"], "deny")
        self.assertEqual(res["matched"], "6.6.6.6")
        self.assertEqual(res["category"], "ip")

    def test_allow_cidr(self) -> None:
        res = policy.check_host("10.1.2.3", path=self.path)
        self.assertEqual(res["verdict"], "allow")
        self.assertEqual(res["matched"], "10.0.0.0/8")

    def test_domain_parent_match(self) -> None:
        # subdomain of allowed domain -> allow
        res = policy.check_host("www.example.com", path=self.path)
        self.assertEqual(res["verdict"], "allow")
        # subdomain of denied domain -> deny
        res = policy.check_host("x.evil.example", path=self.path)
        self.assertEqual(res["verdict"], "deny")

    def test_no_suffix_confusion(self) -> None:
        # "notevil.example" domain rule "evil.example" se match NAHI hona chahiye
        res = policy.check_host("not-evil.example", path=self.path)
        self.assertNotEqual(res["verdict"], "deny")

    def test_deny_beats_allow(self) -> None:
        # same value dono side pe -> deny wins (safety first)
        policy.save_policy({
            "allow": {"processes": ["x.exe"], "domains": ["both.example"], "ips": []},
            "deny": {"processes": [], "domains": ["both.example"], "ips": []},
        }, self.path)
        res = policy.check_host("both.example", path=self.path)
        self.assertEqual(res["verdict"], "deny")

    def test_unknown_when_no_rule(self) -> None:
        res = policy.check_host("8.8.8.8", path=self.path)
        self.assertEqual(res["verdict"], "unknown")
        self.assertIsNone(res["matched"])
        res = policy.check_process("brave.exe", path=self.path)
        self.assertEqual(res["verdict"], "unknown")

    def test_process_match_case_insensitive(self) -> None:
        res = policy.check_process("MALWARE.EXE", path=self.path)
        self.assertEqual(res["verdict"], "deny")
        res = policy.check_process("Chrome.EXE", path=self.path)
        self.assertEqual(res["verdict"], "allow")

    def test_junk_inputs_never_raise(self) -> None:
        for bad in ("", None, "   ", ":", ":::"):
            self.assertIn(policy.check_host(bad, path=self.path)["verdict"],
                          {"deny", "allow", "unknown"})
            self.assertIn(policy.check_process(bad, path=self.path)["verdict"],
                          {"deny", "allow", "unknown"})


class FindingsTests(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory(prefix="cybershield-policy-")
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "policy.json"

    def test_deny_connection_produces_finding(self) -> None:
        policy.save_policy({
            "allow": {"processes": [], "domains": [], "ips": []},
            "deny": {"processes": [], "domains": [], "ips": ["6.6.6.6"]},
        }, self.path)
        finds = policy.findings_for_connections([_conn()], path=self.path)
        self.assertEqual(len(finds), 1)
        f = finds[0]
        for key in ("level", "points", "title", "detail", "action"):
            self.assertIn(key, f)
        self.assertEqual(f["level"], "high")
        self.assertIn("Policy deny match", f["title"])

    def test_allow_or_unknown_connection_no_finding(self) -> None:
        policy.save_policy({
            "allow": {"processes": [], "domains": [], "ips": ["6.6.6.6/32"]},
            "deny": {"processes": [], "domains": [], "ips": []},
        }, self.path)
        self.assertEqual(policy.findings_for_connections([_conn()], path=self.path), [])
        self.assertEqual(policy.findings_for_connections(
            [_conn(raddr="8.8.8.8:443")], path=self.path), [])

    def test_empty_policy_no_findings_fast(self) -> None:
        # policy file exists nahi -> khali policy -> koi finding nahi
        self.assertEqual(policy.findings_for_connections([_conn()], path=self.path), [])

    def test_dedupe_by_matched_rule(self) -> None:
        policy.save_policy({
            "allow": {"processes": [], "domains": [], "ips": []},
            "deny": {"processes": [], "domains": [], "ips": ["6.6.6.6"]},
        }, self.path)
        conns = [_conn(), _conn(), _conn(raddr="6.6.6.6:80")]
        self.assertEqual(len(policy.findings_for_connections(conns, path=self.path)), 1)

    def test_findings_capped_and_never_raise(self) -> None:
        # bahut saare unique deny IPs -> cap lagta hai, crash nahi
        ips = [f"1.2.3.{i}" for i in range(1, 60)]
        policy.save_policy({
            "allow": {"processes": [], "domains": [], "ips": []},
            "deny": {"processes": [], "domains": [], "ips": ips},
        }, self.path)
        conns = [_conn(raddr=f"1.2.3.{i}:443") for i in range(1, 60)]
        finds = policy.findings_for_connections(conns, path=self.path)
        self.assertLessEqual(len(finds), policy._MAX_FINDINGS)
        self.assertGreater(len(finds), 0)
        # corrupt policy file -> koi finding nahi, exception nahi
        self.path.write_text("{oops", encoding="utf-8")
        self.assertEqual(policy.findings_for_connections([_conn()], path=self.path), [])


class ServiceIntegrationTests(unittest.TestCase):
    def test_evaluate_snapshot_includes_policy_findings(self) -> None:
        from cybershield.agent.service import evaluate_snapshot
        with tempfile.TemporaryDirectory(prefix="cybershield-policy-") as tmp:
            p = Path(tmp) / "policy.json"
            policy.save_policy({
                "allow": {"processes": [], "domains": [], "ips": []},
                "deny": {"processes": [], "domains": [], "ips": ["6.6.6.6"]},
            }, p)
            with mock_policy_path(p):
                report = evaluate_snapshot({
                    "listening": [], "top_net": [],
                    "connections": [_conn()],
                    "taken_at": "2026-01-01T00:00:00+00:00",
                })
        titles = [f["title"] for f in report.get("findings", [])]
        self.assertTrue(any("Policy deny match" in t for t in titles), titles)


class mock_policy_path:
    """Context manager: policy.DEFAULT_POLICY_PATH ko temp path pe redirect."""
    def __init__(self, path):
        self.path = path

    def __enter__(self):
        self._orig = policy.DEFAULT_POLICY_PATH
        policy.DEFAULT_POLICY_PATH = self.path
        return self.path

    def __exit__(self, *exc):
        policy.DEFAULT_POLICY_PATH = self._orig
        return False


if __name__ == "__main__":
    unittest.main()
