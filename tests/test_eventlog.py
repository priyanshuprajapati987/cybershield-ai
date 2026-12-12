"""Unit tests for the read-only Windows Security event-log auditor.

No real wevtutil / eventlog access — subprocess runner mock hota hai.

Run: python -m unittest tests.test_eventlog -v
"""
import subprocess
import unittest
from unittest.mock import patch

from cybershield.analysis import eventlog

_FINDING_KEYS = {"level", "points", "title", "detail", "action"}
_LEVELS = {"critical", "high", "medium", "low"}
_ACCESS_DENIED_MSG = "Security log padhne ke liye Admin terminal chahiye (access denied)"

_XMLNS = "http://schemas.microsoft.com/windows/2004/08/events/event"


def _event_xml(
    event_id,
    system_time="2026-12-11T08:15:30.123456700Z",
    record="1001",
    data=None,
):
    """Ek wevtutil-jaisa <Event> XML block banao (namespace ke saath)."""
    data_xml = "".join(
        f'<Data Name="{k}">{v}</Data>' for k, v in (data or {}).items()
    )
    return (
        f'<Event xmlns="{_XMLNS}">'
        "<System>"
        '<Provider Name="Microsoft-Windows-Security-Auditing"/>'
        f"<EventID>{event_id}</EventID>"
        f'<TimeCreated SystemTime="{system_time}"/>'
        f"<EventRecordID>{record}</EventRecordID>"
        "</System>"
        f"<EventData>{data_xml}</EventData>"
        "</Event>"
    )


def _runner(rc=0, stdout="", stderr=""):
    """eventlog._run_wevtutil ke liye mock (dict return karta hai)."""

    def _run(cmd):
        return {"returncode": rc, "stdout": stdout, "stderr": stderr}

    return _run


def _entry(event_id, time="2026-12-11T08:15:30Z", record="1", message="", hint=""):
    return {
        "event_id": event_id,
        "time": time,
        "record": record,
        "message": message,
        "level_hint": hint,
    }


class QueryParsingTests(unittest.TestCase):
    def test_single_event_parsed(self):
        xml = _event_xml(
            4625,
            data={
                "TargetUserName": "alice",
                "IpAddress": "192.168.1.7",
                "LogonType": "3",
            },
        )
        with patch.object(
            eventlog, "_run_wevtutil", side_effect=_runner(stdout=xml)
        ):
            res = eventlog.query()
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 1)
        e = res["entries"][0]
        self.assertEqual(e["event_id"], 4625)
        self.assertEqual(e["time"], "2026-12-11T08:15:30.123456Z")
        self.assertEqual(e["record"], "1001")
        self.assertEqual(e["level_hint"], "medium")
        self.assertIn("TargetUserName=alice", e["message"])
        self.assertIn("IpAddress=192.168.1.7", e["message"])

    def test_bom_whitespace_and_xml_declaration(self):
        xml = (
            "\ufeff  \r\n<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
            + _event_xml(1102, record="500")
        )
        with patch.object(
            eventlog, "_run_wevtutil", side_effect=_runner(stdout=xml)
        ):
            res = eventlog.query()
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 1)
        e = res["entries"][0]
        self.assertEqual(e["event_id"], 1102)
        self.assertEqual(e["level_hint"], "critical")

    def test_multiple_events(self):
        xml = (
            _event_xml(4720, record="501", data={"TargetUserName": "mallory"})
            + "\n"
            + _event_xml(1102, record="502")
            + "\n"
            + _event_xml(
                4732,
                record="503",
                data={"MemberName": "mallory", "GroupName": "Administrators"},
            )
        )
        with patch.object(
            eventlog, "_run_wevtutil", side_effect=_runner(stdout=xml)
        ):
            res = eventlog.query()
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 3)
        self.assertEqual([e["event_id"] for e in res["entries"]], [4720, 1102, 4732])
        self.assertEqual(
            [e["level_hint"] for e in res["entries"]], ["high", "critical", "high"]
        )

    def test_empty_output_ok(self):
        with patch.object(eventlog, "_run_wevtutil", side_effect=_runner(stdout="")):
            res = eventlog.query()
        self.assertTrue(res["ok"])
        self.assertEqual(res["entries"], [])
        self.assertEqual(res["count"], 0)

    def test_whitespace_output_ok(self):
        with patch.object(
            eventlog, "_run_wevtutil", side_effect=_runner(stdout="\r\n   \n")
        ):
            res = eventlog.query()
        self.assertTrue(res["ok"])
        self.assertEqual(res["entries"], [])

    def test_malformed_xml_never_raises(self):
        broken = f'<Event xmlns="{_XMLNS}"><System><EventID>4625</EventID>'
        with patch.object(
            eventlog, "_run_wevtutil", side_effect=_runner(stdout=broken)
        ):
            res = eventlog.query()  # must not raise
        self.assertIsInstance(res, dict)
        self.assertIn("ok", res)
        self.assertEqual(res.get("entries"), [])

    def test_one_broken_event_keeps_good_ones(self):
        good = _event_xml(4625, record="9", data={"TargetUserName": "bob"})
        broken = '<Event xmlns="x"><System><EventID>999</EventID>'  # no closing tag
        with patch.object(
            eventlog, "_run_wevtutil", side_effect=_runner(stdout=good + broken)
        ):
            res = eventlog.query()
        self.assertTrue(res["ok"])
        self.assertEqual(res["count"], 1)
        self.assertEqual(res["entries"][0]["event_id"], 4625)

    def test_query_command_parameters(self):
        captured = {}

        def _run(cmd):
            captured["cmd"] = cmd
            return {"returncode": 0, "stdout": "", "stderr": ""}

        with patch.object(eventlog, "_run_wevtutil", side_effect=_run):
            res = eventlog.query(event_ids=(4625, 1102), limit=5, hours=48)
        self.assertTrue(res["ok"])
        cmd = captured["cmd"]
        self.assertEqual(cmd[0], "wevtutil.exe")
        self.assertEqual(cmd[1:3], ["qe", "Security"])
        q_arg = next(a for a in cmd if a.startswith("/q:"))
        self.assertIn("EventID=4625 or EventID=1102", q_arg)
        self.assertIn("172800000", q_arg)  # 48h in ms
        self.assertIn("/c:5", cmd)
        self.assertIn("/f:xml", cmd)
        self.assertIn("/rd:true", cmd)

    def test_limit_clamped_to_200(self):
        captured = {}

        def _run(cmd):
            captured["cmd"] = cmd
            return {"returncode": 0, "stdout": "", "stderr": ""}

        with patch.object(eventlog, "_run_wevtutil", side_effect=_run):
            eventlog.query(limit=99999)
        self.assertIn("/c:200", captured["cmd"])

    def test_message_capped_at_300_chars(self):
        data = {f"Field{i}": "x" * 60 for i in range(8)}
        data["TargetUserName"] = "alice"
        xml = _event_xml(4625, data=data)
        with patch.object(
            eventlog, "_run_wevtutil", side_effect=_runner(stdout=xml)
        ):
            res = eventlog.query()
        self.assertTrue(res["ok"])
        msg = res["entries"][0]["message"]
        self.assertLessEqual(len(msg), 300)
        self.assertIn("TargetUserName=alice", msg)  # priority field pehle hai


class QueryErrorTests(unittest.TestCase):
    def test_access_denied_exit_5(self):
        with patch.object(
            eventlog,
            "_run_wevtutil",
            side_effect=_runner(rc=5, stderr="Access is denied."),
        ):
            res = eventlog.query()
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], _ACCESS_DENIED_MSG)

    def test_access_denied_message_only(self):
        with patch.object(
            eventlog,
            "_run_wevtutil",
            side_effect=_runner(rc=1, stderr="Error: Access is denied."),
        ):
            res = eventlog.query()
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], _ACCESS_DENIED_MSG)

    def test_other_failure_uses_short_stderr(self):
        with patch.object(
            eventlog,
            "_run_wevtutil",
            side_effect=_runner(rc=1, stderr="The parameter is incorrect.\r\nmore"),
        ):
            res = eventlog.query()
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "The parameter is incorrect.")

    def test_wevtutil_missing_is_graceful(self):
        with patch.object(
            eventlog, "_run_wevtutil", side_effect=FileNotFoundError("wevtutil")
        ):
            res = eventlog.query()  # must not raise
        self.assertTrue(res["ok"])
        self.assertEqual(res["entries"], [])
        self.assertEqual(res["count"], 0)

    def test_timeout_never_raises(self):
        with patch.object(
            eventlog,
            "_run_wevtutil",
            side_effect=subprocess.TimeoutExpired(cmd="wevtutil.exe", timeout=20),
        ):
            res = eventlog.query()
        self.assertFalse(res["ok"])
        self.assertTrue(res.get("error"))

    def test_unexpected_runner_error_never_raises(self):
        with patch.object(
            eventlog, "_run_wevtutil", side_effect=OSError("boom")
        ):
            res = eventlog.query()
        self.assertFalse(res["ok"])
        self.assertIn("boom", res["error"])


class FindingsTests(unittest.TestCase):
    def test_ten_failed_logons_medium(self):
        entries = [
            _entry(4625, message="TargetUserName=alice | IpAddress=10.0.0.5")
            for _ in range(10)
        ]
        fs = eventlog.findings(entries)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f["level"], "medium")
        self.assertEqual(f["points"], 15)
        self.assertEqual(f["title"], "Brute-force pattern: 10 failed logons in 24h")
        self.assertIn("alice", f["detail"])
        self.assertIn("10.0.0.5", f["detail"])

    def test_three_failed_logons_low(self):
        entries = [_entry(4625, message="TargetUserName=bob") for _ in range(3)]
        fs = eventlog.findings(entries)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f["level"], "low")
        self.assertEqual(f["points"], 5)
        self.assertEqual(f["title"], "3 failed logon(s) in 24h")

    def test_single_failed_logon_low(self):
        fs = eventlog.findings([_entry(4625)])
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["level"], "low")
        self.assertIn("1 failed logon(s)", fs[0]["title"])

    def test_hours_appears_in_title(self):
        entries = [_entry(4625) for _ in range(10)]
        fs = eventlog.findings(entries, hours=48)
        self.assertEqual(fs[0]["title"], "Brute-force pattern: 10 failed logons in 48h")

    def test_4720_high_with_account_name(self):
        entries = [_entry(4720, message="TargetUserName=mallory")]
        fs = eventlog.findings(entries)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f["level"], "high")
        self.assertEqual(f["points"], 25)
        self.assertEqual(f["title"], "New local user account created: mallory")

    def test_4720_unknown_name(self):
        fs = eventlog.findings([_entry(4720)])
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0]["title"], "New local user account created: unknown")

    def test_4732_high(self):
        entries = [
            _entry(4732, message="MemberName=mallory | GroupName=Administrators")
        ]
        fs = eventlog.findings(entries)
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f["level"], "high")
        self.assertEqual(f["points"], 25)
        self.assertEqual(f["title"], "Account added to a privileged local group")
        self.assertIn("mallory", f["detail"])

    def test_1102_critical(self):
        fs = eventlog.findings([_entry(1102)])
        self.assertEqual(len(fs), 1)
        f = fs[0]
        self.assertEqual(f["level"], "critical")
        self.assertEqual(f["points"], 30)
        self.assertEqual(f["title"], "Security audit log was CLEARED")

    def test_empty_entries(self):
        self.assertEqual(eventlog.findings([]), [])
        self.assertEqual(eventlog.findings(None), [])

    def test_garbage_entries_never_raise(self):
        self.assertEqual(eventlog.findings(["junk", None, 42, {"nope": 1}]), [])

    def test_mixed_list_cap_shape_and_order(self):
        entries = (
            [_entry(4625) for _ in range(15)]
            + [_entry(4720, message=f"TargetUserName=user{i}") for i in range(3)]
            + [_entry(4732) for _ in range(2)]
            + [_entry(1102)]
        )
        fs = eventlog.findings(entries)
        self.assertLessEqual(len(fs), 8)
        self.assertGreater(len(fs), 0)
        points = [f["points"] for f in fs]
        self.assertEqual(points, sorted(points, reverse=True))  # strongest first
        for f in fs:
            self.assertTrue(_FINDING_KEYS.issubset(f.keys()), f)
            self.assertIn(f["level"], _LEVELS)
            self.assertIsInstance(f["points"], int)
            self.assertGreater(f["points"], 0)
            self.assertTrue(f["title"])
            self.assertTrue(f["detail"])
            self.assertTrue(f["action"])

    def test_dedupe_identical_titles(self):
        fs = eventlog.findings([_entry(1102), _entry(1102, record="2")])
        self.assertEqual(len(fs), 1)
        fs2 = eventlog.findings(
            [
                _entry(4720, message="TargetUserName=mallory"),
                _entry(4720, message="TargetUserName=mallory", record="2"),
            ]
        )
        self.assertEqual(len(fs2), 1)
        self.assertEqual(fs2[0]["title"], "New local user account created: mallory")

    def test_distinct_4720_names_get_separate_findings(self):
        fs = eventlog.findings(
            [
                _entry(4720, message="TargetUserName=alice"),
                _entry(4720, message="TargetUserName=bob"),
            ]
        )
        titles = sorted(f["title"] for f in fs)
        self.assertEqual(
            titles,
            [
                "New local user account created: alice",
                "New local user account created: bob",
            ],
        )


class AuditTests(unittest.TestCase):
    def test_audit_counts_and_findings(self):
        entries = [
            _entry(4625, message="TargetUserName=alice | IpAddress=10.0.0.5"),
            _entry(4625, message="TargetUserName=alice | IpAddress=10.0.0.5"),
            _entry(4720, message="TargetUserName=mallory"),
            _entry(1102),
        ]
        with patch.object(
            eventlog, "query", return_value={"ok": True, "entries": entries, "count": 4}
        ):
            res = eventlog.audit(hours=24, limit=50)
        self.assertTrue(res["ok"])
        self.assertEqual(res["counts"], {4625: 2, 4720: 1, 1102: 1})
        self.assertEqual(len(res["entries"]), 4)
        self.assertGreaterEqual(len(res["findings"]), 3)
        for f in res["findings"]:
            self.assertTrue(_FINDING_KEYS.issubset(f.keys()), f)

    def test_audit_passes_hours_and_limit_to_query(self):
        with patch.object(
            eventlog, "query", return_value={"ok": True, "entries": [], "count": 0}
        ) as q:
            res = eventlog.audit(hours=48, limit=100)
        q.assert_called_once_with(limit=100, hours=48)
        self.assertTrue(res["ok"])
        self.assertEqual(res["counts"], {})
        self.assertEqual(res["findings"], [])

    def test_audit_query_failure(self):
        with patch.object(
            eventlog,
            "query",
            return_value={"ok": False, "error": _ACCESS_DENIED_MSG},
        ):
            res = eventlog.audit()
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], _ACCESS_DENIED_MSG)
        self.assertEqual(res["findings"], [])
        self.assertEqual(res["counts"], {})
        self.assertEqual(res["entries"], [])

    def test_audit_never_raises_with_garbage_entries(self):
        junk = ["junk", {"event_id": "not-an-int"}, {"event_id": 4625}]
        with patch.object(
            eventlog, "query", return_value={"ok": True, "entries": junk, "count": 3}
        ):
            res = eventlog.audit()
        self.assertTrue(res["ok"])
        self.assertEqual(res["counts"], {4625: 1})
        self.assertEqual(len(res["entries"]), 2)


if __name__ == "__main__":
    unittest.main()
