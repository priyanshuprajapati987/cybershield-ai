"""Tests for the Jarvis brain helpers (offline, no Ollama required)."""
import unittest

from cybershield.agent.brain import (
    KNOWN_COMMANDS,
    _context_block,
    _rule_based_answer,
    looks_like_command,
)


CTX = {
    "status": {"hostname": "TEST-PC", "platform": "Windows-11", "is_admin": False},
    "local_scan": {
        "findings": [
            {"level": "warning", "message": "RDP open"},
            {"level": "info", "message": "all good"},
        ]
    },
    "connections": [{"pid": 1}, {"pid": 2}],
    "listening_ports": [{"port": 443}],
    "risk": {"score": 75, "severity": "high", "findings": [{"level": "high", "title": "Port 445 exposed", "detail": "SMB"}]},
    "recent_alerts": [{"level": "high", "message": "Risk score 75/100"}],
}


class BrainTests(unittest.TestCase):
    def test_command_detection(self):
        self.assertTrue(looks_like_command("risk"))
        self.assertTrue(looks_like_command("scan local"))
        self.assertFalse(looks_like_command("abhi risk kya hai?"))
        self.assertFalse(looks_like_command(""))

    def test_known_commands_cover_cli(self):
        for c in ["status", "install", "protect", "verify", "service", "brain", "explain"]:
            self.assertIn(c, KNOWN_COMMANDS)

    def test_risk_answer_includes_score(self):
        out = _rule_based_answer("is my system safe?", CTX)
        self.assertIn("75", out)
        self.assertIn("RDP open", out)

    def test_block_answer_is_defensive(self):
        out = _rule_based_answer("how to block an ip?", CTX)
        self.assertIn("block <ip>", out)
        self.assertIn("unblock", out)
        # never instructions for attacking others
        self.assertNotIn("scan other", out.lower())

    def test_context_block_is_compact(self):
        block = _context_block(CTX)
        self.assertIn("TEST-PC", block)
        self.assertIn("75/100", block)
        self.assertIn("Port 445 exposed", block)
        self.assertLess(len(block), 2000)

    def test_default_answer_lists_commands(self):
        out = _rule_based_answer("hello", CTX)
        self.assertIn("risk", out)


if __name__ == "__main__":
    unittest.main()
