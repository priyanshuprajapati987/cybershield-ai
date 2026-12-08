"""Rule-based risk scoring for the local device (defensive, authorized use).

The score is a simple heuristic (0-100). Higher = more attention needed.
It is intentionally transparent: every point comes with a readable reason.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict, field
from typing import Any, Dict, List, Optional

# Port -> (severity_points, reason, is_risky_when_public)
PORT_RULES: Dict[int, tuple] = {
    23: (25, "Telnet is plaintext/insecure — should not be exposed.", True),
    21: (10, "FTP is plaintext — use SFTP/FTPS instead.", True),
    139: (15, "NetBIOS session port — legacy, rarely needed.", True),
    445: (20, "SMB file sharing — high value target, never expose publicly.", True),
    3389: (25, "RDP — prime brute-force target, restrict via VPN.", True),
    5900: (20, "VNC — remote control service, ensure strong auth.", True),
    5985: (15, "WinRM — remote management, restrict access.", True),
    5986: (15, "WinRM (HTTPS) — remote management, restrict access.", True),
    22: (8, "SSH exposed on all interfaces — restrict to needed hosts.", True),
    135: (8, "RPC endpoint mapper — keep behind firewall.", True),
}

LOOPBACK_NAMES = {"127.0.0.1", "::1", "localhost", ""}


@dataclass
class RiskFinding:
    level: str  # info | low | medium | high
    points: int
    title: str
    detail: str
    action: str = ""


@dataclass
class RiskReport:
    score: int
    severity: str
    findings: List[RiskFinding] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "score": self.score,
            "severity": self.severity,
            "findings": [asdict(f) for f in self.findings],
        }


def _severity_for(score: int) -> str:
    if score >= 70:
        return "critical"
    if score >= 45:
        return "high"
    if score >= 25:
        return "medium"
    if score >= 10:
        return "low"
    return "ok"


def score_listening_ports(listening: List[Dict[str, Any]]) -> List[RiskFinding]:
    findings: List[RiskFinding] = []
    seen: set = set()
    for item in listening:
        if not isinstance(item, dict) or "port" not in item:
            continue
        port = item.get("port")
        address = str(item.get("address") or "").strip()
        proc = item.get("process") or "unknown"
        if not port or port in seen:
            continue
        rule = PORT_RULES.get(port)
        if not rule:
            continue
        points, reason, risky_when_public = rule
        public = address not in LOOPBACK_NAMES and address not in {"0.0.0.0", "::", "*"}
        # A port bound to 0.0.0.0/:: is reachable from the LAN (and internet if no NAT).
        wide_open = address in {"0.0.0.0", "::", "*"}
        if risky_when_public and (public or wide_open):
            seen.add(port)
            findings.append(
                RiskFinding(
                    level="high" if points >= 20 else "medium",
                    points=points,
                    title=f"Port {port} ({proc}) exposed",
                    detail=f"{reason} Bound on '{address or 'all'}' by {proc}.",
                    action=f"Restrict {port} in firewall or disable the service if unused.",
                )
            )
    return findings


def score_new_connections(
    new_conns: List[Dict[str, Any]], allowlist: Optional[List[str]] = None
) -> List[RiskFinding]:
    findings: List[RiskFinding] = []
    allow = set(allowlist or [])
    allow.update({"127.0.0.1", "::1", ""})
    for c in new_conns:
        if not isinstance(c, dict):
            continue
        raddr = str(c.get("raddr") or "-")
        remote_ip = raddr.split(":")[0] if ":" in raddr else raddr
        proc = c.get("process") or "unknown"
        if remote_ip in allow or remote_ip in {"-", "*"}:
            continue
        # Unknown outbound host: low, informational (it may be normal app traffic)
        findings.append(
            RiskFinding(
                level="low",
                points=2,
                title=f"New outbound connection: {proc} -> {remote_ip}",
                detail=f"Process {proc} (pid {c.get('pid')}) opened a connection to {raddr}.",
                action="Verify this host is expected for that app; block with `block <ip>` if not.",
            )
        )
    return findings


def score_process_activity(top_net: List[Dict[str, Any]]) -> List[RiskFinding]:
    findings: List[RiskFinding] = []
    for p in top_net:
        if not isinstance(p, dict) or "error" in p:
            continue
        conns = int(p.get("connections") or 0)
        name = p.get("name") or "unknown"
        if conns >= 40:
            findings.append(
                RiskFinding(
                    level="medium",
                    points=10,
                    title=f"{name} has very high connection count ({conns})",
                    detail="Could be a browser/CDN (normal) or a scanner/C2 (abnormal).",
                    action="Check `processes` / `netproc` and verify the binary path.",
                )
            )
        elif conns >= 20:
            findings.append(
                RiskFinding(
                    level="low",
                    points=4,
                    title=f"{name} has elevated connection count ({conns})",
                    detail="Worth a quick look if you don't recognise the process.",
                    action="Confirm the process path with `processes`.",
                )
            )
    return findings


def score_snapshot(
    listening: List[Dict[str, Any]],
    new_connections: Optional[List[Dict[str, Any]]] = None,
    top_network_processes: Optional[List[Dict[str, Any]]] = None,
    allowlist: Optional[List[str]] = None,
    extra_findings: Optional[List[Dict[str, Any]]] = None,
) -> RiskReport:
    findings: List[RiskFinding] = []
    findings += score_listening_ports(listening)
    if new_connections:
        findings += score_new_connections(new_connections, allowlist)
    if top_network_processes:
        findings += score_process_activity(top_network_processes)
    for f in extra_findings or []:
        try:
            findings.append(
                RiskFinding(
                    level=str(f.get("level", "low")),
                    points=int(f.get("points", 0)),
                    title=str(f.get("title", "")),
                    detail=str(f.get("detail", "")),
                    action=str(f.get("action", "")),
                )
            )
        except Exception:
            continue

    total = min(100, sum(f.points for f in findings))
    # de-duplicate identical titles (keeps the strongest signal)
    dedup: Dict[str, RiskFinding] = {}
    for f in findings:
        if f.title not in dedup or f.points > dedup[f.title].points:
            dedup[f.title] = f
    findings = sorted(dedup.values(), key=lambda f: f.points, reverse=True)
    total = min(100, sum(f.points for f in findings))
    return RiskReport(score=total, severity=_severity_for(total), findings=findings)
