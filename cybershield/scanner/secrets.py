"""Secret exposure scanner — apni files me hardcoded credentials dhundho.

Defensive / read-only: sirf apne project files scan karte hain (default repo
root; `.venv`, `.git`, `node_modules`, `__pycache__`, `reports`, `quarantine`,
`data`, `tests` skip). Koi file MODIFY/delete NAHI hoti.

Secret values kabhi print nahi hote — sirf masked preview
(``abcd...(32 chars)``). Findings shape analysis/risk.py jaisa:
``{level, points, title, detail, action}``.

Patterns well-known token formats detect karte hain (AWS/GitHub/Google/Slack/
JWT/private-key blocks) + assignment-style secrets (password/api_key = "...").
Public functions kabhi raise nahi karte.
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]

_SKIP_DIRS = {
    "__pycache__",
    ".venv",
    "venv",
    ".git",
    "node_modules",
    ".pytest_cache",
    "reports",
    "quarantine",
    "data",
    "tests",  # apne test fixtures (fake secrets) ko flag mat karo
}
_SKIP_FILES = {"secrets.py"}  # ye module khud (regex strings look like secrets)
_MAX_FILE_BYTES = 1024 * 1024  # 1 MiB cap per file
_MAX_FILES = 500
_MAX_FINDINGS = 40
_MAX_PER_FILE = 5

# (id, title, regex, level, points, capture_group_or_None)
# capture_group: match ke us group ki value hi secret hai (mask hoti hai);
# None -> pura match hi secret hai.
_PATTERNS: Tuple[Tuple[str, str, "re.Pattern[str]", str, int, Optional[int]], ...] = (
    (
        "aws-access-key",
        "AWS access key ID",
        re.compile(r"\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b"),
        "high",
        25,
        None,
    ),
    (
        "github-token",
        "GitHub token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b"),
        "high",
        25,
        None,
    ),
    (
        "google-api-key",
        "Google API key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "high",
        25,
        None,
    ),
    (
        "slack-token",
        "Slack token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        "high",
        25,
        None,
    ),
    (
        "private-key",
        "Private key block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        "critical",
        30,
        None,
    ),
    (
        "jwt",
        "JWT token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b"),
        "medium",
        15,
        None,
    ),
    (
        "stripe-key",
        "Stripe secret key",
        re.compile(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b"),
        "high",
        25,
        None,
    ),
    (
        "password-assign",
        "Hardcoded password",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret)\s*[=:]\s*"
            r"[\"']([^\"'\s]{6,})[\"']"
        ),
        "high",
        20,
        1,
    ),
    (
        "token-assign",
        "Hardcoded API key/token",
        re.compile(
            r"(?i)\b(?:api[_-]?key|apikey|auth[_-]?token|access[_-]?token|"
            r"secret[_-]?key|client[_-]?secret)\s*[=:]\s*[\"']([^\"'\s]{8,})[\"']"
        ),
        "high",
        20,
        1,
    ),
    (
        "db-conn-string",
        "Database connection string with password",
        re.compile(r"\b\w+://[^\s/:@]+:([^\s@/]{6,})@[^\s\"']+"),
        "high",
        20,
        1,
    ),
)

# Values jo secret jaisi dikhti hain par obviously nahi hain.
_FALSE_POSITIVES = {
    "none",
    "null",
    "true",
    "false",
    "changeme",
    "password",
    "secret",
    "token",
    "example",
    "placeholder",
    "your-key-here",
    "xxxxxxxx",
    "redacted",
}


def mask_value(value: str) -> str:
    """Secret ko masked preview me badalo — kabhi pura value mat dikhao."""
    v = str(value or "")
    if len(v) < 8:
        return "***"
    return f"{v[:4]}...({len(v)} chars)"


def _finding(
    level: str, points: int, title: str, detail: str, action: str
) -> Dict[str, Any]:
    return {
        "level": level,
        "points": points,
        "title": title,
        "detail": detail,
        "action": action,
    }


def scan_text(text: str, source: str = "<text>") -> List[Dict[str, Any]]:
    """Ek text ke andar secrets dhundho (mask + findings, kabhi raise nahi)."""
    findings: List[Dict[str, Any]] = []
    if not text:
        return findings
    try:
        seen_lines: set = set()  # per-line dedupe (ek line pe 2 patterns = 1 finding)
        for _pid, title, regex, level, points, group in _PATTERNS:
            if len(findings) >= _MAX_PER_FILE:
                break
            for m in regex.finditer(text):
                if len(findings) >= _MAX_PER_FILE:
                    break
                # line number (1-based) for the detail
                line = text.count("\n", 0, m.start()) + 1
                if line in seen_lines:
                    continue
                value = m.group(group) if group is not None else m.group(0)
                value = str(value or "").strip()
                if not value or value.lower() in _FALSE_POSITIVES:
                    continue
                masked = mask_value(value)
                seen_lines.add(line)
                findings.append(
                    _finding(
                        level,
                        points,
                        f"{title} in {source}",
                        f"{title} pattern matched at {source}:{line} "
                        f"(value: {masked}). Full value is never shown.",
                        "Rotate this credential NOW (issue a new one at the "
                        "provider), then remove it from the file and use an "
                        "env var / secrets manager instead.",
                    )
                )
                # per-line dedupe upar; ab tak ek hi finding per pattern per
                # line — baaki lines bhi scan hoti hain (cap: _MAX_PER_FILE)
    except Exception:
        return findings
    return findings


def _iter_files(roots: Sequence[Path]) -> List[Path]:
    """Roots se scanable files collect karo (skip dirs + size cap)."""
    out: List[Path] = []
    seen: set = set()
    for root in roots:
        try:
            root = Path(root)
        except (TypeError, ValueError):
            continue
        try:
            if root.is_file():
                candidates = [root]
            elif root.is_dir():
                candidates = []
                for dirpath, dirnames, filenames in os.walk(root):
                    dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
                    for name in filenames:
                        candidates.append(Path(dirpath) / name)
            else:
                continue  # missing path -> skip
        except OSError:
            continue
        for c in candidates:
            try:
                key = os.path.abspath(str(c))
            except Exception:
                key = str(c)
            if key in seen:
                continue
            seen.add(key)
            out.append(c)
    return out


def _read_text(path: Path) -> Optional[str]:
    """File ka text lo (size cap ke saath); binary/unreadable -> None."""
    try:
        st = path.stat()
        if st.st_size == 0 or st.st_size > _MAX_FILE_BYTES:
            return None
        data = path.read_bytes()
    except OSError:
        return None
    # binary heuristic: NUL byte in first 8KB
    if b"\x00" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace")


def scan(
    paths: Optional[Sequence[Any]] = None,
    max_files: int = _MAX_FILES,
    max_findings: int = _MAX_FINDINGS,
) -> Dict[str, Any]:
    """Secrets scan (read-only, never raises).

    Default roots: repo ka apna project (tests/data/reports skip).
    Returns ``{"ok": True, "scanned", "files_flagged", "findings", "roots"}``.
    """
    try:
        if paths:
            roots = [Path(p) for p in paths if p]
        else:
            roots = [PROJECT_ROOT]
        files = _iter_files(roots)[: max(1, int(max_files))]
        cap = max(1, int(max_findings))
        findings: List[Dict[str, Any]] = []
        flagged = 0
        scanned = 0
        for f in files:
            if len(findings) >= cap:
                break
            if f.name in _SKIP_FILES:
                continue
            text = _read_text(f)
            if text is None:
                continue
            scanned += 1
            try:
                rel = f.relative_to(PROJECT_ROOT).as_posix()
            except Exception:
                rel = str(f)
            file_findings = scan_text(text, source=rel)
            if file_findings:
                flagged += 1
                findings.extend(file_findings[: cap - len(findings)])
        return {
            "ok": True,
            "scanned": scanned,
            "files_flagged": flagged,
            "findings": findings,
            "roots": [str(r) for r in roots],
        }
    except Exception as exc:
        return {
            "ok": False,
            "error": str(exc) or exc.__class__.__name__,
            "scanned": 0,
            "files_flagged": 0,
            "findings": [],
            "roots": [],
        }
