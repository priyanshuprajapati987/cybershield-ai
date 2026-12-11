"""Startup / Autorun auditor — apne hi device ka read-only auto-start audit.

Ye module sirf DEKHTA hai (defensive, authorized use only): Registry Run/RunOnce
keys aur Windows Startup folders scan karta hai, aur suspicious entries ko
risk findings me badal deta hai (shape same as analysis/risk.py aur
threats/blocklist.py).

* Koi bhi entry DELETE ya modify NAHI hoti — audit hamesha read-only hai.
* Har reader chhota internal function hai (`_registry_run_entries`,
  `_startup_folder_entries`) taaki tests unhe monkeypatch kar saken.
* Public functions kabhi raise nahi karte — hamesha {"ok": bool, ...} return
  karte hain (findings() list return karta hai, wo list-shaped "public dict"
  nahi hai — spec ke hisaab se).
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# winreg sirf Windows pe hota hai — import fail ho to scan khali chalega.
try:
    import winreg  # type: ignore
except Exception:  # pragma: no cover - non-Windows ya broken env
    winreg = None  # type: ignore

_MAX_FINDINGS = 8

# Hamara apna launcher — list me aayega par suspicious flag kabhi nahi.
_OWN_LAUNCHERS = {"cybershieldai.vbs"}

# Registry Run/RunOnce keys (HKCU + HKLM, dono views for HKLM).
_RUN_SUBKEYS: Tuple[str, ...] = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
)

# Startup folder file types jo auto-start ho sakte hain.
_STARTUP_EXTS = {".lnk", ".cmd", ".bat", ".vbs", ".exe", ".ps1"}

# High rule: target in Temp / Downloads / AppData\Local\Temp jaise dirs me ho.
_HIGH_DIRS = ("\\temp\\", "\\downloads\\")
# Medium rule: user-writable dirs (Desktop/Documents bhi yahan).
_USER_WRITABLE_DIRS = (
    "\\desktop\\",
    "\\documents\\",
    "\\my documents\\",
    "\\downloads\\",
    "\\temp\\",
)
# Standard (generally trusted) install locations — lnk low rule ke liye.
_STANDARD_PATH_MARKERS = ("\\windows\\", "\\program files\\", "\\programdata\\")

# Obfuscation markers — ek bhi match = high/25.
# (regex, human reason)
_OBFUSCATION_RULES: Tuple[Tuple[str, str], ...] = (
    (r"(?i)(?:^|\s)-(?:enc|encodedcommand)\b", "encoded PowerShell (-enc/-EncodedCommand)"),
    (r"(?i)powershell(?:\.exe)?[\s\S]*?(?:-w|-windowstyle)\s+hidden", "hidden PowerShell window"),
    (r"(?i)\bcmd(?:\.exe)?\s+/c\s+start", "cmd /c start chain"),
    (r"(?i)\bmshta\b", "mshta execution"),
    (
        r"(?i)\b(?:regsvr32|rundll32)\b[\s\S]*?(?:https?://|scrobj:)",
        "regsvr32/rundll32 with remote script",
    ),
    (
        r"(?i)\b(?:wscript|cscript)\b[\s\S]*?(?:%temp%|\\temp\\)",
        "script host running from Temp",
    ),
)

_URL_RE = re.compile(r"(?i)https?://")
_DRIVE_ANCHOR_RE = re.compile(r"[A-Za-z]:\\")
_QUOTED_RE = re.compile(r'"([^"]+)"')


# --------------------------------------------------------------------------- #
# Small internal readers (tests inhe monkeypatch karte hain)
# --------------------------------------------------------------------------- #
def _registry_run_entries() -> List[Dict[str, Any]]:
    """HKCU/HKLM Run + RunOnce keys padho (read-only). Kabhi raise nahi karta."""
    out: List[Dict[str, Any]] = []
    if winreg is None:  # non-Windows / import failed -> khali scan
        return out
    hives: Tuple[Tuple[str, int], ...] = (
        ("HKCU", winreg.HKEY_CURRENT_USER),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE),
    )
    for hive_name, hive_const in hives:
        for subkey in _RUN_SUBKEYS:
            # HKLM ko 32-bit aur 64-bit views dono me padho (duplicates dedupe honge).
            if hive_name == "HKLM":
                views = (
                    winreg.KEY_READ | winreg.KEY_WOW64_32KEY,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                )
            else:
                views = (winreg.KEY_READ,)
            for access in views:
                view_label = ""
                if hive_name == "HKLM":
                    view_label = " (32-bit view)" if access & winreg.KEY_WOW64_32KEY else " (64-bit view)"
                try:
                    with winreg.ConnectRegistry(None, hive_const) as reg:
                        with winreg.OpenKey(reg, subkey, 0, access) as key:
                            i = 0
                            while True:
                                try:
                                    name, value, _vtype = winreg.EnumValue(key, i)
                                except OSError:
                                    break  # ERROR_NO_MORE_ITEMS ya padhna skip
                                i += 1
                                if not isinstance(value, str) or not str(name):
                                    continue
                                out.append(
                                    {
                                        "name": str(name),
                                        "command": str(value),
                                        "location": f"{hive_name}\\{subkey}{view_label}",
                                        "source": "registry",
                                    }
                                )
                except Exception:
                    # Ek unreadable key/poori key scan ko nahi todni chahiye.
                    continue
    return out


def _user_startup_folder() -> Path:
    """User ka Startup folder (APPDATA based, fallback = home dir)."""
    appdata = os.environ.get("APPDATA")
    if appdata:
        return Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    return (
        Path.home()
        / "AppData"
        / "Roaming"
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs"
        / "Startup"
    )


def _common_startup_folder() -> Path:
    """Common (all users) Startup folder — ProgramData se."""
    program_data = os.environ.get("ProgramData") or r"C:\ProgramData"
    return Path(program_data) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"


def _startup_folder_entries(folder: Path) -> List[Dict[str, Any]]:
    """Ek Startup folder ke auto-start files list karo (read-only, raise nahi)."""
    out: List[Dict[str, Any]] = []
    try:
        path = Path(folder)
        if not path.is_dir():
            return out
        lowered = str(path).lower()
        source = "startup-common" if "programdata" in lowered else "startup-user"
        for item in sorted(path.iterdir()):
            try:
                if not item.is_file():
                    continue
                if item.suffix.lower() not in _STARTUP_EXTS:
                    continue
                out.append(
                    {
                        "name": item.stem,
                        "command": str(item),
                        "location": str(path),
                        "source": source,
                    }
                )
            except OSError:
                continue  # ek corrupt entry poora folder nahi rokti
    except Exception:
        return out
    return out


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _entry_key(entry: Dict[str, Any]) -> Tuple[str, str, str]:
    """Dedupe key: (hive/location, name, command) — spec ke hisaab se."""
    location = str(entry.get("location") or "")
    upper = location.upper()
    if upper.startswith("HKCU") or upper.startswith("HKLM"):
        hive = upper.split("\\", 1)[0]
    else:
        hive = location
    return (
        hive,
        str(entry.get("name") or "").lower(),
        str(entry.get("command") or "").lower(),
    )


def _is_own_entry(entry: Dict[str, Any]) -> bool:
    """CyberShieldAI.vbs launcher = hamara apna — flag kabhi nahi."""
    name = str(entry.get("name") or "").strip().lower()
    command = str(entry.get("command") or "").strip().lower()
    base = command.rsplit("\\", 1)[-1].rsplit("/", 1)[-1].strip('"')
    return name in _OWN_LAUNCHERS or base in _OWN_LAUNCHERS


def _probe_file(candidate: str) -> bool:
    """Kya ye candidate disk pe ek FILE hai? (extraction ke liye probe, raise nahi)."""
    try:
        expanded = os.path.expandvars(str(candidate or "").strip().strip('"'))
        if not expanded:
            return False
        return Path(expanded).is_file()
    except Exception:
        return False


def _extract_target(command: str) -> str:
    """Command se primary file target nikalo ("" agar koi absolute path nahi)."""
    cmd = str(command or "").strip()
    if not cmd:
        return ""
    # 1) Command shuru hi quoted path se hoti hai: "C:\Program Files\App\a.exe" --x
    m = re.match(r'\s*"([^"]+)"', cmd)
    if m and ("\\" in m.group(1) or "/" in m.group(1)):
        return m.group(1).strip()
    # 2) Beech me quoted path: wscript "C:\Users\x\AppData\Local\Temp\a.vbs"
    m = _QUOTED_RE.search(cmd)
    if m and re.match(r"(?i)^[a-z]:\\", m.group(1).strip()):
        return m.group(1).strip()
    # 3) Unquoted path (spaces ke saath): longest existing-file prefix lo —
    #    `C:\Program Files\Docker\...\Docker Desktop.exe` jaise paths pe pehla
    #    token (`C:\Program`) pakad kar false "missing" flag NAHI dena hai.
    m = _DRIVE_ANCHOR_RE.search(cmd)
    if m:
        tokens = cmd[m.start() :].split()
        if tokens:
            for i in range(len(tokens), 0, -1):
                cand = " ".join(tokens[:i]).rstrip(",;)'")
                if _probe_file(cand):
                    return cand
            # Kuch bhi exist nahi karta -> pehla token (broken entry hi pakdi jayegi).
            return tokens[0].rstrip(",;)'")
    return ""


def _target_exists(target: str) -> bool:
    """Target file exist karti hai? Doubt ho to True (false-positive avoid)."""
    try:
        expanded = os.path.expandvars(str(target or "").strip().strip('"'))
        if not expanded:
            return True
        return Path(expanded).exists()
    except Exception:
        return True


def _path_in_dirs(target: str, dirs: Tuple[str, ...]) -> bool:
    """Path ke andar koi given dir suffix hai? (case-insensitive, / -> \\)."""
    norm = "\\" + str(target or "").strip().strip('"').replace("/", "\\").lower() + "\\"
    return any(d in norm for d in dirs)


def _is_standard_path(target: str) -> bool:
    """Windows / Program Files / ProgramData jaisi trusted location?"""
    norm = "\\" + str(target or "").replace("/", "\\").lower() + "\\"
    return any(m in norm for m in _STANDARD_PATH_MARKERS)


def _lnk_target(lnk_path: Path) -> str:
    """.lnk ke andar ka embedded target path nikalne ki halki koshish.

    .lnk me paths UTF-16LE me store hote hain — poore file ko decode karke
    drive-letter path dhundhte hain. Best-effort hai (galeech input par "").
    """
    try:
        data = Path(lnk_path).read_bytes()
        text = data.decode("utf-16-le", errors="ignore")
    except Exception:
        return ""
    m = re.search(
        r"[A-Za-z]:\\[^\x00-\x1f\"<>|?*]+?\.(?:exe|com|bat|cmd|vbs|ps1)",
        text,
        re.IGNORECASE,
    )
    return m.group(0) if m else ""


def _finding(level: str, points: int, title: str, detail: str, action: str) -> Dict[str, Any]:
    """Repo-standard finding shape (risk.py / blocklist.py jaisa)."""
    return {
        "level": level,
        "points": points,
        "title": title,
        "detail": detail,
        "action": action,
    }


# Safe next steps — KABHI auto-delete recommend mat karo (read-only audit).
_ACTION_VERIFY = (
    "Verify via `risk` / check file signature; remove only if you recognize it — "
    "`autorun` is read-only and never deletes anything."
)
_ACTION_VERIFY_PATH = (
    "Check the file signature/publisher and `risk` se verify karo; entry tabhi "
    "hatana jab aap use pehchante ho — `autorun` sirf padhta hai."
)


# --------------------------------------------------------------------------- #
# Public API
# --------------------------------------------------------------------------- #
def list_entries() -> Dict[str, Any]:
    """Saare auto-start entries list karo (registry + startup folders, read-only).

    Returns: {"ok": True, "entries": [{"name","command","location","source"}]}
    ya kisi unexpected failure par {"ok": False, "error": ...}. Ek unreadable
    source (ya winreg import failure) poora scan nahi todta.
    """
    try:
        entries: List[Dict[str, Any]] = []
        seen: Set[Tuple[str, str, str]] = set()
        readers = (
            _registry_run_entries,
            lambda: _startup_folder_entries(_user_startup_folder()),
            lambda: _startup_folder_entries(_common_startup_folder()),
        )
        for read in readers:
            try:
                batch = read()
            except Exception:
                # Reader khud raise kare (jaise winreg missing) -> skip & continue.
                continue
            for raw in batch or []:
                if not isinstance(raw, dict):
                    continue
                key = _entry_key(raw)
                if key in seen:
                    continue
                seen.add(key)
                entries.append(
                    {
                        "name": str(raw.get("name") or ""),
                        "command": str(raw.get("command") or ""),
                        "location": str(raw.get("location") or ""),
                        "source": str(raw.get("source") or ""),
                    }
                )
        return {"ok": True, "entries": entries}
    except Exception as ex:  # last-resort guard — public API kabhi raise nahi karega
        return {
            "ok": False,
            "error": str(ex) or ex.__class__.__name__,
            "entries": [],
        }


def _best_finding_for(entry: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Ek entry ke liye sabse strong rule apply karo (ek hi finding per entry)."""
    name = str(entry.get("name") or "unknown")
    command = str(entry.get("command") or "")
    location = str(entry.get("location") or "")
    source = str(entry.get("source") or "")
    if not command:
        return None
    if _is_own_entry(entry):
        return None  # hamara apna launcher — list me hai, flag nahi

    detail = f'Command: "{command}" | Location: {location} | Source: {source}'
    candidates: List[Dict[str, Any]] = []

    target = _extract_target(command)

    # HIGH/25: missing target file (broken / hijack-prone entry).
    if target and re.match(r"(?i)^[a-z]:\\", target) and not _target_exists(target):
        candidates.append(
            _finding(
                "high",
                25,
                f'Suspicious autorun: "{name}" points to a missing file',
                f"Target file exist nahi karti — entry broken ya hijack-prone ho sakti hai. {detail}",
                _ACTION_VERIFY_PATH,
            )
        )

    # HIGH/25: target Temp / Downloads / AppData\Local\Temp me hai.
    if target and _path_in_dirs(target, _HIGH_DIRS):
        candidates.append(
            _finding(
                "high",
                25,
                f'Suspicious autorun: "{name}" runs from Temp',
                f"Target user ke volatile Temp/Downloads folder me hai. {detail}",
                _ACTION_VERIFY,
            )
        )

    # HIGH/25: obfuscation markers (encoded PS, hidden window, mshta, ...).
    for pattern, reason in _OBFUSCATION_RULES:
        if re.search(pattern, command):
            candidates.append(
                _finding(
                    "high",
                    25,
                    f'Suspicious autorun: "{name}" uses obfuscated launch ({reason})',
                    f"Command obfuscation/LOLBin pattern dikhata hai: {reason}. {detail}",
                    _ACTION_VERIFY,
                )
            )
            break  # ek entry par ek obfuscation finding kaafi hai

    # MEDIUM/10: target user-writable dir (Desktop/Documents/...) me hai.
    if target and _path_in_dirs(target, _USER_WRITABLE_DIRS):
        candidates.append(
            _finding(
                "medium",
                10,
                f'Suspicious autorun: "{name}" runs from a user-writable folder',
                f"Target kisi user-writable jagah se chal raha hai (Program Files nahi). {detail}",
                _ACTION_VERIFY_PATH,
            )
        )

    # MEDIUM/10: command me http(s):// URL hai.
    if _URL_RE.search(command):
        candidates.append(
            _finding(
                "medium",
                10,
                f'Suspicious autorun: "{name}" command contains a URL',
                f"Auto-start command remote URL refer kar raha hai. {detail}",
                _ACTION_VERIFY,
            )
        )

    # LOW/5: Startup ka .lnk kisi non-standard exe path point kar raha hai.
    if source.startswith("startup") and command.lower().endswith(".lnk"):
        lnk_target = _lnk_target(Path(command))
        if (
            lnk_target
            and lnk_target.lower().endswith((".exe", ".com", ".bat", ".cmd", ".vbs", ".ps1"))
            and not _is_standard_path(lnk_target)
        ):
            candidates.append(
                _finding(
                    "low",
                    5,
                    f'Suspicious autorun: "{name}" shortcut targets a non-standard path',
                    f"Shortcut ka target non-standard location me hai: {lnk_target}. {detail}",
                    _ACTION_VERIFY,
                )
            )

    if not candidates:
        return None
    # Sabse strong finding rakho (points zyada wali; tie par pehli).
    return max(candidates, key=lambda f: int(f.get("points") or 0))


def findings(entries: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
    """Auto-start entries ko suspicious heuristics se flag karo (max 8, deduped).

    entries=None ho to pehle list_entries() chala kar uske results use honge.
    Kabhi raise nahi karta — error par khali list.
    """
    try:
        if entries is None:
            res = list_entries()
            entries = res.get("entries") if isinstance(res, dict) else None
        items = [e for e in (entries or []) if isinstance(e, dict)]

        by_title: Dict[str, Dict[str, Any]] = {}
        for entry in items:
            try:
                found = _best_finding_for(entry)
            except Exception:
                continue  # ek kharab entry poora findings run nahi todti
            if found:
                # dedupe by title (strongest rehne do)
                title = str(found.get("title") or "")
                old = by_title.get(title)
                if old is None or int(found.get("points") or 0) > int(old.get("points") or 0):
                    by_title[title] = found

        ordered = sorted(
            by_title.values(),
            key=lambda f: int(f.get("points") or 0),
            reverse=True,
        )
        return ordered[:_MAX_FINDINGS]
    except Exception:
        return []


def audit() -> Dict[str, Any]:
    """Entries + findings ka combined read-only audit.

    Returns: {"ok", "entries", "findings", "scanned"}.
    """
    try:
        res = list_entries()
        if not isinstance(res, dict) or not res.get("ok"):
            return {
                "ok": False,
                "error": str((res or {}).get("error") or "scan failed"),
                "entries": [],
                "findings": [],
                "scanned": 0,
            }
        entries = [e for e in (res.get("entries") or []) if isinstance(e, dict)]
        found = findings(entries)
        return {
            "ok": True,
            "entries": entries,
            "findings": found,
            "scanned": len(entries),
        }
    except Exception as ex:
        return {
            "ok": False,
            "error": str(ex) or ex.__class__.__name__,
            "entries": [],
            "findings": [],
            "scanned": 0,
        }
