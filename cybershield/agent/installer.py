"""Install/uninstall auto-start protection (runs the monitor at user logon).

Uses the current user's Startup folder (no admin required) with a hidden-window
launcher, so the agent starts silently at login. `uninstall` removes it cleanly.
"""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Dict

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STARTUP_DIR = (
    Path(os.environ.get("APPDATA", str(Path.home())))
    / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
)
STARTUP_LINK = STARTUP_DIR / "CyberShieldAI.vbs"
LAUNCHER_CMD = PROJECT_ROOT / "run_service.cmd"
VBS_TEMPLATE = (
    'Set sh = CreateObject("WScript.Shell")\n'
    'sh.Run """{cmd}""", 0, False\n'
)
CMD_TEMPLATE = (
    "@echo off\r\n"
    "cd /d \"{root}\"\r\n"
    "\"{python}\" -u -m cybershield.agent.cli --service >> \"{log}\" 2>&1\r\n"
)


def _python() -> Path:
    """Prefer pythonw (no console window) when available."""
    exe = Path(sys.executable)
    if exe.name.lower() == "python.exe":
        candidate = exe.with_name("pythonw.exe")
        if candidate.exists():
            return candidate
    return exe


def build_cmd_script() -> str:
    log = PROJECT_ROOT / "reports" / "service.log"
    return CMD_TEMPLATE.format(root=PROJECT_ROOT, python=_python(), log=log)


def build_vbs_script() -> str:
    return VBS_TEMPLATE.format(cmd=LAUNCHER_CMD)


def install() -> Dict[str, object]:
    if not (PROJECT_ROOT / "cybershield").is_dir():
        return {"ok": False, "error": f"Not a CyberShield project folder: {PROJECT_ROOT}"}
    try:
        LAUNCHER_CMD.write_text(build_cmd_script(), encoding="utf-8")
        STARTUP_DIR.mkdir(parents=True, exist_ok=True)
        STARTUP_LINK.write_text(build_vbs_script(), encoding="utf-8")
    except Exception as e:
        return {"ok": False, "error": str(e)}
    return {
        "ok": True,
        "startup_entry": str(STARTUP_LINK),
        "launcher": str(LAUNCHER_CMD),
        "message": "Auto-start installed. It will run hidden at every login.",
        "note": "Stop it with `uninstall` (or delete the Startup entry).",
    }


def uninstall() -> Dict[str, object]:
    removed = []
    for path in (STARTUP_LINK, LAUNCHER_CMD):
        try:
            if path.exists():
                path.unlink()
                removed.append(str(path))
        except Exception as e:
            return {"ok": False, "error": f"Could not remove {path}: {e}"}
    return {
        "ok": True,
        "removed": removed,
        "message": "Auto-start removed." if removed else "Nothing was installed.",
    }


def is_installed() -> bool:
    return STARTUP_LINK.exists() and LAUNCHER_CMD.exists()


def status() -> Dict[str, object]:
    installed = is_installed()
    return {
        "installed": installed,
        "startup_entry": str(STARTUP_LINK),
        "entry_exists": STARTUP_LINK.exists(),
        "launcher_exists": LAUNCHER_CMD.exists(),
        "project_root": str(PROJECT_ROOT),
    }
