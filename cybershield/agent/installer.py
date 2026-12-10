"""Install/uninstall auto-start protection (runs the monitor at user logon).

Two options:
  * Startup folder (default, no admin required) — hidden VBS launcher.
  * Scheduled Task (`install(task=True)`, needs rights for logon triggers) —
    falls back to the Startup folder if schtasks refuses.

`uninstall` removes both cleanly.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Dict, Tuple

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STARTUP_DIR = (
    Path(os.environ.get("APPDATA", str(Path.home())))
    / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
)
STARTUP_LINK = STARTUP_DIR / "CyberShieldAI.vbs"
LAUNCHER_CMD = PROJECT_ROOT / "run_service.cmd"
TASK_NAME = "CyberShieldAI"
VBS_TEMPLATE = (
    'Set sh = CreateObject("WScript.Shell")\n'
    'sh.Run """{cmd}""", 0, False\n'
)
CMD_TEMPLATE = (
    "@echo off\r\n"
    "cd /d \"{root}\"\r\n"
    "\"{python}\" -u -m cybershield.agent.cli --service >> \"{log}\" 2>&1\r\n"
)

_TASK_CACHE: Tuple[bool, float] = (False, 0.0)
_TASK_CACHE_TTL = 60.0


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


def _run_schtasks(args: list) -> Tuple[int, str]:
    """Run schtasks.exe with args -> (returncode, combined output). Never raises."""
    exe = shutil.which("schtasks") or "schtasks.exe"
    try:
        r = subprocess.run([exe, *args], capture_output=True, text=True, timeout=20)
        return int(r.returncode), ((r.stdout or "") + (r.stderr or "")).strip()
    except Exception as e:  # pragma: no cover
        return 1, str(e)


def task_installed(refresh: bool = False) -> bool:
    """Is the Scheduled Task registered? (cached 60s — dashboard polls often)."""
    global _TASK_CACHE
    now = time.time()
    if not refresh and now - _TASK_CACHE[1] < _TASK_CACHE_TTL:
        return _TASK_CACHE[0]
    rc, _ = _run_schtasks(["/Query", "/TN", TASK_NAME])
    _TASK_CACHE = (rc == 0, now)
    return _TASK_CACHE[0]


def install(task: bool = False) -> Dict[str, object]:
    if not (PROJECT_ROOT / "cybershield").is_dir():
        return {"ok": False, "error": f"Not a CyberShield project folder: {PROJECT_ROOT}"}
    try:
        LAUNCHER_CMD.write_text(build_cmd_script(), encoding="utf-8")
        STARTUP_DIR.mkdir(parents=True, exist_ok=True)
        STARTUP_LINK.write_text(build_vbs_script(), encoding="utf-8")
    except Exception as e:
        return {"ok": False, "error": str(e)}

    result: Dict[str, object] = {
        "ok": True,
        "startup_entry": str(STARTUP_LINK),
        "launcher": str(LAUNCHER_CMD),
        "message": "Auto-start installed (Startup folder, hidden).",
        "note": "Stop it with `uninstall`.",
    }

    if task:
        rc, out = _run_schtasks(
            ["/Create", "/TN", TASK_NAME, "/TR", f'"{LAUNCHER_CMD}"',
             "/SC", "ONLOGON", "/F"]
        )
        if rc == 0:
            result["task"] = "registered"
            result["task_name"] = TASK_NAME
            result["message"] = "Auto-start installed (Scheduled Task + Startup folder)."
        else:
            # logon triggers often need elevation -> Startup folder still protects us
            result["task"] = "fallback"
            result["task_error"] = out[:300]
            result["note"] = (
                "Scheduled Task register nahi hua (rights chahiye). "
                "Startup folder wala auto-start active hai — wahi kaam karega."
            )
    return result


def uninstall() -> Dict[str, object]:
    removed = []
    for path in (STARTUP_LINK, LAUNCHER_CMD):
        try:
            if path.exists():
                path.unlink()
                removed.append(str(path))
        except Exception as e:
            return {"ok": False, "error": f"Could not remove {path}: {e}"}
    rc, _ = _run_schtasks(["/Delete", "/TN", TASK_NAME, "/F"])
    if rc == 0:
        removed.append(f"scheduled-task:{TASK_NAME}")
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
        "task_installed": task_installed(),
        "task_name": TASK_NAME,
        "project_root": str(PROJECT_ROOT),
    }
