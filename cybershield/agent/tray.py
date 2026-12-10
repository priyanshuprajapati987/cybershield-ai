"""Optional Windows system-tray icon for CyberShield AI (defensive, local-only).

Tray icon ke liye 2 OPTIONAL packages chahiye: `pystray` + `Pillow`.
Agar dono installed nahi hain:
  * `tray_available()` -> False
  * `run_tray()` sirf Hinglish install hint print karta hai (crash NAHI karta).

Menu items:
  * Open dashboard      -> default browser me http://127.0.0.1:<port>
  * Run risk scan now   -> snapshot lekar evaluate karta hai + score notification
  * Pause/Resume alerts -> thread-safe flag (service._emit isko consult kar sakta)
  * Quit                -> tray icon stop

Ye module kuch START nahi karta: na dashboard, na service — sirf tray icon
chalta hai (blocking). Defensive / authorized use only.
"""
from __future__ import annotations

import threading
import webbrowser
from typing import Any, Optional, Tuple

# --- thread-safe pause flag (alerts ke liye) ---------------------------------
_PAUSE_LOCK = threading.Lock()
_PAUSED = False

_INSTALL_HINT = (
    "⚠️  Tray icon abhi available nahi hai (pystray / Pillow missing).\n"
    "    Install karo:  pip install pystray pillow\n"
    "    Phir dobara run karo:  python -m cybershield.agent.tray"
)


def set_paused(value: bool) -> None:
    """Alerts pause ya resume karo (thread-safe)."""
    global _PAUSED
    with _PAUSE_LOCK:
        _PAUSED = bool(value)


def is_paused() -> bool:
    """True agar alerts currently paused hain (thread-safe)."""
    with _PAUSE_LOCK:
        return _PAUSED


def toggle_paused() -> bool:
    """Pause state ko toggle karo, naya state return karo."""
    global _PAUSED
    with _PAUSE_LOCK:
        _PAUSED = not _PAUSED
        return _PAUSED


# --- optional deps ------------------------------------------------------------
def _load_deps() -> Optional[Tuple[Any, Any, Any]]:
    """Return (pystray, Image, ImageDraw) ya None agar install nahi hain."""
    try:
        import pystray
        from PIL import Image, ImageDraw
        return pystray, Image, ImageDraw
    except Exception:
        return None


def tray_available() -> bool:
    """True sirf tab jab pystray + Pillow dono import ho sakein."""
    return _load_deps() is not None


# --- icon image (koi external asset file NAHI) --------------------------------
def _make_image(image_mod: Any, draw_mod: Any) -> Any:
    """64x64 shield-like blue square with white 'CS' text (pure PIL)."""
    img = image_mod.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = draw_mod.Draw(img)
    blue = (30, 92, 200, 255)
    white = (255, 255, 255, 255)

    # shield body (rounded square) + niche ka point
    try:
        d.rounded_rectangle([4, 3, 60, 47], radius=9, fill=blue, outline=white, width=3)
    except Exception:
        d.rectangle([4, 3, 60, 47], fill=blue, outline=white)
    try:
        d.polygon([(10, 43), (54, 43), (32, 62)], fill=blue)
    except Exception:
        pass

    # white "CS" text (default/arial font — no external files)
    font = None
    try:
        from PIL import ImageFont
        for name in ("arialbd.ttf", "arial.ttf", "segoeuib.ttf", "segoeui.ttf"):
            try:
                font = ImageFont.truetype(name, 24)
                break
            except Exception:
                continue
        if font is None:
            font = ImageFont.load_default()
    except Exception:
        font = None

    text = "CS"
    w, h = 26, 14
    try:
        bbox = d.textbbox((0, 0), text, font=font)
        w, h = bbox[2] - bbox[0], bbox[3] - bbox[1]
    except Exception:
        try:
            w, h = d.textsize(text, font=font)  # older Pillow
        except Exception:
            pass
    try:
        d.text((32 - w // 2, 25 - h // 2), text, font=font, fill=white)
    except Exception:
        pass
    return img


# --- notifications / scan -----------------------------------------------------
def _notify(icon: Any, title: str, message: str) -> None:
    """Best-effort: pystray notification -> Windows toast -> plain print."""
    try:
        if icon is not None:
            icon.notify(message=message, title=title)
            return
    except Exception:
        pass
    try:
        from cybershield.notify import toast
        if toast(title, message):
            return
    except Exception:
        pass
    print(f"{title}: {message}")


def _scan_now(icon: Any) -> None:
    """Snapshot lekar risk evaluate karo aur score notify karo."""
    try:
        from cybershield.agent import service
        report = service.evaluate_snapshot(service.take_snapshot())
        score = report.get("score", "?")
        severity = report.get("severity", "?")
        findings = len(report.get("findings") or [])
        _notify(icon, "CyberShield risk scan",
                f"Score {score}/100 ({severity}) — {findings} finding(s)")
    except Exception as e:
        _notify(icon, "CyberShield scan failed", str(e))


def _pause_label() -> str:
    return "Resume alerts" if is_paused() else "Pause alerts"


# --- menu ---------------------------------------------------------------------
def _build_menu(pystray_mod: Any, port: int) -> Any:
    def open_dashboard(icon: Any, item: Any = None) -> None:
        try:
            webbrowser.open(f"http://127.0.0.1:{int(port)}")
        except Exception as e:
            print("Dashboard khulne me error:", e)

    def scan_now(icon: Any, item: Any = None) -> None:
        # blocking scan hai — isliye background thread me taaki menu freeze na ho
        threading.Thread(target=_scan_now, args=(icon,), daemon=True).start()

    def toggle_pause(icon: Any, item: Any = None) -> None:
        set_paused(toggle_paused.__wrapped__() if False else not is_paused())

    def quit_app(icon: Any, item: Any = None) -> None:
        try:
            icon.stop()
        except Exception:
            pass

    return pystray_mod.Menu(
        pystray_mod.MenuItem("Open dashboard", open_dashboard),
        pystray_mod.MenuItem("Run risk scan now", scan_now),
        pystray_mod.MenuItem(_pause_label, toggle_pause, checked=lambda: is_paused()),
        pystray_mod.MenuItem("Quit", quit_app),
    )


# --- entry point --------------------------------------------------------------
def run_tray(port: int = 8787) -> None:
    """Tray icon chalao (BLOCKING). Kuch aur start nahi karta.

    Agar pystray/Pillow missing hain to install hint print karke return.
    """
    deps = _load_deps()
    if deps is None:
        print(_INSTALL_HINT)
        return
    pystray_mod, Image, ImageDraw = deps
    try:
        image = _make_image(Image, ImageDraw)
        icon = pystray_mod.Icon(
            "cybershield-ai",
            title="CyberShield AI",
            icon=image,
            menu=_build_menu(pystray_mod, port),
        )
        icon.run()  # blocks until Quit
    except Exception as e:
        print("⚠️  Tray icon start nahi ho paya:", e)
        print(_INSTALL_HINT)


if __name__ == "__main__":
    run_tray()
