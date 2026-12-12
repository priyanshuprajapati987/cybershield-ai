"""Reporting: self-contained HTML security digest (defensive, local-only)."""
from .digest import build_data, generate, render_html

__all__ = ["build_data", "render_html", "generate"]
