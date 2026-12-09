from __future__ import annotations

import json
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import List

CONFIG_PATH = Path(__file__).resolve().parents[1] / "config.json"


@dataclass
class Config:
    poll_seconds: int = 5
    ollama_url: str = "http://localhost:11434/api/generate"
    ollama_model: str = "llama3.2"
    allowlist_ips: List[str] = None  # type: ignore[assignment]
    auto_block: bool = False  # always keep False by default for safety
    check_signatures: bool = True
    toast_alerts: bool = True
    natural_commands: bool = True  # unknown input = ask Jarvis

    def __post_init__(self) -> None:
        if self.allowlist_ips is None:
            self.allowlist_ips = ["127.0.0.1", "::1"]


def load_config() -> Config:
    if CONFIG_PATH.exists():
        try:
            data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            base = asdict(Config())
            base.update({k: v for k, v in data.items() if k in base})
            return Config(**base)
        except Exception:
            return Config()
    return Config()


def save_default_config() -> Path:
    if not CONFIG_PATH.exists():
        CONFIG_PATH.write_text(json.dumps(asdict(Config()), indent=2), encoding="utf-8")
    return CONFIG_PATH
