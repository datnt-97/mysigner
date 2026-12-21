"""Configuration, directory layout, and persistent settings for MySigner."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import List

from .security import chmod_private_dir, chmod_private_file


DEFAULT_ANISETTE_SERVERS: List[str] = [
    "https://ani.sidestore.io",
    "https://anisette.nabzclan.vip",
]


@dataclass
class Settings:
    anisette_servers: List[str] = field(default_factory=lambda: list(DEFAULT_ANISETTE_SERVERS))
    zsign_path: str = ""
    daemon_port: int = 28822
    refresh_interval_minutes: int = 30
    refresh_threshold_hours: int = 48
    default_bundle_prefix: str = "com.mysigner"
    gui_password_hash: str = ""
    telegram_enabled: bool = False
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_warn_cooldown_hours: int = 12


class AppPaths:
    """Manages ~/.mysigner directory layout."""

    def __init__(self, base_dir: Path | None = None) -> None:
        self.base = base_dir or (Path.home() / ".mysigner")
        self.cache_dir = self.base / "cache"
        self.certs_dir = self.base / "certs"
        self.sessions_dir = self.base / "sessions"
        self.pairings_dir = self.base / "pairings"
        self.bin_dir = self.base / "bin"
        self.db_path = self.base / "installations.db"
        self.settings_path = self.base / "settings.json"
        self.daemon_log = self.base / "daemon.log"
        self.web_log = self.base / "web.log"

    def ensure_dirs(self) -> None:
        for d in (
            self.base,
            self.cache_dir,
            self.certs_dir,
            self.sessions_dir,
            self.pairings_dir,
            self.bin_dir,
        ):
            d.mkdir(parents=True, exist_ok=True)
            chmod_private_dir(d)

    def load_settings(self) -> Settings:
        self.ensure_dirs()
        if not self.settings_path.exists():
            s = Settings()
            self.save_settings(s)
            return s
        try:
            raw = json.loads(self.settings_path.read_text(encoding="utf-8"))
            defaults = asdict(Settings())
            defaults.update({k: v for k, v in raw.items() if k in defaults})
            return Settings(**defaults)
        except Exception:
            return Settings()

    def save_settings(self, settings: Settings) -> None:
        self.ensure_dirs()
        self.settings_path.write_text(
            json.dumps(asdict(settings), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        chmod_private_file(self.settings_path)
