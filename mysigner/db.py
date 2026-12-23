"""SQLite database and SHA-256 file cache for tracking sideloaded apps and auto-refresh."""

from __future__ import annotations

import hashlib
import json
import shutil
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import List, Optional


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


@dataclass
class InstallationRecord:
    id: int
    udid: str
    bundle_id: str
    app_name: str
    apple_id: str
    ipa_cache_path: str
    dylibs: List[str]
    p12_path: str
    provision_path: str
    signed_at: str
    expires_at: str
    auto_refresh: bool
    last_status: str
    last_warned_at: str = ""

    @property
    def expires_dt(self) -> datetime:
        return datetime.fromisoformat(self.expires_at)

    def hours_until_expiry(self) -> float:
        return (self.expires_dt - _utc_now()).total_seconds() / 3600.0

    def needs_refresh(self, threshold_hours: int = 48) -> bool:
        if not self.auto_refresh:
            return False
        return _utc_now() + timedelta(hours=threshold_hours) >= self.expires_dt

    def can_send_warning(self, cooldown_hours: int = 12) -> bool:
        if not self.last_warned_at:
            return True
        try:
            last_dt = datetime.fromisoformat(self.last_warned_at)
            return _utc_now() >= last_dt + timedelta(hours=cooldown_hours)
        except Exception:
            return True


class InstallationDB:
    """SQLite store for devices, installations, and cached files."""

    def __init__(self, db_path: Path, cache_dir: Path) -> None:
        self.db_path = db_path
        self.cache_dir = cache_dir
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS devices (
                    udid TEXT PRIMARY KEY,
                    name TEXT NOT NULL DEFAULT '',
                    ios_version TEXT NOT NULL DEFAULT '',
                    remote_host TEXT NOT NULL DEFAULT '',
                    last_seen TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS installations (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    udid TEXT NOT NULL,
                    bundle_id TEXT NOT NULL,
                    app_name TEXT NOT NULL DEFAULT '',
                    apple_id TEXT NOT NULL DEFAULT '',
                    ipa_cache_path TEXT NOT NULL,
                    dylibs_json TEXT NOT NULL DEFAULT '[]',
                    p12_path TEXT NOT NULL DEFAULT '',
                    provision_path TEXT NOT NULL DEFAULT '',
                    signed_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    auto_refresh INTEGER NOT NULL DEFAULT 1,
                    last_status TEXT NOT NULL DEFAULT 'ok',
                    last_warned_at TEXT NOT NULL DEFAULT '',
                    UNIQUE(udid, bundle_id)
                );

                CREATE TABLE IF NOT EXISTS webhooks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    slug TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    token_hash TEXT NOT NULL,
                    token_preview TEXT NOT NULL DEFAULT '',
                    token_enc TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    apple_id TEXT NOT NULL DEFAULT '',
                    udids_json TEXT NOT NULL DEFAULT '[]',
                    bundle_id TEXT NOT NULL DEFAULT '',
                    install_after_sign INTEGER NOT NULL DEFAULT 1,
                    auto_refresh INTEGER NOT NULL DEFAULT 1,
                    remove_plugins INTEGER NOT NULL DEFAULT 0,
                    notify_telegram INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL,
                    last_triggered_at TEXT NOT NULL DEFAULT '',
                    last_status TEXT NOT NULL DEFAULT '',
                    trigger_count INTEGER NOT NULL DEFAULT 0
                );
                """
            )
            # Safe migrations for existing databases
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(devices)").fetchall()}
            if "remote_host" not in cols:
                conn.execute("ALTER TABLE devices ADD COLUMN remote_host TEXT NOT NULL DEFAULT ''")
            icols = {r["name"] for r in conn.execute("PRAGMA table_info(installations)").fetchall()}
            if "last_warned_at" not in icols:
                conn.execute("ALTER TABLE installations ADD COLUMN last_warned_at TEXT NOT NULL DEFAULT ''")
            wcols = {r["name"] for r in conn.execute("PRAGMA table_info(webhooks)").fetchall()}
            if "notify_telegram" not in wcols:
                conn.execute("ALTER TABLE webhooks ADD COLUMN notify_telegram INTEGER NOT NULL DEFAULT 1")
            if "token_enc" not in wcols:
                conn.execute("ALTER TABLE webhooks ADD COLUMN token_enc TEXT NOT NULL DEFAULT ''")

    def cache_file(self, src: Path, suffix: str = "") -> Path:
        """Copy file into content-addressed cache directory."""
        digest = sha256_file(src)
        ext = suffix or src.suffix
        dest = self.cache_dir / f"{digest}{ext}"
        if not dest.exists():
            shutil.copy2(src, dest)
        return dest

    def upsert_device(
        self, udid: str, name: str = "", ios_version: str = "", remote_host: Optional[str] = None
    ) -> None:
        now = _utc_now().isoformat()
        with self._connect() as conn:
            if remote_host is not None:
                conn.execute(
                    """
                    INSERT INTO devices (udid, name, ios_version, remote_host, last_seen)
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(udid) DO UPDATE SET
                        name = CASE WHEN excluded.name != '' THEN excluded.name ELSE devices.name END,
                        ios_version = CASE WHEN excluded.ios_version != '' THEN excluded.ios_version ELSE devices.ios_version END,
                        remote_host = CASE WHEN excluded.remote_host != '' THEN excluded.remote_host ELSE devices.remote_host END,
                        last_seen = excluded.last_seen
                    """,
                    (udid, name, ios_version, remote_host.strip(), now),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO devices (udid, name, ios_version, last_seen)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(udid) DO UPDATE SET
                        name = CASE WHEN excluded.name != '' THEN excluded.name ELSE devices.name END,
                        ios_version = CASE WHEN excluded.ios_version != '' THEN excluded.ios_version ELSE devices.ios_version END,
                        last_seen = excluded.last_seen
                    """,
                    (udid, name, ios_version, now),
                )

    def list_saved_devices(self) -> List[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM devices ORDER BY last_seen DESC").fetchall()
        return [dict(r) for r in rows]

    def get_remote_host(self, udid: str) -> str:
        with self._connect() as conn:
            row = conn.execute("SELECT remote_host FROM devices WHERE lower(udid) = lower(?)", (udid,)).fetchone()
        return str(row["remote_host"]) if row and row["remote_host"] else ""

    def delete_device(self, udid: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM devices WHERE lower(udid) = lower(?)", (udid,))
            return cur.rowcount > 0

    def upsert_installation(
        self,
        *,
        udid: str,
        bundle_id: str,
        app_name: str,
        ipa_path: Path,
        dylibs: Optional[List[Path]] = None,
        apple_id: str = "",
        p12_path: str = "",
        provision_path: str = "",
        valid_days: int = 7,
        auto_refresh: bool = True,
        last_status: str = "ok",
    ) -> InstallationRecord:
        cached_ipa = self.cache_file(ipa_path, suffix=".ipa")
        cached_dylibs = [str(self.cache_file(d)) for d in (dylibs or [])]
        now = _utc_now()
        expires = now + timedelta(days=valid_days)

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO installations (
                    udid, bundle_id, app_name, apple_id, ipa_cache_path,
                    dylibs_json, p12_path, provision_path, signed_at,
                    expires_at, auto_refresh, last_status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(udid, bundle_id) DO UPDATE SET
                    app_name = excluded.app_name,
                    apple_id = excluded.apple_id,
                    ipa_cache_path = excluded.ipa_cache_path,
                    dylibs_json = excluded.dylibs_json,
                    p12_path = excluded.p12_path,
                    provision_path = excluded.provision_path,
                    signed_at = excluded.signed_at,
                    expires_at = excluded.expires_at,
                    auto_refresh = excluded.auto_refresh,
                    last_status = excluded.last_status
                """,
                (
                    udid,
                    bundle_id,
                    app_name,
                    apple_id,
                    str(cached_ipa),
                    json.dumps(cached_dylibs),
                    p12_path,
                    provision_path,
                    now.isoformat(),
                    expires.isoformat(),
                    1 if auto_refresh else 0,
                    last_status,
                ),
            )
            row = conn.execute(
                "SELECT * FROM installations WHERE udid = ? AND bundle_id = ?",
                (udid, bundle_id),
            ).fetchone()
        return self._row_to_record(row)

    def list_installations(self, udid: Optional[str] = None) -> List[InstallationRecord]:
        with self._connect() as conn:
            if udid:
                rows = conn.execute(
                    "SELECT * FROM installations WHERE udid = ? ORDER BY expires_at ASC",
                    (udid,),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM installations ORDER BY expires_at ASC"
                ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def update_status(self, record_id: int, status: str, renew_days: Optional[int] = None) -> None:
        with self._connect() as conn:
            if renew_days is not None:
                now = _utc_now()
                expires = now + timedelta(days=renew_days)
                conn.execute(
                    "UPDATE installations SET last_status = ?, signed_at = ?, expires_at = ?, last_warned_at = '' WHERE id = ?",
                    (status, now.isoformat(), expires.isoformat(), record_id),
                )
            else:
                conn.execute(
                    "UPDATE installations SET last_status = ? WHERE id = ?",
                    (status, record_id),
                )

    def mark_warned(self, record_id: int) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE installations SET last_warned_at = ? WHERE id = ?",
                (_utc_now().isoformat(), record_id),
            )

    def delete_installation(self, record_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM installations WHERE id = ?", (record_id,))
            return cur.rowcount > 0

    @staticmethod
    def _row_to_webhook(row: sqlite3.Row) -> dict:
        return {
            "id": int(row["id"]),
            "slug": row["slug"],
            "name": row["name"],
            "token_hash": row["token_hash"],
            "token_preview": row["token_preview"],
            "token_enc": row["token_enc"] if "token_enc" in row.keys() else "",
            "enabled": bool(row["enabled"]),
            "apple_id": row["apple_id"],
            "udids": json.loads(row["udids_json"] or "[]"),
            "bundle_id": row["bundle_id"],
            "install_after_sign": bool(row["install_after_sign"]),
            "auto_refresh": bool(row["auto_refresh"]),
            "remove_plugins": bool(row["remove_plugins"]),
            "notify_telegram": bool(row["notify_telegram"]) if "notify_telegram" in row.keys() else True,
            "created_at": row["created_at"],
            "last_triggered_at": row["last_triggered_at"],
            "last_status": row["last_status"],
            "trigger_count": int(row["trigger_count"]),
        }

    def create_webhook(
        self,
        *,
        slug: str,
        name: str,
        token_hash: str,
        token_preview: str,
        token_enc: str = "",
        apple_id: str = "",
        udids: Optional[List[str]] = None,
        bundle_id: str = "",
        install_after_sign: bool = True,
        auto_refresh: bool = True,
        remove_plugins: bool = False,
        notify_telegram: bool = True,
        enabled: bool = True,
    ) -> dict:
        now = _utc_now().isoformat()
        clean_udids = [u.strip() for u in (udids or []) if u.strip()]
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO webhooks (
                    slug, name, token_hash, token_preview, token_enc, enabled,
                    apple_id, udids_json, bundle_id,
                    install_after_sign, auto_refresh, remove_plugins, notify_telegram, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    slug.strip(),
                    name.strip(),
                    token_hash,
                    token_preview,
                    token_enc,
                    1 if enabled else 0,
                    apple_id.strip(),
                    json.dumps(clean_udids),
                    bundle_id.strip(),
                    1 if install_after_sign else 0,
                    1 if auto_refresh else 0,
                    1 if remove_plugins else 0,
                    1 if notify_telegram else 0,
                    now,
                ),
            )
            row = conn.execute("SELECT * FROM webhooks WHERE id = ?", (cur.lastrowid,)).fetchone()
        return self._row_to_webhook(row)

    def list_webhooks(self) -> List[dict]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM webhooks ORDER BY id DESC").fetchall()
        return [self._row_to_webhook(r) for r in rows]

    def get_webhook_by_id(self, hook_id: int) -> Optional[dict]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM webhooks WHERE id = ?", (hook_id,)).fetchone()
        return self._row_to_webhook(row) if row else None

    def get_webhook_by_slug(self, slug: str) -> Optional[dict]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM webhooks WHERE slug = ?", (slug.strip(),)).fetchone()
        return self._row_to_webhook(row) if row else None

    def update_webhook(
        self,
        hook_id: int,
        *,
        name: Optional[str] = None,
        apple_id: Optional[str] = None,
        udids: Optional[List[str]] = None,
        bundle_id: Optional[str] = None,
        install_after_sign: Optional[bool] = None,
        auto_refresh: Optional[bool] = None,
        remove_plugins: Optional[bool] = None,
        notify_telegram: Optional[bool] = None,
        enabled: Optional[bool] = None,
    ) -> Optional[dict]:
        current = self.get_webhook_by_id(hook_id)
        if not current:
            return None
        new_name = name.strip() if name is not None else current["name"]
        new_apple_id = apple_id.strip() if apple_id is not None else current["apple_id"]
        new_udids = [u.strip() for u in udids if u.strip()] if udids is not None else current["udids"]
        new_bundle_id = bundle_id.strip() if bundle_id is not None else current["bundle_id"]
        new_install = install_after_sign if install_after_sign is not None else current["install_after_sign"]
        new_refresh = auto_refresh if auto_refresh is not None else current["auto_refresh"]
        new_rm_plugins = remove_plugins if remove_plugins is not None else current["remove_plugins"]
        new_notify_tg = notify_telegram if notify_telegram is not None else current.get("notify_telegram", True)
        new_enabled = enabled if enabled is not None else current["enabled"]
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE webhooks SET
                    name = ?, apple_id = ?, udids_json = ?, bundle_id = ?,
                    install_after_sign = ?, auto_refresh = ?, remove_plugins = ?,
                    notify_telegram = ?, enabled = ?
                WHERE id = ?
                """,
                (
                    new_name,
                    new_apple_id,
                    json.dumps(new_udids),
                    new_bundle_id,
                    1 if new_install else 0,
                    1 if new_refresh else 0,
                    1 if new_rm_plugins else 0,
                    1 if new_notify_tg else 0,
                    1 if new_enabled else 0,
                    hook_id,
                ),
            )
            row = conn.execute("SELECT * FROM webhooks WHERE id = ?", (hook_id,)).fetchone()
        return self._row_to_webhook(row) if row else None

    def rotate_webhook_token(
        self, hook_id: int, new_token_hash: str, new_token_preview: str, new_token_enc: str = ""
    ) -> Optional[dict]:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE webhooks SET token_hash = ?, token_preview = ?, token_enc = ? WHERE id = ?",
                (new_token_hash, new_token_preview, new_token_enc, hook_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute("SELECT * FROM webhooks WHERE id = ?", (hook_id,)).fetchone()
        return self._row_to_webhook(row) if row else None

    def record_webhook_run(self, hook_id: int, status: str) -> None:
        now = _utc_now().isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE webhooks
                SET last_triggered_at = ?, last_status = ?, trigger_count = trigger_count + 1
                WHERE id = ?
                """,
                (now, status[:500], hook_id),
            )

    def delete_webhook(self, hook_id: int) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM webhooks WHERE id = ?", (hook_id,))
            return cur.rowcount > 0

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> InstallationRecord:
        return InstallationRecord(
            id=int(row["id"]),
            udid=row["udid"],
            bundle_id=row["bundle_id"],
            app_name=row["app_name"],
            apple_id=row["apple_id"],
            ipa_cache_path=row["ipa_cache_path"],
            dylibs=json.loads(row["dylibs_json"] or "[]"),
            p12_path=row["p12_path"],
            provision_path=row["provision_path"],
            signed_at=row["signed_at"],
            expires_at=row["expires_at"],
            auto_refresh=bool(row["auto_refresh"]),
            last_status=row["last_status"],
            last_warned_at=row["last_warned_at"] if "last_warned_at" in row.keys() else "",
        )
