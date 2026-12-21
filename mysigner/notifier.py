"""Telegram Bot notification helper for expiring-soon warnings and post-refresh reports."""

from __future__ import annotations

import html
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests

from .config import Settings
from .security import load_dotenv_file


class TelegramError(RuntimeError):
    """Raised when sending a Telegram message fails."""


def resolve_telegram_credentials(settings: Settings, base_dir: Optional[Path] = None) -> Tuple[str, str]:
    """Resolve (bot_token, chat_id) from settings or .env / environment variables."""
    env_vals: dict[str, str] = {}
    if base_dir:
        env_vals.update(load_dotenv_file(base_dir / ".env"))
    env_vals.update(load_dotenv_file(Path.cwd() / ".env"))

    token = (
        settings.telegram_bot_token.strip()
        or os.environ.get("MYSIGNER_TELEGRAM_BOT_TOKEN", "").strip()
        or env_vals.get("MYSIGNER_TELEGRAM_BOT_TOKEN", "").strip()
    )
    chat_id = (
        settings.telegram_chat_id.strip()
        or os.environ.get("MYSIGNER_TELEGRAM_CHAT_ID", "").strip()
        or env_vals.get("MYSIGNER_TELEGRAM_CHAT_ID", "").strip()
    )
    return token, chat_id


def send_telegram_message(bot_token: str, chat_id: str, text: str, timeout: int = 15) -> None:
    """Send an HTML-formatted message via Telegram Bot API."""
    if not bot_token or not chat_id:
        raise TelegramError("Thiếu Telegram Bot Token hoặc Chat ID.")
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    resp = requests.post(
        url,
        json={
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        },
        timeout=timeout,
    )
    if not resp.ok:
        raise TelegramError(f"Telegram API lỗi ({resp.status_code}): {resp.text[:200]}")


def fetch_telegram_chat_ids(bot_token: str, timeout: int = 15) -> List[Dict[str, Any]]:
    """Call Telegram getUpdates to auto-discover recent Chat IDs that messaged this bot."""
    if not bot_token:
        raise TelegramError("Vui lòng nhập Telegram Bot Token trước.")
    url = f"https://api.telegram.org/bot{bot_token}/getUpdates"
    resp = requests.get(url, timeout=timeout)
    if not resp.ok:
        raise TelegramError(f"Telegram API lỗi ({resp.status_code}): {resp.text[:200]}")
    data = resp.json()
    if not data.get("ok"):
        raise TelegramError(f"Telegram trả lỗi: {data}")

    chats: Dict[str, Dict[str, Any]] = {}
    for upd in data.get("result", []):
        for key in ("message", "edited_message", "channel_post", "my_chat_member"):
            obj = upd.get(key)
            if isinstance(obj, dict) and isinstance(obj.get("chat"), dict):
                chat = obj["chat"]
                cid = str(chat.get("id", ""))
                if cid:
                    name = (
                        chat.get("title")
                        or " ".join(x for x in (chat.get("first_name"), chat.get("last_name")) if x)
                        or chat.get("username")
                        or cid
                    )
                    chats[cid] = {
                        "chat_id": cid,
                        "name": name,
                        "username": chat.get("username", ""),
                        "type": chat.get("type", ""),
                    }
    return list(chats.values())


def format_expiring_warning(app_name: str, bundle_id: str, udid: str, hours_left: float) -> str:
    hrs = max(0, round(hours_left, 1))
    return (
        "<b>⚠️ [MySigner] Ứng dụng sắp hết hạn!</b>\n"
        f"• <b>App:</b> {html.escape(app_name or bundle_id)}\n"
        f"• <b>Bundle ID:</b> <code>{html.escape(bundle_id)}</code>\n"
        f"• <b>Thiết bị:</b> <code>{html.escape(udid)}</code>\n"
        f"• <b>Còn lại:</b> ~{hrs} giờ\n"
        "👉 Hãy bật <b>Tailscale / VPN</b> trên iPhone để Server tự động gia hạn."
    )


def format_refresh_result(
    app_name: str, bundle_id: str, udid: str, ok: bool, error: str = ""
) -> str:
    if ok:
        return (
            "<b>✅ [MySigner] Gia hạn tự động thành công!</b>\n"
            f"• <b>App:</b> {html.escape(app_name or bundle_id)}\n"
            f"• <b>Bundle ID:</b> <code>{html.escape(bundle_id)}</code>\n"
            f"• <b>Thiết bị:</b> <code>{html.escape(udid)}</code>\n"
            "• <b>Hạn mới:</b> +7 ngày"
        )
    return (
        "<b>❌ [MySigner] Gia hạn tự động thất bại!</b>\n"
        f"• <b>App:</b> {html.escape(app_name or bundle_id)}\n"
        f"• <b>Bundle ID:</b> <code>{html.escape(bundle_id)}</code>\n"
        f"• <b>Thiết bị:</b> <code>{html.escape(udid)}</code>\n"
        f"• <b>Lỗi:</b> <code>{html.escape(error[:300])}</code>"
    )
