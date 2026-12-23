"""FastAPI Web GUI backend for MySigner."""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
from collections import defaultdict
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

import requests
from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from starlette.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from . import __version__
from .anisette import RemoteAnisetteClient
from .apple_auth import AppleSession, authenticate_apple_id, ensure_valid_session
from .apple_portal import AppleDeveloperPortal
from .config import AppPaths
from .daemon import AutoRefreshDaemon, set_windows_autostart
from .db import InstallationDB
from .device import (
    enable_wifi_sync,
    find_pairing_record,
    install_ipa as device_install_ipa,
    list_devices as device_list_devices,
    probe_remote_device,
)
from .ipa import read_ipa_info, safe_extract_ipa
from .notifier import fetch_telegram_chat_ids, resolve_telegram_credentials, send_telegram_message
from .security import (
    create_jwt,
    decrypt_secret_text,
    encrypt_secret_text,
    load_dotenv_file,
    load_env_accounts,
    load_or_create_jwt_secret,
    verify_env_credential,
    verify_jwt,
)
from .session_bundle import export_session_bundle, import_session_bundle
from .signer import find_zsign, sign_ipa as run_sign_ipa


STATIC_DIR = Path(__file__).parent / "static"
AUTH_COOKIE_NAME = "mysigner_jwt"
JWT_TTL_SECONDS = 86400
PUBLIC_API_PATHS = {"/api/auth/status", "/api/auth/login", "/api/auth/logout"}


class LoginRequest(BaseModel):
    apple_id: str
    password: str
    code_2fa: Optional[str] = None


class TelegramTestRequest(BaseModel):
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""


class ConfigUpdate(BaseModel):
    zsign_path: Optional[str] = None
    anisette_servers: Optional[List[str]] = None
    refresh_interval_minutes: Optional[int] = None
    refresh_threshold_hours: Optional[int] = None
    telegram_enabled: Optional[bool] = None
    telegram_bot_token: Optional[str] = None
    telegram_chat_id: Optional[str] = None
    telegram_warn_cooldown_hours: Optional[int] = None


class RemoteDeviceRequest(BaseModel):
    udid: str
    remote_host: str
    name: str = ""


class GuiLoginRequest(BaseModel):
    username: str
    password: str


class ExportSessionRequest(BaseModel):
    password: str = ""
    include_certs: bool = True


class WebhookCreateRequest(BaseModel):
    name: str
    apple_id: str = ""
    udids: List[str] = []
    bundle_id: str = ""
    install_after_sign: bool = True
    auto_refresh: bool = True
    remove_plugins: bool = False
    notify_telegram: bool = True
    enabled: bool = True
    slug: str = ""
    token: str = ""


class WebhookUpdateRequest(BaseModel):
    name: Optional[str] = None
    apple_id: Optional[str] = None
    udids: Optional[List[str]] = None
    bundle_id: Optional[str] = None
    install_after_sign: Optional[bool] = None
    auto_refresh: Optional[bool] = None
    remove_plugins: Optional[bool] = None
    notify_telegram: Optional[bool] = None
    enabled: Optional[bool] = None


MAX_HOOK_IPA_BYTES = 500 * 1024 * 1024  # 500 MB


def _hash_hook_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _mask_hook_token(token: str) -> str:
    if len(token) <= 10:
        return "***"
    return f"{token[:6]}...{token[-4:]}"


def _generate_hook_token() -> str:
    return f"ms_{secrets.token_urlsafe(24)}"


def _slugify_hook_name(name: str) -> str:
    base = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:28] or "app"
    return f"{base}-{secrets.token_hex(3)}"


def _build_hook_snippets(hook_url: str, app_name: str, token_display: str) -> Dict[str, str]:
    curl_example = (
        f'curl -X POST "{hook_url}" \\\n'
        f'  -H "Authorization: Bearer {token_display}" \\\n'
        f'  -F "ipa_file=@build/App.ipa"'
    )
    gha_yaml = (
        f"      - name: Upload & Auto-Sign IPA ({app_name})\n"
        f"        if: success()\n"
        f"        run: |\n"
        f'          curl --fail-with-body -X POST "{hook_url}" \\\n'
        f'            -H "Authorization: Bearer ${{{{ secrets.MYSIGNER_HOOK_TOKEN }}}}" \\\n'
        f'            -F "ipa_file=@build/App.ipa"'
    )
    return {"curl_example": curl_example, "github_actions_yaml": gha_yaml}


def _download_ipa_from_url(url: str, dest_path: Path, bearer_token: str = "") -> None:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("ipa_url phải là địa chỉ http:// hoặc https:// hợp lệ.")
    headers: Dict[str, str] = {}
    if bearer_token.strip():
        headers["Authorization"] = f"Bearer {bearer_token.strip()}"
    with requests.get(url.strip(), headers=headers, stream=True, timeout=180) as resp:
        resp.raise_for_status()
        total = 0
        with dest_path.open("wb") as f:
            for chunk in resp.iter_content(chunk_size=1024 * 256):
                if not chunk:
                    continue
                total += len(chunk)
                if total > MAX_HOOK_IPA_BYTES:
                    raise ValueError("File IPA vượt quá giới hạn 500 MB.")
                f.write(chunk)
    if total == 0:
        raise ValueError("File tải về từ ipa_url bị rỗng.")


def _setup_web_logger(log_path: Path) -> logging.Logger:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger(f"mysigner.web.{log_path}")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        handler = RotatingFileHandler(log_path, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(handler)
    return logger


def create_web_app(base_dir: Path | None = None) -> FastAPI:
    web = FastAPI(title="MySigner GUI", version=__version__)
    paths = AppPaths(base_dir=base_dir)
    paths.ensure_dirs()
    db = InstallationDB(paths.db_path, paths.cache_dir)
    logger = _setup_web_logger(paths.web_log)

    env_vals = {**load_dotenv_file(Path.cwd() / ".env"), **load_dotenv_file(paths.base / ".env")}
    jwt_secret = (
        os.environ.get("MYSIGNER_JWT_SECRET", "").strip()
        or env_vals.get("MYSIGNER_JWT_SECRET", "").strip()
        or load_or_create_jwt_secret(paths.base / ".jwt_secret")
    )
    failed_attempts: Dict[str, List[float]] = defaultdict(list)

    def _accounts() -> Dict[str, str]:
        return load_env_accounts(paths.base)

    def _accounts_version(accounts: Dict[str, str]) -> str:
        import hashlib
        raw = "|".join(f"{k}:{accounts[k]}" for k in sorted(accounts))
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16] if raw else ""

    def _extract_jwt(request: Request) -> str:
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            return auth_header[7:].strip()
        return request.cookies.get(AUTH_COOKIE_NAME, "")

    def _current_user(request: Request) -> Optional[str]:
        accounts = _accounts()
        if not accounts:
            return None
        token = _extract_jwt(request)
        if not token:
            return None
        payload = verify_jwt(jwt_secret, token, expected_pwd_version=_accounts_version(accounts))
        if not payload:
            return None
        sub = str(payload.get("sub", ""))
        return sub if sub in accounts else None

    def _is_authenticated(request: Request) -> bool:
        return _current_user(request) is not None

    def _issue_jwt_response(username: str, accounts: Dict[str, str]) -> JSONResponse:
        token = create_jwt(
            jwt_secret,
            subject=username,
            ttl_seconds=JWT_TTL_SECONDS,
            pwd_version=_accounts_version(accounts),
        )
        resp = JSONResponse(
            {
                "ok": True,
                "username": username,
                "access_token": token,
                "token_type": "bearer",
                "expires_in": JWT_TTL_SECONDS,
            }
        )
        resp.set_cookie(
            key=AUTH_COOKIE_NAME,
            value=token,
            httponly=True,
            samesite="strict",
            max_age=JWT_TTL_SECONDS,
        )
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @web.middleware("http")
    async def security_middleware(request: Request, call_next: Any) -> Response:
        path = request.url.path
        is_hook_trigger = path.startswith("/api/hooks/") and request.method == "POST"
        if path.startswith("/api/") and path not in PUBLIC_API_PATHS and not is_hook_trigger:
            if not _is_authenticated(request):
                return JSONResponse(status_code=401, content={"detail": "Yêu cầu đăng nhập JWT."})
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @web.get("/api/auth/status")
    def api_auth_status(request: Request) -> Dict[str, Any]:
        accounts = _accounts()
        user = _current_user(request)
        return {
            "configured": bool(accounts),
            "authenticated": user is not None,
            "username": user or "",
        }

    @web.post("/api/auth/login")
    def api_auth_login(body: GuiLoginRequest, request: Request) -> Response:
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()
        recent = [t for t in failed_attempts[client_ip] if now - t < 60]
        failed_attempts[client_ip] = recent
        if len(recent) >= 5:
            raise HTTPException(status_code=429, detail="Quá nhiều lần nhập sai. Vui lòng thử lại sau 1 phút.")

        accounts = _accounts()
        if not accounts:
            raise HTTPException(
                status_code=503,
                detail="Chưa cấu hình tài khoản trong file .env (tạo ~/.mysigner/.env với MYSIGNER_ADMIN_USER và MYSIGNER_ADMIN_PASSWORD).",
            )

        if not verify_env_credential(body.username, body.password, accounts):
            failed_attempts[client_ip].append(now)
            logger.warning("GUI login failed for user=%s from ip=%s", body.username.strip(), client_ip)
            raise HTTPException(status_code=401, detail="Sai tài khoản hoặc mật khẩu.")

        failed_attempts[client_ip].clear()
        logger.info("GUI login OK for user=%s from ip=%s", body.username.strip(), client_ip)
        return _issue_jwt_response(body.username.strip(), accounts)

    @web.post("/api/auth/logout")
    def api_auth_logout() -> Response:
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(AUTH_COOKIE_NAME)
        return resp

    @web.get("/", response_class=HTMLResponse)
    def index(request: Request) -> HTMLResponse:
        if not _is_authenticated(request):
            login_html = (STATIC_DIR / "login.html").read_text(encoding="utf-8")
            return HTMLResponse(content=login_html, headers={"Cache-Control": "no-store"})
        html_path = STATIC_DIR / "index.html"
        return HTMLResponse(content=html_path.read_text(encoding="utf-8"), headers={"Cache-Control": "no-store"})

    @web.get("/api/doctor")
    def api_doctor() -> Dict[str, Any]:
        settings = paths.load_settings()
        zsign = find_zsign(paths, settings.zsign_path)

        anisette_ok = False
        anisette_msg = ""
        try:
            ani = RemoteAnisetteClient(settings.anisette_servers, state_path=paths.base / "adi_v3.json", timeout=10).fetch()
            anisette_ok = True
            anisette_msg = f"{ani.server_url} ({ani.protocol})"
        except Exception as exc:
            anisette_msg = str(exc).splitlines()[0]

        usb_ok = False
        usb_msg = ""
        device_count = 0
        try:
            devs = device_list_devices()
            usb_ok = True
            device_count = len(devs)
            usb_msg = f"Phát hiện {device_count} thiết bị"
        except Exception as exc:
            usb_msg = str(exc)

        sessions = sorted(p.stem for p in paths.sessions_dir.glob("*.json"))
        return {
            "version": __version__,
            "zsign": {"ok": zsign is not None, "path": str(zsign) if zsign else "", "bin_dir": str(paths.bin_dir)},
            "anisette": {"ok": anisette_ok, "detail": anisette_msg},
            "usb": {"ok": usb_ok, "detail": usb_msg, "count": device_count},
            "data_dir": str(paths.base),
            "sessions": sessions,
        }

    @web.get("/api/devices")
    def api_devices() -> Dict[str, Any]:
        devices_out: List[Dict[str, Any]] = []
        seen: set[str] = set()
        usb_error = ""
        try:
            devs = device_list_devices()
            for d in devs:
                seen.add(d.udid.lower())
                db.upsert_device(d.udid, d.name, d.ios_version)
                item = d.__dict__.copy()
                item["remote_host"] = db.get_remote_host(d.udid)
                item["has_pairing"] = find_pairing_record(d.udid, paths.pairings_dir) is not None
                devices_out.append(item)
        except Exception as exc:
            usb_error = str(exc)

        remote_devices_out: List[Dict[str, Any]] = []
        for saved in db.list_saved_devices():
            rhost = (saved.get("remote_host") or "").strip()
            has_pair = find_pairing_record(saved["udid"], paths.pairings_dir) is not None
            if rhost:
                remote_devices_out.append(
                    {
                        "udid": saved["udid"],
                        "name": saved.get("name", ""),
                        "ios_version": saved.get("ios_version", ""),
                        "remote_host": rhost,
                        "has_pairing": has_pair,
                        "last_seen": saved.get("last_seen", ""),
                    }
                )
            if saved["udid"].lower() in seen:
                continue
            if rhost:
                devices_out.append(
                    {
                        "udid": saved["udid"],
                        "name": saved.get("name", ""),
                        "product_type": "",
                        "ios_version": saved.get("ios_version", ""),
                        "connection_type": f"Remote VPN ({rhost})",
                        "remote_host": rhost,
                        "has_pairing": has_pair,
                    }
                )
        available_pairings = sorted(
            p.stem for p in paths.pairings_dir.glob("*.plist") if p.name.lower() != "systemconfiguration.plist"
        )
        return {
            "ok": True,
            "error": usb_error,
            "devices": devices_out,
            "remote_devices": remote_devices_out,
            "available_pairings": available_pairings,
        }

    @web.post("/api/devices/upload-pairing")
    async def api_upload_pairing(
        pairing_file: UploadFile = File(...),
        remote_host: str = Form(""),
        name: str = Form(""),
    ) -> Dict[str, Any]:
        import plistlib
        from .security import chmod_private_file

        fname = Path(pairing_file.filename or "").name
        if not fname.lower().endswith(".plist"):
            raise HTTPException(status_code=400, detail="File phải có đuôi .plist (từ thư mục Lockdown).")

        raw = await pairing_file.read()
        try:
            parsed = plistlib.loads(raw)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"File .plist không hợp lệ: {exc}")

        if not isinstance(parsed, dict) or "HostID" not in parsed:
            raise HTTPException(status_code=400, detail="File .plist không phải Pairing Record hợp lệ (thiếu HostID).")

        udid = Path(fname).stem
        dest = paths.pairings_dir / f"{udid}.plist"
        dest.write_bytes(raw)
        chmod_private_file(dest)

        rhost = remote_host.strip()
        db.upsert_device(udid=udid, name=name.strip(), remote_host=rhost)

        reachable = False
        msg = f"Đã lưu Pairing Record cho UDID {udid}."
        if rhost:
            try:
                dev = probe_remote_device(rhost, udid, pairings_dir=paths.pairings_dir)
                db.upsert_device(dev.udid, dev.name, dev.ios_version, remote_host=rhost)
                reachable = True
                msg = f"Đã lưu & kết nối thành công tới {dev.name or udid} qua {rhost}:62078!"
            except Exception as exc:
                msg = f"Đã lưu Pairing Record + IP {rhost} (chưa ping được: {exc})"
        return {"ok": True, "udid": udid, "reachable": reachable, "message": msg}

    @web.delete("/api/devices/remote/{udid}")
    def api_delete_remote_device(udid: str) -> Dict[str, Any]:
        deleted = db.delete_device(udid)
        if not deleted:
            raise HTTPException(status_code=404, detail="Không tìm thấy thiết bị.")
        return {"ok": True}

    @web.post("/api/devices/remote")
    def api_set_remote_device(body: RemoteDeviceRequest) -> Dict[str, Any]:
        udid = body.udid.strip()
        rhost = body.remote_host.strip()
        if not udid:
            raise HTTPException(status_code=400, detail="Thiếu UDID thiết bị.")
        db.upsert_device(udid=udid, name=body.name.strip(), remote_host=rhost)
        reachable = False
        detail = "Đã lưu IP từ xa."
        if rhost:
            try:
                dev = probe_remote_device(rhost, udid, pairings_dir=paths.pairings_dir)
                db.upsert_device(dev.udid, dev.name, dev.ios_version, remote_host=rhost)
                reachable = True
                detail = f"Đã kết nối thành công tới {dev.name or udid} qua {rhost}:62078!"
            except Exception as exc:
                detail = f"Đã lưu IP {rhost} (hiện chưa kết nối được: {exc})"
        return {"ok": True, "reachable": reachable, "message": detail}

    @web.post("/api/devices/enable-wifi")
    def api_enable_wifi(udid: Optional[str] = None) -> Dict[str, Any]:
        try:
            dev = enable_wifi_sync(udid=udid)
            return {"ok": True, "message": f"Đã bật Wi-Fi Sync thành công cho {dev.name or dev.udid}!"}
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @web.get("/api/installations")
    def api_installations() -> Dict[str, Any]:
        recs = db.list_installations()
        return {"installations": [r.__dict__ for r in recs]}

    @web.delete("/api/installations/{record_id}")
    def api_delete_installation(record_id: int) -> Dict[str, Any]:
        deleted = db.delete_installation(record_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Không tìm thấy bản ghi.")
        return {"ok": True}

    @web.get("/api/config")
    def api_get_config() -> Dict[str, Any]:
        settings = paths.load_settings()
        cfg = settings.__dict__.copy()
        cfg["gui_password_enabled"] = bool(cfg.pop("gui_password_hash", ""))
        tok, cid = resolve_telegram_credentials(settings, base_dir=paths.base)
        cfg["telegram_has_token"] = bool(tok)
        cfg["telegram_bot_token"] = ""  # Never echo raw bot token back to browser
        if not cfg.get("telegram_chat_id") and cid:
            cfg["telegram_chat_id"] = cid
        return cfg

    @web.post("/api/config")
    def api_update_config(body: ConfigUpdate) -> Dict[str, Any]:
        settings = paths.load_settings()
        if body.zsign_path is not None:
            settings.zsign_path = body.zsign_path.strip()
        if body.anisette_servers is not None:
            settings.anisette_servers = [s.strip() for s in body.anisette_servers if s.strip()]
        if body.refresh_interval_minutes is not None:
            settings.refresh_interval_minutes = max(5, body.refresh_interval_minutes)
        if body.refresh_threshold_hours is not None:
            settings.refresh_threshold_hours = max(1, body.refresh_threshold_hours)
        if body.telegram_enabled is not None:
            settings.telegram_enabled = body.telegram_enabled
        if body.telegram_bot_token is not None and body.telegram_bot_token.strip():
            settings.telegram_bot_token = body.telegram_bot_token.strip()
        if body.telegram_chat_id is not None:
            settings.telegram_chat_id = body.telegram_chat_id.strip()
        if body.telegram_warn_cooldown_hours is not None:
            settings.telegram_warn_cooldown_hours = max(1, body.telegram_warn_cooldown_hours)
        paths.save_settings(settings)
        logger.info("Updated system & Telegram config (telegram_enabled=%s)", settings.telegram_enabled)
        return {"ok": True}

    @web.post("/api/telegram/test")
    def api_telegram_test(body: Optional[TelegramTestRequest] = None) -> Dict[str, Any]:
        settings = paths.load_settings()
        saved_token, saved_chat_id = resolve_telegram_credentials(settings, base_dir=paths.base)
        token = (body.telegram_bot_token.strip() if body and body.telegram_bot_token else "") or saved_token
        chat_id = (body.telegram_chat_id.strip() if body and body.telegram_chat_id else "") or saved_chat_id
        try:
            send_telegram_message(
                token,
                chat_id,
                "<b>🔔 [MySigner] Kết nối Telegram Bot thành công!</b>\n"
                "Bạn sẽ nhận được cảnh báo khi app sắp hết hạn và thông báo sau khi Auto-Refresh.",
            )
            logger.info("Sent test Telegram message to chat_id=%s", chat_id)
            return {"ok": True, "message": f"Đã gửi tin nhắn thử tới Telegram (chat_id: {chat_id})!"}
        except Exception as exc:
            logger.error("Telegram test failed: %s", exc)
            raise HTTPException(status_code=400, detail=str(exc))

    @web.post("/api/telegram/get-chat-id")
    def api_telegram_get_chat_id(body: Optional[TelegramTestRequest] = None) -> Dict[str, Any]:
        settings = paths.load_settings()
        saved_token, _ = resolve_telegram_credentials(settings, base_dir=paths.base)
        token = (body.telegram_bot_token.strip() if body and body.telegram_bot_token else "") or saved_token
        try:
            chats = fetch_telegram_chat_ids(token)
            if not chats:
                raise HTTPException(
                    status_code=404,
                    detail="Chưa thấy tin nhắn nào gửi tới Bot. Hãy mở Telegram, nhắn /start cho Bot của bạn rồi bấm Lấy Chat ID lại!",
                )
            return {"ok": True, "chats": chats, "latest_chat_id": chats[-1]["chat_id"]}
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Telegram getUpdates failed: %s", exc)
            raise HTTPException(status_code=400, detail=str(exc))

    @web.post("/api/login")
    def api_login(body: LoginRequest) -> Dict[str, Any]:
        settings = paths.load_settings()
        anisette = RemoteAnisetteClient(settings.anisette_servers)

        def _code_cb() -> str:
            if not body.code_2fa:
                raise RuntimeError("NEED_2FA")
            return body.code_2fa

        try:
            session = authenticate_apple_id(
                body.apple_id.strip(),
                body.password,
                anisette,
                code_callback=_code_cb,
            )
            session_file = paths.sessions_dir / f"{session.apple_id}.json"
            session.save(session_file)
            return {"ok": True, "apple_id": session.apple_id, "message": "Đăng nhập Apple ID thành công!"}
        except RuntimeError as exc:
            if "NEED_2FA" in str(exc):
                return {"ok": False, "need_2fa": True, "message": "Tài khoản yêu cầu mã xác thực 2FA (6 chữ số)."}
            raise HTTPException(status_code=400, detail=str(exc))
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @web.post("/api/sign")
    async def api_sign(
        ipa_file: UploadFile = File(...),
        mode: str = Form("apple_id"),
        apple_id: str = Form(""),
        udid: str = Form(""),
        udids: List[str] = Form(default=[]),
        p12_file: Optional[UploadFile] = File(None),
        p12_password: str = Form(""),
        provision_file: Optional[UploadFile] = File(None),
        dylib_files: List[UploadFile] = File(default=[]),
        bundle_id: str = Form(""),
        app_name: str = Form(""),
        app_version: str = Form(""),
        remove_plugins: bool = Form(False),
        install_usb: bool = Form(False),
        auto_refresh: bool = Form(True),
    ) -> Dict[str, Any]:
        settings = paths.load_settings()
        work_dir = Path(tempfile.mkdtemp(prefix="mysigner_gui_"))

        try:
            ipa_path = work_dir / (ipa_file.filename or "input.ipa")
            with ipa_path.open("wb") as f:
                shutil.copyfileobj(ipa_file.file, f)

            saved_dylibs: List[Path] = []
            for df in dylib_files:
                if df and df.filename:
                    dp = work_dir / df.filename
                    with dp.open("wb") as f:
                        shutil.copyfileobj(df.file, f)
                    saved_dylibs.append(dp)

            with tempfile.TemporaryDirectory(prefix="mysigner_meta_") as tmp_meta:
                orig_info = read_ipa_info(safe_extract_ipa(ipa_path, Path(tmp_meta)))

            effective_p12: Optional[Path] = None
            effective_pass = p12_password
            effective_prov: Optional[Path] = None
            effective_bundle = bundle_id.strip() or None

            # Collect deduplicated target UDIDs (supports multi-device selection!)
            target_udids: List[str] = []
            for u in [*udids, udid]:
                u_clean = (u or "").strip()
                if u_clean and u_clean not in target_udids:
                    target_udids.append(u_clean)

            if mode == "apple_id":
                if not apple_id.strip():
                    raise HTTPException(status_code=400, detail="Vui lòng chọn hoặc nhập Apple ID đã đăng nhập.")
                anisette = RemoteAnisetteClient(
                    settings.anisette_servers, state_path=paths.base / "adi_v3.json"
                )
                try:
                    session = ensure_valid_session(
                        apple_id.strip(), paths.sessions_dir, paths.base, anisette
                    )
                except Exception as exc:
                    raise HTTPException(status_code=400, detail=str(exc))
                if not target_udids:
                    try:
                        devs = device_list_devices()
                        target_udids = [d.udid for d in devs]
                    except Exception:
                        pass
                if not target_udids:
                    raise HTTPException(status_code=400, detail="Hãy chọn ít nhất 1 thiết bị iOS (USB hoặc Remote VPN).")

                portal = AppleDeveloperPortal(session, anisette)
                try:
                    materials = portal.prepare_signing_materials(
                        udids=target_udids,
                        bundle_id=effective_bundle or orig_info.bundle_id,
                        app_name=app_name.strip() or orig_info.display_name,
                        certs_dir=paths.certs_dir,
                    )
                except Exception as portal_exc:
                    if any(k in str(portal_exc).lower() for k in ("1100", "auth", "session", "expired", "401")):
                        session = ensure_valid_session(
                            apple_id.strip(), paths.sessions_dir, paths.base, anisette, force_refresh=True
                        )
                        portal = AppleDeveloperPortal(session, anisette)
                        materials = portal.prepare_signing_materials(
                            udids=target_udids,
                            bundle_id=effective_bundle or orig_info.bundle_id,
                            app_name=app_name.strip() or orig_info.display_name,
                            certs_dir=paths.certs_dir,
                        )
                    else:
                        raise
                effective_p12 = materials.p12_path
                effective_pass = materials.p12_password
                effective_prov = materials.provision_path
                effective_bundle = materials.bundle_id
            else:
                if not p12_file or not provision_file:
                    raise HTTPException(status_code=400, detail="Chế độ offline cần file .p12 và .mobileprovision.")
                effective_p12 = work_dir / (p12_file.filename or "cert.p12")
                with effective_p12.open("wb") as f:
                    shutil.copyfileobj(p12_file.file, f)
                effective_prov = work_dir / (provision_file.filename or "profile.mobileprovision")
                with effective_prov.open("wb") as f:
                    shutil.copyfileobj(provision_file.file, f)

            out_dir = paths.base / "signed"
            out_dir.mkdir(parents=True, exist_ok=True)
            out_ipa = out_dir / f"{ipa_path.stem}_signed.ipa"

            zsign_bin = find_zsign(paths, settings.zsign_path)
            result = run_sign_ipa(
                input_ipa=ipa_path,
                output_ipa=out_ipa,
                p12_path=effective_p12,
                p12_password=effective_pass,
                provision_path=effective_prov,
                paths=paths,
                zsign_path=zsign_bin,
                new_bundle_id=effective_bundle,
                new_name=app_name.strip() or None,
                new_version=app_version.strip() or None,
                dylibs=saved_dylibs,
                remove_plugins=remove_plugins,
            )

            install_results: List[Dict[str, Any]] = []
            if install_usb:
                install_targets = target_udids or [None]  # type: ignore[list-item]
                for tid in install_targets:
                    rhost = db.get_remote_host(tid) if tid else ""
                    try:
                        try:
                            dev = device_install_ipa(
                                result.output_ipa,
                                udid=tid,
                                remote_host=None,
                                pairings_dir=paths.pairings_dir,
                            )
                        except Exception:
                            if not rhost:
                                raise
                            dev = device_install_ipa(
                                result.output_ipa,
                                udid=tid,
                                remote_host=rhost,
                                pairings_dir=paths.pairings_dir,
                            )
                        if dev.udid not in target_udids:
                            target_udids.append(dev.udid)
                        install_results.append(
                            {"udid": dev.udid, "device": dev.name or dev.udid, "ok": True, "error": ""}
                        )
                    except Exception as exc:
                        install_results.append(
                            {"udid": tid or "", "device": tid or "USB", "ok": False, "error": str(exc)}
                        )

            if auto_refresh and target_udids:
                for tid in target_udids:
                    db.upsert_installation(
                        udid=tid,
                        bundle_id=result.ipa_info.bundle_id,
                        app_name=result.ipa_info.display_name,
                        ipa_path=ipa_path,
                        dylibs=saved_dylibs,
                        apple_id=apple_id.strip() if mode == "apple_id" else "",
                        p12_path=str(effective_p12),
                        provision_path=str(effective_prov),
                        valid_days=7,
                        auto_refresh=True,
                    )

            logger.info(
                "Sign OK: app=%s bundle=%s devices=%d mode=%s",
                result.ipa_info.display_name,
                result.ipa_info.bundle_id,
                len(target_udids),
                mode,
            )
            return {
                "ok": True,
                "output_file": out_ipa.name,
                "output_path": str(out_ipa),
                "bundle_id": result.ipa_info.bundle_id,
                "app_name": result.ipa_info.display_name,
                "injected_dylibs": result.injected_dylibs,
                "installed_devices": install_results,
                "installed_device": ", ".join(r["device"] for r in install_results if r["ok"]) or None,
            }
        except HTTPException:
            raise
        except Exception as exc:
            logger.error("Sign failed: %s", exc)
            raise HTTPException(status_code=400, detail=str(exc))
        finally:
            shutil.rmtree(work_dir, ignore_errors=True)

    @web.get("/api/download/{filename}")
    def api_download(filename: str) -> FileResponse:
        safe_name = Path(filename).name
        target = paths.base / "signed" / safe_name
        if not target.is_file():
            raise HTTPException(status_code=404, detail="Không tìm thấy file đã ký.")
        return FileResponse(path=target, filename=safe_name, media_type="application/octet-stream")

    @web.post("/api/daemon/tick")
    def api_daemon_tick(force: bool = False) -> Dict[str, Any]:
        settings = paths.load_settings()
        daemon = AutoRefreshDaemon(paths, settings)
        return daemon.tick(force=force)

    @web.post("/api/daemon/autostart")
    def api_daemon_autostart(enable: bool = True) -> Dict[str, Any]:
        try:
            msg = set_windows_autostart(enable)
            return {"ok": True, "message": msg}
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @web.post("/api/sessions/{apple_id}/export")
    def api_export_session_post(apple_id: str, body: ExportSessionRequest) -> Response:
        import json

        try:
            bundle = export_session_bundle(
                paths,
                apple_id,
                include_adi=True,
                include_certs=body.include_certs,
                password=body.password,
            )
            content = json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8")
            filename = f"{apple_id}.mysigner-session.json"
            return Response(
                content=content,
                media_type="application/json",
                headers={"Content-Disposition": f'attachment; filename="{filename}"'},
            )
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @web.post("/api/sessions/import")
    async def api_import_session(
        session_file: UploadFile = File(...),
        password: str = Form(""),
    ) -> Dict[str, Any]:
        import json

        try:
            raw_bytes = await session_file.read()
            bundle = json.loads(raw_bytes.decode("utf-8"))
            res = import_session_bundle(paths, bundle, password=password)
            logger.info("Imported session for apple_id=%s", res.get("apple_id"))
            return res
        except Exception as exc:
            logger.error("Import session failed: %s", exc)
            raise HTTPException(status_code=400, detail=f"Import session thất bại: {exc}")

    @web.get("/api/logs")
    def api_get_logs(source: str = "web", lines: int = 150) -> Dict[str, Any]:
        target_log = paths.daemon_log if source == "daemon" else paths.web_log
        max_lines = max(10, min(lines, 1000))
        if not target_log.is_file():
            return {"source": source, "path": str(target_log), "content": "(Chưa có nhật ký nào)"}
        text_lines = target_log.read_text(encoding="utf-8", errors="replace").splitlines()
        tail = "\n".join(text_lines[-max_lines:])
        return {"source": source, "path": str(target_log), "content": tail or "(Trống)"}

    @web.delete("/api/logs")
    def api_clear_logs(source: str = "web") -> Dict[str, Any]:
        target_log = paths.daemon_log if source == "daemon" else paths.web_log
        if target_log.is_file():
            target_log.write_text("", encoding="utf-8")
        return {"ok": True}

    def _public_hook_view(hook: Dict[str, Any], request: Request) -> Dict[str, Any]:
        base = str(request.base_url).rstrip("/")
        url = f"{base}/api/hooks/{hook['slug']}"
        out = {k: v for k, v in hook.items() if k not in ("token_hash", "token_enc")}
        out["can_copy_token"] = bool(hook.get("token_enc"))
        out["url"] = url
        out.update(_build_hook_snippets(url, hook["name"], "<TOKEN>"))
        return out

    @web.get("/api/webhooks")
    def api_list_webhooks(request: Request) -> Dict[str, Any]:
        hooks = [_public_hook_view(h, request) for h in db.list_webhooks()]
        return {"ok": True, "webhooks": hooks}

    @web.post("/api/webhooks")
    def api_create_webhook(body: WebhookCreateRequest, request: Request) -> Dict[str, Any]:
        name = body.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="Vui lòng nhập tên app / tên webhook.")
        raw_slug = body.slug.strip()
        if raw_slug:
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{1,48}", raw_slug):
                raise HTTPException(status_code=400, detail="Slug chỉ gồm chữ, số, dấu - hoặc _ (2-49 ký tự).")
            slug = raw_slug.lower()
        else:
            slug = _slugify_hook_name(name)
        if db.get_webhook_by_slug(slug):
            raise HTTPException(status_code=409, detail=f"Slug '{slug}' đã tồn tại, hãy chọn tên khác.")

        raw_token = body.token.strip() or _generate_hook_token()
        if len(raw_token) < 8:
            raise HTTPException(status_code=400, detail="Token phải có ít nhất 8 ký tự.")

        created = db.create_webhook(
            slug=slug,
            name=name,
            token_hash=_hash_hook_token(raw_token),
            token_preview=_mask_hook_token(raw_token),
            token_enc=encrypt_secret_text(raw_token, jwt_secret),
            apple_id=body.apple_id.strip(),
            udids=body.udids,
            bundle_id=body.bundle_id.strip(),
            install_after_sign=body.install_after_sign,
            auto_refresh=body.auto_refresh,
            remove_plugins=body.remove_plugins,
            notify_telegram=body.notify_telegram,
            enabled=body.enabled,
        )
        view = _public_hook_view(created, request)
        view["token"] = raw_token  # Shown once upon creation
        view.update(_build_hook_snippets(view["url"], created["name"], raw_token))
        logger.info("Created webhook slug=%s name=%s devices=%d", slug, name, len(created["udids"]))
        return {"ok": True, "webhook": view}

    @web.put("/api/webhooks/{hook_id}")
    def api_update_webhook(hook_id: int, body: WebhookUpdateRequest, request: Request) -> Dict[str, Any]:
        updated = db.update_webhook(
            hook_id,
            name=body.name,
            apple_id=body.apple_id,
            udids=body.udids,
            bundle_id=body.bundle_id,
            install_after_sign=body.install_after_sign,
            auto_refresh=body.auto_refresh,
            remove_plugins=body.remove_plugins,
            notify_telegram=body.notify_telegram,
            enabled=body.enabled,
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Không tìm thấy webhook.")
        logger.info("Updated webhook id=%d slug=%s enabled=%s", hook_id, updated["slug"], updated["enabled"])
        return {"ok": True, "webhook": _public_hook_view(updated, request)}

    @web.get("/api/webhooks/{hook_id}/token")
    def api_get_webhook_token(hook_id: int) -> JSONResponse:
        hook = db.get_webhook_by_id(hook_id)
        if not hook:
            raise HTTPException(status_code=404, detail="Không tìm thấy webhook.")
        enc = hook.get("token_enc") or ""
        if not enc:
            raise HTTPException(
                status_code=400,
                detail="Hook này được tạo trước khi bật lưu mã hóa token. Hãy bấm 'Xoay Token' 1 lần để có thể copy lại bất kỳ lúc nào.",
            )
        try:
            raw_token = decrypt_secret_text(enc, jwt_secret)
        except Exception as exc:
            logger.error("Failed to decrypt webhook token id=%d: %s", hook_id, exc)
            raise HTTPException(
                status_code=400,
                detail="Không giải mã được token (secret thay đổi). Hãy bấm 'Xoay Token' để tạo token mới.",
            )
        return JSONResponse({"ok": True, "token": raw_token}, headers={"Cache-Control": "no-store"})

    @web.post("/api/webhooks/{hook_id}/rotate")
    def api_rotate_webhook_token(hook_id: int, request: Request) -> Dict[str, Any]:
        new_token = _generate_hook_token()
        updated = db.rotate_webhook_token(
            hook_id,
            _hash_hook_token(new_token),
            _mask_hook_token(new_token),
            encrypt_secret_text(new_token, jwt_secret),
        )
        if not updated:
            raise HTTPException(status_code=404, detail="Không tìm thấy webhook.")
        view = _public_hook_view(updated, request)
        view["token"] = new_token
        view.update(_build_hook_snippets(view["url"], updated["name"], new_token))
        logger.info("Rotated token for webhook id=%d slug=%s", hook_id, updated["slug"])
        return {"ok": True, "webhook": view}

    @web.delete("/api/webhooks/{hook_id}")
    def api_delete_webhook(hook_id: int) -> Dict[str, Any]:
        deleted = db.delete_webhook(hook_id)
        if not deleted:
            raise HTTPException(status_code=404, detail="Không tìm thấy webhook.")
        logger.info("Deleted webhook id=%d", hook_id)
        return {"ok": True}

    @web.post("/api/webhooks/{hook_id}/test-telegram")
    def api_test_webhook_telegram(hook_id: int) -> Dict[str, Any]:
        hook = db.get_webhook_by_id(hook_id)
        if not hook:
            raise HTTPException(status_code=404, detail="Không tìm thấy webhook.")
        settings = paths.load_settings()
        if not settings.telegram_enabled:
            raise HTTPException(status_code=400, detail="Chưa bật Telegram trong tab Cài Đặt.")
        if not hook.get("notify_telegram", True):
            raise HTTPException(
                status_code=400,
                detail="Webhook này đang tắt checkbox 'Thông báo Telegram'. Hãy bấm Sửa để bật lại trước khi test.",
            )
        tg_token, tg_chat = resolve_telegram_credentials(settings, base_dir=paths.base)
        if not tg_token or not tg_chat:
            raise HTTPException(
                status_code=400,
                detail="Thiếu Telegram Bot Token hoặc Chat ID trong tab Cài Đặt.",
            )
        udid_count = len(hook.get("udids") or [])
        dev_label = f"{udid_count} thiết bị" if udid_count else "Tự chọn USB"
        status_label = "Đang bật" if hook.get("enabled") else "Đang tắt"
        try:
            send_telegram_message(
                tg_token,
                tg_chat,
                f"<b>🔔 [MySigner Webhook] Test thông báo Telegram</b>\n"
                f"Hook: <b>{hook['name']}</b> (<code>{hook['slug']}</code>)\n"
                f"Apple ID: <code>{hook['apple_id'] or '(chưa đặt)'}</code>\n"
                f"Máy ký: {dev_label}\n"
                f"Trạng thái hook: {status_label}",
            )
            logger.info("Sent test Telegram message for webhook id=%d slug=%s", hook_id, hook["slug"])
            return {"ok": True, "message": f"Đã gửi tin nhắn test Telegram cho hook '{hook['name']}'!"}
        except Exception as exc:
            logger.error("Webhook Telegram test failed id=%d: %s", hook_id, exc)
            raise HTTPException(status_code=400, detail=str(exc))

    def _extract_hook_token(request: Request) -> str:
        auth = request.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            return auth[7:].strip()
        return request.headers.get("x-webhook-token", "").strip()

    @web.post("/api/hooks/{slug}")
    async def api_hook_trigger(slug: str, request: Request) -> Response:
        hook = db.get_webhook_by_slug(slug)
        if not hook:
            raise HTTPException(status_code=404, detail="Webhook không tồn tại.")

        provided = _extract_hook_token(request)
        if not provided or not hmac.compare_digest(_hash_hook_token(provided), hook["token_hash"]):
            logger.warning("Webhook auth failed: slug=%s", slug)
            raise HTTPException(status_code=401, detail="Sai hoặc thiếu token xác thực webhook.")

        if not hook["enabled"]:
            raise HTTPException(status_code=403, detail="Webhook đang tạm tắt.")

        settings = paths.load_settings()
        work_dir = Path(tempfile.mkdtemp(prefix="mysigner_hook_"))
        handed_off_to_bg = False
        try:
            content_type = (request.headers.get("content-type") or "").lower()
            override_app_name = ""
            override_bundle_id = ""
            override_version = ""
            do_install = bool(hook["install_after_sign"])

            if "multipart/form-data" in content_type:
                form = await request.form()
                upload = form.get("ipa_file") or form.get("file")
                if not upload or not hasattr(upload, "file"):
                    raise HTTPException(status_code=400, detail="Thiếu file IPA (field 'ipa_file' hoặc 'file').")
                fname = Path(getattr(upload, "filename", None) or "build.ipa").name
                ipa_path = work_dir / (fname if fname.lower().endswith(".ipa") else f"{fname}.ipa")
                total = 0
                with ipa_path.open("wb") as f:
                    while True:
                        chunk = upload.file.read(1024 * 256)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > MAX_HOOK_IPA_BYTES:
                            raise HTTPException(status_code=413, detail="File IPA vượt quá giới hạn 500 MB.")
                        f.write(chunk)
                override_app_name = str(form.get("app_name") or "").strip()
                override_bundle_id = str(form.get("bundle_id") or "").strip()
                override_version = str(form.get("app_version") or "").strip()
                if "install" in form:
                    do_install = str(form.get("install")).lower() in ("1", "true", "yes", "on")
            elif "application/json" in content_type:
                body = await request.json()
                ipa_url = str(body.get("ipa_url") or "").strip()
                if not ipa_url:
                    raise HTTPException(status_code=400, detail="JSON body cần có 'ipa_url'.")
                fname = Path(urlparse(ipa_url).path).name or "build.ipa"
                ipa_path = work_dir / (fname if fname.lower().endswith(".ipa") else f"{fname}.ipa")
                dl_token = str(body.get("download_token") or body.get("github_token") or "").strip()
                _download_ipa_from_url(ipa_url, ipa_path, bearer_token=dl_token)
                override_app_name = str(body.get("app_name") or "").strip()
                override_bundle_id = str(body.get("bundle_id") or "").strip()
                override_version = str(body.get("app_version") or "").strip()
                if "install" in body:
                    do_install = bool(body["install"])
            else:
                raise HTTPException(
                    status_code=415,
                    detail="Hỗ trợ multipart/form-data (field ipa_file) hoặc application/json (field ipa_url).",
                )

            apple_id = (hook["apple_id"] or "").strip()
            if not apple_id:
                raise HTTPException(status_code=400, detail="Webhook chưa cấu hình Apple ID để ký.")

            target_udids = list(hook["udids"] or [])
            if not target_udids:
                try:
                    target_udids = [d.udid for d in device_list_devices()]
                except Exception:
                    target_udids = []
            if not target_udids:
                raise HTTPException(
                    status_code=400,
                    detail="Webhook chưa chọn máy iOS nào và không phát hiện thiết bị USB.",
                )

            def _do_hook_sign() -> Dict[str, Any]:
                with tempfile.TemporaryDirectory(prefix="mysigner_hook_meta_") as tmp_meta:
                    orig_info = read_ipa_info(safe_extract_ipa(ipa_path, Path(tmp_meta)))

                effective_bundle = override_bundle_id or hook["bundle_id"] or orig_info.bundle_id
                effective_name = override_app_name or hook["name"] or orig_info.display_name

                anisette = RemoteAnisetteClient(
                    settings.anisette_servers, state_path=paths.base / "adi_v3.json"
                )
                session = ensure_valid_session(apple_id, paths.sessions_dir, paths.base, anisette)
                portal = AppleDeveloperPortal(session, anisette)
                try:
                    materials = portal.prepare_signing_materials(
                        udids=target_udids,
                        bundle_id=effective_bundle,
                        app_name=effective_name,
                        certs_dir=paths.certs_dir,
                    )
                except Exception as portal_exc:
                    if any(k in str(portal_exc).lower() for k in ("1100", "auth", "session", "expired", "401")):
                        session = ensure_valid_session(
                            apple_id, paths.sessions_dir, paths.base, anisette, force_refresh=True
                        )
                        portal = AppleDeveloperPortal(session, anisette)
                        materials = portal.prepare_signing_materials(
                            udids=target_udids,
                            bundle_id=effective_bundle,
                            app_name=effective_name,
                            certs_dir=paths.certs_dir,
                        )
                    else:
                        raise

                out_dir = paths.base / "signed"
                out_dir.mkdir(parents=True, exist_ok=True)
                out_ipa = out_dir / f"{ipa_path.stem}_signed.ipa"
                zsign_bin = find_zsign(paths, settings.zsign_path)
                result = run_sign_ipa(
                    input_ipa=ipa_path,
                    output_ipa=out_ipa,
                    p12_path=materials.p12_path,
                    p12_password=materials.p12_password,
                    provision_path=materials.provision_path,
                    paths=paths,
                    zsign_path=zsign_bin,
                    new_bundle_id=materials.bundle_id,
                    new_name=override_app_name or None,
                    new_version=override_version or None,
                    dylibs=[],
                    remove_plugins=bool(hook["remove_plugins"]),
                )

                install_results: List[Dict[str, Any]] = []
                if do_install:
                    for tid in target_udids:
                        rhost = db.get_remote_host(tid)
                        try:
                            try:
                                dev = device_install_ipa(
                                    result.output_ipa,
                                    udid=tid,
                                    remote_host=None,
                                    pairings_dir=paths.pairings_dir,
                                )
                            except Exception:
                                if not rhost:
                                    raise
                                dev = device_install_ipa(
                                    result.output_ipa,
                                    udid=tid,
                                    remote_host=rhost,
                                    pairings_dir=paths.pairings_dir,
                                )
                            install_results.append(
                                {"udid": dev.udid, "device": dev.name or dev.udid, "ok": True, "error": ""}
                            )
                        except Exception as exc:
                            install_results.append(
                                {"udid": tid, "device": tid, "ok": False, "error": str(exc) or repr(exc)}
                            )

                if hook["auto_refresh"]:
                    for tid in target_udids:
                        db.upsert_installation(
                            udid=tid,
                            bundle_id=result.ipa_info.bundle_id,
                            app_name=result.ipa_info.display_name,
                            ipa_path=ipa_path,
                            dylibs=[],
                            apple_id=apple_id,
                            p12_path=str(materials.p12_path),
                            provision_path=str(materials.provision_path),
                            valid_days=7,
                            auto_refresh=True,
                        )

                ok_devs = [r["device"] for r in install_results if r["ok"]]
                fail_devs = [r for r in install_results if not r["ok"]]
                status_parts = [f"ok: {result.output_ipa.name}"]
                if ok_devs:
                    status_parts.append(f"installed: {', '.join(ok_devs)}")
                if fail_devs:
                    status_parts.append(
                        f"install_failed: {', '.join(r['device'] for r in fail_devs)}"
                    )
                status_msg = " | ".join(status_parts)
                db.record_webhook_run(hook["id"], status_msg)
                logger.info(
                    "Webhook sign OK: slug=%s app=%s file=%s ok_devs=%d fail_devs=%d",
                    slug,
                    result.ipa_info.display_name,
                    out_ipa.name,
                    len(ok_devs),
                    len(fail_devs),
                )

                if hook.get("notify_telegram", True) and settings.telegram_enabled:
                    try:
                        tg_token, tg_chat = resolve_telegram_credentials(settings, base_dir=paths.base)
                        if tg_token and tg_chat:
                            title = (
                                "<b>⚠️ [MySigner Webhook] Ký xong (có máy cài lỗi)</b>"
                                if fail_devs
                                else "<b>🚀 [MySigner Webhook] Ký tự động thành công!</b>"
                            )
                            lines = [
                                title,
                                f"Hook: <code>{hook['name']}</code>",
                                f"App: <b>{result.ipa_info.display_name}</b> (<code>{result.ipa_info.bundle_id}</code>)",
                                f"File: <code>{out_ipa.name}</code>",
                            ]
                            if ok_devs:
                                lines.append(f"✅ Đã cài: {', '.join(ok_devs)}")
                            for r in fail_devs:
                                err_detail = (r.get("error") or "Không rõ lỗi").strip()
                                lines.append(f"❌ Cài lỗi ({r['device']}): <code>{err_detail[:200]}</code>")
                            send_telegram_message(tg_token, tg_chat, "\n".join(lines))
                    except Exception as tg_exc:
                        logger.warning("Webhook Telegram notify failed: %s", tg_exc)

                base_url = str(request.base_url).rstrip("/")
                return {
                    "ok": True,
                    "hook": slug,
                    "hook_name": hook["name"],
                    "app_name": result.ipa_info.display_name,
                    "bundle_id": result.ipa_info.bundle_id,
                    "output_file": out_ipa.name,
                    "download_url": f"{base_url}/api/download/{out_ipa.name}",
                    "installed_devices": install_results,
                }

            wait_sync = request.query_params.get("sync", "").lower() in ("1", "true", "yes")
            if wait_sync:
                return JSONResponse(await run_in_threadpool(_do_hook_sign), status_code=200)

            def _bg_worker() -> None:
                try:
                    _do_hook_sign()
                except Exception as exc:
                    err_text = f"{type(exc).__name__}: {exc}" if str(exc) else repr(exc)
                    db.record_webhook_run(hook["id"], f"error: {err_text}")
                    logger.exception("Webhook background sign failed slug=%s: %s", slug, err_text)
                    if hook.get("notify_telegram", True) and settings.telegram_enabled:
                        try:
                            tg_token, tg_chat = resolve_telegram_credentials(settings, base_dir=paths.base)
                            if tg_token and tg_chat:
                                send_telegram_message(
                                    tg_token,
                                    tg_chat,
                                    f"<b>❌ [MySigner Webhook] Ký tự động thất bại!</b>\n"
                                    f"Hook: <code>{hook['name']}</code> (<code>{slug}</code>)\n"
                                    f"Lỗi: <code>{err_text[:300]}</code>",
                                )
                        except Exception as tg_exc:
                            logger.warning("Webhook error Telegram notify failed: %s", tg_exc)
                finally:
                    shutil.rmtree(work_dir, ignore_errors=True)

            db.record_webhook_run(hook["id"], f"queued: {ipa_path.name}")
            threading.Thread(target=_bg_worker, name=f"hook-{slug}", daemon=True).start()
            handed_off_to_bg = True
            return JSONResponse(
                {
                    "ok": True,
                    "status": "queued",
                    "hook": slug,
                    "hook_name": hook["name"],
                    "file": ipa_path.name,
                    "message": "Đã nhận file IPA và đang ký/cài đặt ở nền. Kết quả sẽ báo qua Telegram và mục Webhook / CI.",
                },
                status_code=202,
            )
        except HTTPException as exc:
            db.record_webhook_run(hook["id"], f"error: {exc.detail}")
            raise
        except Exception as exc:
            err_text = f"{type(exc).__name__}: {exc}" if str(exc) else repr(exc)
            db.record_webhook_run(hook["id"], f"error: {err_text}")
            logger.exception("Webhook sign failed slug=%s: %s", slug, err_text)
            raise HTTPException(status_code=400, detail=err_text)
        finally:
            if not handed_off_to_bg:
                shutil.rmtree(work_dir, ignore_errors=True)

    return web
