"""FastAPI Web GUI backend for MySigner."""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel

from . import __version__
from .anisette import RemoteAnisetteClient
from .apple_auth import AppleSession, authenticate_apple_id
from .apple_portal import AppleDeveloperPortal
from .config import AppPaths
from .daemon import AutoRefreshDaemon, set_windows_autostart
from .db import InstallationDB
from .device import (
    enable_wifi_sync,
    install_ipa as device_install_ipa,
    list_devices as device_list_devices,
    probe_remote_device,
)
from .ipa import read_ipa_info, safe_extract_ipa
from .security import (
    create_jwt,
    hash_password,
    load_or_create_jwt_secret,
    verify_jwt,
    verify_password,
)
from .session_bundle import export_session_bundle, import_session_bundle
from .signer import find_zsign, sign_ipa as run_sign_ipa


STATIC_DIR = Path(__file__).parent / "static"
AUTH_COOKIE_NAME = "mysigner_jwt"
JWT_TTL_SECONDS = 86400
PUBLIC_API_PATHS = {"/api/auth/status", "/api/auth/login", "/api/auth/setup", "/api/auth/logout"}


class LoginRequest(BaseModel):
    apple_id: str
    password: str
    code_2fa: Optional[str] = None


class ConfigUpdate(BaseModel):
    zsign_path: Optional[str] = None
    anisette_servers: Optional[List[str]] = None
    refresh_interval_minutes: Optional[int] = None
    refresh_threshold_hours: Optional[int] = None


class RemoteDeviceRequest(BaseModel):
    udid: str
    remote_host: str
    name: str = ""


class GuiPasswordRequest(BaseModel):
    password: str


class ExportSessionRequest(BaseModel):
    password: str = ""
    include_certs: bool = True


def create_web_app(base_dir: Path | None = None) -> FastAPI:
    web = FastAPI(title="MySigner GUI", version=__version__)
    paths = AppPaths(base_dir=base_dir)
    paths.ensure_dirs()
    db = InstallationDB(paths.db_path, paths.cache_dir)
    jwt_secret = load_or_create_jwt_secret(paths.base / ".jwt_secret")
    failed_attempts: Dict[str, List[float]] = defaultdict(list)

    def _effective_password_hash() -> str:
        env_pw = os.environ.get("MYSIGNER_GUI_PASSWORD", "").strip()
        if env_pw:
            return env_pw
        return paths.load_settings().gui_password_hash

    def _pwd_version(pw_hash: str) -> str:
        import hashlib
        return hashlib.sha256(pw_hash.encode("utf-8")).hexdigest()[:16] if pw_hash else ""

    def _extract_jwt(request: Request) -> str:
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            return auth_header[7:].strip()
        return request.cookies.get(AUTH_COOKIE_NAME, "")

    def _is_authenticated(request: Request) -> bool:
        pw_hash = _effective_password_hash()
        if not pw_hash:
            return False  # Require first-time password setup before accessing dashboard/API
        token = _extract_jwt(request)
        if not token:
            return False
        return verify_jwt(jwt_secret, token, expected_pwd_version=_pwd_version(pw_hash)) is not None

    def _issue_jwt_response(pw_hash: str) -> JSONResponse:
        token = create_jwt(
            jwt_secret,
            subject="admin",
            ttl_seconds=JWT_TTL_SECONDS,
            pwd_version=_pwd_version(pw_hash),
        )
        resp = JSONResponse(
            {
                "ok": True,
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
        if request.url.path.startswith("/api/") and request.url.path not in PUBLIC_API_PATHS:
            if not _is_authenticated(request):
                return JSONResponse(status_code=401, content={"detail": "Yêu cầu đăng nhập JWT."})
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @web.get("/api/auth/status")
    def api_auth_status(request: Request) -> Dict[str, Any]:
        pw_enabled = bool(_effective_password_hash())
        return {"password_enabled": pw_enabled, "authenticated": _is_authenticated(request)}

    @web.post("/api/auth/setup")
    def api_auth_setup(body: GuiPasswordRequest) -> Response:
        """One-time initial admin password setup when no password has been configured yet."""
        if _effective_password_hash():
            raise HTTPException(status_code=403, detail="Mật khẩu quản trị đã được thiết lập. Vui lòng đăng nhập.")
        if len(body.password) < 6:
            raise HTTPException(status_code=400, detail="Mật khẩu phải có ít nhất 6 ký tự.")
        settings = paths.load_settings()
        settings.gui_password_hash = hash_password(body.password)
        paths.save_settings(settings)
        return _issue_jwt_response(settings.gui_password_hash)

    @web.post("/api/auth/login")
    def api_auth_login(body: GuiPasswordRequest, request: Request) -> Response:
        client_ip = request.client.host if request.client else "unknown"
        now = time.time()
        recent = [t for t in failed_attempts[client_ip] if now - t < 60]
        failed_attempts[client_ip] = recent
        if len(recent) >= 5:
            raise HTTPException(status_code=429, detail="Quá nhiều lần nhập sai. Vui lòng thử lại sau 1 phút.")

        env_pw = os.environ.get("MYSIGNER_GUI_PASSWORD", "").strip()
        stored_hash = paths.load_settings().gui_password_hash
        if not env_pw and not stored_hash:
            raise HTTPException(status_code=400, detail="Chưa thiết lập mật khẩu quản trị. Hãy tạo mật khẩu lần đầu.")

        ok = False
        active_hash = env_pw or stored_hash
        if env_pw:
            ok = verify_password(body.password, env_pw) if env_pw.startswith("pbkdf2_sha256$") else (body.password == env_pw)
        else:
            ok = verify_password(body.password, stored_hash)

        if not ok:
            failed_attempts[client_ip].append(now)
            raise HTTPException(status_code=401, detail="Sai mật khẩu đăng nhập.")

        failed_attempts[client_ip].clear()
        return _issue_jwt_response(active_hash)

    @web.post("/api/auth/logout")
    def api_auth_logout() -> Response:
        resp = JSONResponse({"ok": True})
        resp.delete_cookie(AUTH_COOKIE_NAME)
        return resp

    @web.post("/api/auth/set-password")
    def api_auth_set_password(body: GuiPasswordRequest) -> Response:
        if len(body.password) < 6:
            raise HTTPException(status_code=400, detail="Mật khẩu mới phải có ít nhất 6 ký tự.")
        settings = paths.load_settings()
        settings.gui_password_hash = hash_password(body.password)
        paths.save_settings(settings)
        resp = _issue_jwt_response(settings.gui_password_hash)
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
                devices_out.append(item)
        except Exception as exc:
            usb_error = str(exc)

        for saved in db.list_saved_devices():
            if saved["udid"].lower() in seen:
                continue
            rhost = (saved.get("remote_host") or "").strip()
            if rhost:
                devices_out.append(
                    {
                        "udid": saved["udid"],
                        "name": saved.get("name", ""),
                        "product_type": "",
                        "ios_version": saved.get("ios_version", ""),
                        "connection_type": f"Remote VPN ({rhost})",
                        "remote_host": rhost,
                    }
                )
        return {"ok": True, "error": usb_error, "devices": devices_out}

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
        cfg = paths.load_settings().__dict__.copy()
        cfg["gui_password_enabled"] = bool(cfg.pop("gui_password_hash", ""))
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
        paths.save_settings(settings)
        return {"ok": True, "settings": settings.__dict__}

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
            target_udid = udid.strip() or None

            if mode == "apple_id":
                if not apple_id.strip():
                    raise HTTPException(status_code=400, detail="Vui lòng chọn hoặc nhập Apple ID đã đăng nhập.")
                session = AppleSession.load(paths.sessions_dir / f"{apple_id.strip()}.json")
                if session is None:
                    raise HTTPException(status_code=400, detail=f"Chưa đăng nhập Apple ID: {apple_id}")
                if not target_udid:
                    devs = device_list_devices()
                    if not devs:
                        raise HTTPException(status_code=400, detail="Hãy cắm iPhone/iPad hoặc nhập UDID.")
                    target_udid = devs[0].udid

                anisette = RemoteAnisetteClient(settings.anisette_servers)
                portal = AppleDeveloperPortal(session, anisette)
                materials = portal.prepare_signing_materials(
                    udid=target_udid,
                    bundle_id=effective_bundle or orig_info.bundle_id,
                    app_name=app_name.strip() or orig_info.display_name,
                    certs_dir=paths.certs_dir,
                )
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

            installed_device = None
            if install_usb:
                rhost = db.get_remote_host(target_udid) if target_udid else ""
                try:
                    dev = device_install_ipa(
                        result.output_ipa,
                        udid=target_udid,
                        remote_host=None,
                        pairings_dir=paths.pairings_dir,
                    )
                except Exception:
                    if not rhost:
                        raise
                    dev = device_install_ipa(
                        result.output_ipa,
                        udid=target_udid,
                        remote_host=rhost,
                        pairings_dir=paths.pairings_dir,
                    )
                target_udid = dev.udid
                installed_device = dev.name or dev.udid

            if auto_refresh and target_udid:
                db.upsert_installation(
                    udid=target_udid,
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

            return {
                "ok": True,
                "output_file": out_ipa.name,
                "output_path": str(out_ipa),
                "bundle_id": result.ipa_info.bundle_id,
                "app_name": result.ipa_info.display_name,
                "injected_dylibs": result.injected_dylibs,
                "installed_device": installed_device,
            }
        except HTTPException:
            raise
        except Exception as exc:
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
            return import_session_bundle(paths, bundle, password=password)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"Import session thất bại: {exc}")

    return web
