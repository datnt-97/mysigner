"""Auto-Refresh Daemon, Local HTTP IPC server (127.0.0.1:28822), and Windows Autostart."""

from __future__ import annotations

import json
import logging
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Dict, List

from .anisette import RemoteAnisetteClient
from .apple_auth import AppleSession, ensure_valid_session
from .apple_portal import AppleDeveloperPortal
from .config import AppPaths, Settings
from .db import InstallationDB, InstallationRecord
from .device import install_ipa, list_devices, probe_remote_device
from .notifier import (
    format_expiring_warning,
    format_refresh_result,
    resolve_telegram_credentials,
    send_telegram_message,
)
from .signer import find_zsign, sign_ipa


WINDOWS_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
AUTOSTART_VALUE_NAME = "MySignerDaemon"


def _setup_logger(log_path: Path) -> logging.Logger:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("mysigner.daemon")
    logger.setLevel(logging.INFO)
    if not logger.handlers:
        fh = logging.FileHandler(log_path, encoding="utf-8")
        sh = logging.StreamHandler(sys.stdout)
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")
        fh.setFormatter(fmt)
        sh.setFormatter(fmt)
        logger.addHandler(fh)
        logger.addHandler(sh)
    return logger


def set_windows_autostart(enable: bool) -> str:
    """Register or unregister MySignerDaemon autostart (Windows Registry OR Linux systemd --user)."""
    if sys.platform == "win32":
        import winreg

        cmd = f'"{sys.executable}" -m mysigner.cli daemon run'
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, WINDOWS_RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
            if enable:
                winreg.SetValueEx(key, AUTOSTART_VALUE_NAME, 0, winreg.REG_SZ, cmd)
                return f"Đã bật tự khởi động cùng Windows: {cmd}"
            try:
                winreg.DeleteValue(key, AUTOSTART_VALUE_NAME)
                return "Đã tắt tự khởi động cùng Windows."
            except FileNotFoundError:
                return "Autostart chưa được đăng ký trước đó."

    # Linux systemd --user service
    service_dir = Path.home() / ".config" / "systemd" / "user"
    service_file = service_dir / "mysigner-daemon.service"
    if enable:
        service_dir.mkdir(parents=True, exist_ok=True)
        unit = (
            "[Unit]\n"
            "Description=MySigner Auto-Refresh Daemon\n"
            "After=network-online.target\n\n"
            "[Service]\n"
            f'ExecStart="{sys.executable}" -m mysigner.cli daemon run\n'
            "Restart=always\n"
            "RestartSec=15\n\n"
            "[Install]\n"
            "WantedBy=default.target\n"
        )
        service_file.write_text(unit, encoding="utf-8")
        return (
            f"Đã tạo systemd user service tại {service_file}. "
            "Chạy: systemctl --user daemon-reload && systemctl --user enable --now mysigner-daemon"
        )
    if service_file.is_file():
        service_file.unlink()
        return f"Đã xóa {service_file}."
    return "Chưa cài đặt systemd service trước đó."


class AutoRefreshDaemon:
    """Background daemon that monitors connected iOS devices and refreshes expiring sideloaded apps."""

    def __init__(self, paths: AppPaths, settings: Settings) -> None:
        self.paths = paths
        self.settings = settings
        self.db = InstallationDB(paths.db_path, paths.cache_dir)
        self.logger = _setup_logger(paths.daemon_log)
        self._stop_event = threading.Event()
        self._tick_lock = threading.Lock()
        self._last_tick_summary: Dict[str, Any] = {"status": "idle", "results": []}

    def tick(self, force: bool = False) -> Dict[str, Any]:
        """Run one refresh cycle across all currently connected iOS devices."""
        if not self._tick_lock.acquire(blocking=False):
            return {"status": "busy", "results": []}

        try:
            self.settings = self.paths.load_settings()
            results: List[Dict[str, Any]] = []
            warned_count = 0
            connected_udids: Dict[str, str] = {}  # lower(udid) -> remote_host ("" for local USB/Wi-Fi)

            # 1. Discover local USB / Wi-Fi devices via usbmuxd
            try:
                devices = list_devices()
                for d in devices:
                    connected_udids[d.udid.lower()] = ""
                    self.db.upsert_device(d.udid, d.name, d.ios_version)
            except Exception as exc:
                self.logger.info("Bỏ qua quét USB cục bộ: %s", exc)

            # 2. Probe saved remote devices (Tailscale / WireGuard IP)
            for saved in self.db.list_saved_devices():
                rhost = (saved.get("remote_host") or "").strip()
                udid = saved["udid"]
                if not rhost or udid.lower() in connected_udids:
                    continue
                try:
                    dev = probe_remote_device(rhost, udid, pairings_dir=self.paths.pairings_dir)
                    connected_udids[udid.lower()] = rhost
                    self.db.upsert_device(dev.udid, dev.name, dev.ios_version, remote_host=rhost)
                    self.logger.info("Đã kết nối thiết bị từ xa %s qua %s", udid, rhost)
                except Exception as exc:
                    self.logger.info("Thiết bị từ xa %s (%s) chưa online: %s", udid, rhost, exc)

            records = self.db.list_installations()
            for rec in records:
                udid_key = rec.udid.lower()
                is_due = force or rec.needs_refresh(self.settings.refresh_threshold_hours)
                if not is_due:
                    continue

                if udid_key not in connected_udids:
                    # Device is offline while app is expiring soon -> send Telegram reminder (with cooldown)
                    if rec.can_send_warning(self.settings.telegram_warn_cooldown_hours):
                        if self._notify_telegram(
                            format_expiring_warning(
                                rec.app_name, rec.bundle_id, rec.udid, rec.hours_until_expiry()
                            )
                        ):
                            self.db.mark_warned(rec.id)
                            warned_count += 1
                    continue

                remote_host = connected_udids[udid_key] or None
                self.logger.info(
                    "Đang gia hạn %s (%s) cho thiết bị %s (remote=%s)...",
                    rec.app_name,
                    rec.bundle_id,
                    rec.udid,
                    remote_host or "USB",
                )
                res = self._refresh_single(rec, remote_host=remote_host)
                results.append(res)
                self._notify_telegram(
                    format_refresh_result(
                        rec.app_name,
                        rec.bundle_id,
                        rec.udid,
                        ok=bool(res.get("ok")),
                        error=str(res.get("error", "")),
                    )
                )

            self._last_tick_summary = {
                "status": "ok",
                "connected_devices": len(connected_udids),
                "refreshed_count": len(results),
                "warned_count": warned_count,
                "results": results,
            }
            return self._last_tick_summary
        finally:
            self._tick_lock.release()

    def _notify_telegram(self, text: str) -> bool:
        if not self.settings.telegram_enabled:
            return False
        token, chat_id = resolve_telegram_credentials(self.settings, base_dir=self.paths.base)
        if not token or not chat_id:
            return False
        try:
            send_telegram_message(token, chat_id, text)
            self.logger.info("Đã gửi thông báo Telegram tới chat_id=%s", chat_id)
            return True
        except Exception as exc:
            self.logger.warning("Gửi Telegram thất bại: %s", exc)
            return False

    def _refresh_single(self, rec: InstallationRecord, remote_host: str | None = None) -> Dict[str, Any]:
        ipa_cache = Path(rec.ipa_cache_path)
        if not ipa_cache.is_file():
            msg = f"Thiếu file IPA cache: {ipa_cache}"
            self.db.update_status(rec.id, f"error: {msg}")
            return {"id": rec.id, "bundle_id": rec.bundle_id, "ok": False, "error": msg}

        try:
            p12_path = Path(rec.p12_path) if rec.p12_path else None
            provision_path = Path(rec.provision_path) if rec.provision_path else None
            p12_password = "mysigner"

            # If linked to an Apple ID, ensure valid session (auto-refresh token / .env relogin)
            if rec.apple_id:
                anisette = RemoteAnisetteClient(
                    self.settings.anisette_servers, state_path=self.paths.base / "adi_v3.json"
                )
                session = ensure_valid_session(
                    rec.apple_id, self.paths.sessions_dir, self.paths.base, anisette
                )
                portal = AppleDeveloperPortal(session, anisette)
                try:
                    materials = portal.prepare_signing_materials(
                        udid=rec.udid,
                        bundle_id=rec.bundle_id,
                        app_name=rec.app_name or rec.bundle_id,
                        certs_dir=self.paths.certs_dir,
                        force_renew=True,
                    )
                except Exception as portal_exc:
                    if any(k in str(portal_exc).lower() for k in ("1100", "auth", "session", "expired", "401")):
                        self.logger.info("Phiên Apple ID có dấu hiệu hết hạn, thử tự làm mới token cho %s...", rec.apple_id)
                        session = ensure_valid_session(
                            rec.apple_id, self.paths.sessions_dir, self.paths.base, anisette, force_refresh=True
                        )
                        portal = AppleDeveloperPortal(session, anisette)
                        materials = portal.prepare_signing_materials(
                            udid=rec.udid,
                            bundle_id=rec.bundle_id,
                            app_name=rec.app_name or rec.bundle_id,
                            certs_dir=self.paths.certs_dir,
                            force_renew=True,
                        )
                    else:
                        raise
                p12_path = materials.p12_path
                p12_password = materials.p12_password
                provision_path = materials.provision_path

            if not p12_path or not provision_path:
                raise RuntimeError("Thiếu chứng chỉ .p12 hoặc .mobileprovision (và không có phiên Apple ID).")

            zsign_bin = find_zsign(self.paths, self.settings.zsign_path)
            with tempfile.TemporaryDirectory(prefix="mysigner_refresh_") as tmp:
                out_ipa = Path(tmp) / f"{rec.bundle_id}_refreshed.ipa"
                sign_ipa(
                    input_ipa=ipa_cache,
                    output_ipa=out_ipa,
                    p12_path=p12_path,
                    p12_password=p12_password,
                    provision_path=provision_path,
                    paths=self.paths,
                    zsign_path=zsign_bin,
                    new_bundle_id=rec.bundle_id,
                    new_name=rec.app_name or None,
                    dylibs=[Path(d) for d in rec.dylibs if Path(d).is_file()],
                )
                install_ipa(
                    out_ipa,
                    udid=rec.udid,
                    remote_host=remote_host,
                    pairings_dir=self.paths.pairings_dir,
                )

            self.db.update_status(rec.id, "refreshed", renew_days=7)
            self.logger.info("Gia hạn thành công %s (%s).", rec.app_name, rec.bundle_id)
            return {"id": rec.id, "bundle_id": rec.bundle_id, "ok": True}
        except Exception as exc:
            self.logger.error("Gia hạn thất bại %s: %s", rec.bundle_id, exc)
            self.db.update_status(rec.id, f"error: {exc}")
            return {"id": rec.id, "bundle_id": rec.bundle_id, "ok": False, "error": str(exc)}

    def _start_ipc_server(self) -> HTTPServer:
        daemon_ref = self

        class IPCHandler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:
                return

            def _send_json(self, code: int, payload: Dict[str, Any]) -> None:
                body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                if self.path == "/status":
                    self._send_json(200, {"running": True, "last_tick": daemon_ref._last_tick_summary})
                elif self.path == "/installations":
                    recs = [r.__dict__ for r in daemon_ref.db.list_installations()]
                    self._send_json(200, {"installations": recs})
                else:
                    self._send_json(404, {"error": "not_found"})

            def do_POST(self) -> None:
                if self.path.startswith("/tick"):
                    force = "force=1" in self.path
                    res = daemon_ref.tick(force=force)
                    self._send_json(200, res)
                else:
                    self._send_json(404, {"error": "not_found"})

        server = HTTPServer(("127.0.0.1", self.settings.daemon_port), IPCHandler)
        t = threading.Thread(target=server.serve_forever, daemon=True)
        t.start()
        return server

    def run_forever(self) -> None:
        server = self._start_ipc_server()
        self.logger.info(
            "MySigner Daemon đã khởi chạy (IPC: http://127.0.0.1:%d, chu kỳ: %d phút).",
            self.settings.daemon_port,
            self.settings.refresh_interval_minutes,
        )
        try:
            while not self._stop_event.is_set():
                self.tick(force=False)
                self._stop_event.wait(timeout=max(60, self.settings.refresh_interval_minutes * 60))
        except KeyboardInterrupt:
            self.logger.info("Đang dừng MySigner Daemon...")
        finally:
            server.shutdown()
            server.server_close()
