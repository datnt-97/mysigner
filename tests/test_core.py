"""Unit tests for MySigner core modules (DB, IPA patching, mobileprovision, Anisette, CLI)."""

from __future__ import annotations

import base64
import plistlib
import zipfile
from pathlib import Path

from typer.testing import CliRunner

from mysigner.anisette import AnisetteData
from mysigner.cli import app
from mysigner.db import InstallationDB
from mysigner.ipa import patch_info_plist, read_ipa_info, repack_ipa, safe_extract_ipa
from mysigner.signer import parse_mobileprovision


def _make_sample_ipa(path: Path) -> Path:
    info_plist = plistlib.dumps(
        {
            "CFBundleExecutable": "DemoApp",
            "CFBundleIdentifier": "com.example.demo",
            "CFBundleDisplayName": "Demo App",
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleVersion": "1",
            "UISupportedDevices": ["iPhone14,2"],
        },
        fmt=plistlib.FMT_BINARY,
    )
    ext_plist = plistlib.dumps(
        {
            "CFBundleExecutable": "ShareExt",
            "CFBundleIdentifier": "com.example.demo.share",
        },
        fmt=plistlib.FMT_BINARY,
    )
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("Payload/DemoApp.app/Info.plist", info_plist)
        zf.writestr("Payload/DemoApp.app/DemoApp", b"\xfe\xed\xfa\xcf" + b"\x00" * 64)
        zf.writestr("Payload/DemoApp.app/PlugIns/ShareExt.appex/Info.plist", ext_plist)
    return path


def test_ipa_extract_patch_and_repack(tmp_path: Path) -> None:
    src_ipa = _make_sample_ipa(tmp_path / "demo.ipa")
    extract_dir = tmp_path / "extracted"

    app_dir = safe_extract_ipa(src_ipa, extract_dir)
    orig = read_ipa_info(app_dir)
    assert orig.bundle_id == "com.example.demo"
    assert orig.display_name == "Demo App"
    assert len(orig.plugins) == 1

    patched = patch_info_plist(
        app_dir,
        new_bundle_id="com.mysigner.demo",
        new_name="My Demo",
        new_version="2.0.0",
        remove_supported_devices=True,
    )
    assert patched.bundle_id == "com.mysigner.demo"
    assert patched.display_name == "My Demo"
    assert patched.version == "2.0.0"

    # Verify PlugIn bundle ID prefix was updated
    ext_plist = plistlib.loads((app_dir / "PlugIns/ShareExt.appex/Info.plist").read_bytes())
    assert ext_plist["CFBundleIdentifier"] == "com.mysigner.demo.share"

    # Repack and verify
    out_ipa = repack_ipa(extract_dir, tmp_path / "out.ipa")
    assert out_ipa.is_file()
    with zipfile.ZipFile(out_ipa, "r") as zf:
        assert "Payload/DemoApp.app/Info.plist" in zf.namelist()


def test_parse_mobileprovision(tmp_path: Path) -> None:
    xml_plist = plistlib.dumps(
        {
            "Name": "iOS Team Provisioning Profile",
            "TeamIdentifier": ["ABC1234567"],
            "TeamName": "Personal Team",
            "AppIDName": "MySigner Demo",
            "ExpirationDate": "2027-01-01",
            "Entitlements": {"application-identifier": "ABC1234567.com.mysigner.demo"},
            "ProvisionedDevices": ["00008110-0011223344556677"],
        },
        fmt=plistlib.FMT_XML,
    )
    prov_file = tmp_path / "test.mobileprovision"
    prov_file.write_bytes(b"\x30\x82\x01\x00FAKE_CMS_HEADER" + xml_plist + b"FAKE_CMS_FOOTER")

    info = parse_mobileprovision(prov_file)
    assert info.team_id == "ABC1234567"
    assert info.provisioned_devices == ["00008110-0011223344556677"]
    assert info.entitlements["application-identifier"] == "ABC1234567.com.mysigner.demo"


def test_installation_db_and_cache(tmp_path: Path) -> None:
    db = InstallationDB(tmp_path / "installations.db", tmp_path / "cache")
    ipa = _make_sample_ipa(tmp_path / "demo.ipa")
    dylib = tmp_path / "tweak.dylib"
    dylib.write_bytes(b"FAKE_DYLIB")

    db.upsert_device("UDID-001", "Dat's iPhone", "18.2")
    rec = db.upsert_installation(
        udid="UDID-001",
        bundle_id="com.mysigner.demo",
        app_name="Demo App",
        ipa_path=ipa,
        dylibs=[dylib],
        apple_id="test@icloud.com",
        valid_days=7,
    )
    assert rec.id > 0
    assert Path(rec.ipa_cache_path).is_file()
    assert len(rec.dylibs) == 1
    assert not rec.needs_refresh(threshold_hours=48)

    # Simulate expiring soon (1 day left < 48h threshold)
    rec_expiring = db.upsert_installation(
        udid="UDID-001",
        bundle_id="com.mysigner.demo",
        app_name="Demo App",
        ipa_path=ipa,
        valid_days=1,
    )
    assert rec_expiring.needs_refresh(threshold_hours=48)


def test_anisette_headers() -> None:
    data = AnisetteData(
        machine_id=base64.b64encode(b"machine").decode(),
        one_time_password=base64.b64encode(b"otp").decode(),
        routing_info="17106176",
        device_description="<MacBookPro18,3>",
        local_user_id="DEADBEEF",
        device_id="1234-5678",
    )
    hdrs = data.to_headers()
    assert hdrs["X-Apple-I-MD"] == data.one_time_password
    assert hdrs["X-Apple-I-MD-M"] == data.machine_id
    assert hdrs["X-Apple-I-Client-Time"].endswith("Z")


def test_cli_help_and_version() -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["version"])
    assert res.exit_code == 0
    assert "MySigner" in res.stdout


def test_web_gui_endpoints(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient
    from mysigner.web_ui import create_web_app

    (tmp_path / ".env").write_text("MYSIGNER_ADMIN_USER=admin\nMYSIGNER_ADMIN_PASSWORD=InitAdminPassword123\n", encoding="utf-8")
    client = TestClient(create_web_app(base_dir=tmp_path))

    # Unauthenticated GET / must serve dedicated login page, NOT the dashboard
    r_login_page = client.get("/")
    assert r_login_page.status_code == 200
    assert "Đăng Nhập — MySigner" in r_login_page.text
    assert "Bắt Đầu Ký IPA" not in r_login_page.text
    assert client.get("/api/config").status_code == 401

    # Login with .env username + password issues JWT (HS256)
    r_login = client.post("/api/auth/login", json={"username": "admin", "password": "InitAdminPassword123"})
    assert r_login.status_code == 200
    tok = r_login.json()["access_token"]
    assert tok.count(".") == 2

    # UI password creation/change endpoints must NOT exist (even when authenticated)
    assert client.post("/api/auth/setup", json={"password": "abc123456"}).status_code == 404
    assert client.post("/api/auth/set-password", json={"password": "abc123456"}).status_code == 404

    # Authenticated GET / now serves full dashboard
    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "MySigner GUI" in r_home.text

    r_cfg = client.get("/api/config")
    assert r_cfg.status_code == 200
    assert "anisette_servers" in r_cfg.json()

    r_inst = client.get("/api/installations")
    assert r_inst.status_code == 200
    assert r_inst.json()["installations"] == []


def test_session_export_and_import(tmp_path: Path) -> None:
    import json
    from mysigner.apple_auth import AppleSession
    from mysigner.config import AppPaths
    from mysigner.session_bundle import export_session_bundle, import_session_bundle

    src = AppPaths(base_dir=tmp_path / "src_machine")
    src.ensure_dirs()
    AppleSession(apple_id="user@icloud.com", adsid="00123", xcode_token="tok_abc", token_expiry=9999999999).save(
        src.sessions_dir / "user@icloud.com.json"
    )
    (src.base / "adi_v3.json").write_text(json.dumps({"adi_pb": "AAA", "identifier": "BBB"}), encoding="utf-8")
    (src.certs_dir / "TEAM1_dev.p12").write_bytes(b"FAKE_P12")
    (src.pairings_dir / "UDID-REMOTE-1.plist").write_bytes(b"FAKE_PAIRING_PLIST")
    src_db = InstallationDB(src.db_path, src.cache_dir)
    src_db.upsert_device("UDID-REMOTE-1", "iPhone Remote", "18.2", remote_host="100.64.0.5")

    bundle = export_session_bundle(src, "user@icloud.com")
    assert bundle["apple_id"] == "user@icloud.com"
    assert bundle["adi_v3"]["adi_pb"] == "AAA"
    assert "TEAM1_dev.p12" in bundle["certs"]
    assert "UDID-REMOTE-1.plist" in bundle["pairings"]

    dst = AppPaths(base_dir=tmp_path / "linux_machine")
    res = import_session_bundle(dst, bundle)
    assert res["ok"] is True
    assert res["restored_adi"] is True
    assert "TEAM1_dev.p12" in res["restored_certs"]
    assert "UDID-REMOTE-1.plist" in res["restored_pairings"]

    dst_db = InstallationDB(dst.db_path, dst.cache_dir)
    assert dst_db.get_remote_host("UDID-REMOTE-1") == "100.64.0.5"
    assert (dst.pairings_dir / "UDID-REMOTE-1.plist").read_bytes() == b"FAKE_PAIRING_PLIST"

    loaded = AppleSession.load(dst.sessions_dir / "user@icloud.com.json")
    assert loaded is not None
    assert loaded.xcode_token == "tok_abc"
    assert (dst.certs_dir / "TEAM1_dev.p12").read_bytes() == b"FAKE_P12"


def test_encrypted_session_and_gui_auth(tmp_path: Path) -> None:
    import pytest
    from fastapi.testclient import TestClient
    from mysigner.apple_auth import AppleSession
    from mysigner.config import AppPaths
    from mysigner.session_bundle import export_session_bundle, import_session_bundle
    from mysigner.web_ui import create_web_app

    # 1. Encrypted session export/import (AES-256-GCM)
    src = AppPaths(base_dir=tmp_path / "enc_src")
    src.ensure_dirs()
    AppleSession(apple_id="sec@icloud.com", adsid="999", xcode_token="secret_tok", token_expiry=9999999999).save(
        src.sessions_dir / "sec@icloud.com.json"
    )
    enc_bundle = export_session_bundle(src, "sec@icloud.com", password="StrongPass123!")
    assert enc_bundle["encrypted"] is True
    assert "secret_tok" not in str(enc_bundle)

    dst = AppPaths(base_dir=tmp_path / "enc_dst")
    with pytest.raises(ValueError):
        import_session_bundle(dst, enc_bundle, password="WrongPassword")
    res = import_session_bundle(dst, enc_bundle, password="StrongPass123!")
    assert res["ok"] is True
    assert res["apple_id"] == "sec@icloud.com"

    # 2. Web GUI strict .env JWT authentication + Bearer header + .env change invalidation
    from mysigner.security import hash_password

    gui_dir = tmp_path / "gui_sec"
    gui_dir.mkdir(parents=True, exist_ok=True)
    pw_hash = hash_password("MySecretGuiPassword")
    (gui_dir / ".env").write_text(
        f"MYSIGNER_ADMIN_USER=datnt\nMYSIGNER_ADMIN_PASSWORD={pw_hash}\n",
        encoding="utf-8",
    )

    client = TestClient(create_web_app(base_dir=gui_dir))
    assert client.get("/api/config").status_code == 401
    assert client.post("/api/auth/login", json={"username": "datnt", "password": "bad"}).status_code == 401
    assert client.post("/api/auth/login", json={"username": "wrong", "password": "MySecretGuiPassword"}).status_code == 401

    r_login = client.post("/api/auth/login", json={"username": "datnt", "password": "MySecretGuiPassword"})
    assert r_login.status_code == 200
    assert r_login.headers["X-Frame-Options"] == "DENY"
    assert r_login.headers["X-Content-Type-Options"] == "nosniff"
    jwt_token = r_login.json()["access_token"]
    assert jwt_token.count(".") == 2

    # Fresh client without cookies must be blocked, and Bearer JWT must work
    fresh = TestClient(create_web_app(base_dir=gui_dir))
    assert fresh.get("/api/config").status_code == 401
    assert fresh.get("/api/config", headers={"Authorization": f"Bearer {jwt_token}"}).status_code == 200

    # Updating password in .env invalidates old JWT immediately
    (gui_dir / ".env").write_text(
        "MYSIGNER_ADMIN_USER=datnt\nMYSIGNER_ADMIN_PASSWORD=NewPassword456\n",
        encoding="utf-8",
    )
    assert fresh.get("/api/config", headers={"Authorization": f"Bearer {jwt_token}"}).status_code == 401
    assert fresh.post("/api/auth/login", json={"username": "datnt", "password": "NewPassword456"}).status_code == 200
    assert fresh.get("/api/config").status_code == 200


def test_telegram_notifier_and_warning_cooldown(tmp_path: Path) -> None:
    from mysigner.notifier import format_expiring_warning, format_refresh_result

    warn_msg = format_expiring_warning("DemoApp", "com.mysigner.demo", "UDID-1", 18.4)
    assert "sắp hết hạn" in warn_msg
    assert "18.4" in warn_msg

    ok_msg = format_refresh_result("DemoApp", "com.mysigner.demo", "UDID-1", ok=True)
    assert "thành công" in ok_msg

    err_msg = format_refresh_result("DemoApp", "com.mysigner.demo", "UDID-1", ok=False, error="timeout")
    assert "thất bại" in err_msg and "timeout" in err_msg

    db = InstallationDB(tmp_path / "inst.db", tmp_path / "cache")
    ipa = _make_sample_ipa(tmp_path / "demo.ipa")
    rec = db.upsert_installation(
        udid="UDID-1", bundle_id="com.mysigner.demo", app_name="Demo", ipa_path=ipa, valid_days=1
    )
    assert rec.can_send_warning(cooldown_hours=12) is True
    db.mark_warned(rec.id)
    rec2 = db.list_installations()[0]
    assert rec2.can_send_warning(cooldown_hours=12) is False
