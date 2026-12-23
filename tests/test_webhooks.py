"""Tests for MySigner Webhook / CI auto-sign endpoints."""

from __future__ import annotations

import plistlib
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from mysigner.web_ui import create_web_app


def _make_sample_ipa_bytes() -> bytes:
    import io

    buf = io.BytesIO()
    info_plist = plistlib.dumps(
        {
            "CFBundleExecutable": "DemoApp",
            "CFBundleIdentifier": "com.example.demo",
            "CFBundleDisplayName": "Demo App",
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleVersion": "1",
        },
        fmt=plistlib.FMT_BINARY,
    )
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("Payload/DemoApp.app/Info.plist", info_plist)
        zf.writestr("Payload/DemoApp.app/DemoApp", b"\xfe\xed\xfa\xcf" + b"\x00" * 32)
    return buf.getvalue()


def _create_authed_client(tmp_path: Path, monkeypatch) -> TestClient:
    monkeypatch.setenv("MYSIGNER_ADMIN_USER", "admin")
    monkeypatch.setenv("MYSIGNER_ADMIN_PASSWORD", "secret123")
    monkeypatch.setenv("MYSIGNER_JWT_SECRET", "a" * 64)
    app = create_web_app(base_dir=tmp_path)
    client = TestClient(app)
    resp = client.post("/api/auth/login", json={"username": "admin", "password": "secret123"})
    assert resp.status_code == 200
    return client


def test_webhook_management_requires_jwt(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("MYSIGNER_ADMIN_USER", "admin")
    monkeypatch.setenv("MYSIGNER_ADMIN_PASSWORD", "secret123")
    monkeypatch.setenv("MYSIGNER_JWT_SECRET", "a" * 64)
    client = TestClient(create_web_app(base_dir=tmp_path))

    assert client.get("/api/webhooks").status_code == 401
    assert client.post("/api/webhooks", json={"name": "Demo"}).status_code == 401


def test_webhook_crud_auth_trigger_rotate_delete(tmp_path: Path, monkeypatch) -> None:
    client = _create_authed_client(tmp_path, monkeypatch)

    # 1. Create webhook
    create_resp = client.post(
        "/api/webhooks",
        json={
            "name": "ACME Bank iOS",
            "slug": "acme-ios",
            "apple_id": "dev@example.com",
            "udids": ["00008110-AAAA11112222"],
            "install_after_sign": True,
            "auto_refresh": True,
        },
    )
    assert create_resp.status_code == 200
    created = create_resp.json()["webhook"]
    hook_id = created["id"]
    token = created["token"]
    assert created["slug"] == "acme-ios"
    assert created["url"].endswith("/api/hooks/acme-ios")
    assert token.startswith("ms_")
    assert "Authorization: Bearer" in created["curl_example"]
    assert "MYSIGNER_HOOK_TOKEN" in created["github_actions_yaml"]

    # 2. List hides raw token, hash, and ciphertext
    listed = client.get("/api/webhooks").json()["webhooks"]
    assert len(listed) == 1
    assert "token" not in listed[0]
    assert "token_hash" not in listed[0]
    assert "token_enc" not in listed[0]
    assert listed[0]["token_preview"]
    assert listed[0]["can_copy_token"] is True

    # 2b. Copy Token endpoint returns exact plaintext token (JWT protected)
    copy_res = client.get(f"/api/webhooks/{hook_id}/token")
    assert copy_res.status_code == 200
    assert copy_res.json()["token"] == token
    assert TestClient(client.app).get(f"/api/webhooks/{hook_id}/token").status_code == 401

    # 3. Unauthenticated / wrong token trigger is rejected (401)
    ipa_bytes = _make_sample_ipa_bytes()
    assert (
        client.post("/api/hooks/acme-ios", files={"ipa_file": ("App.ipa", ipa_bytes)}).status_code
        == 401
    )
    assert (
        client.post(
            "/api/hooks/acme-ios",
            headers={"Authorization": "Bearer wrong-token"},
            files={"ipa_file": ("App.ipa", ipa_bytes)},
        ).status_code
        == 401
    )

    # 4. Trigger with valid Bearer token signs & installs (mocked Apple/zsign/device)
    fake_materials = SimpleNamespace(
        p12_path=tmp_path / "cert.p12",
        p12_password="pw",
        provision_path=tmp_path / "prof.mobileprovision",
        bundle_id="com.mysigner.acme",
    )
    fake_materials.p12_path.write_bytes(b"p12")
    fake_materials.provision_path.write_bytes(b"prov")

    def _fake_sign_ipa(**kwargs):
        out = kwargs["output_ipa"]
        out.write_bytes(b"signed-ipa")
        return SimpleNamespace(
            output_ipa=out,
            ipa_info=SimpleNamespace(
                app_dir=tmp_path,
                executable="DemoApp",
                bundle_id="com.mysigner.acme",
                display_name="ACME Bank iOS",
                version="1.0.0",
                build="1",
                plugins=[],
            ),
            injected_dylibs=[],
        )

    fake_portal = MagicMock()
    fake_portal.prepare_signing_materials.return_value = fake_materials
    fake_device = SimpleNamespace(udid="00008110-AAAA11112222", name="iPhone Test")

    with (
        patch("mysigner.web_ui.ensure_valid_session", return_value=MagicMock()),
        patch("mysigner.web_ui.AppleDeveloperPortal", return_value=fake_portal),
        patch("mysigner.web_ui.find_zsign", return_value=tmp_path / "zsign"),
        patch("mysigner.web_ui.run_sign_ipa", side_effect=_fake_sign_ipa),
        patch("mysigner.web_ui.device_install_ipa", return_value=fake_device),
    ):
        # Test via anonymous client (no GUI cookie — only webhook Bearer token)
        # Use ?sync=1 to verify full signing/install response synchronously
        anon = TestClient(client.app)
        trig = anon.post(
            "/api/hooks/acme-ios?sync=1",
            headers={"Authorization": f"Bearer {token}"},
            files={"ipa_file": ("App.ipa", ipa_bytes)},
        )
        assert trig.status_code == 200, trig.text
        data = trig.json()
        assert data["ok"] is True
        assert data["bundle_id"] == "com.mysigner.acme"
        assert data["installed_devices"][0]["ok"] is True
        assert data["download_url"].endswith("/api/download/App_signed.ipa")

        # Also accept X-Webhook-Token header (sync)
        trig2 = anon.post(
            "/api/hooks/acme-ios?sync=1",
            headers={"X-Webhook-Token": token},
            files={"ipa_file": ("App2.ipa", ipa_bytes)},
        )
        assert trig2.status_code == 200

        # Default async mode returns 202 Accepted immediately (avoids Cloudflare 524)
        trig_async = anon.post(
            "/api/hooks/acme-ios",
            headers={"Authorization": f"Bearer {token}"},
            files={"ipa_file": ("AppAsync.ipa", ipa_bytes)},
        )
        assert trig_async.status_code == 202, trig_async.text
        assert trig_async.json()["status"] == "queued"
        import time
        for _ in range(20):
            cur = client.get("/api/webhooks").json()["webhooks"][0]
            if cur["last_status"].startswith("ok:"):
                break
            time.sleep(0.05)

    # Verify trigger count & last_status updated
    after = client.get("/api/webhooks").json()["webhooks"][0]
    assert after["trigger_count"] >= 3
    assert after["last_status"].startswith("ok:")
    assert after["notify_telegram"] is True

    # 4b. Toggle notify_telegram off & verify Telegram is skipped
    upd = client.put(f"/api/webhooks/{hook_id}", json={"notify_telegram": False})
    assert upd.status_code == 200
    assert upd.json()["webhook"]["notify_telegram"] is False
    client.post(
        "/api/config",
        json={"telegram_enabled": True, "telegram_bot_token": "tok", "telegram_chat_id": "123"},
    )
    with (
        patch("mysigner.web_ui.ensure_valid_session", return_value=MagicMock()),
        patch("mysigner.web_ui.AppleDeveloperPortal", return_value=fake_portal),
        patch("mysigner.web_ui.find_zsign", return_value=tmp_path / "zsign"),
        patch("mysigner.web_ui.run_sign_ipa", side_effect=_fake_sign_ipa),
        patch("mysigner.web_ui.device_install_ipa", return_value=fake_device),
        patch("mysigner.web_ui.send_telegram_message") as mock_tg,
    ):
        assert (
            client.post(
                "/api/hooks/acme-ios?sync=1",
                headers={"Authorization": f"Bearer {token}"},
                files={"ipa_file": ("App3.ipa", ipa_bytes)},
            ).status_code
            == 200
        )
        mock_tg.assert_not_called()

        # Re-enable notify_telegram -> Telegram IS sent
        client.put(f"/api/webhooks/{hook_id}", json={"notify_telegram": True})
        assert (
            client.post(
                "/api/hooks/acme-ios?sync=1",
                headers={"Authorization": f"Bearer {token}"},
                files={"ipa_file": ("App4.ipa", ipa_bytes)},
            ).status_code
            == 200
        )
        mock_tg.assert_called_once()

    # 4c. Manual Test Telegram button endpoint
    assert client.post("/api/webhooks/9999/test-telegram").status_code == 404
    client.put(f"/api/webhooks/{hook_id}", json={"notify_telegram": False})
    assert client.post(f"/api/webhooks/{hook_id}/test-telegram").status_code == 400
    client.put(f"/api/webhooks/{hook_id}", json={"notify_telegram": True})
    client.post("/api/config", json={"telegram_enabled": False})
    assert client.post(f"/api/webhooks/{hook_id}/test-telegram").status_code == 400
    client.post(
        "/api/config",
        json={"telegram_enabled": True, "telegram_bot_token": "tok", "telegram_chat_id": "123"},
    )
    with patch("mysigner.web_ui.send_telegram_message") as mock_tg_test:
        test_res = client.post(f"/api/webhooks/{hook_id}/test-telegram")
        assert test_res.status_code == 200
        assert test_res.json()["ok"] is True
        mock_tg_test.assert_called_once()

    # 5. Disable hook -> 403
    assert client.put(f"/api/webhooks/{hook_id}", json={"enabled": False}).status_code == 200
    assert (
        client.post(
            "/api/hooks/acme-ios",
            headers={"Authorization": f"Bearer {token}"},
            files={"ipa_file": ("App.ipa", ipa_bytes)},
        ).status_code
        == 403
    )
    client.put(f"/api/webhooks/{hook_id}", json={"enabled": True})

    # 6. Rotate token -> old token rejected (401)
    rot = client.post(f"/api/webhooks/{hook_id}/rotate")
    assert rot.status_code == 200
    new_token = rot.json()["webhook"]["token"]
    assert new_token != token
    assert (
        client.post(
            "/api/hooks/acme-ios",
            headers={"Authorization": f"Bearer {token}"},
            files={"ipa_file": ("App.ipa", ipa_bytes)},
        ).status_code
        == 401
    )

    # 7. Delete hook -> 404 on trigger
    assert client.delete(f"/api/webhooks/{hook_id}").status_code == 200
    assert (
        client.post(
            "/api/hooks/acme-ios",
            headers={"Authorization": f"Bearer {new_token}"},
            files={"ipa_file": ("App.ipa", ipa_bytes)},
        ).status_code
        == 404
    )
