"""Portable Apple ID session bundle export/import (session + private ADI v3 + certs + Lockdown pairings)."""

from __future__ import annotations

import base64
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from .apple_auth import AppleSession
from .config import AppPaths
from .db import InstallationDB
from .security import chmod_private_file, decrypt_json_payload, encrypt_json_payload, is_encrypted_envelope


BUNDLE_VERSION = 2


def _collect_pairing_records(paths: AppPaths) -> Dict[str, str]:
    pairings: Dict[str, str] = {}
    search_dirs: List[Path] = [paths.pairings_dir]
    if sys.platform == "win32":
        search_dirs.append(Path(r"C:\ProgramData\Apple\Lockdown"))
    else:
        search_dirs.append(Path("/var/lib/lockdown"))

    for d in search_dirs:
        if not d.is_dir():
            continue
        for f in d.glob("*.plist"):
            if f.name.lower() == "systemconfiguration.plist":
                continue
            if f.name not in pairings:
                try:
                    pairings[f.name] = base64.b64encode(f.read_bytes()).decode("ascii")
                except OSError:
                    continue
    return pairings


def export_session_bundle(
    paths: AppPaths,
    apple_id: str,
    include_adi: bool = True,
    include_certs: bool = True,
    include_pairings: bool = True,
    password: str = "",
) -> Dict[str, Any]:
    """Export an authenticated Apple ID session (+ private ADI v3, certs, Lockdown pairings & remote hosts)."""
    session_file = paths.sessions_dir / f"{apple_id}.json"
    session = AppleSession.load(session_file)
    if session is None:
        raise FileNotFoundError(f"Không tìm thấy phiên đăng nhập cho Apple ID: {apple_id}")

    bundle: Dict[str, Any] = {
        "bundle_version": BUNDLE_VERSION,
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "apple_id": session.apple_id,
        "session": {
            "apple_id": session.apple_id,
            "adsid": session.adsid,
            "xcode_token": session.xcode_token,
            "token_expiry": session.token_expiry,
            "idms_token": session.idms_token,
            "sk_b64": session.sk_b64,
            "c_val": session.c_val,
        },
        "adi_v3": None,
        "certs": {},
        "pairings": {},
        "devices": [],
    }

    adi_file = paths.base / "adi_v3.json"
    if include_adi and adi_file.is_file():
        bundle["adi_v3"] = json.loads(adi_file.read_text(encoding="utf-8"))

    if include_certs and paths.certs_dir.is_dir():
        certs_map: Dict[str, str] = {}
        for f in paths.certs_dir.iterdir():
            if f.is_file() and f.suffix.lower() in (".p12", ".key", ".mobileprovision"):
                certs_map[f.name] = base64.b64encode(f.read_bytes()).decode("ascii")
        bundle["certs"] = certs_map

    if include_pairings:
        bundle["pairings"] = _collect_pairing_records(paths)

    if paths.db_path.is_file():
        db = InstallationDB(paths.db_path, paths.cache_dir)
        bundle["devices"] = db.list_saved_devices()

    if password:
        return encrypt_json_payload(bundle, password)
    return bundle


def import_session_bundle(paths: AppPaths, bundle: Dict[str, Any], password: str = "") -> Dict[str, Any]:
    """Import a previously exported session bundle (encrypted or plaintext) into ~/.mysigner."""
    paths.ensure_dirs()
    if is_encrypted_envelope(bundle):
        bundle = decrypt_json_payload(bundle, password)

    sess_data = bundle.get("session")
    if not isinstance(sess_data, dict) or not sess_data.get("apple_id") or not sess_data.get("xcode_token"):
        raise ValueError("File session không hợp lệ (thiếu thông tin apple_id hoặc xcode_token).")

    session = AppleSession(
        apple_id=str(sess_data["apple_id"]).strip(),
        adsid=str(sess_data.get("adsid", "")),
        xcode_token=str(sess_data["xcode_token"]),
        token_expiry=int(sess_data.get("token_expiry", 0)),
        idms_token=str(sess_data.get("idms_token", "")),
        sk_b64=str(sess_data.get("sk_b64", "")),
        c_val=str(sess_data.get("c_val", "")),
    )
    session_file = paths.sessions_dir / f"{session.apple_id}.json"
    session.save(session_file)
    chmod_private_file(session_file)

    restored_adi = False
    if isinstance(bundle.get("adi_v3"), dict):
        adi_file = paths.base / "adi_v3.json"
        adi_file.write_text(json.dumps(bundle["adi_v3"], indent=2), encoding="utf-8")
        chmod_private_file(adi_file)
        restored_adi = True

    restored_certs: List[str] = []
    certs_map = bundle.get("certs")
    if isinstance(certs_map, dict):
        for fname, b64_content in certs_map.items():
            safe_name = Path(fname).name
            if Path(safe_name).suffix.lower() not in (".p12", ".key", ".mobileprovision"):
                continue
            dest = paths.certs_dir / safe_name
            dest.write_bytes(base64.b64decode(b64_content))
            chmod_private_file(dest)
            restored_certs.append(safe_name)

    restored_pairings: List[str] = []
    pairings_map = bundle.get("pairings")
    if isinstance(pairings_map, dict):
        for fname, b64_content in pairings_map.items():
            safe_name = Path(fname).name
            if Path(safe_name).suffix.lower() != ".plist":
                continue
            dest = paths.pairings_dir / safe_name
            dest.write_bytes(base64.b64decode(b64_content))
            chmod_private_file(dest)
            restored_pairings.append(safe_name)

    devices_list = bundle.get("devices")
    if isinstance(devices_list, list) and devices_list:
        db = InstallationDB(paths.db_path, paths.cache_dir)
        for d in devices_list:
            if isinstance(d, dict) and d.get("udid"):
                db.upsert_device(
                    udid=str(d["udid"]),
                    name=str(d.get("name", "")),
                    ios_version=str(d.get("ios_version", "")),
                    remote_host=str(d.get("remote_host", "")),
                )

    return {
        "ok": True,
        "apple_id": session.apple_id,
        "restored_adi": restored_adi,
        "restored_certs": restored_certs,
        "restored_pairings": restored_pairings,
    }
