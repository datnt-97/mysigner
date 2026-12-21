"""IPA code-signing engine (zsign backend + mobileprovision inspection + full workflow)."""

from __future__ import annotations

import plistlib
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

from .config import AppPaths
from .ipa import IPAInfo, inject_dylibs, patch_info_plist, read_ipa_info, repack_ipa, safe_extract_ipa


class SignerError(RuntimeError):
    """Raised when IPA signing fails or required signing binary is missing."""


@dataclass
class ProvisionInfo:
    name: str
    team_id: str
    team_name: str
    app_id_name: str
    expiration_date: str
    entitlements: Dict[str, Any]
    provisioned_devices: List[str]


def parse_mobileprovision(provision_path: Path) -> ProvisionInfo:
    """Extract the embedded XML plist from a CMS/PKCS#7 .mobileprovision file."""
    raw = provision_path.read_bytes()
    start = raw.find(b"<?xml")
    end = raw.find(b"</plist>")
    if start == -1 or end == -1:
        raise SignerError(f"File .mobileprovision không hợp lệ: {provision_path}")
    plist_bytes = raw[start : end + len(b"</plist>")]
    data = plistlib.loads(plist_bytes)

    team_ids = data.get("TeamIdentifier") or []
    return ProvisionInfo(
        name=data.get("Name", ""),
        team_id=team_ids[0] if team_ids else "",
        team_name=data.get("TeamName", ""),
        app_id_name=data.get("AppIDName", ""),
        expiration_date=str(data.get("ExpirationDate", "")),
        entitlements=data.get("Entitlements", {}),
        provisioned_devices=data.get("ProvisionedDevices", []),
    )


def find_zsign(paths: AppPaths, configured_path: str = "") -> Optional[Path]:
    """Locate zsign binary from settings, ~/.mysigner/bin, or system PATH."""
    candidates: List[Path] = []
    if configured_path:
        candidates.append(Path(configured_path))
    candidates.append(paths.bin_dir / "zsign.exe")
    candidates.append(paths.bin_dir / "zsign")

    for c in candidates:
        if c.is_file():
            return c

    which = shutil.which("zsign")
    return Path(which) if which else None


@dataclass
class SignResult:
    output_ipa: Path
    ipa_info: IPAInfo
    injected_dylibs: List[str]
    provision_info: ProvisionInfo


def sign_ipa(
    *,
    input_ipa: Path,
    output_ipa: Path,
    p12_path: Path,
    p12_password: str,
    provision_path: Path,
    paths: AppPaths,
    zsign_path: Optional[Path] = None,
    new_bundle_id: Optional[str] = None,
    new_name: Optional[str] = None,
    new_version: Optional[str] = None,
    dylibs: Optional[List[Path]] = None,
    remove_plugins: bool = False,
) -> SignResult:
    """
    Full IPA signing pipeline:
      1. Unpack IPA safely
      2. Patch Info.plist (Bundle ID, App Name, Version, PlugIns)
      3. Inject .dylib files via LIEF into Mach-O executable
      4. Embed .mobileprovision and sign with zsign (handles Mach-O CodeSignature + CodeResources + CMS)
    """
    if not input_ipa.is_file():
        raise SignerError(f"Không tìm thấy file IPA: {input_ipa}")
    if not p12_path.is_file():
        raise SignerError(f"Không tìm thấy chứng chỉ .p12: {p12_path}")
    if not provision_path.is_file():
        raise SignerError(f"Không tìm thấy file .mobileprovision: {provision_path}")

    prov_info = parse_mobileprovision(provision_path)
    zsign_bin = zsign_path or find_zsign(paths)
    if zsign_bin is None:
        raise SignerError(
            "Không tìm thấy công cụ ký Mach-O `zsign`.\n"
            f"Hãy đặt `zsign.exe` vào `{paths.bin_dir}` hoặc thêm vào PATH, "
            "hoặc cấu hình bằng lệnh: mysigner config --zsign-path <đường_dẫn_zsign.exe>"
        )

    with tempfile.TemporaryDirectory(prefix="mysigner_") as tmp:
        tmp_dir = Path(tmp)
        extract_dir = tmp_dir / "extracted"
        app_dir = safe_extract_ipa(input_ipa, extract_dir)

        ipa_info = patch_info_plist(
            app_dir,
            new_bundle_id=new_bundle_id,
            new_name=new_name,
            new_version=new_version,
            remove_plugins=remove_plugins,
        )

        injected = inject_dylibs(app_dir, dylibs or [])

        # Embed mobileprovision inside .app before signing
        shutil.copy2(provision_path, app_dir / "embedded.mobileprovision")

        # Repack prepared IPA before passing to zsign
        prepared_ipa = tmp_dir / "prepared.ipa"
        repack_ipa(extract_dir, prepared_ipa)

        output_ipa.parent.mkdir(parents=True, exist_ok=True)
        cmd = [
            str(zsign_bin),
            "-k",
            str(p12_path),
            "-p",
            p12_password,
            "-m",
            str(provision_path),
            "-o",
            str(output_ipa),
            "-z",
            "6",
            str(prepared_ipa),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise SignerError(
                f"zsign thất bại (exit {proc.returncode}):\n{proc.stdout}\n{proc.stderr}".strip()
            )

        ipa_info = read_ipa_info(app_dir)

    return SignResult(
        output_ipa=output_ipa,
        ipa_info=ipa_info,
        injected_dylibs=injected,
        provision_info=prov_info,
    )
