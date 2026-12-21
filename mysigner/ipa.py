"""IPA unpacking, Info.plist patching, Mach-O dylib injection (via LIEF), and repacking."""

from __future__ import annotations

import os
import plistlib
import shutil
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional


class IPAError(RuntimeError):
    """Raised on invalid IPA layout or injection failures."""


@dataclass
class IPAInfo:
    app_dir: Path
    executable_name: str
    bundle_id: str
    display_name: str
    version: str
    build_number: str
    plugins: List[Path]


def safe_extract_ipa(ipa_path: Path, dest_dir: Path) -> Path:
    """Safely extract an IPA archive (preventing Zip Slip) and return the Payload/*.app path."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest_dir.resolve()

    with zipfile.ZipFile(ipa_path, "r") as zf:
        for member in zf.infolist():
            target = (dest_dir / member.filename).resolve()
            if not str(target).startswith(str(dest_resolved)):
                raise IPAError(f"Phát hiện đường dẫn không an toàn trong IPA: {member.filename}")
        zf.extractall(dest_dir)

    payload_dir = dest_dir / "Payload"
    if not payload_dir.is_dir():
        raise IPAError("File IPA không chứa thư mục Payload/.")

    apps = [p for p in payload_dir.iterdir() if p.is_dir() and p.suffix == ".app"]
    if not apps:
        raise IPAError("Không tìm thấy thư mục *.app bên trong Payload/.")
    return apps[0]


def read_ipa_info(app_dir: Path) -> IPAInfo:
    info_plist_path = app_dir / "Info.plist"
    if not info_plist_path.is_file():
        raise IPAError(f"Thiếu Info.plist trong {app_dir}")

    with info_plist_path.open("rb") as f:
        plist = plistlib.load(f)

    plugins_dir = app_dir / "PlugIns"
    plugins: List[Path] = []
    if plugins_dir.is_dir():
        plugins = [p for p in plugins_dir.iterdir() if p.is_dir() and p.suffix == ".appex"]

    return IPAInfo(
        app_dir=app_dir,
        executable_name=plist.get("CFBundleExecutable", ""),
        bundle_id=plist.get("CFBundleIdentifier", ""),
        display_name=plist.get("CFBundleDisplayName") or plist.get("CFBundleName", app_dir.stem),
        version=str(plist.get("CFBundleShortVersionString", "1.0")),
        build_number=str(plist.get("CFBundleVersion", "1")),
        plugins=plugins,
    )


def patch_info_plist(
    app_dir: Path,
    *,
    new_bundle_id: Optional[str] = None,
    new_name: Optional[str] = None,
    new_version: Optional[str] = None,
    remove_supported_devices: bool = True,
    remove_plugins: bool = False,
) -> IPAInfo:
    """Modify Info.plist (and optionally sync PlugIns bundle IDs or strip PlugIns)."""
    info_plist_path = app_dir / "Info.plist"
    with info_plist_path.open("rb") as f:
        plist = plistlib.load(f)

    old_bundle_id = plist.get("CFBundleIdentifier", "")

    if new_bundle_id:
        plist["CFBundleIdentifier"] = new_bundle_id
    if new_name:
        plist["CFBundleDisplayName"] = new_name
        plist["CFBundleName"] = new_name
    if new_version:
        plist["CFBundleShortVersionString"] = new_version
    if remove_supported_devices and "UISupportedDevices" in plist:
        del plist["UISupportedDevices"]

    with info_plist_path.open("wb") as f:
        plistlib.dump(plist, f, fmt=plistlib.FMT_BINARY)

    plugins_dir = app_dir / "PlugIns"
    if plugins_dir.is_dir():
        if remove_plugins:
            shutil.rmtree(plugins_dir)
        elif new_bundle_id and old_bundle_id:
            # Update each .appex Info.plist so its bundle ID shares the new parent prefix
            for appex in plugins_dir.iterdir():
                ext_plist_path = appex / "Info.plist"
                if appex.is_dir() and ext_plist_path.is_file():
                    with ext_plist_path.open("rb") as f:
                        ext_plist = plistlib.load(f)
                    ext_bid = ext_plist.get("CFBundleIdentifier", "")
                    if ext_bid.startswith(old_bundle_id):
                        ext_plist["CFBundleIdentifier"] = new_bundle_id + ext_bid[len(old_bundle_id) :]
                    else:
                        ext_plist["CFBundleIdentifier"] = f"{new_bundle_id}.{appex.stem}"
                    with ext_plist_path.open("wb") as f:
                        plistlib.dump(ext_plist, f, fmt=plistlib.FMT_BINARY)

    return read_ipa_info(app_dir)


def inject_dylibs(app_dir: Path, dylib_paths: List[Path]) -> List[str]:
    """Copy .dylib files into Frameworks/ and inject LC_LOAD_DYLIB into the Mach-O executable via LIEF."""
    if not dylib_paths:
        return []

    import lief  # Imported lazily so basic CLI help stays instant

    info = read_ipa_info(app_dir)
    if not info.executable_name:
        raise IPAError("Info.plist không khai báo CFBundleExecutable.")

    exec_path = app_dir / info.executable_name
    if not exec_path.is_file():
        raise IPAError(f"Không tìm thấy binary thực thi: {exec_path}")

    frameworks_dir = app_dir / "Frameworks"
    frameworks_dir.mkdir(parents=True, exist_ok=True)

    fat = lief.MachO.parse(str(exec_path))
    if fat is None:
        raise IPAError(f"LIEF không thể parse file Mach-O: {exec_path}")

    injected_names: List[str] = []
    for dylib in dylib_paths:
        if not dylib.is_file():
            raise IPAError(f"Không tìm thấy file dylib: {dylib}")

        dest_dylib = frameworks_dir / dylib.name
        shutil.copy2(dylib, dest_dylib)
        load_path = f"@executable_path/Frameworks/{dylib.name}"

        for binary in fat:
            existing = {lib.name for lib in binary.libraries}
            if load_path not in existing:
                binary.add_library(load_path)

        injected_names.append(load_path)

    fat.write(str(exec_path))
    return injected_names


def repack_ipa(extract_root: Path, output_ipa: Path) -> Path:
    """Repack Payload/ directory back into a valid .ipa ZIP archive."""
    output_ipa.parent.mkdir(parents=True, exist_ok=True)
    payload_dir = extract_root / "Payload"
    if not payload_dir.is_dir():
        raise IPAError("Không tìm thấy thư mục Payload/ để đóng gói.")

    with zipfile.ZipFile(output_ipa, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for root, dirs, files in os.walk(payload_dir):
            root_path = Path(root)
            for fname in files:
                full_path = root_path / fname
                arcname = full_path.relative_to(extract_root).as_posix()
                zf.write(full_path, arcname)
    return output_ipa
