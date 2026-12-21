"""USB, Wi-Fi, and Remote TCP (Tailscale/WireGuard) iOS device management via pymobiledevice3."""

from __future__ import annotations

import asyncio
import concurrent.futures
import inspect
import plistlib
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Coroutine, Dict, List, Optional, TypeVar

T = TypeVar("T")


def _run_coro(coro: Coroutine[Any, Any, T]) -> T:
    """Run an async coroutine safely whether or not an event loop is already running."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


class DeviceError(RuntimeError):
    """Raised when iOS device communication or installation fails."""


@dataclass
class ConnectedDevice:
    udid: str
    name: str
    product_type: str
    ios_version: str
    connection_type: str
    remote_host: str = ""


async def _maybe_await(value: Any) -> Any:
    if inspect.isawaitable(value):
        return await value
    return value


def find_pairing_record(udid: str, pairings_dir: Optional[Path] = None) -> Optional[Path]:
    """Locate an iOS Lockdown pairing record (.plist) in ~/.mysigner/pairings or OS Lockdown dirs."""
    candidates: List[Path] = []
    if pairings_dir:
        candidates.append(pairings_dir / f"{udid}.plist")
    candidates.append(Path.home() / ".mysigner" / "pairings" / f"{udid}.plist")
    if sys.platform == "win32":
        candidates.append(Path(r"C:\ProgramData\Apple\Lockdown") / f"{udid}.plist")
    else:
        candidates.append(Path("/var/lib/lockdown") / f"{udid}.plist")

    for p in candidates:
        if p.is_file():
            return p
    return None


def load_pairing_record_dict(udid: str, pairings_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    path = find_pairing_record(udid, pairings_dir=pairings_dir)
    if path is None:
        return None
    return plistlib.loads(path.read_bytes())


async def _list_devices_async() -> List[ConnectedDevice]:
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.usbmux import list_devices as usbmux_list

    mux_devices = await _maybe_await(usbmux_list())
    devices: List[ConnectedDevice] = []

    for mux in mux_devices:
        udid = mux.serial
        conn_type = getattr(mux, "connection_type", "USB")
        name = ""
        product_type = ""
        ios_version = ""
        try:
            lockdown = await _maybe_await(create_using_usbmux(serial=udid))
            name = getattr(lockdown, "display_name", "") or ""
            product_type = getattr(lockdown, "product_type", "") or ""
            ios_version = getattr(lockdown, "product_version", "") or ""
        except Exception:
            pass
        devices.append(
            ConnectedDevice(
                udid=udid,
                name=name,
                product_type=product_type,
                ios_version=ios_version,
                connection_type=str(conn_type),
            )
        )
    return devices


def list_devices() -> List[ConnectedDevice]:
    """Return all iOS/iPadOS devices currently visible through usbmuxd (USB or local Wi-Fi)."""
    try:
        import pymobiledevice3  # noqa: F401
    except ImportError as exc:
        raise DeviceError(
            "Thiếu thư viện `pymobiledevice3`. Cài đặt bằng: pip install pymobiledevice3"
        ) from exc

    try:
        return _run_coro(_list_devices_async())
    except Exception as exc:
        raise DeviceError(
            f"Không thể kết nối usbmuxd (hãy đảm bảo đã cài iTunes / Apple Mobile Device Support): {exc}"
        ) from exc


async def _enable_wifi_sync_async(udid: str) -> None:
    from pymobiledevice3.lockdown import create_using_usbmux

    lockdown = await _maybe_await(create_using_usbmux(serial=udid))
    if hasattr(lockdown, "enable_wifi_connections"):
        lockdown.enable_wifi_connections = True
    else:
        await _maybe_await(lockdown.set_value(True, domain="com.apple.mobile.wireless_lockdown", key="EnableWifiConnections"))


def enable_wifi_sync(udid: Optional[str] = None) -> ConnectedDevice:
    """Enable Wi-Fi Sync (lockdownd TCP port 62078) on a USB-connected iPhone/iPad."""
    devices = list_devices()
    if not devices:
        raise DeviceError("Hãy cắm iPhone/iPad bằng cáp USB để bật Wi-Fi Sync.")
    target = next((d for d in devices if udid and d.udid.lower() == udid.lower()), devices[0])
    try:
        _run_coro(_enable_wifi_sync_async(target.udid))
    except Exception as exc:
        raise DeviceError(f"Không thể bật Wi-Fi Sync cho {target.udid}: {exc}") from exc
    return target


async def _probe_remote_async(hostname: str, udid: str, pair_record: Dict[str, Any], port: int = 62078) -> ConnectedDevice:
    from pymobiledevice3.lockdown import create_using_tcp

    lockdown = await _maybe_await(
        create_using_tcp(hostname=hostname, identifier=udid, pair_record=pair_record, port=port, autopair=False)
    )
    return ConnectedDevice(
        udid=udid,
        name=getattr(lockdown, "display_name", "") or "",
        product_type=getattr(lockdown, "product_type", "") or "",
        ios_version=getattr(lockdown, "product_version", "") or "",
        connection_type=f"Remote TCP ({hostname})",
        remote_host=hostname,
    )


def probe_remote_device(
    hostname: str, udid: str, pairings_dir: Optional[Path] = None, port: int = 62078
) -> ConnectedDevice:
    """Connect to a remote iPhone over Tailscale/WireGuard IP using its Pairing Record."""
    pair_record = load_pairing_record_dict(udid, pairings_dir=pairings_dir)
    if pair_record is None:
        raise DeviceError(
            f"Không tìm thấy Pairing Record `{udid}.plist` trong ~/.mysigner/pairings/ hoặc thư mục Lockdown."
        )
    try:
        return _run_coro(_probe_remote_async(hostname, udid, pair_record, port=port))
    except Exception as exc:
        raise DeviceError(f"Không kết nối được tới {hostname}:{port} ({udid}): {exc}") from exc


async def _install_ipa_usb_async(
    ipa_path: Path,
    target_udid: str,
    progress_callback: Optional[Callable[[int], None]] = None,
) -> None:
    from pymobiledevice3.lockdown import create_using_usbmux
    from pymobiledevice3.services.installation_proxy import InstallationProxyService

    lockdown = await _maybe_await(create_using_usbmux(serial=target_udid))
    installer = InstallationProxyService(lockdown=lockdown)
    await _maybe_await(installer.install_from_local(str(ipa_path), handler=progress_callback))


async def _install_ipa_tcp_async(
    ipa_path: Path,
    hostname: str,
    target_udid: str,
    pair_record: Dict[str, Any],
    port: int = 62078,
    progress_callback: Optional[Callable[[int], None]] = None,
) -> ConnectedDevice:
    from pymobiledevice3.lockdown import create_using_tcp
    from pymobiledevice3.services.installation_proxy import InstallationProxyService

    lockdown = await _maybe_await(
        create_using_tcp(hostname=hostname, identifier=target_udid, pair_record=pair_record, port=port, autopair=False)
    )
    installer = InstallationProxyService(lockdown=lockdown)
    await _maybe_await(installer.install_from_local(str(ipa_path), handler=progress_callback))
    return ConnectedDevice(
        udid=target_udid,
        name=getattr(lockdown, "display_name", "") or "",
        product_type=getattr(lockdown, "product_type", "") or "",
        ios_version=getattr(lockdown, "product_version", "") or "",
        connection_type=f"Remote TCP ({hostname})",
        remote_host=hostname,
    )


def install_ipa(
    ipa_path: Path,
    udid: Optional[str] = None,
    remote_host: Optional[str] = None,
    pairings_dir: Optional[Path] = None,
    progress_callback: Optional[Callable[[int], None]] = None,
) -> ConnectedDevice:
    """Install a signed .ipa onto a connected iOS device (USB/local Wi-Fi OR Remote Tailscale/WireGuard IP)."""
    if not ipa_path.is_file():
        raise DeviceError(f"Không tìm thấy file IPA để cài đặt: {ipa_path}")

    if remote_host:
        if not udid:
            raise DeviceError("Cài đặt từ xa qua IP (Tailscale/WireGuard) cần truyền kèm UDID thiết bị.")
        pair_record = load_pairing_record_dict(udid, pairings_dir=pairings_dir)
        if pair_record is None:
            raise DeviceError(
                f"Thiếu Pairing Record `{udid}.plist`. Hãy xuất session từ Windows và import lên Linux trước."
            )
        try:
            return _run_coro(
                _install_ipa_tcp_async(ipa_path, remote_host, udid, pair_record, progress_callback=progress_callback)
            )
        except Exception as exc:
            raise DeviceError(f"Cài đặt từ xa tới {remote_host} ({udid}) thất bại: {exc}") from exc

    devices = list_devices()
    if not devices:
        raise DeviceError("Không tìm thấy thiết bị iOS nào đang kết nối.")

    target: Optional[ConnectedDevice] = None
    if udid:
        for d in devices:
            if d.udid.lower() == udid.lower():
                target = d
                break
        if target is None:
            raise DeviceError(f"Không tìm thấy thiết bị với UDID: {udid}")
    else:
        target = devices[0]

    try:
        _run_coro(_install_ipa_usb_async(ipa_path, target.udid, progress_callback))
    except Exception as exc:
        raise DeviceError(f"Cài đặt IPA lên thiết bị {target.udid} thất bại: {exc}") from exc

    return target
