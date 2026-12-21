"""MySigner CLI — iOS IPA Signer, Dylib Injector, USB Installer & Auto-Refresh Daemon."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import List, Optional

import requests
import typer
from rich.console import Console
from rich.table import Table

from . import __version__
from .anisette import RemoteAnisetteClient
from .apple_auth import AppleSession, authenticate_apple_id
from .apple_portal import AppleDeveloperPortal
from .config import AppPaths
from .daemon import AutoRefreshDaemon, set_windows_autostart
from .db import InstallationDB
from .device import (
    enable_wifi_sync as device_enable_wifi_sync,
    find_pairing_record,
    install_ipa as device_install_ipa,
    list_devices as device_list_devices,
    probe_remote_device,
)
from .ipa import read_ipa_info, safe_extract_ipa
from .security import hash_password, load_env_accounts
from .session_bundle import export_session_bundle, import_session_bundle
from .signer import find_zsign, parse_mobileprovision, sign_ipa as run_sign_ipa

app = typer.Typer(
    name="mysigner",
    help="Công cụ CLI ký IPA (Apple ID / .p12), inject .dylib, cài đặt USB và Auto-Refresh Daemon.",
    no_args_is_help=True,
)
daemon_app = typer.Typer(help="Quản lý tiến trình nền tự động gia hạn (Auto-Refresh Daemon).")
app.add_typer(daemon_app, name="daemon")

console = Console()


def _ctx() -> tuple[AppPaths, InstallationDB]:
    paths = AppPaths()
    paths.ensure_dirs()
    db = InstallationDB(paths.db_path, paths.cache_dir)
    return paths, db


@app.command()
def version() -> None:
    """Hiển thị phiên bản MySigner."""
    console.print(f"MySigner v{__version__}")


@app.command()
def gui(
    host: str = typer.Option("127.0.0.1", "--host", help="Địa chỉ lắng nghe"),
    port: int = typer.Option(8765, "--port", "-p", help="Cổng Web GUI"),
    no_browser: bool = typer.Option(False, "--no-browser", help="Không tự động mở trình duyệt"),
) -> None:
    """Khởi chạy giao diện Web GUI cho MySigner."""
    import os
    import threading
    import webbrowser
    import uvicorn
    from .web_ui import create_web_app

    paths, _ = _ctx()
    if not load_env_accounts(paths.base):
        console.print(
            "[bold yellow]LƯU Ý:[/bold yellow] Chưa có tài khoản trong `~/.mysigner/.env` (hoặc `./.env`). "
            "Hãy tạo file `.env` với `MYSIGNER_ADMIN_USER` và `MYSIGNER_ADMIN_PASSWORD` để đăng nhập Web GUI."
        )

    url = f"http://{host}:{port}"
    console.print(f"[green]Đang khởi chạy MySigner GUI tại:[/green] [bold]{url}[/bold]")
    if not no_browser:
        threading.Timer(1.0, lambda: webbrowser.open(url)).start()

    uvicorn.run(create_web_app(), host=host, port=port, log_level="warning")


@app.command(name="hash-password")
def hash_password_cmd(
    password: str = typer.Option(..., "--password", "-p", prompt=True, hide_input=True, confirmation_prompt=True, help="Mật khẩu cần băm để dán vào file .env"),
) -> None:
    """Tạo chuỗi băm PBKDF2-HMAC-SHA256 để dán vào MYSIGNER_ADMIN_PASSWORD trong file .env."""
    if len(password) < 6:
        console.print("[red]Mật khẩu phải có ít nhất 6 ký tự.[/red]")
        raise typer.Exit(code=1)
    console.print(hash_password(password))


@app.command()
def doctor() -> None:
    """Kiểm tra môi trường: zsign, Anisette server, pymobiledevice3 và đường dẫn cấu hình."""
    paths, _ = _ctx()
    settings = paths.load_settings()

    table = Table(title="MySigner Doctor")
    table.add_column("Thành phần", style="cyan")
    table.add_column("Trạng thái", style="bold")
    table.add_column("Chi tiết")

    zsign = find_zsign(paths, settings.zsign_path)
    table.add_row(
        "zsign",
        "[green]OK[/green]" if zsign else "[yellow]CHƯA CÓ[/yellow]",
        str(zsign) if zsign else f"Đặt zsign.exe vào {paths.bin_dir} hoặc dùng `mysigner config --zsign-path`",
    )

    # Check Anisette connectivity
    try:
        ani = RemoteAnisetteClient(settings.anisette_servers, state_path=paths.base / "adi_v3.json", timeout=15).fetch()
        table.add_row("Anisette", "[green]OK[/green]", f"Kết nối thành công: {ani.server_url} ({ani.protocol})")
    except Exception as exc:
        table.add_row("Anisette", "[red]LỖI[/red]", str(exc).splitlines()[0])

    # Check USB devices
    try:
        devs = device_list_devices()
        table.add_row("USB / usbmuxd", "[green]OK[/green]", f"Phát hiện {len(devs)} thiết bị iOS")
    except Exception as exc:
        table.add_row("USB / usbmuxd", "[yellow]CẢNH BÁO[/yellow]", str(exc))

    table.add_row("Thư mục dữ liệu", "[green]OK[/green]", str(paths.base))
    console.print(table)


@app.command()
def config(
    zsign_path: Optional[str] = typer.Option(None, "--zsign-path", help="Đường dẫn tới zsign.exe"),
    anisette_server: Optional[List[str]] = typer.Option(
        None, "--anisette", help="URL máy chủ Anisette (có thể truyền nhiều lần)"
    ),
    refresh_minutes: Optional[int] = typer.Option(None, "--refresh-minutes", help="Chu kỳ kiểm tra daemon (phút)"),
    threshold_hours: Optional[int] = typer.Option(
        None, "--threshold-hours", help="Tự gia hạn trước khi hết hạn bao nhiêu giờ (mặc định 48h)"
    ),
) -> None:
    """Xem hoặc cập nhật cấu hình MySigner."""
    paths, _ = _ctx()
    settings = paths.load_settings()
    changed = False

    if zsign_path is not None:
        settings.zsign_path = zsign_path
        changed = True
    if anisette_server:
        settings.anisette_servers = list(anisette_server)
        changed = True
    if refresh_minutes is not None:
        settings.refresh_interval_minutes = refresh_minutes
        changed = True
    if threshold_hours is not None:
        settings.refresh_threshold_hours = threshold_hours
        changed = True

    if changed:
        paths.save_settings(settings)
        console.print("[green]Đã lưu cấu hình.[/green]")

    console.print_json(data=settings.__dict__)


@app.command()
def devices() -> None:
    """Liệt kê các thiết bị iOS đang kết nối qua USB / Wi-Fi."""
    try:
        devs = device_list_devices()
    except Exception as exc:
        console.print(f"[red]Lỗi:[/red] {exc}")
        raise typer.Exit(code=1)

    if not devs:
        console.print("[yellow]Không có thiết bị iOS nào đang kết nối.[/yellow]")
        return

    table = Table(title="Thiết bị iOS đang kết nối")
    table.add_column("UDID", style="cyan")
    table.add_column("Tên thiết bị")
    table.add_column("Model")
    table.add_column("iOS")
    table.add_column("Kết nối")
    for d in devs:
        table.add_row(d.udid, d.name, d.product_type, d.ios_version, d.connection_type)
    console.print(table)


@app.command()
def inspect(
    target: Path = typer.Argument(..., exists=True, help="File .ipa hoặc .mobileprovision cần xem thông tin"),
) -> None:
    """Xem thông tin chi tiết của một file .ipa hoặc .mobileprovision."""
    if target.suffix.lower() == ".mobileprovision":
        info = parse_mobileprovision(target)
        console.print(f"[bold]Profile:[/bold] {info.name}")
        console.print(f"[bold]Team:[/bold] {info.team_name} ({info.team_id})")
        console.print(f"[bold]App ID:[/bold] {info.app_id_name}")
        console.print(f"[bold]Hết hạn:[/bold] {info.expiration_date}")
        console.print(f"[bold]Thiết bị ({len(info.provisioned_devices)}):[/bold] {info.provisioned_devices[:5]}")
        return

    with tempfile.TemporaryDirectory(prefix="mysigner_inspect_") as tmp:
        app_dir = safe_extract_ipa(target, Path(tmp))
        info = read_ipa_info(app_dir)
        console.print(f"[bold]Tên ứng dụng:[/bold] {info.display_name}")
        console.print(f"[bold]Bundle ID:[/bold] {info.bundle_id}")
        console.print(f"[bold]Phiên bản:[/bold] {info.version} ({info.build_number})")
        console.print(f"[bold]Executable:[/bold] {info.executable_name}")
        console.print(f"[bold]PlugIns ({len(info.plugins)}):[/bold] {[p.name for p in info.plugins]}")


@app.command()
def login(
    apple_id: str = typer.Option(..., "--apple-id", "-u", prompt=True, help="Email Apple ID"),
    password: str = typer.Option(..., "--password", "-p", prompt=True, hide_input=True, help="Mật khẩu Apple ID"),
) -> None:
    """Đăng nhập Apple ID qua GSA + Anisette và lưu phiên để ký & tự gia hạn."""
    paths, _ = _ctx()
    settings = paths.load_settings()
    anisette = RemoteAnisetteClient(settings.anisette_servers)

    def _ask_2fa() -> str:
        return typer.prompt("Nhập mã xác thực 2FA (6 chữ số) từ thiết bị Apple")

    try:
        with console.status("Đang xác thực Apple ID qua GSA + Anisette..."):
            session = authenticate_apple_id(apple_id, password, anisette, code_callback=_ask_2fa)
        session_file = paths.sessions_dir / f"{apple_id}.json"
        session.save(session_file)
        console.print(f"[green]Đăng nhập thành công![/green] Phiên đã lưu tại: {session_file}")
    except Exception as exc:
        console.print(f"[red]Đăng nhập thất bại:[/red] {exc}")
        raise typer.Exit(code=1)


@app.command(name="export-session")
def export_session(
    apple_id: str = typer.Argument(..., help="Email Apple ID đã đăng nhập cần xuất"),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Đường dẫn file .json xuất ra"),
    password: str = typer.Option("", "--password", "-p", help="Mật khẩu mã hóa file session bằng AES-256-GCM"),
    include_certs: bool = typer.Option(True, "--certs/--no-certs", help="Đóng gói kèm chứng chỉ .p12/.mobileprovision"),
) -> None:
    """Xuất phiên đăng nhập Apple ID (+ ADI v3 + certs + Pairing Record) để mang sang máy khác / Linux."""
    import json

    paths, _ = _ctx()
    try:
        bundle = export_session_bundle(paths, apple_id, include_adi=True, include_certs=include_certs, password=password)
        out_path = output or Path(f"{apple_id}.mysigner-session.json")
        out_path.write_text(json.dumps(bundle, indent=2, ensure_ascii=False), encoding="utf-8")
        enc_label = "ĐÃ MÃ HÓA AES-256-GCM" if password else "CHƯA MÃ HÓA"
        console.print(f"[green]Đã xuất session ({enc_label}):[/green] [bold]{out_path}[/bold]")
        if not password:
            console.print("[yellow]Khuyên dùng `--password` để mã hóa file trước khi truyền qua mạng![/yellow]")
    except Exception as exc:
        console.print(f"[red]Lỗi xuất session:[/red] {exc}")
        raise typer.Exit(code=1)


@app.command(name="import-session")
def import_session(
    bundle_file: Path = typer.Argument(..., exists=True, help="File .json session đã xuất trước đó"),
    password: str = typer.Option("", "--password", "-p", help="Mật khẩu giải mã (nếu file đã mã hóa AES-256-GCM)"),
) -> None:
    """Nhập phiên đăng nhập Apple ID từ file session đã xuất (không cần đăng nhập lại)."""
    import json

    paths, _ = _ctx()
    try:
        raw = json.loads(bundle_file.read_text(encoding="utf-8"))
        res = import_session_bundle(paths, raw, password=password)
        console.print(f"[green]Đã nhập session thành công cho:[/green] [bold]{res['apple_id']}[/bold]")
        console.print(
            f"  ADI v3: {res['restored_adi']} | Certs: {len(res['restored_certs'])} | Pairings: {len(res['restored_pairings'])}"
        )
    except Exception as exc:
        console.print(f"[red]Lỗi nhập session:[/red] {exc}")
        raise typer.Exit(code=1)


@app.command()
def sign(
    ipa: Path = typer.Argument(..., exists=True, help="Đường dẫn file .ipa gốc"),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Đường dẫn xuất file .ipa đã ký"),
    apple_id: Optional[str] = typer.Option(None, "--apple-id", "-u", help="Apple ID đã đăng nhập để tự xin cert 7 ngày"),
    udid: Optional[List[str]] = typer.Option(None, "--udid", help="UDID thiết bị iOS (truyền nhiều lần để ký cho nhiều máy)"),
    p12: Optional[Path] = typer.Option(None, "--p12", help="Đường dẫn chứng chỉ .p12 (nếu ký offline)"),
    p12_password: str = typer.Option("", "--p12-pass", help="Mật khẩu file .p12"),
    provision: Optional[Path] = typer.Option(None, "--provision", "-m", help="Đường dẫn .mobileprovision (nếu ký offline)"),
    bundle_id: Optional[str] = typer.Option(None, "--bundle-id", "-b", help="Đổi Bundle ID"),
    app_name: Optional[str] = typer.Option(None, "--name", "-n", help="Đổi tên hiển thị ứng dụng"),
    app_version: Optional[str] = typer.Option(None, "--version", help="Đổi CFBundleShortVersionString"),
    dylib: Optional[List[Path]] = typer.Option(None, "--dylib", "-d", help="File .dylib cần inject (có thể truyền nhiều lần)"),
    remove_plugins: bool = typer.Option(False, "--remove-plugins", help="Xóa thư mục PlugIns/.appex (giảm giới hạn App ID)"),
    install: bool = typer.Option(False, "--install", "-i", help="Cài đặt ngay lên thiết bị iOS qua USB sau khi ký"),
    auto_refresh: bool = typer.Option(True, "--auto-refresh/--no-auto-refresh", help="Lưu vào DB để Daemon tự gia hạn"),
) -> None:
    """Ký file .ipa (bằng Apple ID hoặc .p12), tùy chọn inject .dylib và cài lên iPhone/iPad."""
    paths, db = _ctx()
    settings = paths.load_settings()

    out_path = output or ipa.with_name(f"{ipa.stem}_signed.ipa")
    effective_p12 = p12
    effective_pass = p12_password
    effective_prov = provision
    effective_bundle = bundle_id
    target_udids: List[str] = [u.strip() for u in (udid or []) if u.strip()]

    try:
        # Read original IPA metadata first
        with tempfile.TemporaryDirectory(prefix="mysigner_meta_") as tmp:
            orig_info = read_ipa_info(safe_extract_ipa(ipa, Path(tmp)))

        if apple_id:
            session_file = paths.sessions_dir / f"{apple_id}.json"
            session = AppleSession.load(session_file)
            if session is None:
                console.print(f"[red]Chưa có phiên đăng nhập cho {apple_id}. Hãy chạy `mysigner login -u {apple_id}` trước.[/red]")
                raise typer.Exit(code=1)

            if not target_udids:
                devs = device_list_devices()
                if not devs:
                    console.print("[red]Hãy cắm thiết bị iOS hoặc truyền --udid.[/red]")
                    raise typer.Exit(code=1)
                target_udids = [d.udid for d in devs]

            anisette = RemoteAnisetteClient(settings.anisette_servers)
            portal = AppleDeveloperPortal(session, anisette)
            with console.status(f"Đang xin chứng chỉ & provisioning profile cho {len(target_udids)} thiết bị..."):
                materials = portal.prepare_signing_materials(
                    udids=target_udids,
                    bundle_id=bundle_id or orig_info.bundle_id,
                    app_name=app_name or orig_info.display_name,
                    certs_dir=paths.certs_dir,
                )
            effective_p12 = materials.p12_path
            effective_pass = materials.p12_password
            effective_prov = materials.provision_path
            effective_bundle = materials.bundle_id
        else:
            if not effective_p12 or not effective_prov:
                console.print("[red]Cần truyền `--apple-id` HOẶC cặp `--p12` + `--provision`.[/red]")
                raise typer.Exit(code=1)

        zsign_bin = find_zsign(paths, settings.zsign_path)
        with console.status("Đang chỉnh sửa IPA, inject dylib và ký số..."):
            result = run_sign_ipa(
                input_ipa=ipa,
                output_ipa=out_path,
                p12_path=effective_p12,
                p12_password=effective_pass,
                provision_path=effective_prov,
                paths=paths,
                zsign_path=zsign_bin,
                new_bundle_id=effective_bundle,
                new_name=app_name,
                new_version=app_version,
                dylibs=list(dylib or []),
                remove_plugins=remove_plugins,
            )

        console.print(f"[green]Ký thành công![/green] File xuất: [bold]{result.output_ipa}[/bold]")
        console.print(f"  App: {result.ipa_info.display_name} ({result.ipa_info.bundle_id})")
        if result.injected_dylibs:
            console.print(f"  Đã inject dylib: {result.injected_dylibs}")

        if install:
            install_targets = target_udids or [None]  # type: ignore[list-item]
            for tid in install_targets:
                rhost = db.get_remote_host(tid) if tid else ""
                with console.status(f"Đang cài đặt IPA lên thiết bị {tid or 'USB'}..."):
                    try:
                        dev = device_install_ipa(result.output_ipa, udid=tid, remote_host=None, pairings_dir=paths.pairings_dir)
                    except Exception:
                        if not rhost:
                            raise
                        dev = device_install_ipa(result.output_ipa, udid=tid, remote_host=rhost, pairings_dir=paths.pairings_dir)
                if dev.udid not in target_udids:
                    target_udids.append(dev.udid)
                console.print(f"[green]Đã cài đặt thành công lên {dev.name or dev.udid}![/green]")

        if auto_refresh and target_udids:
            for tid in target_udids:
                db.upsert_installation(
                    udid=tid,
                    bundle_id=result.ipa_info.bundle_id,
                    app_name=result.ipa_info.display_name,
                    ipa_path=ipa,
                    dylibs=list(dylib or []),
                    apple_id=apple_id or "",
                    p12_path=str(effective_p12),
                    provision_path=str(effective_prov),
                    valid_days=7,
                    auto_refresh=True,
                )
            console.print(f"[cyan]Đã lưu {len(target_udids)} thiết bị vào installations.db để Daemon tự động gia hạn.[/cyan]")

    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[red]Lỗi:[/red] {exc}")
        raise typer.Exit(code=1)


@app.command(name="enable-wifi")
def enable_wifi(
    udid: Optional[str] = typer.Option(None, "--udid", help="UDID thiết bị iOS đang cắm USB"),
) -> None:
    """Bật Wi-Fi Sync (cổng 62078) cho iPhone/iPad đang cắm USB."""
    try:
        dev = device_enable_wifi_sync(udid=udid)
        console.print(f"[green]Đã bật Wi-Fi Sync thành công cho {dev.name or dev.udid}![/green]")
    except Exception as exc:
        console.print(f"[red]Lỗi:[/red] {exc}")
        raise typer.Exit(code=1)


@app.command(name="pair-for-server")
def pair_for_server(
    server: str = typer.Option(..., "--server", "-s", help="URL Server Linux (vd: http://100.72.159.51:8765)"),
    iphone_ip: str = typer.Option(..., "--ip", help="IP Tailscale/WireGuard của iPhone (vd: 100.126.80.10)"),
    username: str = typer.Option("admin", "--user", "-u", prompt=True, help="Tài khoản đăng nhập MySigner GUI"),
    password: str = typer.Option(..., "--password", "-p", prompt=True, hide_input=True, help="Mật khẩu MySigner GUI"),
) -> None:
    """1-click khi cắm cáp USB lần đầu: tự lấy UDID, bật Wi-Fi Sync, tải Pairing Record lên Server Linux."""
    paths, _ = _ctx()
    try:
        devs = device_list_devices()
        if not devs:
            console.print("[red]Không thấy iPhone/iPad nào đang cắm USB. Hãy cắm cáp và bấm Tin cậy trên máy.[/red]")
            raise typer.Exit(code=1)
        dev = devs[0]
        console.print(f"[cyan]Phát hiện thiết bị:[/cyan] {dev.name or dev.product_type} | UDID: [bold]{dev.udid}[/bold]")

        device_enable_wifi_sync(udid=dev.udid)
        console.print("[green]1/3 Đã bật Wi-Fi Sync (cổng 62078).[/green]")

        pairing_path = find_pairing_record(dev.udid, paths.pairings_dir)
        if pairing_path is None:
            console.print(f"[red]Không tìm thấy file Pairing Record cho {dev.udid}. Hãy mở iTunes/Trust máy trước.[/red]")
            raise typer.Exit(code=1)

        base_url = server.rstrip("/")
        login_res = requests.post(
            f"{base_url}/api/auth/login",
            json={"username": username, "password": password},
            timeout=15,
        )
        if not login_res.ok:
            console.print(f"[red]Đăng nhập Server thất bại:[/red] {login_res.text}")
            raise typer.Exit(code=1)
        jwt_tok = login_res.json()["access_token"]
        console.print("[green]2/3 Đã xác thực JWT với Server Linux.[/green]")

        with pairing_path.open("rb") as pf:
            up_res = requests.post(
                f"{base_url}/api/devices/upload-pairing",
                headers={"Authorization": f"Bearer {jwt_tok}"},
                files={"pairing_file": (f"{dev.udid}.plist", pf, "application/octet-stream")},
                data={"remote_host": iphone_ip.strip(), "name": dev.name or ""},
                timeout=30,
            )
        if not up_res.ok:
            console.print(f"[red]Upload Pairing Record thất bại:[/red] {up_res.text}")
            raise typer.Exit(code=1)
        console.print(f"[green]3/3 Hoàn tất:[/green] {up_res.json().get('message')}")
    except typer.Exit:
        raise
    except Exception as exc:
        console.print(f"[red]Lỗi:[/red] {exc}")
        raise typer.Exit(code=1)


@app.command(name="set-remote")
def set_remote(
    udid: str = typer.Argument(..., help="UDID thiết bị iOS"),
    remote_host: str = typer.Argument(..., help="IP Tailscale / WireGuard của iPhone (vd: 100.64.0.5)"),
) -> None:
    """Lưu IP Tailscale/WireGuard cho thiết bị để Daemon trên server Linux tự động Auto-Refresh."""
    paths, db = _ctx()
    db.upsert_device(udid=udid, remote_host=remote_host)
    console.print(f"[green]Đã lưu IP từ xa {remote_host} cho thiết bị {udid}.[/green]")
    try:
        dev = probe_remote_device(remote_host, udid, pairings_dir=paths.pairings_dir)
        db.upsert_device(dev.udid, dev.name, dev.ios_version, remote_host=remote_host)
        console.print(f"[green]Kết nối thành công tới {dev.name or udid} qua {remote_host}:62078![/green]")
    except Exception as exc:
        console.print(f"[yellow]Đã lưu IP, hiện chưa ping được thiết bị ({exc}).[/yellow]")


@app.command()
def install(
    ipa: Path = typer.Argument(..., exists=True, help="File .ipa đã ký cần cài lên thiết bị"),
    udid: Optional[str] = typer.Option(None, "--udid", help="UDID thiết bị iOS mục tiêu"),
    remote_host: Optional[str] = typer.Option(None, "--host", help="IP Tailscale/WireGuard nếu cài từ xa"),
) -> None:
    """Cài đặt trực tiếp một file .ipa đã ký lên iPhone/iPad (USB hoặc IP Tailscale/WireGuard)."""
    paths, db = _ctx()
    rhost = remote_host or (db.get_remote_host(udid) if udid else "") or None
    try:
        with console.status("Đang đẩy và cài đặt IPA lên thiết bị..."):
            dev = device_install_ipa(ipa, udid=udid, remote_host=rhost, pairings_dir=paths.pairings_dir)
        console.print(f"[green]Cài đặt thành công lên {dev.name or dev.udid} ({dev.connection_type})![/green]")
    except Exception as exc:
        console.print(f"[red]Cài đặt thất bại:[/red] {exc}")
        raise typer.Exit(code=1)


@app.command(name="list")
def list_apps() -> None:
    """Liệt kê các ứng dụng đã lưu trong DB cho Auto-Refresh."""
    _, db = _ctx()
    recs = db.list_installations()
    if not recs:
        console.print("[yellow]Chưa có ứng dụng nào trong danh sách Auto-Refresh.[/yellow]")
        return

    table = Table(title="Ứng dụng được theo dõi (installations.db)")
    table.add_column("ID", style="cyan")
    table.add_column("App")
    table.add_column("Bundle ID")
    table.add_column("UDID")
    table.add_column("Hết hạn (UTC)")
    table.add_column("Trạng thái")
    for r in recs:
        table.add_row(str(r.id), r.app_name, r.bundle_id, r.udid[:12] + "...", r.expires_at[:19], r.last_status)
    console.print(table)


@daemon_app.command("run")
def daemon_run() -> None:
    """Chạy tiến trình nền Auto-Refresh Daemon (lắng nghe IPC HTTP + kiểm tra định kỳ)."""
    paths, _ = _ctx()
    settings = paths.load_settings()
    daemon = AutoRefreshDaemon(paths, settings)
    daemon.run_forever()


@daemon_app.command("tick")
def daemon_tick(
    force: bool = typer.Option(False, "--force", "-f", help="Ép gia hạn lại tất cả app trên thiết bị đang kết nối"),
) -> None:
    """Chạy ngay 1 chu kỳ kiểm tra & gia hạn (không cần chạy vòng lặp)."""
    paths, _ = _ctx()
    settings = paths.load_settings()
    daemon = AutoRefreshDaemon(paths, settings)
    res = daemon.tick(force=force)
    console.print_json(data=res)


@daemon_app.command("status")
def daemon_status() -> None:
    """Kiểm tra trạng thái của tiến trình Daemon qua IPC cục bộ."""
    paths, _ = _ctx()
    settings = paths.load_settings()
    try:
        resp = requests.get(f"http://127.0.0.1:{settings.daemon_port}/status", timeout=3)
        resp.raise_for_status()
        console.print_json(data=resp.json())
    except Exception:
        console.print(f"[yellow]Daemon hiện không chạy (không kết nối được 127.0.0.1:{settings.daemon_port}).[/yellow]")


@daemon_app.command("autostart")
def daemon_autostart(
    enable: bool = typer.Option(True, "--enable/--disable", help="Bật hoặc tắt tự khởi động cùng Windows"),
) -> None:
    """Đăng ký hoặc hủy đăng ký MySigner Daemon khởi động cùng Windows."""
    try:
        msg = set_windows_autostart(enable)
        console.print(f"[green]{msg}[/green]")
    except Exception as exc:
        console.print(f"[red]Lỗi:[/red] {exc}")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
