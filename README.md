# MySigner — Ứng Dụng Ký IPA & Sideload iOS Của Riêng Bạn (CLI + Auto-Refresh Daemon)

**MySigner** là bộ công cụ dòng lệnh (CLI) + tiến trình nền tự động gia hạn (Auto-Refresh Daemon) viết bằng Python, hỗ trợ:
- Đăng nhập **Apple ID** (GSA SRP-6a + 2FA qua Remote Anisette) để tự động xin chứng chỉ phát triển 7 ngày (`.p12`) và `.mobileprovision`.
- Ký offline bằng chứng chỉ **`.p12` + `.mobileprovision`** có sẵn.
- Chỉnh sửa `Info.plist` (đổi Tên app, Bundle ID, Version, đồng bộ hoặc xóa `PlugIns/.appex`).
- **Inject `.dylib` / tweak** trực tiếp vào binary Mach-O (kể cả Fat/Universal binary) bằng **LIEF**.
- Cài đặt trực tiếp lên iPhone/iPad qua USB / Wi-Fi bằng **`pymobiledevice3`**.
- **Auto-Refresh Daemon** chạy nền (SQLite `installations.db` + cache SHA-256 + IPC HTTP `127.0.0.1:28822` + Windows Autostart).

---

## Cài đặt nhanh

```powershell
cd E:\Projects\datnt\Sideload\mysigner
.\.venv\Scripts\Activate.ps1
pip install -e .
mysigner doctor
```

> **Lưu ý về `zsign.exe`**: Để ký mã máy Mach-O (`CodeSignature` + `CodeResources` + CMS/PKCS#7), đặt file `zsign.exe` vào `%USERPROFILE%\.mysigner\bin\zsign.exe` (hoặc khai báo bằng `mysigner config --zsign-path <đường_dẫn>`).

---

## Các lệnh chính

### 1. Kiểm tra môi trường & thiết bị
```powershell
mysigner doctor
mysigner devices
mysigner inspect .\app.ipa
```

### 2. Đăng nhập Apple ID (qua Anisette)
```powershell
mysigner login -u your_apple_id@icloud.com
```

### 3. Ký IPA bằng Apple ID + Inject dylib + Cài lên iPhone qua USB
```powershell
mysigner sign .\app.ipa -u your_apple_id@icloud.com --name "My App" --dylib .\tweak.dylib --install
```

### 4. Ký IPA offline bằng `.p12` + `.mobileprovision`
```powershell
mysigner sign .\app.ipa --p12 .\cert.p12 --p12-pass 123456 --provision .\profile.mobileprovision -o .\app_signed.ipa
```

### 5. Quản lý Auto-Refresh Daemon
```powershell
# Xem danh sách app đang được theo dõi gia hạn
mysigner list

# Chạy 1 lượt kiểm tra & gia hạn ngay lập tức
mysigner daemon tick --force

# Chạy daemon chạy nền (lắng nghe IPC 127.0.0.1:28822)
mysigner daemon run

# Kiểm tra trạng thái daemon
mysigner daemon status

# Bật / tắt tự khởi động cùng Windows
mysigner daemon autostart --enable
```
