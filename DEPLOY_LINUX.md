# Hướng Dẫn Deploy MySigner Lên Server Linux (Bảo Mật + Remote Auto-Refresh 24/7)

Hướng dẫn này giúp bạn triển khai **MySigner** (Web GUI + Auto-Refresh Daemon) lên một Server Linux từ xa (VPS Ubuntu/Debian/Raspberry Pi), kết nối an toàn với iPhone qua **Tailscale** để tự động gia hạn ứng dụng 7 ngày hoàn toàn không cần đụng tay.

---

## Bước 1: Chuẩn bị trên máy Windows (làm 1 lần duy nhất)

1. **Cắm iPhone vào máy Windows bằng cáp USB** và bật Wi-Fi Sync (cổng `62078`):
   ```powershell
   cd E:\Projects\datnt\Sideload\mysigner
   .\.venv\Scripts\mysigner.exe devices
   .\.venv\Scripts\mysigner.exe enable-wifi
   ```
   *(Ghi lại **UDID** của iPhone từ lệnh `devices`, ví dụ `00008120-001450882160201E`.)*

2. **Xuất gói Session đã mã hóa AES-256-GCM** (gồm Apple ID token + ADI v3 riêng + `.p12`/`.mobileprovision` + Pairing Record của iPhone):
   ```powershell
   .\.venv\Scripts\mysigner.exe export-session your_email@gmail.com -o session.json -p "MatKhauMaHoaManh123!"
   ```

3. **Chuyển mã nguồn `mysigner` và file `session.json` lên Server Linux** (không copy thư mục `.venv`):
   ```powershell
   # Nén thư mục mysigner (bỏ .venv) rồi scp lên VPS
   tar --exclude='.venv' --exclude='__pycache__' --exclude='.pytest_cache' -czf mysigner.tar.gz -C E:\Projects\datnt\Sideload mysigner
   scp mysigner.tar.gz session.json user@<IP_SERVER_LINUX>:~/
   ```

---

## Bước 2: Cài đặt trên Server Linux (Ubuntu / Debian)

SSH vào Server Linux và chạy lần lượt các lệnh sau:

### 2.1. Cài Python 3.11+, công cụ hệ thống và Tailscale
```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip curl tar ufw

# Cài Tailscale trên Server Linux
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up
```
- Mở ứng dụng **Tailscale** trên **iPhone** (tải từ App Store), đăng nhập cùng tài khoản Tailscale.
- Ghi lại 2 địa chỉ IP Tailscale:
  - `SERVER_TS_IP`: chạy `tailscale ip -4` trên Linux (vd `100.64.0.10`).
  - `IPHONE_TS_IP`: xem trong app Tailscale trên iPhone (vd `100.64.0.5`).

### 2.2. Giải nén & cài đặt MySigner
```bash
cd ~
tar -xzf mysigner.tar.gz
cd ~/mysigner
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e .
```

### 2.3. Tải bản chính thức `zsign v1.1.3` cho Linux
- Nếu Server Linux là **x86_64 (Intel/AMD)**:
  ```bash
  mkdir -p ~/.mysigner/bin
  curl -fL https://github.com/zhlynn/zsign/releases/download/v1.1.3/zsign-linux-x86_64.tar.gz \
    | tar -xz -C ~/.mysigner/bin
  chmod +x ~/.mysigner/bin/zsign
  ~/.mysigner/bin/zsign -v
  ```
- Nếu Server Linux là **ARM64 (Raspberry Pi / Oracle ARM)**:
  ```bash
  mkdir -p ~/.mysigner/bin
  curl -fL https://github.com/zhlynn/zsign/releases/download/v1.1.3/zsign-linux-aarch64.tar.gz \
    | tar -xz -C ~/.mysigner/bin
  chmod +x ~/.mysigner/bin/zsign
  ~/.mysigner/bin/zsign -v
  ```

---

## Bước 3: Import Session, Cấu Hình Bảo Mật & Gắn IP iPhone

```bash
source ~/mysigner/.venv/bin/activate

# 1. Import session đã mã hóa từ Windows (tự đặt quyền chmod 0600/0700)
mysigner import-session ~/session.json -p "MatKhauMaHoaManh123!"

# 2. Xóa file session.json tạm sau khi import xong để đảm bảo an toàn
rm -f ~/session.json ~/mysigner.tar.gz

# 3. Đặt mật khẩu khóa Web GUI (lưu dạng PBKDF2-HMAC-SHA256)
mysigner set-gui-password

# 4. Gắn IP Tailscale của iPhone & kiểm tra kết nối trực tiếp tới cổng 62078
mysigner set-remote <UDID_IPHONE> <IPHONE_TS_IP>

# 5. Kiểm tra tổng thể
mysigner doctor
```

---

## Bước 4: Chạy 24/7 bằng `systemd --user` & Khóa Tường Lửa

### 4.1. Cho phép dịch vụ user chạy 24/7 ngay cả khi thoát SSH
```bash
sudo loginctl enable-linger $USER
```

### 4.2. Bật Auto-Refresh Daemon chạy nền
```bash
source ~/mysigner/.venv/bin/activate
mysigner daemon autostart --enable
systemctl --user daemon-reload
systemctl --user enable --now mysigner-daemon
```

### 4.3. Tạo service cho Web GUI (CHỈ lắng nghe trên IP Tailscale, KHÔNG mở ra Internet!)
Thay `<SERVER_TS_IP>` bằng kết quả của `tailscale ip -4`:
```bash
SERVER_TS_IP=$(tailscale ip -4)
cat > ~/.config/systemd/user/mysigner-gui.service <<EOF
[Unit]
Description=MySigner Web GUI (Tailscale Only)
After=network-online.target

[Service]
ExecStart=$HOME/mysigner/.venv/bin/mysigner gui --host ${SERVER_TS_IP} --port 8765 --no-browser
Restart=always
RestartSec=10

[Install]
WantedBy=default.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now mysigner-gui
```

### 4.4. Khóa tường lửa UFW (không để lộ cổng 8765 ra ngoài Internet)
```bash
sudo ufw allow OpenSSH
sudo ufw allow in on tailscale0 to any port 8765 proto tcp
sudo ufw enable
sudo ufw status
```

Bây giờ, từ trình duyệt trên **iPhone** hoặc **máy tính** (khi đang bật Tailscale), truy cập:
```
http://<SERVER_TS_IP>:8765
```
→ Nhập mật khẩu Web GUI là dùng được toàn bộ tính năng ký IPA, inject `.dylib`, cài từ xa và theo dõi Auto-Refresh!

---

## Bước 5: Tự động hóa trên iPhone (Auto-Refresh không cần đụng tay)

Để Daemon trên Server Linux luôn gặp được iPhone trước khi app hết hạn 7 ngày:
1. Mở ứng dụng **Phím tắt (Shortcuts)** trên iPhone → tab **Tự động hóa (Automation)** → bấm **+**.
2. Chọn **Thời gian trong ngày (Time of Day)** → vd **02:00 sáng**, lặp lại **Hằng ngày**, chọn **Chạy ngay lập tức (Run Immediately)**.
3. Thêm hành động của **Tailscale**: **Connect / Bật Tailscale VPN**.
4. *(Tùy chọn)* Tạo thêm 1 tự động hóa lúc **02:45 sáng** để tắt Tailscale (đủ thời gian cho chu kỳ 30 phút của `mysigner-daemon` tự quét, ký lại và đẩy app qua VPN lên iPhone).

---

## Bước 6: Lệnh Kiểm Tra & Giám Sát Hàng Ngày

```bash
# Kiểm tra trạng thái 2 service
systemctl --user status mysigner-daemon mysigner-gui

# Xem log trực tiếp của Auto-Refresh Daemon
tail -f ~/.mysigner/daemon.log

# Ép chạy 1 lượt gia hạn ngay lập tức để kiểm thử
~/mysigner/.venv/bin/mysigner daemon tick --force

# Kiểm tra danh sách app đang được theo dõi gia hạn
~/mysigner/.venv/bin/mysigner list
```
