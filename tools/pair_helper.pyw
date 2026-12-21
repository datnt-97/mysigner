"""MySigner PairHelper — Lightweight Windows Tkinter utility to grab & upload iPhone .plist Pairing Records."""

from __future__ import annotations

import datetime
import json
import os
import plistlib
import shutil
import subprocess
import sys
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional
import urllib.request
import urllib.error


LOCKDOWN_DIR = Path(r"C:\ProgramData\Apple\Lockdown")
CONFIG_FILE = Path.home() / ".mysigner" / "pair_helper.json"
LOG_FILE = Path.home() / ".mysigner" / "pair_helper.log"


def _load_saved_cfg() -> Dict[str, str]:
    if CONFIG_FILE.is_file():
        try:
            return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:
            pass
    return {"server": "http://100.72.159.51:8765", "username": "admin"}


def _save_cfg(server: str, username: str) -> None:
    CONFIG_FILE.parent.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps({"server": server, "username": username}, indent=2), encoding="utf-8")


def _scan_lockdown_plists() -> List[Dict[str, str]]:
    items: List[Dict[str, str]] = []
    if not LOCKDOWN_DIR.is_dir():
        return items
    for p in sorted(LOCKDOWN_DIR.glob("*.plist"), key=lambda x: x.stat().st_mtime, reverse=True):
        if p.name.lower() == "systemconfiguration.plist":
            continue
        try:
            stat = p.stat()
            mtime = datetime.datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M")
            parsed = plistlib.loads(p.read_bytes())
            valid = "HostID" in parsed if isinstance(parsed, dict) else False
            items.append(
                {
                    "udid": p.stem,
                    "path": str(p),
                    "size": f"{stat.st_size / 1024:.1f} KB",
                    "mtime": mtime,
                    "status": "Hợp lệ" if valid else "Không rõ",
                }
            )
        except Exception:
            continue
    return items


def _upload_plist_urllib(
    server_url: str, username: str, password: str, plist_path: Path, iphone_ip: str
) -> str:
    base = server_url.rstrip("/")

    # 1. Login to get JWT
    login_req = urllib.request.Request(
        f"{base}/api/auth/login",
        data=json.dumps({"username": username, "password": password}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(login_req, timeout=15) as resp:
            login_data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Đăng nhập Server lỗi ({exc.code}): {body}") from exc

    token = login_data.get("access_token")
    if not token:
        raise RuntimeError("Server không trả về JWT access_token.")

    # 2. Multipart upload (stdlib only — zero external dependencies!)
    boundary = "----MySignerPairHelperBoundary7MA4YWxkTrZu0gW"
    file_bytes = plist_path.read_bytes()
    parts = [
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="remote_host"\r\n\r\n'
        f"{iphone_ip.strip()}\r\n".encode("utf-8"),
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="pairing_file"; filename="{plist_path.name}"\r\n'
        f"Content-Type: application/octet-stream\r\n\r\n".encode("utf-8")
        + file_bytes
        + b"\r\n",
        f"--{boundary}--\r\n".encode("utf-8"),
    ]
    body = b"".join(parts)

    up_req = urllib.request.Request(
        f"{base}/api/devices/upload-pairing",
        data=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": f"multipart/form-data; boundary={boundary}",
            "Content-Length": str(len(body)),
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(up_req, timeout=30) as resp:
            res_data = json.loads(resp.read().decode("utf-8"))
            return str(res_data.get("message", "Upload thành công!"))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Upload thất bại ({exc.code}): {err_body}") from exc


class PairHelperApp(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("MySigner PairHelper — Lấy & Đẩy .plist Nhanh")
        self.geometry("760x600")
        self.minsize(700, 540)
        self.configure(bg="#0f172a")

        self.cfg = _load_saved_cfg()
        self.records: List[Dict[str, str]] = []
        self._build_ui()
        self.refresh_list()

    def _build_ui(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except Exception:
            pass
        style.configure("Treeview", background="#1e293b", foreground="#f1f5f9", fieldbackground="#1e293b", rowheight=26)
        style.configure("Treeview.Heading", background="#334155", foreground="#f8fafc", font=("Segoe UI", 9, "bold"))

        top = tk.Frame(self, bg="#0f172a", padx=14, pady=10)
        top.pack(fill="x")
        tk.Label(
            top,
            text="Danh sách Pairing Record (.plist) trong C:\\ProgramData\\Apple\\Lockdown",
            bg="#0f172a",
            fg="#f8fafc",
            font=("Segoe UI", 11, "bold"),
        ).pack(side="left")

        btn_bar = tk.Frame(top, bg="#0f172a")
        btn_bar.pack(side="right")
        tk.Button(btn_bar, text="Quét lại", command=self.refresh_list, bg="#334155", fg="#fff", relief="flat", padx=10, pady=4).pack(side="left", padx=4)
        tk.Button(btn_bar, text="Bật Wi-Fi Sync (USB)", command=self.enable_wifi, bg="#2563eb", fg="#fff", relief="flat", padx=10, pady=4).pack(side="left", padx=4)
        tk.Button(btn_bar, text="Mở thư mục", command=self.open_folder, bg="#334155", fg="#fff", relief="flat", padx=10, pady=4).pack(side="left", padx=4)

        # Treeview
        mid = tk.Frame(self, bg="#0f172a", padx=14)
        mid.pack(fill="both", expand=True)
        cols = ("udid", "size", "mtime", "status")
        self.tree = ttk.Treeview(mid, columns=cols, show="headings", selectmode="browse")
        self.tree.heading("udid", text="UDID thiết bị iOS")
        self.tree.heading("size", text="Kích thước")
        self.tree.heading("mtime", text="Cập nhật")
        self.tree.heading("status", text="Trạng thái")
        self.tree.column("udid", width=330)
        self.tree.column("size", width=90, anchor="center")
        self.tree.column("mtime", width=140, anchor="center")
        self.tree.column("status", width=100, anchor="center")
        self.tree.pack(fill="both", expand=True)

        # Quick export actions
        act = tk.Frame(self, bg="#0f172a", padx=14, pady=8)
        act.pack(fill="x")
        tk.Button(act, text="Copy UDID", command=self.copy_udid, bg="#334155", fg="#fff", relief="flat", padx=12, pady=5).pack(side="left", padx=(0, 6))
        tk.Button(act, text="Lưu .plist ra máy...", command=self.export_plist, bg="#0ea5e9", fg="#fff", relief="flat", padx=12, pady=5).pack(side="left", padx=6)

        # Direct push to Linux server frame
        srv = tk.LabelFrame(
            self,
            text=" Đẩy thẳng .plist lên Server Linux MySigner (1-Click qua JWT) ",
            bg="#1e293b",
            fg="#93c5fd",
            font=("Segoe UI", 9, "bold"),
            padx=12,
            pady=10,
        )
        srv.pack(fill="x", padx=14, pady=(4, 12))

        r1 = tk.Frame(srv, bg="#1e293b")
        r1.pack(fill="x", pady=3)
        tk.Label(r1, text="Server URL:", bg="#1e293b", fg="#cbd5e1", width=11, anchor="w").pack(side="left")
        self.ent_server = tk.Entry(r1, bg="#0f172a", fg="#f8fafc", insertbackground="#fff", relief="flat")
        self.ent_server.insert(0, self.cfg.get("server", "http://100.72.159.51:8765"))
        self.ent_server.pack(side="left", fill="x", expand=True, padx=(0, 10), ipady=4)

        tk.Label(r1, text="IP Tailscale iPhone:", bg="#1e293b", fg="#cbd5e1").pack(side="left")
        self.ent_ip = tk.Entry(r1, bg="#0f172a", fg="#f8fafc", insertbackground="#fff", relief="flat", width=18)
        self.ent_ip.pack(side="left", padx=(6, 0), ipady=4)

        r2 = tk.Frame(srv, bg="#1e293b")
        r2.pack(fill="x", pady=(6, 2))
        tk.Label(r2, text="Tài khoản:", bg="#1e293b", fg="#cbd5e1", width=11, anchor="w").pack(side="left")
        self.ent_user = tk.Entry(r2, bg="#0f172a", fg="#f8fafc", insertbackground="#fff", relief="flat", width=16)
        self.ent_user.insert(0, self.cfg.get("username", "admin"))
        self.ent_user.pack(side="left", padx=(0, 10), ipady=4)

        tk.Label(r2, text="Mật khẩu:", bg="#1e293b", fg="#cbd5e1").pack(side="left")
        self.ent_pass = tk.Entry(r2, bg="#0f172a", fg="#f8fafc", insertbackground="#fff", relief="flat", show="*", width=20)
        self.ent_pass.pack(side="left", padx=(6, 12), ipady=4)

        self.btn_push = tk.Button(
            r2,
            text="Đẩy .plist lên Server",
            command=self.push_to_server,
            bg="#22c55e",
            fg="#052e16",
            font=("Segoe UI", 9, "bold"),
            relief="flat",
            padx=14,
            pady=5,
        )
        self.btn_push.pack(side="right")

        self.status_var = tk.StringVar(value="Sẵn sàng. Cắm iPhone (bấm Tin cậy) rồi bấm Quét lại.")
        tk.Label(self, textvariable=self.status_var, bg="#0f172a", fg="#94a3b8", anchor="w", padx=14, pady=2).pack(fill="x")

        # Live Log Box
        log_frame = tk.Frame(self, bg="#0f172a", padx=14, pady=(2, 10))
        log_frame.pack(fill="both", expand=False)
        self.log_text = tk.Text(
            log_frame,
            height=6,
            bg="#020617",
            fg="#cbd5e1",
            font=("Consolas", 9),
            relief="flat",
            state="disabled",
        )
        self.log_text.pack(fill="x")
        self._log("Khởi động MySigner PairHelper (log lưu tại ~/.mysigner/pair_helper.log).")

    def _log(self, msg: str, level: str = "INFO") -> None:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        line = f"[{ts}] [{level}] {msg}\n"
        try:
            LOG_FILE.parent.mkdir(parents=True, exist_ok=True)
            with LOG_FILE.open("a", encoding="utf-8") as f:
                f.write(line)
        except Exception:
            pass
        if hasattr(self, "log_text"):
            self.log_text.config(state="normal")
            self.log_text.insert("end", line)
            self.log_text.see("end")
            self.log_text.config(state="disabled")

    def _selected_record(self) -> Optional[Dict[str, str]]:
        sel = self.tree.selection()
        if not sel:
            if self.records:
                return self.records[0]
            messagebox.showwarning("Chưa chọn máy", "Không có file .plist nào trong thư mục Lockdown.")
            return None
        idx = self.tree.index(sel[0])
        return self.records[idx]

    def refresh_list(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.records = _scan_lockdown_plists()
        for r in self.records:
            self.tree.insert("", "end", values=(r["udid"], r["size"], r["mtime"], r["status"]))
        if self.records:
            first = self.tree.get_children()[0]
            self.tree.selection_set(first)
            msg = f"Tìm thấy {len(self.records)} Pairing Record (.plist)."
            self.status_var.set(msg)
            self._log(msg)
        else:
            msg = "Chưa có file .plist nào. Hãy cắm iPhone và bấm Tin cậy trên máy."
            self.status_var.set(msg)
            self._log(msg, "WARN")

    def copy_udid(self) -> None:
        rec = self._selected_record()
        if not rec:
            return
        self.clipboard_clear()
        self.clipboard_append(rec["udid"])
        self.status_var.set(f"Đã copy UDID: {rec['udid']}")

    def export_plist(self) -> None:
        rec = self._selected_record()
        if not rec:
            return
        dest = filedialog.asksaveasfilename(
            title="Lưu file Pairing Record",
            initialfile=f"{rec['udid']}.plist",
            defaultextension=".plist",
            filetypes=[("Apple Pairing Record", "*.plist")],
        )
        if dest:
            shutil.copy2(rec["path"], dest)
            self.status_var.set(f"Đã xuất file ra: {dest}")
            messagebox.showinfo("Thành công", f"Đã lưu file:\n{dest}")

    def open_folder(self) -> None:
        if LOCKDOWN_DIR.is_dir():
            os.startfile(str(LOCKDOWN_DIR))  # type: ignore[attr-defined]
        else:
            messagebox.showerror("Không tìm thấy", f"Thư mục không tồn tại:\n{LOCKDOWN_DIR}")

    def enable_wifi(self) -> None:
        mysigner_exe = Path(__file__).resolve().parent.parent / ".venv" / "Scripts" / "mysigner.exe"
        if not mysigner_exe.is_file():
            messagebox.showwarning("Thiếu mysigner.exe", "Không tìm thấy .venv/Scripts/mysigner.exe. Bạn có thể bật Wi-Fi Sync trong iTunes.")
            return
        self.status_var.set("Đang bật Wi-Fi Sync cho iPhone đang cắm USB...")

        def _worker() -> None:
            proc = subprocess.run([str(mysigner_exe), "enable-wifi"], capture_output=True, text=True)
            out = (proc.stdout or proc.stderr or "").strip()
            self.after(0, lambda: self._on_wifi_done(proc.returncode == 0, out))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_wifi_done(self, ok: bool, msg: str) -> None:
        self.status_var.set(msg or ("Đã bật Wi-Fi Sync!" if ok else "Bật Wi-Fi Sync thất bại."))
        if ok:
            messagebox.showinfo("Wi-Fi Sync", msg or "Đã bật Wi-Fi Sync thành công!")
            self.refresh_list()
        else:
            messagebox.showerror("Lỗi Wi-Fi Sync", msg)

    def push_to_server(self) -> None:
        rec = self._selected_record()
        if not rec:
            return
        server = self.ent_server.get().strip()
        user = self.ent_user.get().strip()
        pw = self.ent_pass.get()
        ip = self.ent_ip.get().strip()
        if not server or not user or not pw:
            messagebox.showwarning("Thiếu thông tin", "Vui lòng nhập Server URL, Tài khoản và Mật khẩu.")
            return
        _save_cfg(server, user)
        self.btn_push.config(state="disabled")
        self.status_var.set(f"Đang đẩy {rec['udid']}.plist lên {server}...")

        def _worker() -> None:
            try:
                msg = _upload_plist_urllib(server, user, pw, Path(rec["path"]), ip)
                self.after(0, lambda: self._on_push_done(True, msg))
            except Exception as exc:
                self.after(0, lambda: self._on_push_done(False, str(exc)))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_push_done(self, ok: bool, msg: str) -> None:
        self.btn_push.config(state="normal")
        self.status_var.set(msg)
        self._log(msg, "OK" if ok else "ERROR")
        if ok:
            messagebox.showinfo("Thành công", msg)
        else:
            messagebox.showerror("Lỗi đẩy lên Server", msg)


if __name__ == "__main__":
    PairHelperApp().mainloop()
