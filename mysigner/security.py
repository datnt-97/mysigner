"""Security utilities: AES-256-GCM encryption, PBKDF2 password hashing, signed cookies, and POSIX file permissions."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import time
from pathlib import Path
from typing import Any, Dict

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


PBKDF2_ITERATIONS = 600_000
ENVELOPE_MAGIC = "mysigner-aes256gcm-v1"


def chmod_private_dir(path: Path) -> None:
    """Restrict directory permissions to owner only (0700) on POSIX systems."""
    if sys.platform != "win32" and path.exists():
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def chmod_private_file(path: Path) -> None:
    """Restrict sensitive file permissions to owner read/write only (0600) on POSIX systems."""
    if sys.platform != "win32" and path.exists():
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def hash_password(password: str) -> str:
    """Hash a password using PBKDF2-HMAC-SHA256 with a random 16-byte salt."""
    if not password:
        raise ValueError("Mật khẩu không được để trống.")
    salt = os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32)
    return f"pbkdf2_sha256${PBKDF2_ITERATIONS}${base64.b64encode(salt).decode('ascii')}${base64.b64encode(dk).decode('ascii')}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verify a password against a stored PBKDF2-HMAC-SHA256 hash using constant-time comparison."""
    try:
        algo, iters_s, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if algo != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=len(expected))
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def encrypt_json_payload(payload: Dict[str, Any], password: str) -> Dict[str, Any]:
    """Encrypt a JSON-serializable dict with AES-256-GCM + PBKDF2-HMAC-SHA256."""
    if len(password) < 4:
        raise ValueError("Mật khẩu mã hóa phải có ít nhất 4 ký tự.")
    salt = os.urandom(16)
    nonce = os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS, dklen=32)
    plaintext = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, ENVELOPE_MAGIC.encode("ascii"))
    return {
        "encrypted": True,
        "format": ENVELOPE_MAGIC,
        "kdf": "pbkdf2_sha256",
        "iterations": PBKDF2_ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def is_encrypted_envelope(data: Dict[str, Any]) -> bool:
    return bool(data.get("encrypted") is True and data.get("format") == ENVELOPE_MAGIC)


def decrypt_json_payload(envelope: Dict[str, Any], password: str) -> Dict[str, Any]:
    """Decrypt an AES-256-GCM encrypted JSON envelope."""
    if not password:
        raise ValueError("File session này đã được mã hóa. Vui lòng nhập mật khẩu để giải mã.")
    try:
        iters = int(envelope["iterations"])
        salt = base64.b64decode(envelope["salt"])
        nonce = base64.b64decode(envelope["nonce"])
        ciphertext = base64.b64decode(envelope["ciphertext"])
        key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters, dklen=32)
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, ENVELOPE_MAGIC.encode("ascii"))
        return json.loads(plaintext.decode("utf-8"))
    except Exception as exc:
        raise ValueError("Giải mã thất bại: sai mật khẩu hoặc file bị hỏng.") from exc


def generate_cookie_secret() -> str:
    return secrets.token_hex(32)


def sign_auth_cookie(secret: str, ttl_seconds: int = 86400) -> str:
    exp = int(time.time()) + ttl_seconds
    nonce = secrets.token_hex(8)
    msg = f"{exp}.{nonce}".encode("ascii")
    sig = hmac.new(secret.encode("ascii"), msg, hashlib.sha256).hexdigest()
    return f"{exp}.{nonce}.{sig}"


def verify_auth_cookie(secret: str, token: str) -> bool:
    try:
        exp_s, nonce, sig = token.split(".", 2)
        if int(exp_s) < int(time.time()):
            return False
        msg = f"{exp_s}.{nonce}".encode("ascii")
        expected = hmac.new(secret.encode("ascii"), msg, hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False
