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


def load_dotenv_file(env_path: Path) -> Dict[str, str]:
    """Parse a simple KEY=VALUE .env file without external dependencies."""
    result: Dict[str, str] = {}
    if not env_path.is_file():
        return result
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip()
        val = val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key:
            result[key] = val
    return result


def load_env_accounts(base_dir: Path) -> Dict[str, str]:
    """
    Load Web GUI accounts (username -> password or pbkdf2_sha256 hash) from:
      1. Process environment variables
      2. <base_dir>/.env (e.g. ~/.mysigner/.env)
      3. Current working directory .env (e.g. ~/mysigner/.env)
    """
    merged: Dict[str, str] = {}
    for candidate in (Path.cwd() / ".env", base_dir / ".env"):
        merged.update(load_dotenv_file(candidate))
    for k in ("MYSIGNER_ADMIN_USER", "MYSIGNER_ADMIN_PASSWORD", "MYSIGNER_ACCOUNTS", "MYSIGNER_JWT_SECRET"):
        if os.environ.get(k):
            merged[k] = os.environ[k]

    accounts: Dict[str, str] = {}
    multi = merged.get("MYSIGNER_ACCOUNTS", "").strip()
    if multi:
        for pair in multi.split(","):
            if ":" in pair:
                u, p = pair.split(":", 1)
                u, p = u.strip(), p.strip()
                if u and p:
                    accounts[u] = p

    admin_pw = merged.get("MYSIGNER_ADMIN_PASSWORD", "").strip()
    if admin_pw:
        admin_user = merged.get("MYSIGNER_ADMIN_USER", "admin").strip() or "admin"
        accounts[admin_user] = admin_pw

    return accounts


def verify_env_credential(username: str, password: str, accounts: Dict[str, str]) -> bool:
    """Verify username & password against env-loaded accounts (supports plaintext or PBKDF2 hash)."""
    stored = accounts.get(username.strip())
    if not stored:
        return False
    if stored.startswith("pbkdf2_sha256$"):
        return verify_password(password, stored)
    return hmac.compare_digest(password.encode("utf-8"), stored.encode("utf-8"))


def generate_cookie_secret() -> str:
    return secrets.token_hex(32)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def load_or_create_jwt_secret(secret_path: Path) -> str:
    """Load or generate a persistent 256-bit JWT signing secret (chmod 0600 on POSIX)."""
    if secret_path.is_file():
        val = secret_path.read_text(encoding="utf-8").strip()
        if len(val) >= 32:
            return val
    secret_path.parent.mkdir(parents=True, exist_ok=True)
    val = secrets.token_hex(32)
    secret_path.write_text(val, encoding="utf-8")
    chmod_private_file(secret_path)
    return val


def create_jwt(
    secret: str,
    subject: str = "admin",
    ttl_seconds: int = 86400,
    pwd_version: str = "",
) -> str:
    """Create an RFC 7519 HS256 JWT token."""
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": subject,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": secrets.token_hex(8),
        "ver": pwd_version,
    }
    h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    sig = hmac.new(secret.encode("ascii"), signing_input, hashlib.sha256).digest()
    return f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"


def verify_jwt(secret: str, token: str, expected_pwd_version: str = "") -> Dict[str, Any] | None:
    """Verify an HS256 JWT signature, expiration, and password version claim."""
    try:
        parts = token.strip().split(".")
        if len(parts) != 3:
            return None
        h_b64, p_b64, s_b64 = parts
        header = json.loads(_b64url_decode(h_b64))
        if header.get("alg") != "HS256" or header.get("typ") != "JWT":
            return None
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(secret.encode("ascii"), signing_input, hashlib.sha256).digest()
        actual_sig = _b64url_decode(s_b64)
        if not hmac.compare_digest(actual_sig, expected_sig):
            return None
        payload = json.loads(_b64url_decode(p_b64))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        if expected_pwd_version and not hmac.compare_digest(str(payload.get("ver", "")), expected_pwd_version):
            return None
        return payload
    except Exception:
        return None


def sign_auth_cookie(secret: str, ttl_seconds: int = 86400) -> str:
    return create_jwt(secret, ttl_seconds=ttl_seconds)


def verify_auth_cookie(secret: str, token: str) -> bool:
    return verify_jwt(secret, token) is not None


def encrypt_secret_text(plaintext: str, master_secret: str) -> str:
    """Encrypt a short secret string (e.g. webhook token) with AES-256-GCM."""
    key = hashlib.sha256(master_secret.encode("utf-8")).digest()
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, plaintext.encode("utf-8"), b"mysigner-secret-v1")
    return base64.b64encode(nonce + ct).decode("ascii")


def decrypt_secret_text(encoded: str, master_secret: str) -> str:
    """Decrypt a secret string produced by encrypt_secret_text."""
    raw = base64.b64decode(encoded.encode("ascii"))
    nonce, ct = raw[:12], raw[12:]
    key = hashlib.sha256(master_secret.encode("utf-8")).digest()
    return AESGCM(key).decrypt(nonce, ct, b"mysigner-secret-v1").decode("utf-8")
