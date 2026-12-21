"""Apple Grand Slam Authentication (GSA) using SRP-6a + 2FA."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import plistlib
import time
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Callable, Dict, Optional

import requests
import srp
import urllib3
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from .anisette import AnisetteData, RemoteAnisetteClient

# gsa.apple.com uses Apple's private "Apple Server Authentication CA",
# which is not included in Mozilla's certifi root bundle.
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


GSA_URL = "https://gsa.apple.com/grandslam/GsService2"
AUTH_TRUSTED_DEVICE_URL = "https://gsa.apple.com/auth/verify/trusteddevice"
AUTH_VERIFY_CODE_URL = "https://gsa.apple.com/auth/verify/phone/securitycode"
XCODE_APP_TOKEN_KEY = "com.apple.gs.xcode.auth"


class AppleAuthError(RuntimeError):
    """Raised when Apple ID GSA authentication fails."""


@dataclass
class AppleSession:
    apple_id: str
    adsid: str
    xcode_token: str
    token_expiry: int = 0
    idms_token: str = ""
    sk_b64: str = ""
    c_val: str = ""

    def is_expired(self, skew_seconds: int = 300) -> bool:
        if not self.token_expiry:
            return False
        return int(time.time()) + skew_seconds >= int(self.token_expiry)

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> Optional["AppleSession"]:
        if not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            allowed = {"apple_id", "adsid", "xcode_token", "token_expiry", "idms_token", "sk_b64", "c_val"}
            return cls(**{k: v for k, v in data.items() if k in allowed})
        except Exception:
            return None


def _pbkdf2_password(password: str, salt: bytes, iterations: int, protocol: str) -> bytes:
    """Derive Apple GSA SRP password hash (s2k / s2k_fo)."""
    pw_hash = hashlib.sha256(password.encode("utf-8")).digest()
    if protocol == "s2k_fo":
        pw_hash = pw_hash.hex().encode("utf-8")
    return hashlib.pbkdf2_hmac("sha256", pw_hash, salt, iterations, dklen=32)


def _create_session_key(session_key: bytes, name: str) -> bytes:
    return hmac.new(session_key, name.encode("utf-8"), hashlib.sha256).digest()


def _decrypt_cbc(session_key: bytes, data: bytes) -> bytes:
    extra_key = _create_session_key(session_key, "extra data key:")
    extra_iv = _create_session_key(session_key, "extra data iv:")[:16]
    cipher = Cipher(algorithms.AES(extra_key), modes.CBC(extra_iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(data) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def _loads_gsa_payload(data: bytes) -> Dict:
    """Parse Apple GSA decrypted payload (supports full plist, unwrapped XML <dict>, or JSON)."""
    stripped = data.lstrip()
    if stripped.startswith(b"{"):
        return json.loads(stripped.decode("utf-8"))
    if stripped.startswith((b"bplist", b"<?xml", b"<plist")):
        return plistlib.loads(stripped)
    # Apple GSA often returns an unwrapped XML fragment (<dict>...</dict> or <key>...</key>)
    inner = stripped if stripped.startswith(b"<dict") else (b"<dict>" + stripped + b"</dict>")
    wrapped = (
        b'<?xml version="1.0" encoding="UTF-8"?>\n'
        b'<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" '
        b'"http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
        b'<plist version="1.0">\n' + inner + b"\n</plist>"
    )
    return plistlib.loads(wrapped)


AKD_USER_AGENT = "akd/1.0 CFNetwork/1404.0.5 Darwin/22.3.0"


def _gsa_post(
    anisette: AnisetteData,
    request_body: Dict,
    http_session: Optional[requests.Session] = None,
    max_retries: int = 3,
) -> Dict:
    ani_headers = anisette.to_headers()
    headers = {
        "Content-Type": "text/x-xml-plist",
        "Accept": "*/*",
        "Accept-Language": "en-us",
        "Accept-Encoding": "identity",
        "User-Agent": AKD_USER_AGENT,
        **ani_headers,
    }
    envelope = {
        "Header": {"Version": "1.0.1"},
        "Request": {
            "cpd": {
                "bootstrap": True,
                "capp": "Xcode",
                "icscrec": True,
                "loc": ani_headers.get("X-Apple-Locale", "en_US"),
                "pbe": False,
                "prkgen": True,
                "svct": "iCloud",
                **ani_headers,
            },
            **request_body,
        },
    }
    body_bytes = plistlib.dumps(envelope, fmt=plistlib.FMT_XML)
    step = request_body.get("o", "unknown")
    client = http_session or requests

    resp = None
    for attempt in range(1, max_retries + 1):
        resp = client.post(GSA_URL, data=body_bytes, headers=headers, timeout=30, verify=False)
        if resp.status_code in (502, 503, 504) and attempt < max_retries:
            time.sleep(1.5 * attempt)
            continue
        break

    assert resp is not None
    resp.raise_for_status()
    try:
        parsed = plistlib.loads(resp.content)
    except Exception as exc:
        preview = resp.content[:120].decode("utf-8", errors="replace").strip()
        raise AppleAuthError(
            f"Apple GSA trả về dữ liệu không phải plist tại bước '{step}' "
            f"(HTTP {resp.status_code}, {resp.headers.get('Content-Type', '')}): {preview}"
        ) from exc
    response = parsed.get("Response", {})
    status = response.get("Status", {})
    ec = status.get("ec", 0)
    if ec != 0:
        em = status.get("em", "Unknown Apple GSA error")
        hint = ""
        if ec == -36607:
            hint = (
                "\nGợi ý: Mã -36607 thường do Apple tạm chặn server Anisette công cộng (ani.sidestore.io) "
                "hoặc tài khoản cần thử lại sau / dùng server Anisette riêng (vd: Docker dadoum/anisette-v3-server)."
            )
        raise AppleAuthError(f"Apple GSA lỗi ({ec}) tại bước '{step}': {em}{hint}")
    return response


def authenticate_apple_id(
    apple_id: str,
    password: str,
    anisette_client: RemoteAnisetteClient,
    code_callback: Optional[Callable[[], str]] = None,
) -> AppleSession:
    """Authenticate an Apple ID via GSA SRP-6a and return an Xcode auth session."""
    anisette = anisette_client.fetch()
    http_session = requests.Session()

    # Configure SRP-6a with RFC 5054 2048-bit group and SHA-256
    srp.rfc5054_enable()
    srp.no_username_in_x()
    usr = srp.User(apple_id, b"", hash_alg=srp.SHA256, ng_type=srp.NG_2048)
    _, A = usr.start_authentication()

    # Step 1: Init SRP handshake
    init_resp = _gsa_post(
        anisette,
        {
            "A2k": A,
            "o": "init",
            "ps": ["s2k", "s2k_fo"],
            "u": apple_id,
        },
        http_session=http_session,
    )
    salt = init_resp["s"]
    B = init_resp["B"]
    iterations = int(init_resp["i"])
    protocol = init_resp["sp"]
    c_cookie = init_resp["c"]

    # Step 2: Derive password & complete SRP challenge
    derived = _pbkdf2_password(password, salt, iterations, protocol)
    usr.p = derived
    M1 = usr.process_challenge(salt, B)
    if M1 is None:
        raise AppleAuthError("SRP process_challenge thất bại (kiểm tra lại Apple ID / mật khẩu).")

    complete_resp = _gsa_post(
        anisette,
        {
            "M1": M1,
            "c": c_cookie,
            "o": "complete",
            "u": apple_id,
        },
        http_session=http_session,
    )
    M2 = complete_resp.get("M2")
    if M2 is None:
        raise AppleAuthError("Apple không trả về M2 trong bước hoàn tất SRP.")
    usr.verify_session(M2)
    if not usr.authenticated():
        raise AppleAuthError("Xác minh phiên SRP (M2) thất bại.")

    session_key = usr.get_session_key()
    spd_decrypted = _decrypt_cbc(session_key, complete_resp["spd"])
    try:
        spd = _loads_gsa_payload(spd_decrypted)
    except Exception as exc:
        raise AppleAuthError(
            f"Giải mã SPD thất bại (len={len(spd_decrypted)}, head={spd_decrypted[:16].hex()}): {exc}"
        ) from exc

    adsid = spd["adsid"]
    idms_token = spd["GsIdmsToken"]

    # Check if 2FA is required
    status = complete_resp.get("Status", {})
    au = status.get("au")
    if au in ("trustedDeviceSecondaryAuth", "secondaryAuth"):
        if code_callback is None:
            raise AppleAuthError("Tài khoản yêu cầu mã xác thực 2FA (6 chữ số).")
        _handle_2fa(adsid, idms_token, anisette, code_callback, http_session=http_session)
        time.sleep(1.0)
        # Re-run authentication after 2FA approval
        return authenticate_apple_id(apple_id, password, anisette_client, code_callback=None)

    # Step 3: Request Xcode app token (com.apple.gs.xcode.auth)
    sk = spd["sk"]
    c_val = spd["c"]
    checksum = hmac.new(
        sk,
        b"apptokens" + adsid.encode("utf-8") + XCODE_APP_TOKEN_KEY.encode("utf-8"),
        hashlib.sha256,
    ).digest()

    token_resp = _gsa_post(
        anisette,
        {
            "app": [XCODE_APP_TOKEN_KEY],
            "c": c_val,
            "checksum": checksum,
            "o": "apptokens",
            "t": idms_token,
            "u": adsid,
        },
        http_session=http_session,
    )
    et = token_resp.get("et")
    if not et:
        raise AppleAuthError("Apple không trả về encrypted app token (et).")

    # Decrypt AES-GCM app token envelope
    et_header = et[:3]
    et_iv = et[3:19]
    et_ciphertext = et[19:]
    aesgcm = Cipher(algorithms.AES(sk), modes.GCM(et_iv, et_ciphertext[-16:]))
    decryptor = aesgcm.decryptor()
    decryptor.authenticate_additional_data(et_header)
    pt = decryptor.update(et_ciphertext[:-16]) + decryptor.finalize()
    try:
        tokens_plist = _loads_gsa_payload(pt)
    except Exception as exc:
        raise AppleAuthError(
            f"Giải mã app token (et) không phải plist/json (len={len(pt)}, head={pt[:16].hex()}): {exc}"
        ) from exc

    xcode_info = tokens_plist.get("t", {}).get(XCODE_APP_TOKEN_KEY, {})
    xcode_token = xcode_info.get("token")
    if not xcode_token:
        raise AppleAuthError("Không tìm thấy token com.apple.gs.xcode.auth trong phản hồi Apple.")

    return AppleSession(
        apple_id=apple_id,
        adsid=adsid,
        xcode_token=xcode_token,
        token_expiry=int(xcode_info.get("expiry", 0)),
        idms_token=idms_token,
        sk_b64=base64.b64encode(sk).decode("ascii"),
        c_val=c_val if isinstance(c_val, str) else base64.b64encode(c_val).decode("ascii"),
    )


def refresh_xcode_token(
    session: AppleSession,
    anisette_client: RemoteAnisetteClient,
) -> AppleSession:
    """Silently renew xcode_token using stored GsIdmsToken + sk without needing password or 2FA."""
    if not session.idms_token or not session.sk_b64 or not session.c_val:
        raise AppleAuthError("Phiên cũ không có idms_token/sk để tự làm mới token.")

    anisette = anisette_client.fetch()
    sk = base64.b64decode(session.sk_b64)
    try:
        c_val: bytes | str = base64.b64decode(session.c_val)
    except Exception:
        c_val = session.c_val

    checksum = hmac.new(
        sk,
        b"apptokens" + session.adsid.encode("utf-8") + XCODE_APP_TOKEN_KEY.encode("utf-8"),
        hashlib.sha256,
    ).digest()

    token_resp = _gsa_post(
        anisette,
        {
            "app": [XCODE_APP_TOKEN_KEY],
            "c": c_val,
            "checksum": checksum,
            "o": "apptokens",
            "t": session.idms_token,
            "u": session.adsid,
        },
    )
    et = token_resp.get("et")
    if not et:
        raise AppleAuthError("Apple không trả về encrypted app token (et) khi làm mới.")

    et_header = et[:3]
    et_iv = et[3:19]
    et_ciphertext = et[19:]
    aesgcm = Cipher(algorithms.AES(sk), modes.GCM(et_iv, et_ciphertext[-16:]))
    decryptor = aesgcm.decryptor()
    decryptor.authenticate_additional_data(et_header)
    pt = decryptor.update(et_ciphertext[:-16]) + decryptor.finalize()
    tokens_plist = _loads_gsa_payload(pt)

    xcode_info = tokens_plist.get("t", {}).get(XCODE_APP_TOKEN_KEY, {})
    xcode_token = xcode_info.get("token")
    if not xcode_token:
        raise AppleAuthError("Không tìm thấy xcode_token mới trong phản hồi Apple.")

    return AppleSession(
        apple_id=session.apple_id,
        adsid=session.adsid,
        xcode_token=xcode_token,
        token_expiry=int(xcode_info.get("expiry", 0)),
        idms_token=session.idms_token,
        sk_b64=session.sk_b64,
        c_val=session.c_val,
    )


def ensure_valid_session(
    apple_id: str,
    sessions_dir: Path,
    base_dir: Path,
    anisette_client: RemoteAnisetteClient,
    force_refresh: bool = False,
) -> AppleSession:
    """
    Ensure an AppleSession is valid:
      1. Return existing session if still valid.
      2. Silently refresh xcode_token via GsIdmsToken (no 2FA needed).
      3. Fallback to automatic re-login using MYSIGNER_APPLE_ACCOUNTS in ~/.mysigner/.env (if configured).
    """
    from .security import load_dotenv_file

    session_file = sessions_dir / f"{apple_id}.json"
    session = AppleSession.load(session_file)

    if session and not force_refresh and not session.is_expired():
        return session

    # Tier 1: Silent token refresh via stored GsIdmsToken
    if session and session.idms_token and session.sk_b64:
        try:
            refreshed = refresh_xcode_token(session, anisette_client)
            refreshed.save(session_file)
            return refreshed
        except Exception:
            pass

    # Tier 2: Auto re-login from ~/.mysigner/.env (MYSIGNER_APPLE_ACCOUNTS=email:pass,...)
    env_vals = {**load_dotenv_file(Path.cwd() / ".env"), **load_dotenv_file(base_dir / ".env")}
    apple_map_str = os.environ.get("MYSIGNER_APPLE_ACCOUNTS", "") or env_vals.get("MYSIGNER_APPLE_ACCOUNTS", "")
    saved_pw = ""
    for pair in apple_map_str.split(","):
        if ":" in pair:
            u, p = pair.split(":", 1)
            if u.strip().lower() == apple_id.strip().lower():
                saved_pw = p.strip()
                break

    if saved_pw:
        new_sess = authenticate_apple_id(apple_id, saved_pw, anisette_client, code_callback=None)
        new_sess.save(session_file)
        return new_sess

    if session is not None:
        return session
    raise AppleAuthError(
        f"Phiên Apple ID {apple_id} đã hết hạn. Hãy đăng nhập lại trên Web GUI (hoặc cấu hình MYSIGNER_APPLE_ACCOUNTS trong ~/.mysigner/.env)."
    )


def _handle_2fa(
    adsid: str,
    idms_token: str,
    anisette: AnisetteData,
    code_callback: Callable[[], str],
    http_session: Optional[requests.Session] = None,
) -> None:
    identity_token = base64.b64encode(f"{adsid}:{idms_token}".encode("utf-8")).decode("ascii")
    headers = {
        "Content-Type": "text/x-xml-plist",
        "Accept": "text/x-xml-plist",
        "Accept-Language": "en-us",
        "Accept-Encoding": "identity",
        "User-Agent": AKD_USER_AGENT,
        "X-Apple-Identity-Token": identity_token,
        **anisette.to_headers(),
    }
    client = http_session or requests
    # Trigger trusted device 2FA push prompt
    client.get(AUTH_TRUSTED_DEVICE_URL, headers=headers, timeout=30, verify=False)

    code = code_callback().strip()
    if not code:
        raise AppleAuthError("Mã 2FA trống.")

    verify_headers = {**headers, "security-code": code}
    resp = client.get(
        "https://gsa.apple.com/grandslam/GsService2/validate",
        headers=verify_headers,
        timeout=30,
        verify=False,
    )
    if resp.status_code >= 400:
        raise AppleAuthError(f"Xác minh 2FA thất bại (HTTP {resp.status_code}).")
