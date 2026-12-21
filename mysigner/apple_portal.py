"""Apple Xcode Developer Portal API client for certificates, devices, App IDs, and profiles."""

from __future__ import annotations

import plistlib
import re
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

from .anisette import RemoteAnisetteClient
from .apple_auth import AppleSession


PORTAL_BASE = "https://developerservices2.apple.com/services/QH65B2"
PROTOCOL_VERSION = "QH65B2"


class ApplePortalError(RuntimeError):
    """Raised when an Apple Developer Portal API call fails."""


@dataclass
class TeamInfo:
    team_id: str
    name: str
    team_type: str


@dataclass
class SigningMaterials:
    p12_path: Path
    p12_password: str
    provision_path: Path
    team_id: str
    bundle_id: str


class AppleDeveloperPortal:
    """Communicates with Apple's Xcode Developer Services API."""

    def __init__(self, session: AppleSession, anisette_client: RemoteAnisetteClient) -> None:
        self.session = session
        self.anisette_client = anisette_client

    def _post(self, endpoint: str, body: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        anisette = self.anisette_client.fetch()
        url = f"{PORTAL_BASE}/{endpoint}?clientId=XABBG36SBA"
        headers = {
            "Content-Type": "text/x-xml-plist",
            "Accept": "text/x-xml-plist",
            "User-Agent": "Xcode",
            "X-Xcode-Version": "15.4 (15F31d)",
            "X-Apple-App-Info": "com.apple.gs.xcode.auth",
            "X-Apple-GS-Token": self.session.xcode_token,
            "X-Apple-I-Identity-Id": self.session.adsid,
            **anisette.to_headers(),
        }
        payload: Dict[str, Any] = {
            "clientId": "XABBG36SBA",
            "protocolVersion": PROTOCOL_VERSION,
            "requestId": str(uuid.uuid4()).upper(),
            "userLocale": ["en_US"],
            **(body or {}),
        }
        resp = requests.post(
            url,
            data=plistlib.dumps(payload, fmt=plistlib.FMT_XML),
            headers=headers,
            timeout=30,
        )
        resp.raise_for_status()
        parsed = plistlib.loads(resp.content)
        result_code = parsed.get("resultCode", 0)
        if result_code != 0:
            msg = parsed.get("userString") or parsed.get("resultString") or "Unknown Portal Error"
            raise ApplePortalError(f"Apple Portal lỗi ({result_code}) tại {endpoint}: {msg}")
        return parsed

    def list_teams(self) -> List[TeamInfo]:
        res = self._post("listTeams.action")
        teams = []
        for t in res.get("teams", []):
            teams.append(
                TeamInfo(
                    team_id=t["teamId"],
                    name=t.get("name", ""),
                    team_type=t.get("type", ""),
                )
            )
        return teams

    def ensure_device(self, team_id: str, udid: str, device_name: str = "MySigner iPhone") -> None:
        res = self._post("ios/listDevices.action", {"teamId": team_id})
        existing = {d.get("deviceNumber", "").lower() for d in res.get("devices", [])}
        if udid.lower() in existing:
            return
        self._post(
            "ios/addDevice.action",
            {
                "teamId": team_id,
                "deviceNumber": udid,
                "name": device_name,
            },
        )

    def ensure_development_certificate(
        self,
        team_id: str,
        certs_dir: Path,
        p12_password: str = "mysigner",
        machine_name: str = "MySigner",
    ) -> Tuple[Path, str]:
        """Generate RSA-2048 key + CSR, submit to Apple, and export a .p12 file."""
        certs_dir.mkdir(parents=True, exist_ok=True)
        p12_path = certs_dir / f"{team_id}_dev.p12"
        key_path = certs_dir / f"{team_id}_dev.key"

        if p12_path.exists() and key_path.exists():
            return p12_path, p12_password

        # Generate RSA-2048 private key and CSR
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name(
                    [
                        x509.NameAttribute(NameOID.COMMON_NAME, f"MySigner {self.session.apple_id}"),
                        x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                    ]
                )
            )
            .sign(private_key, hashes.SHA256())
        )
        csr_pem = csr.public_bytes(serialization.Encoding.PEM).decode("ascii")

        # Try submitting CSR; if cert limit reached, revoke oldest MySigner cert and retry
        try:
            self._post(
                "ios/submitDevelopmentCSR.action",
                {
                    "teamId": team_id,
                    "csrContent": csr_pem,
                    "machineId": str(uuid.uuid4()).upper(),
                    "machineName": machine_name,
                },
            )
        except ApplePortalError as exc:
            if "7460" in str(exc) or "maximum" in str(exc).lower():
                certs = self._post("ios/listAllDevelopmentCerts.action", {"teamId": team_id}).get(
                    "certificates", []
                )
                if certs:
                    self._post(
                        "ios/revokeDevelopmentCert.action",
                        {"teamId": team_id, "serialNumber": certs[0]["serialNumber"]},
                    )
                    self._post(
                        "ios/submitDevelopmentCSR.action",
                        {
                            "teamId": team_id,
                            "csrContent": csr_pem,
                            "machineId": str(uuid.uuid4()).upper(),
                            "machineName": machine_name,
                        },
                    )
            else:
                raise

        certs_res = self._post("ios/listAllDevelopmentCerts.action", {"teamId": team_id})
        certs = certs_res.get("certificates", [])
        if not certs:
            raise ApplePortalError("Không tìm thấy chứng chỉ phát triển nào sau khi gửi CSR.")

        # Match certificate whose public key matches our generated private key
        target_pub = private_key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        matched_cert = None
        for c in certs:
            cert_der = c.get("certContent")
            if not cert_der:
                continue
            parsed_cert = x509.load_der_x509_certificate(cert_der)
            cert_pub = parsed_cert.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            if cert_pub == target_pub:
                matched_cert = parsed_cert
                break

        if matched_cert is None:
            raise ApplePortalError("Không khớp được chứng chỉ Apple trả về với private key đã tạo.")

        key_path.write_bytes(
            private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
        )
        p12_bytes = pkcs12.serialize_key_and_certificates(
            name=f"MySigner-{team_id}".encode("utf-8"),
            key=private_key,
            cert=matched_cert,
            cas=None,
            encryption_algorithm=serialization.BestAvailableEncryption(p12_password.encode("utf-8")),
        )
        p12_path.write_bytes(p12_bytes)
        return p12_path, p12_password

    def ensure_app_id(self, team_id: str, bundle_id: str, app_name: str = "MySigner App") -> str:
        res = self._post("ios/listAppIds.action", {"teamId": team_id})
        for app_id in res.get("appIds", []):
            if app_id.get("identifier") == bundle_id:
                return app_id["appIdId"]

        created = self._post(
            "ios/addAppId.action",
            {
                "teamId": team_id,
                "identifier": bundle_id,
                "name": app_name[:40],
            },
        )
        return created["appId"]["appIdId"]

    def download_provisioning_profile(
        self, team_id: str, app_id_id: str, out_path: Path
    ) -> Path:
        res = self._post(
            "ios/downloadTeamProvisioningProfile.action",
            {
                "teamId": team_id,
                "appIdId": app_id_id,
            },
        )
        profile_data = res.get("provisioningProfile", {}).get("encodedProfile")
        if not profile_data:
            raise ApplePortalError("Apple không trả về dữ liệu provisioning profile.")
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(profile_data)
        return out_path

    def prepare_signing_materials(
        self,
        *,
        udid: str = "",
        udids: Optional[List[str]] = None,
        bundle_id: str,
        app_name: str,
        certs_dir: Path,
        device_name: str = "MySigner iPhone",
        force_renew: bool = False,
    ) -> SigningMaterials:
        """One-shot helper: reuse valid local cert/profile covering all UDIDs, else fetch from Apple Portal."""
        from datetime import datetime, timedelta, timezone
        from .signer import parse_mobileprovision

        target_udids = [u.strip() for u in (udids or ([udid] if udid else [])) if u.strip()]
        if not target_udids:
            raise ApplePortalError("Cần ít nhất 1 UDID thiết bị để xin provisioning profile.")
        target_udids_lower = {u.lower() for u in target_udids}

        # Fast-path: check if we already have a valid local .p12 + .mobileprovision covering ALL target UDIDs
        if not force_renew and certs_dir.is_dir():
            for prov_file in certs_dir.glob("*.mobileprovision"):
                if bundle_id not in prov_file.stem:
                    continue
                try:
                    pinfo = parse_mobileprovision(prov_file)
                    p12_candidate = certs_dir / f"{pinfo.team_id}_dev.p12"
                    if not p12_candidate.is_file():
                        continue
                    prov_udids = {d.lower() for d in pinfo.provisioned_devices}
                    if not target_udids_lower.issubset(prov_udids):
                        continue
                    exp_dt = datetime.fromisoformat(pinfo.expiration_date)
                    if exp_dt.tzinfo is None:
                        exp_dt = exp_dt.replace(tzinfo=timezone.utc)
                    if exp_dt > datetime.now(timezone.utc) + timedelta(hours=24):
                        return SigningMaterials(
                            p12_path=p12_candidate,
                            p12_password="mysigner",
                            provision_path=prov_file,
                            team_id=pinfo.team_id,
                            bundle_id=prov_file.stem,
                        )
                except Exception:
                    continue

        teams = self.list_teams()
        if not teams:
            raise ApplePortalError("Tài khoản Apple ID này chưa có Team nào.")
        team_id = teams[0].team_id

        for idx, u in enumerate(target_udids, start=1):
            label = device_name if len(target_udids) == 1 else f"{device_name} {idx}"
            self.ensure_device(team_id, u, device_name=label)
        p12_path, p12_password = self.ensure_development_certificate(team_id, certs_dir)

        # Sanitize Bundle ID to Apple's allowed charset (alphanumeric, dots, hyphens)
        clean_bundle = re.sub(r"[^A-Za-z0-9.-]+", ".", bundle_id.strip()).strip(".")
        clean_bundle = re.sub(r"\.{2,}", ".", clean_bundle)
        if not clean_bundle or "." not in clean_bundle:
            clean_bundle = f"com.mysigner.{clean_bundle or 'app'}"
        if clean_bundle.lower().startswith("pass."):
            clean_bundle = f"com.mysigner.{clean_bundle}"

        # Free Apple IDs require globally unique Bundle IDs — suffix with team_id if needed
        effective_bundle_id = clean_bundle
        if team_id not in effective_bundle_id:
            effective_bundle_id = f"{clean_bundle}.{team_id}"

        app_id_id = self.ensure_app_id(team_id, effective_bundle_id, app_name=app_name)
        provision_path = certs_dir / f"{effective_bundle_id}.mobileprovision"
        self.download_provisioning_profile(team_id, app_id_id, provision_path)

        return SigningMaterials(
            p12_path=p12_path,
            p12_password=p12_password,
            provision_path=provision_path,
            team_id=team_id,
            bundle_id=effective_bundle_id,
        )
