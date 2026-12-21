"""Anisette v3 (private per-machine ADI provisioning) + v1 fallback client."""

from __future__ import annotations

import asyncio
import base64
import concurrent.futures
import datetime
import json
import os
import plistlib
import uuid
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Dict, List, Optional

import requests
import urllib3
import websockets

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


class AnisetteError(RuntimeError):
    """Raised when Anisette provisioning or header generation fails."""


@dataclass
class AnisetteData:
    machine_id: str
    one_time_password: str
    routing_info: str
    device_description: str
    local_user_id: str
    device_id: str
    serial: str = "0"
    client_time: str = ""
    timezone_name: str = "GMT"
    locale_name: str = "en_US"
    user_agent: str = "akd/1.0 CFNetwork/1404.0.5 Darwin/22.3.0"
    server_url: str = ""
    protocol: str = "v3"

    def to_headers(self) -> Dict[str, str]:
        now_iso = self.client_time or (
            datetime.datetime.now(datetime.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        return {
            "X-Apple-I-MD": self.one_time_password,
            "X-Apple-I-MD-M": self.machine_id,
            "X-Apple-I-MD-RINFO": str(self.routing_info),
            "X-Apple-I-MD-LU": self.local_user_id,
            "X-MMe-Client-Info": self.device_description,
            "X-Apple-I-Client-Time": now_iso,
            "X-Apple-I-TimeZone": self.timezone_name or "GMT",
            "X-Apple-Locale": self.locale_name or "en_US",
            "X-Mme-Device-Id": self.device_id,
            "X-Apple-I-SRL-NO": self.serial,
        }


@dataclass
class _ADIState:
    server_url: str
    identifier: str
    device_id: str
    local_user_id: str
    adi_pb: str
    client_info: str
    user_agent: str


class RemoteAnisetteClient:
    """
    Provides Apple Anisette headers using Anisette v3 private per-machine ADI
    provisioning (persisted locally like Sideloadly/SideStore), with automatic
    fallback to v1 servers.
    """

    DEFAULT_CLIENT_INFO = (
        "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> "
        "<com.apple.AuthKit/1 (com.apple.akd/1.0)>"
    )

    def __init__(
        self,
        servers: List[str],
        state_path: Optional[Path] = None,
        device_id: Optional[str] = None,
        timeout: int = 15,
    ) -> None:
        self.servers = [s.rstrip("/") for s in servers if s.strip()]
        self.state_path = state_path or (Path.home() / ".mysigner" / "adi_v3.json")
        self.device_id = (device_id or str(uuid.uuid4())).upper()
        self.timeout = timeout

    def _load_state(self) -> Optional[_ADIState]:
        if not self.state_path.is_file():
            return None
        try:
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            return _ADIState(**raw)
        except Exception:
            return None

    def _save_state(self, state: _ADIState) -> None:
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        self.state_path.write_text(json.dumps(asdict(state), indent=2), encoding="utf-8")

    def reset_provisioning(self) -> None:
        if self.state_path.is_file():
            self.state_path.unlink()

    def fetch(self) -> AnisetteData:
        """Fetch fresh Anisette headers, preferring private v3 ADI provisioning."""
        errors: List[str] = []
        for url in self.servers:
            try:
                return self._fetch_v3(url)
            except Exception as v3_exc:
                # Fallback to v1 if server does not expose /v3/client_info
                try:
                    return self._fetch_v1(url)
                except Exception as v1_exc:
                    errors.append(f"{url} (v3: {v3_exc}; v1: {v1_exc})")
        raise AnisetteError(
            "Không thể lấy dữ liệu Anisette từ bất kỳ máy chủ nào:\n  - "
            + "\n  - ".join(errors)
        )

    def _fetch_v3(self, base_url: str) -> AnisetteData:
        state = self._load_state()
        if state is None or state.server_url != base_url:
            state = self._provision_v3(base_url)
            self._save_state(state)

        resp = requests.post(
            f"{base_url}/v3/get_headers",
            json={"identifier": state.identifier, "adi_pb": state.adi_pb},
            timeout=self.timeout,
        )
        resp.raise_for_status()
        payload = resp.json()

        # Re-provision automatically if server reports invalid/expired ADI state
        if payload.get("result") in ("GetHeadersError", "NotProvisioned") or not payload.get("X-Apple-I-MD"):
            state = self._provision_v3(base_url)
            self._save_state(state)
            resp = requests.post(
                f"{base_url}/v3/get_headers",
                json={"identifier": state.identifier, "adi_pb": state.adi_pb},
                timeout=self.timeout,
            )
            resp.raise_for_status()
            payload = resp.json()

        otp = payload.get("X-Apple-I-MD")
        mid = payload.get("X-Apple-I-MD-M")
        rinfo = str(payload.get("X-Apple-I-MD-RINFO") or "17106176")
        if not otp or not mid:
            raise ValueError(f"Anisette v3 get_headers thất bại: {payload}")

        base64.b64decode(otp)
        base64.b64decode(mid)

        now_iso = (
            datetime.datetime.now(datetime.timezone.utc)
            .replace(microsecond=0)
            .isoformat()
            .replace("+00:00", "Z")
        )
        return AnisetteData(
            machine_id=mid,
            one_time_password=otp,
            routing_info=rinfo,
            device_description=state.client_info,
            local_user_id=state.local_user_id,
            device_id=state.device_id,
            serial="0",
            client_time=now_iso,
            timezone_name="GMT",
            locale_name="en_US",
            user_agent=state.user_agent,
            server_url=base_url,
            protocol="v3-private",
        )

    def _provision_v3(self, base_url: str) -> _ADIState:
        cinfo_resp = requests.get(f"{base_url}/v3/client_info", timeout=self.timeout)
        cinfo_resp.raise_for_status()
        cinfo = cinfo_resp.json()
        client_info = cinfo["client_info"]
        user_agent = cinfo["user_agent"]

        dev_id = str(uuid.uuid4()).upper()
        local_user_id = base64.b64encode(dev_id.encode("utf-8")).decode("ascii")
        identifier = base64.b64encode(os.urandom(16)).decode("ascii")

        def _apple_headers() -> Dict[str, str]:
            now_iso = (
                datetime.datetime.now(datetime.timezone.utc)
                .replace(microsecond=0)
                .isoformat()
                .replace("+00:00", "Z")
            )
            return {
                "Content-Type": "text/x-xml-plist",
                "Accept": "*/*",
                "Accept-Language": "en-us",
                "User-Agent": user_agent,
                "X-MMe-Client-Info": client_info,
                "X-Mme-Device-Id": dev_id,
                "X-Apple-I-MD-LU": local_user_id,
                "X-Apple-I-SRL-NO": "0",
                "X-Apple-Client-App-Name": "Setup",
                "X-Apple-I-Client-Time": now_iso,
            }

        bag_resp = requests.get(
            "https://gsa.apple.com/grandslam/GsService2/lookup",
            headers=_apple_headers(),
            verify=False,
            timeout=self.timeout,
        )
        bag_resp.raise_for_status()
        bag = plistlib.loads(bag_resp.content)["urls"]

        ws_url = base_url.replace("https://", "wss://").replace("http://", "ws://") + "/v3/provisioning_session"

        async def _ws_provision() -> str:
            async with websockets.connect(ws_url, open_timeout=self.timeout) as ws:
                await ws.recv()  # GiveIdentifier
                await ws.send(json.dumps({"identifier": identifier}))

                await ws.recv()  # GiveStartProvisioningData
                sp_resp = requests.post(
                    bag["midStartProvisioning"],
                    data=plistlib.dumps({"Header": {}, "Request": {}}, fmt=plistlib.FMT_XML),
                    headers=_apple_headers(),
                    verify=False,
                    timeout=self.timeout,
                )
                sp_resp.raise_for_status()
                spim = plistlib.loads(sp_resp.content)["Response"]["spim"]
                await ws.send(json.dumps({"spim": spim}))

                msg = json.loads(await ws.recv())  # GiveEndProvisioningData
                cpim = msg["cpim"]
                ep_resp = requests.post(
                    bag["midFinishProvisioning"],
                    data=plistlib.dumps({"Header": {}, "Request": {"cpim": cpim}}, fmt=plistlib.FMT_XML),
                    headers=_apple_headers(),
                    verify=False,
                    timeout=self.timeout,
                )
                ep_resp.raise_for_status()
                ep = plistlib.loads(ep_resp.content)["Response"]
                if "ptm" not in ep or "tk" not in ep:
                    raise AnisetteError(f"Apple midFinishProvisioning thất bại: {ep}")

                await ws.send(
                    json.dumps(
                        {
                            "ptm": ep["ptm"],
                            "tk": ep["tk"],
                            "rinfo": str(ep.get("X-Apple-I-MD-RINFO", "17106176")),
                        }
                    )
                )
                fin = json.loads(await ws.recv())
                if fin.get("result") != "ProvisioningSuccess" or not fin.get("adi_pb"):
                    raise AnisetteError(f"Anisette v3 provisioning thất bại: {fin}")
                return fin["adi_pb"]

        try:
            asyncio.get_running_loop()
            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                adi_pb = pool.submit(asyncio.run, _ws_provision()).result()
        except RuntimeError:
            adi_pb = asyncio.run(_ws_provision())
        return _ADIState(
            server_url=base_url,
            identifier=identifier,
            device_id=dev_id,
            local_user_id=local_user_id,
            adi_pb=adi_pb,
            client_info=client_info,
            user_agent=user_agent,
        )

    def _fetch_v1(self, base_url: str) -> AnisetteData:
        resp = requests.get(base_url, timeout=self.timeout)
        resp.raise_for_status()
        payload = resp.json()

        otp = payload.get("X-Apple-I-MD") or payload.get("otp")
        mid = payload.get("X-Apple-I-MD-M") or payload.get("machine_id")
        rinfo = payload.get("X-Apple-I-MD-RINFO") or payload.get("routing_info") or "17106176"
        client_info = (
            payload.get("X-MMe-Client-Info")
            or payload.get("client_info")
            or self.DEFAULT_CLIENT_INFO
        )
        lu = payload.get("X-Apple-I-MD-LU") or base64.b64encode(self.device_id.encode("utf-8")).decode("ascii")
        dev_id = payload.get("X-Mme-Device-Id") or self.device_id
        serial = payload.get("X-Apple-I-SRL-NO") or "0"

        if not otp or not mid:
            raise ValueError(f"Phản hồi thiếu X-Apple-I-MD / X-Apple-I-MD-M: {list(payload.keys())}")

        base64.b64decode(otp)
        base64.b64decode(mid)

        return AnisetteData(
            machine_id=mid,
            one_time_password=otp,
            routing_info=str(rinfo),
            device_description=client_info,
            local_user_id=lu,
            device_id=dev_id,
            serial=str(serial),
            client_time=str(payload.get("X-Apple-I-Client-Time", "")),
            timezone_name=str(payload.get("X-Apple-I-TimeZone", "GMT")),
            locale_name=str(payload.get("X-Apple-Locale", "en_US")),
            server_url=base_url,
            protocol="v1-shared",
        )
