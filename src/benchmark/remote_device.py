"""HTTP client for a real smartphone Device service."""

from __future__ import annotations

import json
import os
import sys
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional
from urllib import error, request

from src.common.parameters import E2EECSParameters, device_profile_payload, make_parameters


class RemoteDeviceError(RuntimeError):
    """Raised when the real Device service is unavailable or rejects a request."""


@dataclass(frozen=True)
class RemoteCallResult:
    """One measured HTTP exchange with the real Device service."""

    response: Dict[str, Any]
    request_body_bytes: int
    response_body_bytes: int
    network_wait_ns: int

    @property
    def round_trip_ms(self) -> float:
        return self.network_wait_ns / 1_000_000

    @property
    def device_elapsed_ns(self) -> int:
        value = self.response.get("device_elapsed_ns")
        if type(value) is not int or value < 0:
            raise RemoteDeviceError("missing or invalid device timing")
        return value

    @property
    def result(self) -> Dict[str, Any]:
        result = self.response.get("result", {})
        if not isinstance(result, dict):
            raise RemoteDeviceError("Device service returned a non-object result.")
        return result


class RemoteDeviceClient:
    """Client for PRFKeyRec Device operations executed on a smartphone."""

    def __init__(self, base_url: str, timeout_seconds: float = 10.0, *, manual_sas: bool = False):
        if not base_url:
            raise ValueError("base_url must not be empty.")
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds
        self.manual_sas = manual_sas

    def health(self) -> Dict[str, Any]:
        """Return Device service health information."""

        return self._get("/health").response

    def environment(self) -> Dict[str, Any]:
        """Return non-sensitive Device environment information."""

        response = self._get("/environment").response
        result = response.get("result", response)
        if not isinstance(result, dict):
            raise RemoteDeviceError("Device environment response is not an object.")
        return result

    def initialize_secret(
        self,
        aid: str,
        security_parameter: int,
        k: int,
        params: Optional[E2EECSParameters] = None,
    ) -> RemoteCallResult:
        """Provision the per-account Device secret k on the smartphone."""

        active_params = make_parameters(security_parameter) if params is None else params
        if active_params.security_parameter != security_parameter:
            raise ValueError("security_parameter does not match the provided E2EECSParameters profile.")
        payload = {"aid": aid, "k": str(k), **device_profile_payload(active_params)}
        return self._post(
            "/device/initialize",
            payload,
        )

    def reset_session(self, session_id: Optional[str] = None) -> RemoteCallResult:
        """Reset one PRFKeyRec session or all Device sessions."""

        payload: Dict[str, Any] = {"all": True} if session_id is None else {}
        if session_id is not None:
            payload["session_id"] = session_id
        return self._post("/prf-key-rec/reset", payload)

    def prf_key_rec_start(
        self,
        session_id: str,
        aid: str,
        security_parameter: int,
        pw_prime: int,
        commitment: bytes,
    ) -> RemoteCallResult:
        """Run the first Device-side PRFKeyRec step on the smartphone."""

        return self._post(
            "/prf-key-rec/start",
            {
                "session_id": session_id,
                "aid": aid,
                "security_parameter": security_parameter,
                "PW_prime": str(pw_prime),
                "Com": commitment.hex(),
            },
        )

    def prf_key_rec_open(
        self,
        session_id: str,
        r_ct: bytes,
        s: bytes,
        expected_sas_length_bytes: Optional[int] = None,
    ) -> RemoteCallResult:
        """Open the PRFKeyRec commitment on the smartphone."""

        if expected_sas_length_bytes is not None and len(r_ct) != expected_sas_length_bytes:
            raise RemoteDeviceError(f"RCT length must be {expected_sas_length_bytes} bytes, got {len(r_ct)}.")
        return self._post(
            "/prf-key-rec/open",
            {
                "session_id": session_id,
                "RCT": r_ct.hex(),
                "s": s.hex(),
            },
        )

    def prf_key_rec_checksum(
        self,
        session_id: str,
        sas_checksum: bytes,
        expected_sas_length_bytes: Optional[int] = None,
    ) -> RemoteCallResult:
        """Verify SumCT and compute U' on the smartphone."""

        if expected_sas_length_bytes is not None and len(sas_checksum) != expected_sas_length_bytes:
            raise RemoteDeviceError(
                f"SumCT length must be {expected_sas_length_bytes} bytes, got {len(sas_checksum)}."
            )
        if self.manual_sas:
            if os.getenv("E2EECS_CONFIRM_READY") == "1":
                if not sys.stdin.isatty():
                    raise RemoteDeviceError("operator readiness requires an interactive PC terminal")
                input(f"Session {session_id}: press ENTER on the PC when ready for the next phone code: ")
            print(f"Session {session_id}: enter {sas_checksum.hex()} on the matching phone prompt", flush=True)
            return self._post("/prf-key-rec/checksum", {"session_id": session_id})
        return self._post(
            "/prf-key-rec/checksum",
            {
                "session_id": session_id,
                "SumCT": sas_checksum.hex(),
            },
        )

    def _get(self, path: str) -> RemoteCallResult:
        url = self.base_url + path
        http_request = request.Request(url, method="GET")
        return self._open(http_request, request_body_bytes=0)

    def _post(self, path: str, payload: Dict[str, Any]) -> RemoteCallResult:
        url = self.base_url + path
        data = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        http_request = request.Request(
            url,
            data=data,
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        return self._open(http_request, request_body_bytes=len(data))

    def _open(self, http_request: request.Request, request_body_bytes: int) -> RemoteCallResult:
        started_at = time.perf_counter_ns()
        try:
            with request.urlopen(http_request, timeout=self.timeout_seconds) as response:
                response_bytes = response.read()
        except error.HTTPError as exc:
            response_bytes = exc.read()
            message = self._error_message(response_bytes) or f"HTTP {exc.code}"
            raise RemoteDeviceError(f"Device service request failed: {message}") from exc
        except error.URLError as exc:
            raise RemoteDeviceError(f"Device service is unavailable: {exc}") from exc
        except TimeoutError as exc:
            raise RemoteDeviceError("Device service request timed out.") from exc
        network_wait_ns = time.perf_counter_ns() - started_at

        try:
            parsed = json.loads(response_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RemoteDeviceError("Device service returned invalid JSON.") from exc
        if not isinstance(parsed, dict):
            raise RemoteDeviceError("Device service returned a non-object JSON response.")
        if not parsed.get("success", False):
            message = parsed.get("error", "unknown Device service failure")
            raise RemoteDeviceError(str(message))
        return RemoteCallResult(
            response=parsed,
            request_body_bytes=request_body_bytes,
            response_body_bytes=len(response_bytes),
            network_wait_ns=network_wait_ns,
        )

    @staticmethod
    def _error_message(response_bytes: bytes) -> str:
        try:
            parsed = json.loads(response_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return ""
        if isinstance(parsed, dict):
            return str(parsed.get("error", ""))
        return ""
