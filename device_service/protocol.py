"""Phone-side PRFKeyRec Device protocol state machine."""

from __future__ import annotations

from typing import Any, Dict, Tuple
from contextlib import closing
import sqlite3
import threading
from pathlib import Path

from device_service import crypto_adapter
from device_service.metrics import DeviceTimer
from src.common.crypto_primitives import is_group_member, scalar_modulus


class DeviceProtocolState:
    """State owned by the smartphone Device service."""

    def __init__(self, secret_database: Path | None = None) -> None:
        self._secrets: Dict[Tuple[str, int], int] = {}
        self._sessions: Dict[str, Dict[str, Any]] = {}
        self._database = secret_database
        self._lock = threading.Lock()
        if secret_database is not None:
            secret_database.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with closing(sqlite3.connect(secret_database)) as db, db:
                db.execute("CREATE TABLE IF NOT EXISTS secrets(aid TEXT, profile INTEGER, k TEXT, PRIMARY KEY(aid,profile))")
                self._secrets.update({(aid, profile): int(k) for aid, profile, k in db.execute(
                    "SELECT aid,profile,k FROM secrets")})

    def initialize(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Store the per-account Device secret k on the phone."""

        timer = DeviceTimer()
        with self._lock, timer.timed():
            aid = _required_str(payload, "aid")
            security_parameter = int(payload["security_parameter"])
            params = crypto_adapter.parameters(security_parameter)
            _verify_profile_payload(payload, params)
            k = int(str(payload["k"]))
            if not 0 < k < scalar_modulus(params):
                raise ValueError("k must be a nonzero prime-order subgroup scalar.")
            previous = self._secrets.get((aid, security_parameter))
            if previous is not None and previous != k:
                raise ValueError("device secret already provisioned with a different value")
            if previous is None and self._database is not None:
                with closing(sqlite3.connect(self._database)) as db, db:
                    db.execute("INSERT INTO secrets VALUES(?,?,?)", (aid, security_parameter, str(k)))
            self._secrets[(aid, security_parameter)] = k
        return _success({"stored": True}, timer.elapsed_ns)

    def start(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Receive (PW', Com), generate RDV, and start one PRFKeyRec session."""

        timer = DeviceTimer()
        with self._lock, timer.timed():
            session_id = _required_str(payload, "session_id")
            if session_id in self._sessions:
                raise ValueError(f"session already exists: {session_id}")
            aid = _required_str(payload, "aid")
            security_parameter = int(payload["security_parameter"])
            params = crypto_adapter.parameters(security_parameter)
            secret_key = (aid, security_parameter)
            if secret_key not in self._secrets:
                raise KeyError(f"no Device secret stored for aid={aid}, security_parameter={security_parameter}")
            pw_prime = int(str(payload["PW_prime"]))
            if not is_group_member(pw_prime, params):
                raise ValueError("invalid blinded group element")
            commitment = bytes.fromhex(_required_str(payload, "Com"))
            r_dv = crypto_adapter.generate_rdv(params)
            _require_sas_length("RDV", r_dv, params)
            self._sessions[session_id] = {
                "stage": "started",
                "aid": aid,
                "security_parameter": security_parameter,
                "PW_prime": pw_prime,
                "Com": commitment,
                "RDV": r_dv,
            }
        return _success({"RDV": r_dv.hex()}, timer.elapsed_ns)

    def open(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Receive (RCT, s), recompute Com', and store opened session state."""

        timer = DeviceTimer()
        with self._lock, timer.timed():
            session_id = _required_str(payload, "session_id")
            session = self._require_session(session_id, "started")
            r_ct = bytes.fromhex(_required_str(payload, "RCT"))
            params = crypto_adapter.parameters(int(session["security_parameter"]))
            _require_sas_length("RCT", r_ct, params)
            s = bytes.fromhex(_required_str(payload, "s"))
            commitment_check = crypto_adapter.commitment(session["PW_prime"], r_ct, s, params)
            if commitment_check != session["Com"]:
                self._sessions.pop(session_id, None)
                error = "PRFKeyRec commitment verification failed."
            else:
                error = ""
                session["RCT"] = r_ct
                session["s"] = s
                session["stage"] = "opened"
        if error:
            return _failure(error, timer.elapsed_ns)
        return _success({"commitment_verified": True}, timer.elapsed_ns)

    def checksum(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Receive SumCT, verify checksum, compute U' = PW'^k, and close session."""

        timer = DeviceTimer()
        with self._lock, timer.timed():
            session_id = _required_str(payload, "session_id")
            session = self._require_session(session_id, "opened")
            sum_ct = bytes.fromhex(_required_str(payload, "SumCT"))
            aid = str(session["aid"])
            security_parameter = int(session["security_parameter"])
            params = crypto_adapter.parameters(security_parameter)
            _require_sas_length("SumCT", sum_ct, params)
            _require_sas_length("RCT", session["RCT"], params)
            _require_sas_length("RDV", session["RDV"], params)
            sum_dv = crypto_adapter.checksum(session["RCT"], session["RDV"])
            _require_sas_length("SumDV", sum_dv, params)
            if sum_dv != sum_ct:
                self._sessions.pop(session_id, None)
                error = "PRFKeyRec checksum verification failed."
                u_prime = None
            else:
                error = ""
                k = self._secrets[(aid, security_parameter)]
                u_prime = crypto_adapter.device_response(session["PW_prime"], k, params)
                self._sessions.pop(session_id, None)
        if error:
            return _failure(error, timer.elapsed_ns)
        if u_prime is None:
            raise RuntimeError("Device response was not computed.")
        return _success({"U_prime": str(u_prime)}, timer.elapsed_ns)

    def reset(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        """Reset one session or all sessions between repetitions."""

        timer = DeviceTimer()
        with self._lock, timer.timed():
            session_id = payload.get("session_id")
            if payload == {"all": True} and payload["all"] is True:
                self._sessions.clear()
            elif isinstance(session_id, str) and session_id:
                self._sessions.pop(str(session_id), None)
            else:
                raise ValueError("reset requires a session identifier or explicit all=true")
        return _success({"reset": True}, timer.elapsed_ns)

    def _require_session(self, session_id: str, expected_stage: str) -> Dict[str, Any]:
        session = self._sessions.get(session_id)
        if not session:
            raise KeyError(f"unknown PRFKeyRec session_id: {session_id}")
        if session.get("stage") != expected_stage:
            raise ValueError(
                f"out-of-order request for session_id={session_id}: expected {expected_stage}, got {session.get('stage')}"
            )
        return session


def _required_str(payload: Dict[str, Any], key: str) -> str:
    value = payload.get(key)
    if value is None or value == "":
        raise ValueError(f"missing required field: {key}")
    return str(value)


def _require_sas_length(name: str, value: bytes, params: Any) -> None:
    if len(value) != params.sas_length_bytes:
        raise ValueError(f"{name} length must be {params.sas_length_bytes} bytes, got {len(value)}.")


def _verify_profile_payload(payload: Dict[str, Any], params: Any) -> None:
    """Reject initialization if the PC and phone disagree on profile metadata."""

    expected = {
        "profile_name": params.profile_name,
        "hash_algorithm": params.hash_algorithm,
        "group_modulus_bits": params.group_modulus_bits,
        "group_generator": params.group_generator,
        "exponent_length_bits": params.exponent_length_bits,
        "sas_length_bytes": params.sas_length_bytes,
    }
    for key, expected_value in expected.items():
        if key not in payload:
            raise ValueError(f"missing required profile field: {key}")
        actual_value = payload[key]
        if isinstance(expected_value, int):
            actual_value = int(actual_value)
        else:
            actual_value = str(actual_value)
        if actual_value != expected_value:
            raise ValueError(
                f"Device profile mismatch for {key}: expected {expected_value!r}, got {actual_value!r}."
            )


def _success(result: Dict[str, Any], elapsed_ns: int) -> Dict[str, Any]:
    return {"success": True, "result": result, "device_elapsed_ns": elapsed_ns}


def _failure(error: str, elapsed_ns: int) -> Dict[str, Any]:
    return {"success": False, "error": error, "result": {}, "device_elapsed_ns": elapsed_ns}
