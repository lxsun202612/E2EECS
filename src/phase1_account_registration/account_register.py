"""E2EECS Phase 1 AccountRegister implementation."""

from dataclasses import dataclass
from typing import Any, Dict

from src.benchmark.communication import measure_payload_bytes
from src.common.crypto_primitives import (
    group_pow,
    h1_to_group,
    h2_to_key,
    prf,
    random_bytes,
    random_scalar,
    senc_encrypt,
)
from src.common.parameters import E2EECSParameters
from src.entities.cloud_server import CloudServer
from src.entities.device import Device
from src.entities.user import User


@dataclass
class AccountRegistrationOutput:
    """Outputs produced by E2EECS Phase 1 AccountRegister."""

    aid: str
    c_mk: bytes
    n_mk: bytes
    k_mac: bytes
    registration_info: Dict[str, Any]
    communication_bytes: int


def prepare_registration(user: User, params: E2EECSParameters):
    """Prepare the user state, phone secret and cloud registration message."""

    aid = user.state.aid
    password = user.state.password

    k = random_scalar(params)
    pw_hash = h1_to_group(aid, password, params=params)
    pw_hash_k = group_pow(pw_hash, k, params)
    k_hardened = h2_to_key(aid, password, pw_hash_k, params=params)

    k_kek = prf(k_hardened, "kek", params)
    k_mac = prf(k_hardened, "mac", params)
    master_key = random_bytes(params.key_length_bytes)
    n_mk = random_bytes(params.nonce_length_bytes)
    c_mk = senc_encrypt(
        key=k_kek,
        plaintext=master_key,
        nonce=n_mk,
        aad=(aid, "mk"),
        params=params,
    )

    user.set_registration_keys(k_hardened, k_kek, k_mac, master_key)

    registration_info = {
        "AID": aid,
        "Cmk": c_mk,
        "Nmk": n_mk,
        "Kmac": k_mac,
    }
    return k, registration_info


def account_register(user: User, device: Device, server: CloudServer,
                     params: E2EECSParameters) -> AccountRegistrationOutput:
    k, registration_info = prepare_registration(user, params)
    aid = registration_info["AID"]
    c_mk, n_mk, k_mac = (registration_info[key] for key in ("Cmk", "Nmk", "Kmac"))
    device.store_secret(aid, k)
    server.store_account_registration(aid, c_mk, n_mk, k_mac)
    communication_bytes = measure_payload_bytes(registration_info)

    return AccountRegistrationOutput(
        aid=aid,
        c_mk=c_mk,
        n_mk=n_mk,
        k_mac=k_mac,
        registration_info=registration_info,
        communication_bytes=communication_bytes,
    )
