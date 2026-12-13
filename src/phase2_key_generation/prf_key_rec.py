"""E2EECS Phase 2 PRFKeyRec implementation."""

from dataclasses import dataclass

from src.benchmark.communication import sum_payloads_bytes
from src.common.crypto_primitives import (
    H,
    group_pow,
    h1_to_group,
    h2_to_key,
    random_bytes,
    random_invertible_scalar,
    scalar_inv,
    xor_bytes,
)
from src.common.parameters import E2EECSParameters
from src.entities.device import Device
from src.entities.user import User


@dataclass
class PRFKeyRecoveryOutput:
    """Outputs produced by E2EECS Phase 2 PRFKeyRec."""

    aid: str
    k_hardened: bytes
    pw_blinded: int
    commitment: bytes
    r_ct: bytes
    r_dv: bytes
    sas_checksum: bytes
    device_response: int
    communication_bytes: int


def prf_key_recovery(
    user: User,
    device: Device,
    params: E2EECSParameters,
) -> PRFKeyRecoveryOutput:
    """Recover the hardened password K through the PRFKeyRec flow."""

    aid = user.state.aid
    password = user.state.password

    r = random_invertible_scalar(params)
    base = h1_to_group(aid, password, params=params)
    pw_prime = group_pow(base, r, params)

    r_ct = random_bytes(params.sas_length_bytes)
    _require_sas_length("RCT", r_ct, params)
    s = random_bytes(params.key_length_bytes)
    commitment = H(pw_prime, r_ct, s, params=params)

    r_dv = random_bytes(params.sas_length_bytes)
    _require_sas_length("RDV", r_dv, params)
    sas_checksum = xor_bytes(r_ct, r_dv)
    _require_sas_length("SumCT", sas_checksum, params)

    commitment_check = H(pw_prime, r_ct, s, params=params)
    device_checksum = xor_bytes(r_ct, r_dv)
    _require_sas_length("SumDV", device_checksum, params)
    if commitment_check != commitment or device_checksum != sas_checksum:
        raise ValueError("PRFKeyRec commitment or SAS checksum verification failed.")

    k = device.get_secret(aid)
    u_prime = group_pow(pw_prime, k, params)

    r_inv = scalar_inv(r, params)
    u_value = group_pow(u_prime, r_inv, params)
    k_hardened = h2_to_key(aid, password, u_value, params=params)
    user.set_recovered_hardened_password(k_hardened)

    m1 = {"PW_prime": pw_prime, "Com": commitment}
    m2 = {"RDV": r_dv}
    m3 = {"RCT": r_ct, "s": s}
    m4 = {"SumCT": sas_checksum}
    m5 = {"U_prime": u_prime}
    communication_bytes = sum_payloads_bytes([m1, m2, m3, m4, m5])

    return PRFKeyRecoveryOutput(
        aid=aid,
        k_hardened=k_hardened,
        pw_blinded=pw_prime,
        commitment=commitment,
        r_ct=r_ct,
        r_dv=r_dv,
        sas_checksum=sas_checksum,
        device_response=u_prime,
        communication_bytes=communication_bytes,
    )


def _require_sas_length(name: str, value: bytes, params: E2EECSParameters) -> None:
    """Ensure PRFKeyRec SAS values match the configured capacity."""

    if len(value) != params.sas_length_bytes:
        raise ValueError(f"{name} length must be {params.sas_length_bytes} bytes, got {len(value)}.")
