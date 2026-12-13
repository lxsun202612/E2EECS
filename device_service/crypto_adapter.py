"""Adapter from the phone Device service to project crypto primitives."""

from __future__ import annotations

from src.common.crypto_primitives import H, group_pow, random_bytes, xor_bytes
from src.common.parameters import E2EECSParameters, make_parameters


def parameters(security_parameter: int) -> E2EECSParameters:
    """Return the shared E2EECS parameter profile."""

    return make_parameters(security_parameter)


def generate_rdv(params: E2EECSParameters) -> bytes:
    """Generate Device nonce RDV."""

    return random_bytes(params.sas_length_bytes)


def commitment(pw_prime: int, r_ct: bytes, s: bytes, params: E2EECSParameters) -> bytes:
    """Recompute Com' for PRFKeyRec."""

    return H(pw_prime, r_ct, s, params=params)


def checksum(r_ct: bytes, r_dv: bytes) -> bytes:
    """Compute SumDV for PRFKeyRec."""

    return xor_bytes(r_ct, r_dv)


def device_response(pw_prime: int, k: int, params: E2EECSParameters) -> int:
    """Compute U' = PW'^k on the real Device."""

    return group_pow(pw_prime, k, params)
