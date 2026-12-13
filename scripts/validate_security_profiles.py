"""Validate configured E2EECS security profiles with tiny local checks."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from device_service.protocol import DeviceProtocolState  # noqa: E402
from src.common.crypto_primitives import (  # noqa: E402
    derive_aes_key,
    hkdf_derive,
    mac_tag,
    mac_verify,
    prf,
    random_bytes,
    random_invertible_scalar,
    random_scalar,
    senc_decrypt,
    senc_encrypt,
)
from src.common.parameters import device_profile_payload, get_security_profile  # noqa: E402
from src.entities.cloud_server import CloudServer  # noqa: E402
from src.entities.device import Device  # noqa: E402
from src.entities.user import User  # noqa: E402
from src.phase1_account_registration import account_register, setup  # noqa: E402
from src.phase2_key_generation import key_generate, prf_key_recovery  # noqa: E402
from src.phase3_data_encryption import build_enc_index, file_upload  # noqa: E402
from src.phase4_data_retrieval import keyword_search  # noqa: E402


EXPECTED = {
    128: {
        "aes_algorithm": "AES-128-GCM",
        "aes_key_length_bytes": 16,
        "hash_algorithm": "SHA-256",
        "prf_output_length_bytes": 16,
        "hmac_tag_length_bytes": 16,
        "group_modulus_bits": 2048,
        "exponent_length_bits": 2047,
    },
    256: {
        "aes_algorithm": "AES-256-GCM",
        "aes_key_length_bytes": 32,
        "hash_algorithm": "SHA-256",
        "prf_output_length_bytes": 32,
        "hmac_tag_length_bytes": 32,
        "group_modulus_bits": 3072,
        "exponent_length_bits": 3071,
    },
    512: {
        "aes_algorithm": "AES-256-GCM",
        "aes_key_length_bytes": 32,
        "hash_algorithm": "SHA-512",
        "prf_output_length_bytes": 64,
        "hmac_tag_length_bytes": 64,
        "group_modulus_bits": 4096,
        "exponent_length_bits": 4095,
    },
}


def main() -> None:
    for security_parameter in (128, 256, 512):
        _validate_one_profile(security_parameter)
    _expect_rejected_security_parameter()
    print("ALL SECURITY PROFILE VALIDATION TESTS PASSED")


def _validate_one_profile(security_parameter: int) -> None:
    params = setup(security_parameter)
    profile = get_security_profile(security_parameter)
    expected = EXPECTED[security_parameter]

    assert profile.aes_algorithm == expected["aes_algorithm"]
    assert params.aes_key_length_bytes == expected["aes_key_length_bytes"]
    assert params.aes_nonce_length_bytes == 12
    assert params.aes_gcm_tag_length_bytes == 16
    assert params.hash_algorithm == expected["hash_algorithm"]
    assert params.hkdf_hash_algorithm == expected["hash_algorithm"]
    assert params.prf_hash_algorithm == expected["hash_algorithm"]
    assert params.hmac_hash_algorithm == expected["hash_algorithm"]
    assert params.derived_key_length_bytes == expected["prf_output_length_bytes"]
    assert params.prf_output_length_bytes == expected["prf_output_length_bytes"]
    assert params.hmac_tag_length_bytes == expected["hmac_tag_length_bytes"]
    assert params.group_modulus_bits == expected["group_modulus_bits"]
    assert params.group_prime.bit_length() == expected["group_modulus_bits"]
    assert params.group_generator == 2
    assert params.exponent_length_bits == expected["exponent_length_bits"]
    assert params.sas_capacity_bits == 32
    assert params.sas_length_bytes == 4

    max_exponent_bits = _validate_exponent_sampling(params)
    _validate_aes_hmac_prf_hkdf(params)
    _validate_protocol_phases(params)
    _validate_device_profile_consistency(params)

    print(
        "PASS "
        f"lambda={security_parameter} "
        f"aes={profile.aes_algorithm} "
        f"hash={params.hash_algorithm} "
        f"modp={params.group_modulus_bits} "
        f"exponent_bits={params.exponent_length_bits} "
        f"sampled_exponent_max_bits={max_exponent_bits} "
        "sas_bytes=4"
    )


def _validate_exponent_sampling(params) -> int:
    max_bit_length = 0
    for _ in range(12):
        scalar = random_scalar(params)
        invertible = random_invertible_scalar(params)
        q = (params.group_prime - 1) // 2
        assert 1 <= scalar < q
        assert 1 <= invertible < q
        assert scalar.bit_length() <= params.exponent_length_bits
        assert invertible.bit_length() <= params.exponent_length_bits
        max_bit_length = max(max_bit_length, scalar.bit_length(), invertible.bit_length())
    return max_bit_length


def _validate_aes_hmac_prf_hkdf(params) -> None:
    key_material = random_bytes(params.key_length_bytes)
    nonce = random_bytes(params.nonce_length_bytes)
    aad = ("profile-validation", params.security_parameter)
    plaintext = b"E2EECS security profile validation"

    aes_key = derive_aes_key(key_material, aad, params)
    assert len(aes_key) == params.aes_key_length_bytes
    ciphertext = senc_encrypt(key_material, plaintext, nonce, aad, params)
    assert len(ciphertext) == len(plaintext) + params.aes_gcm_tag_length_bytes
    recovered = senc_decrypt(key_material, ciphertext, nonce, aad, params)
    assert recovered == plaintext

    tag = mac_tag(key_material, aad, params)
    assert len(tag) == params.hmac_tag_length_bytes
    assert mac_verify(key_material, aad, tag, params)
    assert not mac_verify(key_material, ("tampered", aad), tag, params)

    prf_output = prf(key_material, aad, params)
    assert len(prf_output) == params.prf_output_length_bytes
    derived = hkdf_derive(key_material, aad, params)
    assert len(derived) == params.derived_key_length_bytes


def _validate_protocol_phases(params) -> None:
    user = User(f"alice-{params.security_parameter}@example.com", "password123")
    device = Device()
    server = CloudServer()

    account_output = account_register(user, device, server, params)
    expected_k_hardened = user.state.k_hardened
    assert expected_k_hardened is not None
    assert len(account_output.n_mk) == params.nonce_length_bytes
    assert len(account_output.k_mac) == params.prf_output_length_bytes

    prf_output = prf_key_recovery(user, device, params)
    assert prf_output.k_hardened == expected_k_hardened
    assert len(prf_output.r_ct) == 4
    assert len(prf_output.r_dv) == 4
    assert len(prf_output.sas_checksum) == 4

    key_output = key_generate(user, server, params)
    assert len(key_output.session_key) == params.group_element_length_bytes
    assert pow(int.from_bytes(key_output.session_key, "big"), (params.group_prime-1)//2, params.group_prime) == 1
    assert len(key_output.t1) == params.hmac_tag_length_bytes
    assert len(key_output.t2) == params.hmac_tag_length_bytes

    db_mapping = {"alpha": ["doc-1.txt", "doc-2.txt"], "beta": ["doc-2.txt"]}
    for identifier in sorted({identifier for ids in db_mapping.values() for identifier in ids}):
        file_upload(
            user=user,
            server=server,
            params=params,
            identifier=identifier,
            file_content=("content-" + identifier).encode("utf-8"),
        )

    index_output = build_enc_index(user, server, params, db_mapping, b=1, B=2)
    assert index_output.number_of_keywords == 2
    assert index_output.number_of_pairs == 3
    search_output = keyword_search(user, server, params, "alpha")
    assert search_output.result_identifiers == ["doc-1.txt", "doc-2.txt"]


def _validate_device_profile_consistency(params) -> None:
    state = DeviceProtocolState()
    payload = {
        "aid": f"alice-{params.security_parameter}@example.com",
        "k": str(random_scalar(params)),
        **device_profile_payload(params),
    }
    initialized = state.initialize(payload)
    assert initialized["success"] is True

    mismatch = dict(payload)
    mismatch["profile_name"] = "mismatched-profile"
    try:
        state.initialize(mismatch)
    except ValueError:
        return
    raise AssertionError("Device profile mismatch was not rejected.")


def _expect_rejected_security_parameter() -> None:
    try:
        setup(192)
    except ValueError:
        return
    raise AssertionError("unsupported security parameter 192 was not rejected.")


if __name__ == "__main__":
    main()
