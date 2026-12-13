"""Validate CSS use of the shared dynamic SecurityProfile."""

from __future__ import annotations

import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.related_work.css import (
    css_h2,
    css_mac,
    css_mac_verify,
    css_prf,
    fresh_states,
    key_generate_transcript,
    mk_associated_data,
    setup,
)
from src.common.crypto_primitives import h2_to_key, mac_tag, prf, random_bytes, senc_decrypt, senc_encrypt


EXPECTED = {
    128: ("AES-128-GCM", 16, "SHA-256", 16, 16, 16, 2048, 2047),
    256: ("AES-256-GCM", 32, "SHA-256", 32, 32, 32, 3072, 3071),
    512: ("AES-256-GCM", 32, "SHA-512", 64, 64, 64, 4096, 4095),
}


def main() -> None:
    rows = []
    for security_parameter, expected in EXPECTED.items():
        pp = setup(security_parameter)
        params = pp.params
        actual = (
            params.profile.aes_algorithm,
            params.aes_key_length_bytes,
            params.hash_algorithm,
            params.derived_key_length_bytes,
            params.prf_output_length_bytes,
            params.hmac_tag_length_bytes,
            params.group_modulus_bits,
            params.exponent_length_bits,
        )
        if actual != expected:
            raise AssertionError(f"CSS profile mismatch for lambda={security_parameter}: {actual}")
        if params.aes_nonce_length_bytes != 12 or params.aes_gcm_tag_length_bytes != 16:
            raise AssertionError("CSS AES-GCM nonce/tag lengths are invalid.")
        if params.group_generator != 2 or params.sas_length_bytes != 4:
            raise AssertionError("shared generator/SAS profile changed unexpectedly.")
        if pp.session_identifier_length_bytes != 16:
            raise AssertionError("CSS sidl must remain an independent fixed 16-byte parameter.")

        key_material = random_bytes(params.derived_key_length_bytes)
        nonce = random_bytes(params.aes_nonce_length_bytes)
        plaintext = random_bytes(params.derived_key_length_bytes)
        ciphertext = senc_encrypt(key_material, plaintext, nonce, b"CSS-profile-test", params)
        if senc_decrypt(key_material, ciphertext, nonce, b"CSS-profile-test", params) != plaintext:
            raise AssertionError("CSS profile AES-GCM round trip failed.")
        user, _ = fresh_states()
        if css_h2(user.aid, user.password, 2, pp) != h2_to_key(user.aid, user.password, 2, params=params):
            raise AssertionError("CSS h2 is not the shared E2EECS primitive.")
        if css_prf(key_material, "kek", pp) != prf(key_material, "kek", params):
            raise AssertionError("CSS PRF is not the shared E2EECS primitive.")
        if mk_associated_data(user.aid, pp) != (user.aid, "mk"):
            raise AssertionError("CSS SEnc associated data differs from the common paper tuple.")
        transcript = key_generate_transcript(user.aid, 2, b"sid", 2, pp)
        tag = css_mac(key_material, transcript, pp)
        if len(tag) != params.hmac_tag_length_bytes or not css_mac_verify(key_material, transcript, tag, pp):
            raise AssertionError("CSS profile HMAC validation failed.")
        if tag != mac_tag(key_material, transcript, params):
            raise AssertionError("CSS MAC is not the shared E2EECS primitive.")

        rows.append(
            {
                "lambda": security_parameter,
                "aes_algorithm": params.profile.aes_algorithm,
                "aes_key_bytes": params.aes_key_length_bytes,
                "hash_algorithm": params.hash_algorithm,
                "derived_key_bytes": params.derived_key_length_bytes,
                "prf_output_bytes": params.prf_output_length_bytes,
                "hmac_tag_bytes": params.hmac_tag_length_bytes,
                "modp_modulus_bits": params.group_modulus_bits,
                "group_element_serialized_bytes": params.group_element_length_bytes,
                "exponent_bits": params.exponent_length_bits,
                "nonce_bytes": params.aes_nonce_length_bytes,
                "aes_tag_bytes": params.aes_gcm_tag_length_bytes,
                "sid_bytes": pp.session_identifier_length_bytes,
                "generator": params.group_generator,
                "css_sas_bytes": 0,
                "aes_round_trip": "passed",
                "hmac_verification": "passed",
                "shared_black_primitives": "passed",
            }
        )
    print(json.dumps({"validation": "passed", "profiles": rows}, indent=2))


if __name__ == "__main__":
    main()
