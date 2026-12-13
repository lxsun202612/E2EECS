"""Run CSS correctness, length, and tamper-rejection validation."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from cryptography.exceptions import InvalidTag

from src.common.crypto_primitives import senc_decrypt
from src.related_work.css import (
    CSSKeyGenerateResponse,
    account_register,
    account_register_server_step,
    account_register_user_step,
    css_mac,
    fresh_states,
    key_generate,
    key_generate_server_step,
    key_generate_transcript,
    key_generate_user_finish,
    key_generate_user_start,
    mk_associated_data,
    prf_key_rec,
    prf_key_rec_server_step,
    prf_key_rec_user_finish,
    prf_key_rec_user_start,
    setup,
)


def _mutate_bytes(value: bytes) -> bytes:
    if not value:
        raise ValueError("cannot mutate an empty byte string.")
    return bytes([value[0] ^ 1]) + value[1:]


def _expect_rejection(action, name: str) -> None:
    try:
        action()
    except (ValueError, InvalidTag):
        return
    raise AssertionError(f"CSS tamper test did not reject {name}.")


def _full_protocol(security_parameter: int) -> dict[str, object]:
    pp = setup(security_parameter)
    user, server = fresh_states()
    registration = account_register(user, server, pp)
    recovery = prf_key_rec(user, server, pp)
    keygen = key_generate(user, server, pp)
    if not all((registration.correctness_passed, recovery.correctness_passed, keygen.correctness_passed)):
        raise AssertionError(f"CSS protocol correctness failed for lambda={security_parameter}.")
    if user.K != user.registration_K or user.Kmk != user.registration_Kmk:
        raise AssertionError("CSS recovered secret does not match registration state.")
    exponent_width = (pp.params.exponent_length_bits + 7) // 8
    account = server.AR[user.aid]
    if len(account.k.to_bytes(exponent_width, "big")) != exponent_width:
        raise AssertionError("CSS exponent serialization width is invalid.")
    if user.PW_blinded is None or user.U_prime is None:
        raise AssertionError("CSS recovery group state is missing.")
    if len(user.PW_blinded.to_bytes(pp.params.group_element_length_bytes, "big")) != pp.params.group_element_length_bytes:
        raise AssertionError("CSS PW' serialization width is invalid.")
    if len(user.U_prime.to_bytes(pp.params.group_element_length_bytes, "big")) != pp.params.group_element_length_bytes:
        raise AssertionError("CSS U' serialization width is invalid.")
    if user.SID is None or len(user.SID) != pp.session_identifier_length_bytes:
        raise AssertionError("CSS SID serialization width does not match sidl.")
    messages = registration.messages + recovery.messages + keygen.messages
    if any(message.channel != "normal" for message in messages):
        raise AssertionError("CSS produced a non-normal channel message.")
    if any("Device" in (message.sender, message.receiver) for message in messages):
        raise AssertionError("CSS produced an interactive Device message.")
    expected_fields = {
        "RI": ("AID", "k", "Cmk", "Nmk", "Kmac"),
        "AID_PW_prime": ("AID", "PW_prime"),
        "SID_U_prime": ("SID", "U_prime"),
        "T1": ("T1",),
        "Cmk_Nmk": ("Cmk", "Nmk"),
    }
    for message in messages:
        if tuple(name for name, _ in message.fields) != expected_fields[message.message_name]:
            raise AssertionError(f"CSS message fields differ from the protocol: {message.message_name}")
    return {
        "lambda": security_parameter,
        "account_register": "passed",
        "prf_key_rec_K_match": "passed",
        "key_generate_Kmk_match": "passed",
        "group_element_bytes": pp.params.group_element_length_bytes,
        "exponent_bytes": exponent_width,
        "hmac_tag_bytes": pp.params.hmac_tag_length_bytes,
        "sid_bytes": pp.session_identifier_length_bytes,
        "nonce_bytes": pp.params.aes_nonce_length_bytes,
        "aes_tag_bytes": pp.params.aes_gcm_tag_length_bytes,
        "message_count": len(messages),
        "sas_bytes": 0,
        "device_role": "not_applicable",
        "device_interaction_messages": 0,
        "server_stores_k": True,
    }


def _tamper_tests() -> dict[str, str]:
    pp = setup(128)

    wrong_user, wrong_server = fresh_states()
    account_register(wrong_user, wrong_server, pp)
    wrong_user.password = "incorrect-password"
    wrong_recovery = prf_key_rec(wrong_user, wrong_server, pp)
    if wrong_recovery.correctness_passed or wrong_user.K == wrong_user.registration_K:
        raise AssertionError("CSS wrong password recovered the registration K.")
    _expect_rejection(lambda: key_generate(wrong_user, wrong_server, pp), "wrong password")

    user, server = fresh_states()
    account_register(user, server, pp)
    request = prf_key_rec_user_start(user, pp)
    _expect_rejection(lambda: prf_key_rec_server_step(server, replace(request, PW_blinded=1), pp),
                      "identity blinded input")
    changed_group = pow(request.PW_blinded, 2, pp.params.group_modulus)
    response = prf_key_rec_server_step(server, replace(request, PW_blinded=changed_group), pp)
    prf_key_rec_user_finish(user, response, pp)
    _expect_rejection(lambda: key_generate(user, server, pp), "PW_prime")

    user, server = fresh_states()
    account_register(user, server, pp)
    request = prf_key_rec_user_start(user, pp)
    response = prf_key_rec_server_step(server, request, pp)
    _expect_rejection(lambda: prf_key_rec_user_finish(user, replace(response, U_prime=1), pp),
                      "identity server response")
    changed_u = pow(response.U_prime, 2, pp.params.group_modulus)
    prf_key_rec_user_finish(user, replace(response, U_prime=changed_u), pp)
    _expect_rejection(lambda: key_generate(user, server, pp), "U_prime")

    user, server = fresh_states()
    account_register(user, server, pp)
    prf_key_rec(user, server, pp)
    request = key_generate_user_start(user, pp)
    _expect_rejection(
        lambda: key_generate_server_step(server, replace(request, T1=_mutate_bytes(request.T1)), pp),
        "T1",
    )

    user, server = fresh_states()
    account_register(user, server, pp)
    prf_key_rec(user, server, pp)
    request = key_generate_user_start(user, pp)
    response = key_generate_server_step(server, request, pp)
    _expect_rejection(
        lambda: key_generate_user_finish(
            user,
            CSSKeyGenerateResponse(_mutate_bytes(response.Cmk), response.Nmk),
            pp,
        ),
        "Cmk",
    )
    _expect_rejection(
        lambda: key_generate_user_finish(
            user,
            CSSKeyGenerateResponse(response.Cmk, _mutate_bytes(response.Nmk)),
            pp,
        ),
        "Nmk",
    )
    if user.Kkek is None:
        raise AssertionError("CSS Kkek is missing before AAD tamper test.")
    _expect_rejection(
        lambda: senc_decrypt(
            user.Kkek,
            response.Cmk,
            response.Nmk,
            mk_associated_data("mallory@example.com", pp),
            pp.params,
        ),
        "associated data",
    )

    if user.SID is None or user.PW_blinded is None or user.U_prime is None or user.Kmac is None:
        raise AssertionError("CSS transcript state is missing.")
    transcript = key_generate_transcript(user.aid, user.PW_blinded, user.SID, user.U_prime, pp)
    if len(css_mac(user.Kmac, transcript, pp)) != pp.params.hmac_tag_length_bytes:
        raise AssertionError("CSS HMAC tag length is invalid.")
    return {
        "wrong_password": "rejected",
        "modified_PW_prime": "rejected",
        "modified_U_prime": "rejected",
        "modified_T1": "rejected",
        "modified_Cmk": "rejected",
        "modified_Nmk": "rejected",
        "modified_associated_data": "rejected",
    }


def main() -> None:
    profiles = [_full_protocol(value) for value in (128, 256, 512)]
    print(
        json.dumps(
            {
                "validation": "passed",
                "profiles": profiles,
                "tamper_tests": _tamper_tests(),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
