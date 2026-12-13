"""Validate corrected CSS party roles, timing coverage, and field-level communication."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.related_work.css import (  # noqa: E402
    account_register,
    fresh_states,
    key_generate,
    prf_key_rec,
    setup,
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("results_local/css_test"))
    return parser.parse_args()


def _module_bytes(result) -> int:
    return sum(message.message_bytes for message in result.messages)


def validate_profile(security_parameter: int) -> dict[str, object]:
    pp = setup(security_parameter)
    params = pp.params
    user, server = fresh_states()
    if server.AR or server.SR:
        raise AssertionError("fresh CSS server state is not empty.")
    registration = account_register(user, server, pp)
    recovery = prf_key_rec(user, server, pp)
    keygen = key_generate(user, server, pp)
    if not all(item.correctness_passed for item in (registration, recovery, keygen)):
        raise AssertionError("corrected CSS protocol correctness failed.")
    if any(item.user_elapsed_ns <= 0 or item.server_elapsed_ns <= 0 for item in (registration, recovery, keygen)):
        raise AssertionError("corrected CSS omitted User or Server timing.")
    account = server.AR[user.aid]
    registration_fields = dict(registration.messages[0].fields)
    if "k" not in registration_fields or account.k <= 0:
        raise AssertionError("CSS registration did not transmit/store k.")
    exponent_bytes = (params.exponent_length_bits + 7) // 8
    if registration_fields["k"] != exponent_bytes:
        raise AssertionError("CSS registration k has the wrong fixed width.")
    aid_bytes = len(user.aid.encode("utf-8"))
    cmk_bytes = params.derived_key_length_bytes + params.aes_gcm_tag_length_bytes
    expected = {
        "AccountRegister": aid_bytes + exponent_bytes + cmk_bytes + params.aes_nonce_length_bytes + params.hmac_tag_length_bytes,
        "PRFKeyRec": aid_bytes + 2 * params.group_element_length_bytes + pp.session_identifier_length_bytes,
        "KeyGenerate": params.hmac_tag_length_bytes + cmk_bytes + params.aes_nonce_length_bytes,
    }
    actual = {
        "AccountRegister": _module_bytes(registration),
        "PRFKeyRec": _module_bytes(recovery),
        "KeyGenerate": _module_bytes(keygen),
    }
    if actual != expected:
        raise AssertionError(f"CSS field accounting differs: actual={actual}, expected={expected}")
    messages = registration.messages + recovery.messages + keygen.messages
    if any("Device" in (message.sender, message.receiver) for message in messages):
        raise AssertionError("corrected CSS generated a Device message.")
    other_user, other_server = fresh_states()
    if other_user is user or other_server is server or other_server.AR or other_server.SR:
        raise AssertionError("CSS fresh-state isolation failed.")
    return {
        "security_parameter": security_parameter,
        "device_role": "not_applicable",
        "remote_device_called": False,
        "server_stores_k": True,
        "user_timing_complete": True,
        "server_timing_complete": True,
        "state_isolation": "passed",
        "registration_fields": list(registration_fields),
        "sid_bytes": pp.session_identifier_length_bytes,
        "implementation_bytes": actual,
        "theoretical_bytes": expected,
        "communication_match": True,
    }


def main() -> None:
    args = parse_args()
    source = (PROJECT_ROOT / "src/related_work/css.py").read_text(encoding="utf-8")
    if "RemoteDevice" in source or "CSSDeviceState" in source:
        raise AssertionError("corrected CSS still contains a Device implementation reference.")
    result = {
        "validation": "passed",
        "profiles": [validate_profile(value) for value in (128, 256, 512)],
        "css_device": "not_applicable",
        "remote_device_called": False,
    }
    output_dir = args.output_dir
    output_dir.mkdir(parents=True, exist_ok=True)
    output_path = output_dir / "css_cost_accounting_validation.json"
    output_path.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    result["output"] = str(output_path)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
