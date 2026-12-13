"""Key derivation for the Phase 4 keyword envelope (KC)."""
from src.common.crypto_primitives import h3_to_key


def keyword_envelope_key(session_key, params):
    if not isinstance(session_key, bytes) or len(session_key) != params.group_element_length_bytes:
        raise ValueError("KeywordSearch requires the encoded session group element SK")
    return h3_to_key(int.from_bytes(session_key, "big"), params)
