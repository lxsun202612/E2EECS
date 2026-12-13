"""E2EECS Phase 4 KeywordSearch implementation."""

from dataclasses import dataclass
from typing import Any, Dict, List

from src.benchmark.communication import sum_payloads_bytes
from src.common.search_key import keyword_envelope_key
from src.common.crypto_primitives import enc_decrypt, enc_encrypt, prf
from src.common.parameters import E2EECSParameters
from src.common.serialization import from_bytes
from src.entities.cloud_server import CloudServer
from src.entities.user import User


@dataclass
class KeywordSearchOutput:
    """Outputs produced by E2EECS Phase 4 KeywordSearch."""

    aid: str
    sid: str
    keyword: str
    keyword_token: Dict[str, Any]
    result_identifiers: List[str]
    verification_tag: bytes
    file_key_records: Dict[str, Any]
    file_records: Dict[str, Any]
    response_payload: Dict[str, Any]
    communication_bytes: int


def _decrypt_index_payload(
    key: bytes,
    ciphertext_obj: dict,
    params: E2EECSParameters,
    aad: object,
) -> list:
    payload = from_bytes(enc_decrypt(key=key, ciphertext_obj=ciphertext_obj, params=params, aad=aad))
    if not isinstance(payload, list):
        raise ValueError("encrypted index payload must decrypt to a list.")
    return payload


def _strip_padding(values: List[Any]) -> List[Any]:
    return [value for value in values if value != "__PAD__"]


def _recover_identifiers_from_large_set(
    keyword: str,
    key: bytes,
    params: E2EECSParameters,
    root_ciphertext: dict,
    array: Dict[str, Any],
) -> List[str]:
    identifiers: List[str] = []
    pending = _strip_padding(
        _decrypt_index_payload(key, root_ciphertext, params, (keyword, "root-pointers"))
    )

    while pending:
        pointer = pending.pop(0)
        if pointer == "__PAD__":
            continue
        if pointer not in array:
            raise KeyError(f"array pointer not found: {pointer}")
        block = array[pointer]
        kind = block["kind"]
        ciphertext = block["ciphertext"]

        if kind == "id-block":
            ids = _decrypt_index_payload(key, ciphertext, params, (keyword, "id-block", pointer))
            identifiers.extend(_strip_padding(ids))
        elif kind == "pointer-block":
            next_pointers = _decrypt_index_payload(
                key,
                ciphertext,
                params,
                (keyword, "pointer-block", pointer),
            )
            pending.extend(_strip_padding(next_pointers))
        else:
            raise ValueError(f"unsupported array block kind: {kind}")

    return identifiers


def keyword_search(
    user: User,
    server: CloudServer,
    params: E2EECSParameters,
    keyword: str,
) -> KeywordSearchOutput:
    """Search one keyword over the encrypted index and return encrypted files."""

    if not isinstance(keyword, str) or not keyword:
        raise ValueError("keyword must be a non-empty string.")
    if user.state.master_key is None:
        raise ValueError("master_key is missing; run KeyGenerate before KeywordSearch.")
    if user.state.session_key is None:
        raise ValueError("session_key is missing; run KeyGenerate before KeywordSearch.")
    if user.state.sid is None:
        raise ValueError("sid is missing; run KeyGenerate before KeywordSearch.")

    aid = user.state.aid
    sid = user.state.sid
    master_key = user.state.master_key
    session_key = user.state.session_key

    k1 = prf(master_key, ("1", keyword), params)
    k2 = prf(master_key, ("2", keyword), params)
    keyword_token = enc_encrypt(
        key=keyword_envelope_key(session_key, params),
        plaintext_obj={"K1": k1, "K2": k2},
        params=params,
        aad=(aid, sid, keyword, "search-keys"),
    )
    request_payload = {"AID": aid, "KC": keyword_token}

    session = server.get_session_key(aid)
    if session["SID"] != sid:
        raise ValueError("server session SID does not match user SID.")

    plaintext_bytes = enc_decrypt(
        key=keyword_envelope_key(session["SK"], params),
        ciphertext_obj=keyword_token,
        params=params,
        aad=(aid, sid, keyword, "search-keys"),
    )
    token_payload = from_bytes(plaintext_bytes)
    k1_server = token_payload["K1"]
    k2_server = token_payload["K2"]

    label = prf(k1_server, 0, params)
    label_key = label.hex()
    encrypted_index = server.get_encrypted_index()
    dictionary = encrypted_index["D"]
    array = encrypted_index["A"]
    if label_key not in dictionary:
        raise KeyError("keyword not found in encrypted dictionary.")

    entry = dictionary[label_key]
    verification_tag = entry["tag"]
    kind = entry["kind"]
    ciphertext = entry["ciphertext"]

    if kind == "small":
        padded_ids = _decrypt_index_payload(k2_server, ciphertext, params, (keyword, "small-set"))
        result_identifiers = _strip_padding(padded_ids)
    elif kind == "large":
        result_identifiers = _recover_identifiers_from_large_set(
            keyword=keyword,
            key=k2_server,
            params=params,
            root_ciphertext=ciphertext,
            array=array,
        )
    else:
        raise ValueError(f"unsupported dictionary entry kind: {kind}")

    result_identifiers = sorted(set(result_identifiers))
    file_key_records: Dict[str, Any] = {}
    file_records: Dict[str, Any] = {}
    for identifier in result_identifiers:
        if not server.check_file_owner(aid, sid, identifier):
            raise ValueError(f"ownership check failed for identifier: {identifier}")
        payload = server.get_uploaded_file_payload(aid, sid, identifier)
        file_key_records[identifier] = payload["file_key_record"]
        file_records[identifier] = payload["file_record"]

    response_payload = {
        "FIDs": result_identifiers,
        "T_prime": verification_tag,
        "file_key_records": file_key_records,
        "file_records": file_records,
    }
    communication_bytes = sum_payloads_bytes([request_payload, response_payload])

    return KeywordSearchOutput(
        aid=aid,
        sid=sid,
        keyword=keyword,
        keyword_token=keyword_token,
        result_identifiers=result_identifiers,
        verification_tag=verification_tag,
        file_key_records=file_key_records,
        file_records=file_records,
        response_payload=response_payload,
        communication_bytes=communication_bytes,
    )
