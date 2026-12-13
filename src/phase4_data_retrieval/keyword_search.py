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
    return [value for value in values if value is not None]


def _recover_identifiers_from_large_set(
    label: str,
    key: bytes,
    params: E2EECSParameters,
    root_ciphertext: dict,
    array: Dict[str, Any],
) -> List[str]:
    identifiers: List[str] = []
    pending = _strip_padding(
        _decrypt_index_payload(key, root_ciphertext, params, (label, "root-pointers"))
    )

    seen = set()
    while pending:
        pointer = pending.pop()
        if pointer in seen:
            raise ValueError("duplicate or cyclic index pointer")
        seen.add(pointer)
        if pointer not in array:
            raise KeyError(f"array pointer not found: {pointer}")
        block = array[pointer]
        kind = block["kind"]
        ciphertext = block["ciphertext"]

        if kind == "id-block":
            ids = _decrypt_index_payload(key, ciphertext, params, (label, "id-block", pointer))
            identifiers.extend(_strip_padding(ids))
        elif kind == "pointer-block":
            next_pointers = _decrypt_index_payload(
                key,
                ciphertext,
                params,
                (label, "pointer-block", pointer),
            )
            pending.extend(_strip_padding(next_pointers))
        else:
            raise ValueError(f"unsupported array block kind: {kind}")

    return identifiers


def keyword_request(user: User, params: E2EECSParameters, keyword: str) -> dict:
    """Client: send only the account identifier and encrypted keyword keys."""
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
        aad=(aid, sid, "search-keys"),
    )
    return {"AID": aid, "KC": keyword_token}


def lookup_index(request, aid, sid, session_key, params, dictionary, array):
    """Server: recover the posting list without access to the plaintext keyword."""
    if request["AID"] != aid:
        raise ValueError("account does not match the authenticated session")
    keyword_token = request["KC"]
    plaintext_bytes = enc_decrypt(
        key=keyword_envelope_key(session_key, params),
        ciphertext_obj=keyword_token,
        params=params,
        aad=(aid, sid, "search-keys"),
    )
    token_payload = from_bytes(plaintext_bytes)
    k1_server = token_payload["K1"]
    k2_server = token_payload["K2"]

    label = prf(k1_server, 0, params)
    label_key = label.hex()
    entry = dictionary[label_key]
    verification_tag = entry["tag"]
    kind = entry["kind"]
    ciphertext = entry["ciphertext"]

    if kind == "small":
        padded_ids = _decrypt_index_payload(k2_server, ciphertext, params, (label_key, "small-set"))
        result_identifiers = _strip_padding(padded_ids)
    elif kind == "large":
        result_identifiers = _recover_identifiers_from_large_set(
            label=label_key,
            key=k2_server,
            params=params,
            root_ciphertext=ciphertext,
            array=array,
        )
    else:
        raise ValueError(f"unsupported dictionary entry kind: {kind}")

    result_identifiers = sorted(set(result_identifiers))
    return result_identifiers, verification_tag


def search_local_index(user, server, params, request):
    session = server.get_session_key(user.state.aid)
    if session["SID"] != user.state.sid:
        raise ValueError("server session SID does not match user SID.")
    index = server.get_encrypted_index()
    return lookup_index(request, session["AID"], session["SID"], session["SK"],
                        params, index["D"], index["A"])


def search_output(user, keyword, request, response):
    return KeywordSearchOutput(
        aid=user.state.aid,
        sid=user.state.sid,
        keyword=keyword,
        keyword_token=request["KC"],
        result_identifiers=response["FIDs"],
        verification_tag=response["T_prime"],
        file_key_records=response["file_key_records"],
        file_records=response["file_records"],
        response_payload=response,
        communication_bytes=sum_payloads_bytes([request, response]),
    )


def keyword_search(
    user: User,
    server: CloudServer,
    params: E2EECSParameters,
    keyword: str,
) -> KeywordSearchOutput:
    """Search one keyword over the encrypted index and return encrypted files."""

    request_payload = keyword_request(user, params, keyword)
    result_identifiers, verification_tag = search_local_index(user, server, params, request_payload)
    aid, sid = user.state.aid, user.state.sid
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
    return search_output(user, keyword, request_payload, response_payload)
