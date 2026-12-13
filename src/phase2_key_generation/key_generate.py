"""E2EECS Phase 2 KeyGenerate implementation."""

from dataclasses import dataclass
from typing import Any, Dict

from src.benchmark.communication import sum_payloads_bytes
from src.common.crypto_primitives import (
    enc_decrypt,
    enc_encrypt,
    group_pow,
    h3_to_key,
    mac_tag,
    mac_verify,
    prf,
    random_scalar,
    senc_decrypt,
)
from src.common.parameters import E2EECSParameters
from src.common.serialization import from_bytes
from src.entities.cloud_server import CloudServer
from src.entities.user import User


@dataclass
class KeyGenerationOutput:
    """Outputs produced by E2EECS Phase 2 KeyGenerate."""

    aid: str
    sid: str
    k1_public: int
    k2_public: int
    t1: bytes
    t2: bytes
    encrypted_master_key_payload: Dict[str, Any]
    session_key: bytes
    master_key: bytes
    communication_bytes: int


def key_generate(
    user: User,
    server: CloudServer,
    params: E2EECSParameters,
) -> KeyGenerationOutput:
    """Run mutual authentication and session-key generation with the server."""

    aid = user.state.aid
    k_hardened = user.state.k_hardened
    if k_hardened is None:
        raise ValueError("k_hardened is missing; run PRFKeyRec or AccountRegister first.")

    k_kek = prf(k_hardened, "kek", params)
    k_mac = prf(k_hardened, "mac", params)
    k_verify = prf(k_hardened, "verify", params)

    reg = server.get_account_registration(aid)
    server_k_mac = reg["Kmac"]
    c_mk = reg["Cmk"]
    n_mk = reg["Nmk"]

    r1 = random_scalar(params)
    k1_public = group_pow(params.group_generator, r1, params)
    r2 = random_scalar(params)
    k2_public = group_pow(params.group_generator, r2, params)

    st1 = (aid, server.state.sid, k1_public, k2_public)
    t1 = mac_tag(k_mac, st1, params)
    st2 = (server.state.sid, aid, k1_public, k2_public)
    t2 = mac_tag(server_k_mac, st2, params)

    if not mac_verify(k_mac, st2, t2, params):
        raise ValueError("user-side verification of server authenticator failed.")
    if not mac_verify(server_k_mac, st1, t1, params):
        raise ValueError("server-side verification of user authenticator failed.")

    sk_user_group = group_pow(k2_public, r1, params)
    sk_server_group = group_pow(k1_public, r2, params)
    if sk_user_group != sk_server_group:
        raise ValueError("session key agreement failed.")

    session_key = sk_user_group.to_bytes(params.group_element_length_bytes, "big")
    server.store_session_key(aid, session_key, server_k_mac)

    cmk_prime = enc_encrypt(
        key=h3_to_key(sk_server_group, params),
        plaintext_obj={"Cmk": c_mk, "Nmk": n_mk},
        params=params,
        aad=(aid, server.state.sid, "mk-return"),
    )

    plaintext_bytes = enc_decrypt(
        key=h3_to_key(sk_user_group, params),
        ciphertext_obj=cmk_prime,
        params=params,
        aad=(aid, server.state.sid, "mk-return"),
    )
    payload = from_bytes(plaintext_bytes)
    c_mk_recovered = payload["Cmk"]
    n_mk_recovered = payload["Nmk"]

    master_key = senc_decrypt(
        key=k_kek,
        ciphertext=c_mk_recovered,
        nonce=n_mk_recovered,
        aad=(aid, "mk"),
        params=params,
    )

    user.set_key_generation_state(
        k_hardened=k_hardened,
        k_kek=k_kek,
        k_mac=k_mac,
        k_verify=k_verify,
        master_key=master_key,
        session_key=session_key,
        sid=server.state.sid,
    )

    m1 = {"AID": aid}
    m2 = {"SID": server.state.sid}
    m3 = {"K1": k1_public}
    m4 = {"K2": k2_public}
    m5 = {"T1": t1}
    m6 = {"T2": t2}
    m7 = {"Cmk_prime": cmk_prime}
    communication_bytes = sum_payloads_bytes([m1, m2, m3, m4, m5, m6, m7])

    return KeyGenerationOutput(
        aid=aid,
        sid=server.state.sid,
        k1_public=k1_public,
        k2_public=k2_public,
        t1=t1,
        t2=t2,
        encrypted_master_key_payload=cmk_prime,
        session_key=session_key,
        master_key=master_key,
        communication_bytes=communication_bytes,
    )
