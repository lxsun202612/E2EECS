"""Dynamic-security-profile implementation of the supplied CSS protocol."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, Iterable, Optional, Tuple

from src.common.crypto_primitives import (
    group_pow,
    h1_to_group,
    is_group_member,
    h2_to_key,
    int_to_bytes,
    mac_tag,
    mac_verify,
    prf,
    random_bytes,
    random_invertible_scalar,
    random_scalar,
    scalar_inv,
    senc_decrypt,
    senc_encrypt,
)
from src.common.parameters import E2EECSParameters, make_parameters


FieldSpec = Tuple[str, str, object]


@dataclass(frozen=True)
class CSSPublicParameters:
    """CSS public parameters backed by the shared SecurityProfile."""

    params: E2EECSParameters
    session_identifier_length_bytes: int = 16


@dataclass
class CSSUserState:
    """Transient CSS user state; secrets are never written to benchmark CSVs."""

    aid: str
    password: str
    K: Optional[bytes] = None
    registration_K: Optional[bytes] = None
    Kkek: Optional[bytes] = None
    Kmac: Optional[bytes] = None
    Kmk: Optional[bytes] = None
    registration_Kmk: Optional[bytes] = None
    SID: Optional[bytes] = None
    PW_blinded: Optional[int] = None
    U_prime: Optional[int] = None
    blinding_scalar: Optional[int] = None


@dataclass(frozen=True)
class CSSAccountRecord:
    """One CSS server account-registration record."""

    k: int
    Cmk: bytes
    Nmk: bytes
    Kmac: bytes


@dataclass
class CSSSessionRecord:
    """One active CSS recovery/key-generation session."""

    aid: str
    SID: bytes
    PW_blinded: int
    U_prime: int


@dataclass
class CSSServerState:
    """CSS cloud-server registration and session tables."""

    AR: Dict[str, CSSAccountRecord] = field(default_factory=dict)
    SR: Dict[bytes, str] = field(default_factory=dict)
    pending: Optional[CSSSessionRecord] = None


@dataclass(frozen=True)
class CSSRegistrationRequest:
    aid: str
    k: int
    Cmk: bytes
    Nmk: bytes
    Kmac: bytes


@dataclass(frozen=True)
class CSSRegistrationComputation:
    """Registration output plus User secrets applied after the timed block."""

    request: CSSRegistrationRequest
    K: bytes
    Kkek: bytes
    Kmac: bytes
    Kmk: bytes


@dataclass(frozen=True)
class CSSRecoveryRequest:
    aid: str
    PW_blinded: int


@dataclass(frozen=True)
class CSSRecoveryResponse:
    SID: bytes
    U_prime: int


@dataclass(frozen=True)
class CSSKeyGenerateRequest:
    T1: bytes


@dataclass(frozen=True)
class CSSKeyGenerateResponse:
    Cmk: bytes
    Nmk: bytes


@dataclass(frozen=True)
class CSSMessageRecord:
    """One logical CSS protocol message without secret field contents."""

    module: str
    message_name: str
    sender: str
    receiver: str
    direction: str
    channel: str
    fields: Tuple[Tuple[str, int], ...]

    @property
    def message_bytes(self) -> int:
        return sum(size for _, size in self.fields)


@dataclass(frozen=True)
class CSSModuleResult:
    """Party computation and logical communication for one CSS module call."""

    module: str
    user_elapsed_ns: int
    server_elapsed_ns: int
    messages: Tuple[CSSMessageRecord, ...]
    correctness_passed: bool
    timing_segments: Tuple[Tuple[str, int], ...] = ()


def setup(security_parameter: int) -> CSSPublicParameters:
    """Create CSS public parameters from the shared dynamic profile."""

    params = make_parameters(security_parameter)
    return CSSPublicParameters(
        params=params,
        # CSS Setup exposes sidl independently of k1/lambda. Use the shared
        # fixed identifier width instead of coupling SID to derived-key size.
        session_identifier_length_bytes=params.identifier_length_bytes,
    )


def _raw_field(kind: str, value: object, pp: CSSPublicParameters) -> bytes:
    if kind in {"text", "label"}:
        if not isinstance(value, str):
            raise TypeError(f"{kind} fields must be strings.")
        return value.encode("utf-8")
    if kind == "bytes":
        if not isinstance(value, bytes):
            raise TypeError("bytes fields must be bytes.")
        return value
    if kind == "group":
        if not isinstance(value, int) or not 1 <= value < pp.params.group_modulus:
            raise ValueError("group fields must be valid non-zero group elements.")
        return int_to_bytes(value, pp.params)
    if kind == "exponent":
        if not isinstance(value, int) or value <= 0:
            raise ValueError("exponent fields must be positive integers.")
        width = (pp.params.exponent_length_bits + 7) // 8
        if value >= 1 << (width * 8):
            raise ValueError("exponent does not fit the active profile width.")
        return value.to_bytes(width, "big")
    raise ValueError(f"unsupported CSS field kind: {kind}")


def css_h1(aid: str, password: str, pp: CSSPublicParameters) -> int:
    """Use the shared E2EECS Hash-to-Group instantiation without an exponentiation."""

    return h1_to_group(aid, password, params=pp.params)


def css_h2(aid: str, password: str, group_element: int, pp: CSSPublicParameters) -> bytes:
    """Use the same h2 instantiation as the non-blue E2EECS primitive."""

    return h2_to_key(aid, password, group_element, params=pp.params)


def css_prf(key: bytes, label: str, pp: CSSPublicParameters) -> bytes:
    """Use the shared profile-selected PRF for the common black operation."""

    return prf(key, label, pp.params)


def css_mac(key: bytes, transcript: object, pp: CSSPublicParameters) -> bytes:
    """Use the shared MAC over the CSS-specific blue transcript fields."""

    return mac_tag(key, transcript, pp.params)


def css_mac_verify(key: bytes, transcript: object, tag: bytes, pp: CSSPublicParameters) -> bool:
    """Verify a CSS HMAC tag in constant time."""

    if len(tag) != pp.params.hmac_tag_length_bytes:
        return False
    return mac_verify(key, transcript, tag, pp.params)


def mk_associated_data(aid: str, pp: CSSPublicParameters) -> tuple[str, str]:
    """Return the common SEnc associated-data tuple from the paper."""

    del pp
    return (aid, "mk")


def key_generate_transcript(
    aid: str,
    PW_blinded: int,
    SID: bytes,
    U_prime: int,
    pp: CSSPublicParameters,
) -> tuple[str, int, bytes, int]:
    """Return the paper's ordered ``(AID, PW', SID, U')`` transcript."""

    del pp
    return (aid, PW_blinded, SID, U_prime)


def _account_register_user_compute(
    user: CSSUserState,
    pp: CSSPublicParameters,
) -> CSSRegistrationComputation:
    """Compute CSS registration without mutating long-term User state."""

    params = pp.params
    k = random_scalar(params)
    X = css_h1(user.aid, user.password, pp)
    U = group_pow(X, k, params)
    K = css_h2(user.aid, user.password, U, pp)
    Kkek = css_prf(K, "kek", pp)
    Kmac = css_prf(K, "mac", pp)
    Kmk = random_bytes(params.derived_key_length_bytes)
    Nmk = random_bytes(params.aes_nonce_length_bytes)
    Cmk = senc_encrypt(Kkek, Kmk, Nmk, mk_associated_data(user.aid, pp), params)
    request = CSSRegistrationRequest(user.aid, k, Cmk, Nmk, Kmac)
    return CSSRegistrationComputation(request, K, Kkek, Kmac, Kmk)


def _apply_account_registration_state(
    user: CSSUserState,
    computation: CSSRegistrationComputation,
) -> None:
    """Persist registration secrets outside the fairness-aligned User timer."""

    user.K = computation.K
    user.registration_K = computation.K
    user.Kkek = computation.Kkek
    user.Kmac = computation.Kmac
    user.Kmk = computation.Kmk
    user.registration_Kmk = computation.Kmk


def account_register_user_step(
    user: CSSUserState,
    pp: CSSPublicParameters,
) -> CSSRegistrationRequest:
    """Perform CSS AccountRegister and retain the direct protocol API semantics."""

    computation = _account_register_user_compute(user, pp)
    _apply_account_registration_state(user, computation)
    return computation.request


def account_register_server_step(
    server: CSSServerState,
    request: CSSRegistrationRequest,
    pp: CSSPublicParameters,
) -> None:
    """Store one CSS account record on the cloud server."""

    if not request.aid:
        raise ValueError("CSS AID must not be empty.")
    if type(request.k) is not int or not 1 <= request.k < (pp.params.group_prime - 1) // 2:
        raise ValueError("CSS account scalar outside the active group range.")
    if len(request.Nmk) != pp.params.aes_nonce_length_bytes:
        raise ValueError("CSS Nmk length does not match the active profile.")
    if len(request.Kmac) != pp.params.prf_output_length_bytes:
        raise ValueError("CSS Kmac length does not match the active profile.")
    server.AR[request.aid] = CSSAccountRecord(
        k=request.k,
        Cmk=request.Cmk,
        Nmk=request.Nmk,
        Kmac=request.Kmac,
    )


def prf_key_rec_user_start(user: CSSUserState, pp: CSSPublicParameters) -> CSSRecoveryRequest:
    """Blind the CSS password-derived group element."""

    r = random_invertible_scalar(pp.params)
    X = css_h1(user.aid, user.password, pp)
    PW_blinded = group_pow(X, r, pp.params)
    user.blinding_scalar = r
    user.PW_blinded = PW_blinded
    return CSSRecoveryRequest(user.aid, PW_blinded)


def prf_key_rec_server_step(
    server: CSSServerState,
    request: CSSRecoveryRequest,
    pp: CSSPublicParameters,
) -> CSSRecoveryResponse:
    """Apply the server-held exponent and create a fresh CSS session."""

    server.pending = None
    try:
        account = server.AR[request.aid]
    except KeyError as exc:
        raise ValueError("CSS account is not registered.") from exc
    if not is_group_member(request.PW_blinded, pp.params):
        raise ValueError("invalid blinded group element")
    U_prime = group_pow(request.PW_blinded, account.k, pp.params)
    SID = random_bytes(pp.session_identifier_length_bytes)
    while SID in server.SR:
        SID = random_bytes(pp.session_identifier_length_bytes)
    if len(SID) != pp.session_identifier_length_bytes:
        raise ValueError("CSS SID length does not match sidl.")
    session = CSSSessionRecord(
        aid=request.aid,
        SID=SID,
        PW_blinded=request.PW_blinded,
        U_prime=U_prime,
    )
    server.pending = session
    return CSSRecoveryResponse(SID=SID, U_prime=U_prime)


def prf_key_rec_user_finish(
    user: CSSUserState,
    response: CSSRecoveryResponse,
    pp: CSSPublicParameters,
) -> bytes:
    """Unblind U' and recover the CSS password key K."""

    if user.blinding_scalar is None or user.PW_blinded is None:
        raise RuntimeError("CSS recovery was not started by the user.")
    if not isinstance(response.SID, bytes) or len(response.SID) != pp.session_identifier_length_bytes:
        raise ValueError("invalid server session identifier")
    if not is_group_member(response.U_prime, pp.params):
        raise ValueError("invalid server group element")
    r_inverse = scalar_inv(user.blinding_scalar, pp.params)
    U = group_pow(response.U_prime, r_inverse, pp.params)
    K = css_h2(user.aid, user.password, U, pp)
    user.K = K
    user.SID = response.SID
    user.U_prime = response.U_prime
    return K


def key_generate_user_start(user: CSSUserState, pp: CSSPublicParameters) -> CSSKeyGenerateRequest:
    """Derive CSS session keys and authenticate the recovery transcript."""

    if user.K is None or user.SID is None or user.PW_blinded is None or user.U_prime is None:
        raise RuntimeError("CSS PRFKeyRec must complete before KeyGenerate.")
    Kkek = css_prf(user.K, "kek", pp)
    Kmac = css_prf(user.K, "mac", pp)
    transcript = key_generate_transcript(
        user.aid,
        user.PW_blinded,
        user.SID,
        user.U_prime,
        pp,
    )
    T1 = css_mac(Kmac, transcript, pp)
    user.Kkek = Kkek
    user.Kmac = Kmac
    return CSSKeyGenerateRequest(T1=T1)


def key_generate_server_step(
    server: CSSServerState,
    request: CSSKeyGenerateRequest,
    pp: CSSPublicParameters,
) -> CSSKeyGenerateResponse:
    """Verify T1, update SR, and return the encrypted master key."""

    session, server.pending = server.pending, None
    if session is None:
        raise RuntimeError("CSS server has no active recovery session.")
    account = server.AR[session.aid]
    transcript = key_generate_transcript(
        session.aid,
        session.PW_blinded,
        session.SID,
        session.U_prime,
        pp,
    )
    if not css_mac_verify(account.Kmac, transcript, request.T1, pp):
        raise ValueError("CSS T1 verification failed.")
    server.SR[session.SID] = session.aid
    return CSSKeyGenerateResponse(Cmk=account.Cmk, Nmk=account.Nmk)


def key_generate_user_finish(
    user: CSSUserState,
    response: CSSKeyGenerateResponse,
    pp: CSSPublicParameters,
) -> bytes:
    """Decrypt and store the CSS master key Kmk."""

    if user.Kkek is None or user.SID is None:
        raise RuntimeError("CSS KeyGenerate was not started by the user.")
    Kmk = senc_decrypt(
        user.Kkek,
        response.Cmk,
        response.Nmk,
        mk_associated_data(user.aid, pp),
        pp.params,
    )
    user.Kmk = Kmk
    return Kmk


def _message(
    module: str,
    name: str,
    sender: str,
    receiver: str,
    fields: Iterable[FieldSpec],
    pp: CSSPublicParameters,
) -> CSSMessageRecord:
    field_sizes = tuple((field_name, len(_raw_field(kind, value, pp))) for field_name, kind, value in fields)
    return CSSMessageRecord(
        module=module,
        message_name=name,
        sender=sender,
        receiver=receiver,
        direction=f"{sender}->{receiver}",
        channel="normal",
        fields=field_sizes,
    )


def account_register(
    user: CSSUserState,
    server: CSSServerState,
    pp: CSSPublicParameters,
) -> CSSModuleResult:
    """Execute and separately time CSS AccountRegister parties."""

    started = time.perf_counter_ns()
    computation = _account_register_user_compute(user, pp)
    user_elapsed = time.perf_counter_ns() - started
    request = computation.request
    _apply_account_registration_state(user, computation)

    started = time.perf_counter_ns()
    account_register_server_step(server, request, pp)
    server_elapsed = time.perf_counter_ns() - started
    message = _message(
        "AccountRegister",
        "RI",
        "User",
        "Server",
        (
            ("AID", "text", request.aid),
            ("k", "exponent", request.k),
            ("Cmk", "bytes", request.Cmk),
            ("Nmk", "bytes", request.Nmk),
            ("Kmac", "bytes", request.Kmac),
        ),
        pp,
    )
    correctness = (
        user.registration_K is not None
        and user.registration_Kmk is not None
        and server.AR[request.aid].k == request.k
        and server.AR[request.aid].Kmac == user.Kmac
    )
    return CSSModuleResult(
        "AccountRegister",
        user_elapsed,
        server_elapsed,
        (message,),
        correctness,
        (("UserCryptoAndOutput", user_elapsed),),
    )


def prf_key_rec(
    user: CSSUserState,
    server: CSSServerState,
    pp: CSSPublicParameters,
) -> CSSModuleResult:
    """Execute and separately time CSS PRFKeyRec parties."""

    started = time.perf_counter_ns()
    request = prf_key_rec_user_start(user, pp)
    user_pre_elapsed = time.perf_counter_ns() - started

    started = time.perf_counter_ns()
    response = prf_key_rec_server_step(server, request, pp)
    server_elapsed = time.perf_counter_ns() - started

    started = time.perf_counter_ns()
    recovered = prf_key_rec_user_finish(user, response, pp)
    user_post_elapsed = time.perf_counter_ns() - started
    user_elapsed = user_pre_elapsed + user_post_elapsed
    request_message = _message(
        "PRFKeyRec",
        "AID_PW_prime",
        "User",
        "Server",
        (
            ("AID", "text", request.aid),
            ("PW_prime", "group", request.PW_blinded),
        ),
        pp,
    )
    response_message = _message(
        "PRFKeyRec",
        "SID_U_prime",
        "Server",
        "User",
        (
            ("SID", "bytes", response.SID),
            ("U_prime", "group", response.U_prime),
        ),
        pp,
    )
    return CSSModuleResult(
        "PRFKeyRec",
        user_elapsed,
        server_elapsed,
        (request_message, response_message),
        user.registration_K is not None and recovered == user.registration_K,
        (("UserPre", user_pre_elapsed), ("UserPost", user_post_elapsed)),
    )


def key_generate(
    user: CSSUserState,
    server: CSSServerState,
    pp: CSSPublicParameters,
) -> CSSModuleResult:
    """Execute and separately time CSS KeyGenerate parties."""

    started = time.perf_counter_ns()
    request = key_generate_user_start(user, pp)
    user_elapsed = time.perf_counter_ns() - started

    started = time.perf_counter_ns()
    response = key_generate_server_step(server, request, pp)
    server_elapsed = time.perf_counter_ns() - started

    started = time.perf_counter_ns()
    recovered = key_generate_user_finish(user, response, pp)
    user_elapsed += time.perf_counter_ns() - started
    request_message = _message(
        "KeyGenerate",
        "T1",
        "User",
        "Server",
        (("T1", "bytes", request.T1),),
        pp,
    )
    response_message = _message(
        "KeyGenerate",
        "Cmk_Nmk",
        "Server",
        "User",
        (("Cmk", "bytes", response.Cmk), ("Nmk", "bytes", response.Nmk)),
        pp,
    )
    return CSSModuleResult(
        "KeyGenerate",
        user_elapsed,
        server_elapsed,
        (request_message, response_message),
        user.registration_Kmk is not None and recovered == user.registration_Kmk,
    )


def fresh_states(aid: str = "alice@example.com", password: str = "password123") -> tuple[CSSUserState, CSSServerState]:
    """Create clean CSS user/server states with fixed-length benchmark inputs."""

    return CSSUserState(aid=aid, password=password), CSSServerState()
