"""E2EECS Phase 3 FileUpload implementation."""

from dataclasses import dataclass
from time import perf_counter_ns
from typing import Any, Dict

from src.benchmark.communication import measure_payload_bytes
from src.common.crypto_primitives import random_bytes, senc_encrypt
from src.common.parameters import E2EECSParameters
from src.entities.cloud_server import CloudServer
from src.entities.user import User


@dataclass
class FileUploadOutput:
    """Outputs produced by E2EECS Phase 3 FileUpload."""

    aid: str
    sid: str
    identifier: str
    n_fk: bytes
    n_f: bytes
    c_fk: bytes
    c_f: bytes
    file_key: bytes
    upload_message: Dict[str, Any]
    communication_bytes: int


def file_upload(
    user: User,
    server: CloudServer,
    params: E2EECSParameters,
    identifier: str,
    file_content: bytes,
    *,
    metrics=None,
) -> FileUploadOutput:
    """Encrypt one file and upload its encrypted records to the server."""

    if not isinstance(file_content, bytes):
        raise TypeError("file_content must be bytes.")
    if not identifier:
        raise ValueError("identifier must not be empty.")
    if user.state.master_key is None:
        raise ValueError("master_key is missing; run KeyGenerate before FileUpload.")
    if user.state.sid is None:
        raise ValueError("sid is missing; run KeyGenerate before FileUpload.")

    aid = user.state.aid
    sid = user.state.sid
    master_key = user.state.master_key

    start = perf_counter_ns() if metrics is not None else None
    file_key = random_bytes(params.key_length_bytes)
    n_fk = random_bytes(params.nonce_length_bytes)
    n_f = random_bytes(params.nonce_length_bytes)

    c_fk = senc_encrypt(
        key=master_key,
        plaintext=file_key,
        nonce=n_fk,
        aad=(aid, identifier, "fk"),
        params=params,
    )
    c_f = senc_encrypt(
        key=file_key,
        plaintext=file_content,
        nonce=n_f,
        aad=(identifier, "file"),
        params=params,
    )

    if start is not None:
        metrics.add_elapsed_ns("FileUpload", "User", perf_counter_ns() - start)

    upload_message = {
        "SID": sid,
        "id": identifier,
        "Nfk": n_fk,
        "Nf": n_f,
        "Cfk": c_fk,
        "Cf": c_f,
    }
    server.store_uploaded_file(aid, sid, identifier, n_fk, n_f, c_fk, c_f)
    communication_bytes = measure_payload_bytes(upload_message)

    return FileUploadOutput(
        aid=aid,
        sid=sid,
        identifier=identifier,
        n_fk=n_fk,
        n_f=n_f,
        c_fk=c_fk,
        c_f=c_f,
        file_key=file_key,
        upload_message=upload_message,
        communication_bytes=communication_bytes,
    )
