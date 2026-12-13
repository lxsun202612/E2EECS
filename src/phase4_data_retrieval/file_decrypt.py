"""E2EECS Phase 4 FileDecrypt implementation."""

from dataclasses import dataclass
from typing import Dict, List

from src.common.crypto_primitives import mac_tag, mac_verify, senc_decrypt
from src.common.parameters import E2EECSParameters
from src.entities.user import User
from src.phase4_data_retrieval.keyword_search import KeywordSearchOutput


@dataclass
class FileDecryptOutput:
    """Outputs produced by E2EECS Phase 4 FileDecrypt."""

    aid: str
    keyword: str
    result_identifiers: List[str]
    decrypted_files: Dict[str, bytes]
    verified: bool
    communication_bytes: int


def file_decrypt(
    user: User,
    params: E2EECSParameters,
    search_output: KeywordSearchOutput,
) -> FileDecryptOutput:
    """Verify search results and decrypt returned files."""

    if user.state.master_key is None:
        raise ValueError("master_key is missing; run KeyGenerate before FileDecrypt.")
    if user.state.k_verify is None:
        raise ValueError("k_verify is missing; run KeyGenerate before FileDecrypt.")

    aid = user.state.aid
    master_key = user.state.master_key
    k_verify = user.state.k_verify
    result_identifiers = sorted(set(search_output.result_identifiers))
    verification_tag = search_output.verification_tag

    expected_tag = mac_tag(k_verify, result_identifiers, params)
    if not mac_verify(k_verify, result_identifiers, verification_tag, params):
        raise ValueError("search result verification failed.")
    if expected_tag != verification_tag:
        raise ValueError("search result verification tag mismatch.")

    decrypted_files: Dict[str, bytes] = {}
    for identifier in result_identifiers:
        file_key_record = search_output.file_key_records[identifier]
        file_record = search_output.file_records[identifier]
        file_key = senc_decrypt(
            key=master_key,
            ciphertext=file_key_record["Cfk"],
            nonce=file_key_record["Nfk"],
            aad=(aid, identifier, "fk"),
            params=params,
        )
        decrypted_files[identifier] = senc_decrypt(
            key=file_key,
            ciphertext=file_record["Cf"],
            nonce=file_record["Nf"],
            aad=(identifier, "file"),
            params=params,
        )

    return FileDecryptOutput(
        aid=aid,
        keyword=search_output.keyword,
        result_identifiers=result_identifiers,
        decrypted_files=decrypted_files,
        verified=True,
        communication_bytes=search_output.communication_bytes,
    )
