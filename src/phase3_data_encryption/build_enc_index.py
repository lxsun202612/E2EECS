"""E2EECS Phase 3 BuildEncIndex implementation."""

from dataclasses import dataclass
from typing import Any, Callable, Collection, Dict, Iterable, List, Optional

from src.benchmark.communication import measure_payload_bytes
from src.common.crypto_primitives import enc_encrypt, mac_tag, pad_list, prf, random_bytes
from src.common.parameters import E2EECSParameters
from src.entities.cloud_server import CloudServer
from src.entities.user import User


@dataclass
class BuildEncIndexOutput:
    """Outputs produced by E2EECS Phase 3 BuildEncIndex."""

    aid: str
    dictionary: Dict[str, Any]
    array: Dict[str, Any]
    encrypted_index: Dict[str, Any]
    b: int
    B: int
    number_of_keywords: int
    number_of_pairs: int
    number_of_array_blocks: int
    communication_bytes: int


def _chunk_list(values: List[Any], size: int) -> List[List[Any]]:
    """Split values into stable chunks of a fixed maximum size."""

    return [values[index : index + size] for index in range(0, len(values), size)]


def _random_array_index(existing_keys: Collection[str], params: E2EECSParameters) -> str:
    """Return a random unused position in encrypted array A."""

    while True:
        # E2EECS chooses random empty positions i1, i2, ... in large-set A;
        # random A_<hex> strings simulate unused array positions here.
        block_index = "A_" + random_bytes(params.identifier_length_bytes).hex()
        if block_index not in existing_keys:
            return block_index


def _encrypt_array_block(
    array: Dict[str, Any],
    block_index: str,
    key: bytes,
    plaintext_obj: object,
    params: E2EECSParameters,
    aad: object,
    kind: str,
) -> None:
    array[block_index] = {
        "kind": kind,
        "ciphertext": enc_encrypt(
            key=key,
            plaintext_obj=plaintext_obj,
            params=params,
            aad=aad,
        ),
    }


def build_enc_index(
    user: User,
    server: CloudServer,
    params: E2EECSParameters,
    db_mapping: Dict[str, Iterable[str]],
    b: int = 16,
    B: int = 64,
    progress_callback: Optional[Callable[[int], None]] = None,
    progress_update_every: int = 1000,
    *,
    opaque_aad: bool = False,
) -> BuildEncIndexOutput:
    """Build the encrypted dictionary D and array A for DB(w)."""

    if user.state.master_key is None:
        raise ValueError("master_key is missing; run KeyGenerate before BuildEncIndex.")
    if user.state.k_verify is None:
        raise ValueError("k_verify is missing; run KeyGenerate before BuildEncIndex.")
    if b <= 0 or B <= 0:
        raise ValueError("b and B must be positive.")
    if progress_update_every <= 0:
        raise ValueError("progress_update_every must be positive.")
    if not db_mapping:
        raise ValueError("db_mapping must not be empty.")

    aid = user.state.aid
    master_key = user.state.master_key
    k_verify = user.state.k_verify

    dictionary: Dict[str, Any] = {}
    array: Dict[str, Any] = {}
    number_of_pairs = 0
    pending_progress = 0

    def report_progress(count: int) -> None:
        nonlocal pending_progress
        if progress_callback is None or count <= 0:
            return
        pending_progress += count
        if pending_progress >= progress_update_every:
            progress_callback(pending_progress)
            pending_progress = 0

    for keyword in sorted(db_mapping):
        ids = sorted(set(db_mapping[keyword]))
        number_of_pairs += len(ids)

        k1 = prf(master_key, ("1", keyword), params)
        k2 = prf(master_key, ("2", keyword), params)
        tag = mac_tag(k_verify, ids, params)
        label = prf(k1, 0, params)
        label_key = label.hex()
        aad_id = label_key if opaque_aad else keyword

        if len(ids) <= b:
            padded_ids = pad_list(ids, b, "__PAD__")
            dictionary[label_key] = {
                "tag": tag,
                "kind": "small",
                "ciphertext": enc_encrypt(
                    key=k2,
                    plaintext_obj=padded_ids,
                    params=params,
                    aad=(aad_id, "small-set"),
                ),
            }
            report_progress(len(ids))
            continue

        pointers: List[str] = []
        for block_ids in _chunk_list(ids, B):
            padded_block = pad_list(block_ids, B, "__PAD__")
            block_index = _random_array_index(array.keys(), params)
            _encrypt_array_block(
                array=array,
                block_index=block_index,
                key=k2,
                plaintext_obj=padded_block,
                params=params,
                aad=(aad_id, "id-block", block_index),
                kind="id-block",
            )
            pointers.append(block_index)

        current_pointers = pointers
        while len(current_pointers) > b:
            next_pointers: List[str] = []
            for pointer_block in _chunk_list(current_pointers, B):
                padded_pointer_block = pad_list(pointer_block, B, "__PAD__")
                block_index = _random_array_index(array.keys(), params)
                _encrypt_array_block(
                    array=array,
                    block_index=block_index,
                    key=k2,
                    plaintext_obj=padded_pointer_block,
                    params=params,
                    aad=(aad_id, "pointer-block", block_index),
                    kind="pointer-block",
                )
                next_pointers.append(block_index)
            current_pointers = next_pointers

        padded_pointers = pad_list(current_pointers, b, "__PAD__")
        dictionary[label_key] = {
            "tag": tag,
            "kind": "large",
            "ciphertext": enc_encrypt(
                key=k2,
                plaintext_obj=padded_pointers,
                params=params,
                aad=(aad_id, "root-pointers"),
            ),
        }
        report_progress(len(ids))

    if progress_callback is not None and pending_progress:
        progress_callback(pending_progress)

    encrypted_index = {"D": dictionary, "A": array}
    server.store_encrypted_index(dictionary, array)
    communication_bytes = measure_payload_bytes(encrypted_index)

    return BuildEncIndexOutput(
        aid=aid,
        dictionary=dictionary,
        array=array,
        encrypted_index=encrypted_index,
        b=b,
        B=B,
        number_of_keywords=len(db_mapping),
        number_of_pairs=number_of_pairs,
        number_of_array_blocks=len(array),
        communication_bytes=communication_bytes,
    )
