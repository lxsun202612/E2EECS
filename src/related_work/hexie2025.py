"""Local reproduction of the base Hexie2025 searchable-encryption scheme."""

from __future__ import annotations

import hashlib
import hmac
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from typing import Any, Callable, Dict, List, Optional, Set

from src.benchmark.communication import measure_payload_bytes, sum_payloads_bytes
from src.common.crypto_primitives import enc_decrypt, enc_encrypt
from src.common.parameters import E2EECSParameters, make_parameters
from src.common.serialization import from_bytes, to_bytes
from src.related_work.base import SchemeOperationResult, SearchableEncryptionScheme


def _random_bytes(length: int) -> bytes:
    if length < 0:
        raise ValueError("length must be non-negative.")
    return os.urandom(length)


def _prf(key: bytes, data: Any, out_len: int) -> bytes:
    """Evaluate an HMAC-SHA256 PRF with counter-based expansion."""

    if not key:
        raise ValueError("key must not be empty.")
    if out_len <= 0:
        raise ValueError("out_len must be positive.")

    data_bytes = to_bytes(data)
    output = bytearray()
    counter = 0
    while len(output) < out_len:
        message = counter.to_bytes(4, "big") + data_bytes
        output.extend(hmac.new(key, message, hashlib.sha256).digest())
        counter += 1
    return bytes(output[:out_len])


def _split_index_keys(master: bytes, token: str, width: int) -> Dict[str, bytes]:
    # Algorithms 2 and 3 derive both keys from a single PRF output.
    material = _prf(master, token, 2 * width)
    return {"mask_key": material[:width], "enc_key": material[width:]}


def _hash_label(state: bytes) -> str:
    return hashlib.sha256(state).hexdigest()


def _mask(key: bytes, state: bytes, out_len: int) -> bytes:
    """Return state XOR PRP(state); XOR with previous state gives r XOR PRP."""
    if len(state) != out_len or out_len not in (16, 32, 64):
        raise ValueError("unexpected permutation input width")
    if out_len == 16:
        cipher = Cipher(algorithms.AES(key), modes.ECB())
    else:
        # A fixed tweak defines a permutation on each supported wider data unit.
        xts_key = hmac.digest(key, b"Hexie/XTS", "sha512")
        cipher = Cipher(algorithms.AES(xts_key), modes.XTS(bytes(16)))
    encryptor = cipher.encryptor()
    return _xor_bytes(state, encryptor.update(state) + encryptor.finalize())


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("a and b must have the same length.")
    return bytes(left ^ right for left, right in zip(a, b))


class Hexie2025Scheme(SearchableEncryptionScheme):
    """Base Hexie adapter for local comparison benchmarks.

    This class models Hexie's n-out-of-n secret-sharing style chain for local
    timing and communication measurements. It intentionally excludes Jianding's
    chained-MAC verification, dictionary sharding, delete, and compaction logic.
    """

    name = "Hexie2025"
    scheme_name = "Hexie2025"

    def __init__(self, security_parameter: int = 128):
        self.security_parameter = security_parameter
        self.key_length_bytes = security_parameter // 8
        self.params: E2EECSParameters = make_parameters(security_parameter)
        self.master_key: Optional[bytes] = None
        self.fixed_secret = b"\xff" * self.key_length_bytes
        self.DI: Dict[str, bytes] = {}
        self.DF: Dict[str, bytes] = {}
        self.EIinx: Dict[str, Dict[str, Any]] = {}
        self.EFinx: Dict[str, Dict[str, Any]] = {}
        self.deleted_identifiers: Set[str] = set()
        self.communication_by_module: Dict[str, int] = {}
        self.is_setup = False
        self.is_keygen = False

    def _require_setup(self) -> None:
        if not self.is_setup or self.master_key is None:
            raise ValueError("setup must be executed before this operation.")

    def _require_keygen(self) -> None:
        self._require_setup()
        if not self.is_keygen:
            raise ValueError("keygen must be executed before this operation.")

    def _reset_index_state(self) -> None:
        self.DI = {}
        self.DF = {}
        self.EIinx = {}
        self.EFinx = {}
        self.deleted_identifiers = set()

    def _derive_index_keys(self, token: str, purpose: str) -> Dict[str, bytes]:
        if purpose not in {"inverted", "forward"}:
            raise ValueError("purpose must be 'inverted' or 'forward'.")
        self._require_setup()
        assert self.master_key is not None
        return _split_index_keys(self.master_key, token, self.key_length_bytes)

    def _encrypt_payload(self, key: bytes, obj: Any) -> Dict[str, Any]:
        return enc_encrypt(key, obj, self.params, aad="Hexie2025")

    def _decrypt_payload(self, key: bytes, ciphertext_obj: Dict[str, Any]) -> Any:
        return from_bytes(enc_decrypt(key, ciphertext_obj, self.params, aad="Hexie2025"))

    def setup(self, security_parameter: int) -> SchemeOperationResult:
        """Initialize Hexie's local and server-side state."""

        self.security_parameter = security_parameter
        self.key_length_bytes = security_parameter // 8
        self.params = make_parameters(security_parameter)
        self.master_key = _random_bytes(self.key_length_bytes)
        self.fixed_secret = b"\xff" * self.key_length_bytes
        self._reset_index_state()
        self.communication_by_module = {}
        self.is_setup = True
        self.is_keygen = False
        return SchemeOperationResult(
            module="Setup",
            elapsed_seconds=0,
            communication_bytes=0,
            extra={"security_parameter": security_parameter},
        )

    def keygen(self) -> SchemeOperationResult:
        """Base Hexie has no separate account key-generation protocol."""

        self._require_setup()
        self.is_keygen = True
        return SchemeOperationResult(
            module="KeyGen",
            elapsed_seconds=0,
            communication_bytes=0,
            extra={"note": "base Hexie has no separate key-generation protocol"},
        )

    def _update_inverted(self, keyword: str, identifier: str, op: str = "ins", *, keys=None) -> Dict[str, Any]:
        keys = keys or self._derive_index_keys(keyword, "inverted")
        prev_state = self.DI.get(keyword, self.fixed_secret)
        new_state = _random_bytes(self.key_length_bytes)
        label = _hash_label(new_state)
        mask = _mask(keys["mask_key"], new_state, self.key_length_bytes)
        masked_prev = _xor_bytes(prev_state, mask)
        cipher = self._encrypt_payload(keys["enc_key"], {"op": op, "value": identifier})
        entry = {
            "label": label,
            "masked_prev": masked_prev,
            "ciphertext": cipher,
        }
        self.EIinx[label] = entry
        self.DI[keyword] = new_state
        return entry

    def _update_forward(self, identifier: str, keyword: str, op: str = "ins", *, keys=None) -> Dict[str, Any]:
        keys = keys or self._derive_index_keys(identifier, "forward")
        prev_state = self.DF.get(identifier, self.fixed_secret)
        new_state = _random_bytes(self.key_length_bytes)
        label = _hash_label(new_state)
        mask = _mask(keys["mask_key"], new_state, self.key_length_bytes)
        masked_prev = _xor_bytes(prev_state, mask)
        cipher = self._encrypt_payload(keys["enc_key"], {"op": op, "value": keyword})
        entry = {
            "label": label,
            "masked_prev": masked_prev,
            "ciphertext": cipher,
        }
        self.EFinx[label] = entry
        self.DF[identifier] = new_state
        return entry

    def encrypt_database(
        self,
        db_mapping: Dict[str, List[str]],
        b: int = 16,
        B: int = 64,
        progress_callback: Optional[Callable[[int], None]] = None,
        progress_update_every: int = 1000,
    ) -> SchemeOperationResult:
        """Build Hexie's encrypted indexes by replaying insert updates."""

        self._require_keygen()
        if progress_update_every <= 0:
            raise ValueError("progress_update_every must be positive.")
        if not db_mapping:
            raise ValueError("db_mapping must not be empty.")

        self._reset_index_state()
        communication_bytes = 0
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

        # Derive a key pair once per outer loop (Algorithms 2 and 3).
        forward = {}
        for keyword in sorted(db_mapping):
            keys = self._derive_index_keys(keyword, "inverted")
            for identifier in sorted(set(db_mapping[keyword])):
                inv_entry = self._update_inverted(keyword, identifier, keys=keys)
                communication_bytes += measure_payload_bytes({"EIinx": inv_entry})
                forward.setdefault(identifier, []).append(keyword)
                number_of_pairs += 1
        for identifier, keywords in forward.items():
            keys = self._derive_index_keys(identifier, "forward")
            for keyword in keywords:
                fwd_entry = self._update_forward(identifier, keyword, keys=keys)
                communication_bytes += measure_payload_bytes({"EFinx": fwd_entry})
                report_progress(1)

        if progress_callback is not None and pending_progress:
            progress_callback(pending_progress)

        self.communication_by_module["IndexBuild"] = communication_bytes
        return SchemeOperationResult(
            module="IndexBuild",
            elapsed_seconds=0,
            communication_bytes=communication_bytes,
            extra={
                "number_of_keywords": len(db_mapping),
                "number_of_pairs": number_of_pairs,
                "number_of_inverted_entries": len(self.EIinx),
                "number_of_forward_entries": len(self.EFinx),
                "b": b,
                "B": B,
                "benchmark_scope": "insert-only index construction",
                "delete_implemented": False,
                "compaction_implemented": False,
                "paper_supports_backward_privacy": True,
                "implemented_backward_privacy": False,
                "paper_supports_empty_result_robustness": True,
                "implemented_empty_result_robustness": False,
                "full_protocol_reproduction": False,
                "note": "insert-only initial database construction",
            },
        )

    def search(self, keyword: str, result_size_hint: Optional[int] = None) -> SchemeOperationResult:
        """Search one keyword over Hexie's encrypted inverted index."""

        self._require_keygen()
        if keyword not in self.DI:
            # The local dictionary already establishes absence; send no plaintext.
            communication_bytes = 0
            self.communication_by_module["Search"] = communication_bytes
            return SchemeOperationResult(
                module="Search",
                elapsed_seconds=0,
                communication_bytes=communication_bytes,
                extra={
                    "keyword": keyword,
                    "result_count": 0,
                    "encrypted_result_count": 0,
                    "result_identifiers": [],
                    "result_size_hint": result_size_hint,
                },
            )

        keys = self._derive_index_keys(keyword, "inverted")
        latest_state = self.DI[keyword]
        request_payload = {
            "trapdoor": {
                "mask_key": keys["mask_key"],
                "state": latest_state,
            }
        }

        current = latest_state
        encrypted_results: List[Dict[str, Any]] = []
        max_steps = len(self.EIinx) + 1
        steps = 0
        while current != self.fixed_secret:
            label = _hash_label(current)
            if label not in self.EIinx:
                raise KeyError("Broken Hexie chain: label not found.")
            entry = self.EIinx[label]
            encrypted_results.append(entry["ciphertext"])
            mask = _mask(keys["mask_key"], current, self.key_length_bytes)
            current = _xor_bytes(entry["masked_prev"], mask)
            steps += 1
            if steps > max_steps:
                raise RuntimeError("Hexie chain traversal exceeded maximum steps.")

        response_payload = {"results": encrypted_results}
        active: Set[str] = set()
        for cipher in reversed(encrypted_results):
            payload = self._decrypt_payload(keys["enc_key"], cipher)
            op = payload["op"]
            value = payload["value"]
            if op == "ins":
                active.add(value)
            elif op == "del":
                active.discard(value)
            else:
                raise ValueError(f"unknown Hexie operation: {op}")

        result_identifiers = sorted(active - self.deleted_identifiers)
        communication_bytes = sum_payloads_bytes([request_payload, response_payload])
        self.communication_by_module["Search"] = communication_bytes
        return SchemeOperationResult(
            module="Search",
            elapsed_seconds=0,
            communication_bytes=communication_bytes,
            extra={
                "keyword": keyword,
                "result_count": len(result_identifiers),
                "encrypted_result_count": len(encrypted_results),
                "result_identifiers": result_identifiers,
                "result_size_hint": result_size_hint,
            },
        )

    def communication_summary(self) -> Dict[str, int]:
        """Return accumulated communication costs by module."""

        return dict(self.communication_by_module)
