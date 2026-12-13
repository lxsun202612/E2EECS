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


def _prp(key: bytes, state: bytes) -> bytes:
    out_len = len(key)
    if len(state) != out_len or out_len not in (16, 32, 64):
        raise ValueError("unexpected permutation input width")
    if out_len == 16:
        cipher = Cipher(algorithms.AES(key), modes.ECB())
    else:
        # A fixed tweak defines a permutation on each supported wider data unit.
        xts_key = hmac.digest(key, b"Hexie/XTS", "sha512")
        cipher = Cipher(algorithms.AES(xts_key), modes.XTS(bytes(16)))
    encryptor = cipher.encryptor()
    return encryptor.update(state) + encryptor.finalize()


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("a and b must have the same length.")
    return bytes(left ^ right for left, right in zip(a, b))


def _next_link(previous, mask_key, table):
    # Algorithms 2, 3 and 7: pi' = pi XOR r, ca = r XOR PRP(k1, pi').
    while True:
        share = _random_bytes(len(previous))
        state = _xor_bytes(previous, share)
        label = _hash_label(state)
        if state != b"\xff" * len(previous) and label not in table:
            return state, label, _xor_bytes(share, _prp(mask_key, state))


def walk_chain(table, token):
    """Algorithm 5: only the mask key and the last share reach the server."""
    key, state = token["mask_key"], token["state"]
    end = b"\xff" * len(key)
    ciphertexts, visited = [], set()
    while state != end:
        label = _hash_label(state)
        if label in visited:
            raise ValueError("cyclic index chain")
        visited.add(label)
        entry = table[label]
        ciphertexts.append(entry["ciphertext"])
        share = _xor_bytes(entry["masked_prev"], _prp(key, state))
        state = _xor_bytes(state, share)
    return ciphertexts


class _ChainOperations:
    """Shared local index operations. Distributed trials use a fixed snapshot."""

    def update_pair(self, keyword, identifier, op):
        self._require_keygen()
        if op not in {"ins", "del"} or not keyword or not identifier:
            raise ValueError("invalid keyword update")
        if identifier in self.deleted_identifiers:
            raise ValueError("compact before reusing a deleted document ID")
        return (self._update_inverted(keyword, identifier, op),
                self._update_forward(identifier, keyword, op))

    def delete_document(self, identifier):
        self._require_keygen()
        if identifier not in self.DF:
            raise KeyError("unknown document")
        self.deleted_identifiers.add(identifier)

    def compact(self):
        """Section IV-A8: decrypt live associations and rebuild both indexes."""
        self._require_keygen()
        live = {}
        for keyword in self.DI:
            ids = self.search(keyword).extra["result_identifiers"]
            if ids:
                live[keyword] = ids
        if live:
            return self.encrypt_database(live)
        self._reset_index_state()
        self.communication_by_module["IndexBuild"] = 0
        return SchemeOperationResult("IndexBuild", 0, 0, {"number_of_pairs": 0})

    def search_document(self, identifier):
        return self._search_chain(identifier, None, forward=True)

    def search(self, keyword: str, result_size_hint: Optional[int] = None) -> SchemeOperationResult:
        return self._search_chain(keyword, result_size_hint, forward=False)

    def _search_chain(self, keyword, result_size_hint, *, forward):
        self._require_keygen()
        heads, table = (self.DF, self.EFinx) if forward else (self.DI, self.EIinx)
        key = "result_keywords" if forward else "result_identifiers"
        extra = {"identifier" if forward else "keyword": keyword, "result_size_hint": result_size_hint}
        if keyword not in heads or (forward and keyword in self.deleted_identifiers):
            extra.update({key: [], "result_count": 0, "encrypted_result_count": 0,
                          "verified": False, "local_miss": True, "proof_entry_count": 0})
            self.communication_by_module["Search"] = 0
            return SchemeOperationResult("Search", 0, 0, extra)
        keys = self._derive_index_keys(keyword, "forward" if forward else "inverted")
        token = {"mask_key": keys["mask_key"], "state": heads[keyword]}
        ciphertexts = walk_chain(table, token)
        values = self.decrypt_chain(keyword, keys, ciphertexts, forward=forward)
        size = sum_payloads_bytes([{"trapdoor": token}, {"results": ciphertexts}])
        self.communication_by_module["Search"] = size
        extra.update({key: values, "result_count": len(values), "encrypted_result_count": len(ciphertexts),
                      "verified": self.verifiable, "proof_entry_count": len(ciphertexts) if self.verifiable else 0})
        return SchemeOperationResult("Search", 0, size, extra)


class Hexie2025Scheme(_ChainOperations, SearchableEncryptionScheme):
    """Hexie's inverted and forward indexes (Section IV-A)."""

    verifiable = False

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
        cipher = self._encrypt_payload(keys["enc_key"], {"op": op, "value": identifier})
        new_state, label, masked_prev = _next_link(prev_state, keys["mask_key"], self.EIinx)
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
        cipher = self._encrypt_payload(keys["enc_key"], {"op": op, "value": keyword})
        new_state, label, masked_prev = _next_link(prev_state, keys["mask_key"], self.EFinx)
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
                "delete_implemented": True,
                "compaction_implemented": True,
                "paper_supports_backward_privacy": True,
                "implemented_backward_privacy": False,
                "paper_supports_empty_result_robustness": True,
                "implemented_empty_result_robustness": True,
                "full_protocol_reproduction": False,
                "note": "insert-only initial database construction",
            },
        )

    def decrypt_chain(self, keyword, keys, ciphertexts, *, forward=False):
        if not ciphertexts:
            raise ValueError("empty response for a known index head")
        active = set()
        for cipher in reversed(ciphertexts):
            payload = self._decrypt_payload(keys["enc_key"], cipher)
            if payload["op"] == "ins":
                active.add(payload["value"])
            elif payload["op"] == "del":
                active.discard(payload["value"])
            else:
                raise ValueError("unknown Hexie operation")
        return sorted(active if forward else active - self.deleted_identifiers)

    def communication_summary(self) -> Dict[str, int]:
        """Return accumulated communication costs by module."""

        return dict(self.communication_by_module)
