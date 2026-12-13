"""Local reproduction of the Jianding2025 verified SSE extension."""

from __future__ import annotations

import hmac

from typing import Any, Callable, Dict, List, Optional, Set

from src.benchmark.communication import measure_payload_bytes, sum_payloads_bytes
from src.common.crypto_primitives import enc_decrypt, enc_encrypt
from src.common.parameters import E2EECSParameters, make_parameters
from src.common.serialization import from_bytes
from src.related_work.base import SchemeOperationResult, SearchableEncryptionScheme
from src.related_work.hexie2025 import _hash_label, _mask, _prf, _random_bytes, _split_index_keys, _xor_bytes


class Jianding2025Scheme(SearchableEncryptionScheme):
    """Jianding adapter with chained-MAC-style result verification.

    This is a local benchmark reproduction of the verified Jianding extension.
    It keeps Hexie's insert-only update-chain structure and adds a MAC chain for
    integrity proofs. Delete, compaction, sharding, and multi-server execution
    are intentionally outside this first implementation.
    """

    name = "Jianding2025"
    scheme_name = "Jianding2025"

    def __init__(self, security_parameter: int = 128):
        self.security_parameter = security_parameter
        self.key_length_bytes = security_parameter // 8
        self.params: E2EECSParameters = make_parameters(security_parameter)
        self.master_key: Optional[bytes] = None
        self.fixed_secret = b"\xff" * self.key_length_bytes
        self.fixed_mac = b"\xff" * self.key_length_bytes
        self.DI: Dict[str, bytes] = {}
        self.DF: Dict[str, bytes] = {}
        self.DI_mac: Dict[str, bytes] = {}
        self.DF_mac: Dict[str, bytes] = {}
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
        self.DI_mac = {}
        self.DF_mac = {}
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
        return enc_encrypt(key, obj, self.params, aad="Jianding2025")

    def _decrypt_payload(self, key: bytes, ciphertext_obj: Dict[str, Any]) -> Any:
        return from_bytes(enc_decrypt(key, ciphertext_obj, self.params, aad="Jianding2025"))

    def _chain_mac(self, key: bytes, cipher: dict) -> bytes:
        return _prf(key, cipher, self.key_length_bytes)

    def setup(self, security_parameter: int) -> SchemeOperationResult:
        """Initialize Jianding local and server-side state."""

        self.security_parameter = security_parameter
        self.key_length_bytes = security_parameter // 8
        self.params = make_parameters(security_parameter)
        self.master_key = _random_bytes(self.key_length_bytes)
        self.fixed_secret = b"\xff" * self.key_length_bytes
        self.fixed_mac = b"\xff" * self.key_length_bytes
        self._reset_index_state()
        self.communication_by_module = {}
        self.is_setup = True
        self.is_keygen = False
        return SchemeOperationResult(
            module="Setup",
            elapsed_seconds=0,
            communication_bytes=0,
            extra={"security_parameter": security_parameter, "verification": "chained-mac"},
        )

    def keygen(self) -> SchemeOperationResult:
        """Jianding uses local symmetric keys and verification state."""

        self._require_setup()
        self.is_keygen = True
        return SchemeOperationResult(
            module="KeyGen",
            elapsed_seconds=0,
            communication_bytes=0,
            extra={"note": "Jianding uses local symmetric keys and chained verification state"},
        )

    def _update_inverted(self, keyword: str, identifier: str, op: str = "ins", *, keys=None) -> Dict[str, Any]:
        keys = keys or self._derive_index_keys(keyword, "inverted")
        prev_state = self.DI.get(keyword, self.fixed_secret)
        prev_mac = self.DI_mac.get(keyword, self.fixed_mac)
        new_state = _random_bytes(self.key_length_bytes)
        label = _hash_label(new_state)
        state_mask = _mask(keys["mask_key"], new_state, self.key_length_bytes)
        masked_prev_state = _xor_bytes(prev_state, state_mask)
        cipher = self._encrypt_payload(keys["enc_key"], {"op": op, "value": identifier, "h": prev_mac})
        current_mac = self._chain_mac(keys["enc_key"], cipher)
        entry = {"label": label, "masked_prev": masked_prev_state, "ciphertext": cipher}
        self.EIinx[label] = entry
        self.DI[keyword] = new_state
        self.DI_mac[keyword] = current_mac
        return entry

    def _update_forward(self, identifier: str, keyword: str, op: str = "ins", *, keys=None) -> Dict[str, Any]:
        keys = keys or self._derive_index_keys(identifier, "forward")
        prev_state = self.DF.get(identifier, self.fixed_secret)
        prev_mac = self.DF_mac.get(identifier, self.fixed_mac)
        new_state = _random_bytes(self.key_length_bytes)
        label = _hash_label(new_state)
        state_mask = _mask(keys["mask_key"], new_state, self.key_length_bytes)
        masked_prev_state = _xor_bytes(prev_state, state_mask)
        cipher = self._encrypt_payload(keys["enc_key"], {"op": op, "value": keyword, "h": prev_mac})
        current_mac = self._chain_mac(keys["enc_key"], cipher)
        entry = {"label": label, "masked_prev": masked_prev_state, "ciphertext": cipher}
        self.EFinx[label] = entry
        self.DF[identifier] = new_state
        self.DF_mac[identifier] = current_mac
        return entry

    def encrypt_database(
        self,
        db_mapping: Dict[str, List[str]],
        b: int = 16,
        B: int = 64,
        progress_callback: Optional[Callable[[int], None]] = None,
        progress_update_every: int = 1000,
    ) -> SchemeOperationResult:
        """Build Jianding encrypted indexes by replaying insert updates."""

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
                "verification": "chained-mac",
                "b": b,
                "B": B,
                "benchmark_scope": "insert-only index construction",
                "delete_implemented": False,
                "compaction_implemented": False,
                "paper_supports_backward_privacy": True,
                "implemented_backward_privacy": False,
                "paper_supports_empty_result_robustness": True,
                "implemented_empty_result_robustness": False,
                "paper_uses_chained_mac": True,
                "implemented_chained_mac": "local benchmark reproduction",
                "full_search_path_verification": False,
                "full_protocol_reproduction": False,
                "note": "insert-only initial database construction with Jianding verification",
            },
        )

    def search(self, keyword: str, result_size_hint: Optional[int] = None) -> SchemeOperationResult:
        """Search one keyword and verify the returned Jianding proof."""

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
                    "proof_entry_count": 0,
                    "verified": False,
                    "local_miss": True,
                    "result_identifiers": [],
                    "result_size_hint": result_size_hint,
                },
            )

        keys = self._derive_index_keys(keyword, "inverted")
        latest_state = self.DI[keyword]
        latest_mac = self.DI_mac[keyword]
        request_payload = {
            "trapdoor": {
                "mask_key": keys["mask_key"],
                "state": latest_state,
            }
        }

        current_state = latest_state
        encrypted_results: List[Dict[str, Any]] = []
        while current_state != self.fixed_secret:
            label = _hash_label(current_state)
            entry = self.EIinx[label]
            encrypted_results.append(entry["ciphertext"])
            if len(encrypted_results) > len(self.EIinx):
                raise ValueError("cyclic Jianding chain")
            mask = _mask(keys["mask_key"], current_state, self.key_length_bytes)
            current_state = _xor_bytes(entry["masked_prev"], mask)

        response_payload = {"results": encrypted_results}
        expected_mac = latest_mac
        active = {}
        for cipher in encrypted_results:
            if not hmac.compare_digest(self._chain_mac(keys["enc_key"], cipher), expected_mac):
                raise ValueError("Jianding ciphertext chain authentication failed")
            payload = self._decrypt_payload(keys["enc_key"], cipher)
            expected_mac = payload["h"]
            if payload["op"] not in {"ins", "del"}:
                raise ValueError("unknown Jianding operation")
            active.setdefault(payload["value"], payload["op"] == "ins")
        if expected_mac != self.fixed_mac:
            raise ValueError("incomplete Jianding ciphertext chain")

        result_identifiers = sorted(value for value, present in active.items()
                                    if present and value not in self.deleted_identifiers)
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
                "proof_entry_count": len(encrypted_results),
                "verified": True,
                "result_identifiers": result_identifiers,
                "result_size_hint": result_size_hint,
            },
        )

    def communication_summary(self) -> Dict[str, int]:
        """Return accumulated communication costs by module."""

        return dict(self.communication_by_module)
