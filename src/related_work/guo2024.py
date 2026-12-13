"""Local reproduction of the base Guo2024 verified DSSE scheme."""

from __future__ import annotations

import hashlib
import hmac
import os
from collections import defaultdict
from typing import Any, Callable, Dict, List, Optional, Set

from src.benchmark.communication import sum_payloads_bytes
from src.common.serialization import from_bytes, to_bytes
from src.related_work.base import SchemeOperationResult, SearchableEncryptionScheme
from src.related_work.punctured_prf import puncture, evaluator, mask_forward


def _random_bytes(length: int) -> bytes:
    if length < 0:
        raise ValueError("length must be non-negative.")
    return os.urandom(length)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("a and b must have the same length.")
    return bytes(left ^ right for left, right in zip(a, b))


class Guo2024Scheme(SearchableEncryptionScheme):
    """Base Guo scheme, Algorithms 1-4; not the backward-private extension."""

    name = "Guo2024"
    scheme_name = "Guo2024"

    def __init__(self, security_parameter: int = 128):
        self.security_parameter = security_parameter
        self.key_length_bytes = security_parameter // 8
        self.sk1: Optional[bytes] = None
        self.sk2: Optional[bytes] = None
        self.sk3: Optional[bytes] = None
        self.Dict: Dict[str, Dict[str, int]] = {}
        self.T_i: Dict[str, Dict[str, Any]] = {}
        self.T_f: Dict[str, Dict[str, Any]] = {}
        self.EDBcache: Dict[str, Dict[str, Any]] = {}
        self.communication_by_module: Dict[str, int] = {}
        self.is_setup = False
        self.is_keygen = False

    def _require_setup(self) -> None:
        if not self.is_setup or self.sk1 is None or self.sk2 is None or self.sk3 is None:
            raise ValueError("setup must be executed before this operation.")

    def _require_keygen(self) -> None:
        self._require_setup()
        if not self.is_keygen:
            raise ValueError("keygen must be executed before this operation.")

    def _reset_index_state(self) -> None:
        self.Dict = {}
        self.T_i = {}
        self.T_f = {}
        self.EDBcache = {}

    def _prf(self, key: bytes, data: Any, out_len: int) -> bytes:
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

    def _h1(self, key: bytes, counter: int) -> str:
        return hashlib.sha256(b"H1" + key + counter.to_bytes(8, "big")).digest()[:24].hex()

    def _h2(self, key: bytes, counter: int, out_len: int) -> bytes:
        # The paper uses 192-bit hash outputs. Our variable-length encoded
        # identifiers need domain-separated continuation blocks beyond 24 bytes.
        prefix = b"H2" + key + counter.to_bytes(8, "big")
        return b"".join(
            hashlib.sha256(prefix + block.to_bytes(4, "big")).digest()[:24]
            for block in range((out_len + 23) // 24)
        )[:out_len]

    def _f1(self, keyword: str, version: int) -> bytes:
        self._require_setup()
        assert self.sk1 is not None
        return self._prf(self.sk1, ("F1", keyword, version), self.key_length_bytes)

    def _f2(self, value: str) -> bytes:
        self._require_setup()
        assert self.sk2 is not None
        return self._prf(self.sk2, ("F2", value), self.key_length_bytes)

    def _f3(self, *parts: Any) -> bytes:
        self._require_setup()
        assert self.sk3 is not None
        return self._prf(self.sk3, ("F3", parts), self.key_length_bytes)

    def _encode_payload(self, obj: Any) -> bytes:
        return to_bytes(obj)

    def _decode_payload(self, data: bytes) -> Any:
        return from_bytes(data)

    def _make_masked_payload(self, k_vw: bytes, counter: int, obj: Any) -> Dict[str, Any]:
        plaintext = self._encode_payload(obj)
        mask = self._h2(k_vw, counter, len(plaintext))
        return {
            "ciphertext": _xor_bytes(plaintext, mask),
            "length": len(plaintext),
        }

    def _open_masked_payload(self, k_vw: bytes, counter: int, payload_obj: Dict[str, Any]) -> Any:
        try:
            ciphertext = payload_obj["ciphertext"]
            length = int(payload_obj["length"])
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("payload_obj must contain ciphertext and length.") from exc
        if not isinstance(ciphertext, bytes) or length != len(ciphertext):
            raise ValueError("payload_obj ciphertext must be bytes.")
        mask = self._h2(k_vw, counter, length)
        return self._decode_payload(_xor_bytes(ciphertext, mask))

    def setup(self, security_parameter: int) -> SchemeOperationResult:
        """Initialize local Guo2024 keys and empty encrypted-index state."""

        if type(security_parameter) is not int or security_parameter not in (128, 256, 512):
            raise ValueError("supported Guo profiles: 128, 256, 512")
        self.security_parameter = security_parameter
        self.key_length_bytes = security_parameter // 8
        self.sk1 = _random_bytes(self.key_length_bytes)
        self.sk2 = _random_bytes(self.key_length_bytes)
        self.sk3 = _random_bytes(self.key_length_bytes)
        self._reset_index_state()
        self.communication_by_module = {}
        self.is_setup = True
        self.is_keygen = False
        return SchemeOperationResult(
            module="Setup",
            elapsed_seconds=0,
            communication_bytes=0,
            extra={"security_parameter": security_parameter, "mode": "base-forward-private"},
        )

    def keygen(self) -> SchemeOperationResult:
        """Guo2024 uses local symmetric PRF keys generated during setup."""

        self._require_setup()
        self.is_keygen = True
        return SchemeOperationResult(
            module="KeyGen",
            elapsed_seconds=0,
            communication_bytes=0,
            extra={"note": "Guo2024 uses local symmetric PRF keys generated in setup"},
        )

    def _db_mapping_to_document_keywords(self, db_mapping: Dict[str, List[str]]) -> Dict[str, Set[str]]:
        document_keywords: Dict[str, Set[str]] = defaultdict(set)
        for keyword in sorted(db_mapping):
            for identifier in sorted(set(db_mapping[keyword])):
                document_keywords[identifier].add(keyword)
        return {identifier: set(document_keywords[identifier]) for identifier in sorted(document_keywords)}

    def _update_add_document(self, identifier: str, keywords: Set[str]) -> Dict[str, Any]:
        return self.update_document(identifier, keywords, "add")

    def update_document(self, identifier: str, keywords: Set[str], op: str) -> Dict[str, Any]:
        """Algorithm 2. Supply the original keyword set on deletion; IDs are unique."""
        self._require_keygen()
        keywords = set(keywords)
        if op not in {"add", "del"} or not identifier or not keywords:
            raise ValueError("invalid Guo document update")
        if op == "add" and identifier in self.T_f:
            raise ValueError("use a fresh document identifier")
        if op == "del" and (identifier not in self.T_f or any(
                word not in self.Dict or not self.Dict[word]["valcnt"] for word in keywords)):
            raise ValueError("unknown document or keyword")
        ran_id = _random_bytes(self.key_length_bytes)
        inverted_entries: List[Dict[str, Any]] = []
        keyword_tokens: List[bytes] = []

        for keyword in sorted(keywords):
            if keyword not in self.Dict:
                self.Dict[keyword] = {"v": 1, "lcnt": 0, "valcnt": 0}

            state = self.Dict[keyword]
            version = state["v"]
            old_lcnt = state["lcnt"]
            old_valcnt = state["valcnt"]
            new_lcnt = old_lcnt + 1
            new_valcnt = old_valcnt + (1 if op == "add" else -1)
            k_vw = self._f1(keyword, version)
            tag = self._h1(k_vw, new_lcnt)
            data = self._make_masked_payload(k_vw, new_lcnt, {"op": op, "id": identifier})
            vt = _xor_bytes(
                _xor_bytes(self._f3(keyword, old_lcnt), self._f3(keyword, new_lcnt)),
                self._f3(identifier),
            )
            entry = {
                "tag": tag,
                "data": data,
                "vt": vt,
            }
            self.T_i[tag] = entry
            self.Dict[keyword] = {"v": version, "lcnt": new_lcnt, "valcnt": new_valcnt}
            if op == "add":
                keyword_tokens.append(self._f2(keyword))
            inverted_entries.append(entry)

        if op == "del":
            return {"A1": inverted_entries, "A2": None}
        forward_data = mask_forward(self._f2(identifier), puncture(ran_id, keyword_tokens))
        forward_entry = {
            "id": identifier,
            "data": forward_data,
            "vt": self._f3(identifier, forward_data),
        }
        self.T_f[identifier] = forward_entry
        return {"A1": inverted_entries, "A2": forward_entry}

    def encrypt_database(
        self,
        db_mapping: Dict[str, List[str]],
        b: int = 16,
        B: int = 64,
        progress_callback: Optional[Callable[[int], None]] = None,
        progress_update_every: int = 1000,
    ) -> SchemeOperationResult:
        """Build Guo2024 encrypted indexes by replaying insert updates."""

        self._require_keygen()
        if progress_update_every <= 0:
            raise ValueError("progress_update_every must be positive.")
        if not db_mapping:
            raise ValueError("db_mapping must not be empty.")

        self._reset_index_state()
        document_keywords = self._db_mapping_to_document_keywords(db_mapping)
        communication_bytes = 0
        pending_progress = 0

        def report_progress(count: int) -> None:
            nonlocal pending_progress
            if progress_callback is None or count <= 0:
                return
            pending_progress += count
            if pending_progress >= progress_update_every:
                progress_callback(pending_progress)
                pending_progress = 0

        for identifier in sorted(document_keywords):
            message = self._update_add_document(identifier, document_keywords[identifier])
            communication_bytes += sum_payloads_bytes([message])
            report_progress(len(document_keywords[identifier]))

        if progress_callback is not None and pending_progress:
            progress_callback(pending_progress)

        self.communication_by_module["IndexBuild"] = self.communication_by_module.get("IndexBuild", 0) + communication_bytes
        number_of_pairs = sum(len(set(identifiers)) for identifiers in db_mapping.values())
        return SchemeOperationResult(
            module="IndexBuild",
            elapsed_seconds=0,
            communication_bytes=communication_bytes,
            extra={
                "number_of_keywords": len(db_mapping),
                "number_of_pairs": number_of_pairs,
                "number_of_documents": len(document_keywords),
                "number_of_inverted_entries": len(self.T_i),
                "number_of_forward_entries": len(self.T_f),
                "verification": "xor-aggregated-tags",
                "supports_conjunctive_query": True,
                "paper_supports_conjunctive_query": True,
                "implemented_search_api": "single or conjunctive",
                "conjunctive_query_implemented": True,
                "benchmark_scope": "insert-only index construction",
                "full_protocol_reproduction": False,
                "mode": "base-forward-private",
                "b": b,
                "B": B,
                "note": "insert-only initial database construction",
            },
        )

    def query_token(self, keyword, conjunctive, state=None):
        if state is None:
            state = self.Dict[keyword]
        version = state["v"]
        return {
            "previous_key": self._f1(keyword, version - 1) if version > 1 else None,
            "current_key": self._f1(keyword, version),
            "lcnt": state["lcnt"],
            "mode": "conjunctive" if conjunctive else "single-keyword",
        }

    def lookup(self, token, inverted, forward, cache):
        """Algorithm 3, server steps. Only the current version forms a contiguous suffix."""
        key, previous = token["current_key"], token["previous_key"]
        proof = bytes(len(key))
        added, deleted = set(), set()
        scanned = cached_count = 0
        for counter in range(token["lcnt"], 0, -1):
            try:
                entry = inverted[self._h1(key, counter)]
            except KeyError:
                break
            payload = self._open_masked_payload(key, counter, entry["data"])
            if payload["op"] == "add":
                added.add(payload["id"])
            elif payload["op"] == "del":
                deleted.add(payload["id"])
            else:
                raise ValueError("unknown Guo operation")
            proof = _xor_bytes(proof, entry["vt"])
            scanned += 1
        if previous is not None:
            cached = cache[previous.hex()]
            added.update(cached["result_identifiers"])
            proof = _xor_bytes(proof, cached["proof"])
            cached_count = len(cached["result_identifiers"])
        ids = sorted(added - deleted)
        cache[key.hex()] = {"result_identifiers": ids, "proof": proof, "lcnt": token["lcnt"]}
        if token["mode"] == "single-keyword":
            return {"ids": ids, "proof": proof}, scanned, cached_count
        records, tag = [], bytes(len(key))
        for identifier in ids:
            row = forward[identifier]
            records.append((identifier, row["data"]))
            tag = _xor_bytes(tag, row["vt"])
        return {"records": records, "proof": proof, "forward_proof": tag}, scanned, cached_count

    def verify_query(self, keyword, rest, response):
        state = self.Dict[keyword]
        ids = [row[0] for row in response["records"]] if rest else response["ids"]
        if len(set(ids)) != len(ids) or len(ids) != state["valcnt"]:
            raise ValueError("incorrect Guo result cardinality")
        proof = _xor_bytes(self._f3(keyword, 0), self._f3(keyword, state["lcnt"]))
        for identifier in ids:
            proof = _xor_bytes(proof, self._f3(identifier))
        if not hmac.compare_digest(proof, response["proof"]):
            raise ValueError("Guo2024 verification failed.")
        if rest:
            ids = self.filter_forward(ids, response["records"], response["forward_proof"], rest)
        state["v"] += 1
        return ids

    def filter_forward(self, ids, records, tag, terms):
        if [row[0] for row in records] != list(ids):
            raise ValueError("forward records do not match verified candidates")
        proof = bytes(self.key_length_bytes)
        for identifier, data in records:
            proof = _xor_bytes(proof, self._f3(identifier, data))
        if not hmac.compare_digest(proof, tag):
            raise ValueError("incorrect Guo forward proof")
        points = [self._f2(term) for term in terms]
        result = []
        for identifier, data in records:
            evaluate = evaluator(mask_forward(self._f2(identifier), data), self.key_length_bytes)
            if all(evaluate(point) is None for point in points):
                result.append(identifier)
        return result

    def search(self, keyword: str, result_size_hint: Optional[int] = None) -> SchemeOperationResult:
        """Search the least frequent term and authenticate candidates before filtering."""

        self._require_keygen()
        terms = [keyword] if isinstance(keyword, str) else list(dict.fromkeys(keyword))
        if not terms:
            raise ValueError("empty Guo query")
        if any(term not in self.Dict for term in terms):
            # Algorithm 3 returns locally when the client dictionary has no entry.
            communication_bytes = 0
            self.communication_by_module.setdefault("Search", 0)
            return SchemeOperationResult(
                module="Search",
                elapsed_seconds=0,
                communication_bytes=communication_bytes,
                extra={
                    "keyword": keyword,
                    "result_count": 0,
                    "candidate_count": 0,
                    "verified": False,
                    "local_miss": True,
                    "proof_size": 0,
                    "result_identifiers": [],
                    "result_size_hint": result_size_hint,
                    "mode": "conjunctive" if len(terms) > 1 else "single-keyword",
                },
            )

        keyword = min(terms, key=lambda term: self.Dict[term]["valcnt"])
        rest = [term for term in terms if term != keyword]
        token = self.query_token(keyword, bool(rest))
        request_payload = {"token": token}
        response_payload, scanned_entries, cached_count = self.lookup(
            token, self.T_i, self.T_f, self.EDBcache
        )
        result_identifiers = self.verify_query(keyword, rest, response_payload)
        candidate_count = self.Dict[keyword]["valcnt"]
        proof = response_payload["proof"]
        communication_bytes = sum_payloads_bytes([request_payload, response_payload])
        self.communication_by_module["Search"] = self.communication_by_module.get("Search", 0) + communication_bytes
        return SchemeOperationResult(
            module="Search",
            elapsed_seconds=0,
            communication_bytes=communication_bytes,
            extra={
                "keyword": keyword,
                "result_count": len(result_identifiers),
                "candidate_count": candidate_count,
                "verified": True,
                "proof_size": len(proof) * (2 if rest else 1),
                "result_identifiers": result_identifiers,
                "result_size_hint": result_size_hint,
                "mode": "conjunctive" if rest else "single-keyword",
                "scanned_entries": scanned_entries,
                "cached_count": cached_count,
                "supports_conjunctive_query": True,
                "paper_supports_conjunctive_query": True,
                "implemented_search_api": "single or conjunctive",
                "conjunctive_query_implemented": True,
                "benchmark_scope": "insert-only database, verified search",
                "full_protocol_reproduction": False,
            },
        )

    def communication_summary(self) -> Dict[str, int]:
        """Return accumulated communication costs by module."""

        return dict(self.communication_by_module)
