"""Experimental local implementation of VM-DSSE-FB; not a formal comparison baseline."""

from __future__ import annotations

import hashlib
import hmac
import os
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set

from src.benchmark.communication import sum_payloads_bytes
from src.common.crypto_primitives import enc_decrypt, enc_encrypt
from src.common.parameters import E2EECSParameters, make_parameters
from src.common.serialization import from_bytes, to_bytes
from src.related_work.base import SchemeOperationResult, SearchableEncryptionScheme


def _random_bytes(length: int) -> bytes:
    if length < 0:
        raise ValueError("length must be non-negative.")
    return os.urandom(length)


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    if len(a) != len(b):
        raise ValueError("a and b must have the same length.")
    return bytes(left ^ right for left, right in zip(a, b))


class Chen2026Scheme(SearchableEncryptionScheme):
    """Local owner, user and cloud roles for VM-DSSE-FB Algorithms 1-5."""

    name = "Chen2026"
    scheme_name = "Chen2026"

    def __init__(self, security_parameter: int = 128, gamma: Optional[int] = None):
        self.security_parameter = security_parameter
        self.key_length_bytes = security_parameter // 8
        if gamma is not None and (type(gamma) is not int or gamma < 1):
            raise ValueError("gamma must be a positive bitmap width")
        self.gamma = gamma
        self.bitmap_length = 0
        self.default_user = "user0"
        self.UsersKeys: Dict[str, tuple[bytes, bytes]] = {}
        self.params: E2EECSParameters = make_parameters(security_parameter)
        self.CT: Dict[str, Dict[str, Dict[str, Any]]] = {}
        self.EDB: Dict[str, Dict[str, Any]] = {}
        self.Queues: Dict[str, List[Dict[str, Any]]] = {}
        self.AccessList: Dict[str, Set[str]] = {}
        self.identifier_to_position: Dict[str, int] = {}
        self.position_to_identifier: Dict[int, str] = {}
        self.document_keywords: Dict[str, Set[str]] = {}
        self.communication_by_module: Dict[str, int] = {}
        self.is_setup = False
        self.is_keygen = False

    def _require_setup(self) -> None:
        if not self.is_setup:
            raise ValueError("setup must be executed before this operation.")

    def _require_keygen(self) -> None:
        self._require_setup()
        if not self.is_keygen:
            raise ValueError("keygen must be executed before this operation.")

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

    def _derive_user_keyword_keys(self, user: str, keyword: str) -> Dict[str, bytes]:
        self._require_keygen()
        material = self._prf(self.UsersKeys[user][0], keyword, 2 * self.key_length_bytes)
        return {"Kw": material[:self.key_length_bytes], "Kwp": material[self.key_length_bytes:]}

    def _h1(self, Kw: bytes, state: bytes) -> str:
        return hmac.new(Kw, to_bytes(("H1", state)), hashlib.sha256).hexdigest()

    def _h2(self, Kw: bytes, state: bytes) -> bytes:
        return self._prf(Kw, ("H2", state), self.key_length_bytes)

    def _h3(self, Kwp: bytes, counter: int) -> int:
        mask = self._prf(Kwp, ("H3", counter), (self.bitmap_length + 7) // 8)
        return int.from_bytes(mask, "big") % self.modulus

    def _f1(self, user, *parts):
        return self._prf(self.UsersKeys[user][1], ("F1", parts), self.key_length_bytes)

    def _encode_queue_item(self, user, obj):
        return enc_encrypt(self.UsersKeys[user][1], obj, self.params, aad=("chen2026", "queue", user))

    def _decode_queue_item(self, user, obj):
        return from_bytes(enc_decrypt(self.UsersKeys[user][1], obj, self.params,
                                      aad=("chen2026", "queue", user)))

    def _pack(self, value):
        return value.to_bytes((self.bitmap_length + 7) // 8, "big")

    def setup(self, security_parameter: int) -> SchemeOperationResult:
        """Initialize local VM-DSSE-FB parameters and empty state."""

        self.security_parameter = security_parameter
        self.key_length_bytes = security_parameter // 8
        self.params = make_parameters(security_parameter)
        self.modulus = 1
        self.default_user = "user0"
        self.UsersKeys = {}
        self.CT = {}
        self.EDB = {}
        self.Queues = {}
        self.AccessList = {}
        self.identifier_to_position = {}
        self.position_to_identifier = {}
        self.document_keywords = {}
        self.communication_by_module = {}
        self.bitmap_length = self.gamma or 0
        self.modulus = 1 << self.bitmap_length
        self.is_setup = True
        self.is_keygen = False
        return SchemeOperationResult(
            module="Setup",
            elapsed_seconds=0,
            communication_bytes=0,
            extra={
                "security_parameter": security_parameter,
                "mode": "VM-DSSE-FB-local",
                "supports_multi_user": True,
                "supports_multi_keyword_query": True,
            },
        )

    def _authorize_user(self, user):
        # A second share must not invalidate earlier entries for this user.
        if user not in self.UsersKeys:
            self.UsersKeys[user] = (_random_bytes(self.key_length_bytes), _random_bytes(self.key_length_bytes))
            self.Queues[user] = []
            self.CT[user] = {}

    def keygen(self) -> SchemeOperationResult:
        self._require_setup()
        self._authorize_user(self.default_user)
        self.is_keygen = True
        return SchemeOperationResult("KeyGen", 0, 0, {"default_user": self.default_user})

    def _db_mapping_to_document_keywords(self, db_mapping: Dict[str, List[str]]) -> Dict[str, Set[str]]:
        document_keywords: Dict[str, Set[str]] = defaultdict(set)
        for keyword in sorted(db_mapping):
            for identifier in sorted(set(db_mapping[keyword])):
                document_keywords[identifier].add(keyword)
        return {identifier: set(document_keywords[identifier]) for identifier in sorted(document_keywords)}

    def _initialize_bitmap_positions(self, document_keywords: Dict[str, Set[str]]) -> None:
        number_of_documents = len(document_keywords)
        self.bitmap_length = self.gamma or max(1, number_of_documents)
        if self.bitmap_length < number_of_documents:
            raise ValueError("gamma must cover all document positions")
        self.modulus = 1 << self.bitmap_length
        self.identifier_to_position = {}
        self.position_to_identifier = {}
        for position, identifier in enumerate(sorted(document_keywords)):
            self.identifier_to_position[identifier] = position
            self.position_to_identifier[position] = identifier

    def _reset_index_state(self) -> None:
        self.CT = {}
        self.EDB = {}
        self.UsersKeys = {}
        self.Queues = {}
        self._authorize_user(self.default_user)
        self.AccessList = defaultdict(set)
        self.identifier_to_position = {}
        self.position_to_identifier = {}
        self.document_keywords = {}

    def share(self, user, identifier, keywords=None):
        """Algorithm 2: grant access to one document, not the entire index."""
        self._require_keygen()
        if not user or not identifier or user in self.AccessList.get(identifier, set()):
            raise ValueError("invalid or duplicate grant")
        if identifier not in self.document_keywords:
            words = set(keywords or ())
            if not words or len(self.identifier_to_position) >= self.bitmap_length:
                raise ValueError("new document needs keywords and a free bitmap position")
            pos = len(self.identifier_to_position)
            self.identifier_to_position[identifier] = pos
            self.position_to_identifier[pos] = identifier
            self.document_keywords[identifier] = words
        elif keywords is not None and set(keywords) != self.document_keywords[identifier]:
            raise ValueError("use update_document to change keywords")
        self._authorize_user(user)
        self.AccessList.setdefault(identifier, set()).add(user)
        return [self._update_pair(user, word, identifier, 1)
                for word in sorted(self.document_keywords[identifier])]

    def update_document(self, identifier, keywords):
        """Algorithm 3: send signed one-bit deltas to each authorized user."""
        self._require_keygen()
        if not self.AccessList.get(identifier):
            raise KeyError("unshared document")
        old, new = self.document_keywords[identifier], set(keywords)
        messages = [self._update_pair(user, word, identifier, 1 if word in new else -1)
                    for user in sorted(self.AccessList[identifier]) for word in sorted(old ^ new)]
        self.document_keywords[identifier] = new
        return messages

    def _update_pair(self, user, keyword, identifier, sign):
        keys = self._derive_user_keyword_keys(user, keyword)
        Kw, Kwp = keys["Kw"], keys["Kwp"]
        old_record = self.CT[user].get(keyword)
        if old_record is None:
            old_record = {"state": _random_bytes(self.key_length_bytes), "counter": -1}
        old_state = old_record["state"]
        old_counter = old_record["counter"]
        new_counter = old_counter + 1
        new_state = _random_bytes(self.key_length_bytes)

        UT = self._h1(Kw, new_state)
        CST = _xor_bytes(old_state, self._h2(Kw, new_state))
        bitmap = sign << self.identifier_to_position[identifier]
        sk_c = self._h3(Kwp, new_counter)
        ec = self._pack((sk_c + bitmap) % self.modulus)
        vt = _xor_bytes(
            _xor_bytes(self._f1(user, keyword, old_counter), self._f1(user, keyword, new_counter)),
            self._f1(user, identifier),
        )

        edb_entry = {"encrypted_bitmap": ec, "CST": CST, "vt": vt}
        self.EDB[UT] = edb_entry

        queue_item = self._encode_queue_item(user,
            {
                "keyword": keyword,
                "counter": new_counter,
                "state": new_state,
            }
        )
        self.Queues[user].append(queue_item)
        self.CT[user][keyword] = {
            "state": new_state,
            "counter": new_counter,
        }
        return {"EDB": (UT, edb_entry), "Queue": (user, queue_item)}

    def encrypt_database(
        self,
        db_mapping: Dict[str, List[str]],
        b: int = 16,
        B: int = 64,
    ) -> SchemeOperationResult:
        """Build the insert-only Chen2026 encrypted bitmap index."""

        self._require_keygen()
        if not db_mapping:
            raise ValueError("db_mapping must not be empty.")

        document_keywords = self._db_mapping_to_document_keywords(db_mapping)
        if self.gamma is not None and len(document_keywords) > self.gamma:
            raise ValueError("gamma must cover all document positions")
        self._reset_index_state()
        self._initialize_bitmap_positions(document_keywords)
        self.document_keywords = document_keywords

        messages: List[Dict[str, Any]] = []
        for identifier in sorted(document_keywords):
            messages.extend(self.share(self.default_user, identifier))

        communication_bytes = sum_payloads_bytes(messages)
        self.communication_by_module["IndexBuild"] = communication_bytes
        number_of_pairs = sum(len(set(ids)) for ids in db_mapping.values())
        return SchemeOperationResult(
            module="IndexBuild",
            elapsed_seconds=0,
            communication_bytes=communication_bytes,
            extra={
                "number_of_keywords": len(db_mapping),
                "number_of_pairs": number_of_pairs,
                "number_of_documents": len(document_keywords),
                "bitmap_length": self.bitmap_length,
                "number_of_edb_entries": len(self.EDB),
                "number_of_queue_entries": len(self.Queues[self.default_user]),
                "verification": "workload-proof",
                "supports_multi_user": True,
                "supports_multi_keyword_query": True,
                "multi_keyword_query_implemented": True,
                "mode": "VM-DSSE-FB-local",
                "b": b,
                "B": B,
                "note": "insert-only initial database construction with bitmap updates",
            },
        )

    def _aggregate(self, token):
        state, counter, key = token["state"], token["counter"], token["Kw"]
        proof = bytes(self.key_length_bytes)
        total, visited = 0, []
        for _ in range(counter, -1, -1):
            address = self._h1(key, state)
            entry = self.EDB[address]
            visited.append(address)
            total = (total + int.from_bytes(entry["encrypted_bitmap"], "big")) % self.modulus
            proof = _xor_bytes(proof, entry["vt"])
            if entry["CST"] is None:
                break
            state = _xor_bytes(entry["CST"], self._h2(key, state))
        for address in visited:
            del self.EDB[address]
        packed = self._pack(total)
        self.EDB[visited[0]] = {"encrypted_bitmap": packed, "CST": None, "vt": proof}
        return (packed, proof), len(visited)

    def _fetch_state(self, user, messages):
        queue = list(self.Queues[user])
        messages.extend([{"user": user, "request": "fetch-queue"}, {"queue": queue}])
        local = {}
        for item in queue:
            row = self._decode_queue_item(user, item)
            if row["counter"] > local.get(row["keyword"], {}).get("counter", -1):
                local[row["keyword"]] = row
        return local

    def _verify(self, user, queried, results, messages):
        """Algorithm 5: re-read the user's queue and verify every term."""
        current = self._fetch_state(user, messages)
        for word, (bits, proof) in results.items():
            if current.get(word) != queried[word]:
                raise ValueError("Chen2026 state changed during search")
            counter = current[word]["counter"]
            expected = _xor_bytes(self._f1(user, word, -1), self._f1(user, word, counter))
            for pos, identifier in self.position_to_identifier.items():
                if bits & (1 << pos):
                    expected = _xor_bytes(expected, self._f1(user, identifier))
            if not hmac.compare_digest(expected, proof):
                raise ValueError("Chen2026 workload-proof verification failed")

    def search(self, keyword, result_size_hint=None, *, user=None) -> SchemeOperationResult:
        self._require_keygen()
        user = self.default_user if user is None else user
        if user not in self.UsersKeys:
            raise PermissionError("unknown data user")
        terms = [keyword] if isinstance(keyword, str) else list(dict.fromkeys(keyword))
        if not terms:
            raise ValueError("empty Chen query")
        messages = []
        local = self._fetch_state(user, messages)
        visited = 0
        known = all(word in local for word in terms)
        hits = 0
        if known:
            keys = [self._derive_user_keyword_keys(user, word) for word in terms]
            tokens = [dict(Kw=pair["Kw"], state=local[word]["state"], counter=local[word]["counter"])
                      for word, pair in zip(terms, keys)]
            replies = []
            for token in tokens:
                reply, count = self._aggregate(token)
                visited += count
                replies.append(reply)
            messages.extend([tokens, replies])
            results = {}
            for word, pair, (packed, proof) in zip(terms, keys, replies):
                counter = local[word]["counter"]
                mask = sum(self._h3(pair["Kwp"], j) for j in range(counter + 1))
                bits = (int.from_bytes(packed, "big") - mask) % self.modulus
                if bits >> len(self.position_to_identifier):
                    raise ValueError("invalid bitmap position")
                results[word] = (bits, proof)
            self._verify(user, local, results, messages)
            hits = self.modulus - 1
            for bits, _ in results.values():
                hits &= bits
        ids = sorted(doc for pos, doc in self.position_to_identifier.items() if hits & (1 << pos))
        size = sum_payloads_bytes(messages)
        self.communication_by_module["Search"] = size
        return SchemeOperationResult(
            module="Search", elapsed_seconds=0, communication_bytes=size,
            extra=dict(keyword=keyword, result_count=len(ids), result_identifiers=ids,
                       verified=known, proof_size=len(terms)*self.key_length_bytes if known else 0,
                       bitmap_length=self.bitmap_length, queue_entries_processed=len(self.Queues[user]) * (2 if known else 1),
                       visited_entries=visited, result_size_hint=result_size_hint,
                       supports_multi_user=True, supports_multi_keyword_query=True,
                       multi_keyword_query_implemented=True, mode="VM-DSSE-FB-local"),
        )

    def communication_summary(self) -> Dict[str, int]:
        """Return communication bytes accumulated by module."""

        return dict(self.communication_by_module)
