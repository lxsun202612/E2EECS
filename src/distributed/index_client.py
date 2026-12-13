"""Build on the PC, publish encrypted entries, then search on the SSH peer."""
from itertools import islice
from time import perf_counter_ns

from src.phase4_data_retrieval.keyword_search import keyword_request, search_output
from src.phase4_data_retrieval.file_decrypt import file_decrypt
from src.common import crypto_primitives as crypto
from src.common.serialization import byte_size
from src.benchmark.communication import accounting_clock, measure_payload_bytes
from src.phase3_data_encryption.build_enc_index import build_enc_index
from src.related_work import Guo2024Scheme, Hexie2025Scheme, Jianding2025Scheme


class IndexClient:
    def __init__(self, scheme, channel, user=None):
        self.scheme, self.channel, self.user = scheme, channel, user
        self.params = channel.params
        adapters = {"Guo2024": Guo2024Scheme, "Hexie2025": Hexie2025Scheme, "Jianding2025": Jianding2025Scheme}
        if scheme != "Ours":
            self.adapter = adapters[scheme]()
            self.adapter.setup(self.params.security_parameter)
            self.adapter.keygen()

    def store_encrypted_index(self, dictionary, array):
        self.tables = dictionary, array

    def build(self, mapping):
        with accounting_clock() as clock:
            result = self._build(mapping)
        result["payload_accounting_ns"] = clock[0]
        result["client_build_ns"] -= clock[0]
        if not 0 < clock[0] or result["client_build_ns"] <= 0:
            raise ValueError("invalid build timing partition")
        return result

    def _build(self, mapping):
        if self.scheme == "Guo2024":
            return self._build_guo(mapping)
        start = perf_counter_ns()
        if self.scheme == "Ours":
            result = build_enc_index(self.user, self, self.params, mapping)
        else:
            result = self.adapter.encrypt_database(mapping)
            self.tables = self.adapter.EIinx, self.adapter.EFinx
        build_ns = perf_counter_ns() - start
        logical_bytes = result.communication_bytes
        del result
        upload_start = perf_counter_ns()
        server_ns = 0
        for table, items in zip(("inverted", "forward"), self.tables):
            entries = iter(items.items())
            while batch := list(islice(entries, 512)):
                ack = self.channel.call("index_write", table=table, rows=batch)
                if ack["count"] != len(batch):
                    raise ValueError("incomplete index upload")
                server_ns += self.channel.events[-1]["server_service_ns"]
        return dict(client_build_ns=build_ns, upload_wall_ns=perf_counter_ns()-upload_start,
                    server_storage_ns=server_ns, logical_build_bytes=logical_bytes)

    def _build_guo(self, mapping):
        # Send completed records in bounded batches. Upload is outside build time.
        started = perf_counter_ns()
        adapter = self.adapter
        adapter._reset_index_state()
        documents = adapter._db_mapping_to_document_keywords(mapping)
        logical = pending = upload = storage = 0

        def flush():
            nonlocal upload, storage
            before = perf_counter_ns()
            for name, entries in (("inverted", adapter.T_i), ("forward", adapter.T_f)):
                rows = iter(entries.items())
                while batch := list(islice(rows, 512)):
                    ack = self.channel.call("index_write", table=name, rows=batch)
                    if ack["count"] != len(batch):
                        raise ValueError("incomplete Guo upload")
                    storage += self.channel.events[-1]["server_service_ns"]
                entries.clear()
            upload += perf_counter_ns() - before

        for identifier in sorted(documents):
            message = adapter._update_add_document(identifier, documents.pop(identifier))
            size = measure_payload_bytes(message)
            logical += size
            pending += size
            if pending >= 2**20:
                flush()
                pending = 0
        if pending:
            flush()
        return dict(client_build_ns=perf_counter_ns()-started-upload, upload_wall_ns=upload,
                    server_storage_ns=storage, logical_build_bytes=logical)

    def retrieve(self, keyword):
        """Complete Phase 4, including ownership checks, result MAC and file decryption."""
        if self.scheme != "Ours":
            raise ValueError("file retrieval requires E2EECS")
        request = keyword_request(self.user, self.params, keyword)
        response = self.channel.call("retrieve", request=request)
        result = search_output(self.user, keyword, request, response)
        with self.channel.metrics.timed("FileDecrypt", "User"):
            return file_decrypt(self.user, self.params, result)

    def search(self, keyword):
        """Benchmark only the encrypted index lookup and result check."""
        start = perf_counter_ns()
        if self.scheme == "Ours":
            state = self.user.state
            token = keyword_request(self.user, self.params, keyword)
        elif self.scheme == "Guo2024":
            terms = [keyword] if isinstance(keyword, str) else list(dict.fromkeys(keyword))
            if not terms:
                raise ValueError("empty Guo query")
            if any(term not in self.adapter.Dict for term in terms):
                return [], dict(client_search_ns=perf_counter_ns()-start, server_search_ns=0,
                                search_round_trip_ns=0, logical_query_bytes=0)
            keyword = min(terms, key=lambda term: self.adapter.Dict[term]["valcnt"])
            rest = [term for term in terms if term != keyword]
            token = self.adapter.query_token(keyword, bool(rest))
        else:
            if keyword not in self.adapter.DI:
                return [], dict(client_search_ns=perf_counter_ns()-start, server_search_ns=0,
                                search_round_trip_ns=0, logical_query_bytes=0)
            keys = self.adapter._derive_index_keys(keyword, "inverted")
            token = {"mask_key": keys["mask_key"], "state": self.adapter.DI[keyword]}
        token_ns = perf_counter_ns() - start
        response = self.channel.call("index_search", scheme=self.scheme, token=token)
        start = perf_counter_ns()
        if self.scheme == "Ours":
            ids = response["ids"]
            if not crypto.mac_verify(state.k_verify, ids, response["tag"], self.params):
                raise ValueError("incorrect result tag")
        elif self.scheme == "Guo2024":
            ids = self.adapter.verify_query(keyword, rest, response)
        else:
            ids = self.adapter.decrypt_chain(keyword, keys, response["ciphertexts"])
        ids = sorted(set(ids))
        client_ns = token_ns + perf_counter_ns() - start
        return ids, dict(client_search_ns=client_ns, server_search_ns=self.channel.events[-1]["server_service_ns"],
                         search_round_trip_ns=self.channel.events[-1]["round_trip_ns"],
                         logical_query_bytes=byte_size(token)+byte_size(response))
