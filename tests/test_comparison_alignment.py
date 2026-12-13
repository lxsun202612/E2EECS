import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from src.common.parameters import make_parameters
from src.distributed.index_client import IndexClient
from src.distributed.index_service import IndexService
from src.related_work import css, Guo2024Scheme, Hexie2025Scheme, Jianding2025Scheme
from src.related_work.chen2026 import Chen2026Scheme


MAPPING = {"a": ["1", "2"], "b": ["2", "3"]}


def initialized(cls):
    scheme = cls()
    scheme.setup(128)
    scheme.keygen()
    return scheme


class ComparisonAlignment(unittest.TestCase):
    def test_css_retries_session_collision(self):
        pp = css.setup(128)
        user, server = css.fresh_states()
        css.account_register_server_step(server, css.account_register_user_step(user, pp), pp)
        req = css.prf_key_rec_user_start(user, pp)
        size = pp.session_identifier_length_bytes
        first, second = b"a" * size, b"b" * size
        with patch.object(css, "random_bytes", side_effect=[first, first, second]):
            self.assertEqual(css.prf_key_rec_server_step(server, req, pp).SID, first)
            self.assertEqual(css.prf_key_rec_server_step(server, req, pp).SID, second)
        self.assertEqual(len(server.SR), 2)

    def test_guo_version_suffix(self):
        scheme = initialized(Guo2024Scheme)
        scheme.encrypt_database(MAPPING)
        self.assertEqual(scheme.search("a").extra["scanned_entries"], 2)
        repeat = scheme.search("a").extra
        self.assertEqual((repeat["scanned_entries"], repeat["cached_count"]), (0, 2))
        scheme._update_add_document("4", {"a"})
        update = scheme.search("a").extra
        self.assertEqual(update["result_identifiers"], ["1", "2", "4"])
        self.assertEqual((update["scanned_entries"], update["cached_count"]), (1, 2))

    def test_sqlite_search_paths(self):
        for name in ("Guo2024", "Hexie2025", "Jianding2025"):
            with self.subTest(scheme=name):
                db = sqlite3.connect(":memory:")
                self.addCleanup(db.close)
                service = IndexService(db)
                actions = {"index_search": service.search, "index_write": service.write}
                channel = SimpleNamespace(params=make_parameters(128),
                                          events=[dict(server_service_ns=1, round_trip_ns=1)],
                                          call=lambda action, **args: actions[action](**args))
                client = IndexClient(name, channel)
                client.build(MAPPING)
                self.assertEqual(client.search("missing")[1]["logical_query_bytes"], 0)
                self.assertEqual(client.search("a")[0], ["1", "2"])
                self.assertEqual(client.search("a")[0], ["1", "2"])
                if name == "Guo2024":
                    self.assertEqual(client.adapter.Dict["a"]["v"], 3)
                    self.assertEqual(client.search(["a", "b"])[0], ["2"])
                    service.reset()
                    self.assertFalse(service.guo_cache)
                else:
                    actions["index_search"] = lambda **args: {"ciphertexts": []}
                    with self.assertRaisesRegex(ValueError, "empty response"):
                        client.search("a")

    def test_build_key_reuse_and_chain_verification(self):
        for cls in (Hexie2025Scheme, Jianding2025Scheme):
            scheme = initialized(cls)
            with patch.object(scheme, "_derive_index_keys", wraps=scheme._derive_index_keys) as derive:
                scheme.encrypt_database(MAPPING)
                self.assertEqual(derive.call_count, 5)
            self.assertEqual(scheme.search("missing").communication_bytes, 0)
            if cls is Jianding2025Scheme:
                scheme.DI_mac["a"] = b"invalid"
                with self.assertRaises(ValueError):
                    scheme.search("a")

    def test_chen_single_user_bitmap_and_tamper(self):
        scheme = initialized(Chen2026Scheme)
        build = scheme.encrypt_database(MAPPING)
        self.assertFalse(build.extra["supports_multi_user"])
        for count in (4, 2):
            result = scheme.search(["a", "b"]).extra
            self.assertEqual(result["result_identifiers"], ["2"])
            self.assertEqual(result["visited_entries"], count)
        for entry in scheme.EDB.values():
            entry["vt"] = bytes(len(entry["vt"]))
        with self.assertRaisesRegex(ValueError, "verification failed"):
            scheme.search("a")
