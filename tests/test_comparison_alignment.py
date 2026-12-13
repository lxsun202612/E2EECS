import sqlite3
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from src.common.parameters import make_parameters
from src.distributed.index_client import IndexClient
from src.distributed.index_service import IndexService
from src.related_work import OursE2EECSScheme, css, Guo2024Scheme, Hexie2025Scheme, Jianding2025Scheme
from src.related_work.chen2026 import Chen2026Scheme


MAPPING = {"a": ["1", "2"], "b": ["2", "3"]}


def initialized(cls):
    scheme = cls()
    scheme.setup(128)
    scheme.keygen()
    return scheme


class ComparisonAlignment(unittest.TestCase):
    def test_e2eecs_small_and_recursive_index_and_result_authentication(self):
        from src.benchmark.search_benchmark import _ours_index_only_search
        from src.phase4_data_retrieval import file_decrypt, keyword_search
        from src.phase4_data_retrieval.keyword_search import keyword_request, search_local_index

        scheme = initialized(OursE2EECSScheme)
        user, server, params = scheme.user, scheme.server, scheme.params
        mapping = {"secret": ["__PAD__", "a", "b", "c", "d"], "small": ["__PAD__"]}
        scheme.upload_synthetic_files_for_db(mapping)
        with self.assertRaises(ValueError):
            scheme.encrypt_database(mapping, b=1, B=1)
        scheme.encrypt_database(mapping, b=1, B=2)
        for word, expected in mapping.items():
            request = keyword_request(user, params, word)
            self.assertEqual(set(request), {"AID", "KC"})
            self.assertEqual(search_local_index(user, server, params, request)[0], expected)
            self.assertEqual(_ours_index_only_search(scheme, word).extra["result_identifiers"], expected)
            response = keyword_search(user, server, params, word)
            clear = file_decrypt(user, params, response)
            self.assertEqual(clear.decrypted_files, {i: ("content-" + i).encode() for i in expected})
            response.verification_tag = b"invalid"
            with patch("src.phase4_data_retrieval.file_decrypt.senc_decrypt") as decrypt:
                with self.assertRaisesRegex(ValueError, "verification failed"):
                    file_decrypt(user, params, response)
                decrypt.assert_not_called()

    def test_css_challenge_is_single_use(self):
        pp = css.setup(128)
        user, server = css.fresh_states()
        css.account_register(user, server, pp)
        css.prf_key_rec(user, server, pp)
        req = css.key_generate_user_start(user, pp)
        css.key_generate_server_step(server, req, pp)
        with self.assertRaisesRegex(RuntimeError, "no active"):
            css.key_generate_server_step(server, req, pp)

    def test_legacy_runner_uses_active_schemes(self):
        from pathlib import Path
        from tempfile import TemporaryDirectory
        from src.benchmark.experiment_config import ExperimentConfig
        from src.benchmark.scheme_runner import get_scheme_registry, run_build_index_benchmark

        with TemporaryDirectory() as path:
            root = Path(path)
            stats = root / "dataset_statistics.csv"
            stats.write_text("Database,n,m,N\nDB1,2,1,2\nEnron,2,1,2\n", encoding="utf-8")
            (root / "DB1_pairs.csv").write_text("keyword,identifier\na,1\na,2\n", encoding="utf-8")
            config = ExperimentConfig(dataset_statistics_path=stats, security_parameters=[128],
                                      repetitions=1, warmup_rounds=0)
            rows = run_build_index_benchmark(config)
            self.assertNotIn("Chen2026", get_scheme_registry())
            self.assertCountEqual([row.scheme for row in rows], config.scheme_names)
            self.assertTrue(all(row.communication_bytes > 0 for row in rows))

    def test_css_retries_session_collision(self):
        pp = css.setup(128)
        user, server = css.fresh_states()
        css.account_register_server_step(server, css.account_register_user_step(user, pp), pp)
        req = css.prf_key_rec_user_start(user, pp)
        size = pp.session_identifier_length_bytes
        first, second = b"a" * size, b"b" * size
        with patch.object(css, "random_bytes", side_effect=[first, first, second]):
            response = css.prf_key_rec_server_step(server, req, pp)
            self.assertEqual(response.SID, first)
            self.assertEqual(server.SR, {})
            css.prf_key_rec_user_finish(user, response, pp)
            css.key_generate(user, server, pp)
            self.assertEqual(css.prf_key_rec_server_step(server, req, pp).SID, second)
        self.assertEqual(server.SR, {first: user.aid})
        with self.assertRaises(ValueError):
            css.key_generate_server_step(server, css.CSSKeyGenerateRequest(T1=bytes(size)), pp)
        self.assertIsNone(server.pending)
        self.assertNotIn(second, server.SR)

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

    def test_guo_delete_after_first_query(self):
        scheme = initialized(Guo2024Scheme)
        scheme.encrypt_database(MAPPING)
        scheme.search("a")
        forward = dict(scheme.T_f)
        message = scheme.update_document("2", {"a", "b"}, "del")
        self.assertIsNone(message["A2"])
        self.assertEqual(forward, scheme.T_f)
        self.assertEqual(scheme.search("a").extra["result_identifiers"], ["1"])
        self.assertEqual(scheme.search("b").extra["result_identifiers"], ["3"])
        self.assertEqual(scheme.search(["a", "b"]).extra["result_identifiers"], [])
        self.assertTrue(scheme.search("b").extra["verified"])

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
                self.assertEqual(derive.call_count, 5 if cls is Hexie2025Scheme else 8)
            self.assertEqual(scheme.search("missing").communication_bytes, 0)
            if cls is Jianding2025Scheme:
                scheme.DI_mac["a"] = b"invalid"
                with self.assertRaises(ValueError):
                    scheme.search("a")

    def test_bidirectional_updates_and_compaction(self):
        for cls in (Hexie2025Scheme, Jianding2025Scheme):
            scheme = initialized(cls)
            scheme.encrypt_database(MAPPING)
            self.assertEqual(scheme.search_document("2").extra["result_keywords"], ["a", "b"])
            scheme.update_pair("a", "2", "del")
            self.assertEqual(scheme.search_document("2").extra["result_keywords"], ["b"])
            scheme.update_pair("a", "2", "ins")
            scheme.delete_document("1")
            self.assertEqual(scheme.search("a").extra["result_identifiers"], ["2"])
            scheme.compact()
            self.assertNotIn("1", scheme.DF)
            self.assertEqual(len(scheme.EIinx), 3)
            if cls is Jianding2025Scheme:
                scheme.DF_mac["2"] = b"wrong"
                with self.assertRaisesRegex(ValueError, "authentication"):
                    scheme.search_document("2")

    def test_chen_per_user_share_update_and_verify(self):
        scheme = Chen2026Scheme(gamma=4)
        scheme.setup(128)
        scheme.keygen()
        scheme.encrypt_database(MAPPING)
        self.assertEqual(scheme.modulus, 16)
        with self.assertRaises(PermissionError):
            scheme.search("a", user="other")
        scheme.share("other", "2")
        self.assertEqual(scheme.search("a", user="other").extra["result_identifiers"], ["2"])
        self.assertNotEqual(scheme.UsersKeys["other"], scheme.UsersKeys[scheme.default_user])
        scheme.update_document("2", {"b", "c"})
        self.assertEqual(scheme.search("a", user="other").extra["result_identifiers"], [])
        self.assertEqual(scheme.search("a").extra["result_identifiers"], ["1"])
        self.assertEqual(scheme.search(["b", "c"], user="other").extra["result_identifiers"], ["2"])
        scheme.share("other", "4", {"c"})
        self.assertEqual(scheme.search("c").extra["result_identifiers"], ["2"])
        self.assertEqual(scheme.search("c", user="other").extra["result_identifiers"], ["2", "4"])
        scheme.update_document("4", set())
        self.assertEqual(scheme.search("c", user="other").extra["result_identifiers"], ["2"])

    def test_chen_verification_reads_queue_again(self):
        scheme = initialized(Chen2026Scheme)
        scheme.encrypt_database(MAPPING)
        aggregate = scheme._aggregate

        def changed_queue(token):
            reply = aggregate(token)
            scheme.Queues[scheme.default_user].clear()
            return reply

        with patch.object(scheme, "_aggregate", side_effect=changed_queue):
            with self.assertRaisesRegex(ValueError, "state changed"):
                scheme.search("a")

    def test_chen_single_user_bitmap_and_tamper(self):
        scheme = initialized(Chen2026Scheme)
        build = scheme.encrypt_database(MAPPING)
        self.assertTrue(build.extra["supports_multi_user"])
        for count in (4, 2):
            result = scheme.search(["a", "b"]).extra
            self.assertEqual(result["result_identifiers"], ["2"])
            self.assertEqual(result["visited_entries"], count)
        for entry in scheme.EDB.values():
            entry["vt"] = bytes(len(entry["vt"]))
        with self.assertRaisesRegex(ValueError, "verification failed"):
            scheme.search("a")
