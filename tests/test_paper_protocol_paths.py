import unittest
import threading
from unittest.mock import patch
from http.server import ThreadingHTTPServer

from device_service.app import DeviceRequestHandler
from src.benchmark.remote_device import RemoteDeviceClient, RemoteDeviceError

from src.related_work import Guo2024Scheme, Hexie2025Scheme, Jianding2025Scheme


class PaperPathsTest(unittest.TestCase):
    def test_guo_hash_profile(self):
        import hashlib
        scheme = Guo2024Scheme()
        key = bytes(range(16))
        inp = key + (1).to_bytes(8, "big")
        self.assertEqual(scheme._h1(key, 1), hashlib.sha256(b"H1" + inp).hexdigest()[:48])
        blocks = [hashlib.sha256(b"H2" + inp + i.to_bytes(4, "big")).digest()[:24]
                  for i in range(3)]
        for size in (0, 1, 24, 25, 48, 49):
            self.assertEqual(scheme._h2(key, 1, size), b"".join(blocks)[:size])

    def test_authenticate_before_conjunctive_filter(self):
        scheme = Guo2024Scheme()
        scheme.setup(128)
        scheme.keygen()
        scheme.encrypt_database({"a": ["1","2"], "b": ["2","3"]})
        self.assertEqual(scheme.search(["a","b"]).extra["result_identifiers"], ["2"])
        scheme.T_f["1"]["data"] += b"x"
        with self.assertRaisesRegex(ValueError, "forward proof"):
            scheme.search(["a","b"])

    def test_constrained_key_evaluates_only_outside_punctures(self):
        from src.related_work.punctured_prf import puncture, evaluator
        seed, first, near, other = (i.to_bytes(16, "big") for i in [3,0,1,2])
        intact = evaluator(puncture(seed, []), 16)
        constrained = evaluator(puncture(seed, [first, near]), 16)
        self.assertIsNone(constrained(first))
        self.assertIsNone(constrained(near))
        self.assertEqual(constrained(other), intact(other))

    def test_manual_sas_does_not_accept_network_checksum(self):
        sid = "a" * 32 + "-prf"
        with ThreadingHTTPServer(("127.0.0.1", 0), DeviceRequestHandler) as server:
            server.manual_sas = True
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                url = f"http://127.0.0.1:{server.server_port}"
                with patch("device_service.app.read_manual_sas", return_value="01234567") as local_input, patch(
                    "device_service.app.DEVICE_STATE.checksum",
                    return_value={"success": True, "result": {"U_prime": "2"}, "device_elapsed_ns": 10}
                ) as verify:
                    manual = RemoteDeviceClient(url, manual_sas=True)
                    manual.prf_key_rec_checksum(sid, bytes.fromhex("01234567"))
                    verify.assert_called_once_with({"session_id": sid, "SumCT": "01234567"})
                    with self.assertRaises(RemoteDeviceError):
                        RemoteDeviceClient(url).prf_key_rec_checksum(sid, bytes.fromhex("01234567"))
                    self.assertEqual(local_input.call_count, 1)
                    self.assertEqual(verify.call_count, 1)
            finally:
                server.shutdown()
                thread.join()

    def test_single_term_never_requires_forward_index(self):
        scheme = Guo2024Scheme()
        scheme.setup(128)
        scheme.keygen()
        scheme.encrypt_database({"term": ["a", "b"]})
        scheme.T_f.clear()
        for _ in range(2):
            result = scheme.search("term").extra
            self.assertEqual(result["result_identifiers"], ["a", "b"])
            self.assertEqual(result["proof_size"], 16)

    def test_chains_apply_last_update(self):
        for cls in (Hexie2025Scheme, Jianding2025Scheme):
            with self.subTest(scheme=cls.__name__):
                scheme = cls()
                scheme.setup(128)
                scheme.keygen()
                scheme.encrypt_database({"term": ["a", "b"]})
                scheme._update_inverted("term", "a", op="del")
                self.assertEqual(scheme.search("term").extra["result_identifiers"], ["b"])
                scheme._update_inverted("term", "a", op="ins")
                self.assertEqual(scheme.search("term").extra["result_identifiers"], ["a", "b"])
