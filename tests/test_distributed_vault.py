"""Local conformance test across device HTTP and fresh cloud worker processes."""
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import contextmanager
from http.server import ThreadingHTTPServer

from device_service.app import DeviceRequestHandler
from src.benchmark.remote_device import RemoteDeviceClient
from src.common.parameters import make_parameters
from src.distributed.client import Vault
from src.distributed.index_client import IndexClient
from src.distributed.paired import sample
from src.distributed.preflight import business_roundtrip
from src.entities.user import User


class VaultTest(unittest.TestCase):
    def test_recovery_after_client_and_cloud_restart(self):
        with tempfile.TemporaryDirectory() as directory, ThreadingHTTPServer(
            ("127.0.0.1", 0), DeviceRequestHandler
        ) as service:
            thread = threading.Thread(target=service.serve_forever, daemon=True)
            thread.start()
            phone = RemoteDeviceClient(f"http://127.0.0.1:{service.server_port}")
            @contextmanager
            def channel(params):
                with subprocess.Popen([sys.executable, "-m", "src.distributed.cloud"],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      env=dict(os.environ, USERPROFILE=directory, HOME=directory,
                                               PYTHONDONTWRITEBYTECODE="1")) as proc:
                    try:
                        yield Vault(proc, phone, params)
                    finally:
                        proc.stdin.close()
            try:
                import hashlib
                business_file = b"original\x00\xff\r\n"
                receipt = business_roundtrip(lambda: channel(make_parameters(128)), "acceptance",
                                            "test-only", business_file)
                self.assertTrue(receipt["fresh_channel_search"] and receipt["byte_equal"])
                self.assertEqual(receipt["recovered_sha256"],hashlib.sha256(business_file).hexdigest())
                for profile in (128, 256, 512):
                    with self.subTest(profile=profile):
                        aid, password = f"fixture-{profile}", "test-only"
                        identifier = f"fixture-{profile}.bin"
                        params = make_parameters(profile)
                        content = bytes(range(256))
                        for scheme in ("CSS", "E2EECS"):
                            with channel(params) as member:
                                marks = list(sample(member, scheme, aid + "pair", password))
                                self.assertTrue(all(ns > 0 for _, _, ns in marks))
                                self.assertEqual(any(p == "Device" for _, p, _ in marks), scheme == "E2EECS")
                        with channel(params) as vault:
                            vault.register(User(aid, password))
                        with channel(params) as vault:
                            user = User(aid, password)
                            vault.recover(user)
                            if profile != 128:
                                with self.assertRaisesRegex(FileExistsError, "file_id_in_use"):
                                    vault.upload(user, "fixture-128.bin", content)
                            with self.assertRaisesRegex(ValueError, "rejected upload"):
                                vault.store_uploaded_file(aid, "wrong-sid", identifier, b"", b"", b"", b"")
                            vault.upload(user, identifier, content)
                        with channel(params) as vault:
                            with self.assertRaises(ValueError):
                                vault.download(User(aid, password), identifier)
                            with self.assertRaises(ValueError):
                                vault.recover(User(aid, "incorrect"))
                            fresh_user = User(aid, password)
                            vault.recover(fresh_user)
                            self.assertEqual(content, vault.download(fresh_user, identifier))
                        mapping = {"invoice": [str(i) for i in range(73)], "paid": ["0"]}
                        for scheme in ("Ours", "Guo2024", "Hexie2025", "Jianding2025"):
                            with self.subTest(scheme=scheme), channel(params) as vault:
                                user = User(aid, password)
                                if scheme == "Ours":
                                    vault.recover(user)
                                index = IndexClient(scheme, vault, user)
                                index.build(mapping)
                                if scheme == "Guo2024":
                                    self.assertEqual(index.search(["invoice", "paid"])[0], ["0"])
                                if scheme == "Ours":
                                    with self.assertRaisesRegex(ValueError, "rejected retrieve"):
                                        index.retrieve("paid")  # Indexed but not uploaded.
                                    vault.call("index_publish")
                                for keyword, expected in mapping.items():
                                    ids, costs = index.search(keyword)
                                    self.assertEqual(ids, sorted(expected))
                                    self.assertGreater(costs["server_search_ns"], 0)
                        with channel(params) as vault:
                            fresh = User(aid, password)
                            vault.recover(fresh)
                            vault.call("index_restore")
                            self.assertEqual(IndexClient("Ours", vault, fresh).search("invoice")[0],
                                             sorted(mapping["invoice"]))
            finally:
                service.shutdown()
                thread.join()
