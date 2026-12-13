import tempfile
import unittest
from pathlib import Path

from device_service.protocol import DeviceProtocolState
from src.common.parameters import device_profile_payload, make_parameters
from src.common.crypto_primitives import h1_to_group, is_group_member, scalar_inv, scalar_modulus
from src.related_work import Guo2024Scheme


class ReviewContracts(unittest.TestCase):
    def test_prime_order_blinding(self):
        for profile in (128, 256, 512):
            params = make_parameters(profile)
            q, p = scalar_modulus(params), params.group_prime
            x = h1_to_group("alice", "fixture", params=params)
            self.assertEqual(p,2*q+1)
            self.assertTrue(is_group_member(x,params))
            self.assertFalse(is_group_member(p-x,params))
            self.assertEqual(pow(pow(x,2,p),scalar_inv(2,params),p),x)
            with self.assertRaises(ValueError):
                DeviceProtocolState().initialize(dict(device_profile_payload(params),aid="a",k=str(q)))

    def test_device_secret_retry_and_conflict(self):
        message = dict(device_profile_payload(make_parameters(128)), aid="review", k="9")
        with tempfile.TemporaryDirectory() as folder:
            for db in (None, Path(folder) / "device.sqlite"):
                device = DeviceProtocolState(db)
                device.initialize(message)
                if db:
                    device = DeviceProtocolState(db)
                self.assertTrue(device.initialize(message)["success"])
                with self.assertRaises(ValueError):
                    device.initialize(dict(message, k="10"))
                with self.assertRaises(ValueError):
                    device.reset({})
                self.assertTrue(device.reset({"all": True})["success"])

    def test_guo_search_accounting(self):
        scheme = Guo2024Scheme()
        with self.assertRaises(ValueError):
            scheme.setup(129)
        scheme.setup(128)
        scheme.keygen()
        scheme.encrypt_database({"word": ["doc"]})
        used = scheme.search("word").communication_bytes
        miss = scheme.search(["word", "missing"])
        self.assertEqual(miss.extra["mode"], "conjunctive")
        self.assertEqual(scheme.communication_summary()["Search"], used)
