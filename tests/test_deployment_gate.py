import unittest
from contextlib import nullcontext
from unittest.mock import Mock, patch

from src.distributed import client


class DeploymentGateTest(unittest.TestCase):
    def test_only_matching_android_foreground_persistent_manual_service_passes(self):
        pc = {"src_sha256":"pc"}
        device = dict(device_source_sha256="phone", is_android=True, sas_mode="manual",
                      manual_console_ready=True, secret_database_enabled=True)
        phone, channel = Mock(manual_sas=True), Mock()
        channel.call.return_value = pc
        with patch.object(client,"connect",side_effect=lambda *_: nullcontext(channel)), \
             patch.object(client,"environment",return_value=pc), \
             patch.object(client,"device_source_sha256",return_value="phone"):
            phone.environment.return_value = device
            self.assertEqual(client.inspect_deployment(phone,None)["device"], device)
            for key, value in (("device_source_sha256","old"),("is_android",False),
                               ("manual_console_ready",False),("secret_database_enabled",False),
                               ("sas_mode","simulated")):
                with self.subTest(key=key), self.assertRaises(ValueError):
                    phone.environment.return_value = dict(device,**{key:value})
                    client.inspect_deployment(phone,None)
            channel.call.return_value = {"src_sha256":"old"}
            phone.environment.return_value = device
            with self.assertRaises(ValueError):
                client.inspect_deployment(phone,None)
