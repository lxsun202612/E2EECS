import unittest

from src.common.crypto_primitives import h3_to_key, int_to_bytes
from src.common.parameters import make_parameters
from src.common.search_key import keyword_envelope_key


class KeywordEnvelopeKeyTest(unittest.TestCase):
    def test_phase_four_derives_from_raw_group_element_once(self):
        for profile in (128, 256, 512):
            with self.subTest(profile=profile):
                params = make_parameters(profile)
                raw = int_to_bytes(16, params)
                derived = keyword_envelope_key(raw, params)
                self.assertEqual(derived, h3_to_key(16, params))
                with self.assertRaises(ValueError):
                    keyword_envelope_key(derived, params)
