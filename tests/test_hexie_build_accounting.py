import unittest

from src.benchmark.communication import sum_payloads_bytes
from src.related_work.hexie2025 import Hexie2025Scheme


class HexieBuildAccountingTests(unittest.TestCase):
    def test_build_bytes_match_individual_protocol_messages(self):
        scheme = Hexie2025Scheme()
        scheme.setup(128)
        scheme.keygen()
        for mapping in ({"one": ["a", "b", "a"], "two": ["a"]}, {"two": ["x"]}):
            progress = []
            result = scheme.encrypt_database(mapping, progress_callback=progress.append,
                                             progress_update_every=2)
            expected_count = sum(len(set(ids)) for ids in mapping.values())
            self.assertEqual(sum(progress), expected_count)
            self.assertEqual(len(scheme.EIinx), expected_count)
            self.assertEqual(len(scheme.EFinx), expected_count)
            messages = [{"EIinx": v} for v in scheme.EIinx.values()]
            messages.extend({"EFinx": v} for v in scheme.EFinx.values())
            self.assertEqual(result.communication_bytes, sum_payloads_bytes(messages))
            self.assertEqual(scheme.communication_summary()["IndexBuild"], result.communication_bytes)
            for keyword, ids in mapping.items():
                self.assertEqual(scheme.search(keyword).extra["result_identifiers"], sorted(set(ids)))
