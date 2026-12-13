import unittest

from src.related_work.hexie_index_store import HexieIndexStore


class IndexStorageTests(unittest.TestCase):
    def test_collisions_replacement_and_block_boundaries(self):
        for mask in (16, 32, 64):
            store = HexieIndexStore("forward", mask, 12, 4)
            store._block_size = 96
            records = {}
            for i in (1, 2, 3, 1):
                key = (bytes(31) + bytes([i])).hex()
                entry = dict(kind="forward", label=key, masked_prev=bytes(mask),
                             ciphertext=dict(nonce="0a"*12, ciphertext="fe"*(len(records)+17)))
                store[key] = entry
                records[key] = entry
            self.assertEqual(dict(store), records)
            self.assertNotIn("00"*32, store)
            self.assertNotIn("not a label", store)
