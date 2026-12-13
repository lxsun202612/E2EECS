"""Packed, in-memory storage for the historical Jianding insert-only index."""
from src.related_work.hexie_index_store import HexieIndexStore


class JiandingIndexStore(HexieIndexStore):
    def __init__(self, kind, mask_size, nonce_size, expected):
        self.field_size = mask_size
        super().__init__(kind, 3 * mask_size, nonce_size, expected)

    def __setitem__(self, key, entry):
        fields = (entry["masked_prev"], entry["masked_prev_mac"], entry["chain_mac"])
        if any(len(value) != self.field_size for value in fields):
            raise ValueError("unexpected Jianding mask or MAC width")
        super().__setitem__(key, dict(entry, masked_prev=b"".join(fields)))

    def __getitem__(self, key):
        row = super().__getitem__(key)
        blob = row["masked_prev"]
        n = self.field_size
        return {"kind": row["kind"], "label": key, "masked_prev": blob[:n],
                "masked_prev_mac": blob[n:2*n], "chain_mac": blob[2*n:],
                "ciphertext": row["ciphertext"]}
