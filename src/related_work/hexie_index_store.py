"""In-memory hash table for Hexie records; never used as a wire encoding."""
from array import array
from collections.abc import Mapping
from struct import Struct


class HexieIndexStore(Mapping):
    _length = Struct("<I")
    _block_size = 1 << 20

    def __init__(self, kind, mask_size, nonce_size, expected):
        self.kind = kind
        self.mask_size = mask_size
        self.nonce_size = nonce_size
        # expected is an upper bound (the number of input pairs before deduplication).
        capacity = 1 << max(1, (max(1, (expected * 3 + 1) // 2) - 1).bit_length())
        self._slots = array("Q", [0]) * capacity
        self._blocks = [bytearray()]
        self._count = 0

    def __len__(self):
        return self._count

    def _locate(self, label):
        mask = len(self._slots) - 1
        slot = int.from_bytes(label[:8], "little") & mask
        while pointer := self._slots[slot]:
            block, pos = divmod(pointer - 1, 1 << 32)
            if self._blocks[block][pos:pos+32] == label:
                break
            slot = (slot + 1) & mask
        return slot

    def __setitem__(self, key, entry):
        label = bytes.fromhex(key)
        cipher = entry["ciphertext"]
        nonce = bytes.fromhex(cipher["nonce"])
        body = bytes.fromhex(cipher["ciphertext"])
        prev = entry["masked_prev"]
        if (len(label) != 32 or entry["kind"] != self.kind or entry["label"] != key
                or len(nonce) != self.nonce_size or len(prev) != self.mask_size):
            raise ValueError("unexpected Hexie index record")
        slot = self._locate(label)
        new = not self._slots[slot]
        if new and self._count + 1 >= len(self._slots):
            raise ValueError("Hexie input pair bound exceeded")
        record = label + self._length.pack(len(body)) + prev + nonce + body
        if self._blocks[-1] and len(self._blocks[-1]) + len(record) > self._block_size:
            self._blocks.append(bytearray())
        block = self._blocks[-1]
        self._slots[slot] = (((len(self._blocks) - 1) << 32) + len(block)) + 1
        block.extend(record)
        self._count += new

    def _pointer(self, key):
        try:
            label = bytes.fromhex(key)
        except (TypeError, ValueError):
            raise KeyError(key) from None
        if len(label) != 32 or label.hex() != key:
            raise KeyError(key)
        return self._slots[self._locate(label)]

    def __contains__(self, key):
        try:
            return bool(self._pointer(key))
        except KeyError:
            return False

    def __getitem__(self, key):
        pointer = self._pointer(key)
        if not pointer:
            raise KeyError(key)
        block_id, pos = divmod(pointer - 1, 1 << 32)
        block = self._blocks[block_id]
        size, = self._length.unpack_from(block, pos + 32)
        start = pos + 36
        split = start + self.mask_size
        end = split + self.nonce_size
        return {"kind": self.kind, "label": key, "masked_prev": bytes(block[start:split]),
                "ciphertext": {"nonce": block[split:end].hex(), "ciphertext": block[end:end+size].hex()}}

    def __iter__(self):
        for pointer in self._slots:
            if pointer:
                block, pos = divmod(pointer - 1, 1 << 32)
                yield self._blocks[block][pos:pos+32].hex()
