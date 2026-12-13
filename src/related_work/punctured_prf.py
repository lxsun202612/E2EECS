"""Multi-point GGM puncturing, an independent instantiation for the Guo adapter.

Preorder encoding: 0 = removed leaf, 1 + seed = full subtree, 2 = branch.
Only roots of subtrees disjoint from all punctures are released.
"""
import hashlib
import hmac
from bisect import bisect_left


def _child(seed, bit):
    digest = "blake2b" if bit else "sha256"
    # Seed lengths above 32 bytes need two SHA256 blocks.
    return b"".join(hmac.digest(seed, b"GGM" + bytes([bit, i]), digest)
                    for i in range((len(seed) + hashlib.new(digest).digest_size - 1)
                                   // hashlib.new(digest).digest_size))[:len(seed)]


def puncture(seed, points):
    if len(seed) not in (16, 32, 64):
        raise ValueError("invalid seed width")
    points = set(points)
    if any(len(x) != len(seed) for x in points):
        raise ValueError("invalid input width")
    leaves = sorted(int.from_bytes(x, "big") for x in points)
    out = bytearray()
    def visit(key, base, remaining, lo, hi):
        if lo == hi:
            out.append(1)
            out.extend(key)
        elif not remaining:
            out.append(0)
        else:
            out.append(2)
            boundary = base + (1 << (remaining - 1))
            mid = bisect_left(leaves, boundary, lo, hi)
            visit(_child(key, 0), base, remaining - 1, lo, mid)
            visit(_child(key, 1), boundary, remaining - 1, mid, hi)
    visit(seed, 0, len(seed)*8, 0, len(leaves))
    return bytes(out)


def evaluator(encoded, width):
    roots = {}
    offset = 0
    depth = 8 * width
    def read(prefix, level):
        nonlocal offset
        if offset >= len(encoded):
            raise ValueError("truncated punctured key")
        kind = encoded[offset]
        offset += 1
        if kind == 1 and offset + width <= len(encoded):
            roots[level, prefix] = encoded[offset:offset+width]
            offset += width
        elif kind == 2 and level < depth:
            read(prefix*2, level+1)
            read(prefix*2+1, level+1)
        elif kind != 0 or level != depth:
            raise ValueError("invalid punctured key")
    read(0, 0)
    if offset != len(encoded):
        raise ValueError("trailing punctured key data")
    def evaluate(point):
        if len(point) != width:
            raise ValueError("incorrect input width")
        x = int.from_bytes(point, "big")
        for level in range(depth+1):
            seed = roots.get((level, x >> (depth-level)))
            if seed is not None:
                for bit in reversed(range(depth-level)):
                    seed = _child(seed, (x >> bit) & 1)
                return seed
        return None
    return evaluate


def mask_forward(key, data):
    pad = hashlib.shake_256(b"Guo/forward/pad/v1" + key).digest(len(data))
    return bytes(a ^ b for a, b in zip(data, pad))
