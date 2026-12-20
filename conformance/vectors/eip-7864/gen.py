#!/usr/bin/env python3
"""EIP-7864 tree vectors from the EIP's own reference code (CC0), extracted from the pinned text.

Source: `eip-7864@378d36bc.md` beside this file, a copy of ethereum/EIPs EIPS/eip-7864.md at
378d36bc69bcee7e1452abbb1ff09f728f825f9d (24 Jun 2026); its sha256 is checked before use.
The three Python blocks used ("Tree structure", "Node merkelization", "Code") are executed as
they appear in that file, with exactly these additions, because the EIP leaves them undefined or
broken: the two bit helpers `_bytes_to_bits` / `_bits_to_bytes` (most significant bit first, as
the text says), the module-level `_hash` / `merkelize` attached to `BinaryTree` as methods, the
escaped `b'\\x00'` in `chunkify_code` read as one zero byte, and the imports and `bytes32` alias
the blocks name. The hash is BLAKE3, as written there. Keys are 32 bytes (a 31-byte stem and a
subindex), the only length the merkelization accepts (stem || 0x00 || hash = 64 bytes).

Usage: python3 gen.py > tree.json   (needs the `blake3` package)
"""
import hashlib
import json
import random
import re
from pathlib import Path
from typing import Optional, Sequence

from blake3 import blake3

PINNED = Path(__file__).with_name("eip-7864@378d36bc.md")
PINNED_SHA256 = "5c94205af77e617525595865ef62aa35c903b917fc0a0321fe2c148cc2439e5d"

text = PINNED.read_text()
assert hashlib.sha256(text.encode()).hexdigest() == PINNED_SHA256, "pinned EIP text changed"
blocks = re.findall(r"```python\n(.*?)```", text, re.S)
tree_block = next(b for b in blocks if b.startswith("class StemNode"))
hash_block = next(b for b in blocks if b.startswith("def _hash(self, data)"))
code_block = next(b for b in blocks if b.startswith("PUSH_OFFSET = 95"))

bytes32 = bytes
ns = {"Optional": Optional, "Sequence": Sequence, "bytes32": bytes32, "blake3": blake3}
exec(tree_block, ns)
exec(hash_block, ns)
exec(code_block.replace("b'\\\\x00'", "b'\\x00'"), ns)
BinaryTree = ns["BinaryTree"]
BinaryTree._bytes_to_bits = staticmethod(lambda b: [(x >> (7 - i)) & 1 for x in b for i in range(8)])
BinaryTree._bits_to_bytes = staticmethod(
    lambda bits: bytes(int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)))
BinaryTree._hash = ns["_hash"]
BinaryTree.merkelize = ns["merkelize"]
chunkify_code = ns["chunkify_code"]
assert chunkify_code(b"\x00")[0] == b"\x00" * 32, "escape fix did not apply"


def k(stem_byte0: int, rest: int, sub: int) -> bytes:
    """A 32-byte key: stem = stem_byte0, 29 bytes of `rest`, last stem byte 0; then sub."""
    return bytes([stem_byte0]) + bytes([rest]) * 29 + b"\x00" + bytes([sub])


def v(i: int) -> bytes:
    return bytes([i]) * 32


CASES = {
    "empty": [],
    "one_leaf": [(k(0x00, 0, 0), v(1))],
    "one_zero_value": [(k(0x00, 0, 7), b"\x00" * 32)],
    "same_stem_two_leaves": [(k(0x00, 0, 0), v(1)), (k(0x00, 0, 255), v(2))],
    "split_at_first_bit": [(k(0x00, 0, 0), v(1)), (k(0x80, 0, 0), v(2))],
    "split_deep": [(k(0x00, 0, 3), v(1)), (k(0x01, 0, 3), v(2))],
    "split_in_last_stem_byte": [(k(0x55, 0x55, 1), v(3)), (k(0x55, 0x55, 1)[:30] + b"\x01" + b"\x01", v(4))],
    "three_stems_and_overwrite": [
        (k(0x00, 0, 0), v(1)), (k(0x80, 0, 0), v(2)), (k(0x40, 0, 9), v(3)), (k(0x00, 0, 0), v(9)),
    ],
}

def random_trees(seed: int, n: int):
    """Seeded random trees: shared stems, siblings that differ in one bit at a random depth,
    zero values and overwrites."""
    rng = random.Random(seed)
    out = {}
    for i in range(n):
        stems = [bytes(rng.getrandbits(8) for _ in range(31)) for _ in range(rng.randint(1, 4))]
        for _ in range(rng.randint(0, 3)):
            s = bytearray(rng.choice(stems))
            d = rng.randrange(248)
            s[d // 8] ^= 0x80 >> (d % 8)
            stems.append(bytes(s))
        ins = []
        for _ in range(rng.randint(1, 12)):
            key = rng.choice(stems) + bytes([rng.getrandbits(8)])
            val = b"\x00" * 32 if rng.random() < 0.15 else bytes(rng.getrandbits(8) for _ in range(32))
            ins.append((key, val))
            if rng.random() < 0.2:
                ins.append((key, bytes(rng.getrandbits(8) for _ in range(32))))
        out[f"random_{seed}_{i}"] = ins
    return out


CASES.update(random_trees(7864, 200))

CODE = {
    "empty": b"",
    "stop": b"\x00",
    "push4_across_chunk": b"\x00" * 29 + bytes([0x63, 99, 98, 97, 96]) + bytes([0x60, 128, 0x52]),
    "push32_at_end": b"\x5b" * 30 + bytes([0x7f]) + bytes(range(32)),
    "62_bytes": bytes(range(62)),
}

out = {"source": "ethereum/EIPs EIPS/eip-7864.md@378d36bc69bcee7e1452abbb1ff09f728f825f9d (reference code, BLAKE3)",
       "trees": [], "chunks": []}
for name, ins in CASES.items():
    t = BinaryTree()
    for key, val in ins:
        t.insert(key, val)
    out["trees"].append({"name": name, "inserts": [[key.hex(), val.hex()] for key, val in ins],
                         "root": t.merkelize().hex()})
for name, code in CODE.items():
    out["chunks"].append({"name": name, "code": code.hex(), "chunks": [c.hex() for c in chunkify_code(code)]})
print(json.dumps(out, indent=1))
