# 160-bit leanXMSS profile: parameters, sources and key build cost (15 Dec 2026)

Lab-only work for the [chain 5060 relaunch](5060-relaunch-2026-12-15.md), using full-range keys and tree caches.
Each figure carries one label: SOURCE-READ (read in the named source), MEASURED (run here), ARITHMETIC (computed
from the figures above it), or OPEN.

## 1. Why

Ethereum is moving the leanXMSS parameters from 144 to 160 bits of security. Two sources:

- The EthMag post "Why 160 bits…" (14 Dec 2026). It also says leanVM will move to a 192-bit field in a week
  or two.
- [leanVM’s 160-bit change](https://github.com/leanEthereum/leanVM/pull/1182), "160b-signatures".

Chain 5060 must relaunch anyway, because its 1,200,000-leaf keys run out about 24 Dec, 05:37 IST. So it should
relaunch once, on 160-bit keys over every leaf, and not twice.

## 2. Parameters (SOURCE-READ)

Source: [leanVM’s 160-bit change](https://github.com/leanEthereum/leanVM/pull/1182), branch `160b-signatures`, commit `54f18e6c379882accaf408ae15d856dd1ff3f428`, crate
`lean_xmss`. This was the pre-merge revision used for the measurements. The upstream change merged on 15 Dec 2026.

| | 144-bit (leanVM `c61a17c4`, in use) | 160-bit (leanVM `54f18e6c`) |
|---|---|---|
| hash output n (field elements) | 18 | 20 |
| public parameter (field elements) | 18 | 20 |
| message | 36 bytes | 40 bytes |
| w (bits per chain) / chain length | 2 / 4 | 2 / 4 |
| chains v | 72 | 80 |
| target sum | 147 | 160 |
| tree height | 32 (one tree, 2^32 leaves) | 32 (one tree, 2^32 leaves) |
| public key | 36 bytes | 40 bytes |
| signature (`to_bytes`, with 4-byte leaf index) | 1,894 bytes | 2,264 bytes |
| context string | `leanXMSS:n18:h32:w4v72T147` | `leanXMSS:h32w4T160` |

The API is the same in both: `pruned`, `from_cache_bytes`, `cache_to_bytes`, `sign`, `verify`, `key_gen`.
The PR text gives the signature as 2,260 bytes, which is the size without the leaf index.

## 3. What this change adds

- A second pinned library, `lean_xmss_160`, is the `lean_xmss` package at `54f18e6c`, in the lab crate
  `xone-pq-profile` only. The 144-bit pin does not change.
- The row pair is `ecdsa+leanxmss160`, the keygen pair is `--pair leanxmss160`, and the lab keystore tag is
  `0x0016` (`leanXMSS-Keccak256-160`). The tag is lab-local and not a registry id; see
  [algorithm-ids.md](algorithm-ids.md).
- The profile signs the fixed 36-byte message with four zero bytes appended, which makes the library's 40-byte
  message. The leaf rule, the proof of possession at leaf 0, the tree cache and `--jobs` are the same as for
  `leanxmss`.

## 4. Key build cost (MEASURED)

Setup:

- Box, 8 cores, one release lab binary built from this branch, one validator, `--jobs 1`, nothing else running.
- Wall time includes the light keystore KDF.
- Peak RSS was about 285–293 MB for every run, which is the KDF.

| pair | leaves | wall | CPU | tree cache |
|---|---|---|---|---|
| leanxmss (144) | 2^20 | 18.78 s, 18.86 s | 18.8 s | 18,458 B |
| leanxmss160 | 2^20 | 28.28 s, 28.19 s | 28.2 s | 20,508 B |
| leanxmss (144) | 2^22 | 74.20 s | 74.2 s | 73,754 B |
| leanxmss160 | 2^22 | 109.11 s | 109.1 s | 81,948 B |

The 160-bit key takes 1.47 to 1.50 times as long as the 144-bit key over the same range.

## 5. Full 2^32-leaf key (ARITHMETIC)

- Per leaf at 2^22 leaves: 144-bit 17.7 µs, 160-bit 26.0 µs.
- A full key (2^32 leaves) on one core:
  - 144-bit: about 21.1 h on the box;
  - 160-bit: about 31.0 h on the box (32.1 h at the 2^20 rate).
- Fleet, scaled by the measured host ratio (host A at 1.88× and host B at 2.77× the box):
  - 160-bit on host A: about 58–60 h;
  - 160-bit on host B: about 86–89 h.
- With `--jobs 4` the four validator keys build at the same time, one core each, so the wall time stays about one
  key's time.
- Full tree cache: 8 + 2^22 × 20 = 83,886,088 B for 160-bit (75,497,480 B for 144-bit).

## 6. Open

- The upstream change merged at `f8e8dad1`. This report records the original benchmark pin. A chain started
  on the `54f18e6c` parameter set must keep that binary pin.
- Aggregation performance on the 192-bit field needs its own benchmark.
- No `PolicyPair` exists for the 160-bit pair. A genesis with both a lab profile row `ecdsa+leanxmss160` and a
  PQ policy row is refused. Chain 5060 uses only the profile row.
