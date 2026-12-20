# Lab results 2026-12-07: the seed-to-address statement S1 in the leanVM guest (not measured)

**Research only. Nothing here is in a shipping crate.** This is a feasibility record, not a benchmark. Result: **S1 in leanVM: not measured at this pin.** No guest for S1 exists at this pin, so no cycle count, proof size, proving time or memory figure exists for it. This record does not say S1 can never fit. It says what is missing and where the evidence is. The statement S1 is defined in [proposals/emergency-recovery.md](proposals/emergency-recovery.md) section 1: `sk = KDF(seed)` and `address = keccak256([sk]G)[12..]`. The form of this record follows [lab-results-2026-12-07-leanvm-mldsa.md](lab-results-2026-12-07-leanvm-mldsa.md).

## Pin

- leanVM `351f7ae421529ce164ed747eee1f78bdeaec3e80` (commit date 26 Nov 2026), the pin used by `labs/pq/leanvm/run.sh`. Repository: <https://github.com/leanEthereum/leanVM>. Paths and lines below are at this commit. They were read on 7 Dec 2026; a later revision may differ.
- No measurement was run for this record. Every statement below is a reading of the upstream sources at the pin.

## Evidence

| What | Upstream file and line at the pin | What it shows |
| --- | --- | --- |
| Instruction set | `crates/zkdsl_compiler/zkDSL.md` line 3 | Six instructions (`XOR`, `MUL`, `SET`, `DEREF`, `JUMP`, `KECCAK`) over the binary field GF(2^128), with write-once memory. |
| Guest language | `crates/zkdsl_compiler/zkDSL.md` lines 1 and 3; `AGENTS.md` line 151 | The guest language is zkDSL, a Python-shaped language that compiles to that instruction set. Guests are single-file. |
| No runtime integers | `crates/zkdsl_compiler/zkDSL.md` lines 17 to 19 | Words are elements of GF(2^128). Addresses, the program counter and the `JUMP` condition live in the 64-bit subfield. The text says "There are no runtime integers". |
| Only hash instruction | `crates/zkdsl_compiler/zkDSL.md` lines 424 to 462; `AGENTS.md` line 6 | `KECCAK` is the hash of Ethereum's Keccak-256, with the padding `0x01 .. 0x80` placed by the compiler. It is the only hash instruction. `AGENTS.md` line 6 calls it "one permutation over thirteen memory cells". |
| No secp256k1, SHA-512 or HMAC | whole tree at the pin | A case-insensitive search of the `.rs`, `.md`, `.py`, `.toml` and `.tex` files for `secp256k1`, `sha512` or `sha-512`, `hmac`, `bigint` and `prime field` found no match. So there is no secp256k1 field or scalar arithmetic, no SHA-512 or HMAC-SHA512 primitive and no multi-limb integer type. |
| No S1 guest | `guests/` holds one file, `lean_ethereum.py` (lines 1 to 5 and 4843, `main`) | The only guest is the aggregation guest. It verifies leanXMSS and leanSPHINCS signatures (`verify_lean_xmss`, line 3990) and sub-proofs. Nothing in it derives a key or computes a curve point. |

## What an S1 guest would need

A list of work items, not a plan and not an estimate. None of it exists at the pin.

1. **256-bit prime-field emulation.** secp256k1 works over a 256-bit prime field and a 256-bit prime-order scalar field. The VM has GF(2^128) words and no integers, so each addition, subtraction, multiplication and inversion would be emulated (limb decomposition and range checks) over that field.
2. **secp256k1 scalar multiplications.** `[sk]G` on the curve, built on item 1. On the lab path `m/44'/550'/0'/0/0` the last two steps are non-hardened, and a non-hardened BIP-32 step hashes the parent's compressed public key. So the guest needs one point multiplication for each of those two parent keys and one for the final `sk`: three in total (arithmetic, from the path).
3. **SHA-512 compression with HMAC and the BIP-32 chain.** BIP-32 derives each child key with HMAC-SHA512, which works on 64-bit words with modular addition, rotation and boolean functions. Each step would be emulated bit by bit. The derivation also adds the child offset to the parent key modulo the curve order (item 1).
4. **Keccak-256 through the native instruction.** The last step `keccak256(pk)[12..]` can use `KECCAK`, since it is Ethereum's Keccak-256. The public key is 64 bytes, so it fits one block. How the bytes of the point map onto GF(2^128) cells is not established here.
5. **A new guest file and a harness.** A single-file guest for S1, with the seed as witness. Scoped to the seed-to-address computation: the public input is the address. A recovery guest would also bind the target key hash, chain id, account nonce and target algorithm, as section 4 of the proposal requires; that binding is not part of this list and a seed-to-address benchmark alone does not demonstrate replay protection. `labs/pq/leanvm` has no harness for it, and none was written for this record.

## Native reference vector (not a proof)

[`labs/pq/tests/s1_reference_vector.rs`](../../labs/pq/tests/s1_reference_vector.rs) computes S1 natively (k256, hmac, sha2 and Keccak-256 of the lab crate) for a fixed public test seed. It gives a future guest a fixed expected input and output. It is not a proof, not a guest and not a measurement.

- Input: the BIP-39 seed of the public test mnemonic (`abandon` x11 `about`, empty passphrase), the one used in [key-tooling.md](key-tooling.md) section 1.
- Path: `m/44'/550'/0'/0/0`. This path is lab-chosen: key-tooling.md defines no classical wallet path.
- Outputs, pinned by the test: BIP-32 master key `1837c1be8e2995ec11cda2b066151be2cfb48adf9e47b151d46adab3a21cdf67`; `sk` `f5f43f03dd8bc815a911f505156fe0c67a3b390db3839472ca4995fd6087df25`; compressed public key `025db1bc2f5fd23435367b26017537a2fc3208705740412eaff7b92103287a95ac`; address `f4f4ec5a2380a1599ff802b798fc002f83a001a8`. These are keys of a public test seed and hold no value anywhere.
- The derivation code is also checked against BIP-32 test vector 1 (master key, `m/0'` and `m/0'/1`), so it is pinned to an outside vector. The vector was also recomputed with an independent pure-Python implementation.

## What this record does and does not say

- It says: at the pin above there is no S1 guest, and the VM and guest lack the primitives listed. So there is no cost figure to put in the decision of [proposals/emergency-recovery.md](proposals/emergency-recovery.md) section 7.
- It does not say that S1 cannot be proven in leanVM, that a proof would be too large or too slow, or that any recovery design is better. Those need a guest and a measurement.
- No numbers are given here other than the reference vector above, which is a computed test value and not a cost.
