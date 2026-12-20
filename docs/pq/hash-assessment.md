# Hash assessment: where Keccak-256, SHA-256 and the other hashes stand

Status: research note. It makes no security claim. It lists every hash use, gives the NIST category only where NIST IR 8547 (initial public draft) gives one for the exact function, and says "not assessed" everywhere else. Written 2026-12-09.

Scope: hashes and keyed hashes (HMAC, KDF, MAC). The threat model keeps Grover-type attacks out of its main analysis (`docs/pq/threat-model.md`, section 1, "This document does not analyse Grover-type attacks"); this note does not change that. It adds no figure of its own except two lines of arithmetic that are marked as arithmetic.

## 1. Sources

| Short name | Source | Read |
|---|---|---|
| IR 8547 ipd | NIST IR 8547 ipd (Initial Public Draft), "Transition to Post-Quantum Cryptography Standards", November 2024. https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf. Table 1 (page 12), Table 7 (page 16), section 4.1.3 (page 15). Text extracted from the PDF by a script on 2026-12-09; the table cells below are copied from that text. | 2026-12-09 |
| FIPS 202 | NIST FIPS 202, "SHA-3 Standard: Permutation-Based Hash and Extendable-Output Functions", August 2015. https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.202.pdf. Section 1 (the four SHA-3 hash functions differ from KECCAK as proposed), section 6.1, Appendix B.2 Table 6. | 2026-12-09 |
| Yellow Paper | Ethereum Yellow Paper, source `Paper.tex`, Conventions section. https://github.com/ethereum/yellowpaper/blob/master/Paper.tex. The quoted fragments were checked against `Paper.tex` (Conventions section) on 2026-12-09; not checked against the typeset PDF. | 2026-12-09 |
| Inventory | `docs/pq/inventory.md` (rows T and P). | 2026-12-09 |
| Code inventory | The internal hash and symmetric inventory of the xOne client, which gives `file:line` for each use in this repository. It is a working note outside the public snapshot. Six of its `file:line` entries (H1, H3, H8, H11, H14, H15) were checked against the tree on 2026-12-09 and matched. The other entries were not re-read. | 2026-12-09 |

## 2. What NIST says (quoted)

IR 8547 ipd, Table 1, "Post-Quantum Security Categories", page 12. The hash rows, as printed:

| Security category | Attack type | Example |
|---|---|---|
| 2 | Collision search on a 256-bit hash function | SHA-256 |
| 4 | Collision search on a 384-bit hash function | SHA3-384 |

Table 1 gives categories 1, 3 and 5 to key search on AES-128, AES-192 and AES-256. It has no row for preimage search on a hash.

IR 8547 ipd, Table 7, "Hash functions and XOFs", page 16. This is the table that gives a category per hash function. Rows used below, as printed (strength in bits, then category):

| Function | Collision strength | Collision category | Preimage strength | Preimage category |
|---|---|---|---|---|
| SHA-1 (FIPS 180) | 80 bits | < 1 | 160 bits | 1 |
| SHA-256 (SHA-2) | 128 bits | 2 | 256 bits | 5 |
| SHA-384 (SHA-2) | 192 bits | 4 | 384 bits | 5 |
| SHA3-256 (FIPS 202) | 128 bits | 2 | 256 bits | 5 |
| SHA3-384 (FIPS 202) | 192 bits | 4 | 384 bits | 5 |
| SHAKE128 | 128 bits | 2 | 128 bits | 2 |
| SHAKE256 | 256 bits | 5 | 512 bits | 5 |

Table 7 has no row for Keccak-256, RIPEMD-160, BLAKE2b, BLAKE3 or for HMAC, HKDF or any MAC.

Section 4.1.3 (page 15): "all NIST-approved symmetric primitives that provide at least 128 bits of classical security are believed to meet the requirements of at least Category 1 security within the system of five security strength categories". This covers NIST-approved primitives only.

The task text calls the category "Table 1". Table 1 defines the categories and carries the SHA-256 collision example; the per-function figures are in Table 7. Both are cited per row.

## 3. Keccak-256 against FIPS 202 SHA3-256

- FIPS 202 section 6.1: "SHA3-256(M) = KECCAK[512] (M || 01, 256)". The two-bit suffix `01` is appended to the message before the permutation sponge runs. Section 1 states that the four SHA-3 hash functions "differ slightly from the instances of KECCAK that were proposed for the SHA-3 competition", and that "a two-bit suffix is appended to the messages, in order to distinguish the SHA-3 hash functions from the SHA-3 XOFs".
- FIPS 202 Appendix B.2, Table 6: for byte-aligned input, a SHA-3 hash pads with the byte `0x06` (then zeros, then `0x80`; one byte of padding is `0x86`).
- The Yellow Paper names the Ethereum hash as the Keccak-256 hash function "as per version 3 of the winning entry to the SHA-3 contest", "rather than the final SHA-3 specification".
- The inventory marks Ethereum's function "original padding, not SHA3-256" (row T31, geth-XDC `crypto/keccak.go`). Other notes in this directory record the original padding as `0x01 .. 0x80` (`lab-results-2026-12-07-leanvm-mldsa.md`); that is a statement about a VM compiler, not a re-derivation of Keccak version 3 here.
- Check run here (lab, 2026-12-09): Python 3 `hashlib.sha3_256(b"")` gives `a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a`. The constant that the tree uses as the Keccak-256 hash of the empty input (`crates/xone-evm/tests/wide_matrix_evm2.rs:32`) is `c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470`. They differ, so the two functions give different digests for the same input.

Conclusion, limited to what is sourced: the permutation, rate and output length are the same; the difference is the suffix and padding byte (FIPS 202 sections 1 and 6.1, Table 6). No NIST statement was found about the original-padding variant, so NIST's SHA3-256 figures in Table 7 are for the FIPS 202 function, not for Keccak-256. Rows that use Keccak-256 are therefore "not assessed" for the function itself. Existing notes (`docs/pq/hybrid.md`, `docs/pq/threat-model.md`) assume the SHA-256 or SHA3-256 category applies to Keccak-256; that assumption is not verified here.

## 4. Every hash use, with category and verdict

Verdict rule. "sourced": IR 8547 ipd gives a category for the exact function, and the cell quotes it. This is a statement about the function, not an assessment of the use around it. "not assessed": no NIST figure for the exact function, or the use is a keyed construction or a scheme internal, for which Table 7 gives nothing. Inventory column: rows of `docs/pq/inventory.md`. Code column: row numbers of the code inventory (H = hash, S = symmetric), whose `file:line` entries are in that note.

| # | Use | Function | Inventory rows | Code rows | NIST category | Verdict |
|---|---|---|---|---|---|---|
| 1 | Block hash, transaction hash, state, storage, transaction and receipt tries, bloom bits, code hash | Keccak-256 | T31, P13 | H1, H4 | Table 7 lists SHA3-256, not Keccak-256 | not assessed |
| 2 | Digests that signatures cover: legacy, typed and 7702 transactions, V1 seal, V2 proposer seal, vote, timeout, EIP-191 and EIP-712 messages, forensics recovery | Keccak-256 | T02-T13, T47, T53, T50, P01, P02, P04, P05 | H2 | as row 1 | not assessed |
| 3 | Address from a public key: last 20 bytes of Keccak-256 | Keccak-256 truncated to 160 bits | T01, T31, T50, P01 | H3 | see row 4 | not assessed |
| 4 | Address truncation, `CREATE` and `CREATE2` addresses | 160 bits of a 256-bit Keccak-256 output | T01, T31 | H3 | none for a truncated Keccak-256 | not assessed (see section 5) |
| 5 | discv4 packet hash and signature digest | Keccak-256 | T29 | H10 | as row 1 | not assessed |
| 6 | Node ID, ENR `v4` digest | Keccak-256 | T28 | H12 | as row 1 | not assessed |
| 7 | discv4 table distance | Keccak-256 of node ids | not in inventory (gap, section 6) | H11 | as row 1 | not assessed |
| 8 | DNS node lists (EIP-1459): signed digest; entry names are the first 16 bytes, base32 | Keccak-256, 128-bit names | T45 | H13 | as row 1 | not assessed |
| 9 | BFT gossip duplicate-suppression key | Keccak-256 | not in inventory (gap) | H14 | as row 1 | not assessed |
| 10 | XDCx ring signature and Bulletproof precompiles: hash to scalar (Fiat-Shamir) | Keccak-256 | T41 | H9 | as row 1 | not assessed |
| 11 | RLPx frame MAC (running Keccak-256 with an AES block step; 16-byte tag) and session-secret derivation | Keccak-256 inside a MAC and KDF | T26, T27 | S2, S3 | Table 7 gives no row for MACs | not assessed |
| 12 | RLPx ECIES auth and ack: HMAC-SHA-256 and the SP 800-56 concatenation KDF over SHA-256 | SHA-256 inside HMAC and KDF | T26 | S1 | SHA-256: collision 128 bits, category 2; preimage 256 bits, category 5 (Table 7). HMAC and KDF: none | SHA-256 sourced; the HMAC and KDF constructions not assessed |
| 13 | RLPx v5 hybrid handshake (draft, feature `rlpx-pq`, off in every release profile): HKDF-SHA-256 with a Keccak-256 salt and transcript | SHA-256, Keccak-256 | not a row (gap); see `docs/pq/hybrid-kem.md` | S4 | SHA-256 as row 12; Keccak-256 as row 1 | SHA-256 sourced; Keccak-256 and HKDF not assessed |
| 14 | discv5 sessions: HKDF-SHA-256 | SHA-256 | T30 | S5 | SHA-256 as row 12 | SHA-256 sourced; HKDF not assessed |
| 15 | TLS on RPC, custody and client endpoints: TLS 1.3 suites with SHA-384 (AES-256-GCM) and SHA-256 (AES-128-GCM, ChaCha20-Poly1305) as the handshake hash | SHA-384, SHA-256 | P15 | S7, S8 | SHA-384: collision 192 bits, category 4; preimage 384 bits, category 5 (Table 7). SHA-256 as row 12 | sourced for the two hashes; the TLS use not assessed |
| 16 | Engine API and RPC JWT | HMAC-SHA-256 | T25 | S9 | SHA-256 as row 12; HMAC none | SHA-256 sourced; HMAC not assessed |
| 17 | Keystore v3 (read and write): MAC `Keccak-256(dk[16..32] ‖ ciphertext)`, PBKDF2-HMAC-SHA-256 on read, scrypt | Keccak-256, SHA-256 | T23, T48, P06 | S10, S11 | Keccak-256 as row 1; SHA-256 as row 12; scrypt none | not assessed (Keccak MAC, PBKDF2, scrypt) |
| 18 | PQ keystore `xone-pq-2`: MAC over Keccak-256 with scrypt | Keccak-256 | P16 | S12 | as row 1 | not assessed |
| 19 | Precompile 0x02 SHA-256 | SHA-256 | T33, P03 | H6 | SHA-256 as row 12 | sourced |
| 20 | Precompile 0x03 RIPEMD-160 | RIPEMD-160 (160-bit) | T33, P03 | H6 | none: not in Table 7 | not assessed |
| 21 | Precompile 0x09 BLAKE2F | BLAKE2b compression | T36, P03 | H7 | none | not assessed |
| 22 | SHA-256 outside the precompile: EIP-4844 versioned blob hash (on XDC rules the 0x0a precompile is a priced stub; row T37), engine payload id, export checksums | SHA-256 | T54, T37 | H8 | SHA-256 as row 12 | sourced |
| 23 | Release checksums `SHA256SUMS` (signed by the release key) | SHA-256 | P08, P09 | not in the code inventory (not client code) | SHA-256 as row 12 | sourced |
| 24 | Inherited geth binary-trie code, SHA-256 node hashing (not in the xOne client) | SHA-256 | T49 | not applicable | SHA-256 as row 12 | sourced |
| 25 | Binary trie (EIP-7864 research code; no state path uses it) | BLAKE3 | not in inventory (gap) | H15 | none | not assessed |
| 26 | Hybrid PQ message (feature `pq-devnet`): the ECDSA part signs Keccak-256 of a labelled byte string | Keccak-256 | not a row (gap); see `docs/pq/hybrid.md` | H5 | as row 1 | not assessed |
| 27 | Hash inside the devnet PQ schemes (precompiles 0x0113 ML-DSA-65, 0x0115 SLH-DSA-SHA2-128s) and the reserved id `0x0006` leanXMSS-Keccak256-2L16 (Keccak-256 truncated to 16 bytes) | SHAKE (ML-DSA), SHA-256 (SLH-DSA-SHA2-128s), Keccak-256 | P14, P16; `docs/pq/algorithm-ids.md` | H16 | The category of those schemes is the scheme's own (FIPS 204, 205); no category for the internal hash is claimed here | not assessed |

Table 7 figures are for the function's collision and preimage search. They say nothing about HMAC, HKDF, a MAC, scrypt or a scheme that contains the hash.

## 5. Address truncation (row 4)

- What is cut. The address is the last 20 bytes (160 bits) of the 256-bit Keccak-256 digest of the uncompressed public key (rows 3 and 4; inventory header, "address = `keccak256(x || y)[12:]`").
- Property affected, by use:
  - Collision resistance of the address. Two inputs with the same address matter where one party chooses both inputs, for example a `CREATE2` deployment whose salt and code an attacker can vary.
  - Second-preimage and preimage resistance of the address. Finding a second key, or second `CREATE` or `CREATE2` input, for a given address matters where the address is the only thing binding the owner. For a never-spent account the address also hides the public key (`docs/pq/threat-model.md` section 1 and Q1).
- Generic classical collision cost for a 160-bit output (arithmetic): a birthday search over n output bits takes about 2^(n/2) hashes, so 2^80 for n = 160. No source is given for the birthday bound itself; it is arithmetic, not a NIST statement.
- What NIST lists for a 160-bit-output hash: Table 7 gives SHA-1 collision strength 80 bits (category < 1) and preimage strength 160 bits (category 1). That row is for SHA-1, whose output is 160 bits, not for a truncated Keccak-256. Table 7 has no row for truncation of a longer hash. The SHA-1 figures are not transferred to the address.
- Quantum search cost on a 160-bit address: not assessed. No source read for this note states it, and `docs/pq/threat-model.md` Q1 records the same gap. The decision of 7 Dec 2026 in Q1 (the first PQ activation derives no PQ address and `PQ_VERIFY` takes the full public key) is in that file and is not repeated here as a finding.
- Verdict: not assessed.

## 6. Cross-check with the code inventory

The code inventory has 16 hash rows (H1-H16) and 13 symmetric rows (S1-S13). Every hash-bearing row is in section 4. `docs/pq/inventory.md` has no row of its own for the following uses (some appear only inside another document):

| Code row | Use | In `docs/pq/inventory.md`? |
|---|---|---|
| H5 | Hybrid PQ message digest, feature `pq-devnet` | No row. Described in `docs/pq/hybrid.md`, not in the inventory |
| H11 | discv4 table distance hash | No row. T28 and T29 name the node ID and packet hash, not the distance hash |
| H14 | BFT gossip duplicate key | No row |
| H15 | BLAKE3 in the research binary trie | No row. T49 lists the inherited geth binary trie (SHA-256), not this code |
| H16 | Devnet PQ precompiles 0x0113 and 0x0115 | No row of its own; P14 and P16 cover the lab and the keystore |
| S4 | RLPx v5 hybrid handshake, HKDF-SHA-256 | No row; the handshake is in `docs/pq/hybrid-kem.md` |

Reverse direction: T48, T49, T54, P08 and P09 are not in the code inventory because they are geth-XDC, release or build uses, not client code. They are in section 4 rows 17, 22, 23 and 24. T18 and S13 (V1 randomize: AES-CFB, no hash) and S6 (discv4 has no cipher) have no hash and are left out.

This note does not edit `docs/pq/inventory.md`; adding the six rows is an owner step (section 7).

## 7. Open owner decisions

1. Whether to add the six missing rows to `docs/pq/inventory.md` and `ci/crypto-assets.toml`.
2. Whether any hash position is wanted (the code inventory lists options H-A, H-B and H-C; none is chosen here).
3. Whether to ask NIST, or find a source, for a category for Keccak-256 with the original padding, and for a 160-bit truncation. Until then rows 1-11, 13, 17, 18, 20, 21, 25-27 and the address row stay "not assessed".
4. Whether the sentence in `docs/pq/hybrid.md` and `docs/pq/threat-model.md` that Keccak-256 takes the SHA-256 or SHA3-256 category should be reworded to "not assessed". Not changed here.
