# PQ key tooling (lab): derivation rule, `pqkey`, message domains

Status: lab only. Nothing here is active on any network, and `never_active` and `labs/pq/tests/no_ship.rs` are unchanged. The binary lives in `labs/pq` and `bin/xone` does not depend on it. No text here claims quantum resistance, speed or security.

## 1. Derivation rule (decided for lab and devnet, 7 Dec 2026)

```
material(root, id, index) = KMAC256( K = root, X = id (u16 BE) || index (u32 BE), L = 512, S = "xone-pq-key-v1" )
```

`root` is a 32-byte secret the wallet already holds. The first bytes of the output are the stored secret of the scheme (`pq_keystore::sizes`): 32 bytes for ML-DSA-65 and ML-DSA-87 (the FIPS 204 seed). 32 bytes for ML-DSA-44 as well. For SLH-DSA-SHA2-128s the first 48 bytes are `SK.seed || SK.prf || PK.seed`, from which the 64-byte stored key is computed. For the other SLH-DSA sets (ids `0x000b` to `0x0015`) the output length is `L = 768` (96 bytes, same `K`, `X` and `S`) and the first 3n bytes (48, 72 or 96) are `SK.seed || SK.prf || PK.seed`; the 512-bit output of ids 2, 3, 4 and 8 is unchanged. The rule is the KMAC key-derivation function of NIST SP 800-108r1 (with its first update) section 4.4, using KMAC256 of SP 800-185 (customization string `S`); it replaces a bare SHA-512 hash, which is not an SP 800-108 KDF. KMAC256 is built by hand on `sha3::CShake256` in `pqkey` (the lab pins `sha3` 0.10.9): `cSHAKE256(bytepad(encode_string(K), 136) || X || right_encode(L), L, "KMAC", S)`, with `left_encode(8 |K|)` and `right_encode(L)` computed, so a key of any length and an output of any length work (`kmac256_n`; the 32-byte root and 512-bit output of `derive` give the same bytes as before). It is checked against SP 800-185 KMAC256 sample 4 (`kmac256_matches_the_nist_sample`) and against pycryptodome. Deriving a seed from a key-derivation key is the route of the draft SP 800-133 Rev.3 (ipd) section 4.2; the final FIPS 204 section 3.6.1, FIPS 203 section 3.3 and FIPS 205 section 3.1 ask for the seed to come from an approved random bit generator, so a derived key is a recorded deviation from those clauses for lab keys. The root (the key-derivation key) must itself come from an approved RBG; `pqkey root` uses the operating system generator (`getrandom`), which is not a validated module. A key generated inside an HSM or KMS does not come from the root and cannot be re-derived from it.

**Root source:** the root is an independent 32-byte secret from an approved RBG, such as the output of `pqkey root`. It is never a secp256k1 private key, a BIP-32 node key or a chain code, because a curve break lets an attacker compute such a key from public data and every derived PQ key would fall with it (SP 800-57 Pt 1 Rev 5 section 5.2: a single key shall be used for only one purpose). A 64-byte BIP-39 seed is not a direct root. The lab rule for a root from the wallet seed is `root = KMAC256(K = 64-byte BIP-39 seed, X = empty, L = 256, S = "xone-pq-root-from-bip39-v1")` (`root_from_bip39_seed`). The caller does the BIP-39 PBKDF2 step; the lab takes the seed as hex, so it adds no mnemonic or PBKDF2 dependency. This is a lab-specified rule (delegated decision, 7 Dec 2026), not a production wallet rule. Vector: the seed of the standard test mnemonic (`abandon` x11 `about`, empty passphrase) `5eb00bbddcf069084889a8ab9155568165f5c453ccb85e70811aaed6f6da5fc19a5ac40b389cd370d086206dec8aa6c43daea6690f20ad3d8d48b2d2ce9e38e4` gives root `a39f145a38283b21ae30d7ddba29a55c01d38a333deed72a41b8f7ac04a426a8` (`bip39_root_vector_is_fixed`, cross-checked by `check.py`). `bip39_root_differs_from_bip32_and_depends_on_the_label` checks that the root equals neither half of HMAC-SHA512(`Bitcoin seed`, seed) (the BIP-32 master key and chain code) and that a changed label changes the root.

- **One secret, one key per scheme:** the scheme id is in the input `X`, so the same root and index give unrelated bytes for two ids. `one_root_two_schemes_give_unrelated_keys` checks this for ML-DSA-65 and ML-DSA-87, and for two indexes.
- **Nothing public is an input:** the address and the curve public key are not hashed in. A PQ key therefore cannot be derived from anything public, and the KMAC256 output does not reveal `root`. One backup of the pqkey root covers every PQ family, but the root needs its own backup. A single backup for classical and PQ keys is covered by the lab rule above: a root derived from the wallet BIP-39 seed through a separate KDF step (never a curve key or a BIP-32 key). It is lab-specified, not a production wallet rule. The test after a curve break is a separate item (see section 5).
- **Vectors** (root = 32 bytes of `0x42`; the full 64-byte output, computed by `labs/pq/xcheck/pq-kdf/check.py` with Python pycryptodome `KMAC256`; `labs/pq/xcheck/pq-kdf/check.py --check docs/pq/key-tooling.md` compares them with this page):

  | id | index | output[0..64] |
  |---|---|---|
  | 0x0002 | 0 | `0c6c6206f2d980ac7d3a7c742975096336c70ee1d9986d7776e098c2d6c5772b4044440eb906bbd018dd4d19db475a11bf9ad67e1140139fa1f7003974b172ec` |
  | 0x0003 | 0 | `a26313782e6875b30ba60ec1aa5dde6b8426a09d4bd7c0038fad869bac22c53d359da306994bfcb1aa51c535bfca85f31db82ff53e565791ec7a14375872b381` |
  | 0x0002 | 1 | `142637dd7662d4a95afc26d6026bf782d4e306262f03eaea9303a03d07383cdbf1d64fa4483322cb006b2fee77b4213d9cd1342c245bf26118119173a031f52f` |
  | 0x0004 | 0 | `bec8bd4d2187cdc90605a09820ea466507670395b277fb7980858680a2815d688dc6be4fd6f6345955dfee352288a43c93cdb81e932dcb0dc573641ea339796b` |

  Id `0x0005` is refused (see section 2), so it has no row.
- **Why not ERC-8517:** ERC-8517 (Draft, created 2026-11-24, read 2026-12-06 at https://eips.ethereum.org/EIPS/eip-8517; its text is its authors', not verified by us) derives the leanXMSS and VRF seeds of validators and builders on path `m/5326/3600/<chain_id>/<role>/<account>` with HMAC-SHA512 and HKDF. It names no ML-DSA, SLH-DSA or user-account role, so it does not cover these keys. If the owner wants one tree, the path could carry a role for user accounts; that is a decision for the owner, not made here.
- **Status:** decided for lab and devnet keys (7 Dec 2026). The rule and the vectors above are the contract for lab and devnet keys, and the Python cross-check passes. A change to the label, the integer widths or the order changes every derived key, so it takes a new label, `xone-pq-key-v2`. Production-wallet use of the rule and any `xone` subcommand stay with the owner and Gate Q.

## 2. `pqkey` (lab binary)

**Lab only: the root file is plain hex.** `pqkey root` writes the 32-byte root as plain hex (mode 0600, no password). A production wallet must not store the root as plain hex: it must protect it at rest (see Gate Q-6 in [apothem-activation.md](apothem-activation.md)). The key files that `generate` writes are encrypted. In `pqkey`, the root, the derived bytes, the secret and the temporary hex are `Zeroizing`, so they are wiped when dropped.

Commands (run from the repo root; `PQKEY_PASSWORD` is read from the environment, never from an argument):

| Command | Does |
|---|---|
| `pqkey root --out ROOT` | writes 32 random bytes as plain hex, mode 0600, refuses to overwrite (lab only, see below) |
| `pqkey generate --root ROOT --alg ID [--index N] --out FILE` | `ID` is hex without `0x` (`10` is `0x10`, not decimal 10); derives the key and writes an `xone-pq-2` keystore (scrypt `Light`, lab profile), then reads it back with the pair check and deletes it if it does not open |
| `pqkey info --key FILE` | opens the file (MAC and pair check) and prints id, secret length and public key |
| `pqkey sign --key FILE --domain D --msg-hex HEX` | signs the bytes; the FIPS context string is the domain tag (off-chain messages only) |
| `pqkey sign-chain --key FILE --kind tx-0x50\|account --msg-hex HEX` | lab and devnet only: signs a chain message in pure mode with an empty context and prints only the signature hex (section 3.1) |
| `pqkey verify --key FILE --domain D --msg-hex HEX --sig HEX` | prints `valid` or `invalid`, exit code 1 when invalid; needs no password |

- Ids: `generate`, `sign` and `verify` accept `0x0002`, `0x0003` and `0x0004`. The tool and keystore refuse all other ids, including `0x0005` (ML-KEM-768) and `0x0006` (stateful leanXMSS).
- Domains: `sign` accepts only `personal-message` and `typed-data`, and keeps the domain tag as the FIPS context. It signs no chain message (transaction, seal, vote). `sign-chain` is the separate lab and devnet command for chain messages (section 3.1); it does not take a domain and does not read the tag as a context. It accepts `0x0002`, `0x0003` and `0x0004` and refuses `0x0005`, `0x0006` and unknown ids. The password comes from `PQKEY_PASSWORD` only, and the command never prints key material.
- The message is the byte string given. Building the EIP-191 or EIP-712 digest is the wallet's job; the tool signs what it is handed.
- **Lab-only deviation: the root file is plain hex.** `pqkey root` does not encrypt the root, and it does not read `PQKEY_PASSWORD`. Anyone who copies the root file can recompute every key that `generate` derives from it. A production wallet must not store the root as plain hex. It must protect the root and every seed at rest as it protects a private key (FIPS 204 s.3.6.3, SP 800-57 Pt 1 Rev 5 s.6.2.2.3).
- In memory, `pqkey` keeps the root, the derived seeds and the stored secret in `zeroize::Zeroizing`, so it clears them on drop (`secret_values_are_zeroizing`).
- The lab keystore profile is `Light`; a deployed key would use `Standard`. No network check exists in the lab, so the `never_active` refusal on shipping networks is not exercised here.

## 3. `Domain` tags for off-chain messages

`xone_primitives::Domain` gains `PersonalMessage` (tag `xone/personal-message`, EIP-191) and `TypedData` (tag `xone/typed-data`, EIP-712). secp256k1 ignores the domain, so no existing signature changes. The custody listener refuses both (they are not in `ALLOWED_DOMAINS`), so a node never signs a user message. `domain_tags_are_stable` pins every tag, because a tag is the FIPS 204 context string of signed artifacts.

### 3.1 Chain messages: context rule

This records the rule the repository already uses; it does not choose a new one. A chain message is signed in pure mode with an **empty** FIPS 204 / 205 context, and the domain is carried inside the signed message, never in the context. Off-chain `pqkey sign` messages are the exception above: they keep the domain tag as the context.

| Message | What the PQ part signs | Source |
| --- | --- | --- |
| Type `0x50` transaction | `M' = hybrid_message(Domain::TxTyped, classical id, pq id, preimage)`, empty context | [pq-tx-type.md](pq-tx-type.md), [hybrid.md](hybrid.md) |
| Account message | `M = chain_id \|\| account \|\| nonce \|\| calldata_prefix` (each word 32 B), empty context | `labs/pq/tests/pq_account.rs` |
| Devnet precompiles `0x0113` (ML-DSA-65), `0x0115` (SLH-DSA-SHA2-128s) | the message bytes given, empty context | [precompile-devnet.md](precompile-devnet.md) |

`pqkey sign-chain --kind tx-0x50` builds `M'` with classical id `0x0001` and the key's own id, from the preimage given as `--msg-hex`. `--kind account` signs the given bytes `M` unchanged. The tests in `labs/pq/tests/pqkey_chain.rs` check that each allowed id verifies with an empty context under `ml-dsa` 0.1.2 and `fips205` 0.5.0 and fails with a non-empty one, that an ML-DSA-65 signature over an account-style `M` is accepted by the in-memory `0x0113` precompile, and that the `tx-0x50` signature is over `hybrid_message`. This is a lab and devnet tool: no id is active, and nothing here is a production wallet rule.

Not covered here: the chain-id, epoch and mode-byte binding of votes and registrations is left to the vote and registration binding work (tracked separately), and registration mode 0 and a SLH-DSA-SHA2-192s devnet verifier do not exist yet.

### Key usage

The account design uses one registered PQ key for transaction signatures and
account-bound EIP-191 and EIP-712 signatures, including sign-in. This lets a
verifier use the same registry binding for account transactions and messages.
For an independent off-chain authentication key, derive a key at a different
index. Record that index in the wallet backup.

A shared account key for sign-in is a deviation from ECCG ACM v3.0. Section 5.3
and section 8.1 Note 82-KeyUsage distinguish message signatures from entity
authentication. Note 82 says “the key pairs used in the two contexts must be
different.” Read on 7 December 2026. [ECCG ACM v3.0](https://certification.enisa.europa.eu/document/download/66de2afa-4863-4115-8253-855a557b6967_en?filename=202612-eccg-acm-3.0.pdf)

The draft EIP-8355 precompile uses an empty context. It rejects a signature
created with a nonempty context. A caller that needs domain separation puts the
domain in the signed message. Context strings and domain tags keep uses
distinct within a signature format. Separate keys require separate derivation.
[EIP-8355](https://eips.ethereum.org/EIPS/eip-8355#empty-context-string)

## 4. Developer guide: the commands that were run

Output is in the pull request. Build once, then:

```
cargo build -p pq-lab --bin pqkey
export PQKEY_PASSWORD=<lab password>
target/debug/pqkey root --out root.hex
target/debug/pqkey generate --root root.hex --alg 2 --out mldsa65.json
target/debug/pqkey info --key mldsa65.json
SIG=$(target/debug/pqkey sign --key mldsa65.json --domain personal-message --msg-hex 68656c6c6f)
target/debug/pqkey verify --key mldsa65.json --domain personal-message --msg-hex 68656c6c6f --sig $SIG
target/debug/pqkey generate --root root.hex --alg 6 --out x.json   # refused: stateful
```

SLH-DSA-SHA2-128s key generation takes about a minute in a debug build; use `--release` for id `0x0004`.

## 5. Not done here

- The EIP-1271-style verification vector for a registered account and the test against the verifier of the hybrid AND rule wait for that verifier. Tracked as an open follow-on item (hybrid AND verifier, `Domain::PersonalMessage` and `Domain::TypedData`).
- The BIP-39 root step is specified for the lab only (section 1). A production wallet rule, a mnemonic and PBKDF2 input path in `pqkey`, and any `xone` subcommand are for the owner.
- The curve-break test (no PQ key derivable from public data) needs the registry design; only the derivation property is covered here. The registry-level curve-break test is still open.
- Production-wallet use of the rule, and any `xone` subcommand, are for the owner and Gate Q.
