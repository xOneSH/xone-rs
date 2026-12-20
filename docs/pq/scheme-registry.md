# PQ scheme registry and aggregate bundles

Nothing here activates a scheme. Every id below is reserved and refused by `AlgorithmId::from_id`, and `never_active` stays the rule of every default and release build. The verifiers are built only with the `pq-devnet` feature of `xone-evm`.

## One table

`crates/xone-primitives/src/pq_scheme.rs` holds `SCHEMES`, one `PqSchemeInfo` row per reserved signature scheme: id, long name, public key and signature size, stateful, account use, and the base gas of a devnet verify (`None` when no EVM verifier exists).

| Id | Scheme | Key B | Signature B | Stateful | Account | Devnet verify gas |
|---|---|---|---|---|---|---|
| `0x0002` | ML-DSA-65 | 1,952 | 3,309 | no | yes | 16,000 + 6 / word |
| `0x0003` | ML-DSA-87 | 2,592 | 4,627 | no | yes | 30,000 + 6 / word (measured, from `pqFixedVerifyBlock`; 24,000 before it) |
| `0x0004` | SLH-DSA-SHA2-128s | 32 | 7,856 | no | yes | 60,000 + 6 / word |
| `0x0006` | leanXMSS-Keccak256-2L16 | 32 | 2,404 | yes | no | none (validator keys only) |
| `0x0008` | ML-DSA-44 | 1,312 | 2,420 | no | yes | 13,000 + 6 / word (measured, from `pqFixedVerifyBlock`; 12,000 before it) |
| `0x0009` | Falcon-512 | 897 | 666 | no | yes | 16,000 + 6 / word |
| `0x000a` | Falcon-1024 | 1,793 | 1,280 | no | yes | 64,000 + 6 / word |
| `0x000b` | SLH-DSA-SHA2-128f | 32 | 17,088 | no | yes | 170,000 + 6 / word |
| `0x000c` | SLH-DSA-SHA2-192s | 48 | 16,224 | no | yes | 85,000 + 6 / word |
| `0x000d` | SLH-DSA-SHA2-192f | 48 | 35,664 | no | yes | 250,000 + 6 / word |
| `0x000e` | SLH-DSA-SHA2-256s | 64 | 29,792 | no | yes | 125,000 + 6 / word |
| `0x000f` | SLH-DSA-SHA2-256f | 64 | 49,856 | no | yes | 255,000 + 6 / word |
| `0x0010` | SLH-DSA-SHAKE-128s | 32 | 7,856 | no | yes | 159,000 + 6 / word (measured) |
| `0x0011` | SLH-DSA-SHAKE-128f | 32 | 17,088 | no | yes | 170,000 + 6 / word |
| `0x0012` | SLH-DSA-SHAKE-192s | 48 | 16,224 | no | yes | 227,000 + 6 / word (measured) |
| `0x0013` | SLH-DSA-SHAKE-192f | 48 | 35,664 | no | yes | 250,000 + 6 / word |
| `0x0014` | SLH-DSA-SHAKE-256s | 64 | 29,792 | no | yes | 331,000 + 6 / word (measured) |
| `0x0015` | SLH-DSA-SHAKE-256f | 64 | 49,856 | no | yes | 649,000 + 6 / word (measured) |

The gas of SLH-DSA-SHAKE-128s, -192s, -256s and -256f is measured: the highest of three paired release runs at the ECRECOVER rate, rounded up to 1,000 ([precompile-lab.md](precompile-lab.md) section 9). ML-DSA-87 and ML-DSA-44 are measured by the same rule ([precompile-lab.md](precompile-lab.md) section 10); the measured figure applies from the genesis row `pqFixedVerifyBlock`, and a chain without the row (or before its block) charges the placeholders 24,000 and 12,000. ML-DSA-65 and SLH-DSA-SHA2-128s keep the figures of the live QNet precompiles. Every other row is a devnet placeholder, not a measurement. Falcon-512 is scaled from the ML-DSA-65 figure; Falcon-1024 is four times Falcon-512 (its schoolbook product does four times the multiply-adds); each other SLH-DSA placeholder is scaled from the SHA2-128s figure by its count of hash calls in a verify (the "f" sets hash more, the larger sets hash more per call). ML-KEM-768 (`0x0005`) is a KEM and has no row.

These read the table, so a new scheme is one row there and one verifier where its library lives:

1. `AlgorithmId::RESERVED_PQ`: the rows in id order, then ML-KEM-768.
2. `pq_sizes`: the size columns.
3. `xone_evm::precompiles::pq_devnet_verify` and `pq_devnet_verify_gas`: `pq_devnet::SCHEMES`, one verifier per row with a gas figure.
4. The transaction account rule of `pq_tx` (`auth_bytes`): the `account` column. A stateful row is never an account row (a resend is a second signature at one leaf).
5. `pq_limits::HYBRID_MLDSA65` and `HYBRID_SLH128S`, and the ML-DSA-65 sizes of `xone-pq-profile`.

The PQ keystore (`xone-signer`) still stores ids `2` to `4` only: storing a new id needs its secret format, which is a separate decision.

## Verifiers (feature `pq-devnet`)

`xone_evm::precompiles::PQ_DEVNET_SCHEMES` implements `PqScheme` for every row with a gas figure. Each checks the exact key and signature size of its row first, then verifies in pure mode with an empty context.

- ML-DSA-44, -65 and -87: `ml-dsa =0.1.2`, the library of the `0x0113` precompile.
- SLH-DSA-SHA2-128s: `fips205 =0.5.0`, the library of the `0x0115` precompile.
- Falcon-512 and Falcon-1024: `crates/xone-evm/src/pq_falcon.rs`, the NIST round 3 verify, one code path over a parameter struct (SHAKE256 hash-to-point from `sha3 =0.10.9`, compressed `s2`, norm bound `<= 34,034,726` for N = 512 and `<= 70,265,242` for N = 1,024, schoolbook product). All 100 vectors of the Falcon-512 round 3 KAT verify; 99 of the 100 Falcon-1024 vectors verify, and the hundredth (index 82) has a 1,281-byte signature that does not fit the 1,280-byte padded form of the row, so it is refused by size by design. The Falcon implementations are in-tree and unaudited; they are for devnets only.
- The other eleven SLH-DSA sets (`0x000b` to `0x0015`): `fips205 =0.5.0` through one generic function, `slh<K, P, S>`, with the per-set feature of that crate; no new crate. Each set has the exact FIPS 205 Table 2 key and signature size, checked against the constants of `fips205` by a test.

On a `pq-devnet` chain, a type `0x50` transaction may now name ids `3`, `8`, `9`, `10` and `11` to `21`, which were refused before. Every node of such a chain must run the same build. A chain can name its own account scheme list, minimum NIST category and consensus pair in the `xonePqPolicy` genesis row; a node whose build lacks a named scheme then refuses to start (see [policy.md](policy.md)). The default release binary is unchanged and holds no PQ library; the `-pq` binary gains these verifiers.

## Aggregate bundles

`crates/xone-primitives/src/pq_aggregate.rs`. A `PqAggregate` holds entries of one or more schemes, each `(scheme, public key, message, signature)`, and a commitment:

`commitment = keccak256("xone-pq-aggregate-v1" || u16 count || per entry: u16 scheme || keccak256(public key) || keccak256(message))`

- Entries are in canonical order by `(scheme, keccak256(public key))`. A signer that appears twice is refused (`Duplicate`); entries out of order are refused (`Order`).
- At most 128 entries and 2 MiB encoded (`MAX_ENTRIES`, `BYTE_CAP`), checked before any hash or verify.
- Wire form: `commitment || u16 count || entries`, each `u16 scheme || u32 len(msg) || msg || key || signature`. Key and signature have the exact sizes of the row; nothing may follow the last entry.
- `verify_aggregate(bundle, verifier, active)` checks the shape, that every id is active and has a verifier of that id, that the commitment is the one of the entries, and then every signature. A bundle verifies only when each signature verifies.
- Gas (`pq_devnet_aggregate_gas`): `3,000 + 6 * ceil(len / 32)` plus the verify gas of every entry; a bundle that does not decode costs the first two parts. It decodes and does not verify, so a caller charges it and refuses on gas before `pq_devnet_verify_aggregate` runs the verifies. An ML-DSA-87 or ML-DSA-44 entry costs its placeholder (24,000, 12,000) before `pqFixedVerifyBlock` and its measured figure (30,000, 13,000) from it; the caller passes the block's rule.

`SuccinctPqProofBackend` is the place where a succinct proof (a STARK or SNARK over the same commitment and signer list) can plug in without a change to the bundle format. No backend ships, and `verify_aggregate` does not ask one: every bundle is checked signature by signature.

## Not done here

- No precompile address runs the aggregate verify. An address and an activation row change the live precompile set of QNet (`crates/xone-evm/tests/pq_address_reservations.rs`), so they need their own decision.
- No consensus certificate carries a bundle; QC and TC verification is unchanged.
- Only the four SLH-DSA-SHAKE figures above and, from `pqFixedVerifyBlock`, the two ML-DSA ones are measured, on a shared server without SHA-NI. No figure is measured on producer-class hardware (Gate Q-7).

## Tests

- `crates/xone-primitives/src/pq_scheme.rs`: unique ids in order, the reserved list is the table plus the KEM, no stateful account row, `pq_sizes` equals the table for every `u16`, pinned rows and gas.
- `crates/xone-primitives/src/pq_aggregate.rs`: canonical order and round trip, the commitment preimage written out, every truncation and a trailing byte, empty, duplicate, wrong length, unknown id, too many, over the byte cap, out of order, `never_active`.
- `crates/xone-evm/src/pq_falcon.rs`: the 100 Falcon-512 and 99 Falcon-1024 round 3 KAT vectors, a changed message, another key, malformed keys, headers, coefficients, a negative zero, unused trailing bits, non-zero padding and the exact norm edge (accepted at the bound, refused one above) for both sizes.
- `crates/xone-executor/tests/pq_tx_exec.rs` (`--features pq-devnet`, also with `evm2-backend`): a type `0x50` registration with SLH-DSA-SHAKE-128f and ML-DSA-87, and a mode 1 transaction with Falcon-1024, each refused before `pqTxBlock`, executed from it with the exact gas and registry words, and refused with one changed signature byte. The Falcon-1024 key there is made from the verification equation, because no Falcon signer is in the tree.
- `crates/xone-evm/tests/pq_registry_aggregate.rs` (`--features pq-devnet`): the registry is the table; every scheme verifies real signatures (ML-DSA signed by a second implementation, SLH-DSA-SHA2-128s from the Bor vectors, the other eleven SLH-DSA sets signed by a second implementation (`slh-dsa`, RustCrypto), Falcon-512 and Falcon-1024 from the KATs) and refuses another message, key or flipped byte and every wrong length; homogeneous and heterogeneous bundles verify with the stated gas; a tampered signature, a moved message, a wrong commitment, a duplicate signer, an empty or oversized bundle and a scheme without a verifier are refused.
- `labs/pq/tests/slh_dsa_acvp.rs` (private tree): the NIST ACVP FIPS 205 subsets of SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s, -192s, -256s and -256f (`labs/pq/testdata/acvp-fips205/`). In every build: each sigVer case (2 valid, 12 invalid per set) through `fips205` with its context, the devnet verifier refusing every case with a context, and for each valid case a cut or longer key or signature (`Malformed`), a changed message, signature or context, and the other hash family of the same sizes refused. With `--release -- --ignored`: 10 keyGen and 3 sigGen cases per set.
- `crates/xone-executor/tests/pq_tx_exec.rs`: for each of the five sets, a type `0x50` registration and then a mode 1 transfer with the measured gas, each refused with a changed signature byte (and mode 1 under another message), with the same block on revm and evm2.
- `crates/xone-builder/tests/pq_tx_pool.rs` (`--features pq-devnet`): SLH-DSA-SHAKE-256s and -256f registrations are taken by the pool; a 256f registration of exactly 128 KiB passes the size check and one byte more is refused on size before any verify.
- `crates/xone-evm/tests/pq_registry_aggregate.rs`: the precompile map of the five sets ([algorithm-ids.md](algorithm-ids.md)).
