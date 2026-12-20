# BSC BEP-736 for Hooke (BEPs#743, bsc#3927): devnet lab profile

Status: lab rows only (`labs/pq/src/precompile.rs`, `BEP743_*`). **UNVERIFIED-upstream**: bnb-chain/BEPs#743
(head `d8c0b847`, open, updated 15 Dec 2026 00:32 UTC) and bnb-chain/bsc#3927 (head `4d45611b`, open, updated
15 Dec 2026 02:38 UTC) are not merged and may change. No XDC network, no devnet genesis and no shipping crate
uses these rows. Not a compliance claim.

## What changed upstream (SOURCE-READ)

| | BEP-736 at `22dab0ff` (merged Draft, 3 Dec) | BEP-736 as BEPs#743 / bsc#3927 (Hooke) |
|---|---|---|
| ML-DSA | ML-DSA-44 `MLDSA44VERIFY` at `0x101`, fixed 10,000 | ML-DSA-65 `MLDSA65VERIFY` at `0x71`, fixed 9,000 |
| SLH-DSA | SLH-DSA-SHA2-128s at `0x102`, fixed 60,000 | SLH-DSA-SHA2-128s at `0x72`, fixed 30,000 |
| input | `pk ++ msg(32) ++ sig`, exact length | same; ML-DSA-65 5,293 B, SLH-DSA 7,920 B |
| mode | pure, empty context | same (bsc: CIRCL `mldsa65.Verify(pk, msg, nil, sig)`, `slhdsa.Verify(.., nil)`) |
| output | 32-byte 1 or 0, never reverts | same |
| activation | none | the Hooke fork; both addresses warm from Hooke |

bsc#3927 files read: `core/vm/contracts_pq.go`, `core/vm/contracts.go` (`precompiledContractsHooke` adds
`0x71` and `0x72`), `params/protocol_params.go` (`MLDSA65VerifyGas = 9000`, `SLHDSASHA2128sVerifyGas = 30000`).

## What xOneRS has

- New lab rows `BEP743_MLDSA65` (`0x71`, 9,000) and `BEP743_SLHDSA128S` (`0x72`, 30,000), on the same
  `Bep736Pc::run` as the `22dab0ff` rows (the ML-DSA-65 arm uses `ml-dsa` with an empty context, as the
  EIP-8355 rows do).
- The `22dab0ff` rows stay: the `0x0101` ML-DSA-44 devnet verifier (`pqFixedVerifyBlock`,
  [precompile-devnet.md](precompile-devnet.md)), the `pq_bep736_verify` fuzz target and the verify cache use them.
- `0x0115` is not a BEP-736 address: it is Polygon Bor's SLH-DSA address (0xPolygon/bor#2516), and QNet
  (chain 5051) executes it from block 1801 at 60,000 + 6 per word. It does not change here.
- `crates/xone-evm/tests/pq_address_reservations.rs` adds `0x71` and `0x72` to the candidates no XDC
  network row may execute (passes with and without `pq-devnet`).

Not done: a `crates/xone-evm` precompile at `0x71`/`0x72` behind a genesis row. That would be a consensus
change on an unmerged draft; do it when BEPs#743 merges, behind a new fork row, as `pqFixedVerifyBlock` was.

## Tests (MEASURED on the box)

`labs/pq/tests/bep736.rs`: `hooke_rows_are_the_bep743_values` (addresses, sizes, gas, names; old rows
unchanged); `mldsa65_hooke_row_matches_eip8355_and_refuses_the_rest` (a `fips204` ML-DSA-65 signature gives
1 at `0x71` and at the EIP-8355 `VERIFY_MLDSA65` row; cut, padded, tampered, context, wrong-order and ML-DSA-44
inputs give 0); `slh_dsa_hooke_row_answers_as_the_22dab0ff_row` (the two 32-byte Bor vectors, same answer as
`0x102`).

## Gas note

BSC's figures are fixed prices from its own benchmark method ([BSC’s Hooke change](https://github.com/bnb-chain/bsc/pull/3927) and [Tempo’s ML-DSA-65 change](https://github.com/tempoxyz/tempo/pull/9866) publish verify
benchmarks). The xOneRS verify-only benchmark and the gas it proposes for ML-DSA-65 and SLH-DSA are in the
separate benchmark change (`docs/pq/verify-gas-bench-2026-12-15.md`).
