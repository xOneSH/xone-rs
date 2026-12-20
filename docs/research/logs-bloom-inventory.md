# Where xOneRS reads and writes the block bloom

This EIP-7668 inventory covers every non-test
place that reads or writes a block or receipt `logs_bloom`. It is a map, not a design: nothing here
changes code, and no decision on EIP-7668 or EIP-7745 is taken. EIP-7668 is Stagnant in its file and
Considered for Inclusion in EIP-8081; the status row is in the [EIP status table](../spec/eip-status.md).

Method: a search of `crates/` and `bin/` for `bloom`, `Bloom`, `logs_bloom` and `logsBloom` in
Rust files outside `tests/` directories and `*_tests.rs` files, on 15 Dec 2026. Line numbers
reflect that source read. File and symbol names are the stable references. Code under `#[cfg(test)]` is left
out (each hit was checked against the brace range of its test module). Re-run the search before relying on it.

## 1. The header field and the block hash

| Where | What |
| --- | --- |
| `crates/xone-primitives/src/header.rs` :37, :104, :368 | The `bloom` field of `Header`; it is RLP-encoded in the header (so it is inside the block hash) and decoded back. Removing the field changes the header encoding and every header hash. |
| `crates/xone-sync/src/era.rs` :199-208 | Era1 header decode copies the 256 bytes into the header. |
| `crates/xone-rpc/src/stateless_input.rs` :161 | The header encoder for the stateless input writes the bloom bytes. |

## 2. Where the bloom is computed

| Where | What |
| --- | --- |
| `crates/xone-consensus/src/verify/body.rs` :139 (`Receipt::bloom`), :523 | A receipt's bloom is derived from its logs; the block's is the OR of its receipts' blooms. |
| `crates/xone-executor/src/lib.rs` :432, :2576, :2938 | The executor's outcome carries `bloom`: the OR of the receipt blooms, computed with the receipts root. |
| `crates/xone-evm/src/special.rs` :26, :80, :119, :136 | The special (frame and 0x50) receipts compute and encode a bloom; for type 6 the bloom holds every frame's logs, for the block bloom. |
| `crates/xone-sync/src/mdbx/codec.rs` :107, :119-141 | A stored receipt drops the bloom on decode and recomputes it from the logs on encode. The store holds no bloom. |
| `crates/xone-node/src/services/snapsync.rs` :1172-1181 | Receipts served without a bloom (eth/69 form) get it derived from the logs, as the body check does. |

## 3. Where the bloom is checked against a header

| Where | What |
| --- | --- |
| `crates/xone-consensus/src/verify/body.rs` :524, :557 and `error.rs` :283 | `verify_receipts` and `verify_receipt_roots` compare the computed bloom with `header.bloom`; a mismatch is the `bloom: header …, computed …` error. |
| `crates/xone-executor/src/lib.rs` :705 | The executor's own check of its outcome against the header. |
| `crates/xone-sync/src/chain/insert.rs` :511, :779-791 | Block import: receipts, bloom, then gas, in geth's `ValidateState` order. |
| `crates/xone-executor/src/stateless.rs` :452 | `invalid bloom (remote vs local)` in the stateless validation. |
| `bin/xone/src/cmd/evm/blocktest.rs` :777; `cmd/evm/exceptions.rs` :125, :233 | The blocktest runner and its map to the EEST exception names `INVALID_LOGS_BLOOM` and `INVALID_LOG_BLOOM`. |
| `bin/xone/src/cmd/verify_stateless.rs` :310 | Reports a bloom mismatch as `root_mismatch`. |
| `crates/xone-sync/src/stages/backfill.rs` :71 | Backfill matches receipt lists to the header's receipts root and bloom. |

## 4. Where the bloom is written into a header

| Where | What |
| --- | --- |
| `crates/xone-builder/src/producer/build.rs` :346-368 | The block producer sets `h.bloom` from the build result. |
| `crates/xone-node/src/services/rpc.rs` :1641 | A built header takes `outcome.bloom`. |
| `crates/xone-executor/src/simulate.rs` :966 | `eth_simulateV1` fills the header from the outcome. |
| `crates/xone-node/src/services/core.rs` :868, `crates/xone-sync/src/xdc.rs` :561, `crates/xone-sync/src/executor.rs` :28-42 | The block executors pass the outcome's bloom to the sync import in its executed-block result. |
| `rpc.rs` :1547, :2178; `pending.rs` :157; `bloat.rs` :218; `build_bench.rs` :311; `xone-rpc/src/simulate.rs` :249 | Placeholder headers with a zero bloom (a header under construction, a benchmark or a simulation). |
| `bin/xone/src/cmd/evm.rs` :789-1182 and `cmd/evm/blocktest.rs` :916-954 | The `xone evm` tools carry the bloom in their JSON output, and the blocktest runner reads it from a fixture header. |

## 5. Where a log query reads the bloom

This is the only query path that depends on blooms. Preserving its performance is an acceptance condition.

| Where | What |
| --- | --- |
| `crates/xone-rpc/src/eth.rs` :1590, :1679-1681 (`get_logs`) | When the log index covers a block, only candidate blocks are loaded. A retained block the index does not cover takes the bloom path: the header bloom rules the block out with `filter.may_match` before its body or receipts are read. Missing coverage is never treated as "no matches". |
| `crates/xone-rpc/src/eth.rs` :1794 (`get_logs_with_proof`) | The same `may_match` test on the block header. |
| `crates/xone-rpc/src/subscriptions.rs` :118-122 | `LogFilter::may_match` (geth `bloomFilter`) is the one bloom test; both paths above use it. |
| `crates/xone-rpc/src/admin_ops.rs` :26, :126 | The node keeps no log bloom cache files; Besu's log bloom cache methods are refused with that reason. |

## 6. Wire formats and JSON

| Where | What |
| --- | --- |
| `crates/xone-rpc/src/json.rs` :53 | Block objects return `logsBloom` from the header. |
| `json.rs` :706, :807 | Receipt objects return `logsBloom` computed from the receipt's logs (all frames' logs for type 6). |
| `crates/xone-rpc/src/graphql.rs` :899, :1665 | GraphQL `Block.logsBloom`. |
| `crates/xone-rpc/src/ots.rs` :84, :170, :179 | Otterscan block objects return `logsBloom` as null. |
| `crates/xone-rpc/src/engine.rs` :1070-1080, :1140, :1293-1299 | Engine API payload: `logsBloom` is decoded (256 bytes required) on `engine_newPayload` and written on payload output. |
| `crates/xone-rpc/src/xdc_v3.rs` :89-110 | XDC v3 header JSON in (256 bytes required). |
| `crates/xone-rpc/src/flashbots.rs` :272 | `logs_bloom` of a builder submission. |
| `crates/xone-rpc/src/testing.rs` :117 | Test-support header JSON. |
| `crates/xone-sync/src/beacon_light.rs` :609 | The consensus-layer execution payload header hashes `logs_bloom` into its SSZ root. |
| `crates/xone-executor/src/stateless.rs` :131 | Witness header JSON in. |
| `crates/xone-node/src/services/chain.rs` :2036 and `snapsync.rs` :1172 | Receipt forms with no bloom on the wire (eth/69 and later); see section 2. |

## What the map shows

- Removing the bloom is a header-encoding and header-hash change (section 1), so on any network it needs its own fork rule. On the existing XDC and Ethereum networks it is not available without one.
- The log query depends on the bloom only for blocks the log index does not cover (section 5). Everything else is a derived value or a JSON field.
- Sections 2 to 4 are one value computed once per block from the receipts' logs and compared once with the header, so an empty-bloom mode would touch the executor outcome, the body check, import and the builder together, not one place.

Nothing in this file is a claim about EIP-7745, which would replace the field with a log index root. That stays a design note until a fork names it (see its row in `docs/spec/eip-status.md`).
