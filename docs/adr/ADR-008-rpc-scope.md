# ADR-008: RPC scope

* Status: **Proposed.** The decision text moved here from `spec/rpc/scope-adr-008.md` (issue #587, scope issue #42). The code follows it; the scope has grown past plan #1 (`web3`, `txpool`, `admin`, filters, `debug_trace*`).
* Date: 2026-11-14
* Follows: `docs/rpc/methods.md` (generated method list), `crates/xone-rpc/tests/rpc.rs:326`, `spec/rpc/scope-adr-008.md` (served methods and quotas).

## Decision

1. **Served namespaces:** `eth`, `net`, `web3`, `txpool`, `admin`, `debug` (a small set), `rpc` and `XDPoS`; `xdc` only when the API list names it. The fleet enables `eth,net,web3,admin,debug,txpool,XDPoS` (`ItWorksinMyLocal/join.sh:686`). Everything else answers `-32601`.
2. **No XDCx namespaces** (ADR-009).
3. **Per method**, in or out, with the reason:

| method | in or out | reason |
| --- | --- | --- |
| `eth_getProof` | **in**, class C2 (#157 / GAP-0006) | account and storage Merkle proofs in geth's EIP-1186 shape, from the snap-server proof walker over the state window; outside the window the typed unsupported-history error |
| `eth_getMultiProof` | **in**, class C2 (#789 / GAP-0353) | several EIP-1186 account proofs from one state-trie walk, with account, slot and output budgets checked before the walk; see `spec/rpc/eth-get-multi-proof.md` |
| `eth_feeHistory` | **in**, class C2 | ADR-007 section 4 classes it; wallets call it after EIP-1559 (XDC `eip1559Block`). geth's contract (`eth/gasprice/feehistory.go`): float percentiles, at most 100, ascending, 0..=100 (`invalid reward percentile`), count 0 is `{oldestBlock: 0x0}`, a last block above the head is `request beyond head block`; the final `baseFeePerGas` is the XDC tier of the next block (`XDCBaseFeeForBlock`) when London is active there; rewards use geth's `EffectiveGasTip` and the full gas values, and unavailable receipts are an error |
| `eth_fillTransaction` and `eth_resend` | `eth_fillTransaction` **in**, class C2 (#1516); `eth_resend` **out**, not applicable | `eth_fillTransaction` is geth's `FillTransaction`: it sets the fee fields (`setFeeDefaults`), value, nonce (the pool's), gas (an estimate at the latest block, with the fees just set) and chain id, picks the type (2, legacy when `gasPrice` is given, 3 with `blobVersionedHashes`, 4 with `authorizationList`; 3 and 4 only under `ethereum_rules`) and returns `{raw, tx}` unsigned. `blobs`, `commitments` and `proofs` are refused: the node cannot build a blob sidecar. Nothing is signed. `eth_resend` re-signs a pooled transaction with the sender's key; the node holds no account manager for RPC (`eth_accounts` is `[]`, `eth_sendTransaction` exists only under `--dev` impersonation), so the method is not served and answers `-32601`. |
| `debug_trace*` | **in**, class C3, native `callTracer`, `prestateTracer`, `4byteTracer`, `noopTracer`, `muxTracer` and the struct (opcode) logger | the reward vectors and the parity tooling read `debug_traceBlockByNumber` with `prestateTracer` and `diffMode` (`conformance/vectors/reward/build/common.py`). Amended (GAP-0003, GAP-0010): the struct logger is the default when `tracer` is absent (`enableMemory`, `disableStack`, `disableStorage`, `enableReturnData`, `limit`), and `debug_traceCall` is in. The JS tracers are out: `tracer not found`. `debug_traceBlock` (raw RLP) is in (GAP-0048). Amended (GAP-0360, #796): xone's `opcodeSummaryTracer` returns `{gas, failed, steps, opcodes: {NAME: {count, gasCost}}}` per transaction (the block methods give one per transaction): fixed 256-entry counters, so output and memory do not grow with the step count; counters saturate at 2^64-1. `gasCost` is the struct logger's step cost: for CALL/CREATE it includes the gas handed to the child (nested gas counts twice in a sum), refunds are not subtracted, and a special (sign) transaction runs no EVM and has an empty summary. Amended (GAP-0347, #734): `consoleTracer` decodes the Solidity console (`console.log` calls to `0x000000000000000000636F6e736F6c652e6c6f67`) into `{messages: [{depth, signature, args, text}], dropped}`; an unknown selector or undecodable input gives `{depth, signature, raw}`. It only reads call inputs (status, gas, output and state are those of the untraced run), keeps at most 256 messages of 4096 input bytes per transaction, and like every tracer is served only where the `debug` namespace is enabled (never by default). Amended (#1517): `erc7562Tracer` is geth's ERC-7562 validation tracer for ERC-4337 bundlers (`eth/tracers/native/erc7562.go`): the `callTracer` frames plus, per frame, `usedOpcodes`, `accessedSlots` (`reads`, `writes`, `transientReads`, `transientWrites`), `extCodeAccessInfo`, `contractSize`, `outOfGas`, and on the root `keccak`; config `withLog`, `ignoredOpcodes` (hex quantities), `stackTopItemsSize` (read, unused, as in geth). It has no fork gate and serves any chain; its output equals geth's on geth's three test vectors (`crates/xone-rpc/tests/erc7562/`). Go-runtime methods (geth `debug_memStats`, `debug_gcStats`, `debug_freeOSMemory`, `debug_setGCPercent`, `debug_setMemoryLimit`, `debug_stacks`, and the `debug_*CPUProfile`, `debug_*GoTrace`, `debug_*BlockProfile`, `debug_*MutexProfile`, `debug_writeMemProfile` families) stay out: WONTFIX, the node is not a Go runtime (pprof is #1412) |
| `eth_newFilter` and the other polling filters | **in** (#153): `eth_newFilter`, `eth_newBlockFilter`, `eth_newPendingTransactionFilter`, `eth_getFilterChanges`, `eth_uninstallFilter` C1, `eth_getFilterLogs` C2 | HTTP-only integrators (ethers.js and web3.js listeners, indexers behind load balancers) poll filters. `crates/xone-rpc/src/filters.rs`: per transport, at most 1,024 filters, 1,024 buffered events each (overflow is an error on the next poll), 5-minute idle expiry, random 16-byte ids |
| `XDPoSAdmin_*`, `miner_*`, `personal_*`, `trace_*`, `engine_*`, `XDCx*`, `les_*`, `rpc_*`, GraphQL | out | non-goals of #42, ADR-009 |


## Why

An operator reads one list of what the node serves and why a method is missing. Each out-of-scope method needs a reason that a reviewer can check.

## Consequences

- A new served method needs a row here or in the generated list, and a quota class (ADR-007).
- The served methods and the quotas stay in `spec/rpc/scope-adr-008.md`.

## Owner acceptance record

To accept, the owner replaces the Status line at the top with `Status: **Accepted**, <date>, <owner>` and fills this block. Until then the ADR is Proposed. Nobody but the owner changes the status line. If the owner refuses, this block names the issue that re-opens the decision.

| Item | Proposed value | Owner entry |
| --- | --- | --- |
| Namespaces | as in decision 1 | accept / reject: ______ |
| `eth_getProof` in, `debug_trace*` in | as in decision 3 | accept / reject: ______ |
| Signed | | name, date: ______ |
