# Fork checklist

Use this list when geth-XDC adds a fork (for example Osaka or Amsterdam) or changes a fork value. XDC forks are block numbers, never timestamps. A missed row is the most common fork bug of the other clients. Each row names the place on `main`, the check that proves it, and the gate.

Gate of the last row: the fork-boundary differential run. The gate is 0 mismatches at the boundary block, the block before it and the block after it.

## Rows

| # | Place a fork touches | File on main | Check that proves it |
|---|---|---|---|
| 1 | New pin of geth-XDC | `conformance/PIN` | Record the new SHA in the PR. Read every value below from the pinned `params/config.go`. Pin check of 2026-12-06: the pin is a commit of the `XDCIndia/go-ethereum` fork, and `XinFinOrg/XDPoSChain` has no such commit. Apothem `web3_clientVersion` reports `XDC/v3.0.0-testnet-2-8bea8665`. The explicit fork heights of `XDCMainnetChainConfig` and `TestnetChainConfig` in `params/config_networks.go` at tag `v3.0.0-testnet-2` (read with `gh api repos/XinFinOrg/XDPoSChain/contents/params/config_networks.go?ref=v3.0.0-testnet-2`) equal `forks.json` for every fork except `constantinopleBlock`. Tag: mainnet 38383838, Apothem 23779191. `forks.json`: mainnet 76321000, Apothem 61290000. `istanbulBlock` and `petersburgBlock` differ the same way, but the tag's `IsIstanbul` and `IsPetersburg` also fire at `tipXDCXCancellationFeeBlock`, which gives the same effective height. `IsConstantinople` has no such fallback. Mainnet, rechecked the same day: the public mainnet RPC reports `XDC/v2.7.0-stable`. At tag `v2.7.0` the mainnet heights live in `common/constants.mainnet.go` (read with `gh api repos/XinFinOrg/XDPoSChain/contents/common/constants.mainnet.go?ref=v2.7.0`; `params/config.go` falls back to them in `IsBerlin` and the later checks). They equal `forks.json` for Berlin, London, Merge, Shanghai (76321000), EIP-1559 (98800200), Cancun (98802000), gas 50x (80370000), the XDCx disable rows (80370000, 80370900) and every TIP row. `XDCMainnetChainConfig` at that tag sets no `ConstantinopleBlock`, `PetersburgBlock` or `IstanbulBlock`. Petersburg and Istanbul still start at `tipXDCXCancellationFee` (38383838), the height xOne derives too (`crates/xone-chainspec/src/networks.rs`, `istanbul` and `petersburg`). `IsConstantinople` is never true on mainnet at that tag; `forks.json` has 76321000. So on both networks the one difference is `constantinopleBlock`. Open question for the owner: repin, or confirm the Constantinople rows. |
| 2 | Exporter reads the new field and writes the table | `conformance/exporter/headers.go:194-203` (sample windows per fork) | Run the exporter; `git diff` of `crates/xone-chainspec/generated/forks.json` shows only the intended rows. |
| 3 | Fork table of the four built-in networks | `crates/xone-chainspec/generated/forks.json`, `conformance/vectors/consensus/net2040.forks.json` | `fork_rows_snapshot` (`crates/xone-chainspec/src/lib.rs:458`) against `crates/xone-chainspec/tests/snapshots/<net>.txt`. A missing field is a start-up error, not a default. |
| 4 | Typed field and key in the chain spec | `crates/xone-chainspec/src/lib.rs:178` (`prague = "pragueBlock"`) | `custom_genesis_missing_fork_is_a_typed_error` (`lib.rs:416`); `crates/xone-chainspec/src/genesis.rs:176` refuses a fork the executor cannot run (`Unsupported`). |
| 5 | Rules that are not a parameter (calldata price, installed code) | `crates/xone-chainspec/src/lib.rs:320-328` (`is_pre_eip2028_calldata`, `installs_multicall3`) | Rows C1 and C2 of `spec/chainspec/non-parameter-switches.md`. |
| 6 | EVM spec id and rule flags | `crates/xone-evm/src/spec.rs:68-74`, `crates/xone-evm/src/precompiles.rs:68-80` | `rule_flags_equal_geth_at_every_fork_row` (`crates/xone-evm/tests/vectors.rs:119`) on `conformance/vectors/evm/rules.json`, written by `conformance/vectors/evm/oracle/main.go:250`. |
| 7 | Precompile set | `crates/xone-evm/src/precompiles.rs:110-125` | `precompile_sets_equal_geth_at_every_fork_row` (`crates/xone-evm/tests/vectors.rs:83`); spec page `spec/evm/modexp-and-precompile-sets.md`. |
| 8 | Intrinsic gas and calldata price | `crates/xone-evm/src/spec.rs:40`, `crates/xone-evm/src/handler.rs:281` (floor gas) | `intrinsic_gas_equals_geth_at_every_fork_row` (`crates/xone-evm/tests/vectors.rs:185`); spec page `spec/evm/calldata-price.md`. |
| 9 | Block pre-execution and system contracts | `crates/xone-executor/src/lib.rs:417` (call), `:765` (`prague_pre_execution`) | Replay window of row 11; spec page `spec/execution/block-processing-order.md`. |
| 10 | Spec page of the rule | `spec/chainspec/fork-table.md`, `spec/chainspec/non-parameter-switches.md` | A new row with the geth `file:line` at the pin. |
| 11 | Replay windows around the boundary | `conformance/sweep/src/case.rs:5-11` (`ERAS`) | Replay on own state, 0 mismatches; record range and commit in `conformance/harness/RUNS.md`. |
| 12 | RPC vectors at the boundary | `conformance/vectors/rpc/built/build.py:17` | Rebuild the vectors; the RPC parity run shows 0 differences. |
| 13 | Gate | Fork-boundary differential run against the geth-XDC archive | Boundary table refreshed from the pin; gate run at 0 mismatches. |

## Worked example: Prague

Prague is block 84,333,000 on Apothem (`crates/xone-chainspec/generated/forks.json:32`), 50,000 on the devnets, 18,000 on net2040 and not scheduled on mainnet. Row by row:

1. Pin: the value is read from `params/config.go` of the pinned geth.
2. Exporter: `prague := cfg.PragueBlock.Uint64()` and a sample window of 200 random blocks from Prague to the head (`conformance/exporter/headers.go:195,203`).
3. Table: `pragueBlock` in each network of `forks.json`; `null` on mainnet is `unscheduled`.
4. Typed field: `prague = "pragueBlock"`; a genesis that schedules Prague is refused by `genesis.rs:176` where the executor lacks a feature.
5. Non-parameter rules: 68 gas per non-zero calldata byte before Prague (and always on chain 5551); Multicall3 code installed on Prague blocks after genesis (not on chain 5551).
6. Spec id: `SpecId::PRAGUE` from block 84,333,000 (`spec.rs:73`); the `prague` flag of the rule set (`precompiles.rs:80`).
7. Precompiles: the BLS12-381 set and the KZG point-evaluation entry that answers with a typed unsupported error (`precompiles.rs:110`).
8. Calldata: 16 gas per non-zero byte from Prague; floor gas check at `handler.rs:281`.
9. Pre-execution: `prague_pre_execution` in geth order (`core/state_processor.go:331-353`).
10. Spec pages: `spec/chainspec/non-parameter-switches.md` rows B5, C1, C2, D3.
11. Windows: `("v2.9-to-prague", 83_600_000, 84_333_000)` and `("post-prague", 84_333_000, u64::MAX)`.
12. RPC vectors: blocks 84,332,999, 84,333,000 and 84,333,001.
13. Gate: Apothem, boundary blocks 84,332,999 to 84,333,001 at 0 mismatches. Reviewer: not yet assigned; the gate result for Prague is recorded in `conformance/harness/RUNS.md` when it exists.
