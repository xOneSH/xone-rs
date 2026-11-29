# xone-sweep runs

## 2026-11-15, Apothem, 1,815 contract-call transactions (issue #26, first row of the sweep)

- Oracle: Apothem archive on $XONE_ARCHIVE_SSH (read only, port 21105), geth-XDC pin `6fc8e8c2088b7f18264f5663036669d04fa7becf`, head 0x516d86f at the start of the fetch.
- Sample: `xone-sweep fetch 363 1` (363 transactions per era, seed 1), five eras of `conformance/sweep/src/case.rs`: pre-london 363, london-to-eip1559 363, eip1559-to-v2.9 363, v2.9-to-prague 363, post-prague 363. Total 1,815 (the issue asks for at least 1,812). Special transactions (0x89, 0x90, 0x91-0x94) are not sampled here; they have their own vectors (`run special`).
- Replay: `xone-sweep run` on main at `bb2bf60`, offline, release build, 6.6 s. Result: **1,815 txs, 0 divergences, 0 not covered** (gasUsed, status, logs, created address, touched post-state).
- Sensitivity (`xone-sweep run "" <mutant>`, divergences out of 1,815): refund-quotient-5 104, refund-quotient-2 334, calldata-16 1,452, fee-to-coinbase 1,110, modexp-2565-always 0. The sample holds no MODEXP call, so it does not see that rule; the precompile vectors (`crates/xone-evm/tests/vectors.rs`) do.
- Cache: `conformance/sweep/cache/apothem/` (171 MB, not committed). Rebuild with the same command and seed.

Not done: the same sweep on mainnet (no mainnet archive was reachable), and a second seed.
