# Public XDC RPC as a stand-in for the K11 archive

Probed on 16 Nov 2026, 05:18:31–05:26:31 IST (Asia/Calcutta), one call at a time with a 0.9 s gap. A follow-up of `rpc_modules`, `eth_getProof`, `debug_getRawBlock`, `debug_getRawHeader`, `eth_getRawBlockByNumber` and `debug_traceBlockByNumber` ran against the archive-labelled hosts immediately after.

This is not a substitute for the K11 geth-XDC archive used by `xone-replay fetch` and `pivot`. No public endpoint served `eth_getProof`, `debug_getRawBlock` or `debug_traceBlockByNumber`. There is no public net2040 RPC.

## What worked

Historical `eth_getBlockByNumber` (including genesis, block 1, 1,000,000 and the late Apothem / mainnet heights that were in range) and, on most official hosts, `eth_getBlockReceipts`, were served.

Historical `eth_getBalance` of the validator contract `0x88` at old blocks was served by:

- Apothem: `https://earpc.apothem.network` (1,000,000; 56,828,699; 84,333,000; and head−2048).
- Apothem: `https://arpc.apothem.network` (1,000,000; 84,333,000; and head−2048). Block 56,828,699 returned `missing trie node` / `state is not available`.
- Mainnet: `https://arpc.xinfin.network`, `https://earpc.xinfin.network`, and `https://rpc.xdc.network` (1,000,000; 85,193,190; and head−2048).

`rpc_modules` on the three archive-labelled hosts that answered was `XDPoS`, `eth`, `net`, `rpc`, `txpool`, `web3` only. The `debug` namespace is not enabled.

## What did not work

- `eth_getProof`, `debug_getRawBlock`, `debug_traceBlockByNumber`: `-32601` (method does not exist) on every host that answered, including the archive-labelled ones.
- Official full nodes (`rpc` / `erpc` / `rpc1` on XinFin, `rpc` / `erpc` on Apothem, `apothem.xdcrpc.com`): historical state at 1,000,000 and later is pruned (`missing trie node`). Block 1 balance still answered on several of them.
- `https://new.xdcrpc.com` and `https://new.xdcrpc.com/`: HTTP 404.
- `https://02.xdcrpc.com/erigonrpc`: HTTP 502.
- `https://rpc.xdc.org`: HTTP 502.
- `https://rpc.xdc.blocksscan.io` and `https://rpc.apothem.blocksscan.io`: TLS error.
- `https://rpc.xdcrpc.com` and `https://erpc.xdcrpc.com`: rate-limited (`-32005` / HTTP 429) under this probe; not re-tried harder.
- net2040: no public endpoint was found.

## Compare run

`xone-replay public-compare` replays a committed block cache on xOne's own state, then asks a public endpoint for `eth_getBlockByNumber` (hash, parentHash, stateRoot, receiptsRoot, transactionsRoot, gasUsed, logsBloom) and `eth_getBalance` of `0x88` at sampled heights. The public-compare ledger row is `kind=diagnostic` and cannot mark the sequential-replay gate.

Command, debug build on this host, source `conformance/vectors/replay/apothem-0-1800.jsonl.gz`, 1 s between RPC requests:

```
xone-replay public-compare \
  --rpc https://earpc.apothem.network \
  --network apothem --to 1800 --every 100 \
  --source conformance/vectors/replay/apothem-0-1800.jsonl.gz \
  --report conformance/harness/public-compare-apothem-0-1800.json
```

Real result, 05:34:02–05:34:26 IST (Asia/Calcutta) on 16 Nov 2026, tree at `0877b1d` plus this change:

- Endpoint: `https://earpc.apothem.network`, `XDC/v3.0.0-testnet-2-8bea8665/linux-amd64/go1.25.14`, chain id `0x33`, head 85,435,492.
- Own-state replay of 0..=1800: 0 mismatches, 1,800 blocks executed.
- 21 samples (blocks 0, 1, 16, 100, …, 1800): 0 header diffs, 0 `eth_getBalance(0x88)` diffs, 0 RPC errors, 22 requests, 24.3 s wall. Report: `public-compare-apothem-0-1800.json`.

That range is already in the committed fixtures. It does not cover genesis-to-56,828,699, the late-fork windows, or net2040 21,600–22,408. Those still need raw blocks (`debug_getRawBlock`) and, for a mid-chain start, `eth_getProof`. Public RPC cannot supply them.

## Probe table

`eth_getBalance` columns are for `0x88`. "old" is 85,193,190 on mainnet and 84,333,000 on Apothem.

| URL | client | head | block 1 | balance @ 1e6 | balance @ old | getProof | getRawBlock | traceBlock | receipts @ 1 |
| --- | --- | ---: | --- | --- | --- | --- | --- | --- | --- |
| https://rpc.xinfin.network | XDC/v2.7.0-stable | 109,436,252 | yes | pruned | pruned | no method | no method | no method | yes |
| https://erpc.xinfin.network | XDC/v2.7.0-stable | 109,436,265 | yes | pruned | pruned | no method | no method | no method | yes |
| https://rpc1.xinfin.network | XDC/v2.7.0-stable | 109,436,278 | yes | pruned | pruned | no method | no method | no method | yes |
| https://arpc.xinfin.network | XDC/v2.7.0-stable | 109,436,291 | yes | yes | yes | no method | no method | no method | yes |
| https://earpc.xinfin.network | XDC/v2.7.0-stable | 109,436,303 | yes | yes | yes | no method | no method | no method | yes |
| https://rpc.xdc.org | HTTP 502 | — | — | — | — | — | — | — | — |
| https://rpc.xdc.network | XDC/v2.7.0-stable | 109,436,319 | yes | yes | yes | no method | no method | no method | yes |
| https://rpc.xdcrpc.com | rate-limited | 109,436,347 | rate-limited | rate-limited | rate-limited | rate-limited | rate-limited | error | rate-limited |
| https://erpc.xdcrpc.com | rate-limited | — | rate-limited | rate-limited | rate-limited | rate-limited | rate-limited | rate-limited | error |
| https://new.xdcrpc.com | HTTP 404 | — | — | — | — | — | — | — | — |
| https://02.xdcrpc.com/erigonrpc | HTTP 502 | — | — | — | — | — | — | — | — |
| https://rpc.xdc.blocksscan.io | TLS error | — | — | — | — | — | — | — | — |
| https://rpc.apothem.network | XDC/v3.0.0-testnet-2-8bea8665 | 85,435,205 | yes | pruned | pruned | no method | no method | no method | yes |
| https://erpc.apothem.network | XDC/v3.0.0-testnet-2-8bea8665 | 85,435,218 | yes | pruned | pruned | no method | no method | no method | yes |
| https://arpc.apothem.network | XDC/v3.0.0-testnet-2-8bea8665 | 85,435,232 | yes | yes | yes (not 56,828,699) | no method | no method | no method | yes |
| https://earpc.apothem.network | XDC/v3.0.0-testnet-2-8bea8665 | 85,435,245 | yes | yes | yes, including 56,828,699 | no method | no method | no method | yes |
| https://apothem.xdcrpc.com | XDC/v3.0.0-testnet-2-8bea8665 | 85,435,259 | yes | pruned | pruned | no method | no method | no method | HTTP 403 |
| https://rpc.apothem.blocksscan.io | TLS error | — | — | — | — | — | — | — | — |

Balances recorded from `https://earpc.apothem.network` during the probe (not compared to a local replay at these heights): `eth_getBalance(0x88)` at 56,828,699 was `0xf82cc3d70a1ecd732a6780`; at 84,333,000 was `0x23afb6abb0a040c216a6780`.
