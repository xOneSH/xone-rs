# Recorded `erigon_*` replies (#2089)

Recorded on 2026-11-20 from the public Hoodi RPC `https://rpc.hoodi.ethpandaops.io`, which answers the
`erigon_*` methods from `Nethermind/v2.2.2+be201120-f` (`web3_clientVersion`), a client that serves them
for Erigon tooling. Not Erigon itself: the shapes are the ones Erigon tools consume, and the
`tests/erigon_recorded.rs` checks pin ours to them.

| file | request |
| --- | --- |
| `header-0x10.json` | `erigon_getHeaderByNumber ["0x10"]` (post-Shanghai, Cancun fields) |
| `header-0x3dc508.json` | `erigon_getHeaderByNumber ["0x3dc508"]` (Prague `requestsHash`) |
| `header-by-hash-0x3dc508.json` | `erigon_getHeaderByHash` of that block |
| `logs-0x3dc508.json` | `erigon_getLogsByHash` of that block: one array per transaction |
| `forks.json` | `erigon_forks []` |

`result` only, keys sorted. The Nethermind replies carry `requestsHash` and `blockAccessListHash` as
`null` where a header has none; ours leaves the key out.
