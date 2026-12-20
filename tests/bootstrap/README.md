# Bootstrap fixtures

Real answers of the Apothem archive (`$XONE_ARCHIVE_SSH`, local JSON-RPC port 21105, geth-XDC `XDC/v1.17.10-xdc.20-08d25caf`, head 85,245,927), fetched read-only on 2026-11-11 by `fetch.py` at most 4 requests a second. Nothing here is edited by hand; run `fetch.py` again. Read by `crates/xone-sync/tests/bootstrap.rs`; every header is checked there against the hash the archive reported.

| file | what | fetched with |
| --- | --- | --- |
| `apothem-v2-84954819.jsonl` | the epoch switch 84,954,819 (95 masternodes, round 28,754,100) and the 15 blocks above it | `fetch.py headers 84954819 84954834` |
| `apothem-masternodes-84954831.json` | `XDPoS_getMasternodesByNumber(84954831)`: the set the archive reports for that epoch | `fetch.py masternodes 84954831` |
| `apothem-v2switch-56828700.jsonl` | the V2 switch block 56,828,700 (a V1 header, 13 masternodes in `extraData`) and the 15 blocks above it | `fetch.py headers 56828700 56828715` |
| `apothem-v1-50000400.jsonl` | the V1 checkpoint 50,000,400 (10 masternodes) and the 17 blocks above it | `fetch.py headers 50000400 50000417` |
| `apothem-epoch-switches-83000425-85245161.json` | the 2,533 V2 epoch-switch block numbers the archive lists between 83,000,000 and the head | `fetch.py switches 83000000 85245927` |

The header files hold the keys of `eth_getBlockByNumber(n, false)` without `transactions`, `uncles`, `withdrawals`, `size` and `totalDifficulty`, sorted, one object a line (the format of `conformance/vectors/headers/`). `apothem-v1-50000400.jsonl` and `apothem-v2-84954819.jsonl` were fetched with a longer range (40 and 25 blocks) and cut to their first lines.

## XDC mainnet (public endpoints)

Fetched read-only on 2026-12-07 by `fetch_mainnet.py`, one request (at most 10 calls) a second per
endpoint. Every value was asked of every endpoint listed and was identical on all of them; the
script stops on any difference. Read by `crates/xone-sync/tests/mainnet_pin_walk.rs` and the
`snapsync` unit tests of `crates/xone-node`; every header is checked there against the hash the
endpoints reported.

| file | what | fetched with |
| --- | --- | --- |
| `mainnet-v2switch-80370000.jsonl` | the V2 switch block 80,370,000 and block 80,370,001, the built-in root of `--snap.builtin-root` | `fetch_mainnet.py headers 80370000 80370001 OUT https://earpc.xinfin.network,https://rpc1.xinfin.network,https://erpc.xinfin.network` |
| `mainnet-v2-97694550-97696107.jsonl.gz` | 1,558 linked headers: from gap block 97,694,550 through the epoch switches 97,695,301, 97,695,810, the penalty switch 97,695,855 (81 penalties; 34 of the 108 of the list before kept) and 97,696,107 | `fetch_mainnet.py headers 97694550 97696107 OUT.gz https://earpc.xinfin.network,https://rpc1.xinfin.network` |
| `mainnet-0x88-97694550.json` | the 0x88 slots `gap_snapshot::build` reads at gap block 97,694,550 (509 array entries, 244 candidates) | `fetch_mainnet.py pool 97694550 OUT https://earpc.xinfin.network,https://xdc.public-rpc.com,https://rpc.ankr.com/xdc` |
| `mainnet-0x88-97695450.json` | the same at gap block 97,695,450 (identical values) | `fetch_mainnet.py pool 97695450 OUT https://earpc.xinfin.network,https://xdc.public-rpc.com,https://rpc.ankr.com/xdc` |

The pool slots are `eth_getStorageAt` values, not proofs: none of these endpoints serves
`eth_getProof` (each answers "the method eth_getProof does not exist/is not available"). The test
feeds the pool to the walk at the gap block's state root; the proof of the pool against that root
(`gaprpc::pool`, `client::account_at`) is tested separately with constructed proofs.
