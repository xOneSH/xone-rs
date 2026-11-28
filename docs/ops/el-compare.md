# Compare execution clients on one host (#1498)

`ops/bench/el-compare.sh` measures xone, reth and nethermind on the same host, the same network and the same block range, then writes one table. It only reads: JSON-RPC calls, `/proc/<pid>/status` and `du`. The harness is done. What's left is the run on the assigned hardware.

## Run

1. Sync each client to the same starting block of the same network (Hoodi or Sepolia). Pair each one with its own consensus client, or stop them at the same height and replay. Use one client at a time, on the same disk.
2. For each client, while it imports, run:

   ```sh
   ops/bench/el-compare.sh 30 out \
     xone=http://127.0.0.1:8545,/data/xone,$(pidof xone),http://127.0.0.1:6060/metrics \
     reth=http://127.0.0.1:8546,/data/reth,$(pidof reth) \
     nethermind=http://127.0.0.1:8547,/data/nethermind,$(pidof Nethermind.Runner)
   ```

   Each spec is `NAME=RPC_URL,DATADIR[,PID[,METRICS_URL]]`. The metrics URL is optional and xone-only: with it, the table shows the engine_newPayload p50 and p99 of the window, from `xone_rpc_request_duration_seconds`.
3. `out/compare.md` holds the table. Each `out/<name>.json` holds the raw numbers for that client.

## What the table says

| Column | Source |
| --- | --- |
| Mgas/s, blocks/s | gas used by the blocks imported in the window (`eth_getBlockByNumber`) divided by wall time |
| newPayload p50 / p99 | xone histogram, end minus start of the window |
| RSS max | `VmRSS` sampled every `--interval` seconds |
| datadir growth | `du -sb` before and after |
| projected mainnet sync | mainnet gas to execute (`--mainnet-gas`, default 2.6e15, about the sum of `gasUsed` to late 2026) divided by the measured gas per second; execution only |

Tests for the pure parts (histogram quantiles, window delta, summary, projection, table): `ci/tests/test_ops_el_compare.py`.
