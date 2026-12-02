# RPC latency: xOneRS vs geth-XDC, Apothem, 2026-12-01

One reference host (48 cores, shared with other services, load ≈ 30), both nodes non-producing, same head at the start of each run, RPC on localhost. Tool: `bench/rpc/gen.py` + `bench/rpc/compare.py`, open loop, 30 s per rate, traces off (geth HTTP had no `debug`).

- A = xOneRS main as of 2026-12-01, an unreleased build whose version string reads 0.2.9 (snap follower data copied from another node, `--state.disk --history.state 3213`).
- B = geth-XDC 1.17.10-xdc.27 (snap, path scheme, `--store-reward`).

## Result parity

Run 2 (below): 666 requests checked, 0 different (eth_getBlockByNumber 51, eth_getTransactionReceipt 515, eth_call 49, eth_getBalance 50, eth_getLogs 1).

## Run 2: xOneRS with `--rpc.bucket.burst 1000000 --rpc.bucket.rate 1000000 --rpc.bucket.global.burst 1000000 --rpc.bucket.global.rate 1000000` (the global flags exist since the per-client change; before it the first two flags lifted the transport bucket too) (window 86082017..86082067)

| rate/s | method | A p50 | A p95 | A p99 | A err | B p50 | B p95 | B p99 | B err | A/B p95 |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | eth_getBlockByNumber | 1.74 | 10.30 | 13.97 | 0 | 1.59 | 3.71 | 5.24 | 0 | 2.78 |
| 10 | eth_getTransactionReceipt | 1.55 | 3.98 | 6.38 | 0 | 1.46 | 3.12 | 5.82 | 0 | 1.28 |
| 50 | eth_call | 2.41 | 8.51 | 11.30 | 8 | 1.46 | 3.28 | 4.21 | 8 | 2.60 |
| 50 | eth_getBalance | 1.50 | 4.83 | 8.63 | 0 | 1.39 | 2.53 | 4.75 | 0 | 1.91 |
| 50 | eth_getBlockByNumber | 1.44 | 10.29 | 14.44 | 0 | 1.71 | 3.32 | 5.17 | 0 | 3.10 |
| 50 | eth_getLogs | 8.66 | 9.52 | 9.52 | 0 | 7.56 | 8.54 | 8.54 | 0 | 1.12 |
| 50 | eth_getTransactionReceipt | 1.55 | 4.40 | 10.40 | 0 | 1.44 | 3.12 | 180.75 | 0 | 1.41 |
| 100 | eth_call | 2.01 | 28.18 | 86.60 | 16 | 1.86 | 3.72 | 5.17 | 200 | 7.59 |
| 100 | eth_getBalance | 1.88 | 4.58 | 6.58 | 0 | 1.97 | 3.98 | 5.93 | 200 | 1.15 |
| 100 | eth_getBlockByNumber | 1.66 | 11.59 | 15.43 | 0 | 2.05 | 4.59 | 6.58 | 0 | 2.53 |
| 100 | eth_getLogs | 12.27 | 16.36 | 16.36 | 0 | 10.10 | 14.70 | 14.70 | 0 | 1.11 |
| 100 | eth_getTransactionReceipt | 1.80 | 5.12 | 152.69 | 0 | 1.94 | 4.14 | 6.11 | 0 | 1.24 |

Errors: B's eth_call/eth_getBalance errors at 100/s and both sides' few eth_call errors are state for the window's first blocks aging out of the state history during the run (geth keeps 128 blocks), not faults.

Reading: p50 is level (≈ 1.4–2.4 ms both). xOneRS has a heavier tail: eth_getBlockByNumber p95 ≈ 10–11 ms vs 3–4 ms at every rate, eth_call p95 28 ms vs 3.7 ms at 100/s, receipts p99 ≈ 150 ms spikes at 50–100/s on both sides at different rates.

## Run 1: xOneRS with default limits (window 86081465..86081545)

With the default limits (`--rpc.bucket.rate 200` cost units/s, `--rpc.bucket.burst 400`) xOneRS answered HTTP 429 to a large share of requests under this load (585 of 639 receipts failed at transport level in the parity pass; 209 of 300 with 32 parallel clients in a separate probe). geth-XDC has no such limit. In this build the binding limit was one bucket for the whole HTTP transport, shared by every client from every address (a per-connection bucket with the same numbers sat in front of it): about 40 calls/s of C1 methods (`eth_call`, `eth_getBalance`, `eth_getBlockByNumber`, `eth_getTransactionReceipt`) or 10 `eth_getLogs`/s, after a burst of 80 C1 calls; an endpoint serving more than that in total had to raise both flags however many addresses it had. Since the fix for this the two flags are per client address (IPv6 by /64) and a separate transport-wide bucket (`--rpc.bucket.global.rate 2000`, `--rpc.bucket.global.burst 4000`) bounds all clients together; the measurements above were taken before that change.

| rate/s | method | A p50 | A p95 | A p99 | A err | B p50 | B p95 | B p99 | B err | A/B p95 |
|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 10 | eth_getBlockByNumber | 1.71 | 11.06 | 20.07 | 1 | 1.45 | 2.57 | 4.07 | 0 | 4.31 |
| 10 | eth_getTransactionReceipt | 1.80 | 5.99 | 23.43 | 0 | 1.33 | 2.75 | 4.35 | 0 | 2.18 |
| 50 | eth_call | 2.04 | 4.66 | 5.93 | 10 | 1.38 | 2.17 | 7.65 | 50 | 2.15 |
| 50 | eth_getBalance | 1.85 | 5.35 | 8.28 | 10 | 1.47 | 3.20 | 7.32 | 50 | 1.67 |
| 50 | eth_getBlockByNumber | 1.50 | 10.85 | 23.53 | 16 | 1.57 | 3.65 | 6.53 | 0 | 2.97 |
| 50 | eth_getLogs | 1.35 | 1.35 | 1.35 | 1 | 9.48 | 9.48 | 9.48 | 0 | 0.14 |
| 50 | eth_getTransactionReceipt | 1.65 | 5.17 | 8.44 | 184 | 1.50 | 3.60 | 8.39 | 0 | 1.44 |
| 100 | eth_call | 1.62 | 4.58 | 8.44 | 92 | 1.42 | 2.35 | 5.26 | 150 | 1.95 |
| 100 | eth_getBalance | 1.28 | 9.32 | 35.88 | 90 | 1.38 | 2.48 | 4.90 | 150 | 3.76 |
| 100 | eth_getBlockByNumber | 1.54 | 20.54 | 63.31 | 144 | 1.41 | 2.66 | 3.64 | 0 | 7.73 |
| 100 | eth_getLogs | 0.89 | 1.09 | 1.09 | 3 | 8.98 | 10.14 | 10.14 | 0 | 0.11 |
| 100 | eth_getTransactionReceipt | 1.46 | 3.84 | 8.23 | 1393 | 1.44 | 2.80 | 7.48 | 0 | 1.37 |
