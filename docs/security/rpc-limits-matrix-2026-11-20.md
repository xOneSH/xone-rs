# RPC limits: hostile-request matrix

Build `main` of 2026-11-20 (then `main`), dev node, defaults, `--http.api eth,net,web3,debug,txpool`, loopback. Script: `ci/rpc-hostile-matrix.py PORT PID`.

## Default limits (`xone-rpc/src/server.rs`, `Limits::default`)

| Limit | xOneRS default | geth default |
|---|---|---|
| request body | 5 MiB | 5 MiB |
| batch items | 100 | 1,000 |
| response bytes | 20 MiB | 25 MiB |
| WebSocket message | about 10 MiB (fragments stop near 11 MiB) | 32 MiB |
| HTTP connections (all sources together) | 256 | no cap |
| WebSocket connections | 128 | no cap |
| subscriptions per connection / total | 128 / 4,096 | none |
| `eth_getLogs` block range / results | 5,000 / 10,000 | addresses and topics per position capped at 1,000 |
| `eth_call` gas cap, EVM timeout | 50,000,000 / 5 s | 50,000,000 / 5 s |
| deadline of a trace method | 30 s (class C3, 2 at a time) | 5 s |
| header, body and write timeouts | 30 s each | 30 s |

## Results

| Case | Result |
|---|---|
| body 6 MiB; 40 MiB | 413; connection closed. RSS flat |
| batch of 1,001; of 100,000 tiny | "batch too large"; RSS +75 MB for the 4 MB body |
| JSON nesting 200,000 deep (array and object) | parse error, no stack overflow |
| 1 MiB hex block number; `1e999999` id; duplicate keys; 1 MiB method name; 1 MiB id | typed error, flat RSS |
| `eth_getLogs` with 10,001 addresses; 10,001 topics; block range to 2^40 | typed error before any scan |
| `eth_call` loop at the gas cap; `eth_estimateGas` loop | out of gas in 0.03 s |
| 5 MB calldata `eth_call`; `feeHistory` with 1e6 percentiles | refused by the body cap |
| `feeHistory` with 1e9 blocks | answered at once, clamped |
| `Host: evil.com` | 403 `invalid host specified` |
| `Origin: evil.com` | served, no CORS header (cors list is empty) |
| 20,000 `eth_newFilter` | stops at 79 with "limit exceeded" |
| 80 `eth_subscribe` on one WebSocket, 40 MiB WebSocket message, fragments | 80th refused; message refused; fragments cut at about 11 MiB |
| `debug_traceCall` struct tracer, loop at 5,000,000 gas | peak 2.7 GiB, then "response too large". At 50,000,000 gas the process was killed for memory. **Finding fixed in the struct logger step limit change** |
| 6,000 idle connections from one source | the 256-connection cap is full: other clients get no answer until the 30 s header timeout closes them (see below) |
| slow body (header says 1 MB, 1 byte sent) | 408 after 30 s |

## Open observation (not changed)

The connection cap is global (ADR-007 Q12 to Q14). One source that holds 256 idle sockets keeps every other client out for 30 s, and can repeat it. geth has no cap at all, so this is not a regression. A per-source cap is wrong behind a reverse proxy (all clients share one address), so it needs an operator setting, not a default. Recommendation: put the RPC behind a proxy with a per-client connection limit. Owner decision if a built-in per-source limit is wanted.

The 30 s deadline of trace methods (geth: 5 s) was left as it is; with the step bound of the struct logger step limit change the memory is bounded.
