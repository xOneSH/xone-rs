# Validator role and RPC node on a local devnet

A run of `--rpc.validator` validators next to a dedicated RPC node, over P2P on localhost. It backs the submission policy of `docs/cli/flags.md` (`--rpc.validator`) and the gateway defaults of `docs/ops/rpc-txforward.md`. All numbers are labelled **shared build host, local devnet**: a debug build (`cargo build -p xone`), 20 cores shared with other work, loopback only. They show relative behaviour, not capacity. No fleet host, Apothem, mainnet or ethstats was used.

## Setup

- Build: main of 7 Dec 2026 (`xone/v0.2.13`).
- `xone network init --masternodes 3 --period 2 --chain-id 5594 --v2 --upgrades mainnet`. Three masternodes, each with `--mine --rpc.validator --http=false`. They serve IPC only (the listener set that the role allows) and metrics.
- One RPC node: `--http --http.api eth,net,web3,txpool`, no `--mine`, the default local pool, no `--rpc.txforward`. The RPC node dialled validator 1; validators 2 and 3 were told to dial it with `admin_addPeer` over IPC. All three validators therefore had 3 peers, which the signer fence needs (ADR-010, `FENCE_MIN_PEERS`). With fewer peers a validator never signs: validators 2 and 3 sat at "fence clock counting" with 2 peers until the RPC node joined them.
- The first block came about 7 minutes after the start (the fence window; the first start had too few peers on two validators). After that: one block every 2 s.
- Sender: the funded dev account of the generated genesis; fresh accounts for the retry and load cases. Transactions were signed with `cast mktx` and sent as raw transactions.

## Cases

| Case | What was done | Result |
|---|---|---|
| Denial on the validator | `eth_sendRawTransaction`, `eth_sendTransaction`, `personal_sendTransaction`, `eth_sendRawTransactionSync` over the IPC of each of the 3 validators | all 12 calls: `-32601 method ... is not available on a validator node`. `debug_traceBlockByNumber` over IPC: `-32601 ... does not exist/is not available`. No HTTP or WS port was open on a validator. |
| Inclusion | one valid raw transaction to the RPC node | accepted in 4 ms; on a validator pool at the first poll (under 50 ms, over P2P); receipt 0.5 s later; all 3 validators and the RPC node hold the same receipt |
| Duplicate | the same raw transaction 50 more times while it was pending | all 50 refused `already known`; one inclusion; after inclusion a resend gives `nonce too low` |
| Retry after rejection | a fresh unfunded account sends a transaction | `insufficient funds for gas * price + value`; after the account was funded, the same raw bytes were accepted and included |
| Nonce replacement | same nonce: A (1 gwei), B (1 gwei, other value), C (1.2 gwei) | A accepted; B refused `replacement transaction underpriced`; C accepted (price bump 10 %) and mined; A never mined; the validators hold C |

## Load measurement

Method: 40 to 60 fresh accounts, 16 transactions each (one per nonce, in order), 40 concurrent HTTP clients, sent to the RPC node. Block gap is the header time difference.

| Run | RPC node limits | Sent | Accepted | Time to send | Blocks to include | Block gap (max) | CPU cores, each validator / RPC node |
|---|---|---|---|---|---|---|---|
| idle, 60 s | default | 0 | | | 30 | 2 s | 0.02 / 0.02 |
| A: 20 x 10, 8 clients | default | 200 | 86 (114 refused 429) | 0.2 s | 1 | 2 s | 0.11 to 0.17 / 0.20 |
| B: 40 x 16, 40 clients | default | 640 | 93 (546 refused 429) | 0.4 s | 1 | 2 s | 0.20 to 0.25 / 0.48 |
| C: 40 x 16, honour `Retry-After` | default | 640 | 640 | 14.6 s (44 tx/s) | 9 | 2 s | 0.15 to 0.16 / 0.21 |
| D: 40 x 16, no waiting | bucket x 50 (`--rpc.bucket.*` 20000 and 200000) | 640 | 626 (14 refused 429) | 0.3 s | 3 | 2 s | 0.34 to 0.38 / 0.44 |
| E: 60 x 16, honour `Retry-After` | bucket x 50 | 960 | 960 | 1.7 s (551 tx/s) | 4 | 2 s | 0.54 to 0.56 / 0.65 |

What this shows:

- **Block production did not change.** The gap stayed 2 s in every run, with up to 240 transactions in a block. Validator CPU stayed under 0.6 core in a debug build.
- **The default per-client bucket (burst 400, 200 units/s) admits about 90 sends in a burst and then about 44 transactions/s** from one address. The refusal is HTTP 429 with `Retry-After: 1` and `{"code":-32005,"message":"limit exceeded"}`. A client that waits loses nothing (run C: 640 of 640 included, none lost, no nonce gap). A client that does not wait leaves nonce gaps (`nonce too high`): the bucket is a retry signal, not a queue.
- The 14 refusals in run D at a raised bucket are not bucket refusals (`xone_rpc_bucket_refused_total` stayed 0 on the restarted node). The cause was not isolated; the 40 clients against the default concurrency of 32 for the send class is the likely one.
- Existing settings were enough: `--rpc.bucket.*`, `--rpc.batch-request-limit`, the request size and the txpool account slots (16) bounded the burst. No new limiter is needed. Duplicates cost one `already known` answer each; the pool already holds one admission per hash.

## Default limits

Keep the shipped defaults for an RPC node: bucket burst 400 and 200 units/s per client, batch 100, body 5 MiB. This run gives no reason to raise them. A gateway behind one trusted proxy (all clients seen as one IP) needs `--rpc.bucket.scope` and the bucket values raised together; run E shows a 50-fold bucket costs a validator under 0.6 core at 550 transactions/s on this host. Measure again on release hardware before a mainnet rollout; these figures are from a debug build.

The forwarding gateway (`--rpc.txforward`, bounded duplicate cache) was not part of this run: the RPC node used its own pool and P2P, the path of the issue's flow diagram.

## Operator configuration

Validator (IPC and metrics only; startup refuses `--http`, `--ws`, `--graphql`, `--rpc.txforward`, `--dev`):

```
xone --config validator.toml --mine --rpc.validator --http=false \
  --keystore KEYSTORE --password PWFILE --metrics
```

RPC node (no key, default pool, default limits):

```
xone --config rpc.toml --http --http.api eth,net,web3,txpool
```

Connect them over P2P (`static-nodes.json` or `admin_addPeer`). A validator needs at least 3 peers to sign.

## Rollback

`--rpc.validator` only removes methods. To roll back, restart the validator without `--rpc.validator` (or `rpc_validator = false`): P2P, pool, block building and signing are unchanged by the flag, and the datadir is unchanged. Move users back to the old endpoint first.

## Teardown

On 7 Dec 2026, final state: all 4 nodes at block 139 with the same hash, 0 restarts, no error lines (the only warnings were refused dials at start). The 4 processes were stopped by exact pid and the datadir (`/mnt/data/scratch-4194`, about 1 GB with the binary copy) and the cargo target were deleted.
