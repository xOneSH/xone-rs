# `xone sync-status --json`: a stable stage for scripts (#3071)

`xone sync-status --json` prints one JSON object per sample, one line each, from the node's RPC. It
only reads (`eth_blockNumber`, `eth_getBlockByNumber`, `eth_syncing`, `net_peerCount`) and sends nothing
anywhere else. The installer and other tools can read it instead of the text line.

```sh
xone sync-status --json --rpc http://127.0.0.1:8545 --count 2 --interval 10
```

```json
{"behind":150,"head":50,"head_age_s":100,"head_time":900,"peers":3,"stage":"syncing","target":200}
```

| Field | Meaning |
|---|---|
| `stage` | One of the values below |
| `head` | Latest block number |
| `head_time` | Timestamp of the head block (Unix seconds) |
| `head_age_s` | Wall clock minus `head_time` |
| `target` | `eth_syncing` highest block while syncing, else `null` |
| `behind` | `target` minus `head` while syncing, else `null` |
| `peers` | `net_peerCount`, or `null` when the node does not answer it |

| `stage` | When |
|---|---|
| `empty` | No block above genesis yet |
| `syncing` | `eth_syncing` reports a target |
| `caught-up` | Not syncing, and the head is not older than `--max-age` (default 60 s) |
| `stale-head` | Not syncing, and the head is older than `--max-age` |
| `no-progress` | The head did not move since the last sample (needs `--count 2` or more) and the node is not caught up |
| `unreachable` | The RPC did not answer; the object also has `error` |

The output has no address, peer id, path or key. Early in a snap sync the RPC may not be open yet; that
period reads as `unreachable`, and there is no finer stage for it. The `xone wait-ready` contract
(exit 0 only when synced, exit 1 on timeout, 2 on the wrong network, 3 on a bad argument) is unchanged;
a syncing node is not ready. The node sends no heartbeat; a tool that wants one runs this command and
posts the object itself.
