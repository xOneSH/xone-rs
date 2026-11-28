# XDPoS V2 consensus events (`xdposEvents`)

`eth_subscribe("xdposEvents", {"kinds": [...]})` streams XDPoS V2 consensus events over WebSocket or IPC (#2593), so tools need not poll the `XDPoS_` methods. `kinds` selects any of `qc`, `commit`, `timeout` and `epoch`; leave it out for all four. An unknown kind or an empty list is `-32602`. The events come from each canonical V2 block, so every node serves them, not only masternodes. Code: `crates/xone-rpc/src/subscriptions.rs` (`Hub::publish_xdpos_block`, `Hub::publish_xdpos_commit`).

| `kind` | Fields | When |
|---|---|---|
| `timeout` | `round`, `highQcRound`, `blockNumber`, `blockHash` | the block's round skips past its QC round + 1, so a timeout certificate opened round `round + 1` |
| `qc` | `round`, `blockHash`, `blockNumber`, `signatures` (count), `gapNumber`, `carriedBy` | the quorum certificate the block carries |
| `epoch` | `epoch`, `round`, `switchBlock`, `blockHash`, `masternodes` | the block is an epoch switch |
| `commit` | `blockNumber`, `blockHash`, `round` | the QC-committed (`finalized`) block moved |

Each event also has `observedAtMs`, the node's wall clock when it published the event. For one block the order is `timeout`, `qc`, `epoch`, then `commit`. Blocks a reorg removes publish nothing. A subscriber whose queue is full is dropped, as for the other subscriptions, and the `eth_subscribe` limits and method ACLs apply. Chains without V2 (Ethereum) publish nothing.

```sh
websocat ws://127.0.0.1:8546 <<< '{"jsonrpc":"2.0","id":1,"method":"eth_subscribe","params":["xdposEvents",{"kinds":["qc","commit"]}]}'
```
