# Transaction forwarding (`--rpc.txforward`)

`--rpc.txforward <url>` sends each raw transaction from `eth_sendRawTransaction` to a trusted upstream JSON-RPC endpoint (https, or http on a loopback host) (#2306). This works like op-geth `--rollup.sequencerhttp`. The client gets the upstream answer: its hash or its error.

## Local pool (`--rpc.txforward.local`)

- `true` (the default): the local pool admits the transaction first, then the node forwards it. The node keeps the transaction and gossips it to its peers too.
- `false`, forward-only (#2333): the node runs every pool admission check on the transaction, such as decoding, signature, nonce, balance, fee floor, denylist and account allowlist. Then it forwards the transaction and keeps nothing. The local pool stays empty, and the node does not gossip the transaction.
- In both modes, a transaction that the checks refuse is never forwarded. The error goes back to the client.
- Forward-only refuses `eth_sendRawTransactionSync`, because the receipt wait needs the transaction in the local pool.
- `--rpc.txforward.local=false` without `--rpc.txforward` stops the start with an error.

Checks that depend on what the pool would evict to make room (a full pool, a replacement fee bump) do not run in forward-only mode. The upstream applies them.

Metric: `xone_rpc_tx_forward_total{result="ok|rejected|failed"}`.
