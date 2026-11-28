# Read-only RPC worker and pinned state service (#540)

The node remains the only chain writer (ADR-005). Signer isolation
(ADR-010) is unchanged: this service never signs and never publishes a
head.

## Node

`--rpc.state-service <host:port|unix-path>` starts an authenticated
read-only state service in the node process. `--rpc.state-token` is the
shared token. When the token flag is empty, one is written to
`<datadir>/rpc-state.token` with mode 0600.

A reorg or set-head advances the view generation and drops pins. A
worker that presents a view ID from a previous generation is refused.

## Worker

```
xone rpcdaemon --rpc.state-url <addr-or-path> --rpc.state-token <token> --http.port 8545
```

This process serves `eth_blockNumber`, `eth_getBalance`, `eth_getCode`
and `eth_getStorageAt`. It does not follow the chain or write the
datadir. Stopping it leaves the node running.

Remote access without a token is refused. A history miss is returned as
`missing-history`, not as a default account or slot.

No performance measurement is claimed here.
