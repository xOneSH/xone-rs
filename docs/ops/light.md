# Light-follow RPC mode

`--syncmode light` (or `--light`) follows the XDC header and QC chain from an explicit, operator-pinned checkpoint. It does not store the full execution state, it cannot produce blocks, and it is not full validation.

## Start

```
xone --syncmode light \
  --light.checkpoint 0x… \
  --http --http.port 8545
```

`--light.checkpoint` is required and must be a `0x` block hash. A cached light chain under `<datadir>/xone/light/checkpoints.v1.json` is reused only when its first hash is still that pin.

`--light.upstream` is optional. Use `https://…`, or `http://` only on a loopback host. The node may fetch headers or proofs from that URL; every proof is verified against a checked header, so the URL is not trusted.

`--mine` is refused in light mode.

## RPC

With `--http`, the node serves a bounded JSON-RPC view (`eth_blockNumber`, `eth_chainId`, header-only `eth_getBlockBy*`, `web3_clientVersion`). Methods that would produce or submit blocks (`miner_*`, `eth_sendTransaction`, `eth_sendRawTransaction`) are refused. Account, storage, code, and receipt answers are served only after a state or receipt proof verifies against the tip's roots; a missing proof is an error, not an empty account.

## What this is not

Light mode is not an archive, not `--minimal`, and not a claim that the node has fully validated execution. For a full or snap node, use `--syncmode full` or `--syncmode snap`.
