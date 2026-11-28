# Follow a trusted RPC head (`--debug.rpc-consensus-url`)

For tests and debugging only. An Ethereum-rules node can follow the head of another node without a consensus client (#2311). It works like Reth `--debug.rpc-consensus-url`.

```sh
xone --override.genesis genesis.json --authrpc.jwtsecret jwt.hex \
  --debug.rpc-consensus-url http://127.0.0.1:8545
```

## What it does

Every 2 seconds the follower does the following:

1. Reads the upstream `latest` block and this node's head through the node's own authrpc.
2. Walks back until both chains have the same block (at most 64 blocks, so a deeper reorg is reported and not followed).
3. Fetches each missing block with `debug_getRawBlock` from upstream and sends it to the authrpc with `reth_newPayload`. A step sends up to 256 blocks.
4. Sends `reth_forkchoiceUpdated` with the head, plus the upstream `safe` and `finalized` blocks when the node already has them. If it does not, it sends the zero hash.

Every call to the authrpc carries an HS256 JWT made from the authrpc secret. That is the same path a consensus client uses.

## Trust

- The node still executes and checks every block (state root, receipts, gas). A block the node finds INVALID is logged and not made the head, and the follower tries again at the next step.
- The upstream is trusted only to pick the head and the safe and finalized blocks. A wrong upstream can hold the node on a valid but wrong branch. Do not use this flag in production or in place of a consensus client.
- The upstream must serve `eth_getBlockByNumber` and `debug_getRawBlock`, as geth does with `--http.api eth,debug`. Plain `http://` to a host other than loopback is accepted, but a WARN is logged.

## Refusals

- On XDC chains (XDPoS): the start stops.
- With `--mine`: the start stops.

## Local check against a geth dev node

This uses a local devnode on loopback, not a public or fleet node.

```sh
geth --dev dumpgenesis > dev.json            # fund your dev account in alloc if needed
geth init --datadir g dev.json
geth --dev --dev.period 1 --datadir g --http --http.api eth,debug --http.port 18545
python3 conformance/hive/xoners/mapper.py < dev.json > xone.json
xone --datadir x --override.genesis xone.json init xone.json
xone --datadir x --override.genesis xone.json --authrpc.port 28551 \
  --http --http.port 28545 --debug.rpc-consensus-url http://127.0.0.1:18545
```

Then compare `eth_getBlockByNumber` hashes and state roots on both ports.
