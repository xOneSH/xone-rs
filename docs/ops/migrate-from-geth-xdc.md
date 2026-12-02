# Move a follower from geth-XDC (or xOneGo) to xone

Build and network: **xone from this repository or a verified release; Apothem (chain 51), net2040 (chain 2040) or a
private chain.** Mainnet (chain 50) is not qualified for xone ([support matrix](support-matrix.md)): do not move a
mainnet follower with this guide. A follower only: no key moves, no `--mine`.

The rule of the whole path: **the old client, its datadir and its RPC stay as they are until the new node has
been compared and has run for a while.** xone never opens an old database: it needs its own empty datadir (the
MDBX store is not the format of geth's `chaindata`), so nothing here converts or reads the old database.

## 1. Install xone beside the old client

Use [ops/install.md](../../ops/install.md) or `ops/xone-install.sh`. Give xone its own datadir, port set and unit name
(`xone@apothem`); the old unit keeps running. Settings map as follows (flag spellings in [flags](../cli/flags.md)):

| Old setting | xone |
|---|---|
| `--datadir` | a new empty path: `--datadir /data/xone/apothem` |
| `--networkid`, `--apothem` | `--network apothem` (or `--override.genesis FILE` for a private chain) |
| `--bootnodes`, `static-nodes.json` | the same enodes: `--bootnodes`, `static-nodes.json` in the new datadir |
| `--http`, `--http.api`, `--ws` | same names; use other ports while both run |
| `--port` | another port while both run |
| `--ethstats` | same flag; use a different node name |
| `--mine`, `--unlock`, keystore | not for a follower: leave them out; do not copy keystore files |

`xone --network apothem --datadir /data/xone/apothem checkconfig` validates the setting and the datadir without
starting anything; it refuses a datadir made for another chain.

## 2. Get the chain into the new datadir

Choose one:

- **Sync from peers** (default): start xone ([first-node](first-node.md) section 4). The old client may be a peer
  (`--bootnodes`, trusted peers), but nothing is read from its disk.
- **Export and import**: stop nothing; `geth export` needs a stopped node, so use a copy only if you must. Then
  `xone import <file>`; `xone import <file> --verify-only` checks the file first and writes nothing.
- **Snapshot**: a verified `.xsnap` and your own pins file ([snapshot](snapshot.md)), then `--minimal`.

## 3. Compare before the cutover

```sh
ops/xone-compare.py --old http://127.0.0.1:8545 --new http://127.0.0.1:18545
```

It uses `eth_chainId`, `eth_blockNumber` and `eth_getBlockByNumber` only, and exits 0 only when: both nodes have the
same chain id and the same genesis hash, the block hash is the same at 8 heights up to the lower head, and the new
node is at most 50 blocks behind. Exit 1 prints the first difference. `xone wait-ready --network apothem --rpc
http://127.0.0.1:18545` also checks the network and that the node is not syncing. Failing fixtures:
`ci/test-xone-compare.sh`. Run the comparison again after a day.

Scripts that call `XDPoS_getBlockInfoByEpochNum` for an epoch before the V2 switch: xone answers as XDPoSChain
v3 (the public Apothem RPC) does, `firstBlock` `epoch*900+1`, `lastBlock` `epoch*900+900`, `hash` the hash of
`firstBlock`, no `round`, `consensusVersion` `v1`. The mainnet public RPC (v2.7.0) answers `-32000 input epoch number
< v2 begin epoch number` instead. A script keyed on that error text must check `consensusVersion`, or compare the
epoch with the V2 switch epoch, instead. geth-XDC 1.17.10-xdc.27 answers a different range (`(epoch-1)*900` to
`epoch*900-1`).

On a snap-synced node `XDPoS_getBlockInfoByEpochNum` knows the V2 epochs from the pivot on (the node writes a
`ConsensusEpoch` row when it imports an epoch-switch block, and pruning keeps these rows). An epoch below the first
known one answers `4444 pruned history unavailable`, not `epoch not found`; retry on a node that followed from the
V2 switch. The node does not backfill the rows below its pivot: the epoch-switch block of an old epoch is not known
without its headers, and snap sync does not fetch them.

## 4. Cut over

Move the application, not the data: change the application's RPC URL to the new node (and your reverse proxy
upstream, if any). The old unit keeps running. Watch `xone sync-status` and your application errors for at least
one epoch.

## 5. Roll back

Change the application's RPC URL back to the old node. Nothing else is needed: no key, keystore or datadir
changed on either side. If you stop the new node, `systemctl disable --now xone@apothem`; its datadir is removed
only by you, later. When the new node has run well, stop the old unit last, and keep its datadir until you have a
reason to free the disk.

Troubleshooting: [troubleshooting](troubleshooting.md).
