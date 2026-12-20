# Move a follower from geth-XDC (or xOneGo) to xone

Build and network: **xone from this repository or a verified release; Apothem (chain 51), net2040 (chain 2040) or a
private chain.** Mainnet (chain 50) is not qualified for xone ([support matrix](support-matrix.md)): do not move a
mainnet follower with this guide. A follower only: no key moves, no `--mine`.

The rule of the whole path: **the old client, its datadir and its RPC stay as they are until the new node has
been compared and has run for a while.** xone never opens an old database: it needs its own empty datadir (the
MDBX store is not the format of geth's `chaindata`), so nothing here converts or reads the old database.

## 1. Install xone beside the old client

Use [ops/install.md](../../ops/install.md) or `ops/xone-install.sh`. Give xone its own datadir, port set and unit name
(`xone@apothem`); the old unit keeps running. Settings map as follows (flag spellings in [flags](../cli/flags.md)). Current
geth-XDC uses hyphenated names (`--http-api`, `--ws-port`, `--miner-gaslimit`);
xone keeps the dotted names (`--http.api`, `--ws.port`, `--miner.gaslimit`) as
the primary spelling and accepts the hyphenated, dotted and legacy names below
as aliases. An unknown flag still refuses to start.

| Old setting | xone |
|---|---|
| `--datadir` | a new empty path: `--datadir /data/xone/apothem` |
| `--networkid`, `--apothem` | `--network apothem` (or `--override.genesis FILE` for a private chain) |
| `--bootnodes`, `static-nodes.json` | the same enodes: `--bootnodes`, `static-nodes.json` in the new datadir |
| `--http`, `--http.api` / `--http-api`, `--ws` | accepted under both spellings; use other ports while both run |
| `--port` | another port while both run |
| `--ethstats` | same flag; use a different node name |
| `--mine`, `--unlock`, keystore | not for a follower: leave them out; do not copy keystore files |

### geth-XDC flag names

Names only, from XinFinOrg/XDPoSChain `cmd/utils/flags.go`,
`cmd/utils/flags_legacy.go` and `internal/debug/flags.go` at 03a7b9f (LGPL;
cited, not copied), plus the flags passed by `cicd/local/start.sh` at that
commit and by XinFinOrg/XinFin-Node `mainnet/start-node.sh` and
`testnet/start-apothem.sh`. Legacy compacted names (`--rpcapi`, `--wsport`,
`--rpccorsdomain`, `--targetgaslimit`, `--etherbase` and the others in the
legacy column) are accepted with a warning that names the xone flag.

A geth-XDC flag with no xone equivalent is either accepted and ignored with a
warning (the ignored column) or refused (the second table); the error names the
flag and the reason from that table.
An ignored flag still has its value parsed, so a malformed value fails.

`--miner-gasprice` and `--gasprice` set only the pool's minimum tip,
`--txpool.pricelimit`, as a decimal wei value that fits in a u64. They do not
set a miner gas-price floor: geth-XDC's miner floor has no xone equivalent.
geth unit suffixes (for example `1ether`) and values above u64 are not
accepted.

| geth-XDC | aliases and legacy | xone | ignored |
|---|---|---|---|
| `--authrpc-addr` |  | `--authrpc.addr` |  |
| `--authrpc-jwtsecret` |  | `--authrpc.jwtsecret` |  |
| `--authrpc-port` |  | `--authrpc.port` |  |
| `--authrpc-vhosts` |  | `--authrpc.vhosts` |  |
| `--dev-period` |  | `--dev.period` |  |
| `--discovery-v5` | `--discv5` | `--discovery.v5` |  |
| `--gpo-blocks` | `--gpoblocks` | `--gpo.blocks` |  |
| `--gpo-ignoreprice` |  | `--gpo.ignoreprice` |  |
| `--gpo-maxprice` |  | `--gpo.maxprice` |  |
| `--gpo-percentile` | `--gpopercentile` | `--gpo.percentile` |  |
| `--http` | `--rpc` | `--http` |  |
| `--http-addr` | `--rpcaddr` | `--http.addr` |  |
| `--http-api` | `--rpcapi` | `--http.api` |  |
| `--http-corsdomain` | `--rpccorsdomain` | `--http.corsdomain` |  |
| `--http-port` | `--rpcport` | `--http.port` |  |
| `--http-rpcprefix` |  | `--http.rpcprefix` |  |
| `--http-vhosts` | `--rpcvhosts` | `--http.vhosts` |  |
| `--http-readheadertimeout` |  | `--http.readheadertimeout` |  |
| `--http-readtimeout` | `--rpcreadtimeout` | `--http.readtimeout` |  |
| `--http-writetimeout` | `--rpcwritetimeout` | `--http.writetimeout` |  |
| `--log-file` |  | `--log.file` |  |
| `--log-format` |  | `--log.format` |  |
| `--log-vmodule` |  | `--log.vmodule` |  |
| `--metrics-addr` |  | `--metrics.addr` |  |
| `--metrics-influxdb.bucket` |  | `--metrics.influxdb.bucket` |  |
| `--metrics-influxdb.database` |  | `--metrics.influxdb.database` |  |
| `--metrics-influxdb.endpoint` |  | `--metrics.influxdb.endpoint` |  |
| `--metrics-influxdb.organization` |  | `--metrics.influxdb.organization` |  |
| `--metrics-influxdb.password` |  | `--metrics.influxdb.password` |  |
| `--metrics-influxdb.tags` |  | `--metrics.influxdb.tags` |  |
| `--metrics-influxdb.token` |  | `--metrics.influxdb.token` |  |
| `--metrics-influxdb.username` |  | `--metrics.influxdb.username` |  |
| `--metrics-influxdbv2` |  | `--metrics.influxdbv2` |  |
| `--metrics-port` |  | `--metrics.port` |  |
| `--miner-etherbase` | `--etherbase` | `--miner.etherbase` |  |
| `--miner-gaslimit` | `--targetgaslimit` | `--miner.gaslimit` |  |
| `--miner-gasprice` | `--gasprice` | `--txpool.pricelimit` |  |
| `--pprof-addr` | `--pprofaddr` | `--pprof.addr` |  |
| `--pprof-port` | `--pprofport` | `--pprof.port` |  |
| `--rpc-allow-unprotected-txs` |  | `--rpc.allow-unprotected-txs` |  |
| `--rpc-batch-request-limit` |  | `--rpc.batch-request-limit` |  |
| `--rpc-batch-response-max-size` |  | `--rpc.batch-response-max-size` |  |
| `--rpc-evmtimeout` |  | `--rpc.evmtimeout` |  |
| `--rpc-gascap` |  | `--rpc.gascap` |  |
| `--rpc-logquerylimit` |  | `--rpc.logquerylimit` |  |
| `--rpc-rangelimit` |  | `--rpc.rangelimit` |  |
| `--rpc-txfeecap` |  | `--rpc.txfeecap` |  |
| `--txpool-accountqueue` |  | `--txpool.accountqueue` |  |
| `--txpool-accountslots` |  | `--txpool.accountslots` |  |
| `--txpool-globalqueue` |  | `--txpool.globalqueue` |  |
| `--txpool-globalslots` |  | `--txpool.globalslots` |  |
| `--txpool-journal` |  | `--txpool.journal` |  |
| `--txpool-lifetime` |  | `--txpool.lifetime` |  |
| `--txpool-nolocals` |  | `--txpool.nolocals` |  |
| `--txpool-pricebump` |  | `--txpool.pricebump` |  |
| `--txpool-pricelimit` |  | `--txpool.pricelimit` |  |
| `--txpool-rejournal` |  | `--txpool.rejournal` |  |
| `--ws-addr` | `--wsaddr` | `--ws.addr` |  |
| `--ws-api` | `--wsapi` | `--ws.api` |  |
| `--ws-origins` | `--wsorigins` | `--ws.origins` |  |
| `--ws-port` | `--wsport` | `--ws.port` |  |
| `--ws-rpcprefix` |  | `--ws.rpcprefix` |  |
| `--enable-xdc-prefix` |  | `--rpc.xdc-prefix` |  |
| `--chain-config-mismatch-policy` |  |  | ignored |
| `--debugdatadir` |  |  | ignored |
| `--fastsyncpivotnumber` |  |  | ignored; the pivot is chosen by snap sync |
| `--fastsyncpivothash` |  |  | ignored; the pivot is chosen by snap sync |
| `--fastsyncpivotroot` |  |  | ignored; the pivot is chosen by snap sync |
| `--XDCx-datadir` | `--XDCx.datadir` |  | ignored |
| `--cache-blocklogs` | `--cache.blocklogs` |  | ignored; xone sizes its caches with --cache and its own cache flags |
| `--cache-database` | `--cache.database` |  | ignored; xone sizes its caches with --cache and its own cache flags |
| `--cache-gc` | `--cache.gc` |  | ignored; xone sizes its caches with --cache and its own cache flags |
| `--cache-prefetch` |  |  | ignored; xone sizes its caches with --cache and its own cache flags |
| `--cache-preimages` |  |  | ignored; xone sizes its caches with --cache and its own cache flags |
| `--cache-trie` | `--cache.trie` |  | ignored; xone sizes its caches with --cache and its own cache flags |
| `--fdlimit` |  |  | ignored; the open-file limit is raised to the hard limit at start |
| `--nocompaction` |  |  | ignored |

Flags whose geth-XDC name is already the xone primary (`--datadir`,
`--networkid`, `--syncmode`, `--gcmode`, `--ethstats`, `--nat`, `--bootnodes`,
`--port`, `--http`, `--ws`, `--mine`, `--unlock`, `--password`, `--verbosity`,
`--store-reward`, `--cache` and others) need no alias.

| geth-XDC | aliases and legacy | reason |
|---|---|---|
| `--allow-builtin-config-override` |  | no equivalent |
| `--announce-txs` |  | no equivalent |
| `--bootnodesv4` |  | no equivalent (use --bootnodes) |
| `--bootnodesv5` |  | no equivalent (use --bootnodes) |
| `--crypto-kzg` |  | no equivalent |
| `--delete-all-bad-blocks` |  | no equivalent |
| `--devnet` |  | use --xdcdevnet or --network devnet |
| `--enable-0x-prefix` |  | no equivalent (--rpc.xdc-prefix / --enable-xdc-prefix is the inverse setting) |
| `--exec` |  | JavaScript console, not a node start flag |
| `--http-idletimeout` | `--rpcidletimeout` | no equivalent (--http.readheadertimeout bounds an idle keep-alive connection) |
| `--incompletes` |  | dump tool, not a node start flag |
| `--iterative` |  | dump tool, not a node start flag |
| `--jspath` |  | JavaScript console, not a node start flag |
| `--light-peers` | `--lightpeers` | no equivalent |
| `--light-serv` | `--lightserv` | no equivalent |
| `--lightkdf` |  | no equivalent |
| `--limit` |  | dump tool, not a node start flag |
| `--log-backtrace` |  | no equivalent |
| `--log-compress` |  | no equivalent (--log.file.compress is a different flag) |
| `--log-debug` |  | no equivalent |
| `--log-json` |  | no equivalent (use --log.format json) |
| `--log-maxage` |  | no equivalent |
| `--log-maxbackups` |  | no equivalent (--log.file.max-files is a different flag) |
| `--log-maxsize` |  | no equivalent (--log.file.max-size is a different flag) |
| `--log-rotate` |  | no equivalent |
| `--mainnet` | `--xinfin` | use --xdcmainnet or --network mainnet; not aliased, so --chain mainnet stays Ethereum |
| `--metrics-expensive` |  | no equivalent |
| `--metrics-influxdb` |  | no equivalent (--metrics.influxdb.endpoint and related keys exist) |
| `--metrics-influxdb-interval` |  | no equivalent |
| `--miner-extradata` | `--extradata` | no equivalent (--builder.extradata is a different Engine API setting) |
| `--miner-threads` | `--minerthreads` | no ethash thread flag |
| `--nocode` |  | dump tool, not a node start flag |
| `--nostorage` |  | dump tool, not a node start flag |
| `--nousb` |  | no local USB wallet |
| `--pcscdpath` |  | no local smart-card wallet |
| `--peers-allowlist` |  | no equivalent |
| `--periodicprofile` |  | no equivalent |
| `--pprof-blockprofilerate` | `--blockprofilerate` | no equivalent |
| `--pprof-cpuprofile` | `--cpuprofile` | no equivalent |
| `--pprof-memprofilerate` | `--memprofilerate` | no equivalent |
| `--preload` |  | JavaScript console, not a node start flag |
| `--rpc.enabledeprecatedpersonal` |  | no equivalent |
| `--set-head` |  | no equivalent as a start flag |
| `--show-deprecated-flags` |  | no equivalent |
| `--start` |  | dump tool, not a node start flag |
| `--testnet` | `--apothem` | use --apothem or --network apothem; not aliased |
| `--trace` |  | no equivalent as a start flag |
| `--usb` |  | no local USB wallet |
| `--vmdebug` |  | no equivalent |
| `--vmtrace-config` |  | no equivalent (--vmtrace.jsonconfig is a different flag) |
| `--XDCx-dbName` | `--XDCx.dbName` | no XDCx order-book store |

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
