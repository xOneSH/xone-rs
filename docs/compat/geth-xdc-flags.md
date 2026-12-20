# geth-XDC flag names (pinned)

Every flag that geth-XDC defines in `cmd/utils/flags.go` at XinFinOrg/XDPoSChain `03a7b9f`, with
its aliases and value type, and what xone does with it. The source is LGPL: only names, aliases and
types are recorded, no code or help text.

- The first three columns come from `ci/geth-xdc-flags.py <path to cmd/utils/flags.go>`. On a pin
  bump, regenerate them and update the pin above.
- The xone column is written from the code by the `geth_xdc_flag_table_is_current` test
  (`UPDATE_DOCS=1 cargo test -p xone --bin xone geth_xdc_flag_table` rewrites it). The test fails
  when a name or an alias has no mapping: an xone flag, an ignored flag (accepted with a warning) or
  a refused one (an error that names the reason). An alias that maps apart from its name is named
  in the xone column.
- `--peers-denylist` takes enode URLs, 64-byte node keys and the 32-byte `enode.ID` (keccak of the key). `--peers-denylist.persist` writes `admin_banPeer` and `admin_unbanPeer` back to that file (mode 0600). Without it, bans made over RPC are not written back.
- `docs/ops/migrate-from-geth-xdc.md` explains the mapping for operators.

| geth-XDC | aliases | type | xone |
|---|---|---|---|
| `--datadir` |  | Directory | `--datadir` |
| `--keystore` |  | Directory | `--keystore` |
| `--usb` |  | Bool | refused: no local USB wallet |
| `--pcscdpath` |  | String | refused: no local smart-card wallet |
| `--networkid` |  | Uint64 | `--networkid` |
| `--mainnet` | `--xinfin` | Bool | refused: use --xdcmainnet or --network mainnet; not aliased, so --chain mainnet stays Ethereum |
| `--testnet` | `--apothem` | Bool | refused: use --apothem or --network apothem; not aliased; `--apothem` is `--apothem` |
| `--devnet` |  | Bool | refused: use --xdcdevnet or --network devnet |
| `--allow-builtin-config-override` |  | Bool | refused: no equivalent |
| `--chain-config-mismatch-policy` |  | String | ignored |
| `--dev` |  | Bool | `--dev` |
| `--dev-period` | `--dev.period` | Int | `--dev.period` |
| `--identity` |  | String | `--identity` |
| `--iterative` |  | Bool | refused: dump tool, not a node start flag |
| `--nostorage` |  | Bool | refused: dump tool, not a node start flag |
| `--incompletes` |  | Bool | refused: dump tool, not a node start flag |
| `--nocode` |  | Bool | refused: dump tool, not a node start flag |
| `--start` |  | String | refused: dump tool, not a node start flag |
| `--limit` |  | Uint64 | refused: dump tool, not a node start flag |
| `--syncmode` |  | String | `--syncmode` |
| `--fastsyncpivotnumber` |  | Uint64 | ignored; the pivot is chosen by snap sync |
| `--fastsyncpivothash` |  | String | ignored; the pivot is chosen by snap sync |
| `--fastsyncpivotroot` |  | String | ignored; the pivot is chosen by snap sync |
| `--gcmode` |  | String | `--gcmode` |
| `--lightkdf` |  | Bool | refused: no equivalent |
| `--txpool-nolocals` | `--txpool.nolocals` | Bool | `--txpool.nolocals` |
| `--txpool-journal` | `--txpool.journal` | String | `--txpool.journal` |
| `--txpool-rejournal` | `--txpool.rejournal` | Duration | `--txpool.rejournal` |
| `--txpool-pricelimit` | `--txpool.pricelimit` | Uint64 | `--txpool.pricelimit` |
| `--txpool-pricebump` | `--txpool.pricebump` | Uint64 | `--txpool.pricebump` |
| `--txpool-accountslots` | `--txpool.accountslots` | Uint64 | `--txpool.accountslots` |
| `--txpool-globalslots` | `--txpool.globalslots` | Uint64 | `--txpool.globalslots` |
| `--txpool-accountqueue` | `--txpool.accountqueue` | Uint64 | `--txpool.accountqueue` |
| `--txpool-globalqueue` | `--txpool.globalqueue` | Uint64 | `--txpool.globalqueue` |
| `--txpool-lifetime` | `--txpool.lifetime` | Duration | `--txpool.lifetime` |
| `--cache` |  | Int | `--cache` |
| `--cache-database` | `--cache.database` | Int | ignored; xone sizes its caches with --cache and its own cache flags |
| `--cache-trie` | `--cache.trie` | Int | ignored; xone sizes its caches with --cache and its own cache flags |
| `--cache-gc` | `--cache.gc` | Int | ignored; xone sizes its caches with --cache and its own cache flags |
| `--cache-prefetch` |  | Bool | ignored; xone sizes its caches with --cache and its own cache flags |
| `--cache-preimages` |  | Bool | ignored; xone sizes its caches with --cache and its own cache flags |
| `--cache-blocklogs` | `--cache.blocklogs` | Int | ignored; xone sizes its caches with --cache and its own cache flags |
| `--fdlimit` |  | Int | ignored; the open-file limit is raised to the hard limit at start |
| `--crypto-kzg` |  | String | refused: no equivalent |
| `--miner-threads` | `--minerthreads` | Int | refused: no ethash thread flag |
| `--miner-gaslimit` | `--targetgaslimit` | Uint64 | `--miner.gaslimit` |
| `--miner-gasprice` | `--gasprice` | Big | `--txpool.pricelimit` |
| `--miner-etherbase` | `--etherbase` | String | `--miner.etherbase` |
| `--miner-extradata` | `--extradata` | String | refused: no equivalent (--builder.extradata is a different Engine API setting) |
| `--unlock` |  | String | `--unlock` |
| `--password` |  | String | `--password` |
| `--vmdebug` |  | Bool | refused: no equivalent |
| `--vmtrace` |  | String | `--vmtrace` |
| `--vmtrace-config` |  | String | refused: no equivalent (--vmtrace.jsonconfig is a different flag) |
| `--rpc-gascap` |  | Uint64 | `--rpc.gascap` |
| `--rpc-evmtimeout` |  | Duration | `--rpc.evmtimeout` |
| `--rpc-txfeecap` | `--rpc.txfeecap` | Float64 | `--rpc.txfeecap` |
| `--rpc-logquerylimit` |  | Int | `--rpc.logquerylimit` |
| `--rpc-rangelimit` |  | Uint64 | `--rpc.rangelimit` |
| `--authrpc-addr` |  | String | `--authrpc.addr` |
| `--authrpc-port` |  | Int | `--authrpc.port` |
| `--authrpc-vhosts` |  | String | `--authrpc.vhosts` |
| `--authrpc-jwtsecret` |  | String | `--authrpc.jwtsecret` |
| `--ethstats` |  | String | `--ethstats` |
| `--nocompaction` |  | Bool | ignored |
| `--ipcdisable` |  | Bool | `--ipcdisable` |
| `--ipcpath` |  | Directory | `--ipcpath` |
| `--http` | `--rpc` | Bool | `--http` |
| `--http-addr` | `--rpcaddr` | String | `--http.addr` |
| `--http-port` | `--rpcport` | Int | `--http.port` |
| `--http-corsdomain` | `--rpccorsdomain` | String | `--http.corsdomain` |
| `--http-vhosts` | `--rpcvhosts` | String | `--http.vhosts` |
| `--http-api` | `--rpcapi` | String | `--http.api` |
| `--http-rpcprefix` |  | String | `--http.rpcprefix` |
| `--http-readtimeout` | `--rpcreadtimeout` | Duration | `--http.readtimeout` |
| `--http-readheadertimeout` |  | Duration | `--http.readheadertimeout` |
| `--http-writetimeout` | `--rpcwritetimeout` | Duration | `--http.writetimeout` |
| `--http-idletimeout` | `--rpcidletimeout` | Duration | refused: no equivalent (--http.readheadertimeout bounds an idle keep-alive connection) |
| `--ws` |  | Bool | `--ws` |
| `--ws-addr` | `--wsaddr` | String | `--ws.addr` |
| `--ws-port` | `--wsport` | Int | `--ws.port` |
| `--ws-api` | `--wsapi` | String | `--ws.api` |
| `--ws-origins` | `--wsorigins` | String | `--ws.origins` |
| `--ws-rpcprefix` |  | String | `--ws.rpcprefix` |
| `--exec` |  | String | refused: JavaScript console, not a node start flag |
| `--preload` |  | String | refused: JavaScript console, not a node start flag |
| `--rpc-allow-unprotected-txs` |  | Bool | `--rpc.allow-unprotected-txs` |
| `--rpc-batch-request-limit` |  | Int | `--rpc.batch-request-limit` |
| `--rpc-batch-response-max-size` |  | Int | `--rpc.batch-response-max-size` |
| `--maxpeers` |  | Int | `--maxpeers` |
| `--maxpendpeers` |  | Int | `--maxpendpeers` |
| `--port` |  | Int | `--port` |
| `--peers-allowlist` |  | String | refused: no equivalent |
| `--peers-denylist` |  | String | `--peers-denylist` |
| `--bootnodes` |  | String | `--bootnodes` |
| `--nodekey` |  | String | `--nodekey` |
| `--nodekeyhex` |  | String | `--nodekeyhex` |
| `--nat` |  | String | `--nat` |
| `--nodiscover` |  | Bool | `--nodiscover` |
| `--discovery-v5` | `--discv5` | Bool | `--discovery.v5` |
| `--netrestrict` |  | String | `--netrestrict` |
| `--jspath` |  | String | refused: JavaScript console, not a node start flag |
| `--gpo-blocks` | `--gpoblocks` | Int | `--gpo.blocks` |
| `--gpo-percentile` | `--gpopercentile` | Int | `--gpo.percentile` |
| `--gpo-maxprice` | `--gpo.maxprice` | Int64 | `--gpo.maxprice` |
| `--gpo-ignoreprice` | `--gpo.ignoreprice` | Int64 | `--gpo.ignoreprice` |
| `--metrics` |  | Bool | `--metrics` |
| `--metrics-addr` | `--metrics.addr` | String | `--metrics.addr` |
| `--metrics-port` | `--metrics.port` | Int | `--metrics.port` |
| `--metrics-influxdb` |  | Bool | refused: no equivalent (--metrics.influxdb.endpoint and related keys exist) |
| `--metrics-influxdb.endpoint` |  | String | `--metrics.influxdb.endpoint` |
| `--metrics-influxdb.database` |  | String | `--metrics.influxdb.database` |
| `--metrics-influxdb.username` |  | String | `--metrics.influxdb.username` |
| `--metrics-influxdb.password` |  | String | `--metrics.influxdb.password` |
| `--metrics-influxdb.tags` |  | String | `--metrics.influxdb.tags` |
| `--metrics-influxdb-interval` |  | Duration | refused: no equivalent |
| `--metrics-influxdbv2` |  | Bool | `--metrics.influxdbv2` |
| `--metrics-influxdb.token` |  | String | `--metrics.influxdb.token` |
| `--metrics-influxdb.bucket` |  | String | `--metrics.influxdb.bucket` |
| `--metrics-influxdb.organization` |  | String | `--metrics.influxdb.organization` |
| `--delete-all-bad-blocks` |  | Bool | refused: no equivalent |
| `--set-head` |  | String | refused: no equivalent as a start flag |
| `--announce-txs` |  | Bool | refused: no equivalent |
| `--store-reward` |  | Bool | `--store-reward` |
| `--enable-xdc-prefix` |  | Bool | `--rpc.xdc-prefix` |
