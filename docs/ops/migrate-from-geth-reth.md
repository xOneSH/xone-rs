# Move an Ethereum node from geth or reth to xone

For Ethereum mainnet, Sepolia and Hoodi (`--chain`). For XDC chains see
[migrate-from-geth-xdc](migrate-from-geth-xdc.md). Start commands, the Lighthouse pairing and the
compose profile: [ethereum](ethereum.md).

There are two paths (as in Erigon's guide):

- **Side by side (no downtime).** Keep the old execution client (EL) and its consensus client (CL)
  running. Sync xone in its own datadir on other ports with a second CL, then point the main CL at
  xone. You need disk for both datadirs while both run.
- **Replace (downtime).** Stop the old EL, start xone on the same ports, and leave the CL pointed at
  `:8551`. The CL misses duties until xone has synced. Use this path only when you cannot hold two
  datadirs.

The rest of this page is the side-by-side path.

## 1. Start xone beside the old client

Keep the old EL and CL as they are. Give xone its own datadir, its own ports and its own JWT secret:

```sh
openssl rand -hex 32 | tr -d '\n' > /data/xone-jwt.hex && chmod 600 /data/xone-jwt.hex
xone --chain mainnet --datadir /data/xone-mainnet \
  --port 30304 \
  --http --http.addr 127.0.0.1 --http.port 18545 --http.api eth,net,web3 \
  --authrpc.addr 127.0.0.1 --authrpc.port 18551 --authrpc.vhosts localhost \
  --authrpc.jwtsecret /data/xone-jwt.hex \
  --metrics --metrics.port 16060
```

The Engine API port (`18551` here) serves HTTP and WebSocket, both behind the JWT. Keep it off the
public network.

## 2. Sync xone

xone syncs only while a CL drives it over the Engine API. Run a **second** CL with its own datadir,
ports and checkpoint sync, pointed at `http://127.0.0.1:18551` with `/data/xone-jwt.hex`. Do not
give your validator's beacon node two ELs.

Ways to get the history in faster ([ethereum](ethereum.md#history-archives-era1-erae-1509-2377-2382)):

- `xone import-era <dir|url> --chain mainnet` (era1, pre-merge), or `xone import-erae <dir>` /
  `xone download-erae <url> <dir> --import --chain mainnet` (EraE, pre- and post-merge).
- Snap sync: `--syncmode snap --snap.beacon`. A full Ethereum-scale run is not recorded yet; see
  [ethereum](ethereum.md#how-sync-works-under---chain).

## 3. Compare the heads

When `xone sync-status` shows no gap, compare xone with the old EL:

```sh
ops/xone-compare.py --old http://127.0.0.1:8545 --new http://127.0.0.1:18545
xone wait-ready --rpc http://127.0.0.1:18545 --chain-id 1
```

`xone-compare.py` passes only when both nodes have the same chain id and genesis, the same block
hash at 8 heights, and xone is no more than 50 blocks behind. `wait-ready` checks the chain id and
that xone is not syncing (Sepolia `11155111`, Hoodi `560048`). Run the comparison again after a day.

## 4. Switch the CL endpoint

Copy xone's JWT secret to the main CL, or start xone with the old secret (`--authrpc.jwtsecret`).
Then point the main CL at xone and restart it:

- Lighthouse: `--execution-endpoint http://127.0.0.1:18551 --execution-jwt <secret>`
- Prysm: `--execution-endpoint http://127.0.0.1:18551 --jwt-secret <secret>`
- Teku: `--ee-endpoint http://127.0.0.1:18551 --ee-jwt-secret-file <secret>`
- Nimbus: `--el=http://127.0.0.1:18551 --jwt-secret=<secret>` (`ws://` also works)
- Lodestar: `--execution.urls http://127.0.0.1:18551 --jwt-secret <secret>`

Leave the old EL running, unconnected. After that, stop the second CL. Watch the CL's log for
`synced` / `optimistic` and check that `xone_engine_consensus_client_missing` stays at 0
([monitoring](monitoring.md)).

## 5. Roll back, then clean up

To roll back, point the CL's endpoint and JWT at the old EL and restart the CL. Nothing else
changes, because xone never wrote to the old datadir. The old EL is behind by the time it ran
unconnected; its CL catches it up.

After xone has run well for some days, stop the old EL. Keep its datadir until you need the disk.

## Flag map

| geth | reth | xone |
|---|---|---|
| `--mainnet` / `--sepolia` / `--holesky` | `--chain mainnet` | `--chain mainnet\|sepolia\|hoodi` |
| `--datadir` | `--datadir` | `--datadir` |
| `--port` | `--port` | `--port` (`--discovery.port` apart) |
| `--http --http.addr --http.port --http.api` | `--http --http.addr --http.port --http.api` | the same names |
| `--ws --ws.addr --ws.port --ws.api` | `--ws --ws.addr --ws.port --ws.api` | the same names |
| `--authrpc.addr --authrpc.port --authrpc.jwtsecret` | `--authrpc.addr --authrpc.port --authrpc.jwtsecret` | the same names |
| `--syncmode snap\|full` | (staged) | `--syncmode full` (default) or `snap` with `--snap.beacon` |
| `--history.chain postmerge` | `--prune.*` presets | `--history.pre-merge drop` (or `--history.chain postmerge`) |
| `--gcmode archive` | `--full` unset | `--gcmode archive` |
| `--metrics --metrics.addr --metrics.port` | `--metrics <addr:port>` | `--metrics --metrics.addr --metrics.port` |
| `--verbosity`, `--log.vmodule` | `--log.stdout.filter`, `--log.file.filter` | `--verbosity`, `--log.vmodule`, `--log.file`, `--log.stdout.verbosity` |
| `--bootnodes`, `--maxpeers`, `--nat` | `--bootnodes`, `--max-outbound-peers`, `--nat` | `--bootnodes`, `--maxpeers`, `--nat` |
| `--miner.maxblobs` | `--builder.max-blobs` | `--builder.max-blobs` (`--miner.maxblobs` is accepted too) |

Every xone flag: [flags](../cli/flags.md).
