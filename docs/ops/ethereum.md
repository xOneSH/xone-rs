# Running xone on an Ethereum network

**Status: experimental.** Under `--chain mainnet|sepolia|hoodi`, xone is an execution client
driven by a consensus client over the Engine API. No Ethereum network has been followed to the
head from genesis by a released build yet: the Ethereum follow issue
tracks that, and [hoodi-follow.md](hoodi-follow.md) records the live runs so far. Use it to test
and to report bugs. Do not use it for validators or anything that needs a correct head.

The [support matrix](support-matrix.md) lists follow, sync, validate-attest and validate-propose for `hoodi`,
`sepolia` and `mainnet`. Every one of those cells is `not-qualified`: no run on record reached the head
(the Hoodi run in [hoodi-follow.md](hoodi-follow.md) ended at genesis) and no validator client has been run against xone.

XDC networks (`--apothem`, `--xdcmainnet`, `--network`) are not affected by anything on this page:
the Ethereum rules are on only when `--chain` names an Ethereum network.

## Networks

| `--chain` | Chain id | Genesis hash | Forks after the Merge |
| --- | --- | --- | --- |
| `mainnet` | 1 | `0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3` | by timestamp (Shanghai, Cancun, Prague, ...) |
| `sepolia` | 11155111 | `0x25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9` | by timestamp |
| `hoodi` | 560048 | `0xbbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b` | by timestamp, from genesis (Amsterdam at 1797361944) |

Check what a binary will run before you start it:

```sh
xone --chain hoodi checkconfig
```

It prints the chain id and genesis hash. The node logs the same genesis hash at start.

## What you need

- A consensus client. The compose profile uses Lighthouse; any client that speaks the Engine
  API should work, but only Lighthouse has been tried.
- A JWT secret shared by both clients: 32 random bytes, hex encoded, in one file
  (execution-apis `authentication.md`). Create it once:

  ```sh
  openssl rand -hex 32 | tr -d '\n' > jwt.hex && chmod 0400 jwt.hex
  ```

  Mode 0600 or 0400 is best. When the two clients run as different users and the file must be
  group- or world-readable (for example 0644 or 0666 on a shared volume), xone still loads it and
  prints one warning that names the file and its mode. A file that is not a 32-byte hex secret
  stops the start. `--rpc.jwtsecret` (HTTP and WebSocket RPC) keeps the stricter rule: there a file
  that others can read or write is refused.

- A checkpoint sync URL you trust for the network, for the consensus client
  (list: <https://eth-clients.github.io/checkpoint-sync-endpoints/>). Without it the consensus
  client syncs from its own genesis, which takes days.

## Start by hand

```sh
xone --chain hoodi --datadir /data/xone-hoodi \
  --port 30303 \
  --http --http.addr 127.0.0.1 --http.port 8545 --http.api eth,net,web3 \
  --authrpc.addr 127.0.0.1 --authrpc.port 8551 --authrpc.vhosts localhost \
  --authrpc.jwtsecret /data/jwt.hex

lighthouse bn --network hoodi --datadir /data/lighthouse-hoodi \
  --checkpoint-sync-url https://checkpoint-sync.hoodi.ethpandaops.io \
  --execution-endpoint http://127.0.0.1:8551 --execution-jwt /data/jwt.hex \
  --http --http-address 127.0.0.1 --http-port 5052
```

Keep `8551` off the public network: it is the consensus client's port, guarded only by the JWT.

The port serves HTTP and WebSocket together, both behind the JWT (as geth and reth do), so a
consensus client given `ws://127.0.0.1:8551` (Nimbus, Lodestar) connects too; a WS upgrade
without a valid `Authorization: Bearer` token is refused.

Moving from a running geth or reth with its consensus client: [migrate-from-geth-reth](migrate-from-geth-reth.md).

## Start with Docker Compose

`ops/compose/ethereum.yml` runs xone, Lighthouse and a one-shot service that writes the JWT
secret into a volume both read.

```sh
cp ops/compose/ethereum.env.sample ops/compose/.env   # set XONE_IMAGE, CHAIN, CHECKPOINT_URL
docker compose -f ops/compose/ethereum.yml --env-file ops/compose/.env up -d
docker compose -f ops/compose/ethereum.yml logs -f xone
```

`XONE_IMAGE` is an image built from a release (`make docker`, see [release.md](release.md)).
Pin both images by digest before you depend on them. `down` keeps the chain data and the secret;
`down -v` deletes them.

### Lighthouse version by network

Hoodi needs Lighthouse v8.4.0-rc.1 or later. Glamsterdam (Gloas on the consensus layer) activates on
Hoodi at 2026-12-15 19:12:24 UTC (epoch 143616, slot 4595712), and a beacon node without it stops
following Hoodi there. The profile therefore pins `sigp/lighthouse:v8.4.0-rc.1` by digest. Why this tag:

- The Ethereum Foundation Hoodi announcement of 2026-12-01 lists Lighthouse v8.4.0-rc.1 and says to use
  only a release whose notes explicitly confirm support for the scheduled activation on Hoodi
  (<https://blog.ethereum.org/2026/12/01/glamsterdam-hoodi-reschedule>, read 2026-12-10).
- The v8.4.0-rc.1 notes say it is a required upgrade for all Hoodi users. The v8.3.3 notes do not mention
  Hoodi Glamsterdam support, so it is not used for Hoodi (GitHub releases of sigp/lighthouse, read 2026-12-10).
- v8.4.0-rc.1 is a pre-release for testnets, and its notes say not to run it with mainnet validators.

| Network | Lighthouse | Why |
| --- | --- | --- |
| `hoodi` | `v8.4.0-rc.1` | Required for the fork on 2026-12-15 (above). |
| `sepolia` | `v8.4.0-rc.1` (the profile default); `v8.3.0` or later also covers it | Gloas activated on Sepolia on 2026-10-06 13:53:36 UTC (epoch 353024); the v8.3.0 release notes list that fork, and v8.4.0-rc.1 includes v8.3.x. |
| `mainnet` | `v8.3.3` (stable) | Gloas is not scheduled on mainnet; the v8.4.0-rc.1 notes say mainnet users do not need it. Set `LIGHTHOUSE_IMAGE` to the v8.3.3 line in `ops/compose/ethereum.env.sample`. |

Image digests (the index digest of the multi-arch tag), read from the Docker Hub registry API with
an anonymous token and checked with `docker buildx imagetools inspect`, on 2026-12-10:

| Tag | Digest |
| --- | --- |
| `sigp/lighthouse:v8.4.0-rc.1` | `sha256:7d5d6fe886e708bc8692d91c47c49a6b1901988e1c706d43ba6b54a5b77789c4` |
| `sigp/lighthouse:v8.3.3` | `sha256:53f9063d98c3d3a2d290207873f019ea2298cfc02f8cd58d87c33b04aab856d1` |

Nothing was pulled or started to read them. Re-check the notes of any newer stable release before moving
a Hoodi node to it. The installer's own Lighthouse pin is outside this tree and is not covered here.

The image's health check calls `xone wait-ready`, which reports a syncing node as unhealthy.
That is expected for the whole initial sync.

## How sync works under `--chain`

1. The consensus client finishes checkpoint sync and sends `engine_forkchoiceUpdated` with the
   head it follows.
2. xone does not have that block, answers `SYNCING`, and walks headers backwards from it over
   eth/68+ peers until it reaches a block it has (genesis on a new datadir). The walked headers go
   to a journal in the datadir, so a restart resumes the walk instead of starting again
   (journal: the engine backfill journal change, not yet merged).
3. It then downloads bodies and executes every block from that point up, oldest first.
4. Once it has the head, `engine_newPayload` and `engine_forkchoiceUpdated` move it block by
   block, and the consensus client marks the execution layer as synced.

Full sync from genesis is the default. Snap sync (`--syncmode snap --snap.beacon`) is implemented, but a full Ethereum-scale
run is not recorded yet. Pruning presets are tracked in
the Ethereum pruning presets issue.

## Engine API additions

The auth port also serves:

- geth's `engine_newPayloadWithWitnessV1`..`V6`: a VALID answer carries the block's stateless witness in `witness`, the RLP of geth's `ExtWitness`. The witness is built from the payload on its parent state, so it is there before a forkchoice update makes the block canonical.
- geth's `engine_executeStatelessPayloadV1`..`V5`: it takes the `newPayloadV*` parameters followed by such a witness, runs the block on the witness alone, and answers geth's `{status, stateRoot, receiptsRoot, validationError}`. Every trie node is checked against its hash. A node the block needs but the witness lacks makes the answer INVALID; it is never read as empty. Gas used, the bloom and the requests hash are checked; the roots are returned for the caller to compare, as geth does. Nothing is written to the node's stores.
- geth's `engine_forkchoiceUpdatedWithWitnessV1`..`V4`: these behave like `engine_forkchoiceUpdatedV*`, and when they start a payload build, `engine_getPayloadV2`+ for that id adds a `witness` field with the same encoding. `getPayloadV1` returns the bare payload. Building the witness needs state for the parent, so a node that holds only imported history answers `no state`.
- `engine_hasBlobs`.
- `engine_exchangeTransitionConfigurationV1`, with geth's TTD and terminal-block checks.
- Reth's `reth_newPayload(blockRlp | {block, bal}, waitForPersistence?, waitForCaches?)`, which adds `latency_us` and the wait fields; there are no separate persistence or cache waits, so those report 0.
- Reth's `reth_forkchoiceUpdated(state)`.

These methods are not served on the plain HTTP port. `engine_signalSuperchainV1` is refused, because this is not an OP Stack node.

## Blobs in locally built blocks

`--builder.max-blobs <n>` (also spelled `--miner.maxblobs`, or `builder_max_blobs` under
`[mining]` in the config file) caps the blobs in each Engine API payload this node builds. It is
useful when upload bandwidth is short.

- Unset: the active fork's maximum from the blob schedule, BPO forks included. This is the default.
- Above the active fork's maximum: clamped to it, with one log line for each maximum it meets.
- `0`: payloads carry no blobs.

A blob transaction that would go over the cap is left out of that payload only. It stays in the
pool, and other transactions still fill the block. Payloads received from a consensus client or a
relay are not checked against the cap. On an XDC network there is no Engine API payload building, so
the option has no effect there.

The same setting in other execution clients, by the option names Eth Docker passes for its
`MAX_BLOBS` setting (https://github.com/ethstaker/eth-docker, read 9 Dec 2026; their behaviour is
not verified by us):

| Client | Option |
|---|---|
| geth | `--miner.maxblobs N` |
| reth | `--builder.max-blobs N` |
| Erigon | `--builder.maxblobs N` |
| Besu | `--max-blobs-per-block N` |
| Nethermind | `--Blocks.BlockProductionBlobLimit N` |
| xOneRS | `--builder.max-blobs N` (or `--miner.maxblobs N`) |

## History archives (era1, EraE)

- `xone import-era <dir|url> --chain <net>` verifies each era1 file (chain links, total
  difficulty, accumulator root against the name, and on mainnet against the built-in table of the
  1,896 full epochs), then executes every block.
- `xone export-era` writes the same files back, byte for byte.
- On a running node with `admin` in the HTTP API list, Nethermind's `admin_exportHistory(dir, start,
  end)` and `admin_importHistory(dir, start, end, accumulatorFile?)` do the same as a background task.
  They answer `Started export task` / `Started import task`, and the result line goes to the
  node log (`export history: …`, `import history: …`). Only one task of each kind runs at a time.
  `end` 0 means the head (export) or no bound (import). Relative paths are under `<datadir>/xone`.
  An import is refused while the node has peers, as `admin_importChain` is. `accumulatorFile` is a
  trusted root list, one per line, as `--accumulators`.
- EraE (`.ere`, legacy `.erae`, the `noproofs` profile) covers pre- and post-merge
  history. `xone export-erae --from --to <dir>` writes one file per 8192 blocks and a
  `checksums_sha256.txt` next to them. `xone import-erae <dir> [--from] [--to] [--checksums]`
  verifies each file (layout, parent links, total difficulty and the era1 accumulator of pre-merge
  blocks when present, and sha256 when a checksum list is present) and imports blocks above the
  head. `xone download-erae <url> <dir>` fetches missing epoch files from an https mirror
  (or http on a loopback host), checks each file against `--checksums` or the mirror's
  `checksums_sha256.txt`, and resumes an interrupted transfer. `xone import-erae --remote-url`
  does the same fetch before the import; `--import` on `download-erae` imports after it. A file
  with no checksum, or a wrong checksum, is refused. Proof-profile files stay refused; beacon-root
  verification is not in this slice. On a running node, `admin_exportEraHistory(dir, start, end)`
  and `admin_importEraHistory(dir, start, end, checksums?)` do the same as a background task, share
  the era1 export/import task flags, use the same "Started export task" / "Started import task"
  answers, and refuse an import while the node has peers. Relative paths are under `<datadir>/xone`.
  `end` 0 is the head (export) or no bound (import).
- Consensus-layer `.era` files (`<network>-<era>-<root>.era`, as beacon-node mirrors serve them) carry post-merge history. `xone import-era-cl <dir> [--from] [--to]` rebuilds the
  execution block of each signed beacon block (Bellatrix through Fulu, detected from the SSZ
  layout), requires its hash to equal the payload's `block_hash` and to link to its parent, and
  imports blocks above the head through the node's block validation and durable commit. Beacon
  signatures and states are not checked; pre-merge slots have no payload and are skipped. Checked
  against Hoodi mirror files (era 1 imported from genesis to block 7249; Electra and Fulu eras
  decoded).
- `xone init-state <dump.jsonl> --block <rlp> [--receipts <rlp>]` installs a state dump at its block
  into an empty datadir.
- `--history.pre-merge drop` keeps headers and drops bodies and receipts below the merge block. The
  node advertises the first block it serves, and the history backfill never asks peers for blocks
  below the merge block.

Measured on the box (release `main` of 2026-11-18, 2026-11-18):

| Run | Blocks | Time | Datadir |
| --- | ---: | --- | --- |
| Sepolia `import-era`, 183 files (761 MB) | 1,490,944 | 4,411.5 s (338 blocks/s); head hash equals the public Sepolia block | 1.8 GB |
| Mainnet era1 00000-00004, keep | 40,959 | 66.3 s (618 blocks/s) | MDBX 20 MiB used, plus headers 21 MiB, bodies 2.8 MiB, receipts 0.9 MiB |
| The same with `--history.pre-merge drop` | 40,959 | 137.8 s (beside the Sepolia run) | MDBX 14 MiB used, plus headers 21 MiB; bodies and receipts gone |

The Sepolia run shared the box with a Hoodi snap download, so its time is an upper bound.

## Optional trace store

`--trace.store` (off by default) writes Parity `trace_*` flat call traces to
`<datadir>/xone/tracestore` when a block becomes canonical. Later `trace_block`,
`trace_transaction`, `trace_get` and `trace_filter` read the store first and fall
back to live re-execution when a row is missing. `--trace.store.blocks` (default
10000, `0` keeps all) drops older rows after each write. `--trace.store.types`
defaults to `trace,rewards`; this node does not emit reward traces today, so
`rewards` is accepted and ignored. With the flag off, no side database is opened
and RPC results are unchanged, including on XDC networks. A store error is logged
and never fails block import.

## Sizing

Measured so far (Hoodi, box with 128 GiB disk, release build):

| Stage | xone RSS | xone datadir | Lighthouse datadir |
| --- | --- | --- | --- |
| Header walk to genesis, about 4.03M headers | 0.3 to 0.9 GiB | about 2.5 GiB | about 2 GiB |

Execution of the whole chain has not been measured yet. Plan for at least what geth or reth need
for the same network in full (non-archive) mode, and watch the disk: see
[disk-state.md](disk-state.md).

## Health

| Check | Healthy |
| --- | --- |
| `curl -s localhost:5052/eth/v1/node/syncing` | `el_offline: false`. `is_optimistic: true` until xone reaches the head. |
| `eth_blockNumber` on `:8545` | grows; equal to the consensus head's execution block once synced. |
| `eth_syncing` | an object while catching up, `false` at the head. |
| `net_peerCount` | above zero. Few peers slow the header walk and body download. |
| xone log | `engine-sync:` lines show the walk, then `executed N of this job`; no repeated `execute ... failed`. |
| Lighthouse log | no `ERRO`; `Execution engine online`. |

Report a stuck head with the xone log around the first `engine-sync` error and the output of the
first two rows above.

## Not covered yet

- Validators and block building (`engine_getPayload`) on public Ethereum networks (matrix cells `validate-attest` and `validate-propose`, all `not-qualified`).
- Hive, Kurtosis and long-run qualification.
- Multi-arch images.

## Durability of local transactions

Local transactions are journaled to `<datadir>/txpool-locals.bin` (`--txpool.journal`). A process crash loses nothing. A power loss can lose the local transactions you submitted since the last head, because the journal is synced once per new head. Submit them again after a restart.

## Relay block validation

With `flashbots` in `--http.api` (it is never on by default), an Ethereum-rules node serves Reth's
`flashbots_validateBuilderSubmissionV3`..`V6` (V6 is the Gloas, EIP-7732, submission). Nethermind serves V3 too. A relay sends a builder's
signed bid submission in beacon-API JSON. The answer is `null` when the block is valid and pays the
proposer. Otherwise it is Reth's error: -32602 for an invalid block, -32603 for a parent that is
missing or more than 3 blocks below the head. The checks run in Reth's order:

1. The bid against the payload: block hash, parent hash, gas limit, gas used (V5 checks these first).
2. The blobs bundle: KZG proofs, one per blob in V3/V4 and one per cell in V5, and its versioned
   hashes against the block's blob transactions (V6 as V5).
3. The block hash of the payload. V4 to V6 include the `execution_requests` (EIP-7685) in the
   header's requests hash; V6 also takes the EIP-8282 `builder_deposits` and `builder_exits`
   lists and the Gloas payload fields `block_access_list` (its keccak is the header commitment)
   and `slot_number`, and execution compares the block access list hash. These Gloas names are
   read at ethereum/consensus-specs `4285d8aeeb2da9b19fa0eb2c80240671601be2ba`,
   `specs/gloas/beacon-chain.md` lines 1002-1032 (`ExecutionPayload`), 466-475
   (`BlockAccessList`), 1034-1048 (`ExecutionRequests`), 752-768 (builder request containers) and
   2159-2178 (`get_execution_requests_list`).
   The commit and the names are pinned in `conformance/epbs-pin.toml` (ledger row in
   `conformance/UPSTREAM.md`); `cargo test -p xone-rpc epbs_names_match_the_conformance_pin` fails when
   `flashbots.rs` and the pin differ. builder-specs v0.6.1 has no Gloas types.
4. Parent and validation window. The gas limit must equal the parent's moved toward
   `registered_gas_limit` by less than 1/1024.
5. Header and body rules, then execution on the parent's state. Nothing is stored. The state root,
   receipts and requests are compared with the header. From Osaka this includes the RLP size cap.
6. Proposer payment: the fee recipient's balance grows by `value` (withdrawals to it do not count),
   or else the last transaction is a successful plain transfer of exactly `value` to it with a zero
   effective tip.

`--builder.disallow <file>` (a JSON array of addresses, read once at start) refuses a block whose fee
recipient, transaction sender or transaction recipient is listed, or an account in the post-state changes: `block accesses blacklisted address: <address>`.
Differences from Reth: the list does not reload, and accounts only read, and EIP-7702 authorities, are not checked. V1 and V2 answer `unimplemented`, as in Reth. V6 is served (the Gloas payload fields and the
EIP-8282 builder deposit and exit requests, above). On an XDC network the methods are absent, as the
Engine API is.

### ePBS scope (EIP-7732)

The execution client's part of ePBS here is relay validation and the consensus-side data it carries.
No Engine API method changes: `engine_newPayload*`, `engine_getPayload*` and `engine_forkchoiceUpdated*`
are as before, and executor and EVM code are not part of this work.

What the execution client checks, through `flashbots_validateBuilderSubmissionV6`:

- the Gloas `ExecutionPayload` fields `block_access_list` (its keccak is the header's block access list
  hash, compared with the one execution produces) and `slot_number`;
- the EIP-8282 `builder_deposits` (type 0x03) and `builder_exits` (type 0x04) in `execution_requests`,
  encoded by type into the header's requests hash;
- the parent and the validation window. A payload that was withheld, or revealed after its slot,
  reaches the execution client only as a submission on a parent it does not have or that is more than
  3 blocks below its head, and is refused with -32603;
- the proposer payment of the bid, as in V5.

Consensus-only (names as in ethereum/consensus-specs `4285d8aeeb2da9b19fa0eb2c80240671601be2ba`,
`specs/gloas/beacon-chain.md`), not checked by the execution client: the signed bid
(`ExecutionPayloadBid`, `process_execution_payload_bid`), the payload envelope and its reveal deadline
(`ExecutionPayloadEnvelope`), payload timeliness attestations (`PayloadAttestation`,
`process_payload_attestation`), builder pending payments (`BuilderPendingPayment`,
`process_builder_pending_payments`), and the processing of builder deposits and exits in the beacon
state. A Glamsterdam devnet run with a Gloas consensus client and a builder is still to be recorded.

Test coverage: `crates/xone-rpc/tests/flashbots_v6.rs` runs V6 over a stand-in backend. Its withheld or
late payload test and its access list mismatch test check that the RPC passes the backend's errors and
codes through unchanged (-32603 for the parent and window, -32602 for the access list hash). They do not
exercise the node's own parent, window or access list checks (`validate_block` in
`crates/xone-node/src/services/rpc.rs`), and no test in the repository exercises those checks yet.

## Compared with the other clients

| | geth | Erigon | Reth | Nethermind | Besu | xOneRS |
|---|---|---|---|---|---|---|
| full sync from genesis | `--syncmode full` | staged | staged | `FastSync=false` | `--sync-mode FULL` | `--syncmode full` |
| state download | `snap` | segment download | `reth download` | fast + snap | `SNAP`, `CHECKPOINT` | `--syncmode snap` with `--snap.beacon`; `xone snapshot` download. Besu's `CHECKPOINT` is snap from a pinned block (`--synctarget`) |
| archive | `--gcmode archive` | `--prune.mode archive` | default | archive config | Bonsai archive | `--gcmode archive` / `--prune archive` |
| pruned profiles | state window | `full`, `minimal` | `--full`, `--minimal` | pruning modes | Bonsai trie-log limit | `--prune full\|minimal`, `--history.*` |
| pre-merge history | `--history.chain postmerge` | pre-merge drop | pre-merge drop | ancient barriers | — | `--history.pre-merge drop` (or geth's `--history.chain postmerge`); era1 import and export |
| state layout flag | `--state.scheme hash\|path` | — | — | — | `--data-storage-format` | hash-keyed; `--state.scheme hash` accepted, `path` refused |
| metrics | `/debug/metrics/prometheus` | `/debug/metrics/prometheus` | `/metrics` | push gateway, `/metrics` | `/metrics`, push gateway | `/metrics`, `/debug/metrics/prometheus`, push gateway, InfluxDB; `--metrics.compat geth,besu` for their series names |

Storage formats such as Bonsai, Forest and geth's path scheme are internal layouts, not node types, so
xOneRS does not offer them. Erigon's built-in consensus client (Caplin) is out of scope: an Ethereum node
pairs with an external consensus client over the Engine API.
