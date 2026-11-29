# Changelog

> 2026-11-14: the Rust client is renamed from xOne to xOneRS, matching xOneTS, xOneC and xOnePy. The version stamp now starts with `xOneRS/`. The binary `xone`, the `xone-*` crates and the repository name are unchanged. Entries below keep the name of their time.

## Unreleased

## v0.2.10 - 2026-11-29

State-table schema 6 (packed trie branches, below): a v0.2.6, v0.2.7 or v0.2.8 datadir (schema 5) opens as is and
is upgraded; after that a schema-5 build refuses it.

- **Licence.** xOneRS is AGPL-3.0-or-later, copyright xOneSH, and xOneSH also offers it under a commercial license
  (see `LICENSE` and `LICENSING.md`). `crates/xone-xdcx-precompiles` stays LGPL-3.0-or-later. This is the first
  release whose metadata, image labels and notices all carry these terms; the v0.2.9 binaries were built from a tree
  that still declared GPL-3.0-or-later. This entry lists the changes since v0.2.8.

- **`--syncmode beam` runs full sync, and says so (GAP-1299, #3063).** Beam sync was never wired into the node:
  the value ran a full sync while ethstats showed `beam`. The unused `xone_sync::beam` module and `docs/ops/beam.md`
  are removed. `beam` is still accepted, prints `--syncmode beam is not implemented: syncing in full mode`, and is
  stored and reported as `full`. Help and completions no longer offer it. Use `--syncmode snap` for a fast start.

- **Hoodi Amsterdam is scheduled at 1797361944 (Tue, 15 Dec 2026, 19:12:24 UTC) (#3044).** The built-in
  `--chain hoodi` spec and fork id now activate Amsterdam at that time (EIP-2124 hash `0x3ae0b2e6`, next
  0). There is no Amsterdam blob-schedule entry: BPO2 stays in force, as in Besu #12058 and geth #36247.

- **The client identifies as `xone` (GAP-1289, #3035).** The build stamp, and with it the devp2p Hello client id,
  `web3_clientVersion` and the ethstats `node`/`client`, now starts with `xone/v…` instead of `xOneRS/v…`, so
  client-diversity trackers count the binary, the image and the site under one name. `engine_getClientVersionV1`
  answers `name: "xone"` (`code` stays `XR`). `ci/qualify-artifact.sh` accepts both prefixes until v0.4.0.
- **`xone bench sync` makes and times witnesses with `--witness.keep` / `--witness.precompute` (#2614).** After the
  timed import it makes and keeps the witness of the last 64 blocks and prints the time per witness and of the head's
  `debug_executionWitness` executed, from memory and from the datadir. Figures for Apothem and net2040 vectors are in
  `docs/ops/execution-witness.md`; a disk-state datadir stops with a hint to use `--state.disk=false`.
- **`--witness.keep <n>`: execution witnesses kept in the datadir (#2614).** Each witness made for a new head is also
  written to a new `Witnesses` table of `chain.mdbx` (last `<n>` blocks), so `debug_executionWitness` still answers
  after a restart. The flag makes the witnesses by itself; `--witness.precompute <n>` is unchanged. The table is
  additive (no schema bump; an older datadir gets it empty on first open). New metric `xone_witness_store_hits_total`.
  `xone db stats` shows the table and skips it on a datadir that has none yet. Not measured: head-block latency and
  import overhead.
- **`xone verify stateless --state proofs`: up to 1,024 fetches per block (#2613).** The limit was 64. On Apothem the
  block after an epoch switch needs about 130 lazy account fetches and stopped at `missing_witness`; with the new
  limit a 31-block range across the switch (blocks 85,875,285 to 85,875,315, from an xOneRS node) verified `ok`.
- **`xone verify stateless`: https endpoints and a contract-code cache (#2613).** `xone-rpc-client` now speaks
  `https://` with rustls (ring, webpki roots; the stack the workspace already uses, no OpenSSL), and
  `--tls-ca file.pem` trusts a private CA. With `--state proofs` and `--data-dir`, fetched contract code is kept in
  `<data-dir>/codes` (`--code-cache-mb`, default 256, 0 = off): content-addressed, checked against its hash on every
  read, size-bounded with least-recently-used eviction; the report counts `code_cache_hits`.
- **`xone verify stateless --follow` (#2613).** Keeps verifying as the head moves (`--poll` seconds between looks),
  carrying the seal check, the links and the progress pointer across passes. A block that is not `ok` ends the run
  with exit 1 and the pointer before it. A reorg below the last block checked is found by hash: the run goes back to
  the last block it shares with the endpoint (within 256), prints a `reorg` line, lowers the pointer and verifies the
  blocks again. It does not wait for finality.
- **`xone verify stateless`: V1 recent-signer and turn rules (#2613).** The seal check of a V1 header now also refuses
  the creator of the parent block (with more than one masternode, outside a checkpoint) and a difficulty that does not
  match the turn rule (`len - Hop`), as geth `verifySeal` does, using `xone_consensus::v1::turn`. The M2
  co-signature, time rules and re-election of checkpoints are still not checked.
- **`xone verify stateless --state proofs` (#2613).** Builds the witness from the endpoint's `eth_getProof` and
  `eth_getCode` instead of `debug_executionWitness`, so geth-XDC endpoints can be checked: a `prestateTracer` trace
  names the accounts and slots, batched `eth_getProof` fetches them at the parent block, and every proof is verified
  against the parent state root (`xone_sync::proofs`). Accesses the trace missed are fetched one at a time and counted
  in the report. New verdict `proof_invalid`. Blocks that need XDPoS inputs, or a trie node that only a deletion
  exposes, are `missing_witness` with the reason. `Client::batch` (JSON-RPC batch) and `xone_executor::stateless::Miss`
  (the missing input, read from the error) are new.
- **`xone verify stateless`: `--data-dir`, `--block-list`, `--rps` (#2613).** A progress file `progress.json` (temp
  file and rename) moves only over a contiguous run of `ok` blocks; the next run resumes after it without `--anchor`,
  and checks its hash against the endpoint. `--block-list` verifies listed blocks only and is reported unanchored
  (`"anchored": false`: no link or seal check is possible). `--rps` limits the calls per second of all workers. A
  JSON-RPC `-32005` "limit exceeded" from the endpoint is retried like HTTP 429.
- **`xone verify stateless` checks the seals of the fetched headers (#2613).** On by default (`--no-seal-check` turns
  it off): V1 seals must come from a masternode of the epoch, V2 headers pass the light client's checks (quorum
  certificate, round, gap, epoch switch, leader signature). The epoch's masternodes are read from its opening header,
  found by walking back from `--anchor`, so the anchor hash stays the only trusted value. New verdicts `seal_invalid`
  (a header that links but was not made by the validators) and `seal_unchecked` (a header before it was refused);
  each report line has a `seal` field. A wrong `--anchor` is now exit 2. `Light::in_memory` and `Light::install_at`
  let a verifier start mid-epoch without a datadir.
- **`xone verify stateless` (#2613).** Checks a range of blocks from RPC endpoints without a datadir: it fetches each
  block and its `debug_executionWitness`, executes the block on the witness only, compares the state root, receipts
  root, gas used and bloom with the header, and checks the parent-hash links from a trusted `--anchor`. Parallel
  workers, one JSON line per block (`ok`, `root_mismatch`, `missing_witness`, `fetch_timeout`, `fetch_error`,
  `exec_error`, `chain_break`), exit 1 on a failed block. Witness mode only; see `docs/ops/verify-stateless.md`.
  Fix: on XDC, `debug_executionWitness` and the stateless executor now use the block's seal signer as the EVM
  coinbase, as import does. A witness recorded with the header's `coinbase` field lacked the signer's account and
  fee state, so it could not reproduce an XDC block.

- **Live shadow replay (#2586).** `--shadow-replay <candidate.json>` (with `--shadow-replay.expect <rules.toml>`)
  runs each new block a second time under a candidate fork table on a worker thread and counts the differences:
  `xone_shadow_blocks_total`, `xone_shadow_findings_total{kind}`, `xone_shadow_expected_total`,
  `xone_shadow_gas_only_total`, `xone_shadow_skipped_total`, `xone_shadow_stopped`. Nothing is written; the replay
  stops if the shipped rules do not reproduce a block. See `docs/ops/shadow-replay.md`.

- **Shadow replay expectations (#2586).** `xone db shadow-replay --expect <file.toml>` marks the findings that the
  rules of a fork's expectations file explain, counts them as `expected` and leaves the rest `unexplained`;
  `--fail-on-unexplained` exits 1 on any unexplained finding. Each finding now carries its transaction target and
  rule. See `docs/ops/shadow-replay.md`.

- **Witness cache metrics (#2614).** New series `xone_witness_cache_hits_total`, `xone_witness_cache_misses_total`
  and `xone_witness_record_seconds` for `--witness.precompute`; `docs/ops/execution-witness.md` describes the cache
  and what it does not do yet (memory only, no measurement).

- **Address-appearance index (#2663).** New opt-in `--ots.index` (default off) indexes the senders, targets and log
  emitters of each block so `ots_searchTransactionsBefore/After` read only the blocks that touch an address, paged
  with bounded cursor reads; a background backfill fills it from the blocks the datadir holds. New
  `--ots.index.frames` also traces each block and indexes call-frame `from`/`to` (internal calls), and
  `trace_filter` with an address then re-executes only those blocks. New `xone db ots-index build [--ots.index.frames]
  [--rebuild]` builds or rebuilds the index of a stopped datadir with progress output; a rerun continues where it
  stopped. No measurement on a real chain yet.

- **State-table schema 6: packed trie branches (#2851).** A `TrieNodes` branch whose children are all hashes or
  empty is stored as its 16-bit child mask and the hashes (about 17 bytes less per branch) and read back as its
  RLP. A v0.2.6/v0.2.7 datadir (schema 5) opens as it is and takes marker 6; from then on a schema-5 build refuses
  it (`OpenError::Schema`), so keep the new binary once it has opened a datadir. A fresh Apothem snap datadir
  stores 55.0 M of its 215.3 M TrieNodes rows packed (`xone db trie-stored`), about 0.9 GB fewer value bytes,
  but at the same block its TrieNodes pages and datadir size equal those of a schema-5 build (5.09 M leaf pages,
  32.2 GB): no disk saving is measured yet. State root and `eth_getProof` equal to geth.

- **`xone db trie-stored` (#2851).** Prints how `TrieNodes` is stored: its layout, its rows, the rows stored as
  packed branches and the bytes of the stored values, read-only, as one JSON line.

- **Engine API: missing consensus client (#2640).** Under Ethereum rules the node now warns when no consensus
  client drives it: 30 s after start with no Engine API call, or 120 s without `engine_forkchoiceUpdated`, repeated
  every 5 min, naming refused JWTs when the secret does not match (as geth and reth). `/readyz` adds the reason
  `no_consensus_client`; new series `xone_engine_auth_failures_total` and `xone_engine_consensus_client_missing`;
  new alert `XoneConsensusClientMissing`. XDC chains are unchanged.

## v0.2.8 - 2026-11-27

State-table schema 5, as v0.2.7: a v0.2.6 or v0.2.7 datadir opens as is.

- **Engine API sync.** An empty datadir no longer stalls when new heads arrive during its first backfill: a new head
  that replaced the walk of the previous head left a hole in the cached headers, and the node stopped executing
  (pq-devnet-0: at block 5056) until a restart. The backfill now fetches the missing header and goes on, and logs a
  warning when a job makes no progress for 60 s (#2987, #2989).
- **P2P.** `--bootnodes` takes `enr:` records; `--discovery.v4=false` and any `enr:` bootnode start a discv5-only
  node (#2975, #2980, #2984). `--identity` goes into the client name on the p2p hello, `web3_clientVersion` and
  ethstats, as geth's NodeName (#2986).
- **Conformance.** A run of `tests-glamsterdam-devnet@v8.1.4` (the pq-devnet-0 EL pin) is recorded; its 2 Amsterdam
  differences come from the EIP-8037 `tx.gas` cap that the fixtures predate and cannot reach a devnet block (#2985,
  #2990).
- **Repository.** `SECURITY.md` with the report channel and response times; weekly dependency-update pull requests
  (#2963, #2964, #2991).

## v0.2.7 - 2026-11-26

State-table schema 5, as v0.2.6: a datadir from v0.2.5 or older is refused (fresh snap sync).

- **Snap.** The node waits for a snap/1 server with no time limit instead of exiting after 15 minutes, logs a hint
  every 120 s, and a failed gap walk back retries a fresh pivot (#2902, #2779).
- **RPC.** `admin_nodeInfo` returns the signed ENR as geth does (#2898).
- **Ops.** Hive nightly gate suites (#2900); the operator book builds and publishes without Actions (#2901).

## v0.2.6 - 2026-11-26

**Datadir break: the state-table schema is now 5 (#2889).** A v0.2.6 binary refuses a datadir written by
v0.2.5 or older and exits with a clear error; it does not migrate. Moving a node to v0.2.6 means a fresh
snap sync into an empty datadir. Keep the old binary to roll back.

- **Snap sync.** Gap pools work without an archive RPC: the pivot's 0x88 state is walked back (#2879). A silent
  peer is dropped fast for gap pools (#2872). Split large accounts fetched in parallel at the held-slot bound
  (#2884), bytecodes beside storage ranges (#2885), parallel heal checks (#2886, #2888), key-ordered chunks
  (#2864), wide-account scans in 16 key ranges (#2874), snap/1 serving between xone-rs nodes (#2861), the
  follower keeps the snap peer sessions (#2875), disk account rows keep the storage root (#2860, #2852).
- **State.** Variable-length TrieNodes path keys (#2889): the trie node table of a fresh Apothem datadir went from 27 to 21 GiB.
- **Correctness.** All 189,210 EEST cases and all 155,257 ethereum/tests cases pass with an empty allowlist
  (#2880, #2891, #2894): EIP-7610, the DAO fork, pre-Merge difficulty and ommer rules (#2882).
- **Operations.** A status line while the head does not move (#2876); explicit signer handover wait (#2855).

## v0.2.0 - 2026-11-22

Second release of xOneRS, 1,820 commits after v0.1.0. The workspace version is 0.2.0. The state-table schema
is now 3 (see Details): a version 2 datadir opens and migrates, an older build refuses a version 3
datadir. Back up the binary before a swap.

### Highlights since v0.1.0

- **Restart.** Bodies and receipts get their own held floor on restart (#2294), which fixes the
  "no index row for Receipts" crash loop of a restarted snap node. A disk-state reopen keeps the sign
  transactions above the checkpoint (#2208). A datadir upgrade backfills the masternode set (#2219).
- **Snap sync.** snap/2 access-list catch-up (`--snap.v2`), `--snap.beacon`, a source-peer failure takes a
  fresh pivot, metrics served while the download runs, waves when shards outnumber peers.
- **Amsterdam / EIP-7928.** Payloads carry the block access list and slot number; BAL-driven state prefetch.
- **XDPoS.** Subnet snapshots and `NextEpochPenalties` (#2390); the gap of the next block is signed in a
  timeout at an epoch-switch round (F-2026-19612, #2166); QC signature recovery stops at the first bad batch.
- **RPC.** Large parity batch: XDPoSChain v3 epoch, signing-count, token-stats and owner methods, eth
  parity methods, ots, erigon and parity namespaces; GetReceipts served in linear time.
- **Operations.** `--snapshot.interval`, `--snapshot.background-verify`, `--p2p.maxupload`, Grafana
  dashboard pack, reproducible-build check.

### Details

- **Block access lists are stored (issue #2080).** The raw EIP-7928 list of an executed Amsterdam block is
  written with the block into the new `BlockAccessLists` table (key `block || hash`), so
  `engine_getPayloadBodiesBy*V2` and `debug_getRawBlockAccessList` need no re-execution after the 256-block
  memory cache has moved on or after a restart. The list is dropped with its block on an unwind and with
  the state window on a prune. The state-table schema is now 3: a version 2 datadir opens, gets the empty
  table and the new marker, and keeps every row; an older build refuses a version 3 datadir.

- **Required blocks, `--eth.requiredblocks` (issue #218).** A peer that serves another hash than the
  required one at a required height is disconnected (reason 0x03, 15 s), and a header chain, a
  block or a snap pivot chain through another hash is refused with a typed error. Apothem carries
  the built-in entry 83,665,617 (the first block after the September 2026 reset); an operator
  entry at the same height replaces it. Counter `xone_peers_required_block_refused_total`.

- **`--state.disk`, part 3 of 3 (issue #145).** With `--syncmode snap` the proven ranges are written straight
  into the store's state tables with their cursors (a crash resumes the download), the root is
  streamed from the tables, and the install writes the rest and builds the trie rows: no state in
  memory, no state in the checkpoint.

- **`--state.disk`, part 2 of 3 (issue #145).** The account and storage tries are rows of a new table
  `TrieNodes` (by position), loaded on demand and flushed in the block's transaction with a `trieroot`
  marker; a start rebuilds them from the flat tables when the marker is not the head's root.

- **`--state.disk`, part 1 of 3 (issue #145).** The head state is read from the MDBX tables behind
  bounded caches instead of a copy of every row in memory; checkpoints and the snap install write no
  state rows with the flag. Off by default. `docs/ops/disk-state.md`.

## v0.1.0 - 2026-11-12

First release of xOneRS (the Rust client, called xOne until 2026-11-14) for XDC Network. The workspace version is 0.1.0.

### What is in it

- **Client.** Rust crates for primitives, chainspec, consensus (XDPoS V1 and V2), EVM, state,
  executor, database, networking, snap sync, node, RPC, signer and block builder. One binary, `xone`.
  The version stamp (`xOneRS/v<semver>-<commit8>-<DDMMYYYY>/<os>-<arch>/rustc<version>`) comes from one
  function that `xone --version`, `web3_clientVersion`, the P2P hello and ethstats all use.
- **Sync modes.** Full, snap, fast (an alias of snap, as in geth-XDC), minimal (snapshot import with
  a pinned anchor) and archive. Snap and fast verify the pivot state root and the epoch-switch anchor
  before they execute.
- **Producer.** XDPoS V2 block producer: votes, timeouts, QC and TC, sibling block on a head with no
  QC, signer with a safety record.
- **RPC.** Eth, net, web3 and XDPoS namespaces. Follower nodes answer a typed error below their
  retained window.

### Proof on a live network (net2040, 2026-11-12)

Build `xOne/v0.1.0-85a75a23-12112026`. Details: `docs/ops/net2040-sync-modes.md`, section "Resync
2026-11-12, third run", and issue #47.

- Every node type (snap, fast, minimal, archive, full) synced to the tip and equal to the archive
  node on blocks, receipts, balances, code, storage and masternodes inside its window.
- Each of snap, fast and minimal sealed 3 of 3 eligible turns on a borrowed seat, each block equal on
  the archive node:

  | Node | Seat | Seals |
  | --- | --- | --- |
  | snap | 0xc33a | 780010, 780023, 780036 |
  | fast | 0x00ce | 780063, 780076, 780089 |
  | minimal | 0x00ce | 780114, 780127, 780140 |

- The full node held seat 0xa0ea for the whole day with 0 missed turns.

Three seals per node are a smoke test, not reliability evidence.

### Known gaps

- #118 signer: the ADR-010 quiet window is 0 on every chain except 50 and 51, so the fence is
  inactive on net2040 and private chains.
- #119 net: a snap-synced node reports total difficulty counted from its pivot in Status, so peers
  rank it last.
- #120 conformance: EVM oracle gaps (weak difficulty-56.4M vector, BALANCE mask undetectable, missing
  Amsterdam, TRC21-token, BLS-P256 and EIP-7702 vectors).
- #121 rpc: the typed unsupported-history refusal reports the head as pivot on snap, fast and
  minimal nodes.
- #122 rpc: `eth_subscribe` newHeads and logs return an id but deliver no notification.
- #123 ethstats: a node started with `--minimal` reports syncMode "full".
- #128 producer: no sibling when the head's round is at or above ours; the taken-off block's
  transactions are not re-injected (Gate D case A1).
