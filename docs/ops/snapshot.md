# Snapshots and minimal nodes (operators)

A snapshot lets a new node start from the state of a recent block instead of from genesis, and a
minimal node keeps only the data the consensus rules still read. Rules: `spec/bootstrap/`.

## Make a snapshot

```text
xone snapshot export --datadir D --out snap.xsnap [--at N] [--max-age SECONDS] [--network apothem]
```

The node must be stopped (the command opens the datadir like `xone start` does). `--at` is the block;
the default is the latest committed V2 epoch switch at or below the head (V1 chains: the highest block
with a seal proof). The state of `--at` must still be inside the node's state window (1,024 blocks
below its head). The file is written to `snap.xsnap.part` and renamed when complete, so a file with
its final name is whole. The same state gives the same bytes: you can publish it under its hash.

## Trust: the pins file

A hash of the file proves its bytes, not that it is the XDC chain. The importer therefore needs one
fact from you, in a pins file, one line per pin (`#` starts a comment):

```text
# Apothem, epoch switch from a source you trust (your own node, a release note, an explorer)
85000100 0x<block hash>
```

A pin is the number and hash of the checkpoint of the snapshot or of the epoch-switch header that
lists its validators (`xone snapshot import` prints neither; read them from a node you trust). The
import is refused without `--pins`, and refused if no pin matches.

## Mainnet snap sources

Start with the mainnet command in the measured run below and leave
`--snap.gap-rpc` unset when an xOne peer can serve the gap-block state over snap/1.
The 8 December run, tracked in the private source repository, completed with this setup.

When your peers cannot serve that state, set `--snap.gap-rpc` to an archive JSON-RPC endpoint
that:

- answers `eth_getProof` (every proof is checked against the block header, so the node is not trusted), and
- holds the state of the 0x88 account at least 1000 blocks below its head (an archive node, or a
  node with at least that much state history).

At the start the node asks each URL once for `eth_getProof` of 0x88 at `head - 1000` and writes one
line per URL: `usable`, `no eth_getProof` or `pruned`. It does not ask an unusable URL again. If all
URLs are unusable and no snap/1 peer is configured (`--bootnodes`, `static-nodes.json` or
`trusted-nodes.json`), the start is refused. When testing an archive endpoint, start the node with the
URL and look for `snap: --snap.gap-rpc <host>: usable` in the startup log.

The 8 December run found that the public gateways `xdc.public-rpc.com` and
`rpc.primenumbers.xyz` lacked `eth_getProof`, and `xdc-mainnet.gateway.tatum.io` lacked
the required historical state. Use an endpoint that passes the startup probe.

A snap/1 peer that cannot serve the state at the pivot root stays out of the pivot choice for 30
minutes, also after a new pivot; the log names the peer and the reason. The node waits for another
snap/1 peer and does not fall back to full sync. A timeout or a disconnect during the walk is a plain
peer fault with the short cool-down, not this one.

Exit status 7 means "no usable snap source": the refusal above, where the configured source itself
is unusable and the operator must fix the configuration. The log has one line
`xone: no usable snap source: <reason>`. Exit status 9 means "no usable snap peer yet, retry": the
end of the pivot wait (15 minutes after the first fault) when a peer failed a pivot try in that wait
and no peer gave a usable pivot, whichever fault came last (this includes "no snap/1 peer left" while
the only peer is cooling down, and peers that lack the pivot state). The log has one line
`xone: no usable snap peer yet: <reason>`. A wait in which no snap/1 peer was there to try keeps the
node waiting. Exit status 8 means the pivot's epoch-switch
block is above every pin in the pins file. Refresh the pins file with the epoch-switch block and hash
shown in the error, then start the node again. A pivot peer whose pivot's epoch-switch block is below
the newest pin, with no pin of that number, is behind the pins file: it is excluded as pivot source
for 5 minutes and another peer is asked; when no peer is left, the pivot wait ends with status 9. A
pin of the same number as the pivot's epoch-switch block with another hash exits with status 1,
because another start may pick other peers and pass with the same file. A stop the operator asks for
(SIGTERM, SIGINT) during snap sync exits with status 0 and logs `stopped during snap sync; the
datadir is still empty`. The shipped systemd units suppress automatic restarts on statuses
7 and 8 and restart on 9. For a custom systemd unit, include `RestartPreventExitStatus=7 8` and keep
9 out of it, so a supervisor with `Restart=on-failure` retries a pivot wait that gave up.
Other snap failures exit with status 1.

## Import

```text
xone snapshot import --datadir D2 --in snap.xsnap --pins pins.txt [--max-age-cap SECONDS] [--staging DIR] [--network apothem]
```

`D2` must hold no chain. The manifest is checked first (chain, genesis, root, age, certificates or
seals, pin); a snapshot that fails is refused and nothing is written. `--max-age-cap` (default 7 days)
is your limit on how old a manifest may be, whatever it says about itself.

If the command is interrupted, or the file is cut (an unfinished download), run it again with the
same arguments: whole chunks that were checked are kept in `D2/xone/snapshot.part` and the read
continues after them. `Truncated`/`Incomplete` errors name the byte where the file ends. A snapshot
whose window is shorter than this binary needs is refused (`ShortWindow`).

`--staging DIR` keeps that buffer in `DIR` (file `snapshot-<id>.part`, named for the datadir) instead of `D2/xone/snapshot.part`, so a large download buffer can sit on another filesystem. A run with the same `--staging` resumes from it; the buffer is removed after a successful install.

## Verify without installing

```text
xone snapshot verify --in snap.xsnap --pins pins.txt --network apothem [--staging DIR] [--max-age-cap SECONDS]
```

This runs every check of `import` (manifest, pin, chunk checksums, trailer, proofs, state root) and
installs nothing. It reads and writes no datadir. The chunks it has read go to a temporary file in
`--staging` (default: the system temporary directory); the file is removed on every path. Exit 0
means every check passed.

## Run as a minimal node

```text
xone --datadir D2 --apothem --minimal
```

`--minimal` is required for an imported datadir and refused for any other: a minimal node never
syncs from genesis and never calls an archive; its only block source is its peers, and it verifies
and executes every block. It deletes headers, bodies and receipts below the derived window as the head
moves (the files are rewritten every 256 blocks) and keeps one state checkpoint. A request for data
below the window gets the unsupported-history error (`-32000 unsupported history: ...`), never an
empty answer. If a newer binary needs a longer window than the datadir holds, it refuses to start
(`Shrunk`): import a new snapshot.

A minimal node follows V1 and V2 blocks. On net2040, a V2 chain, the minimal node imported a snapshot at
anchor 776,785 and followed to the tip in 13 s, then sealed 3 of 3 turns on a borrowed seat
([net2040-sync-modes](net2040-sync-modes.md), resyncs of 2026-11-12).

## Measured (not gates)

| what | size | time | where |
| --- | --- | --- | --- |
| snapshot at block 100 of Apothem (real V1 vectors), 20 accounts, 93 slots, 4 codes, 101 headers, 101 bodies | 40,861 bytes, 9 chunks | export 0.13 s, import 0.37 s | release build, `crates/xone-node/tests/minimal.rs` |
| synthetic pivot 85,000,101 (Apothem rules: 4,500 headers, 1,799 bodies, 4 gap pools), 60 accounts, 180 slots | 428,097 bytes, 276 chunks (8 KiB chunks) | export 0.30 s, import 0.87 s | debug build, `crates/xone-sync/tests/snapshot.rs` |
| follow 101..=1800 from one fake peer, minimal node | | 184.6 s (two tests running at once, debug-optimised dependencies; the net service, not the snapshot, sets this) | `tests/minimal.rs` |

Not measured: the Apothem import in 15 minutes and the datadir size after 7 days (the snapshot bootstrap tooling issue targets);
both need a public host and a published snapshot.

## Choosing a snapshot from a catalog

`ops/xone-snapshot-catalog.py list --catalog catalog.json --network apothem` shows each catalog
entry with its block, age, size, digest and source, and marks entries of another network or of an
unsupported format (anything but format 1) as not selectable. A catalog fetched by URL must be
pinned with `--catalog-sha256`; if it cannot be read or does not match, the tool stops without
trying another source. `fetch --id ID --out snap.xsnap` downloads to `snap.xsnap.part`, checks
size and sha256 against the catalog and only then renames the file. It then prints the `verify`
and `import` commands. The pin still comes from a source you trust; nothing is imported
automatically.

## Seeded history chunks (`--seed`)

A node may serve its *closed* XSEG history files with `--history.serve <addr>`
(off by default). The listener is read-only: `/manifest` and
`/chunk/<segment>/<first>.seg`, with HTTP Range, never the active chunk or
MDBX. `--history.serve-pin` (or `<datadir>/history.pin`) is the checkpoint
written into the manifest.

`xone snapshot import --seed URL --seed URL --pins FILE` fetches those
chunks from several seeds. The pins file must hold, besides the checkpoint
pin, one line per chunk: `chunk <segment> <first> <last> <0x keccak256> [bytes]`;
`bytes` also pins the size, and without it the size is capped at the chunk
limit plus one frame.
A manifest is used only when its checkpoint is pinned and every chunk it
lists matches a `chunk` line exactly (segment, range and digest); a chunk
with no line, another range or another digest refuses the manifest. Each
file is then checked against that pinned keccak256 and only then renamed
into `<datadir>/xone/static/`. A datadir that already holds a chain is
refused before anything is fetched, and a chunk file already in the datadir is
never replaced (kept when its digest matches the pin, a refusal when not).
A seed that sends one bad chunk is dropped. A
chunk whose hash does not match is deleted, not installed. Take the `chunk`
lines from a node you trust, not from the seed, for example
`curl -s <trusted node>/manifest | jq -r '.chunks[] | "chunk \(.segment) \(.first) \(.last) \(.keccak) \(.bytes)"'`.
No import-p99 or bandwidth figure is claimed; see `spec/bootstrap/seeding.md`.


## Export a selected state as genesis JSON

`xone snapshot export-genesis --datadir DIR --out genesis.json --chain-id ID --validators 0x..,0x.. [--at BLOCK]`
streams the state at `--at` (default: the head) into a geth-style genesis document and a fork
table (`--forks-out`, or `<out>.forks.json`). The command:

- requires an explicit new `--chain-id` that differs from the source, and a fresh `--validators`
  list (the source masternodes are not copied);
- recomputes the state root, including wide balances, and refuses to write if it does not match
  the selected block;
- copies exact account nonces, balances (wide balances as `0x` hex of the true integer), code,
  and storage slots (plain keys; a missing address or slot preimage is a failure);
- refuses a state larger than `--max-accounts` (default 1,000,000);
- patches the 0x88 masternode contract when that account is already in the state, and always
  writes a new `extraData` signer list.

Start the new network with `--override.genesis genesis.json --chainspec genesis.json.forks.json`.
This is not a snapshot restore of the same chain: it seeds a new private chain from that state.

## Serve a snapshot to other nodes

```text
xone snapshot serve \
  --in snap.xsnap \
  --listen 127.0.0.1:9780 \
  --token-file token \
  --chain-id 51 \
  --anchor 100=0x… \
  --state-root 0x… \
  --pins pins.txt
```

Or start a node with `--snapshot.serve 127.0.0.1:9780` and the matching `--snapshot.serve-*` flags. The server speaks HTTP on a loopback address and expects TLS in front for a public bind. Clients send `Authorization: Bearer <token>`. The token file must be mode 0600 (`chmod 600 token`); a file other users can read is refused.

- `GET /manifest` returns the signed manifest (chain id, anchor, state root, SHA-256 and keccak checksums, pins, HMAC).
- `GET /snapshot` returns the file, with `Range` for resume. Concurrent downloads above `--snapshot.serve-max` (default 2) receive `429`.
- A client that expects a different chain id must refuse the offer (`wrong network`). The token is both the access secret and the HMAC key; a health or unauthenticated response cannot be used as trust.

Import still uses `xone snapshot import --in <file-or-url> --pins …` (and `--checksum` for a URL) after the download is complete. The served checksums are the same checks `snapshot verify` applies to the file digest; pins remain the authority for the chain identity of the snapshot.

## Scheduled snapshots (`--snapshot.interval`)

A running node can write its own snapshots. Use `--snapshot.interval <blocks>` (0 means off), `--snapshot.dir <dir>` (default `<datadir>/xone/snapshots`) and `--snapshot.keep <n>` (default 2).

- Every 30 s the node finds the latest block with a proof: the committed epoch switch on V2, or the highest sealed block on V1. When that block is at least `interval` blocks past the newest snapshot in the directory, the node writes `xone-<chain>-<block>.snap` through a `.part` file and renames it when the file is complete. Next to it, it writes `xone-<chain>-<block>.snap.json` with `block`, `hash`, `stateRoot`, `bytes`, `sha256`, `chainId` and `createdAt`. Then it deletes the oldest snapshots of this chain beyond `keep`. No other file in the directory is touched.
- The export does not hold the chain lock, so block import goes on while it runs:
  - Disk state: the export reads one MDBX read transaction for its whole run. A long export keeps old pages alive, so the database can grow until it ends. An export that runs longer than 30 minutes logs a WARN. The anchor can be below the head (a V2 committed epoch switch always is): its state is the head tables with the changesets of the newer blocks undone, so it must be inside the retained changeset window.
  - Memory state (the XDC default): the anchor's state rows are copied under the lock first. This is a short hold, but it needs memory for one copy of the state. The export then runs on the copy.
- Each file is valid for `(keep + 1) x interval x the block time` (2 s on chains 50 and 51, else 12 s), at least 1 day and at most 7 days. That is the `max_age` the file carries, and `xone snapshot import` and `verify` refuse the file after it (the importer's own `--max-age-cap` default is also 7 days). A file written before this limit existed carries 1 day.
- Only one export runs at a time. A failed export leaves no file, is logged and counted, and runs again at the next check.
- Metrics: `xone_snapshot_last_block`, `xone_snapshot_duration_seconds` and `xone_snapshot_failed_total`.
- Import a scheduled file the usual way: `xone snapshot import --in <file> --pins <file>`. Take the `sha256` value from the `.snap.json` file when you publish the snapshot.

## Background verification (`--snapshot.background-verify`)

Before: a node bootstrapped from a snapshot trusts the anchor. The anchor's state is checked against the pinned hash and its header's state root, but nothing re-executes the history that led to it.

After the pass finishes with `xone_snapshot_verified 1`, the node has re-executed every block from genesis to the anchor on its own and reached the anchor's hash and state root. The node then trusts it the same way as a node that synced from genesis.

- The pass runs on a separate store under `<datadir>/xone/verify`. It uses disk state, so it does not keep a second copy of the state in memory, but on disk it grows to the size of the state at the anchor. It never writes to the live chain.
- Blocks come only from this node's own committed history, read with no chain lock. A snapshot carries only a window of blocks below its anchor. If a block is missing, the pass stops with `xone_snapshot_verified -2`, and the log names the first missing block. Fill the history, for example with `xone download-era --import` on Ethereum networks, then restart.
- On a mismatch (a block does not import, or the replayed head is not the anchor's hash and state root), the node logs an ERROR, `xone_snapshot_verified` becomes -1, and `/readyz` fails with `snapshot_verify_failed`. The node keeps running so you can investigate. It never halts and never changes the chain.
- If the verify store cannot be opened (a local I/O fault), the node logs an ERROR and sets `xone_snapshot_verified -3`. This is not a snapshot failure: `/readyz` is not affected, and the pass does not run until the next restart.
- The pass waits while the node catches up (more than 32 blocks imported in a second). The verify store keeps its progress, so a restart resumes where the pass stopped.
- Metrics: `xone_snapshot_verified` (0 running, 1 verified, -1 mismatch, -2 no history, -3 the verify store could not be opened) and `xone_snapshot_verify_block`.

## Measured: XDC mainnet snap size (8 Dec 2026)

One live run on a shared build host outside the fleet: build `xone/v0.2.15` at the HASCLAIM change, release,
default features, empty datadir, follower only (no `--mine`, no keys). Command, pins file from a
2-of-3 public RPC agreement on every epoch-switch block, refreshed during the run:

```text
xone --network mainnet --syncmode snap --state.disk --gcmode full --history.transactions 4096 \
  --snap.pins <pins file> --port <p2p> --http --http.addr 127.0.0.1 --http.port <rpc>
```

| Figure | Value |
|---|---|
| Accounts | 2,412,601 |
| Storage slots | 71,968,273 |
| Bytecodes | 25,178 |
| Download (state, every range proven) | 293 s |
| Wall time to the installed anchored datadir | 312 s (pivot 110146673) |
| Re-pivots | 2 (3 pivots in all) |
| Restarts of the final run | 0 |
| Bytes over snap/1 | 4296 MB |
| Datadir (`du -sx --block-size=1`) | 15,976,738,816 bytes (about 14.9 GiB) after 9 minutes of following the head |
| Peak RSS (`VmHWM`) | 15,694,384 kB (about 15.0 GiB), reached during the download; about 1.1 GiB once following |

Notes for sizing:

- Plan for about 16 GB of disk and 16 GB of RAM for the download. The memory peak comes from the
  default `--cache 4096`-sized stores plus the in-flight ranges; a host with less RAM was not tried.
- The measured run used a snap/1 peer for gap state. The three public gap RPCs tested in the held
  SRE ticket failed the startup probe because they lacked `eth_getProof` at the required depth.
  The node exited with status 7 and the supervisor recorded zero restarts.
- Faults seen on the way: the only snap/1 peer found first served a head 185,000 blocks old and
  then bodies that did not match their headers; the node exited with status 1 after 9 faults.
  A pins file that stops short of the pivot epoch also ends the run with status 1 (see above).
- The Apothem row is not measured here.

### Second run: v0.2.16 with a busy snap server (8 Dec 2026)

Build `xone/v0.2.16` (main with the busy-server empty-answer retry), default features, empty
datadir, follower only, one snap/1 server that was also serving other peers, pins file from 2-of-3
public RPC agreement, no `--snap.gap-rpc`.
Same host class as above (shared, 20 cores, 62 GB RAM, other work running), so these are one run's
figures, not a benchmark:

```text
xone --network mainnet --syncmode snap --state.disk --gcmode full --history.state 3213 \
  --history.bodies 4500 --history.receipts 4500 --history.transactions 4500 --snap.pins <pins file> ...
```

| Figure | Value |
|---|---|
| State download (node log) | 970 s, every range proven |
| Head reached (lag 2 blocks or less) | 1,017 s |
| Accounts / slots / codes | 2,412,753 / 71,972,534 / 25,179 |
| Empty answers of the busy server, asked again | 512 |
| Pivot moves / heal nodes | 0 / 0 |
| Bytes over snap/1 | 3,405,416,275 |
| Datadir 10 min after the head (`du -sx --block-size=1`) | 15,047,090,176 bytes (about 14.0 GiB) |
| Peak RSS (`VmHWM`) | 15,273,340 kB (about 14.6 GiB); 1.3 to 1.7 GB while following |
| CPU time (user + system) | 514 s |
| Lag over 10 min of following | 0 to 1 block |

On v0.2.15 the same setup stopped after 39,101 accounts: the busy server answered empty, and the
client excluded its only snap/1 peer for 30 minutes. v0.2.16 retries those empty answers instead.
