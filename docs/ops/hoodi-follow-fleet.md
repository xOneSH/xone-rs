# Hoodi follow on the fleet (Lighthouse + xOneRS)

Continuation of [hoodi-follow.md](hoodi-follow.md) on a fleet host with enough disk. Every number was read from the process, its logs, an RPC response or `df`/`du` on the host. Times are UTC.

## Host choice

| Host | data disk free | Load | Verdict |
| --- | ---: | --- | --- |
| Host A (192.0.2.13) | 465 GiB (74%) | ~103 on 20 cores | Chosen. The load is a database container (CPU only: `/proc/pressure/io` 0, CPU `some` 76%), 30 GiB RAM available. |
| Host B | 63 GiB (93%) | 0.6 | Too little disk. |
| Hosts C, D | 13 GiB, 25 GiB | — | No. |
| Hosts E, F | — | — | Seat and build hosts; avoided. |

Ethereum mainnet: not attempted. It needs at least 1.2 TB for the execution state plus 150 GB for the consensus client; no fleet host has 1.35 TB free.

## Setup (host A)

- Consensus: Lighthouse `v8.3.3-57c2abc`, release tarball sha256 `951eec412c675e71193541270d15e470f4bd55e6b5d0e8f9f23a4d264b906d6b` (verified), transient unit `hoodi-lighthouse`: `bn --network hoodi --datadir $DATA/hoodi/cl --checkpoint-sync-url https://checkpoint-sync.hoodi.ethpandaops.io --execution-endpoint http://127.0.0.1:8561 --execution-jwt <0600 file> --http --http-address 127.0.0.1 --http-port 5052 --port 9000 --disable-upnp`. Since 13:45Z: `MemoryMax=8G`, `MemorySwapMax=0`, `oom_score_adj` 1000.
- Execution: xOneRS, transient unit `hoodi-xone`, `--chain hoodi --datadir $DATA/hoodi/el --port 30303 --http.port 8546 --authrpc.port 8561 --authrpc.jwtsecret <same file> --gcmode full --state.disk` (port 8551 is taken on host A).
- Sampler: `$DATA/hoodi/sample.sh` (one table row).

## Timeline

| Time (UTC) | Event |
| --- | --- |
| 10:11 | Lighthouse started, checkpoint sync from ethpandaops. |
| 10:29 | xOneRS the EIP-7840 blob schedule branch build started, `--syncmode full`. Lighthouse `el_offline: false` within a minute. |
| 10:30–11:50 | Full mode: Hoodi is ~4.03M blocks at 16–58 Mgas each, so a full sync is days. The engine-sync header walk restarted on every new forkchoice head and never passed ~55,000 headers. Peers were dropped for Osaka version-1 blob sidecars. |
| ≈11:50 | Switched to `--syncmode snap --snap.beacon http://127.0.0.1:5052`, empty datadir. Pivot 4,027,175. |
| ≈11:50–12:20 | Accounts downloaded (≈44.7M held). During snap the EL serves no authrpc, so Lighthouse went `el_offline: true`, stopped importing, and its finalized block stayed at 4,027,175: 64 pivot moves to the same root, then exit (fix: SYNCING authrpc during snap). |
| ≈12:25 | Restarted with `--snap.beacon https://checkpoint-sync.hoodi.ethpandaops.io` (same provider Lighthouse trusts). Pivot 4,027,235. Download resumed from the stored cursors, then phase `reconcile`. |
| 12:30 | **Incident**: the EL reached 27.7 GB RSS in `reconcile` and caused a global OOM (see below). EL stopped. |

## Incident: global OOM on host A, 12:30Z

- Killed: an xOne development-build process (27.7 GB anon RSS) and the nethermind processes of two net2040 hot standbys (`oom_score_adj` 800). systemd restarted both at 12:30:41Z (`NRestarts=1`). The active signer was not touched.
- Root cause: after a pivot move, `xone-snap` `Syncer::reconcile` → `heal_loop` → `walk_state` builds the whole account trie in memory. On Hoodi (more than 44.7M accounts) that does not fit. Every Hoodi snap needs pivot moves: the finalized pivot is ~70 blocks behind the head and snap/1 peers serve the last 128 blocks.
- Containment: every Hoodi process on a seat host runs with `MemoryMax` (EL 16G, Lighthouse 8G), `MemorySwapMax=0`, `OOMScoreAdjust=1000`. The EL stays stopped until the reconcile/heal is disk-backed and bounded (PR linked from the net2040 all-client tracker).

## Samples

| Time (UTC) | CL head slot, sync distance, el_offline, optimistic | EL head | EL `eth_syncing` | Peers | EL RSS | EL datadir | CL datadir | Disk free |
| --- | --- | ---: | --- | ---: | ---: | ---: | ---: | --- |
| 10:20 | 4384128, 125, true, false | — | — | — | — | 4 KiB | 480 MiB | 465 GiB (74%) |
| 10:30 | 4384223, 79, false, true | 0 | genesis | 2 | 0.2 GiB | 65 MiB | 621 MiB | 464 GiB (74%) |
| 11:37 | 4384636, 0, false, true | 0 | genesis | 7 | 0.4 GiB | 65 MiB | 2.9 GiB | 462 GiB (75%) |
| 12:38 | 4384823, 121, true, true | — (snap) | — | 2 snap/1 | — | 9.3 GiB | 4.3 GiB | 451 GiB (75%) |

## PRs from this follow

| PR | What |
| --- | --- |
| EIP-7840 blob schedule (merged) | Blob fee fraction and blob cap from the EIP-7840 schedule (BPO forks); workspace gate repair. |
| Ethereum snap sync | Snap sync under Ethereum rules, pivot from the consensus client's finalized block (`--snap.beacon`). |
| Blob sidecar cell proofs | Osaka version-1 blob sidecars verified by their cell proofs (peers no longer dropped). |
| Engine-sync header walk | Engine-sync keeps its header walk across forkchoice heads. |
