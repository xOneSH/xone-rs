# Hoodi follow (Lighthouse + xOneRS)

Live follow of the Hoodi execution chain, driven by Lighthouse over the Engine API. Every number below was read from the process, its logs, or an RPC response during the run. Times are Asia/Calcutta (IST, UTC+5:30).

Note: this run used Lighthouse v8.3.2 (16 Nov), which predates the Glamsterdam fork on Hoodi (2026-12-15). Following Hoodi past the fork needs Lighthouse v8.4.0-rc.1 or later; see [ethereum.md](ethereum.md).

This is not a finished follow: at the last sample the canonical head was still genesis, and Lighthouse still reported `el_offline: true` because the running execution binary predated the eth on authrpc change.

## Setup

- Date: 16 Nov 2026.
- Execution client: `./target/release/xone` at the 16 Nov 2026 Engine API build (Engine API from the Engine API under Ethereum rules change, CL-driven backfill from the CL-driven backfill change).
  Flags: `--chain hoodi --datadir $DATA/hoodi-follow/el --port 30303 --http --http.addr 127.0.0.1 --http.port 8545 --http.api eth,net,web3 --authrpc.addr 127.0.0.1 --authrpc.port 8551 --authrpc.jwtsecret <shared file> --authrpc.vhosts localhost --gcmode full --history.state 4096 --verbosity 3`.
- Consensus client: `sigp/lighthouse:v8.3.2` (image digest `sha256:6b83ea5d5b5b183536d7dd45d1db1b6d4c8aa038eb7bbd0f336a2e175e9fe28a`), host networking, shared 32-byte JWT, `--network hoodi --execution-endpoint http://127.0.0.1:8551 --checkpoint-sync-url https://checkpoint-sync.hoodi.ethpandaops.io --http --http-address 127.0.0.1 --http-port 5052 --disable-upnp`.
- Disk at the start of the follow: 36 GiB free of 128 GiB (72% used).

`xone checkconfig --chain hoodi` (flags before the subcommand) reported chain id `560048` and genesis hash `0xbbe312868b376a3001692a646dd2d7d1e4406380dfd86b98aa8a34d1557c971b`. The running node logged the same genesis hash and `engine-sync: listening for Engine API backfill requests`.

## Timeline

| Event | Time (IST) | Notes |
| --- | --- | --- |
| xOneRS started | 10:51:11 | First log line; HTTP `:8545`, authrpc `:8551`, P2P `:30303`. |
| Two `eth/72` peers | 10:51:12 | Within one second of start. |
| Lighthouse started | 10:51:51 | `Lighthouse/v8.3.2`, network `hoodi`. |
| Checkpoint sync started | 10:51:54 | URL above. |
| Checkpoint loaded | 10:52:06 | `block_slot` / `state_slot` **4382688**, `block_root` `0x2c954ca500e9b6fe222e608930389e976b24aacfad24d2e6260cc70ee7a538fc`. |
| Beacon chain initialized | 10:52:31 | Same head slot 4382688. HTTP API on `127.0.0.1:5052`. |
| First Engine upcheck errors | 10:52:31 | `eth_syncing` method not found on authrpc; later also `InvalidClientVersion`. |
| Backfill requested | shortly after 10:52:16 | `engine-sync: backfill 0x6d4fb4f4c7159eeff0ff081e586948d640393f0512028dca3e63831f25fee49e`. |

## Samples

Canonical `eth_blockNumber` stayed `0x0` at every sample (the backfill stores side payloads and does not move the head until forkchoice adopts them).

| Sample (IST) | Headers cached | `net_peerCount` | xOneRS RSS | EL datadir | CL datadir | Disk free | Lighthouse `/eth/v1/node/syncing` |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| 10:53:36 | 57,792 | 2 | — | 328 KiB | 409 MiB | 36 GiB (73%) | `is_syncing: true`, `el_offline: true`, `head_slot: 4382688`, `sync_distance: 80` |
| 10:57:26 | 142,272 | 2 | 626,708 KiB | 332 KiB | 466 MiB | 34 GiB (74%) | same, `sync_distance: 99` |
| 11:02:11 | 208,896 | 3 | 714,376 KiB | 332 KiB | 516 MiB | 34 GiB (74%) | same, `sync_distance: 122` |
| 11:10:41 | 295,104 | 3 | 762,500 KiB | 332 KiB | 612 MiB | 34 GiB (74%) | same, `sync_distance: 165` |

The header cache lives in memory: the execution datadir stayed at 332 KiB. By 11:10:41 IST the log had 70 `headers cached` lines and 44 `request timed out` lines (peers were set aside for 60 s and later used again).

From the first backfill log (shortly after 10:52:16 IST) to 11:10:41 IST is 18 min 25 s. 295,104 headers in that window is a measured average of about 267 headers/s. The rate was higher in the first minutes and slower later, in line with the peer timeouts.

HTTP-RPC `eth_syncing` at 11:10:41 IST returned `startingBlock`, `currentBlock` and `highestBlock` all `0x0` (the node reports a syncing object because it has peers, but the canonical head is still genesis).

## Gaps seen on this run

Lighthouse logged, repeatedly, on the Engine port (`:8551`):

- `-32601` `the method eth_syncing does not exist/is not available`
- `InvalidClientVersion("Input must be exactly 8 characters long (excluding any '0x' prefix)")`

Those are tracked in the Lighthouse Hoodi offline report and fixed in the eth on authrpc change (the eth-on-authrpc build): authrpc now serves `eth` next to `engine`, and `engine_getClientVersionV1` returns 4-byte hex `code` / `commit`. The Hoodi execution process was **not** restarted onto that binary during the samples above, so that the in-memory header cache would not be dropped. `el_offline: true` in the table is therefore expected for this run.

## What is still outstanding

- The header walk is not finished. Lighthouse checkpointed at slot 4382688; the backfill target is the first `forkchoiceUpdated` head `0x6d4fb4f4…fee49e`. At 267 headers/s the remaining walk would take hours if that rate held; that figure is a projection from the measured average, not a measured finish time.
- After the header chain connects to genesis, the node still has to download bodies and execute the run forward. Snap sync was not used. Those phases have not started in this run, so there is no measured body or execution rate, and no measured disk use for a full Hoodi execution database. 34 GiB were free at the last sample.
- Confirming that Lighthouse sets `el_offline: false` needs a restart onto the eth-on-authrpc build (or later). That restart will drop the in-memory header cache of this run.

A full Ethereum mainnet sync was not attempted.

## Restart on the eth-on-authrpc build (confirmation of the eth on authrpc change)

A short second run on 16 Nov 2026 used a fresh datadir and the eth-on-authrpc build binary, then was stopped. Times are IST.

| Event | Time (IST) | Notes |
| --- | --- | --- |
| xOneRS started | 11:13:20 | Same flags as the first run, empty datadir. |
| Lighthouse started | 11:13:21 | Same image and checkpoint URL. |
| Authrpc calls (JWT) | 11:13:21 | `eth_syncing` returned `{"currentBlock":"0x0","highestBlock":"0x0","startingBlock":"0x0"}` (no `-32601`). `engine_getClientVersionV1` returned `code: 0x584f4e45`, `commit: 0x00000000`, `name: xOneRS`, `version: 0.1.0`. `eth_blockNumber` on `:8551` returned `0x0`. |
| Checkpoint loaded | 11:13:37 | Slot **4382784**, `block_root` `0xd852cc63e66524d4b327f2662e4a3645ad6189b92155916f590e806351aba832`. |
| Beacon initialized | 11:14:03 | Same head slot. |
| `el_offline: false` | 11:14:46 | `is_syncing: true`, `head_slot: 4382784`, `sync_distance: 89`. No `eth_syncing` method-not-found errors in this run. |

Two further Engine-port problems then appeared, and by 11:15:14 IST Lighthouse reported `el_offline: true` again (sampled just before SIGTERM):

- From 11:14:51 IST, several `engine_*` calls returned **HTTP 429**. The public-RPC token bucket (burst 400, 200 units/s; `newPayload` is class C3 at 100 units) is also applied to authrpc. A consensus client can exhaust it during a payload burst.
- At 11:15:03 IST, `InvalidClientVersion("Invalid client code: 0x584f4e45")`. The Engine API `code` field is a two-letter `ClientCode` (for example `GE`, `RH`), not a 4-byte hex string. The 4-byte hex encoding applies only to `commit`. The first run's `InvalidClientVersion` ("exactly 8 characters") was the `commit` value `unknown`, not the two-letter `code`.

Both are fixed after the eth-on-authrpc build (two-letter `code` `XR`, 4-byte hex `commit`; authrpc uses a 1_000_000-unit bucket and a higher C3 concurrency). This second run was not restarted onto that later binary. The processes were stopped and the Hoodi datadirs removed; 35 GiB were free afterwards.
