# pq-devnet-2: readiness gates for the three networks

Source: <https://notes.ethereum.org/@ethpandaops/pq-devnet-2> (target genesis 8 Dec 2026, three
networks a few hours apart; unchanged since 4 Dec 2026 at the last read). This page records what
was checked, with the time and the SHAs. It makes no claim that xOneRS is on, running on or joined to any of
the networks: the spec lists geth as the only execution client, and ethPandaOps has not scheduled xOneRS.

One manifest, `conformance/pq-devnet-2/networks.toml`, describes the three networks. The same
scripts run for each entry:

| Script | Job |
|---|---|
| `el-diff.sh <base> <head>` | blob-SHA diff of `el-facing-paths.txt` (the Lighthouse paths that touch the Engine API, payload types and block production) between two Lighthouse commits |
| `head-watch.sh` | reads branch heads, image digests and published network configs, compares with the manifest, re-runs the diff on any move, writes `records/watch-*.md` |
| `engine-methods.sh <ref>` | static Engine API check against the xOneRS method table |
| `pair.sh <network>` | renders the ethereum-package args for an entry and, on a host that meets the floor, runs the local pairing and writes `records/pair-*.md` |

## Gates

Pins refreshed 7 Dec 2026, 05:40 IST (record `watch-20261207T001019Z.md`, registry digests as read that
time). Gates G2 to G4 were proven on 5 Dec 2026, 20:25 to 20:50 IST and later, at the earlier heads shown
in the "proven at" row. A gate is marked pass only with a dated record.

| Gate | pq-devnet-2 | pq-devnet-2-waggle | pq-devnet-2-waggle-announce-pull |
|---|---|---|---|
| Current pin (manifest, 7 Dec) | `e70361ce` | `1fe885c8` | `5dfc32f9` |
| Image digest at the current pin (registry, 7 Dec) | `sha256:ee8a16257fff` | `sha256:4cc5e2e399a3` | `sha256:04fb7f6ddb4e` |
| Head the gates below were proven at (5 Dec) | `59aa51ac` | `8be84227` | `27f04e5b` |
| G1 config published | no. The configs directory held devnet-0 and devnet-1 only (read 5 Dec and again 7 Dec). Draft network PRs were open on 5 Dec. | no | no |
| G2 image current | digest read 7 Dec (record `watch-20261207T001019Z.md`); the record does not show the head-specific tag, so G2 is not marked pass at the 7 Dec pin. Pass at the 5 Dec head: `sha256:a66ef51e9c07` at `59aa51ac`. | digest read 7 Dec; head-specific tag not recorded, so not marked pass at the 7 Dec pin. Pass at the 5 Dec head: `sha256:d52193df2dc3`, tag `pq-devnet-2-waggle-8be8422`. | digest read 7 Dec; head-specific tag not recorded, so not marked pass at the 7 Dec pin. Pass at the 5 Dec head: `sha256:949f826df1b1`, tag `pq-devnet-2-waggle-announce-pull-27f04e5`. |
| EL-facing diff | baseline | 7 Dec: 0 of 104 paths differ, `59aa51ac` to `1fe885c8` (record `watch-20261207T001019Z.md`). 5 Dec: 0 of 104 at `8be84227`. | 7 Dec: 0 of 104 paths differ, `59aa51ac` to `5dfc32f9` (same record). 5 Dec: 0 of 104 against the waggle head; the only changed file was `beacon_node/beacon_chain/src/pq.rs` (two timing constants, 2 lines). |
| G3 local pairing | pass at 5 Dec head `59aa51ac`; re-pair at current head `e70361ce` pending (host). Record `pair-pq-devnet-2-20261205T162223Z.md` | pass at 5 Dec head `8be84227`; re-pair at current head `1fe885c8` pending (host). Record `pair-pq-devnet-2-waggle-20261205T170900Z.md` | pass at 5 Dec head `27f04e5b`; re-pair at current head `5dfc32f9` pending (host). Record `pair-pq-devnet-2-waggle-announce-pull-20261205T175225Z.md` |
| G4 Engine API, static | pass at 5 Dec head (`engine-methods.sh`, 2026-12-05); not re-run at the current pin | same | same |
| G4 Engine API, live call set | pass at 5 Dec head; re-pair at current head pending (host). `exchangeCapabilities`, `getClientVersionV1`, `forkchoiceUpdatedV4`, `newPayloadV5`, `getPayloadV6`; all `ok`, no error outcome | pass at 5 Dec head; re-pair at current head pending (host). Same five methods, all `ok` | pass at 5 Dec head; re-pair at current head pending (host). Same five methods, all `ok` |
| G5 proposals observed | not scheduled (decision of 7 Dec: no request sent) | not scheduled (same decision) | not scheduled (same decision) |

Findings, in the past tense:

- The Lighthouse heads and the image digests on 5 Dec 2026, 20:25 IST matched the manifest. By 7 Dec 2026, 05:40 IST all three heads and digests had moved; the manifest now holds the new ones. The
  earlier gossipsub image `pq-devnet-2-4c2f216` had the same EL-facing paths as the current head (0 of 104 differ).
- The 104 paths are chosen by rule, not copied from an earlier list: the execution-layer crate,
  the proof engine, the execution payload types, payload envelope and bid verification, block
  production, blob fetching, per-block processing and the stores of payloads. Files that only mention
  the execution layer in passing (the chain object, the builder, gossip handlers, configuration) are left out,
  because the waggle plumbing changes them and a change there does not alter an Engine call.
- On the Gloas and Pq forks Lighthouse calls `engine_newPayloadV5`, `engine_getPayloadV6` and
  `engine_forkchoiceUpdatedV4`. Attributes V5 need an inclusion list and are produced only for Heze. xOneRS served and
  advertised all of them on a chain that does not schedule Bogota. The three Bogota-only methods
  (`engine_forkchoiceUpdatedV5`, `engine_getInclusionListV1`, `engine_newPayloadV6`) stay hidden there and
  no Pq call needs them.
- Not published at the 7 Dec read: network config, genesis, chain id, bootnodes, genesis time, Engine API version, EL fork base.
  The spec named the Kurtosis network id only. The network files came out on 8 Dec 2026; the EL fork base is
  recorded in the section "EL fork base" below. The spec still names no Engine API version. No preset was written, and no value from a draft pull request was pinned.

## EL fork base

Read of `ethpandaops/pq-devnets` at commit `9b016f62` (8 Dec 2026, 17:40 IST), files
`network-configs/devnet-2/metadata/genesis.json` and `config.yaml`, read again 10 Dec 2026. This
records the published devnet-2 config. It does not say xOneRS is on the network.

EL fork times, `genesis.json` (chain id 708091750, header `timestamp` 1796725800, which is 8 Dec 2026,
16:00 IST):

| Field | Value |
|---|---|
| `shanghaiTime`, `cancunTime`, `pragueTime`, `osakaTime` | 0 |
| `bpo1Time`, `bpo2Time` | 0 |
| `amsterdamTime` | 0 |
| Block-number forks (Homestead to London), `mergeNetsplitBlock` | 0 |
| Other time forks (Bogota or later) | none in the file |

CL fork epochs, `config.yaml`:

| Field | Value |
|---|---|
| `ALTAIR` to `ELECTRA_FORK_EPOCH` | 0 |
| `FULU_FORK_EPOCH` | 0 |
| `GLOAS_FORK_EPOCH` | 0 |
| `PQ_FORK_EPOCH` | 0 |
| `HEZE_FORK_EPOCH` | 18446744073709551615 (off) |
| `EIP8483_FORK_EPOCH` | 18446744073709551615 (off) |

The EL fork base is therefore Amsterdam from genesis, paired with Gloas and PQ at epoch 0 on the CL.
The spec names only `tests@v21.0.3` as the EL target, no EL fork and no Engine API version; the
fork base above comes from the config files, not from the spec. The same files at later commits were not
read. A new commit under `network-configs/devnet-2/` needs a new read.

### Map to the `tests@v21.0.3` fixtures

| Genesis field | Fixture fork | Last record |
|---|---|---|
| `shanghaiTime` to `osakaTime` | Shanghai, Cancun, Prague, Osaka | Block-execution check (`xone evm blocktest --state.eth`) on all fixture fork directories: 104,901 of 104,901 cases pass. Per-fork counts in the record: Cancun 12,875, Prague 16,540, Osaka 17,463. Shanghai: no record of a per-fork count. |
| `bpo1Time`, `bpo2Time` | the BPO transition directories of the same release | Inside the 104,901 total. Per-fork count: no record. |
| `amsterdamTime` | Amsterdam (`tests/amsterdam/`) | See below. |

Last recorded results for Amsterdam. The three Hive rows come from the record
`conformance/hive/results/eest-v21.0.3/README.md`; the last two rows come from the tracking issue comments of
5 Dec 2026. Hive run (5 Dec 2026; Hive `9a8517a3`, `tag=v21.0.3`, client
built from the main branch of 5 Dec 2026 plus the fixes made in that run):

| Run | Scope | Passed of total | Failed |
|---|---|---|---|
| `eels/consume-enginex` | subset: EIP-7708, EIP-7778, EIP-7843 | 228 of 228 | 0 (226 of 228 before the fixes) |
| `eels/consume-wirex` | same subset | 446 of 446 | 0 |
| `eels/consume-rlp` | same subset | 225 of 225 | 0 |
| `xone evm blocktest --state.eth` | Amsterdam directory, 26,417 cases, inside the 104,901 total | total 104,901 of 104,901 | 0 (the record gives no separate Amsterdam pass line) |
| `consume-engine` | Osaka and Amsterdam | 7,647 of 7,647 (as recorded in the tracking issue; a second run did not complete) | no record |

The record states that these subsets are not baselines and are not called green. The full Amsterdam
fixture set under `consume-enginex`, `consume-wirex` and `consume-rlp`: no record. The record gives the full
suites as 83,694 cases (`consume-enginex`, `consume-wirex`) and 104,901 cases (`consume-rlp`), all forks. A
full `consume-wirex` run was stopped after 943 cases and has no count. The subset passes do not show that the
rest of the Amsterdam set passes. No suite was run for this page.

### Engine method versions

The Lighthouse call set on the Gloas and PQ forks is `engine_newPayloadV5`, `engine_getPayloadV6` and
`engine_forkchoiceUpdatedV4` (record in the Findings above). The xOneRS fork windows in
`crates/xone-rpc/src/engine.rs` on the main branch on 10 Dec 2026:

| Method | Windows in the code | Amsterdam at genesis |
|---|---|---|
| `engine_newPayloadV5` | Amsterdam and Bogota | in window |
| `engine_getPayloadV6` | Amsterdam and later | in window |
| `engine_forkchoiceUpdatedV4` | Amsterdam and Bogota | in window |

The unit test `bogota_windows_capabilities_and_status` pins the `newPayloadV5` window and
`pq_devnet_call_set_is_offered_without_bogota` pins the call set without Bogota. The genesis file schedules no
Bogota, so the three Bogota-only methods stay hidden. The live call set (all `ok`) was recorded on 5 Dec 2026
at the earlier Lighthouse heads (see G4 above); it was not re-run on the 8 Dec config.

## 9 Dec 2026 read

Read 9 Dec 2026, 18:11 IST (record `watch-20261209T124122Z.md`). The gate table above is kept as it was on 7 Dec.

- Network files: ethPandaOps published `network-configs/devnet-2` for pq-devnet-2 on 8 Dec 2026. The manifest
  pins it: chain id 708091750 (also `DEPOSIT_CHAIN_ID` and `DEPOSIT_NETWORK_ID`), genesis time 1796725800
  (8 Dec 2026 16:00 IST), genesis.json sha256 `490b11fd9325…`. `head-watch.sh` read genesis.json from the
  configs default branch and found all three equal to the pins. No files were published for the waggle and
  wap networks.
- Names: the spec renamed the third network and its Lighthouse branch to `pq-devnet-2-wap`. The old branch
  no longer exists. The manifest uses the new name; records before 9 Dec use the old one.
- Heads and images: `522d299c` (`sha256:838ce0d04cf2`, tag `pq-devnet-2-522d299`), waggle `28aca1f7`
  (`sha256:c6f83374577d`, tag `pq-devnet-2-waggle-28aca1f`), wap `9c95aa86` (`sha256:a37a867d16d3`, tag
  `pq-devnet-2-wap-9c95aa8`). The waggle and wap heads do not contain `522d299c`; they differ from each other
  in two files (the two timing constants and an observer label).
- EL-facing diff: 0 of 104 paths differ from `59aa51ac` (the 5 Dec pairing base) and from `522d299c` to each
  of the other two heads. No xOneRS change follows from the new heads.
- Keys: ERC-8517 seeds use the path `m/5326/3600/<chain_id>/<role>/<i>` with chain id 708091750 for this
  network (`docs/plans/pq-devnet-2-validator-onboarding.md`).
- G3 and the live G4 call set are not re-run at these heads (host needed).

## Pairing (G3)

`pair.sh <network>` ran each network on one shared host, one network at a time. Other jobs kept the host
load at about 24 to 36, so the durations below are not benchmarks. Each run used 984 validators on three
nodes: two xOneRS plus Lighthouse nodes and one geth plus Lighthouse reference node. The xOneRS image was
built from the main branch. Each run lasted until the chain finalized epoch 4 (about 40 minutes after genesis).

| Network | Finalized | xOneRS heads | Same block hash as geth | xOneRS built (getPayloadV6 ok) | xOneRS imported (newPayloadV5 ok) |
|---|---|---|---|---|---|
| pq-devnet-2 | epoch 4 | 191, 191 (geth 192) | yes, block 189 | 131 | 384 |
| pq-devnet-2-waggle | epoch 4 | 191, 191 (geth 192) | yes, block 189 | 129 | 384 |
| pq-devnet-2-waggle-announce-pull | epoch 4 | 193, 193 (geth 194) | yes, block 191 | 130 | 388 |

Two xOneRS nodes hold two thirds of the validators, so the chain could finalize only if xOneRS built
and imported payloads. The first run found two launcher faults, both fixed before the passing runs. Kurtosis refused a
second artifact with the same name: the genesis mapper ran once per xone node under a fixed name. That mapper was
removed, because xone loads the package's geth genesis as is. xone also refused the JWT secret,
which the package mounts as 0644. The launcher now copies the secret to a 0600 file.

## Open

- G3 and the live G4 call set at the 9 Dec heads need a host that meets the pairing floor (`pair.sh`). Until that run, the 5 Dec records stand for the 5 Dec heads only.
- G1: the pq-devnet-2 network files were published on 8 Dec 2026 and are pinned in the manifest and in the
  installer data (metadata commit and genesis sha256). Waggle and wap files are not published.
- Scheduling decision (delegated decision of 7 Dec 2026, not an owner decision; the owner may override it in review): no scheduling request is sent to ethPandaOps for the three 8 Dec networks. G5 is recorded as "not scheduled" for all three. The manifest, diff and pairing harness are kept for a later devnet. Reasons: the spec lists geth as the only execution client, no client onboarding process is published, G1 is open, and the 7 Dec heads are not re-paired. Nothing was sent.
- Still left after this decision: G1 (ethPandaOps publish the network files; outside), re-pairing at the 7 Dec heads (host), head-watch scheduling (host).
- Do not use `--beacon.light` on a PQ chain: it verifies a BLS sync committee.
