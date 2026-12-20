# xOneRS Hive adapter

A client adapter for [ethereum/hive](https://github.com/ethereum/hive): the
script at `xoners/xone.sh` initialises a disposable datadir from `/genesis.json`
(or `default-genesis.json` when Hive does not inject one, as in discv4/discv5),
imports `/chain.rlp` or `/blocks/*.rlp`, and starts `xone` with HTTP JSON-RPC.
Start and (if a suite runner appends them) case results are written as JSONL
to `$HIVE_RESULTS` (default `/results.jsonl`).

## Exclusions

`xoners/exclusions.json` is the applicable-suite manifest. Ethereum-only consensus,
Engine API, blob, Clique and Ethash suites are listed with a reason and are
refused when `HIVE_XONE_SUITE` matches. Do not copy Ethereum fork assumptions
into an XDC genesis.

## Run

```text
# Copy a glibc `xone` binary next to the Dockerfile, then:
docker build -f conformance/hive/xoners/Dockerfile conformance/hive/xoners
# Hive: ./hive --sim devp2p --client xoners
```

Environment: `XONE_BIN`, `HIVE_DATADIR`, `HIVE_HTTP_ADDR`, `HIVE_HTTP_PORT`,
`HIVE_LOGLEVEL`, `HIVE_RESULTS`, `HIVE_XONE_SUITE`, `HIVE_EXCLUSIONS`.
Invalid input (missing binary, excluded suite, or missing genesis with no
image default) exits 1. SIGINT / SIGTERM stop the node (exit 143).

## Ethereum-rules regression gate

Baseline measured on 2026-11-17 (Hive `4ab0d32`, xoners from main of that day,
`--sim.parallelism 2 --client.checktimelimit 300s`; the 60 s default made `eth`, `snap` and `sync`
fail at client launch because `chain.rlp` import takes about 40 s):

| suite | run | passed |
|---|---:|---:|
| rpc-compat | 323 | 307 (325/325 at Hive `9a8517a3` on 2026-11-28) |
| graphql | 52 | 50 at Hive `9a8517a3` on 2026-11-28 (2 expected failures; 48 before) |
| engine-api | 129 | 58 (119/119 in five full runs in a row at Hive `9a8517a3` on 2026-11-28 after the backfill engine-lock fix, and three more after the disk-guard statvfs fix, `--sim.parallelism 2`; 119/119 on 2026-11-27) |
| engine-cancun | 226 | 77 (134 locally on 2026-11-18 after the Cancun long-extraData decode fix; 216/216 at Hive `9a8517a3` on 2026-11-27) |
| engine-withdrawals | 35 | 14 (35/35 at Hive `9a8517a3` on 2026-11-27) |
| engine-auth | 8 | 8 |
| engine-exchange-capabilities | 5 | 5 |
| sync | 2 | 2 |
| eth | 25 | 25 |
| snap / snap2 | 6 / 4 | 6 / 4 |
| discv4 / discv5 | 16 / 11 | 16 (not re-run) / 9 (two runs of main and two of a branch at Hive `9a8517a3` on 2026-11-28: 9 of 11 Hive tests, all but `PingMultiIP`; the Hive `go-ethereum` client fails it the same way on the same host. The host translates the source address of packets between Hive's Docker networks, so the PONG names the bridge gateway instead of the simulator's second address) |
| eels/consume-engine (`tests/osaka`, Osaka) | 1335 | 1225 (7647/7647 with `tests/amsterdam` and Amsterdam on 2026-11-27) |

2026-12-05, Hive `9a8517a3` (simulator logging changed locally to timestamp each RPC), `--sim.parallelism 2 --client.checktimelimit 300s`, release build of main plus the engine-sync fix, on a local Docker host with other work running (load 4 to 17): `engine-withdrawals` 35/35. Before the fix, main scored 34/35 on the same host: `Sync after 128 blocks - Withdrawals on Block 2 - Multiple Withdrawal Accounts (Paris)` ran out its 300 s. The first client built the 128 blocks in 189 s (each Engine API and eth call answered in under 60 ms; the mock CL sleeps 1 s per block). The second client then never synced: its log shows `engine-sync: backfill <head>` and `no progress ... for 60s`, and it sent no header request. Cause: the net service dials the bootnode before the engine-sync service subscribes to peer events, so when the only peer connected first its `Connected` event went to no one and the backfill had no peer to ask. Run alone the same case usually passed, because the event usually arrived after the subscription. The engine-sync and history backfill services now read the peers already connected when they start. After the fix the second client logged `reached <head> after 129 executed headers in 0.2s` and the case took 187 s. The same binary: `engine-api` 119/119, `engine-auth` 8/8, `engine-exchange-capabilities` 5/5 (the 6 Fork ID, 8 auth and 5 capability cases were rerun after the host disk filled during the first run). A second fresh release build of the same change, run alone at load 4 to 10, also scored `engine-withdrawals` 35/35, the case taking 173 s.

2026-11-28, Hive `9a8517a3`, `--sim.parallelism 3 --client.checktimelimit 300s`, release build of main (the v0.2.8 build of 27 Nov 2026): `ethereum/engine` `engine-api` scored 117/119 (result file in `bench/report/hive-2026-11-28/`). The two failures were `Invalid Missing Ancestor ReOrg, StateRoot, EmptyTxs=True, Invalid P9 (Paris)` and `Invalid Missing Ancestor ReOrg, StateRoot, EmptyTxs=False, Invalid P10 (Paris)`. Both, and the neighbouring P1/P9/P10 StateRoot cases, passed when rerun on their own against the same binary and Hive commit. Later runs below are clean.

2026-11-28, Hive `9a8517a3`, release build of main plus the GraphQL estimateGas fix, `--client.checktimelimit 300s`, on a second host with other work running (load about 30), `--sim.limit engine-api`, four full runs: parallelism 3 scored 119/119 twice, parallelism 2 scored 117/119, parallelism 1 scored 119/119. P9 and P10 passed in all four. The parallelism 2 run failed `Invalid NewPayload, PrevRandao, Syncing=True, EmptyTxs=False, DynFeeTxs=False (Paris)` and `Invalid NewPayload, Transaction Gas, Syncing=True, EmptyTxs=False, DynFeeTxs=False (Paris)`: `engine_forkchoiceUpdatedV1` with a head the client had just accepted and payload attributes answered `-32000 "header not found"`, right after an `engine-sync` backfill had refused the altered block. The first failure of the day (P9/P10, a `getPayload` that hit the 10 s client deadline) happened while the client's own `df` call timed out for 10 s, so that host was starved; it did not recur. The cause was a race, fixed by the backfill engine-lock change (below).

2026-11-28, Hive `9a8517a3`, `--sim.limit engine-api --sim.parallelism 2 --client.checktimelimit 300s`, release build of main plus the backfill engine-lock change, on the same second host with other work running (load 15 to 37 at the start of each run), five full runs in a row: 119/119 each time. Cause of the Syncing=True failures: the `engine-sync` backfill moved the canonical head without the engine lock, so it could unwind the head in the middle of an `engine_forkchoiceUpdatedV1`, whose payload build then answered `header not found` or `state view: this state cannot compute a state root`. The backfill now takes the lock for each block it runs. Before the change, a loop of the Syncing=True newPayload cases (24 per pass, parallelism 2) failed once in 12 passes. engine-api is quoted as 119/119.

2026-11-28, Hive `9a8517a3`, `--sim.parallelism 2 --client.checktimelimit 300s`, release build of main plus the disk-guard statvfs fix, on the same second host with other work running (load 22 to 40 at the run starts). Cause of the first P9/P10 failures: the disk guard read free space with a `df` child that had a 10 s deadline. On the loaded host it missed that deadline three times in a row, so the guard stopped block import on a healthy disk and the first `engine_getPayloadV1` ran past the mock consensus client's deadline. Both failing clients logged `df timed out` and `block import stopped`. The guard now reads free space with one statvfs call. `--sim.limit 'engine-api/Invalid Missing Ancestor ReOrg, StateRoot'` (7 tests, P1/P9/P10 with both EmptyTxs values) passed three times in a row, and three full engine-api runs in a row scored 119/119.

2026-11-28, Hive `9a8517a3`, same flags, main of that day plus the fix: `ethereum/rpc-compat` 325/325 and
`ethereum/graphql` 48/52 (result files in `bench/report/hive-2026-11-28/`). Before the fix: 323/325 and 46/52.
- rpc-compat `ethSimulate-move-two-accounts-to-same`: two precompiles may now move to one address (the fixture answers a
  result). `ethSimulate-override-all-in-BlockStateCalls`: `eth_simulateV1` no longer applies the EIP-7928 access-list
  size limit, which a `gasLimit` override of 0x3ec made 0.
- graphql 12 and 17: a block number above the head is an error with HTTP 400 (as besu; geth answers null and fails both).
- graphql 04 and 05: GraphQL `estimateGas` now searches down to the lowest gas limit that succeeds, with no
  error ratio, so the answers are the fixture values 0x1b551 and 0x5208 (block 32 runs Frontier rules, where an empty
  create costs 21000). `eth_estimateGas` keeps geth's 1.5 % ratio. Measured with `--sim.parallelism 2`: 50/52, only 35 and
  38 fail. geth at the same Hive commit answered 0x1b954 and 0x52ad, as xOneRS did before.
- graphql 35 and 38 stay expected failures; geth fails both. 35: test 34 does send a pool transaction (nonce 50, far above
  the chain nonce of its sender), so the pool queues it and `pending` lists none (geth answers `transactionCount` 0x0
  too). The case also expects `estimateGas` 0x5208 for an empty create after London, where the intrinsic cost is 53000,
  so no correct client passes it. 38: the same sender and nonce as case 36 at +1 wei;
  the 10 % replacement bump refuses it when 36 runs first.
  Both are fixture defects, not client defects, and no `ethereum_rules` result changes. A serial re-run (`--sim.parallelism 1`)
  fails them the same way, so a race is ruled out. Fixture files: `simulators/ethereum/graphql/testcases/35_graphql_pending.json`
  and `38_eth_sendRawTransaction_transferEther.json`. 35 needs a nonce-gapped queued transaction listed as pending and 0x5208 for an
  empty create after EIP-2 (the correct value is 53000 = 0xcf08). 38 re-uses nonce 0x37 of case 36 at +1 wei, below the 10 % bump.
  Upstream fixture fix: ethereum/hive#1683. Keep both as expected failures until it merges and the graphql suite is re-run.

2026-11-27, Hive `9a8517a3`, same flags, on a local Docker host: `ethereum/engine` on main of that day
passed engine-api 115/119, engine-cancun 212/216, engine-withdrawals 35/35, engine-auth 8/8 and
engine-exchange-capabilities 5/5. The eight failures were all "Invalid Missing Ancestor Syncing ReOrg" with
ReceiptsRoot or Incomplete Transactions and EmptyTxs=False: the synced block was refused for its receipts root,
but the refusal was dropped as a bad peer body, so newPayload stayed SYNCING. With that fixed, all 50
"Invalid Missing Ancestor Syncing ReOrg" cases of both suites pass, and `expected-failures.json` records 119
and 216 (this Hive commit runs 119 engine-api and 216 engine-cancun cases).

2026-11-27, the same Hive and EELS `v21.0.3`: `consume-engine` on `tests/(osaka|amsterdam)` at
`fork_(Osaka|Amsterdam)` passed 7647 of 7647, with `--sim.parallelism 3`. Before that, it had four kinds of failure:
- All 508 failures under `tests/amsterdam` were "Undefined exception message". The client answered INVALID, as
  expected, but EELS has exception mappers only for the clients it knows. `run.sh` now turns off strict exception
  matching for xoners, as upstream does for nimbus-el. The payload status and the post-state are still checked.
- The 72 Osaka `eip7918` cases failed because the genesis ignored `excessBlobGas` and `blobGasUsed`, so the
  forkchoice update to the genesis stayed SYNCING. Both fields are now read from the file, as geth
  `toBlockWithRoot` does.
- The `fork_Amsterdam` `eip7918` cases failed because the mapper never passed `HIVE_BPO<n>_TIMESTAMP` or the
  `HIVE_<FORK>_BLOB_*` schedule, so a BPO2 chain ran on target 6 and max 9. The mapper now writes `bpo<n>Time` and
  `blobSchedule`.
- The 20 `eip7934` cases at the block RLP limit failed because their payloads are above the 5 MiB public body
  cap, so the engine port dropped them. The engine port now takes 128 MiB, which is geth's
  `engineAPIBodyLimit`.

`expected-failures.json` now records 7647 for `eels/consume-engine` with no expected failure. The 110 entries
that cited the post-Merge header validation and EEST fixture work all pass and are removed.

This Hive version has no separate `prague` or `osaka` Engine suite; `ethereum/engine` has api, auth,
exchange-capabilities, withdrawals and cancun. EEST `consume-engine` for Prague and Osaka has
about 6600 cases (about 35 per minute here). `run.sh` runs `tests/osaka` and `tests/amsterdam` (7647 cases, about 75 minutes at parallelism 3).

2026-12-10, selection change, computed from the fixture list, not a run. The old limit
`.*tests/(osaka|amsterdam)/.*fork_(Osaka|Amsterdam).*` does not match the 195 `fork_BPO2ToAmsterdamAtTime15k`
(BPO2 to Amsterdam at time 15k) engine fixtures of EEST `v21.0.3` (141 under `tests/amsterdam`, 50 under
`tests/berlin`, 4 under `tests/prague`): their ids carry neither `fork_Osaka` nor `fork_Amsterdam`, and 54 of them
sit outside `tests/(osaka|amsterdam)`. `run.sh` now uses
`.*(tests/(osaka|amsterdam)/.*fork_(Osaka|Amsterdam)|fork_BPO2ToAmsterdamAtTime15k).*`. Applied to the 83694
fixture ids of the 10690 `blockchain_tests_engine` files of the `v21.0.3` release (`fixtures.tar.gz`), the old limit
selects 7647 (the recorded baseline) and the new one 7842: the same 7647 plus the 195, nothing else removed or
added. EELS applies the limit with Python `re.match` on the pytest node id (pytest-regex 0.2.0); Hive only passes
it to the simulator as `HIVE_TEST_PATTERN` (read in the sources, not run). `expected-failures.json` still records
7647: the 195 cases have not been run, so no passed count is recorded for the new total yet. `ci/tests/test_hive_run_selection.py` pins the
limit against sample ids. `conformance/eest/consume_engine.py` runs the 195 as a third pseudo-fork `BPO2ToAmsterdamAtTime15k`. Left: a Hive run, then the 7842 baseline and a run date with Hive/EEST versions here.

`expected-failures.json` lists each failing case by exact name with its open issue.
`gate.py <hive>/workspace/logs` first prints the suites expected but not run and the suites run but
not expected, then fails on a suite that did not run, a passed count below the baseline, or a
failure that no entry covers. A listed case that now passes is only reported. Refresh with
`gate.py <logs> --update`: it rewrites the passed counts and adds a suite that ran but was not in
the file; then list each new suite's failures with their issues and prune entries by hand.

`conformance/hive/run.sh <hive-checkout> <xone-binary>` runs the gate suites; the nightly workflow
(`.github/workflows/hive.yml`) calls it, so a local run on any Docker host records the
same suites. Hive is pinned at `9a8517a3` (it has `consume-reorg`). The list: `smoke/genesis`,
`smoke/network`, `ethereum/rpc-compat`, `ethereum/graphql`, `ethereum/engine`, `ethereum/sync`,
`devp2p`, `ethereum/eels/consume-engine` on the Osaka and Amsterdam fixtures and the BPO2 to Amsterdam
transition fixtures (`--sim.limit
'.*(tests/(osaka|amsterdam)/.*fork_(Osaka|Amsterdam)|fork_BPO2ToAmsterdamAtTime15k).*'`), and `consume-rlp`, `consume-sync`,
`consume-enginex`, `consume-reorg`, `consume-wirex` and `execute-blobs`. EELS simulators take the
fixture release with `--sim.buildarg tag=v21.0.3` (`EELS_TAG` overrides it). All run with
`--sim.parallelism 2 --client.checktimelimit 300s`. The suites added since the 2026-11-17 baseline
(graphql, smoke and the EELS simulators other than consume-engine) have no baseline yet: the first
run lists them as "run but not expected", and `gate.py <logs> --update` records them. The entries
that cite the closed EEST fixture and post-Merge header validation work are re-checked on that run: passing ones are removed, the rest
re-cited.

## Hegota devnet-0 (Bogota)

`conformance/hive/run-hegota.sh <hive-checkout> <xone-binary> [results-dir]` runs `consume-engine`,
`consume-enginex`, `consume-reorg` and `consume-sync` on the `tests-hegota-devnet@v0.1.0` fixtures:
image tag `hegota-devnet-v0.1.0`, each pinned to the index digest under `profiles` in
`expected-failures.json`, limited to the Bogota fork and the Amsterdam to Bogota transition
(`--sim.limit '.*fork_(Bogota-|AmsterdamToBogotaAtTime15k).*'`). It is separate from `run.sh`, so the
nightly list and the `suites` baseline do not change, and `gate.py` never asks for these suites. For a
resumable consume-engine run with a per-fork summary:

```text
python3 conformance/eest/consume_engine.py <hive> <xone> --out DIR \
  --forks Bogota,AmsterdamToBogotaAtTime15k --tag tests-hegota-devnet@v0.1.0
```

`--tag` takes the release name and turns it into the image tag as Hive documents it; the baseline is the
profile's own `passed` (0 until the first recorded run), never the Amsterdam 7647. The method versions
the fixtures use (V5 `newPayload`, V4 `forkchoiceUpdated`) are in
`conformance/hegota-devnet-0/receipts/engine-fixture-versions.md`, read with
`conformance/eest/engine_versions.py`. No Hive run of this profile is recorded yet: it needs a Docker
host. After the first run, set each suite's `passed`, list every failure with its issue, and record
the Hive commit and the client binary digest here.

## revm vs evm2

`conformance/hive/evm2-diff.sh <hive-checkout> <xone-binary> [sim ...]` builds the xoners image twice
from `evm2-diff.yaml` (Dockerfile `ARG exec_backend`, passed to the node as `--exec.backend`; Hive
names the images `xoners_revm` and `xoners_evm2`), runs each simulator on both, and compares the
per-test results with `evm2_diff.py` (exit 1 when a test passes on one engine and fails on the other,
or ran on one only). The client under test is the one named in the test name: a helper client in
`clientInfo` (a sync source of the other image) is not a second result. Without `sim` arguments it runs smoke/genesis, rpc-compat, graphql, engine, sync
and EELS consume-engine (Osaka and Amsterdam). Without the build argument the image runs the node
default, which is evm2 on every network since 6 Dec 2026, so the gate above already runs evm2.

Scope: only blocks the node executes after it starts run on the selected engine (Engine API
`newPayload`, blocks it syncs). `xone import` of `/chain.rlp` and `/blocks/*.rlp` runs on revm in
both images (`xone import` does not read `--exec.backend`), so for suites that load their chain by
import (rpc-compat, graphql, eth, EELS consume-rlp) the diff compares the RPC answers over a
revm-built state, not the engines.
