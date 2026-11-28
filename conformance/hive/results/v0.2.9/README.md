# xOneRS v0.2.9 conformance results

These files are the source-verified, scrubbed results for the v0.2.9
public binary. Putting the same files on xone.sh is a separate
publication step.

Docker bridge addresses in the Hive JSON `ip` fields are replaced by
`<docker-bridge-ip>`. The results directory in `runMetadata.hiveCommand`
is replaced by `<results-dir>`. Nothing else in those files was changed.

## Binary (every run below)

- Release: tag `v0.2.9` = commit `fd9ba240bb0cd399dea1cadd44da136a9d0bf581`
- Asset: `https://dl.xone.sh/xone/v0.2.9/xone-rs-v0.2.9-linux-amd64`
- sha256: `f077af9a127b21867011c06db781b342cc72dc6a37017e73be3af7a4291d5dfe`
- clientVersion (in every Hive result file, and in the EEST log):
  `xone/v0.2.9-fd9ba240-28112026/linux-x86_64/rustc1.94.0`

This tag does not contain #3097 (GraphQL estimateGas exact search) or
#3129 (engine-sync backfill takes the engine lock). Both are on `main`
only, unreleased at the time of these runs.

## Hive setup (every Hive file)

- Simulator flags: `--sim.parallelism 2 --client.checktimelimit 300s`
- Client name in the result files: `xoners-v029`
- Adapter: `conformance/hive/xoners/` from tag `v0.2.9`
- Hive checkout used for the runs: `9a8517a3a0d97123806bfed57890d81d658145d8`.
  The result files themselves record `runMetadata.hiveVersion` as
  `commit: ""`, `dirty: true` (the hive binary was not version-stamped).
- Test start/end times below are taken from the result files (UTC).

Commands (run from the Hive checkout):

```
./hive --sim ethereum/graphql    --client xoners-v029 --sim.parallelism 2 --client.checktimelimit 300s --results-root <results-dir>
./hive --sim ethereum/rpc-compat --client xoners-v029 --sim.parallelism 2 --client.checktimelimit 300s --results-root <results-dir>
./hive --sim ethereum/engine --sim.limit engine-api --client xoners-v029 --sim.parallelism 2 --client.checktimelimit 300s --results-root <results-dir>
```

The engine-api command was used five times, each with its own results directory.

## Files

| file | sha256 | what | result | when (UTC) |
|---|---|---|---|---|
| `graphql-run1.json` | `abed324fbb5a2dc79b4ebcf1c3a265e11404ba5be299a8886ed398f50c57fc9c` | ethereum/graphql | **48/52** | 2026-11-28 09:57:12Z |
| `rpc-compat-run1.json` | `0dab4df920d32ced67284da896cce959e139945e7134f98d4d7f7a1840964179` | ethereum/rpc-compat | **325/325** | 2026-11-28 10:02:17Z–10:02:27Z |
| `engine-api-run1.json` | `8ba3c4340ed3046b7f0cf6eec07a78bc43ff9264d2406179efbe9f9c17c3a76f` | ethereum/engine --sim.limit engine-api | **119/119** | 2026-11-28 10:20:57Z–10:34:06Z |
| `engine-api-run2.json` | `d538bc90d51bad0c125cc62304f73e3fe381e06b735b4e494d6a373e373b5993` | same | **119/119** | 2026-11-28 10:34:09Z–10:46:11Z |
| `engine-api-run3.json` | `7d3d2e94dc43916083e4df711d1e7eaa9506c341b6e1e1045c6f6f84b654b3df` | same | **119/119** | 2026-11-28 10:46:17Z–10:58:11Z |
| `engine-api-run4.json` | `f084865fc0779012510d7386e014535fe2b494072a15199e4169803d3b8c6495` | same | **118/119** | 2026-11-28 10:58:14Z–11:09:56Z |
| `engine-api-run5.json` | `04664a398874b1f2aae9b814af3a61b2bf38821860fc826046e93f20713bafa6` | same | **119/119** | 2026-11-28 11:09:58Z–11:22:03Z |
| `eest-v029.txt` | `32b55ba5d74754e372e383ea2749b25adb59e75b345f3a86527a92330282a35f` | EEST `xone evm statetest --state.eth`, fixtures tests@v21.0.3 | all four forks passed; see that file | started 2026-11-28 11:23:32Z |

`SHA256SUMS` repeats the hashes above, plus the hash of this README.

EEST fixture tarball sha256 (verified during the run, also in `eest-v029.txt`):
`46bd48fb71a23da084218fe856fe442ab0c8d00c85c1c1aead0d2a965804fd24`.

Per-fork EEST totals (tests@v21.0.3): Amsterdam 16,907/16,907; Osaka
14,664/14,664; Prague 13,919/13,919; Cancun 11,569/11,569. All 0 failed,
0 unreadable. This is Ethereum-rules `statetest`, not Hive consume-engine.

## Remaining failures on this v0.2.9 binary

### graphql (48/52)

The four failed cases, named in `graphql-run1.json`, are:

- `04_eth_estimateGas_contractDeploy`
- `05_eth_estimateGas_noParams`
- `35_graphql_pending`
- `38_eth_sendRawTransaction_transferEther`

04 and 05 are the estimateGas binary search that stopped within 1.5% of
the minimum working gas. That is fixed on `main` by #3097, which is not
in v0.2.9. After #3097, measured graphql on `main` is 50/52.

35 and 38 are test-side and also fail on geth: 35 sends a nonce-gapped
pending transaction and expects `estimateGas` `0x5208` for a create that
costs 53000 after London; 38 hits the pool's 10% replacement bump. They
remain on `main` after #3097.

### engine-api (4 of 5 runs 119/119; run 4 was 118/119)

Run 4 failed one case: `Invalid NewPayload, Timestamp, Syncing=True,
EmptyTxs=False, DynFeeTxs=False (Paris)`. That is the engine-sync
backfill race: the client answered `engine_forkchoiceUpdatedV1` with
`-32000 "header not found"`. #3129 fixes it on `main` and is not in
v0.2.9.

### rpc-compat and EEST

rpc-compat was 325/325. The four EEST forks above had no failures.

## What this folder is not

- It is not a `main` result pack. Figures of graphql 50/52 and five
  straight engine-api 119/119 runs describe later `main` builds that
  include #3097 and #3129, not this v0.2.9 binary.
- Earlier ad-hoc builds and unsanitised raw Hive logs are not included.
