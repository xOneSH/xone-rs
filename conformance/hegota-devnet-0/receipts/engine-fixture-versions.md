# Engine API method versions in the tests-hegota-devnet@v0.1.0 engine fixtures

Read on 14 Dec 2026 from `fixtures_hegota-devnet.tar.gz` (sha256
`481361a8c4e6accde005a3bf47bd14576a31c9dc331aa5d7bc9533c41a6e1f39`, the `release_sha256` of
`manifest.toml`) with:

```text
python3 conformance/eest/engine_versions.py <extracted>/fixtures --forks bogota,amsterdamtobogotaattime15k
```

Source read, not a run: it counts what the fixtures send and checks that `crates/xone-rpc/src/engine.rs`
registers those methods. Whether xOneRS answers them correctly is for the Hive consume simulators
(`conformance/hive/run-hegota.sh`), which need Docker and have not run.

| suite | fork | files | cases | newPayload / forkchoiceUpdated (payloads) |
|---|---|---:|---:|---|
| blockchain_tests_engine | amsterdamtobogotaattime15k | 12 | 83 | V5 / V4 (183) |
| blockchain_tests_engine | bogota | 3502 | 38221 | V5 / V4 (44436) |
| blockchain_tests_engine_x | amsterdamtobogotaattime15k | 12 | 83 | V5 / V4 (183) |
| blockchain_tests_engine_x | bogota | 3502 | 38221 | V5 / V4 (44436) |
| blockchain_tests_engine_reorg | amsterdamtobogotaattime15k | 2 | 3 | no version field |
| blockchain_tests_engine_reorg | bogota | 41 | 85 | no version field |
| blockchain_tests_sync | bogota | 4 | 9 | V5 / V4 (9) |

Exit 0: `engine_newPayloadV5` and `engine_forkchoiceUpdatedV4` are both registered.

Consume images for the release, index digests read from ghcr.io on 14 Dec 2026 (tag `hegota-devnet-v0.1.0`),
also in `conformance/hive/expected-failures.json` under `profiles`:

| simulator | digest |
|---|---|
| consume-engine | `sha256:7e62eb185498b03e031c5c249ed3de6e23d2ef2711ca07a08d8b759d00ece258` |
| consume-enginex | `sha256:c70d6c29ba8b67dda995d8af2b7215844cab85bada031e9890cbf96d3df99cab` |
| consume-reorg | `sha256:cdc29a5b0ffb5f43ec6424c97208213eb99ca30ce81bff4d9d53bc031a9f6dc9` |
| consume-sync | `sha256:ebe18f528a1590f31503d8826a1725b287fb1216ac41c29778aac127886bae5c` |

Still open: a Hive run of these four simulators (per-fork and per-simulator counts, Hive commit, client
binary digest), the method versions a paired Heze consensus client sends, and the hive-tests#159
`hegota-devnet-0` suite.
