# Engine API runs

## 2026-12-08, Kurtosis proposer-path devnet

One local devnet on one host, Docker on loopback only, no deposit, no public network, no Hoodi
validator. Kurtosis CLI 1.15.2 (official .deb, not installed system-wide). Package:
`ethpandaops/ethereum-package` at `6886eac7` (2026-11-12), the last commit before it needs a newer
Kurtosis (later commits use `GpuConfig` and `PortSpec(host_ip=...)`, which 1.15.2 rejects).
`ops/integrations/kurtosis/xone_launcher.star` ran unchanged after the three wiring edits listed in
its README (`EL_TYPE.xone`, default image, dispatch in `el_launcher.star`); a stub of the unused
`GpuConfig` argument in `zkboost_launcher.star` was needed to load the package. Local image
`xone:latest` (not pushed): a release binary built from main on `debian:trixie-slim`.
Image `sigp/lighthouse:latest` and `ethereum/client-go:latest` for the other pair.

Shape: participant 1 = xone + Lighthouse BN + Lighthouse VC (validators 0-63), participant 2 =
geth + Lighthouse BN + VC (validators 64-127), `supernode: true` (Fulu is on at epoch 0),
6 s slots, assertoor `run_stability_check` and `run_block_proposal_check`, no transaction load.

A first start set `port_publisher.nat_exit_ip: 127.0.0.1`. The two beacon nodes advertised an
address the other could not reach, had 0 peers, built two forks and never finalised (assertoor
"Check chain stability" failed on forks). That is the setup, not the EL; it was removed and the
devnet recreated. Results below are the second start only.

| Measure | Result |
| --- | --- |
| Duration | 418 slots (about 42 min), finalised epoch 11 at the end |
| Proposals by the xone-backed validators, epochs 6-11 | 93 duties, 93 proposed, 0 missed, 0 by another proposer |
| Attestations by the xone-backed validators, epochs 6-11 | 384 duties, 384 attested (target rewarded), 0 missed |
| Head lag, 100 samples at 12 s (`validator_collect.py headlag`) | CL payload block number equals EL block number and the hash agrees in 100 of 100 |
| Engine calls on xone over the run | `engine_getPayloadV5` 204 ok / 0 error, `engine_newPayloadV4` 417 ok / 0 error, `engine_forkchoiceUpdatedV3` 417 ok, `engine_forkchoiceUpdatedV4` 424 ok / 0 error |
| `engine_getPayloadV5` latency | mean 0.05 ms (sum 11 ms over 204), every call under 1 ms |
| `engine_newPayloadV4` latency | mean 0.6 ms |
| `engine_forkchoiceUpdatedV4` latency | mean 68 ms (the calls that carry payload attributes build the payload) |
| assertoor | "Every client pair proposed a block": success. "Check chain stability": success |

Limits of this record. The devnet has no transactions or blobs (spamoor and the transaction checks
were not run), so every payload is empty and the payload value is not measured; the 0.05 ms
`getPayload` time is for an empty payload. V5 is the only `getPayload` version Lighthouse used
(Fulu at epoch 0); older versions are covered by the Hive and unit runs below. Epochs 0-5 were not
sampled: `validator_collect.py duties` needs the beacon state of the epoch, and Lighthouse had
dropped it (404 "beacon state at slot ...") once the head was more than about two epochs ahead, so
the collector has to run while the epoch is recent; it also raises on that 404 instead of
printing an error row. No missed duty was caused by the execution client. No bug was filed. This
is a devnet, not Hoodi: the support matrix cells stay `not-qualified` and the task stays open (Hoodi
7-day attest and propose run, builder path with MEV-boost, Sepolia and mainnet are not done).

Enclave, Kurtosis engine, reverse proxy and logs containers were removed afterwards; no ports in
14300-14599 were used.

## 2026-11-29, rebased onto main of that day

The 2026-11-27 change is rebased onto current main. The README Engine API
section was already corrected there (V1–V5, Bogota V6); this change keeps
that text and only adds the tests. After the rebase,
`engine_getClientVersionV1` is asserted as `name: "xone"`.

Hive and Kurtosis were not started. Debug build, `cargo test --locked`,
`CARGO_BUILD_JOBS=4`:

| Command | Result |
| --- | --- |
| `cargo test --locked -p xone-rpc --lib` | 187 passed, 0 failed, 0 ignored |
| `cargo test --locked -p xone-rpc --test rpc` | 186 passed, 0 failed, 0 ignored |
| `cargo test --locked -p xone-rpc --test erc7562` | 2 passed, 0 failed, 0 ignored |
| `cargo test --locked -p xone-rpc --test erigon_recorded` | 3 passed, 0 failed, 0 ignored |
| `cargo test --locked -p xone-node --lib` | 707 passed, 0 failed, 0 ignored |

`rustfmt --edition 2021 --check` passed on the three Rust files this change
edits. `cargo clippy --locked -p xone-rpc --all-targets -- -D warnings` passed.
`cargo clippy --locked -p xone-node --all-targets -- -D warnings` passed.

The new cases in those runs are unchanged from 2026-11-27, listed below.

## 2026-11-27, unit tests (Hive and Kurtosis not started)

This host has no Docker and no Kurtosis (`command -v docker` and `command -v kurtosis` both found nothing). It has 4 CPUs. `free -h` reported `Mem: 15Gi total, 10Gi used, 4.1Gi free, 4.9Gi available`. Hive `ethereum/engine` (engine-api, engine-cancun, engine-withdrawals) and a Kurtosis `ethereum-package` devnet were not started, so this file records no simulator pass count.

Debug build, `cargo test --locked`:

| Command | Result |
| --- | --- |
| `cargo test --locked -p xone-rpc --lib -- --test-threads=8` | 185 passed, 0 failed, 0 ignored |
| `cargo test --locked -p xone-rpc --test rpc -- --test-threads=8` | 185 passed, 0 failed, 0 ignored |
| `cargo test --locked -p xone-node --lib services::rpc::builder_tests -- --test-threads=4` | 46 passed, 0 failed, 0 ignored (621 filtered out) |

`rustfmt --edition 2021 --check` passed on the three Rust files this change edits. `cargo fmt --all --check` still reports pre-existing format diffs on `main` in files this change does not edit (`engine_sync.rs`, `coverage_blocks.rs`, `mutation_2439.rs`, `keys.rs`, `flat.rs`, `plan.rs`, `era1.rs`, `snapstate.rs`). `cargo clippy --locked -p xone-rpc --all-targets -- -D warnings` passed. `cargo clippy --locked -p xone-node --all-targets -- -D warnings` passed.

The new cases in those runs:

- `engine::tests::payload_status_reports_latest_valid_hash_and_validation_error`
- `engine::tests::new_payload_v1_to_v4_bind_the_fork_fields_into_the_header`
- `engine_new_payload_v1_to_v4_status_and_fork_windows` (XDC answers method-not-found; V1–V4 status JSON; fork windows `-38005`; `getPayload` V1–V4)
- `services::rpc::builder_tests::new_payload_status_paths_cover_hash_blobs_syncing_invalid_and_valid` (block hash, versioned hashes, unknown parent, bad state root, VALID without moving the head, forkchoice adopt, ACCEPTED when the parent state is missing, INVALID when the requests hash does not match)
- `services::rpc::builder_tests::xdc_rules_build_no_engine_payload` (existing; still passed)

Hive counts already on file, not re-measured here, stay in [conformance/hive/README.md](../hive/README.md) and [expected-failures.json](../hive/expected-failures.json): engine-api 119, engine-cancun 216, engine-withdrawals 35, engine-auth 8, engine-exchange-capabilities 5, each with an empty failure list. The README attributes that run to Hive `9a8517a3` on 2026-11-27.
