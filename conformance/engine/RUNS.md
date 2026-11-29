# Engine API runs

## 2026-11-29, rebased onto main (5dd14d04)

The 2026-11-27 change is rebased onto current main. The README Engine API
section was already corrected there (V1–V5, Bogota V6); this change keeps
that text and only adds the tests. After the rebase,
`engine_getClientVersionV1` is asserted as `name: "xone"` (GAP-1289, #3035).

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
