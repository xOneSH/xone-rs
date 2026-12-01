# CodeQL triage

`ci/codeql.sh` fails on an error-level result that is not dismissed here. One row per dismissed result.

| Rule | Location | Reason |
|---|---|---|
| rust/log-injection | bin/xone/src/cmd/rpcdaemon.rs:343 | test-only assertion |
| rust/log-injection | bin/xone/tests/cli.rs:594 | test-only assertion |
| rust/log-injection | bin/xone/tests/cli.rs:598 | test-only assertion |
| rust/log-injection | bin/xone/tests/dev_shadow_live.rs:190 | test-only assertion |
| rust/log-injection | bin/xone/tests/dev_shadow_live.rs:195 | test-only assertion |
| rust/log-injection | bin/xone/tests/dev_shadow_live.rs:248 | test-only assertion |
| rust/unsafe-deserialization | bin/xone/tests/verify_stateless.rs:156 | test-only helper in an integration test |
| rust/log-injection | crates/xone-node/src/services/mod.rs:1547 | test-only assertion |
| rust/log-injection | crates/xone-node/src/services/mod.rs:1548 | test-only assertion |
| rust/log-injection | crates/xone-node/tests/common/mod.rs:117 | test-only assertion |
| rust/log-injection | crates/xone-node/tests/rpc_security.rs:66 | test-only assertion |
| rust/log-injection | crates/xone-node/tests/rpc_security.rs:67 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2538 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2549 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2556 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2599 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2609 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2610 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2657 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3017 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3019 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3027 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3035 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3268 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3269 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3280 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3290 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3302 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3485 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3486 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:5044 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6546 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6548 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6568 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6595 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6620 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6646 | test-only assertion |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:9752 | test-only assertion |

## Runs

| Date (IST) | Bundle | Language | Results | Error level |
|---|---|---|---|---|
| 2026-11-29 | 2.27.6 | rust | 563 | 38 (all test-only; dismissed above) |
| 2026-11-29 | 2.27.6 | actions | 0 | 0 |
