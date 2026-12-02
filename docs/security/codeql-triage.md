# CodeQL triage

`ci/codeql.sh` runs `ci/codeql_triage.py` on each SARIF. It fails on an error-level result that no row here dismisses, and on a row that matches no result (a stale row: remove it, or review the moved code again).

A row is keyed on rule, path and fingerprint: the SARIF `partialFingerprints.primaryLocationLineHash` (a hash of the flagged line's text and its neighbours, then `:` and an occurrence index). Moving code up or down a file keeps the fingerprint; changing the flagged line or its neighbours changes it, and the result comes back as open. A result without that fingerprint is keyed on `text:` and 16 hex digits of the sha256 of its stripped source line. The line in Location is where the result was when it was last reviewed; it is not matched. Several results on one line (different columns) share one row.

Only error-level results gate. On the main-1201 run that is 57 error-level results dismissed (56 log-injection, 1 unsafe-deserialization), and 517 warnings triaged (77 cleartext-logging, 440 hard-coded-cryptographic-value): 574 results in 556 rows.

Result groups: log-injection (all test code, no production log line takes a peer or client value unescaped); cleartext-logging (name match on "account", counts, hashes and error text; the one JWT line logs a path); hard-coded-cryptographic-value (test vectors, account nonces, lab benchmark key). No non-test secret is hard-coded or logged.

| Rule | Location | Fingerprint | Reason |
|---|---|---|---|
| rust/cleartext-logging | bin/xone/src/cmd/db.rs:2145 | 21ea803e85a267a4:1 | an error text; no credential reaches it |
| rust/cleartext-logging | bin/xone/src/cmd/db.rs:2197 | 3128965171f478b6:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | bin/xone/src/cmd/db.rs:2198 | 2e5cc72711ba0864:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | bin/xone/src/cmd/db.rs:2203 | f35e8e11d9555a21:1 | an error text (`{e}`); no credential reaches it |
| rust/cleartext-logging | bin/xone/src/cmd/db.rs:2775 | 47f5b1a26f7a3c0c:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | bin/xone/src/cmd/era.rs:462 | 7d8b0f8ea0d5a0c7:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | bin/xone/src/cmd/mod.rs:199 | 92815b79c6b63103:1 | an error text; no credential reaches it |
| rust/cleartext-logging | bin/xone/src/cmd/network.rs:120 | 5305de6581618c61:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | bin/xone/src/cmd/orphans.rs:145 | 4d10eb76d86efe7e:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | bin/xone/src/cmd/orphans.rs:201 | 97bbcc3a66aa521d:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | bin/xone/src/cmd/orphans.rs:202 | f0a73286e9a52f56:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | bin/xone/src/cmd/orphans.rs:203 | 952d7977e4d5a106:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | bin/xone/src/cmd/orphans.rs:206 | 273821f6af998c36:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | bin/xone/src/cmd/orphans.rs:208 | d21e524937951be5:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | bin/xone/src/cmd/orphans.rs:209 | f1531d8591a667ef:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | bin/xone/src/cmd/orphans.rs:212 | 67e1270424eb49ae:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | bin/xone/src/cmd/orphans.rs:214 | f164bc8e6b50cb4e:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | bin/xone/src/cmd/orphans.rs:217 | 7abf136fbf439421:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | bin/xone/src/cmd/snapshot.rs:273 | 95791bc50da2d6ae:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | bin/xone/src/cmd/snapshot.rs:307 | e46b86a26aecf392:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | bin/xone/src/cmd/snapshot.rs:408 | dc581c2a726cce1e:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | bin/xone/src/cmd/snapshot.rs:455 | fa6eaceeaae2f3d4:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | bin/xone/src/errid.rs:86 | 4ba08357c49f8cea:1 | an error text; no credential reaches it |
| rust/cleartext-logging | conformance/harness/src/main.rs:190 | cc7e2221c12cb769:1 | an error text (`{e}`); no credential reaches it |
| rust/cleartext-logging | conformance/harness/src/pivot.rs:118 | 1531f73e6b98af6a:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | conformance/harness/src/pivot.rs:125 | 362dce4eb47fefe5:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | conformance/harness/src/pivot.rs:360 | a0e0362073661e47:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | conformance/harness/src/pivot.rs:382 | fac8e0d49c00be5b:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | conformance/harness/src/pivot.rs:554 | 9416ba9194560f46:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | conformance/harness/src/replay.rs:792 | dcfed9972c9247bc:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | conformance/rpc-parity/src/main.rs:449 | 127ef3edd25fbc42:1 | an error text (`{e}`); no credential reaches it |
| rust/cleartext-logging | conformance/snap/tests/live.rs:36 | 9adccbdd70409a92:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-chainspec/src/lib.rs:598 | ecd1e720b34994d7:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-executor/src/call.rs:2214 | a0337605ca4a8d6:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-executor/src/call.rs:2231 | cb6a4331dc7acb27:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-executor/src/call.rs:2296 | a426e4b6f29d5d7e:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-node/src/config.rs:3975 | 30519052d9c7a9b6:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-node/src/dev.rs:894 | ef07302baac9ea01:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-node/src/services/core.rs:3288 | 11ee6e79083726e2:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | crates/xone-node/src/services/mod.rs:868 | 87463fd682a3f311:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | crates/xone-node/src/services/rpc.rs:4568 | 52ee94e7910882ed:1 | logs the JWT file path, not the secret |
| rust/cleartext-logging | crates/xone-node/src/services/snap.rs:496 | 3a938b9a78c6a6c9:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-node/src/services/snap.rs:503 | da99dfed355615b:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-node/src/services/snaprpc.rs:204 | 141391c9a431c4d7:1 | an error text; no credential reaches it |
| rust/cleartext-logging | crates/xone-node/src/services/snapsync.rs:1324 | 9933e4c8a383553d:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | crates/xone-node/src/services/snapsync.rs:1347 | e472a8742a5cd9f3:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | crates/xone-node/src/services/snapsync.rs:1435 | bbd1f7aecda234f2:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | crates/xone-node/src/services/snapsync.rs:1621 | 333121c596b75cc8:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | crates/xone-node/src/services/snapsync.rs:1638 | fb1631a39808e03d:1 | an error text (`{e}`) and retry counts; no credential reaches it |
| rust/cleartext-logging | crates/xone-node/src/services/snapsync.rs:2274 | 51c2986fcff30740:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | crates/xone-node/src/services/snapsync.rs:2806 | 81486e7d7eb60ffc:1 | an account count, root or hash (name match on "account"); no credential |
| rust/cleartext-logging | crates/xone-node/tests/minimal.rs:123 | c85ac61315548516:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-node/tests/minimal.rs:160 | 156a8fdd25edbd31:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-node/tests/monitoring.rs:147 | a9bdccb7c2b7e0a7:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-node/tests/rpc_security.rs:105 | 71d5167db67a3a8b:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-node/tests/rpc_security.rs:106 | cf9be6b34ac080f3:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-node/tests/rpc_security.rs:174 | 47bac58bf2a0b4e5:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-node/tests/rpc_security.rs:427 | 7d4a2ff48032942b:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-rpc/tests/erc7562.rs:243 | 632f82c48aec030e:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-rpc/tests/erc7562.rs:286 | bd69dd07efb7bbf6:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-rpc/tests/erc7562.rs:301 | 7a472f0a52a1f32c:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-signer/src/bin/xone-custody.rs:250 | 6c9d92e1f281c855:1 | an error text; the flagged value is a file owner uid from the socket-directory or PKCS#11 module ownership check; no credential |
| rust/cleartext-logging | crates/xone-snap/tests/pipeline.rs:242 | 31b7126cd6f84fd2:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-snap/tests/sync.rs:111 | e4fe9f5eab3d80af:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-snap/tests/sync.rs:233 | d7b513dcd59a839b:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-snap/tests/sync.rs:235 | 42949261d472c6c0:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-snap/tests/sync.rs:696 | f7e71ba62adfb244:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-snap/tests/sync.rs:706 | 98ec69ed1412a47:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-sync/tests/bal_store.rs:267 | f424e582b6ba08a6:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-sync/tests/bal_store.rs:304 | 47eb1afb130e90ed:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-sync/tests/overlap.rs:190 | a9348b09912e135:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-sync/tests/snapshot.rs:348 | d80680ee1d1239b2:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-sync/tests/snapshot.rs:476 | 3fe1b7958ff9ac37:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-sync/tests/snapshot.rs:770 | f7f13a9ec6ee0bed:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-sync/tests/snapstate.rs:1376 | 75f1f9925829c8dc:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | crates/xone-sync/tests/snapstate.rs:1381 | c4fcb0496b204035:1 | test-only: a count or a fixture value, no credential |
| rust/cleartext-logging | sim/src/net.rs:881 | 2423b4dd95fcb0c7:1 | a consensus round number; simulator only |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_resume.rs:149 | 6832436c76723b63:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_resume.rs:747 | 6832436c76723b63:2 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_shadow_live.rs:152 | 70cbbeb46c72b751:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_shadow_live.rs:157 | b77954c8870b75e2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_shadow_live.rs:158 | e372c9ec6550fade:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_shadow_live.rs:159 | 4cba4ccddcf8f27b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_shadow_live.rs:321 | 93e05e70e0e2857a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_shadow_live.rs:326 | 6f2aa62e4eed9f8f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_shadow_live.rs:410 | 95d51f0abcfd5c8:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_shadow_live.rs:411 | 6f2aa62e4eed9f8f:2 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_shadow_live.rs:476 | d6cccf632efed4d3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/dev_shadow_live.rs:477 | 6f2aa62e4eed9f8f:3 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | bin/xone/tests/network_shadowfork.rs:46 | 559c73865fa23ae4:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/frame.rs:388 | 43895956e4106785:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/frame.rs:590 | af889eedbf35196a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/frame.rs:596 | 9d4b96b8ac4fce19:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/frame.rs:602 | 94633090f6aa978b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/frame.rs:628 | 121a37c8acdf1e76:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/frame.rs:644 | 5ae7c953aebb7772:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/frame.rs:716 | 312425e42d7913e9:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/frame.rs:824 | d2a68ab62c9b8717:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/frame.rs:884 | 8e752865434cf88:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/frame.rs:925 | b84edb053fc34aea:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/locals.rs:152 | 13eacdb8134e7b87:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/locals.rs:153 | a0fbb6f86d35b50e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/locals.rs:154 | 3116ad0a672536db:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/locals.rs:155 | 78bab641a37827f6:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/locals.rs:157 | 9d6913e9ae815126:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/locals.rs:159 | 1166b8a06fb3f62e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/locals.rs:160 | 8f6e9fe8524919c4:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/pending.rs:502 | 2234b53168a7968:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/pending.rs:712 | 7c5ca17e8351f3e5:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/src/txpool/pending.rs:717 | 9454a77a144eb337:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/archive_candidates.rs:148 | 774d9bd273babb29:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/audit_pool_events.rs:69 | daed5ee171e08a38:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/flood.rs:95 | e7cf6c4ec314cfd3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/flood.rs:98 | 7e0a623a5024d620:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/flood.rs:112 | b107f8f1021ad87b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/flood.rs:210 | 872973e7af71ba28:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/flood.rs:216 | 7f2dd5817216b537:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/locals.rs:61 | 60faeedc9871fb51:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/locals.rs:92 | b19d8d45abdbaf30:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/locals.rs:94 | 7a08bac98f9d3fec:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/locals.rs:113 | f34d8d050ece425e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/locals.rs:116 | 45c465fd298d652a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/locals.rs:127 | 738f30c6c61eec18:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/locals.rs:148 | 610d83a44d1eaeb2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/locals.rs:168 | f34d8d050ece425e:2 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/locals.rs:171 | 8c7302ba377229d0:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/locals.rs:181 | 2f735c0aebf92f26:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:75 | 9685d501c2da670:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:79 | fee4a477970fbb9a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:84 | d5cf9bc94abd41f4:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:95 | 30bec888ebd1048e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:106 | 9cb126030489c214:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:107 | a3b355e00aaeab4b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:126 | cafb105cc036fa05:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:127 | ba0b39070974d7e1:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:128 | 8526961eddc674d9:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:149 | f0cd703f9e5399a3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:150 | 7cde91e85f6fe1f0:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:155 | 83602ad637c928c3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:159 | 3b2c4c2c1c3ceadb:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:182 | 82e57206ed9c22d4:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:186 | 787eac96f7dea942:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:190 | 950a3390a0b29bea:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:230 | 7d0a33cc5386ede4:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:257 | 800f6f31bef9fab:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:258 | 3c3a46480e093:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:264 | 9ecd056973f13df9:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:265 | 8cefbd445a30d4fc:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:297 | 539ce877ff33f329:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:298 | ddd9f4c22466357c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:304 | 9ee23a4136c85e2e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:305 | 5792f39eb149de9a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:330 | 9da98b957b737971:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:342 | ab05257ff8c602e2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:345 | 6236466d695f692b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:348 | 8bd4702ace80d20:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:352 | 9ea9a130226029be:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:368 | a83dd3be950545cc:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:369 | df7051baf8224719:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:374 | a1306ac06a3ebf3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:378 | a4b3a09f73a5570b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:413 | 257899089398f32a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:418 | 8a71dd5b774a5270:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:419 | eddceceeaef04a08:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:424 | 455c6596f8d86811:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/producer_select.rs:453 | 3bb92b5d48200176:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/reorg.rs:75 | 68110574f0f7bf38:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/reorg.rs:129 | 55fc182fc203d85a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/reorg.rs:169 | c356dbf60cafd2e7:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/reset_touched.rs:118 | b70be400b524ddf9:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:71 | ae5845642c0c9ef9:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:96 | a45ed901398518a3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:103 | f6cd161e72eb0e34:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:108 | c6975742392726ab:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:124 | c82f03c455cfd15:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:130 | 9bcc5a534eb4eb64:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:134 | 3449fe4d38bf4424:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:140 | 1f6a91b5a13cc214:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:153 | 3d8f38446bb8b713:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:158 | 9a597a7ec7078c3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:164 | 12573f6023e1d7f7:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:170 | 21957d9da3a14d61:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:185 | aca6946321016d18:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:191 | 7011cb3b55cdcd84:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:196 | adf6d6b16eb56586:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:221 | a7645c5d50eed91c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:237 | 5e5a936b27ebed17:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:244 | bcce60ce86acc98e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:248 | 3d931618cd521cfe:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:277 | 59664adac1891e10:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:295 | 91f9a17cc424630f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:296 | f62447a8058ce2f0:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:325 | 28b8bbec7f790f82:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:327 | bfd1075446b03270:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:329 | 168d3f10e178e9ee:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:361 | b13953ec9aa6cda6:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:364 | ce034d6de8025a72:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:370 | 74beeccb07a18a8e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:416 | a90badf5eee8658a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:422 | d522d922498e8b7c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:425 | c0f1374170e747e4:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:437 | 4687bd7e524abf4d:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:438 | e8064f31b43f08aa:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:439 | 95de4e9fc223548d:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:463 | cb787b88fed0fd10:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:472 | 22591a09e849ff1f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:480 | 41cf15d0d63fb4fe:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:495 | a1c89586c3b6f8fe:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:502 | d844912f2d71dad0:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:513 | d50864716e86d8ad:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:514 | 5783b61b046a2834:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:515 | af6782697b83a2f3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:516 | 23c16a9d67c2db90:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:523 | bbffd3edfffec8e4:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:568 | d61d2a8ccb74453c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:569 | d33b3df3961bf835:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:607 | 4e6ae1def1e54e03:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:630 | c4f99f3cdcbe939d:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:635 | e8604fc61b0f9351:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/rules.rs:648 | 5ca4b0eb19f35139:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:93 | 628a4985229a1cf2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:125 | 53fd244050a17137:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:129 | 912ad331f0c1da73:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:133 | f6c1c755d80afad6:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:139 | 3aeca43c757387b6:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:151 | 2f671b315e98307:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:154 | 315e5872aa9cbba2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:163 | a03d8376b627044:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:167 | f1ba5ea33a15c626:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:175 | daab1d9de8c4526e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:180 | 779c013d51b0ad8e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:186 | 1fd0d3001d8de12c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:208 | e67f3754667faca5:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:226 | e8e65536007c4b66:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:232 | 4137997ad3087a12:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:245 | 388cd62f9cd97b4e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-builder/tests/setcode.rs:248 | a2ae249d70f17146:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:40 | 421c75e35a49b27c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:179 | 5bd33a621ca21c55:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:200 | 95cf16bb86eae0a4:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:217 | 8fe4f25799929f1a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:238 | d02a6e67a2431a6e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:248 | 49d66e14b86cdd11:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:271 | e225b4404bd3bc90:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:294 | e86debfd973abf48:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:312 | c6c7e32a243711ca:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:313 | d83d761b450a62e6:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:339 | 50a6d3831d45193f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:377 | db508c34a15b049b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:405 | 71ad8585b156b8fb:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:406 | 21aed63f73298cca:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:609 | e0c731f8019e3bb1:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:610 | e5f74ee6e6b6061e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:611 | 96495569bc774d89:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:749 | bf1781e2fd8cd5b9:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:761 | 25a833eec3f0a597:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:763 | ebdf34d28cae19ea:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:764 | 3ef37971573c2a15:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:769 | 8fdb2c3134585b05:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:801 | 16d30d2f8f3a8f80:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:809 | 55deb2446ba71f9d:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:821 | d0787bec5fa63b0e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:847 | 9a09a541595f7152:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:921 | 22e1aedc50437356:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:933 | 72adeedd4cd0a140:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:947 | e225b4404bd3bc90:2 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:960 | b108cd7f5c8eba30:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:972 | e8c364e3912c4ca3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:998 | e225b4404bd3bc90:3 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1007 | ba94ae423ce7f07:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1015 | 5267b065533f6223:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1035 | be1f7afb65460c2c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1060 | bc2bd594af271c9c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1084 | ce2671199037fa15:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1112 | e0c731f8019ced9b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1113 | 2b3c03f2173592d1:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1114 | f34081dc8b083d4:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1116 | 4147065c31c4d71:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1156 | 95c6b490164014a9:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1207 | 50a6d3831d45193f:2 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1235 | 5b23a7cac109e325:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1236 | 4758a64586c1747f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1274 | ce582ea635ea8da6:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1275 | 1fd879ac352b06ac:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1348 | 7d6ffc7066f84a33:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-consensus/tests/bft_machine.rs:1406 | 4b043f43d8aa792c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-evm/src/frame.rs:13 | df94993295d98325:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | crates/xone-executor/src/call.rs:554 | e7db6f2b60bc1103:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | crates/xone-executor/src/lib.rs:1128 | 652444a0c7c8f21e:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | crates/xone-executor/src/lib.rs:2167 | b3eaba6fb5462b3d:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | crates/xone-executor/src/lib.rs:2188 | f2ef6c661fdddb45:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | crates/xone-executor/src/simulate.rs:575 | 915aa0041cf1281d:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | crates/xone-executor/src/witness.rs:1000 | 9f96d650c01134ae:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-executor/src/witness.rs:1024 | 9f96d650c01134ae:2 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-executor/src/witness.rs:1093 | c893a73e43266520:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-net/tests/peers.rs:692 | 61803bd0fc78ae99:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-net/tests/peers.rs:717 | 94d399fa3b7b2345:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-net/tests/peers.rs:720 | e897b2aa78ba5a22:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-net/tests/peers.rs:728 | 9c57f80a019c72da:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-net/tests/peers.rs:737 | 65ad326850c79e68:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-net/tests/peers.rs:745 | 36e8f97fc5b12446:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-net/tests/peers.rs:755 | 94d399fa3b7b2345:2 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/bloat.rs:239 | 64602029367a70ce:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/export_genesis.rs:510 | 400f609017c1d94e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/export_genesis.rs:517 | 38c5f76650da7f82:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/export_genesis.rs:561 | d8e31ba214a6720e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/fixtures.rs:307 | 911974cc35627d4b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/fixtures.rs:318 | e058347725059254:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/fork.rs:1518 | 9c01945759e81fbd:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/fork.rs:1519 | f6b73e7e611ea323:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/chain.rs:3414 | 2aeb4e77279723e7:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/chain.rs:3415 | e038b7b440346d86:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/chain.rs:3505 | b00c14823d4d87ed:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/chain.rs:3507 | df86854ed9d057da:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/chain.rs:3510 | e85e390581a09b39:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/chain.rs:3519 | 489b0f739f2def84:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/chain.rs:3523 | b1599ec224623372:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1538 | ccdf764e64aa23be:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1539 | 46987b70ed291f66:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1540 | 765bc1e7a30dac4c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1562 | 1426132d3a8ca1d1:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1563 | 6162ba10d93f606a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1653 | 31e1e0fd66cde245:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1677 | a038f8e1ae1c2dc2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1757 | 64422803f31cdc72:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1758 | de3f9ce9d22a320b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1759 | 32595e9f7bb47fa3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1770 | afd1fe759a4cc74b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1771 | 3d207aa51ca5c886:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1772 | 2cb32ce97d3d2687:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1790 | 23b1369d010c4d50:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1791 | fb0431ee1c0fab0f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1792 | b460dd799d3dffe8:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1793 | 11da5359c612939e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1794 | 4bc0ec21d15eb08c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1833 | afd1fe759a4cc74b:2 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1834 | 5829953c4374276e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1835 | 1237dc4d6a78de31:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1848 | bbe90b04d841672d:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1849 | 2debf637f5beb117:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1850 | 17055072a413e6c1:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1851 | f29115f43df3674c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:1877 | 77ce07b657d081d:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:2061 | 4ab33f70f6ed63c2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/engine_sync.rs:2062 | e8973cfa0714609b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/hist.rs:1191 | 74f2d9490fef9f7e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/hist.rs:1192 | 45f0856d672aa9e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/hist.rs:1193 | 5e5476321ce0cd3a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/hist.rs:1200 | 300f14f918b339ac:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/hist.rs:1203 | ef71ed90ed224a50:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/hist.rs:1214 | b34a8fa5c6054f40:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/hist.rs:1217 | f88373b9f5d11849:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:39 | d20fe09c1806ba98:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:221 | a7357c4560c2e8ed:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:224 | 1ac5d3b56a97fd2f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:229 | 29fdef9db9a3b94f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:235 | bf2353ee51cb6576:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:242 | 1ac5d3b56a97fd2f:2 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:248 | 3eabcab371a85144:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:265 | ee26347ba458777:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:266 | 83d841fccbb69616:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:267 | 815efa19aef6c1e5:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:318 | b5fd899ac6649b24:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:321 | 87edd9d91f22cfaf:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:324 | 9dd4142822b2a6f0:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:328 | 78a66eb63134b50b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:333 | 1e7c31aa9628e237:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:360 | 88eb12a2f2735490:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:366 | f38700c7a3baec9:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:372 | 9fb2281e97b79f63:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:387 | 12ee0127a522c4bc:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:391 | 2aa629c799f54f3f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:399 | cf6522e78331ba25:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:406 | 5cd575fa791cb050:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:410 | fc0301b5c977f0a1:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:417 | 20526a10b7de5970:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/pool_blob_tests.rs:542 | 8b75e1a3ff79daf4:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/producer.rs:1652 | 6c7c6c5a013a02d7:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:190 | b1ff0966dc31c0a7:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:192 | 60d6f83ff9aade8a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:237 | dc2d2c07b7a3168c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:239 | b49a1ac7d8aa3cec:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:243 | 13dcc56ddfe589c5:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:244 | 8bfa068b138b636d:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:245 | 55f5e31d1e7b2edc:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:270 | 4160fab7cf118c4e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:274 | a40c63a9403e22d7:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:277 | d03140eb1a0d2644:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:317 | db2b3b43d5d48e50:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:336 | de493d7bc92e094:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:344 | b844df3d7ed4c910:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:404 | 33bce461b8cd3dce:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:445 | 58e21df4c94a132c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:477 | 8793a2837134fdc3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:505 | 73bfce99e5bebb7a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:518 | 70a1193249a5cdc2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:537 | 302ccca8398554d:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:538 | 90c74ba8be38b7de:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:555 | 145933f632446ac2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:566 | e0e05281e24258b6:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:857 | 3fe4987da99487f8:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:1448 | 3e506ea10e7daa04:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/rpc_builder_tests.rs:1478 | 4fdbbb7cf5c6384b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/src/services/senders.rs:379 | aeb88d40b92b5a5c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/producer_plan.rs:28 | 79f0b4188cc7ce88:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/producer_plan.rs:36 | b47c116391330ceb:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/producer_plan.rs:47 | 31a1ef9587ed68ca:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/producer_plan.rs:51 | f51da94ef074b8c9:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/producer_plan.rs:54 | c9f347aada18339c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/producer_plan.rs:65 | f26c0370189beec7:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/producer_plan.rs:81 | 97d6f9c3fd7fee72:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/producer_plan.rs:98 | 60904c75a75ec311:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/producer_plan.rs:153 | f02a190f0ab4db63:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/producer_plan.rs:174 | 43493ecfaf0f3afe:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/rpc_txforward.rs:153 | e7c423ef3c879550:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/rpc_txforward.rs:170 | a31366dac7330d2c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/rpc_txforward.rs:187 | a12bed5ca70c1fc6:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-node/tests/rpc_txforward.rs:205 | e7c423ef3c879550:2 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/src/focil.rs:153 | e376194409491585:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/src/focil.rs:160 | 9cd519d99e185f00:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/src/focil.rs:166 | 7b0c0fe24cc952ab:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/src/focil.rs:174 | b61bcd8bd972704f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/src/focil.rs:180 | a16c1801c5aac561:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/src/focil.rs:188 | 3b23f8e0e451c447:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/src/focil.rs:197 | 132d678cd67de35a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/src/focil.rs:205 | 57d52fdd647eebcf:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/src/focil.rs:218 | 81594d4bb8890c9e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/src/focil.rs:221 | caa27bc2ec7dfcc2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/tests/rpc.rs:223 | 5ec4e0c82a1ae5c9:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/tests/rpc.rs:235 | a022bd2dd009b573:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/tests/rpc.rs:278 | 7c5fb65475d35af0:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/tests/rpc.rs:332 | 41e47e6ccbfd23d9:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-rpc/tests/rpc.rs:865 | 15240c34c39d5bbe:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-signer/tests/keys.rs:20 | f8cb39828ad71b2e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-signer/tests/keys.rs:34 | 1d0167e0cab9034c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-signer/tests/keys.rs:81 | 46f84c8a4349768d:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-signer/tests/keys.rs:196 | 797c8649dcdad9e2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-signer/tests/keys.rs:223 | 948e75cf98114456:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-signer/tests/keystore_intake.rs:12 | 6291566e42a74266:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-signer/tests/leak.rs:51 | b9fee2c494ad9987:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-snap/src/access.rs:436 | 9df13c7e257a1dcf:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-snap/src/access.rs:437 | 59320b6f66eed1bb:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-snap/src/access.rs:438 | cdd752bdcd61c969:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-snap/src/access.rs:498 | 20ccf98eedf8faf3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-snap/src/access.rs:499 | 5b1eaef89856d267:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-snap/src/access.rs:500 | c265adc63aed078f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-snap/src/access.rs:501 | 2bd0dc6a3b842db1:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-snap/src/access.rs:524 | e4a92638ef3a904d:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-snap/src/access.rs:525 | d08edd2969e5c878:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-snap/src/access.rs:526 | 56732736ad18d739:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-state/src/trie.rs:583 | 6d33ebd8bd08abd1:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-state/src/trie.rs:594 | 936956bedcbd807f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-state/src/trie.rs:613 | b844d38967bf6b9f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-state/tests/recreation.rs:61 | f3f64398e9d2643c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-state/tests/recreation.rs:66 | 2cb6dbcad61e2cd2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-state/tests/recreation.rs:68 | cfc4bd9750ed703e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-state/tests/recreation.rs:72 | f6edd9e38f292842:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-state/tests/recreation.rs:76 | 4b56866530b4ee3:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-state/tests/recreation.rs:79 | 4861701740893b67:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-state/tests/recreation.rs:114 | ec44d818bc020473:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/diskflat.rs:1054 | 87a48ca751387d69:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/diskflat.rs:1058 | a1896a26fd04e0c0:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/diskflat.rs:1142 | f0263a6f2c2bf6ab:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/diskflat.rs:1149 | 2750911ef391155c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/diskflat.rs:1150 | b4309010c69030b:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/diskflat.rs:1159 | b4525bffd76fb37f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/diskflat.rs:1181 | 7643e540a1983909:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/diskflat.rs:1194 | f2521d7c47d00645:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/diskflat.rs:1198 | 91b68f63ab7aa684:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/diskflat.rs:1216 | 1596cb9054e4e141:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/mod.rs:5418 | 110160fd3fab0cf7:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/mod.rs:5419 | 5ab6e31f859be00c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/mod.rs:5420 | e49c8108a65c7f99:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/mod.rs:5430 | 98d4dfb7ebbdd68c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/mod.rs:5434 | e86475d12268629a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/src/mdbx/mod.rs:5440 | 6901d21306c79727:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:236 | 6d99460bf848370f:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:255 | 6d99460bf848370f:2 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:280 | cbe610b6d625a635:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:301 | 498da32aaa5c8939:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:330 | 14d8e2efde19386e:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:359 | 4260cccabe63b02c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:370 | 57fd2072fd638b11:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:380 | 438bc480abfe7b3c:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:404 | ded972146e4498be:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:444 | 2d93f3b053d7441a:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:445 | a912bc1fe186ed41:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:460 | 54247a51c465cca7:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:504 | a0dcd37acf8b0ea6:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | crates/xone-sync/tests/follow.rs:527 | 9c75ec9d25170ed2:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | labs/pq/src/main.rs:21 | c2ef3392ae1e6e39:1 | benchmark key and salt in the post-quantum lab; never a real key |
| rust/hard-coded-cryptographic-value | labs/pq/src/pcbench.rs:37 | 88cfa0c4e1b76c89:1 | benchmark key and salt in the post-quantum lab; never a real key |
| rust/hard-coded-cryptographic-value | labs/pq/src/pcbench.rs:183 | 3224b54e2eaa9693:1 | benchmark key and salt in the post-quantum lab; never a real key |
| rust/hard-coded-cryptographic-value | sim/src/net.rs:796 | 3ee8b7aca40a70ff:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | sim/src/net.rs:1258 | 15d413dc6418e11d:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | sim/src/net.rs:1271 | a585af346ce135c7:1 | account or transaction nonce counter, not a cryptographic nonce |
| rust/hard-coded-cryptographic-value | spikes/wide-balance/tests/encoding.rs:48 | 816f986a42cab284:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | spikes/wide-balance/tests/encoding.rs:51 | 7c988bc035a5ce92:1 | test vector or fixture in test code |
| rust/hard-coded-cryptographic-value | spikes/wide-balance/tests/encoding.rs:57 | 9bfb1889465986c4:1 | test vector or fixture in test code |
| rust/log-injection | bin/xone/src/cmd/rpcdaemon.rs:343 | 2c51bc2956ae83c1:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/cli.rs:594 | ab2f1699bfbd8895:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/cli.rs:598 | 999bbbf278532544:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/cli.rs:692 | 70cff4023f0bfd37:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/cli.rs:700 | f8d64d9684e20231:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/cli.rs:761 | 9274bb6bab9a9854:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/cli.rs:762 | 4978e5d9a87ea07:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/cli.rs:765 | dc27a3d0219c47a1:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/dev_resume.rs:727 | fe58df3609cbfa50:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/dev_resume.rs:728 | 724322cfb8d38b9f:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/dev_resume.rs:758 | 3c2dad7bdd3e9d6e:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/dev_resume.rs:764 | 73c24626ed299483:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/dev_shadow_live.rs:190 | d29303b557ec8199:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/dev_shadow_live.rs:195 | 1f1e1b8daedf869b:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | bin/xone/tests/dev_shadow_live.rs:248 | bfbde93f85149f53:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/src/services/mod.rs:1602 | 6f251aff12cfae4a:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/src/services/mod.rs:1603 | 925e7ac5393051dc:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/src/services/snaprpc.rs:866 | ef7dd23dd672ef6c:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/src/services/snaprpc.rs:1048 | 5832b1f7cffef743:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/src/services/snaprpc.rs:1051 | ffd64cbec7c60c09:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/src/services/snaprpc.rs:1180 | ebfb8e54892a908b:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/src/services/snaprpc.rs:1181 | cdb572a2629a39e0:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/src/services/snaprpc.rs:1215 | 26ea1ab000d29e8d:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/src/services/snaprpc.rs:1216 | 4006d60cacab98a3:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/src/ui.rs:313 | 158e03ff7aa9deaf:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/tests/common/mod.rs:117 | 9d24b0b2758ad95a:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/tests/rpc_security.rs:73 | d079fd763711fe0c:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-node/tests/rpc_security.rs:74 | ebd121b6c4c3c519:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2621 | d8b456977532d604:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2632 | ec061c443ec41807:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2639 | e178805fbd087924:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2682 | 6551c39accda3dc2:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2692 | d13af28dedc53579:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2693 | 36bba0cad18c81e2:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:2740 | 6273caf2de0183a4:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3100 | 21a077e6c7ef1afa:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3102 | d96131d8c1f53ce1:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3110 | 47b1c64d323ce1cf:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3118 | 942d2da36e4f4bba:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3351 | 6c4abfe3bdee0198:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3352 | c57d069f5ec0569f:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3363 | 433a5842f8f416bd:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3373 | 6f2f666f6f27d09b:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3385 | 63495b3c6efe007a:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3568 | 6b5cee3883fc2dae:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:3569 | a872f2081305c6f8:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:5143 | 95a8a6a189ab9966:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6645 | a6d1926b547f267a:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6647 | fd6dce0c839551e0:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6667 | e13db22ae96388c1:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6694 | 33fdf435c685633a:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6719 | bffca7048c482043:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:6745 | 3af46f3154bb3f60:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-rpc/tests/rpc.rs:9848 | 222b2ebe17a7675a:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-signer/src/custody.rs:1104 | e666fc13edd8ca5a:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/log-injection | crates/xone-signer/src/custody.rs:1113 | ea2845aca4eae1ea:1 | test-only assertion: the logged value is a reply from the test's own local server |
| rust/unsafe-deserialization | bin/xone/tests/verify_stateless.rs:156 | f0023a863fb49240:1 | test-only helper in an integration test |

## Runs

| Date (IST) | Run | Bundle | Language | Results | Error level |
|---|---|---|---|---|---|
| 2026-11-29 | | 2.27.6 | rust | 563 | 38 (all test-only; dismissed above) |
| 2026-11-29 | | 2.27.6 | actions | 0 | 0 |
| 2026-12-01 | triage-1201 | 2.27.6 | rust | 571 | 0 undismissed (54 log-injection, 1 unsafe-deserialization, 76 cleartext-logging, 440 hard-coded-cryptographic-value; 553 line-keyed rows) |
| 2026-12-01 | main-1201 | 2.27.6 | rust | 574 | 0 undismissed (56 log-injection, 1 unsafe-deserialization, 77 cleartext-logging, 440 hard-coded-cryptographic-value; 556 rows). 3 new since triage-1201, all in the custody service: 2 test-only log-injection in `custody.rs` tests, 1 cleartext-logging of a file owner uid in an error text |
| 2026-12-01 | main-1201 | 2.27.6 | actions | 0 | 0 |

## SARIF digests

`codeql-sarif.sha256` holds two digests per SARIF:

- `file`: sha256 of the SARIF bytes.
- `results`: `python3 -I ci/codeql_triage.py --digest <file.sarif>`, the sha256 of the sorted rule, path, line and fingerprint of every result. It does not depend on where the tree was checked out, so a new run on the same tree with the same bundle can be compared to it.

triage-1201 is the tree the line-keyed rows were reviewed against; main-1201 is main after the release-readiness merge, the tree this re-key was made on. The triage-1201 SARIF from that review was not kept. Its digests here are from a regenerated run (2026-12-01, same tree, CodeQL 2.27.6, security-extended, build mode none). It reproduces that review's numbers: 571 Rust results, every one matched by the 553 line-keyed rows, and no row left unused. Its file digest is of the regenerated file, not the original: the SARIF records the checkout's absolute path in extractor notes, so the bytes depend on where the tree was checked out.
