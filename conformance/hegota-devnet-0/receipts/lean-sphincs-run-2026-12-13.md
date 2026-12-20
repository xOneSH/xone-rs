# leanSPHINCS account proofs on Hegotá devnet-0: exact-build run of 13 Dec 2026

**Status: run done; rows below marked OPEN stay open.** This note reports one run of the pinned proof path on one exact build against an independent reference client. It changes no verifier, gas figure, address, fork or chain profile. It does not claim XDC or Mainnet readiness. It replaces no earlier receipt: [lean-sphincs.md](lean-sphincs.md) holds the 12 Dec run.

## 1. Build and pins

| Item | Value |
|---|---|
| xOneRS source | the commit of the branch that added this note (commit id not published; later commits of the branch add this note and its data files only) |
| Binary | `xone/v0.2.21-(commit prefix not published)-13122026/linux-x86_64/rustc1.100.1`, SHA-256 `10f44f6b460d2bbc13146de2d0f9dfe9c2e28db572f27b823edff3caad50b367` |
| Build | `cargo build --locked --release -p xone --bin xone`, default features, the shipping profile (thin LTO, `codegen-units = 1`, stripped), 829 s, one build at a time |
| Effective executor | `revm` for every case. `xone evm blocktest --exec.backend evm2` reports 0 transactions on evm2 for each of the 30 cases (2 or 8 on revm, per case). **evm2 is not exercised.** |
| Fixtures | `tests-hegota-devnet@v0.1.0`, `fixtures_hegota-devnet.tar.gz` SHA-256 `481361a8c4e6accde005a3bf47bd14576a31c9dc331aa5d7bc9533c41a6e1f39` (equal to `release_sha256` in `manifest.toml`), source `ethereum/execution-specs@58942c65` |
| EIP-8141 / leanSPHINCS pins | `2a8d5a46` / `e03316df`, as in `manifest.toml` (`eip8141_commit`, `lean_sphincs_commit`) |
| Reference client | the image tag `hegota-devnet-0` of the manifest, index `sha256:7a4400ebb31247409df23b66da9c9bd9695cee519631315d7f198df3bf4867a5`, commit `94a7e8fa45a7`; node binary SHA-256 `68ca3f9479321bb6afd8fb8a6ab9174b7dbb124b35ef44d3c91580b7c218850a` (version `1.17.12-unstable-94a7e8fa-20261212`, go1.27.5); the per-case tool was built from the same commit, SHA-256 `391c478d70b43f4df7af3dd37609eea9b46ff45cb1fbd778aae673b547acb76d` |
| Pinned digest in `manifest.toml` | `18e6a2c3…a958` (commit `e49c0b6`) carries the earlier leanSPHINCS profile; it was not re-run. That comparison stays **OPEN** (tracked as an open item) |
| Genesis | synthetic: chain id 1, all forks at 0 except `bogotaTime` 0 or 1000, pre-state of case P-10, genesis hash `0x36d9e978ac7b32e15d84b594d0dc2c5f1c0e3a944db70910aadebb44c0d0a9f3` on both clients |

## 2. Known answer and the pinned constants

- Known answer: `frame_sphincs::tests::the_known_answer_verifies_and_a_flipped_bit_does_not` passes 1/1 on the build's source tree. Its 36-byte message does not end in four zero bytes, so it cannot be sent as a transaction; the fixture proofs below take that path.
- Each of the 29 distinct proof transactions has a `0x81a3` PROOF frame of 5,746 bytes (key `keccak256(pk)` 32, message 32 or the zero word for the sighash claim, key 36, signature 5,646), checked by `hegota_leansphincs_proof_cases`. The verifier charge is 21,200 gas, plus 100 for the warm entry access: the frame receipt shows 21,300 (`0x5334`) apart from the transaction total of 539,488 gas (`0x83b60`) in P-10.

## 3. The 30 cases, per-case raw outcomes

Each case ran as a single-case fixture, in state and blockchain format, on both clients (120 runs). Result: **30 of 30 match the expected outcome on both clients**. The state-format post root of `xone`, the reference tool and the fixture are equal in every case. The blockchain-format run passed in every case on both clients. Raw rows: [lean-sphincs-cases.tsv](lean-sphincs-cases.tsv) (SHA-256 `7337613027652eb7d211c3364f2932bc43f2a66fd85cee2ac0acd1ab2439f333`). Committed copies of the 30 fixtures with their provenance: `conformance/vectors/statetest/hegota-leansphincs/`.

| ID | Class | Fixture ID (tests-hegota-devnet@v0.1.0, Bogota) | 0x81a3 data/pk/sig/frame gas | Expected | xone actual (reason) | Reference actual (reason) | Post root |
|---|---|---|---|---|---|---|---|
| P-01 | positive | `test_protocol_verifier_claims[state_test-leansphincs-counter]` | 5746/36/5646/21,300 | included | included | included | equal |
| P-02 | positive | `test_protocol_verifier_claims[state_test-leansphincs-valid]` | 5746/36/5646/21,300 | included | included | included | equal |
| P-03 | positive | `test_protocol_verifier_claims[state_test-leansphincs-second_counter]` | 5746/36/5646/21,300 | included | included | included | equal |
| P-04 | positive | `test_protocol_verifier_claims[state_test-leansphincs-top_leaf_3ffff]` | 5746/36/5646/21,300 | included | included | included | equal |
| P-05 | positive-gas-exact | `test_protocol_verifier_gas[state_test-exact-leansphincs]` | 5746/36/5646/21,300 | included | included | included | equal |
| P-06 | positive-gas-surplus | `test_protocol_verifier_gas[state_test-surplus-leansphincs]` | 5746/36/5646/31,300 | included | included | included | equal |
| P-07 | positive-wallet-attests | `test_account_attests_hash[state_test-scheme_leansphincs-case_valid]` | 5746/36/5646/21,300 | included, wallet stores 0x1626ba7e | included | included | equal |
| P-08 | positive-verifier-code-ignored | `test_proof_frame_ignores_code_at_verifier[81a3-state_test-valid_proof_rejecting_code]` | 5746/36/5646/21,300 | included | included | included | equal |
| P-09 | positive-hasclaim | `test_hasclaim_leansphincs_key[state_test]` | 5746/36/5646/21,300 | included | included | included | equal |
| P-10 | positive-node-run-tx | `test_calldata_floor_prices_proof_frames[81a3-state_test-floor]` | 5746/36/5646/21,300 | included | included | included | equal |
| N1-01 | invalid-proof | `test_protocol_verifier_claims[state_test-leansphincs-flipped_randomizer]` | 5746/36/5646/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N1-02 | invalid-proof | `test_protocol_verifier_claims[state_test-leansphincs-flipped_fors_secret]` | 5746/36/5646/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N1-03 | invalid-proof | `test_protocol_verifier_claims[state_test-leansphincs-flipped_last_byte]` | 5746/36/5646/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N1-04 | invalid-proof | `test_protocol_verifier_claims[state_test-leansphincs-zero_signature]` | 5746/36/5646/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N1-05 | invalid-proof | `test_protocol_verifier_claims[state_test-leansphincs-root_bit143]` | 5746/36/5646/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N2-01 | wrong-size | `test_protocol_verifier_claims[state_test-leansphincs-short]` | 5745/36/5645/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N2-02 | wrong-size | `test_protocol_verifier_claims[state_test-leansphincs-long]` | 5747/36/5647/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N2-03 | wrong-size | `test_protocol_verifier_claims[state_test-leansphincs-signature_alone]` | 5710/36/5610/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N3-01 | other-action-or-key | `test_protocol_verifier_claims[state_test-leansphincs-other_msg]` | 5746/36/5646/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N3-02 | other-action-or-key | `test_protocol_verifier_claims[state_test-leansphincs-other_key]` | 5746/36/5646/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N3-03 | other-action-or-key | `test_protocol_verifier_claims[state_test-leansphincs-other_public_key]` | 5746/36/5646/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N4-01 | failed-claim-wallet-refuses | `test_account_attests_hash[state_test-scheme_leansphincs-case_other_hash]` | 5746/36/5646/21,300 | included, wallet refuses (no 0x1626ba7e) | included | included | equal |
| N4-02 | failed-claim-wallet-refuses | `test_account_attests_hash[state_test-scheme_leansphincs-case_other_key]` | 5746/36/5646/21,300 | included, wallet refuses (no 0x1626ba7e) | included | included | equal |
| N4-03 | failed-claim-wallet-refuses | `test_account_attests_hash[state_test-scheme_leansphincs-case_other_account]` | 5746/36/5646/21,300 | included, wallet refuses (no 0x1626ba7e) | included | included | equal |
| N4-04 | failed-claim-wallet-refuses | `test_account_attests_hash[state_test-scheme_leansphincs-case_sig_hash_claim]` | 5746/36/5646/21,300 | included, wallet refuses (no 0x1626ba7e) | included | included | equal |
| N4-05 | failed-claim-verify-frame | `test_account_rejects_other_claims[state_test-scheme_leansphincs-forger_other_key]` | 5746/36/5646/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: VERIFY frame failed) | refused (invalid frame execution: VERIFY frame failed) | equal |
| N4-06 | failed-claim-code-at-verifier | `test_proof_frame_ignores_code_at_verifier[81a3-state_test-invalid_proof_accepting_code]` | 5746/36/5646/21,300 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N5-01 | insufficient-gas | `test_protocol_verifier_gas[state_test-one_short-leansphincs]` | 5746/36/5646/21,299 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N5-02 | insufficient-gas | `test_protocol_verifier_gas[state_test-no_budget-leansphincs]` | 5746/36/5646/0 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |
| N5-03 | insufficient-gas | `test_protocol_verifier_charged_in_each_proof_frame[81a3-state_test-one_short]` | 5746/36/5646/21,299 | refused: TYPE_6_INVALID_FRAME_EXECUTION | refused (invalid frame execution: proof frame claim does not hold) | refused (invalid frame execution: proof frame claim does not hold) | equal |

Of the 20 negative cases, 16 are refused by both clients with a named reason (`invalid frame execution: proof frame claim does not hold`; for N4-05 `VERIFY frame failed`). The other 4 (N4-01 to N4-04) are valid transactions that both clients include; the wallet stores no `0x1626ba7e` and the post roots equal the fixture. No decode or setup failure is counted as a pass: each refusal carries the expected EEST name `TYPE_6_INVALID_FRAME_EXECUTION`.

## 4. The whole Bogota fixture set on the exact binary

Every file under `state_tests/for_bogota`, `blockchain_tests/for_bogota` and `blockchain_tests/for_amsterdamtobogotaattime15k` ran through `xone evm statetest --state.eth` or `blocktest --state.eth`, one file at a time. No case was skipped or unreadable, no file exited non-zero.

| Directory | Files | Cases run | Passed | Failed | Files naming `81a3` | Cases in those files |
|---|---|---|---|---|---|---|
| `state_tests/for_bogota` | 211 | 1,794 | 1,794 | 0 | 47 | 728 |
| `blockchain_tests/for_bogota` | 228 | 1,847 | 1,847 | 0 | 59 | 979 |
| `blockchain_tests/for_amsterdamtobogotaattime15k` | 12 | 83 | 83 | 0 | 2 | 54 |

The "files naming `81a3`" columns count files whose bytes contain the address, not independent verifier runs. Per-file rows: [lean-sphincs-suite-files.jsonl](lean-sphincs-suite-files.jsonl) (SHA-256 `8899a4415945d29e2a676500392c3d6f35d5549c5c5f158d5687087bfd756da1`), totals: [lean-sphincs-suite-totals.json](lean-sphincs-suite-totals.json). The `blockchain_tests_engine`, `blockchain_tests_engine_x` and `transaction_tests` directories were not run (Engine and Hive are tracked separately).

## 5. Isolated node lifecycle

Two local nodes, each with loopback only, no peers (`net_peerCount` 0), no discovery, a temporary data directory, and the Engine API driven by a script (no consensus client). Same genesis, same case P-10 transaction (canonical ID `0x19ecea9d83c0aaf34f795998c86594e9a8c0e51fadfb23f519337bd2b31df05e`).

**Run A, `bogotaTime = 0`:**
- RPC accepted the transaction on both clients; pool pending 1 on both.
- `xone` built block 1 (`fcuV4`/`getPayloadV6`) with the transaction; `newPayloadV5` returned `VALID`. Head `0x1ea6a5c18b80bed72ac454cc66102ea7299ecff1b9889b78f4318f9d659e198d`, state root `0x6ac06f638ba4f8874cc957811f4c714f99e2b62aef1d75c5fbeeed2b0aa58b11`, receipts root `0xa3948192b1ea0560c3db20f7930097e6ddd249d37dbf39a5a024b6fa8ba630ac`, transactions root `0x82e592412c82aba73b52e26615d2567150f61b3ee78045bddd0a0194df5ddb2a`. All equal the fixture block.
- Receipt: status 1, gas used 539,488 (`0x83b60`), no logs; frame gas 3,100 / 21,300 / 100 / 398,552.
- The reference node imported the block of `xone` as `VALID`, followed it, and returned the same hash and roots and an identical 16-field receipt (0 fields differ). `xone` imported the empty block of the reference as `VALID`. The reference builder left the zero-tip transaction pending (it raises a zero price limit to 1), so the comparison uses the import of the block of `xone`.
- Pool refusals, three copies of the transaction with one proof byte changed (signature hash unchanged): signature byte 100, last signature byte, public-key byte 5. Both pools refuse all three, `xone`: `frame transaction rejected: proof frame claim does not hold`; reference: `invalid frame execution: proof frame 1 claim does not hold`. Pool pending stays 0.

**Run B, `bogotaTime = 1000`, blocks at 999, 1000 and 1001:**
- Before the fork the pool refuses the type-6 transaction on both clients (`transaction type not supported: type 6 rejected, pool not yet in Bogota`), also with the head at 999.
- With the head at 1000 (the first Bogota block) both pools accept the same transaction (pending 1 on both). This closes the row "pool acceptance at and after the fork" of the 12 Dec note for head 1000; a head at 1001 was not tested separately.
- `xone` included the transaction in the block at 1001: status 1, gas used 539,488, state root `0x8be312e6e2add09fb348d0b743424d656757b6fff5b708d5c2798c83c61f1a6e`, same receipts and transactions roots as run A. The reference node imported all three blocks of `xone` as `VALID`, with the same hash, state root, receipts root, transactions root and access-list hash for the head, and an identical 16-field receipt. `xone` imported all three blocks of the reference as `VALID`.
- Block-level boundary: the committed fork-transition test (`F-01`) imports the block at 14,999 and the activation block at 15,000, where the same `0x81a3` is an ordinary account before the fork and a verifier from the activation block. It passes on `xone`. The re-timestamped block-at-999 control of the 12 Dec run was not repeated; P-05 under Amsterdam is refused as `transaction type 0x6 is not supported` by `hegota_leansphincs_proof_cases`.

Raw logs of both runs (RPC requests and answers, node logs, payloads, genesis) were kept with the run and are not committed here (about 600 KB).

## 6. Gates run on the build

`cargo test -p xone --bin xone` 182/182 (default features; the new tests `hegota_leansphincs_proof_cases` and `leansphincs_verifier_across_the_bogota_fork` pass, also with `--no-default-features --features jemalloc`); `xone-evm` `proof_frames` 15/15; `xone-evm` `evm2_bogota` 9/9 with `evm2-backend`. Five mutations, each failing a new test with exit 101 and restored byte for byte: verifier gas 21,200 to 21,199; the key binding disabled; `0x81a3` removed from the Hegotá verifier set; the type-6 fork gate moved to type 7; the four-zero-byte message suffix cut to three.

## 7. OPEN rows and findings

1. **Independent review:** not done here. Open until a reviewer reads this note.
2. **Pinned reference digest of `manifest.toml`** (`18e6a2c3…a958`): not comparable at this profile and not re-run. The exact `lean-sphincs` commit inside the reference build was not compared directly.
3. **evm2:** proof-profile frame transactions run on revm only; evm2 is not covered. The help text of `xone evm blocktest` and `xone bench sync` said frame transactions run on evm2 too; it now says they stay on revm.
4. **Not run:** Engine and Hive fixtures, consensus-client pairing, wallet lifecycle, account migration. A pool head at 1001 was not tested separately.
5. **Old frame-account cases:** the earlier mapping stands; `pq_frame_account_fixtures` (11 cases) passes on this build.
