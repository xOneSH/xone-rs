# `xone evm statetest` runs on the pinned EEST release

## 2026-11-15, EEST v5.4.0 `fixtures_stable.tar.gz`, `fixtures/state_tests`

- Release: `ethereum/execution-spec-tests` tag `v5.4.0`, asset `fixtures_stable.tar.gz` (257,344,946 bytes), sha256 `92cf1b47ad12fb27163261fc3c1cea5df72439cab507983d06b56c94f8741909`. Fetched read only with `gh release download`, unpacked in its own directory.
- Command: `xone evm statetest <dir>/fixtures/state_tests` (debug build of this branch, 2 min 20 s). The runner uses the exact signed `txbytes` of each EEST post entry, runs it on the t8n executor path and compares the state root and the logs hash.
- Files: 2,681. Cases run: **1,645**. Passed: **1,639**. Failed: **6**.
- Cases the build cannot run (counted, never passed): Berlin 1,249, Istanbul 608, London 1,504, Paris 1,564, Shanghai 1,745, Cancun 16,847, Prague 18,869 (unsupported fork: this build runs Frontier to ConstantinopleFix); 8 that expect a transaction exception.
- Failures, all `tests/frontier/precompiles/test_precompile_absence.py`, for Byzantium and for ConstantinopleFix, each of `empty_calldata`, `31_bytes`, `32_bytes`. **Documented XDC skips, confirmed against the pin** (`XDCIndia/go-ethereum` `6fc8e8c2`):
  - The test calls every address from 0x09 to 0xff (249 calls in the pre-state code of the fixture) and requires that none runs a precompile.
  - On an XDC chain before `TIPXDCXMinerDisable`, geth-XDC picks `PrecompiledContractsXDCByzantiumXDCx` for Byzantium and every later fork below Istanbul (`core/vm/contracts.go:277-280`): the Byzantium set plus four XDCx precompiles at 0x1e, 0x28, 0x29 and 0x2a (addresses `core/vm/contracts_xdc.go:133-136`, the set `:173-177`, built `:202`).
  - Four of the 249 addresses therefore hold a precompile on XDC rules and none does on Ethereum rules. xOne's executor has the same set (`crates/xone-evm/src/precompiles.rs`, XDCx addresses at `:25-26`; the precompile-set vectors of `crates/xone-evm/tests/vectors.rs` equal geth at every fork row), so xOne is right and the Ethereum fixture is the one that does not apply. geth-XDC with XDC rules would fail the same six cases.
- Not run: typed (EIP-2930, 1559, 4844, 7702) transactions, forks from Istanbul on (needs an Ethereum-rules mode or `--state.xdc`), blocktest.

## 2026-11-15, same release, with `txbytes` and the expected exceptions run

Correction to the run above: the runner of that run signed every transaction itself from `secretKey` (legacy only); the `txbytes` support the notes describe was not in the code. This change adds it, and runs the `expectException` entries instead of skipping them (they pass only if the transaction is rejected and the state root is the untouched pre-state's).

- Same release and sha256. Files 2,681. Cases run **1,653**, passed **1,647**, failed **6** (the same `test_precompile_absence` cases, documented XDC skips above).
- The 8 new cases are the typed-transaction ones of the supported forks: `test_eip2930_tx_validity` (`TYPE_1_TX_PRE_FORK`) and `test_eip1559_tx_validity` (`TYPE_2_TX_PRE_FORK`) for Frontier, Homestead, Byzantium and ConstantinopleFix. xOne rejects a type 1 and a type 2 transaction before their forks with the state untouched. They are the only type 1 or type 2 entries of those forks in the release; every other typed entry (type 1: 2,446, type 2: 2,318, type 3: 1,883, type 4: 612) belongs to Berlin or later, which this build does not run.
- Committed copy of the two Byzantium cases: `conformance/vectors/statetest/typed-tx-before-fork.json`, test `typed_transactions_before_their_fork_are_rejected_with_the_state_untouched`.
- Skipped, counted: unsupported forks Berlin 1,249, Istanbul 608, London 1,504, Paris 1,564, Shanghai 1,745, Cancun 16,847, Prague 18,869 (no expect-exception skips remain).

## 2026-11-26 IST, ethereum/tests `c67e485f`, merge by total difficulty

- `python3 conformance/ethtests/run.py <xone> --jobs 6`, local release build. 10 suites, **155,260 cases run, 155,260 passed, 0 failed**; allowlist empty.
- TransitionTests: 21 of 21. The 3 `ArrowGlacierToParisAtDiffC0000` cases now run: the runner finds the block where the parent's total difficulty reaches the TTD (every branch of these fixtures crosses at the same height) and puts the merge there; a zero-difficulty block before it is refused (`IMPORT_IMPOSSIBLE_PARIS_WRONG_POS`).
- Skipped, never a pass: the `Constantinople` network (EIP-1283) 21,666; `sealEngine` `Ethash` 105.

## 2026-11-26 IST, ethereum/tests `c67e485f`, first full run

- `python3 conformance/ethtests/run.py <xone> --jobs 12`, a release build of xone, shared build machine, nice 15 / ionice idle. The runner and the suites are in `conformance/ethtests/README.md`.
- 10 suites, **155,257 cases run, 155,257 passed, 0 failed**. The allowlist is empty and `allow_max` is 0. No fixture is skipped as broken: geth's "Broken tests" files (75 cases) all pass with EIP-7610.
- TransitionTests: 18 of 18, with the `XToYAtN` networks and `HomesteadToDaoAt5` (the DAO fork).
- Skipped, never a pass: the `Constantinople` network (EIP-1283, never on mainnet) 21,666; `sealEngine` `Ethash` 105; `ArrowGlacierToParisAtDiffC0000` 3 (a merge by total difficulty; the runner switches forks by block number only).
- Before the fixes, same pin: 14,014 failed with the first runner, 1,889 after the runner fixes, 39 (all EIP-7610) when ethereum/tests first ran locally.

## 2026-11-26 IST, same `tests@v21.0.3` pin, after the fixes for the 79 failing cases

- `python3 conformance/eest/ci.py <xone> --jobs 8`, a release build of xone, shared build machine, nice 10 / ionice idle: 60 suite/fork rows, 189,198 cases, 189,198 passed, 0 failed. The allowlist is empty and `allow_max` is 0.
- Intermediate run, an earlier xone build (header rules plus the first mapper entries): 26 failed, all text-mapping gaps fixed by the next two commits.
- What the 79 were:
  - 27 `test_block_gas_limit_below_minimum`, Frontier to London: pre-Merge Ethereum headers had only the parent-link check. They now get gas used ≤ limit, the 1/1024 limit band with the 5000 floor, the London base fee (none before London), timestamp after the parent and at most 32 bytes of extra data. The proof-of-work difficulty and ommers stay unchecked.
  - 1 London `test_invalid_header` `field_base_fee_per_gas`: the same pre-Merge base-fee rule.
  - 2 Amsterdam slot-number cases: an Amsterdam header must carry `slotNumber`, an earlier one must not.
  - 1 Amsterdam `test_block_gas_limit_below_minimum[minimum_minus_one]`: passes after this change; the commit that fixed it was not isolated.
  - 48 correct rejections with an unmapped error text (BAL size and hash, system contract without code, intrinsic gas above the cap, typed transactions before their fork, Cancun-transition blob fields).

## 2026-11-25 IST, execution-specs `tests@v21.0.3`, full EEST gate

- Release `tests@v21.0.3`, `fixtures.tar.gz` 944,748,649 bytes, sha256 `46bd48fb71a23da084218fe856fe442ab0c8d00c85c1c1aead0d2a965804fd24` (checked against `PIN`).
- `python3 conformance/eest/ci.py <xone> --jobs 8`, a release build of xone, shared build machine, nice 10 / ionice idle: 60 suite/fork rows, 189,198 cases, 189,119 passed, 79 failed, all 79 allowlisted. State tests: every case passes on every fork (Osaka runs 14,664, one fewer than v21.0.2).
- Before the blocktest harness read the fixture `blobSchedule` and the BPO/transition networks (same pin, an earlier xone build): 187,893 cases, 4,995 failed (4,952 of them Amsterdam blob cases), 13 directories ran no case.

## 2026-11-15, execution-specs `tests@v21.0.2` `fixtures.tar.gz`, `fixtures/state_tests`

- Release: `ethereum/execution-specs` tag `tests@v21.0.2` (published 2026-10-26), asset `fixtures.tar.gz` (939,189,561 bytes), sha256 `e2fa7ea2ea516459f9ab92284b2927892f318f4e1f78ca802cb05a6c3b479ed9`. Fetched with `conformance/eest/fetch.sh` (curl of the release asset, hash checked against `conformance/eest/PIN`). The tarball and extract are not vendored (gitignored).
- Command: `xone evm statetest conformance/eest/fixtures/state_tests` (debug build of this branch, 45 s, Asia/Calcutta). The runner uses each post entry's `txbytes` when present, runs it on the t8n executor path and compares the state root and the logs hash.
- Files: 10,686. Cases run: **8,389**. Passed: **8,383**. Failed: **6**. Exit 1 (the six failures below). Unreadable files: 0.
- Per supported `for_*` directory (each post document in this release holds one fork):

  | Directory | Files | Run | Passed | Failed |
  |---|---:|---:|---:|---:|
  | for_frontier | 48 | 812 | 812 | 0 |
  | for_homestead | 51 | 882 | 882 | 0 |
  | for_tangerinewhistle | 55 | 880 | 880 | 0 |
  | for_spuriousdragon | 65 | 960 | 960 | 0 |
  | for_byzantium | 103 | 2,331 | 2,328 | 3 |
  | for_constantinoplefix | 138 | 2,524 | 2,521 | 3 |
  | **supported total** | **460** | **8,389** | **8,383** | **6** |

- EEST names TangerineWhistle and SpuriousDragon; this build maps them to the existing EIP150 and EIP158 ladder rows so those cases run instead of being skipped.
- Failures, all `tests/frontier/precompiles/test_precompile_absence.py`, for Byzantium and for ConstantinopleFix, each of `empty_calldata`, `31_bytes`, `32_bytes`. Same six documented XDC skips as the v5.4.0 run above (XDCx precompiles at 0x1e, 0x28, 0x29 and 0x2a are active on XDC rules before `TIPXDCXMinerDisable`; the Ethereum fixture assumes they are not). Observed state roots: empty_calldata `0xb70ef3f57cb08a17afec232823dd09f9bab66f7b701454cc31afbd21e2fa2347`, 31_bytes `0x0a3cb6635c86cf381891b4bcefc96241eaac55a2d27488654093cbc8a6733255`, 32_bytes `0x140193874a4e0c1290630de086da3f8273fba3cafab76db9844e69cbf99e51cc` (same at both forks).
- Skips, counted, never passed:
  - 6 x `fixture failed to load or run: state: the hash of block 0 is not available`. These are `blockhash_zero_in_window_control.json` (program `PUSH1 0 / BLOCKHASH / SSTORE`, `currentNumber` = 1) in each of the six supported directories. The fixture omits `env.blockHashes`; the executor does not invent a parent hash.
  - Unsupported forks (this build still runs Frontier to ConstantinopleFix only; Istanbul and later need an Ethereum-rules mode or `--state.xdc`): Amsterdam 16,908; Berlin 3,593; Cancun 11,578; Istanbul 2,652; London 3,872; Osaka 14,665; Paris 3,887; Prague 13,919; Shanghai 4,086.
- Not extracted, not run: `blockchain_tests` (~6.4 GB), `blockchain_tests_engine`, `blockchain_tests_engine_x`, `blockchain_tests_sync`, and the 184 MB `fixtures/.meta/index.json`. Engine and blob fixtures stay in `SKIPS.json`. `transaction_tests` run with `xone evm t9n` in the EEST gate (`conformance/eest/ci.py`).

## 2026-11-15, same `tests@v21.0.2` pin, `xone evm statetest --state.eth` and a `blocktest` extract

- Same release, sha256 `e2fa7ea2ea516459f9ab92284b2927892f318f4e1f78ca802cb05a6c3b479ed9`. Debug build of this branch. Times are wall-clock of each directory on this machine, Asia/Calcutta, not one continuous run of the whole tree.
- New flag: `--state.eth` (also on `t8n` and `blocktest`). The executor then uses Ethereum fork order: 16-gas calldata from Istanbul (EIP-2028), EIP-2929 at Berlin, EIP-1559 / refund cap 5 at London, PREVRANDAO from `currentRandom` at Paris, no XDCx precompiles, no XDC TIP fee routes, no Multicall3 install, and no XDC fixed-tier base-fee check (`currentBaseFee` from the fixture is accepted). Without the flag, Istanbul and later stay skipped.
- Command: `xone evm statetest --state.eth conformance/eest/fixtures/state_tests/<for_*>`.

  | Directory | Files | Run | Passed | Failed | Elapsed |
  |---|---:|---:|---:|---:|---:|
  | for_frontier | 48 | 812 | 812 | 0 | 2 s |
  | for_homestead | 51 | 882 | 882 | 0 | 2 s |
  | for_tangerinewhistle | 55 | 880 | 880 | 0 | 2 s |
  | for_spuriousdragon | 65 | 960 | 960 | 0 | 3 s |
  | for_byzantium | 103 | 2,331 | 2,331 | 0 | 7 s |
  | for_constantinoplefix | 138 | 2,524 | 2,524 | 0 | 8 s |
  | for_istanbul | 145 | 2,651 | 2,651 | 0 | 8 s |
  | for_berlin | 208 | 3,592 | 3,592 | 0 | 11 s |
  | for_london | 207 | 3,871 | 3,871 | 0 | 11 s |
  | for_paris | 209 | 3,886 | 3,886 | 0 | 11 s |
  | for_shanghai | 228 | 4,081 | 4,081 | 0 | 13 s |
  | for_shanghaitocancunattime15k | 3 | 4 | 4 | 0 | <1 s |
  | for_cancun | 2,089 | 11,568 | 10,898 | 670 | 51 s |
  | for_cancuntopragueattime15k | 2 | 9 | 9 | 0 | <1 s |
  | for_prague | 2,228 | 13,919 | 0 | 13,919 | 72 s |
  | for_osaka | 2,190 | 14,665 | 0 | 14,665 | 51 s |
  | for_amsterdam | 2,717 | 16,908 | 0 | 16,908 | 56 s |

- The six `test_precompile_absence` cases that fail under XDC rules (XDCx precompiles at 0x1e, 0x28, 0x29, 0x2a) all pass under `--state.eth`.
- Skips, counted, never passed: 1 x `state: the hash of block 0 is not available` in each of the twelve directories from `for_frontier` through `for_cancun` (the same `blockhash_zero_in_window_control.json` fixtures as the XDC-rules run; the fixture omits `env.blockHashes`). The two transition directories and the Prague / Osaka / Amsterdam directories did not report that skip.
- Cancun failures (670), all compared state roots, never invented: 629 in `eip4844_blobs` (largest: `test_sufficient_balance_blob_tx` 288, `test_blob_gas_subtraction_tx` 128, `test_point_evaluation_precompile` / gas 160 combined, plus BLOBHASH / attribute opcode cases), 22 `stPreCompiledContracts` EIP-2929 Cancun precompile tests, and 19 calls to address `0x0a` (KZG) in older CALL / STATICCALL / EXTCODEHASH / CHAINID fixtures. This build still rejects type-3 blob transactions (`TxError::Type(3)`) and, on XDC rules, installs a failing KZG stub only from Prague (not the real point-evaluation precompile). Those gaps are why the 670 fail; they are not a gas measurement.
- Prague, Osaka and Amsterdam: 0 passed. Every case ran and the state root did not match. Official fixtures in a 50-file Prague sample had no history-contract prestate and no `blockHashes`. `execute_unsealed` still runs EIP-2935 pre-execution on Prague+ blocks, and type-4 transactions are still not decoded by `xone-executor`. This is recorded, not closed.
- `blockchain_tests`: a subset was extracted from the same tarball (`for_frontier` 55 files, `for_istanbul` 161, `for_constantinoplefix` 154). Command: `xone evm blocktest --state.eth conformance/eest/fixtures/blockchain_tests/<for_*>`. Cases that ran as failures: **0**. Every case was skipped (never counted as a pass):
  - for_frontier: 851 x Ethereum header RLP (`block: input too short`), 12 x lastblockhash (this client's XDC header encoding).
  - for_istanbul: 3,054 x Ethereum header RLP, 20 x lastblockhash.
  - for_constantinoplefix: 2,894 x Ethereum header RLP, 20 x lastblockhash.
  Official Ethereum block RLP and `lastblockhash` do not match this client's header encoding. A full 6.4 GB extract of every `blockchain_tests` directory was not kept on disk; `FETCH_BLOCKCHAIN=1 conformance/eest/fetch.sh` extracts that tree when wanted. Engine fixtures were not extracted.
- A3 mutants, checked against the repo (no new archive fetch, no invented root):
  - Apothem 85,214,323 is already in `crates/xone-state/tests/siblings.rs` and `spec/chain/fork-choice.md` (with 85,209,326; the pair is not one real parent hash).
  - Apothem 85,209,327 is documented in `conformance/vectors/consensus/README.md` as a V2 epoch switch whose archive serves only the canonical block; the vector is that canonical block, with that limit written in its notes.
  - Apothem 85,193,190 is named in `spec/consensus/rewards-v1.md` as the height where xOneGo `8be7d783` counted side blocks and the reward root was wrong. The collector now walks the parent chain by hash (`crates/xone-consensus/src/chain.rs`, test `mutant_side_block_is_not_counted`). Archive vectors for 85,193,190 itself are still not in the repo.

## 2026-11-15, same `tests@v21.0.2` pin, after Ethereum-layout header decode and `statetest` without block-level system ops

- Same release, sha256 `e2fa7ea2ea516459f9ab92284b2927892f318f4e1f78ca802cb05a6c3b479ed9`. Debug build of this branch. Times are wall-clock of each directory on this machine, Asia/Calcutta, not one continuous run of the whole tree. Counts are from the runner summaries; none are invented.
- Type-4 (EIP-7702) RLP is already decoded on main. This change does not redo that.
- `statetest` is one transaction on the fixture pre-state. `execute_unsealed` no longer runs block-level system operations on that path (`Env::block_ops` is false): EIP-4788, EIP-2935 history-contract install and parent-hash write, Ethereum block rewards, and Prague/Amsterdam queue calls. Official Prague / Osaka / Amsterdam fixtures have no history-contract prestate and no `blockHashes`; those writes were why every case of those forks failed the state root after `--state.eth` was added. `blocktest` and node import still run the system operations.
- Command: `xone evm statetest --state.eth conformance/eest/fixtures/state_tests/<for_*>`.

  | Directory | Files | Run | Passed | Failed | Elapsed |
  |---|---:|---:|---:|---:|---:|
  | for_prague | 2,228 | 13,919 | 13,853 | 66 | 75 s |
  | for_osaka | 2,190 | 14,665 | 14,595 | 70 | 63 s |
  | for_amsterdam | 2,717 | 16,908 | 16,813 | 95 | 63 s |
  | for_cancun | 2,089 | 11,568 | 11,349 | 219 | 56 s |

- Prague failures (66): 65 `eip4844_blobs` point-evaluation / gas cases and 1 `test_blob_txs`. This build still has no real KZG point-evaluation precompile and still rejects type-3 blob transactions.
- Osaka failures (70): the same 66 blob/KZG cases plus 4 `eip7594_peerdas` `test_max_blob_per_tx`.
- Amsterdam failures (95): the same 66 blob/KZG cases, 4 PeerDAS, 12 `eip7843_slotnum`, 7 `eip8037` state-creation / 2-D gas, 4 `eip2780` value-moving transactions, 1 `eip7825` tx gas cap, 1 ported `stTransactionTest` init opcode.
- Cancun, re-run after the system-ops gate (the first `--state.eth` table was 10,898 passed / 670 failed): 11,349 passed, 219 failed. The 219 are 180 KZG point-evaluation / gas, 22 `stPreCompiledContracts` EIP-2929 Cancun precompile tests, 5 STATICCALL, 4 EIP-2929 CALL, 4 touched-account emptiness, 1 blob tx, 1 EXTCODEHASH, 1 frontier precompile, 1 ported `stSpecialTest`. One skip, never passed: `state: the hash of block 0 is not available`.
- `blockchain_tests` extracts from the same tarball (`for_frontier` 55 files, `for_istanbul` 161, `for_constantinoplefix` 154), command `xone evm blocktest --state.eth conformance/eest/fixtures/blockchain_tests/<for_*>`. Cases now run (they were all skipped as Ethereum header RLP / `lastblockhash` before the Ethereum header and chain.rlp import work):

  | Directory | Files | Run | Passed | Failed | Elapsed |
  |---|---:|---:|---:|---:|---:|
  | for_frontier | 55 | 863 | 860 | 3 | 5 s |
  | for_istanbul | 161 | 3,074 | 3,069 | 5 | 19 s |
  | for_constantinoplefix | 154 | 2,914 | 2,909 | 5 | 18 s |

- The 3 frontier failures, and 3 of the 5 Istanbul and ConstantinopleFix failures, are `test_block_gas_limit_below_minimum` (the runner accepted a genesis block the fixture marked `expectException`). The other 2 failures in Istanbul and in ConstantinopleFix are `eip1014_create2` `test_recreate`. A full 6.4 GB extract of every `blockchain_tests` directory was not kept on disk.

## 2026-11-15 21:58 IST, same `tests@v21.0.2` pin, after EIP-4844 KZG point evaluation (`c-kzg`) and blob-proof verification

- Command: `xone evm statetest --state.eth conformance/eest/fixtures/state_tests/<for_*>` (debug build of this change). Counts are from the runner summary lines, never invented.
- Isolated `point_evaluation_precompile` + `point_evaluation_precompile_gas` under `--state.eth`: Cancun 180/180 (156 + 24), Prague 180/180 (156 + 24), Osaka `point_evaluation_precompile` 156/156. XDC rules are unchanged: Cancun still has no 0x0a, Prague still has the failing stub.

  | Directory | Files | Run | Passed | Failed | Elapsed |
  |---|---:|---:|---:|---:|---:|
  | for_cancun | 2,089 | 11,568 | 11,567 | 1 | 57 s |
  | for_prague | 2,228 | 13,919 | 13,918 | 1 | 82 s |
  | for_osaka | 2,190 | 14,665 | 14,660 | 5 | 61 s |
  | for_amsterdam | 2,717 | 16,908 | 16,882 | 26 | 69 s |

- Cancun was 11,349 passed / 219 failed; now 11,567 / 1. The remaining failure is `test_invalid_tx_blob_count` (`too_many_blobs`). One skip, never passed: `state: the hash of block 0 is not available`.
- Prague was 13,853 / 66; now 13,918 / 1. The remaining failure is the same `too_many_blobs` case at Prague.
- Osaka was 14,595 / 70; now 14,660 / 5. The five failures are `too_many_blobs` plus four `eip7594_peerdas` `test_invalid_max_blobs_per_tx` (blob counts 7–10).
- Amsterdam was 16,813 / 95; now 16,882 / 26. The 26 are not KZG point-evaluation: `eip7843_slotnum`, `eip8037` state-creation / 2-D gas, and the leftover blob-count / PeerDAS cases (same class as Osaka). Point-evaluation cases in this extract passed.
- The sequential-replay and EVM-oracle-gap work stays open: the remaining fixtures (blob-count limits, PeerDAS, Amsterdam opcodes, older gaps) are not all wired.

## 2026-11-16 00:21 IST, same `tests@v21.0.2` pin, after per-fork blob caps, the EIP-7825 tx gas cap, and EIP-7843 SLOTNUM

- Command: `xone evm statetest --state.eth conformance/eest/fixtures/state_tests/<for_*>` (release build of this change, `--no-default-features`, sha256 `2d84a4f4ba1078d8b8fda41fe60fe71e520667b9c6677c0d1a9d48ce17331828`). Counts are from the runner summary lines, never invented. The four directories ran back to back; total wall-clock was 48.9 s (Asia/Calcutta). Per-directory elapsed times were not recorded separately.
- Isolated checks under `--state.eth` before the full-fork run: Osaka `eip7594_peerdas` 10/10, Amsterdam `eip7843_slotnum` 18/18, Osaka `eip7825_transaction_gas_limit_cap` 35/35, Amsterdam copy of that 7825 directory 10/11.

  | Directory | Files | Run | Passed | Failed |
  |---|---:|---:|---:|---:|
  | for_cancun | 2,089 | 11,568 | 11,568 | 0 |
  | for_prague | 2,228 | 13,919 | 13,919 | 0 |
  | for_osaka | 2,190 | 14,665 | 14,665 | 0 |
  | for_amsterdam | 2,717 | 16,908 | 16,900 | 8 |

- Cancun was 11,567 passed / 1 failed; now 11,568 / 0. The leftover `too_many_blobs` case is rejected by the per-block blob cap. One skip, never passed: `state: the hash of block 0 is not available`.
- Prague was 13,918 / 1; now 13,919 / 0. Same `too_many_blobs` leftover is gone.
- Osaka was 14,660 / 5; now 14,665 / 0. `too_many_blobs` and the four `eip7594_peerdas` `test_invalid_max_blobs_per_tx` cases (blob counts 7–10) now pass.
- Amsterdam was 16,882 / 26; now 16,900 / 8. SLOTNUM, PeerDAS / per-tx blob caps, and all Osaka-class 7825 cases that do not interact with EIP-8037 now pass. The 8 remaining failures are:
  - 7 `eip8037_state_creation_gas_cost_increase`: `test_tx_total_gas_limit_cap` `above_cap` for tx types 0–4, `test_calldata_floor_exceeding_tx_gas_limit_cap` `exceeds_cap`, and `test_intrinsic_execution_gas_exceeds_cap` `exceeds_cap`.
  - 1 `eip7825_transaction_gas_limit_cap` `test_tx_gas_limit_cap_authorized_tx[fork_Amsterdam-state_test-exceed_tx_gas_limit_True-correct_intrinsic_cost_in_transaction_gas_limit_True]`, observed state root `0x33c6adf30588548b408de88c9f2c38c164557cdf8fddf3a3551ad27a59b32ca9`. The fixture expects `TransactionException.INTRINSIC_GAS_TOO_LOW` because EIP-8037 makes the intrinsic gas of this 1,398-authorization transaction exceed the 16,777,216 cap (gasLimit `0x01002000`). The Osaka counterpart of the same case expects `GAS_LIMIT_EXCEEDS_MAXIMUM` and passes. This is an EIP-8037 exception-order leftover, not a missing 7825 cap.
- The sequential-replay and EVM-oracle-gap work stays open: EIP-8037 (and that one 7825/8037 interaction) is not wired.

## 2026-11-16 00:33 IST, same `tests@v21.0.2` pin, after EIP-8037 transaction caps under Ethereum rules

- Command: `xone evm statetest --state.eth conformance/eest/fixtures/state_tests/<for_*>` (release build of this change, `--no-default-features`, sha256 `d138949fc4bd95ea8962fafd42fb560b414854ae659b3096f8933111c1a8bc5a`). Counts are from the runner summary lines, never invented. Times are wall-clock of each directory on this machine, Asia/Calcutta.
- Isolated checks under `--state.eth` before the full-fork run: Amsterdam `eip8037_state_creation_gas_cost_increase` 497/497, Amsterdam copy of `eip7825_transaction_gas_limit_cap` 11/11 (including `test_tx_gas_limit_cap_authorized_tx` with `exceed_tx_gas_limit_True` and `correct_intrinsic_cost_in_transaction_gas_limit_True`).

  | Directory | Files | Run | Passed | Failed | Elapsed |
  |---|---:|---:|---:|---:|---:|
  | for_cancun | 2,089 | 11,568 | 11,568 | 0 | 10.8 s |
  | for_prague | 2,228 | 13,919 | 13,919 | 0 | 14.1 s |
  | for_osaka | 2,190 | 14,665 | 14,665 | 0 | 10.8 s |
  | for_amsterdam | 2,717 | 16,908 | 16,908 | 0 | 12.8 s |

- Amsterdam was 16,900 passed / 8 failed; now 16,908 / 0. The eight leftovers were EIP-8037 transaction validation: `tx.gas` above `TX_MAX_TOTAL_GAS_LIMIT` (2^32-1), execution intrinsic or the EIP-7623 calldata floor above the EIP-7825 cap, and the 7825 authorized-tx case that expects `INTRINSIC_GAS_TOO_LOW` when that execution intrinsic exceeds the cap. Those checks are under Ethereum rules only; XDC is unchanged.
- Cancun, Prague and Osaka stay 0 failed, same as the previous run. One Cancun skip, never passed: `state: the hash of block 0 is not available`. That fixture is `blockhash_zero_in_window_control.json` (program `PUSH1 0 / BLOCKHASH / SSTORE`, `currentNumber` = 1). It omits `env.blockHashes`; the executor does not invent a parent hash. This is a fixture gap, not a failed case.

## 2026-11-27 14:00 IST, `tests-glamsterdam-devnet@v8.1.4` (the EL pin of ethPandaOps pq-devnet-0), not the gate pin

- Release: `ethereum/execution-specs` tag `tests-glamsterdam-devnet@v8.1.4` (published 2026-09-03), asset `fixtures_glamsterdam-devnet.tar.gz` (946,283,655 bytes), sha256 `aed315489163dc67c4e5607d7bbb8902e8329afe939be58193b125f2e81a85d4`. Unpacked outside the repo; the gate pin stays `tests@v21.0.3`.
- Command: `conformance/eest/ci.py <xone> --jobs 8` with the fixtures directory pointed at this release (release build of 28 Nov 2026, sha256 prefix `4c1d7d9ab80cc55c`). The baseline comparison does not apply (this release is older and smaller than v21.0.3); the counts below are the result.
- state_tests: every fork 0 failed except Amsterdam 15,916 / 15,918. blockchain_tests: every fork and transition directory 0 failed except Amsterdam 24,899 / 24,901. transaction_tests: 0 failed in every fork.
- The 2 Amsterdam failures, in both formats (state root differs, no exception expected):
  - `tests/ported_static/stPreCompiledContracts2/test_ecrecover_short_buff.py::test_ecrecover_short_buff[fork_Amsterdam-*]`
  - `tests/ported_static/stCallCreateCallCodeTest/test_callcode_lose_gas_oog.py::test_callcode_lose_gas_oog[fork_Amsterdam-*--g2]`
  - Both pass in `tests@v21.0.3`. Triage: not a client bug. Both cases send a transaction with `gasLimit` above 2^32 - 1 (`0xff112233445566` and `0x7fffffffffffffff`). EIP-8037 now caps `tx.gas` at `TX_MAX_TOTAL_GAS_LIMIT` = 2^32 - 1, and xOneRS refuses the transaction (`transaction gas limit ... is greater than the cap (4294967295)`). The devnet-8 fixtures predate that cap and expect the transaction to run; v21.0.3 follows the current EIP. No pq-devnet-0 block can reach the difference: a transaction gas limit cannot exceed the block gas limit (60,000,000 on pq-devnet-0, 200,000,000 at its genesis), which is far below 2^32 - 1. No code change.
- Live check on pq-devnet-0 (chain 709130291): a follower with the PQ-fork Lighthouse imports the public chain over the Engine API.

## 2026-11-28 IST, `tests-bogota-devnet@v2.0.0`

- Release: `ethereum/execution-specs` tag `tests-bogota-devnet@v2.0.0`, asset `fixtures_bogota-devnet.tar.gz` (1,541,726,145 bytes), sha256 `ce07656975fdd80bd2308453ab0910487ec452e380f2562b54aec2cff988c441` (GitHub asset digest). Only the `for_bogota` directories were extracted.
- `xone evm statetest --state.eth <dir>/state_tests/for_bogota/<fork>` (debug build of this branch): **23,975 cases run, 23,975 passed, 0 failed**. Bogota directory (the 7 Bogota EIPs) 1,289; Amsterdam 2,699; ported_static 7,285; Prague 3,280; Osaka 2,345; Frontier 2,074; Cancun 1,715; Byzantium 1,145; Istanbul 926; Berlin 622; Constantinople 228; Spurious Dragon 165; MPT 98; Shanghai 80; Homestead 18; London 6. Before this change every case was skipped as `unsupported fork Bogota`.
- `xone evm blocktest --state.eth <dir>/blockchain_tests/for_bogota` (main of 28 Nov 2026): **33,503 run, 33,503 passed**; the Bogota directory 1,391 of them.
- `xone evm t9n <dir>/transaction_tests/for_bogota`: 188 cases skipped (`fork Bogota not in this build`). Later the same day (Bogota transaction fixtures): **188 run, 188 passed, 0 failed**; pinned `tests@v21.0.3` `transaction_tests` 750/750 before and after.
- Committed copy of one frame-transaction case: `conformance/vectors/statetest/bogota-frame-target.json`, test `statetest_runs_the_bogota_network`. Both were later removed with the earlier frame payload; `tests-hegota-devnet@v0.1.0` `target_resolution/verify_frame_target_inside_the_precompile_gap` covers the case (`conformance/vectors/statetest/BOGOTA-FRAMES.md`).

## 2026-12-04 IST, `tests@v21.0.3`, offline EEST gate on main (state, blockchain, transaction)

- Source: `origin/main` of that day plus the two exception-text mappings in this change. Host: shared 20-core build host, load average 20 to 60 during the build and 20 at the run, `/mnt/data` 121 GB free (94% used) after the fixtures were extracted. Fixtures: `fixtures.tar.gz` sha256 `46bd48fb...fd24` (matches `PIN`), `state_tests`, `transaction_tests` and every `blockchain_tests` directory extracted outside the tree.
- Build: `CARGO_INCREMENTAL=0 nice -n19 cargo build --release -p xone` (33 min cold, 6 min per rebuild under load). Run: `conformance/eest/ci.py <xone> --jobs 8` (about 30 s once warm).
- First run, unmodified main: state_tests 83,559 / 83,559 and transaction_tests 750 / 750, but blockchain_tests failed 3 cases in each of Amsterdam, Osaka and Prague and 2 in Cancun (`test_tip_too_high`, `test_high_gas_price_paris`, and in Amsterdam, Osaka and Prague `test_set_code_transaction_fee_validations[priority_greater_than_max_fee_per_gas]`). All were rejected correctly; only the error text did not map to the EEST exception name (`max priority fee per gas higher ...` and `overflow payment ...`). Fixed in `bin/xone/src/cmd/evm/exceptions.rs`; no consensus code changed.
- Result after the fix, every fork and transition directory, 0 failed, allowlist 0:

  | Suite | Directories | Run | Passed | Failed |
  |---|---:|---:|---:|---:|
  | state_tests | 17 | 83,559 | 83,559 | 0 |
  | blockchain_tests | 28 | 104,901 | 104,901 | 0 |
  | transaction_tests | 15 | 750 | 750 | 0 |

  Amsterdam: state 16,907, blockchain 26,417 (equal to baseline), transaction 94. BPO and Amsterdam-transition directories (`bpo1`, `bpo2`, `amsterdambpoincrease`, `amsterdambpodecrease`, `bpo1tobpo2attime15k`, `bpo2toamsterdamattime15k`, `amsterdamtobpo*attime15k`, `osakatobpo1attime15k`) all pass. `baseline.json` updated with `--update` (counts equal or higher, state_tests up by 1 in several forks).

## 2026-12-04 IST, `tests@v21.0.3`, Hive `eels/consume-rlp` (partial, stopped on purpose, NOT a pass)

- Source: `origin/main` of that day, release build `xone` sha256 `99b29b37...`. Host: shared 20-core build host, load average 30 to 47 during the run, `/mnt/data` 114 GB free. Hive at the pin `9a8517a3`, image `ghcr.io/ethereum/execution-specs/hive/consume-rlp:v21.0.3`.
- Command: `./hive --sim ethereum/eels/consume-rlp --sim.buildarg tag=v21.0.3 --client xoners --sim.parallelism 2 --client.checktimelimit 300s` (nice -n19, Docker on this host, no remote host).
- Result: **195 cases finished, 195 passed, 0 failed** in about 7 minutes (about 30 cases per minute at this load), then stopped by hand (SIGTERM). The simulator lists the cases in fixture order, so these are the first 195 of the Amsterdam fork only (`tests/frontier/opcodes` and the first `tests/amsterdam` files). The full simulator has tens of thousands of cases across Paris to Amsterdam: at this rate it needs many hours, so it belongs on a booked host. No suite file was kept for a completed run, so nothing is baselined in `expected-failures.json`.
- What is already covered without Hive: the same `blockchain_tests` fixtures pass through `xone evm blocktest --state.eth` (104,901 / 104,901 in the offline gate above). `consume-rlp` adds the RLP block import path of the Hive client container; that is the part this partial run exercised.
- Not run here: `consume-enginex`, `consume-sync`, `consume-reorg`, `consume-wirex` and `execute-blobs` need the same Docker simulator and host time; the repository has no Hive-free runner for them. `consume-engine` is owned by the Engine Hive pass-rate work.
