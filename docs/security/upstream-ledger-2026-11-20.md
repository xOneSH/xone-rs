# Ported-code ledger and upstream security items

xOneRS is a new code base, not a fork. It reads reth and revm as libraries and ports XDC rules from geth-XDC by reading the source, one rule at a time, with the geth `file:line` in the spec page or the code comment. This ledger lists the pins, how much of each crate follows an upstream source, the intended divergences and the status of the upstream security items.

## Pins

| Upstream | Pin | Use |
|---|---|---|
| geth-XDC (`XDCIndia/go-ethereum`, private) | `6fc8e8c2088b7f18264f5663036669d04fa7becf` (`conformance/PIN`, `generated/forks.json`) | Source of every XDC rule. Rule pages with their geth references: `docs/spec/rule-register.md` (generated, `--check` in CI). |
| reth | `9384bc53d8c0c77e59cac83fdaaf3b372c6d2216` (tag v2.3.0) | `reth-ecies` and `reth-network-peers` as a git dependency, unmodified (ADR-002). Everything above RLPx is xOneRS code. |
| revm | 43.0.3 (`revm-primitives` 43.0.0) | EVM, as a library. No source copied. |
| alloy | `alloy-primitives` 1.7.3, `alloy-rlp` 0.3, `alloy-trie` 0.9 | Types, RLP and trie, as libraries. |
| EEST fixtures | `tests@v21.0.2` (`conformance/eest/PIN`) | Execution conformance. |

## Source citations per crate (`file.go:line` in code and comments of `src/`)

| Crate | Citations | geth files cited | Upstream Rust libraries |
|---|---:|---:|---|
| xone-builder | 48 | 20 | alloy |
| xone-chainspec | 8 | 5 | alloy |
| xone-consensus | 55 | 26 | alloy |
| xone-evm | 55 | 17 | revm, alloy |
| xone-executor | 31 | 11 | revm (through `xone_evm::backend`, no direct dependency since the EVM seam change), alloy |
| xone-net | 29 | 17 | reth-ecies, reth-network-peers, alloy, secp256k1 |
| xone-node | 42 | 24 | alloy, secp256k1 |
| xone-rpc | 25 | 13 | alloy |
| xone-snap | 10 | 8 | alloy |
| xone-state | 21 | 9 | alloy |
| xone-sync | 29 | 9 | alloy |
| xone-xdcx-precompiles | 2 | 1 | alloy-primitives, k256, num-bigint (no revm since the EVM seam change) |
| xone-db, xone-primitives, xone-rpc-client, xone-signer | 0 to 1 | 0 to 1 | alloy, libmdbx, secp256k1 (own design: storage, types, client, keystore) |

A low count is not a gap: `xone-db` and `xone-primitives` have no geth counterpart to cite. A crate with rules and few citations (`xone-snap`, `xone-chainspec`) is the first to read in the next pass.

## Intended divergences (decided, with the proof)

| Divergence | Where decided | Proof |
|---|---|---|
| No XDCx engine; the price precompiles 0x29 and 0x2a return 1 gas and 32 zero bytes, as geth-XDC `contracts_xdc.go:138-157` (F-2026-20606) | ADR-009, audit-map | `audit_f20606_the_price_precompiles_cost_one_gas_and_return_zero` |
| The fee owner is read once from the parent state before the transaction loop (F-2026-20641), as geth-XDC `core/state_processor.go:182` | audit-map | `audit_f20641_the_fee_owner_is_the_one_of_the_start_of_the_block` |
| A block-number override re-enables privacy precompiles at the overridden number (F-2026-20591) | owner decision | open; bounded by the call gas cap and the EVM deadline |
| Status of eth/100 and eth/101 has five fields and never rejects a ForkID | `xone-net` `status62.rs` | `status62` tests, `wire.rs` vectors from the geth-XDC oracle |
| Transport is reth-ecies unmodified, the XDC header path uses a queue (no request id) | ADR-002 | `xone-node` request-matching tests |
| Address denylist on import and in the pool (F-2026-19643): present, not a divergence | audit-map | `sender_then_recipient_at_and_after_the_fork_only` |

## Upstream security items since the v1.16.9 / v1.17.0 line (geth, read from the release notes, 2026-11-20)

| Item | Status in xOneRS |
|---|---|
| v1.17.8: DoS resistance of six eth and snap packet handlers | Checked by behaviour, not PR by PR: the frame decoder checks the snappy header length against the per-code cap before it allocates (`decode_frame`); the hostile-peer harness shows a 40 MiB body closed in 50 ms with +5 MiB RSS and unsolicited responses closed on the first one. A per-PR mapping is not done. |
| v1.17.8: IP address predictor needs verified statements | Carried. A pong counts only when it answers our own ping (same IP, matching reply token), and three distinct reporters must agree (`discv4.rs` `IpTracker`, `IP_MIN_STATEMENTS`). |
| v1.17.8: rogue STUN server crashes the node | Not applicable: `nat.rs` has UPnP and NAT-PMP only, no STUN client. |
| v1.17.8: JUMPDEST analysis cache and BAL account hashing, both after Amsterdam | Not examined. Both are inside the EVM library (revm 43.0.3). Track the revm release notes before an Amsterdam rule is enabled on a network. |
| v1.17.9: mempool corruption with tip below base fee | Not examined line by line. The pool is separate code; `flood.rs` and the `txpool_special` fuzz target hold the caps, and a tip below the price limit is refused (`price_limit`). |
| v1.17.0: CVE-2026-26313, CVE-2026-26314, CVE-2026-26315; validate eth and snap messages before decoding | The advisory text read gives no detail beyond "high memory use from a crafted p2p message". Not mapped. The size-before-allocate rule above is the same idea. |
| v1.17.0: re-create the node key after the update | Operator advice, no code. `nodekey` is created with mode 0600 (`services/net.rs` test). |

## Conformance gates run on `main` for this ledger

- EEST execution gate (`conformance/eest/ci.py`, release binary): 103,980 of 103,980 fixtures pass (state tests Paris to Osaka 48,119; blockchain tests Paris to Osaka 55,861), equal to `baseline.json`.
- Special-transaction differential: 23 `xone-sweep` vector tests pass offline (values from the Apothem archive at the pin).

## Fork table drift (run 2026-11-24, geth-XDC source read locally)

- At the pin (`6fc8e8c2`): `conformance/exporter -check` failed on every run. the mainnet fork rows change restored 15 mainnet rows by hand (tipSigning, tipRandomize, the tipXDCX set, gas50x, denylist, merge, shanghai and others). The exporter wrote them as null, because geth-XDC's mainnet params leave them nil and its predicates read per-chain globals instead. The exporter now fills a nil mainnet row from the global its predicate reads (`globalRow`, `conformance/exporter/main.go`); merge and shanghai take London. `-check` passes with no change to `forks.json`.
- Against geth-XDC main (`cd5873b2`, v1.17.10-xdc.26 line): no fork row differs; only the pin differs. Three consensus commits after the pin touch `params/config.go`:
  - `2240ab554` F-2026-19601 BAL seal gated on `balSealBlock`: carried (`seal.rs`, `v2_header.rs`).
  - `fcf59e508` F-2026-19815 validator order only once `validatorOrderBlock` is scheduled: carried (`validator_order.is_active`, `verify/header.rs`).
  - `fce9eb4e1` F-2026-19608 timeout certificate for a round skip behind `roundSkipTCBlock`: not implemented. The key is unset on every network, and a genesis that sets it is refused at load (audit map row F-2026-19608).

## Live and superseded items (2026-11-24)

- eth/100 request matching against running geth-XDC: a release build (main plus the bounded snap heal change) synced Apothem from public geth-XDC peers for 240 s, from an empty datadir. 10 peers on eth/100, 5,094 blocks imported, 0 log lines for an unrequested, unmatched or unexpected reply. Two peers were refused for the wrong `eth.requiredblocks` block at 83,665,617, which is the guard doing its job. eth/101 was not offered by any peer in the window.
- `xone evm t8n` against a pinned geth `evm t8n`: superseded. geth-XDC's `cmd/evm/internal/t8ntool` has no XDC rules (no XDC fork names, no XDCx precompiles, no TIP switches), so it runs Ethereum fork configs only. That ground is covered by the EEST gate (103,980 of 103,980). XDC-rule execution is covered by replay parity against the geth-XDC archive (`xone-rs-diff-exec`), not by t8n.

## Per-function walk: xone-consensus (2026-11-24)

Scope: `crates/xone-consensus/src/**`, 341 function definitions in 44 files. 218 are paired with a geth-XDC function and were read side by side with it at the pin (`6fc8e8c2`, `conformance/geth-src`), and with main (`cd5873b2`) where the Rust code follows a later fix. Compared: control flow, conditions, error cases, boundaries (`<` and `<=`, rounds, epochs, gaps), integer widths, order of checks and what is skipped. The other 123 have no geth-XDC counterpart (listed at the end).

Status: **same**: same verdict on every input; **strict**: geth has a bulk-sync, missing-data or recovery tolerance that xOne refuses, a documented choice (the module doc of `verify/header.rs`, the comment named in the row, or the audit map); **post-pin**: xOne follows a geth fix made after the pin; **NEW**: a divergence not recorded before this walk.

geth paths: `v2/` is `consensus/XDPoS/engines/engine_v2/`, `xdpos.go` and the other bare names are in `consensus/XDPoS/`, `hooks_v2` is `eth/hooks/engine_v2_hooks.go`, `hooks` is `eth/hooks/hooks.go`.

| Rust function (`src/`) | geth function (file:line) | Status |
|---|---|---|
| `verify/header.rs` `verify` | `XDPoS.verifyHeader` `xdpos.go:807-826` | same; an Ethereum-layout header on an XDC chain is refused first, geth refuses it later in the V1 or V2 checks |
| `verify/header.rs` `is_v2` | `xdpos.go:822`, `IsV2Block` `:530-533` | same (`>` the switch block) |
| `verify/header.rs` `unsealed_fields` | `verifyNoUnsealedFields` `xdpos.go:766-805` | same |
| `verify/header.rs` `parent_link` | `v2/verifyHeader.go:112`, `xdpos.go:972` | same |
| `verify/header.rs` `nonce_ok` | `v2/verifyHeader.go:177`, `xdpos.go:838` | same |
| `verify/header.rs` `verify_gas_limit` | `v2/verifyHeader.go:117-127`, `consensus/misc/gaslimit.go:26` | same (`int64` difference, `>=` bound) |
| `verify/header.rs` `verify_v1` | `verifyHeader` V1 branch and `verifyCascadingFields` `xdpos.go:828-882`, `:958-1022` | same order; checkpoint `Penalties` only partly checked: strict/partial as recorded for F-2026-19621 in the audit map |
| `verify/header.rs` `verify_seal_v1` | `verifySeal` `xdpos.go:1235-1366` | same on a full-verify chain; geth skips the difficulty check when `YourTurn` fails for missing data (difficulty 0), xOne refuses: strict |
| `verify/header.rs` `verify_v2` | `v2/verifyHeader.go:74-516` | same order and checks, A.87 and the `!fullVerify` list tolerances are not carried: strict (module doc) |
| `verify/header.rs` `v2_seal_signer` | `verifyMsgSignature` `v2/utils.go:55-81` (no low-S test); canonical XDPoSChain refuses high-S (`hasLowS`, v2.7.1 `utils.go:234`, v3.0.0-testnet-2 `:252`) | stricter than the pin, matches canonical: a high-S V2 seal is refused (`ValidatorSignatureHighS`). Honest `crypto.Sign` seals are low-S; a pin-majority network that accepted a high-S seal would stall xOneRS at that block |
| `verify/header.rs` `parent_list` | `GetMasternodesFromEpochSwitchHeader` `v2/engine.go:1656-1712` | same (the switch block's list is read from `Extra`) |
| `verify/header.rs` `verify_qc`, `parent_epoch_base` | `verifyQC` `v2/utils.go:315-473`, `VerifyBlockInfo` `:619-670` | same; the hash is compared before the signatures (same verdict); the gap tolerance of `:454-468` is refused: strict (doc comment) |
| `verify/header.rs` `verify_v2_subnet` | XDC-Subnet `verifyHeader`, not in geth-XDC | not paired |
| `verify/body.rs` `verify_body_with`, `block_size`, `tx_facts`, `rlp_items`, `tx_recipient`, `list_len`, `list_len_str`, `empty_for` | `ValidateBody` `core/block_validator.go:52-190`, `checkSigningTxBound` `:292-310`, `RouteTransaction` `core/state_processor.go:856` | same, except the signing-transaction cap: **NEW**, the SigningTxBound cap issue (below) |
| `verify/body.rs` `verify`, `verify_receipts`, `verify_receipt_roots`, `Receipt::{decode,bloom,encode_consensus,encode_network}` | `ValidateState` `core/block_validator.go:198-260`, `core/types/receipt.go:91` | same |
| `v2/cert.rs` `vote_digest`, `timeout_digest`, `qc_digest`, `tc_digest` | `VoteSigHash`, `TimeoutSigHash` `core/types/consensus_v2.go:228-244` | same |
| `v2/cert.rs` `Secp::recover`, `low_s` | `verifyMsgSignature`, `hasLowS` `v2/utils.go:55-101` | same |
| `v2/cert.rs` `unique_signers_with`, `Recovered::{new,recover}` | `recoverUniqueSigners` `v2/utils.go:131-257` | same verdict (which error is reported may differ; both refuse) |
| `v2/cert.rs` `min_signers`, `check` | float gate `v2/utils.go:373`, `v2/timeout.go:436` | same |
| `v2/cert.rs` `verify_qc`, `verify_qc_with` | `verifyQC` `v2/utils.go:345-415` | same (round 0 skips only the threshold) |
| `v2/cert.rs` `verify_tc`, `verify_tc_with` | `verifyTC` `v2/timeout.go:373-465` | same |
| `v2/cert.rs` `is_blank_tc`, `verify_sync_info_tc`, `verify_sync_info_tc_with`, `decode_tc`, `decode_qc` | `isBlankTC` `v2/utils.go:739`, `VerifySyncInfoMessage` `:714-733`, `rlp.DecodeBytes` | same |
| `v2/epoch_switch.rs` `is_epoch_switch`, `of_header` | `IsEpochSwitch` `v2/engine.go:1952-2013` | same |
| `v2/epoch_switch.rs` `of_header_spec` | as above; the subnet branch is XDC-Subnet | same / not paired |
| `v2/epoch_switch.rs` `is_epoch_switch_at_round` | `isEpochSwitchAtRound` `v2/timeout.go:490-510` | same |
| `v2/epoch_switch.rs` `lists`, `expected` | `calcMasternodes` `v2/engine.go:2023-2096` | same; the `HookPenalty == nil` branch is not carried (geth always sets the hook) |
| `v2/masternodes.rs` `max_masternodes`, `calc`, `first_v2_block` | `v2/engine.go:2025`, `:2051-2062`, `:2093-2098`, `removeItemFromArray` `:3324` | same |
| `v2/masternodes.rs` `leader_index`, `leader` | `v2/verifyHeader.go:479-481`, `v2/mining.go:67` | same |
| `v2/gap_snapshot.rs` `gap_number`, `uses_v1_list`, `bootstrap` | `getSnapshot` `v2/engine.go:915-960` | same |
| `v2/gap_snapshot.rs` `timeout_gap` | `sendTimeout` `v2/timeout.go:225-264` | same |
| `v2/gap_snapshot.rs` `timeout_gap_matches` | `timeoutGapMatchesEpoch` (main, `e866aeb3`) | post-pin |
| `v2/gap_snapshot.rs` `build` | `UpdateMasternodesFromHeader` `v2/engine.go:2277-2310`, `sortCandidatesByStake` `:2169-2190` | same; no candidate is an error where geth falls back to the previous snapshot: strict |
| `v2/gap_snapshot.rs` `standby` | `GetStandbynodes` `v2/engine.go:3351-3375` | same |
| `v2/commit.rs` `commit_blocks`, `get` | `commitBlocks` `v2/utils.go:530-617` | same (`Int64()-2 <= SwitchBlock`, wrapping round arithmetic) |
| `v2/syncinfo.rs` `originate`, `on_sync_info`, `verify`, `verify_qc` | `getSyncInfo` `v2/engine.go:3212`, `VerifySyncInfoMessage` and `SyncInfoHandler` `v2/utils.go:672-756` | same; the TC gap check is post-pin; the QC gap tolerance is refused: strict |
| `v2/bft/rule.rs` `verify_voting_rule`, `is_extending_from_ancestor` | `verifyVotingRule`, `isExtendingFromAncestor` `v2/vote.go:404-462` | same |
| `v2/bft/vote.rs` `on_vote`, `form_qc` | `VerifyVoteMessage`, `VoteHandler`, `voteHandler`, `onVotePoolThresholdReached` `v2/vote.go:23-214`, `:343` | same threshold; a high-S vote is dropped at intake (geth pools it and its QC then fails `verifyQC`) and a second vote of one signer in one round is an equivocation, not a vote for the second block: liveness only, no block-validity effect |
| `v2/bft/vote.rs` `on_proposal` | `ProposedBlockHandler` `v2/utils.go:758-799` | same rule; a proposal of a later round waits up to `VOTE_LOOKAHEAD` rounds instead of being dropped (doc comment), liveness only |
| `v2/bft/timeout.rs` `on_timeout`, `on_timer`, `send_timeout` | `timeoutHandler`, `onTimeoutPoolThresholdReached`, `sendTimeout`, `OnCountdownTimeout` `v2/timeout.go:99-330` | same; gap check post-pin; a `TimeoutSyncThreshold` of 0 sends no SyncInfo where geth divides by zero |
| `v2/bft/mod.rs` `set_new_round`, `process_qc`, `process_tc`, `verify_block_info`, `try_init` | `setNewRound` `v2/engine.go:3220-3251`, `processQC` `v2/utils.go:476-528`, `processTC` `v2/timeout.go:474-486`, `VerifyBlockInfo` `v2/utils.go:619-670`, `initial` `v2/engine.go:370-570` | same (the placeholder QC is replaced by the first QC, doc comment) |
| `v2/pool.rs` (8) | `Pool.Add` and friends `utils/pool.go:44-84` | same (one entry per key and signer) |
| `v2/timer.rs` `pow`, `new`, `set_params`, `reset`, `fire`, `delay`, `token` | `ExpCountDown` `common/countdown/countdown.go:55-150`, `createEngine` `v2/engine.go:171-195`, Go `math.Pow` | same |
| `penalty/mod.rs` `same_set` | `CompareSignersLists` `utils/utils.go:59-81` | same (multiset) |
| `penalty/v2.rs` `post_upgrade_limit`, `history`, `penalties`, `verify` | `resolvePostUpgradeLimitPenaltyEpoch` `hooks_v2:44-49`, `GetPreviousPenaltyByHash` `v2/engine.go:3400-3420`, `HookPenalty` `hooks_v2:318-565`, `v2/verifyHeader.go:422-446` | same; an absent block body is an error where geth counts no signature: strict (`penalty/comeback.rs` doc) |
| `penalty/comeback.rs` `scan`, `Release`, `Tally` (8) | comeback loops `hooks_v2:403-450`, `:495-545` | same (window, `MergeSignRange` marking, first-match removal, `ParoleDedup`) |
| `penalty/v1.rs` `comeback_epoch`, `penalties` | `HookPenaltyTIPSigning` `hooks:182-302` | same; absent body: strict (F-2026-19621 row) |
| `reward/mod.rs` `rule` | `HookReward` gates `hooks_v2:73-93`, `:245-248` | same |
| `reward/mod.rs` `RewardWindow::{new,start,end,masternodes,signers_by_signed_hash,flat_counts,tier_counts}`, `distinct_members` | `GetRewardForCheckpoint` `reward.go:71-221`, `GetSigningTxCount` `hooks_v2:620-860`, `GetSigningTxCountTiered` `:930-1043` | same |
| `reward/mod.rs` `Holders::{new,read,root,of}`, `percent`, `split`, `pay` | `GetRewardBalancesRateUpgrade` `reward.go:333-385`, `GetRewardBalancesRate` `:473-555` | same (zero entries kept, foundation accumulated) |
| `reward/mod.rs` `inflation`, `tier_reward` | `RewardInflation` `eth/util/util.go:18-30`, `XDCBlocksPerYear` `params/config.go:3245`, `big.Float` product `hooks_v2:133-138` | same |
| `reward/v1.rs` `checkpoint_period`, `locate`, `payout`, `flat`, `rewards` | `hooks_v2:62-65`, `reward.go:80-82`, `CalculateRewardForSigner` `reward.go:228-245`, flat path `hooks_v2:219-300` | same |
| `reward/v2.rs` `locate`, `rewards` | epoch-switch walk `hooks_v2:680-720`, `:76` | same; no second switch is an error where geth walks to genesis: strict |
| `reward/tiered.rs` `config`, `tiers`, `fixed`, `rewards` | `hooks_v2:93-212`, `:984-990`, `CalculateRewardForSignerFixed` `reward.go:262-283` | same (MintedRecord bookkeeping is in `xone-executor`, outside this walk) |
| `reward/proportional.rs` `payout` | `CalculateRewardForSignerProportional` `reward.go:289-320` | same |
| `chain.rs` `signed_hash` | `isSigningTx` `reward.go:51-63` | same |
| `chain.rs` `header_at`, `body_at`, `SignTxCounter::{new,collect}` | the walks above | same blocks; absent data is an error: strict |
| `v1/checkpoint.rs` `is_ignore_signer_check_block` | `IsIgnoreSignerCheckBlock` `constants.go:154-184` | same in effect: xOne also lists chain 551, geth does not, but 551 switches to V2 at block 2,700, so the four listed numbers are never V1 checkpoints there |
| `v1/checkpoint.rs` `addresses`, `masternodes_of` | `contracts.ExtractAddressFromBytes` `contracts/utils.go:453`, `decodeMasternodesFromHeaderExtra` `double_validation.go:44` | same (a trailing partial address is dropped) |
| `v1/checkpoint.rs` `max_masternodes`, `select_candidates`, `checkpoint_masternodes` | `UpdateMasternodesV1`, `UpdateMasternodes` `xdpos.go:2135-2190` | same |
| `v1/checkpoint.rs` `checkpoint_penalties`, `checkpoint_signers`, `verify_checkpoint_list`, `verify_checkpoint_penalties`, `verify_penalties_cover` | `checkSignersOnCheckpoint` `xdpos.go:1028-1125` | same set rule; header order is the producer rule; the penalty compare is partial (F-2026-19621) |
| `v1/double_validation.rs` `m2_tokens`, `m1_m2`, `assigned_validator`, `check_double_validation` | `ExtractValidatorsFromBytes` `xdpos.go:2732-2745`, `getM1M2` `double_validation.go:65-98`, `GetValidator` `xdpos_api.go:85-193`, `xdpos.go:1347-1363` | same (`Atoi` and Rust `parse` accept the same tokens; negative remainder wraps) |
| `v1/m2.rs` (9) | `DecryptRandomizeFromSecretsAndOpening`, `Decrypt`, `GenM2FromRandomize`, `BuildValidatorFromM2` `contracts/utils.go:312-430`, Go `math/rand` `rngSource` and `Int31n` | same (`Intn(max(i,1))` consumes one value at `i = 0`, as Go) |
| `v1/gosort.rs` (9) | `common/sort/slice.go:29-190` | same, line for line |
| `v1/snapshot.rs` `new`, `get_signers`, `reseed`, `cast`, `uncast`, `apply`, `forget_old` | `snapshot.go:59-272`, `UpdateMasternodes` `xdpos.go:2185-2189` | same; geth `inturn` is intentionally not ported (turn order is `v1::turn::in_turn`) |
| `v1/turn.rs` `index`, `hop`, `positions`, `in_turn`, `difficulty`, `check_difficulty`, `out_of_turn_wait`, `authorize` | `YourTurn` `xdpos.go:1983-2035`, `calcDifficulty` `:1875-1881`, `Hop` `utils/utils.go:29-38`, `verifySeal` `xdpos.go:1267-1322` | same; recents read as the parent's creator, the only entry within two blocks; a snapshot rebuilt by a geth bootstrap path has no recents, which xOne does not model (recovery path only) |
| `v1/switch.rs` `check_switch_block`, `is_v2_block`, `switch_masternodes` | `xdpos.go:502-505`, `:530-533`, `:2122-2127` | same (a panic in geth is a typed error) |
| `v1/mod.rs` `checkpoint_number`, `check_timestamp` | `xdpos_api.go:128-129`, `xdpos.go:981` | same |
| `v1/penalty.rs` `penalty_era`, `scan_blocks`, `creator_penalties`, `penalties_v1` | `hooks:124-240` | same where computable; other eras are geth's `ErrPenaltyDataUnavailable` path (F-2026-19621) |

No geth-XDC counterpart (123): `unit.rs` (30), `v2/safety.rs` (26), `v2/interchange.rs` (12) and `v2/liveness.rs` (2) are the signer safety record and its export, own design (`safety::decide` repeats the rules of `vote.go:404-446` and `timeout.go:225-258` before any signature, so it can only refuse more); `v2/bft/mod.rs` (21) and `v2/bft/drive.rs` (1) are the `Chain` trait and the step driver; `v2/subnet_snapshot.rs` (14) follows XDC-Subnet, not geth-XDC; `verify/eth_header.rs` (4) is the Ethereum (Hive) header rule; `verify/error.rs` (3) is error plumbing; `v2/forensics.rs` (10) only reports (no block-validity effect) and was read for shape, not line by line.

New findings:

- **(latent split, not fixed):** geth-XDC caps signing transactions at `2 * cfg.XDPoS.MaxMasternodesV2` (`core/block_validator.go:299`), and the mainnet and Apothem chain configs leave that field at 0 (`params/config.go:90`, `:1058`), so geth refuses every block with a signing transaction from `SigningTxBoundBlock`. xOne caps at 216 and 30 (`verify/body.rs:266-277`, network constant from `xone-chainspec` `networks.rs:296-307`). No block splits today: the fork block is the placeholder 99,999,999,999, which xOne reads as never active. Test: `the_signing_bound_reads_the_network_constant_not_an_unset_config_field` (`verify/body.rs`). The fix is a rule decision in geth-XDC before the fork is scheduled, so it is an issue, not a change here.

No other new divergence was found. Every other difference above is an existing strict choice, a post-pin fix, or has no effect on which blocks are valid.

## Not done

- eth/101 against a running geth-XDC: no peer offered it in the live probe above. The decoder and the geth-oracle vectors (`wire.rs`) cover it offline.
- The per-function walk of the other crates. `xone-consensus` is done (above); `xone-executor`, `xone-evm`, `xone-state`, `xone-snap`, `xone-sync`, `xone-chainspec`, `xone-net`, `xone-node`, `xone-rpc` and `xone-builder` are not. The register and the citations above are the index.
- `v2/forensics.rs` line by line (reporting only) and `v2/subnet_snapshot.rs` against XDC-Subnet.
