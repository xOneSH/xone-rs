# Mutation testing of the consensus crate, 2026-11-20 (XOR-AUD-01, #2114)

Tool: `cargo-mutants` 27.1.0, `cargo mutants -p xone-consensus` with the whole test suite of the crate (the nightly job in `ci.yml` and `mutants.toml` run `--lib` only, which is 54 tests; the integration tests carry most of the consensus checks). Scope: nine files that decide whether a header, body, certificate or BFT message is accepted: `verify/header.rs`, `verify/body.rs`, `v2/cert.rs`, `v2/epoch_switch.rs`, `v2/syncinfo.rs`, `v2/bft/{vote,timeout,rule}.rs`, `penalty/comeback.rs`. 429 mutants of the 1,787 in the crate.

| Outcome | Count |
|---|---:|
| Caught | 361 |
| Missed (survived) | 55 |
| Timeout (the mutant loops; counted as detected) | 5 |
| Unviable | 8 |

Score: 361 of 421 viable mutants caught, 86 percent.

A note on method: the first pass ran two jobs against one shared cargo target directory, so builds of different mutants overwrote each other and some verdicts were wrong (for instance `verify_v1 -> Ok(())` showed as missed and is caught). The 55 survivors below are from a rerun of every survivor and every untested mutant with isolated build directories. The 267 mutants of the first pass that were caught were not rerun; a wrong "caught" there is possible and would only hide a survivor.

## Survivors, by cause

| File | Survivors | Cause |
|---|---:|---|
| `v2/cert.rs` | 2 | `unique_signers` (the wrapper over `unique_signers_with`) is called by nothing. Dead code, not a test gap. |
| `v2/epoch_switch.rs` | 7 | `of_header` (6) is called by nothing. Dead code. The 7th, `lists` line 116, `q.number == v2.switch_block + 1` with `+` changed: no test checks the list chosen for the first block after the V2 switch against a block that is not at that number. A test gap in a consensus path. |
| `v2/syncinfo.rs` | 1 | `n > MAX_PEER_SIGNATURES` at the limit: no test sends exactly the cap. |
| `v2/bft/vote.rs` | 6 | Four were in the vote look-ahead check (`round < m.round || round > m.round + VOTE_LOOKAHEAD`); the test added with this record kills them. Two remain in `form_qc` (`&&` to `||` in the filter on gap number, block info and epoch membership): no test mixes votes of another gap, another block and non-members into one round. |
| `v2/bft/timeout.rs` | 4 | The two quorum gates of `on_timeout` (head epoch and round epoch): no test where the two epochs differ in size. |
| `verify/header.rs` | 6 | the post-merge test on Ethereum-layout headers (lines 136 and 137), the parent number arithmetic of `parent_link` (194), and three V2 boundaries (341, 354, 418). |
| `verify/body.rs` | 29 | Ethereum-rules checks on blob gas (306 to 341), the Osaka and signing-bound size cap (250 to 256), and the size helpers (`block_size`, `list_len`, `list_len_str`, `tx_recipient`, `Receipt::encode_network`). XDC mainnet and Apothem carry no blobs, so only the Ethereum networks reach them. |

None of the survivors is a defect in the code: each is a check that the tests do not pin. Two are dead code that a later pass can delete.

## Added in this pass

`a_vote_is_pooled_up_to_the_lookahead_and_dropped_beyond_it` in `crates/xone-consensus/tests/bft_machine.rs`. Checked by hand against the three look-ahead mutants of line 95 (`>` to `>=`, `<` to `>`, `||` to `&&`): the test fails for each.

## Not done

- 1,358 mutants of the crate outside these nine files (`v1/gosort.rs` 231, `v2/safety.rs` 161, `reward/mod.rs` 145, `v1/turn.rs` 81 and others): about 8 hours on this box.
- Killing the other 49 survivors. The list is in the comment on #2114.
- `xone-primitives` and `xone-signer`, which `mutants.toml` also lists.

## Follow-up pass (2026-11-22, #2114)

- `unique_signers` in `v2/cert.rs` was removed as dead code in PR #2411.
- `of_header` in `v2/epoch_switch.rs` has active callers (`xone-executor`, `xone-node`, `xone-sync`, `xone-rpc`), so it is retained rather than deleted.
- Added targeted unit and integration tests covering the remaining surviving mutants in `v2/epoch_switch.rs` (`lists` switch_block + 1 guard), `v2/syncinfo.rs` (`MAX_PEER_SIGNATURES` boundary), `v2/bft/vote.rs` (`form_qc` filter conjunctions), `v2/bft/timeout.rs` (`on_timeout` dual epoch gates), `verify/header.rs` (`ethereum_layout` pre-merge/Paris gate, `parent_link` arithmetic, `now` and `gas_used` boundaries, epoch-switch zero nonce), and `verify/body.rs` (`Receipt::encode_network`, `tx_recipient`, `tx_facts` blobs, blob-gas fork limits 6/9, `signing_tx_bound` `MAX_BLOCK_SIZE` and `2 * max_masternodes_v2`).
- Remaining full-crate 1,358-mutant 8h sweep and `xone-primitives` / `xone-signer` mutation pass tracked in a separate follow-up issue.

## `v2/safety.rs` pass (2026-11-23, #2439)

`cargo mutants --file crates/xone-consensus/src/v2/safety.rs`: 95 mutants in 83 min, 82 caught, 8 unviable, 5 missed.

| Line | Mutant | Verdict |
|---|---|---|
| 407 | `decide`: `i.round < slot.round` to `<=` | Equivalent. `decide` returns earlier when `slot.round == i.round`, so the two operators never differ here. |
| 552 | `credit_bridged`: `h > from` to `>=` | Equivalent. With `h == from` the branch adds `(g + FRESH).min(from) - from = 0` and sets `from = h`, which it already is. |
| 555 | `credit_bridged`: `got +=` to `-=`, and `g + FRESH` to `g - FRESH` | Test gap, closed: `a_broken_bridge_pays_the_unpaid_fresh_tail_of_the_previous_message` fails for both (checked by hand). |
| 564 | `credit_bridged`: `h > g` to `>=` | Equivalent. With `h == g`, `gossip` is set to the value it already holds. |

The ADR-010 vote bound (`i.round <= rec.highest_voted_round`, line 416) is caught by the existing tests.

## `xone-signer` pass (2026-11-23, #2439)

Full crate: 472 mutants in 2 h, 381 caught, 48 unviable, 15 timeouts, 28 missed (plus 1 in a re-run). Tests added in this pass: `secret.rs` `debug_prints_a_marker_and_no_bytes`, `secure_file.rs` `a_file_of_exactly_max_bytes_is_read_whole`, `tests/keys.rs` `local_signer_debug_shows_the_address_only` and `an_in_process_signer_lists_no_accounts`, and in `remote.rs` `key_lists_take_the_cap_public_key_strings_and_address_objects`, `io_errors_are_classified`, `a_get_names_the_port_and_carries_no_body_headers`, `a_reply_of_one_mib_is_read_and_one_byte_more_is_refused` and `health_and_accounts_wait_before_a_retry_and_not_after_the_last`.

A re-run of the touched functions (99 mutants): 74 caught, 5 timeouts, 14 unviable, 6 missed. The `accounts` `Ok(vec![Default])` mutant is now killed by `an_in_process_signer_lists_no_accounts`, which was added after the re-run started. The other five are equivalent:

| Line | Mutant | Why equivalent |
|---|---|---|
| `remote.rs:98` | trait default `accounts` to `Ok(vec![])` | The same value as `Ok(Vec::new())`. |
| `remote.rs:783` | `Stream::flush` to `Ok(())` | A plain `TcpStream` flush is a no-op, and the rustls `StreamOwned` write already sends the records. The TLS health tests pass either way. |
| `remote.rs:799` | `method == "GET" && body.is_empty()` to `\|\|` | Each call site sends either a GET with no body or a POST with a body. The two operators differ only on a GET with a body or a POST without one. |
| `remote.rs:831` | the `Interrupted` read guard to `false` | `EINTR` is not reproducible in a test; the read is retried by the OS on Linux. |
| `secure_file.rs:59` | `take(max + 1)` to `take(max * 1)` | The metadata check above already refuses a file longer than `max`. The bound matters only if the file grows between the two calls. |

`local_keystore.rs:324` (`iters > MAX_PBKDF2_C` to `>=`) is not pinned: a test at exactly 2^24 PBKDF2 rounds takes too long for the suite. The bound is one round of 16.7 million.

## `v1/gosort.rs`, `reward/mod.rs` and `xone-primitives` pass (2026-11-23, #2439)

Sweeps: gosort 231 mutants (188 caught, 11 timeouts, 32 missed); reward 145 (122 caught, 3 unviable, 20 missed); xone-primitives 289 (236 caught, 19 unviable, 34 missed).

Tests added:
- `gosort`: `equals_geth_sort_slice_on_ties`, 195 cases from geth-XDC's own `common/sort.Slice` (`conformance/vectors/gosort`, ties, sorted, reversed, sawtooth, organ pipe and median-of-three killer inputs).
- `reward`: `tier_reward_equals_go_big_float` (613 values from Go's `big.Float`, `conformance/vectors/reward/tier_reward_bits.json`) and `flat_counts_drop_failed_sign_txs_only_under_the_receipt_rule` (also `masternodes()` and `Holders::root`).
- `xone-primitives`: `tests/mutation_2439.rs` (wide balance edges, header trailing bytes, the 0x80 hash placeholder, subnet header lists, `SealedHeader`, queue and peer-budget state, `HYBRID_FRAMING`) and `tests/signer_cache_len.rs`.

Equivalent:
- `reward/mod.rs` `split` lines 312 to 321: `VOTER_PERCENT` is 0, so the voter pool is 0 and every share is 0 with or without the mutation.
- `AlgorithmId::id` to `1`: the enum has one variant, `Secp256k1Keccak = 1`.
- `crypto_hybrid.rs:23`, `1 + 2 + 2*2 + 4`: still 11.
- `verify_hybrid` line 179: unreachable while `never_active` refuses every PQ id (groundwork, #1961).
