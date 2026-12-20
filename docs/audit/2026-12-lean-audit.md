# Lean audit, 6 December 2026

Point in time: the tip of `main` on this date whose subject records the hybrid low-S refusal. Toolchain: rustc 1.100.1, cargo-machete 0.8.0. Host: Linux, 4 cores. `tokei` is not installed. The line count below is a walk that does not follow directory links, skips `.git` and `target`, and skips `conformance/vectors`.

| What | Count |
|---|---:|
| Rust files | 969 |
| Rust lines (code, comments and blanks) | 450608 |

That walk is not a `tokei` split of production and test code. An earlier half-cut measurement (tracker 4623) used `tokei` and put most lines in `xone-node`, `xone-rpc` and `xone-sync`. This pass did not re-measure those crates with `tokei`.

Not read in full: the bodies of `xone-node`, `xone-rpc` and `xone-sync`. This pass used search, the dependency tool, the bug map and spot reads.

## Method

- `cargo machete --with-metadata` on the workspace.
- A name count of every `pub fn` whose name is at least 8 characters, over Rust, Markdown, Python, shell and TOML, links not followed.
- A search of the whole tree before calling any item unused.
- A list of remote branches before starting a tracker item that another team may own.

The node binary turns on `evm2-backend` by default (`bin/xone/Cargo.toml`). The flag `exec.backend` documents the split (`bin/xone/src/flags.rs:1053-1058`):

- The default engine is evm2 on XDC networks and on Ethereum chains, when the feature is on.
- `--exec.backend revm` keeps revm.
- System calls, EIP-8141 frame transactions, special transactions, traced runs, `eth_simulateV1`, the parallel path, and any transaction evm2 refuses, stay on revm.

revm is still on the execution path. It is not dead code.

## Rank

Score is (value times confidence) divided by risk. Only rows with a file or a command are listed.

| Id | Rank | Kind | Where | Gross lines | Risk | What to do |
|---|---|---|---|---:|---|---|
| L1 | 1 | delete | `crates/xone-chainspec/src/eip7910.rs:126-131` | 6 | low | Remove `block_fork_active`. Nothing calls it. |
| L2 | — | keep | `tests/fault/Cargo.toml` dev-dependency `alloy-trie` | 0 | low | Do not remove it. machete missed a `#[path]` include. See below. |
| L3 | 3 | reuse | `crates/xone-sync/src/light.rs:104-109` and `crates/xone-consensus/src/penalty/mod.rs:12-16` | 6 | low | One `same_set`. Do not start it here: remote branch `simplify/4649-dedup-prod` exists. Tracker 4649. |
| L4 | 4 | prove | bug-map rows still at level `example` for the RPC fixture tracker | 0 | medium | Four rows stay `example`. No remote branch for tracker 4640. A recorded pair that fails when the fix is undone was not shown this run. Leave the tracker open. |
| L5 | — | keep | `exec.backend` and the revm paths named above | thousands | needs owner | Do not drop revm. The flag still selects it, and several transaction classes never leave it. Half-cut decision D-E. |

## L1. `block_fork_active` has no caller

```126:131:crates/xone-chainspec/src/eip7910.rs
/// Whether the block fork `key` (`byzantiumBlock`, ...) is active at block `number`.
pub fn block_fork_active(info: &Eip7910, key: &str, number: u64) -> bool {
    info.block_forks
        .iter()
        .any(|(b, k)| k == key && *b <= number)
}
```

Search of the tree for `block_fork_active` returns that definition only. The name count for this `pub fn` is 1. The crate is `publish = false`. No flag, RPC method, config key or on-disk field is this function.

The live check is a private copy:

```178:183:crates/xone-consensus/src/verify/eth_header.rs
/// A `*Block` fork from the genesis config (the glacier forks have no field of their own).
fn config_block(spec: &ChainSpec, name: &str, n: u64) -> bool {
    spec.eip7910
        .as_ref()
        .is_some_and(|e| e.block_forks.iter().any(|(b, k)| k == name && n >= *b))
}
```

The predicates match (`*b <= number` and `n >= *b`). `config_block` is what header checks call. Deleting the unused function does not change `config_block`. Folding the two into one helper would edit consensus header checks. That edit is out of this cut. Tracker 4649 already owns copy-paste and has a branch.

Precondition: none. No consensus rule reads `block_fork_active`.

## L2. `alloy-trie` on `xone-fault` stays

`cargo machete --with-metadata` reports `alloy-trie` on `xone-fault` and `sha2` on `xone-net-fuzz`. A name search of `tests/fault` does not find `alloy_trie`. That search is not enough.

`tests/fault/tests/support/mod.rs:11` includes the sync test helper with `#[path]`:

```11:12:tests/fault/tests/support/mod.rs
#[path = "../../../../crates/xone-sync/tests/common/mod.rs"]
pub mod common;
```

That helper imports the crate:

```12:12:crates/xone-sync/tests/common/mod.rs
use alloy_trie::EMPTY_ROOT_HASH;
```

`cargo check -p xone-fault --all-targets` after deleting the dev-dependency fails with `unresolved import alloy_trie` in `trie_rows` and `group_commit`. The line stays. machete does not follow `#[path]`.

`sha2` on `xone-net-fuzz` stays for the same reason. `fuzz/Cargo.toml:46-49` says the dev-dependency exists because `labs/pq/src/precompile.rs` is included with `#[path]` and its test module hashes with `sha2`. The include is `fuzz/fuzz_targets/pq_precompile_verify.rs:13`. The test module starts at `labs/pq/src/precompile.rs:497`. The call is `labs/pq/src/precompile.rs:809`. This pass did not compile that test module. PQ work is out of scope.

## L3. Two copies of `same_set`

Both functions sort with `sort_unstable` and compare. `xone-sync` already depends on `xone-consensus` (`crates/xone-sync/Cargo.toml`). Sharing one function is a small edit. It is not started here because `simplify/4649-dedup-prod` is on the remote.

No test in this pass checks that the two copies stay equal.

## Weak assumptions

| Where | Assumed invariant | Check that exists |
|---|---|---|
| `crates/xone-consensus/src/verify/eth_header.rs:179-183` | A `*Block` fork is active at `n` when some pair has the same name and `n >=` the activation block. | `dao_fork_blocks_carry_the_dao_extra_data` (`eth_header.rs:654`) checks blocks 101 (the activation), 110 and 111. It does not check block 100 (one before the activation). `block_fork_active` itself has no test, because nothing calls it. |
| `crates/xone-chainspec/src/networks.rs:167-172` | The map key is the V2 switch round. The JSON field `switch_round` is decoded and ignored (`allow(dead_code)`). | No `debug_assert` compares the field to the key. The field must stay: the struct uses `deny_unknown_fields`, so dropping it would reject a file that still sends the field. |
| `crates/xone-sync/src/light.rs:104-109` | Signer-set equality is the same rule as `penalty::same_set`. | The two bodies match today. Nothing fails if one copy changes alone. |
| `bin/xone/src/flags.rs:1058` | With the default feature, plain EVM transactions run on evm2, and the classes listed in that sentence stay on revm. | Not re-proved in this pass. The sentence is the operator contract. Do not delete the revm path on the strength of the default alone. |

## Past bugs without a property or fixture revert check

`docs/plans/bug-map.tsv` at this tip, column `level`:

| Level | Rows |
|---|---:|
| property | 157 |
| example | 80 |
| none | 14 |
| retired | 6 |
| fixture | 1 |
| crash | 1 |
| Total | 259 |

The 80 `example` rows have a named test and no property-level revert text. The property trackers 4627 through 4640 own those rows. Tracker 4638 and tracker 4632 and tracker 4636 are closed. The open ones below already have a remote branch, so this pass did not edit them:

| Tracker | Remote branch that blocks a second start |
|---|---|
| 4627 | `test/storage-model-4627`, `sweep3/o05-storage-killpoints` |
| 4628 | `sweep3/o02-chain-follow-rest` |
| 4629 | `fix/4629-remaining` |
| 4630 | `test/cli-scrub-limit-4630`, `sweep3/o03-cli-fs-rest` |
| 4631 | `test/executor-nonce-chain-4631`, `sweep3/o08-exec-generators` |
| 4633 | `tests/4633-rpc-request-harness` |
| 4634 | `sweep3/o04-engine-cl-rest` |
| 4635 | `fix/4635-remaining` |
| 4637 | `tests/4637-consensus-producer-props`, `tests/4637-rpc-bounds-props` |
| 4639 | `sweep3/o10-discovery-udp` |
| 4647 | `tests/4647-shared-fakes`, `test/karn-4647-consensus` |
| 4649 | `simplify/4649-dedup-prod` |

Tracker 4640 has no branch. Its rows:

| Row | Level | Test named in the map |
|---|---|---|
| 1 | example | `crates/xone-executor/src/call.rs::the_prestate_diff_keeps_zero_before_slots_of_a_deleted_account` |
| 2 | example | `crates/xone-rpc/src/json.rs::masternodes_candidates_and_snapshot_take_the_prefix` |
| 3 | example | `crates/xone-node/src/services/backfill.rs::a_reply_is_checked_before_its_rows_are_written` |
| 4 | example | `crates/xone-node/src/services/hist.rs::audit_xdc30_begin_equal_to_end_at_a_switch_block_returns_it` |
| 5 | fixture | `conformance/rpc-parity/tests/sweep.rs::apothem_replay_window_has_no_difference_and_compares_real_rows` |

`conformance/rpc-parity` does replay recorded `prestate` calls and `XDPoS_getBlockInfoByEpochNum` (`conformance/rpc-parity/tests/sweep.rs`). This pass did not show that those recordings include the four `example` bugs, and did not undo a fix to see a test fail. Those four rows stay open.

## Performance

No profile was taken. No speed change is proposed. Sync, RPC and evm2 speed work stays with the teams that already own it.

## Already gone (do not cut again)

- Generated shell completions and the manual page are not in the tree. `ci/cli-artifacts.sh` writes them at package time from `xone completions` and `xone manpage`. A commit whose subject is "docs: remove the generated completions and man page that a later merge restored" is the removal. Tracker 4623 row C1 is done.
- Workspace `default-members` already omits `labs/pq` and `fuzz` (`Cargo.toml:5`).
- `xone-snap` and `xone-sync` already hide `testkit` behind a feature (`crates/xone-snap/src/lib.rs:23-24`, `crates/xone-sync/src/lib.rs:41-42`).
- The five storage traits named in the November ponytail audit are not in the tree (`rg` for `trait HeaderProvider` finds nothing).

## Kept on purpose

| Item | Why it stays |
|---|---|
| revm, next to evm2 | `flags.rs:1058`. Default evm2 does not make revm unused. |
| `switch_round` field | `networks.rs:171`. Required so `deny_unknown_fields` still accepts the file. |
| `docs/research/*` spike reports | `docs/adr/ADR-002.md` says the reports stay. Spec pages link them. |
| `alloy-trie` on `xone-fault` | See L2. The `#[path]` include uses `EMPTY_ROOT_HASH`. A build without the line fails. |
| `sha2` on `xone-net-fuzz` | See L2. PQ include. Not removed. |
| OTLP exporters and the split RPC worker | Trackers 4646 and 4645. 4646 is claimed elsewhere. 4645 waits on an owner decision. |
| GraphQL, the JS tracer, the parallel executor, Go oracles | Half-cut decision list. A user-visible flag or a fixture generator. Owner decision. |

## Debt ledger

`rg -n ponytail: crates bin` prints 80 hits. This pass did not mark each one `no-trigger` or name its upgrade. Samples already in the tree:

| File:line | Limit named in the comment |
|---|---|
| `crates/xone-db/src/recover.rs:7` | Fixed 128. Revisit if a reorg bound is derived. |
| `crates/xone-consensus/src/v2/pool.rs:32` | Linear scan. Revisit if a round holds thousands of entries. |
| `crates/xone-primitives/src/limits/peer.rs:53` | Fixed ban time. No repeat-offender table. |

80 markers. Trigger class of the other 77: not checked.

## Totals

| Bucket | Gross lines | Share of the 450608 Rust lines |
|---|---:|---|
| Remove in this pass (L1 only) | 6 | under 0.01 percent |
| L2, checked and kept | 0 | the machete row was a false unused dependency |
| Blocked by an existing branch (L3 and the property trackers) | not cut | — |
| Needs an owner (revm, reports, user-visible features) | not cut | — |

Net lines are known only after the cuts land.

## Not checked

- `cargo udeps` (needs a nightly toolchain that was not used). `cargo machete` does not follow `#[path]`. L2 is the case that showed this.
- Every `pub fn` whose name occurs twice. A count of 2 can be a definition plus one real caller, or a definition plus a comment. Only the count of 1 was treated as unused, and only after a second search.
- A full read of `xone-node`, `xone-rpc` and `xone-sync`.
- Any speed number. No benchmark was run.
- Whether each of the 80 `ponytail:` comments names a trigger.
