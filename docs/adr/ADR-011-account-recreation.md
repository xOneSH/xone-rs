# ADR-011: Account recreation after deletion in one block (a wipe marker in the state diff)

* Status: **Proposed.** A draft for the owner, implemented on the branch of the PR that carries this text (the code follows the proposal; the owner's acceptance is still open). Nobody but the owner changes this line. Issue: account recreation within one block.
* Date: 2026-11-15
* Pins: geth-XDC oracle `XDCIndia/go-ethereum` `6fc8e8c2088b7f18264f5663036669d04fa7becf` (`conformance/PIN`). The geth lines below were read from `core/state/statedb.go` at that SHA on 2026-11-15.
* Related: ADR-005 (storage and publication), `spec/state/changesets.md` ("Legacy" section), `spec/execution/block-processing-order.md` (line 31), ADR-009 (replay gates), the sequential replay conformance issue (replay), the crash-safe storage publication and recovery issue (restart and unwind).

## Problem

An account deleted in a block and created again later in the same block (for example SELFDESTRUCT in one transaction, `CREATE2` at the same address in the next) is refused today:

* Before this change, `crates/xone-executor/src/overlay.rs:123` returned `OverlayError::Recreated` from `Overlay::set`, so the block cannot be imported. A node that meets such a block stops at it. The chain does not stop: geth-XDC accepts the block.
* The reason is the shape of `StateDiff` (`crates/xone-state/src/changeset.rs`): `accounts[a] = None` deletes the account **and all its storage**; `accounts[a] = Some(x)` keeps the old storage and applies the listed slots. There is no way to say "wipe the storage, then write these slots". `spec/state/changesets.md` ("Legacy") records the same limit.

## Rule (verified at the pin)

At the end of a block the state of the account is: the new account record, with storage equal to the slots written after the deletion and nothing from before it. Slots of the old account that the new one does not write are absent, not kept.

geth-XDC `core/state/statedb.go` at `6fc8e8c2`:

* `Finalise` (`:831-837`): a self-destructed account (or an empty one under EIP-158) leaves the live objects and is recorded in `stateObjectsDestruct`; only the first destruction of an address in the block is kept.
* `getStateObject` (`:641-644`): for an address in `stateObjectsDestruct` it returns nil, so the storage of the old incarnation is never read again in the block.
* `createObject` (`:687-692`): the new object is `newObject(s, addr, nil)`, with no origin and an empty storage.
* `handleDestruction` (`:1250-1299`): for each destructed address whose origin existed (`prev != nil`, `:1263`) the old account is deleted and its storage is wiped (`deleteStorage` of `prev.Root`, after the `rules.IsCancun` check at `:1278-1280`, which returns "unexpected storage wiping" for a non-empty origin storage from Cancun on, where EIP-6780 keeps SELFDESTRUCT from deleting a contract that was not created in the same transaction); the resurrected object is then written as a new account. A destructed address whose origin was nil (created and destroyed in the block, `:1263`) is a null to null change and wipes nothing.

## What the code already does

* `HashedDiff::apply` (`changeset.rs`) already enumerates the **hashed** slots of a deleted account in the flat tables and zeroes them, and a later slot write of the same block keeps the value the wipe recorded as the previous one (`entry(...).or_insert_with`, "A wiped slot keeps the value recorded by the wipe"). The flat layer is ready for wipe then write.
* `StateTrie::apply` (`crates/xone-state/src/mpt.rs`, the `listed && new.is_none()` branch) drops the storage trie of the account, remembers it in `wiped` for a persisted trie, and the flush writes `del_prefix` first, then `del`, then `put` (`crates/xone-sync/src/mdbx/trierows.rs` `write_flush`). New rows for a recreated account therefore replace the deleted prefix in the same transaction.
* No preimage is needed for this: the wipe works on hashed keys. Preimages are only for `xpre` and debug responses (`FlatWrite::note_preimages`).

## Decision (proposal): a wipe marker

1. `StateDiff` and `HashedDiff` get one more field, `wiped: BTreeSet<Address>` (hashed: `BTreeSet<B256>`): accounts whose storage is wiped **before** this diff's slot writes. An account in `accounts` as `None` is wiped by definition and need not be listed. An account in `accounts` as `Some(x)` and in `wiped` is a recreation.
2. Executor (`Overlay`): `delete` already records the wipe in its private `wiped` set; `take()` returns that set (accounts deleted at some point in the block and present at the end), and for those accounts compares storage values with zero, not with the base value (the base slots no longer exist). `set` no longer returns `Recreated`. The EIP-7928 read record is unchanged (reads are of the value the block saw).
3. Flat apply: for each account in `wiped` that ends as `Some`, run the existing wipe step (enumerate hashed slots, record previous values, zero them), set the account, then write the diff's slots. The changeset keeps its shape: the previous account record and the previous value of every touched slot, first recorded value wins.
4. Trie apply: for an account in `wiped` that ends as `Some`, run the same steps as for a deletion (drop the in-memory storage trie, remember the account in `wiped`, push to the undo record), then continue as for a surviving account with `base = EMPTY` and a new empty storage trie. `Undo` restores both the old trie and the wiped flag.
5. Unwind: `ChangeSet::revert` already writes back previous values for every key it lists, including slots the wipe zeroed and slots the block then wrote. No change.
6. Migration: none. Changesets on disk are `ChangeSet` rows (previous record and previous slot values) and cannot differ between a deletion and a recreation. The marker exists in memory only, in the diff handed to apply. Archive history rows are written from the changeset and are unchanged. No datadir marker change, no format version.

## Alternatives

**B. Net diff with explicit zeros (keep `StateDiff` as it is).** The executor lists a zero for every base slot of the deleted account that the recreated account does not write. Cost: the executor must enumerate the base storage of the account with **raw** slot keys. `StateRead` (`crates/xone-state/src/provider.rs`) has only point reads, and a snap-synced or minimal datadir has hashed slot keys and no preimages, so the raw keys are not available. Making them available means preimage retention for every account that can be deleted or a trait change to enumerate hashed slots and a diff keyed by hash for this case, which is the wipe marker with extra steps. The cost grows with the size of the deleted storage (a block diff with millions of zero rows).

**C. Keep refusing.** Leave `OverlayError::Recreated`. Cost: zero code, but the node halts on the first such block on any network, and a halted validator is penalised. It is a correct refusal only while no chain we follow has such a block; the replay and the net2040 and Apothem archives cannot show that for future blocks. Not acceptable for mainnet follow.

**D. Re-execute the block in two parts (before the deletion, after the creation) and merge.** No diff change, but it moves block semantics (gas, receipts, logs, state root order) out of the executor and has no oracle. Rejected.

## Costs of the proposal

* Changes in `xone-state` (diff types, flat apply, trie apply, undo), `xone-executor` (`Overlay::take`, `set`), and the callers that build a `StateDiff` (the diff type gains a field; every literal construction needs `..Default::default()` or the new field). Several hundred lines in total, in the consensus-critical path.
* Gates before merge: the net2040 replay 0..=20,000 at 0 mismatches (no block of that range recreates an account, so it only proves no regression), plus new vectors: a block that deletes and recreates one account with and without surviving old slots, checked against geth-XDC state roots (a devnet block produced by the oracle), the unwind and restart property tests in `crates/xone-state/tests` over such a block, and the persisted-trie flush test that checks `del_prefix` then `put`.
* Risk: the trie path (`wiped` plus a new trie in one apply) is the part most likely to be wrong; it has no real-data test today and needs the oracle devnet block first.

## Implementation (the PR that carries this text)

* `xone-state`: `StateDiff.wiped` and `HashedDiff.wiped` (`changeset.rs`), `StateDiff::wipes`; `HashedDiff::apply` and `MemFlat::commit_written` wipe a listed account's hashed slots before the slot writes (the changeset keeps the first recorded previous value); `StateTrie::apply_wiping` (`mpt.rs`, `apply` calls it with an empty set) drops the storage trie and starts the new one from `EMPTY`; `StateView::storage` and `root_after` read the marker; `StateProvider` passes it on.
* `xone-sync`: `write_diff` (`mdbx/mod.rs`) wipes the stored rows of a marked account and keeps the changeset row that the wipe wrote for a slot the block then rewrites; `enc_diff` and `dec_diff` (`mdbx/codec.rs`) carry the set as an optional last section, so every existing diff has the same bytes, an old reader refuses a diff that uses it (trailing bytes), and a marker on an account the diff deletes or does not list is refused; `After::storage` (`xdc.rs`) reads the marker.
* `xone-executor`: `Overlay::set` no longer returns `Recreated` (the variant is removed); `Overlay::take` returns `wiped` for an account deleted in the block, present at its end and present in the parent state, and compares the slots of such an account with zero.
* Tests: `overlay::tests::a_recreated_account_loses_the_slots_of_its_old_incarnation` (delete, then credit and a new slot, then flat table, root of a fresh account, revert), `an_account_absent_from_the_parent_needs_no_wipe_marker`, `a_plain_deletion_has_no_marker`; the property tests `hashed_roots_equal_the_address_keyed_model_and_unwind_restores_them`, `apply_n_then_revert_n_restores_state_and_root`, `persisted_trie_equals_in_memory_trie` (rows equal a fresh trie after every block, unwind and restart) and `disk_flat_equals_mem_flat` (store rows, changesets, history rows and roots) now generate wiped accounts; `the_wipe_marker_is_a_compatible_last_section` in the codec.
* Not done: the oracle vector (a geth-XDC devnet block that deletes and recreates an account, state root equal) and the owner's acceptance. Until the vector exists the rule is checked against geth's source, not against a geth state root.

## Owner acceptance record

To accept, the owner replaces the Status line with `Status: **Accepted**, <date>, <owner>` and fills this block.

| Item | Proposed value | Owner entry |
| --- | --- | --- |
| Design | wipe marker in `StateDiff` and `HashedDiff` (alternative A) | accept / choose B, C or D: ______ |
| On-disk migration | none (changeset shape unchanged) | accept / require: ______ |
| Oracle vector | a geth-XDC devnet block that deletes and recreates an account, state root equal | accept / other evidence: ______ |
