#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! The diff the block-access-list catch-up hands the store for a deleted or recreated account.
//! The store writes it as a block row, and the row codec refuses a wiped account that is listed as
//! deleted or not listed at all; applied to the parent's rows it must give the header's state root.
//! The test lives here, not in xone-executor, because it needs the row codec of this crate and the
//! executor cannot depend on it.

use alloy_primitives::{keccak256, Address, B256, KECCAK256_EMPTY, U256};
use alloy_trie::{HashBuilder, Nibbles};
use xone_executor::{try_apply_bal_block, Bal, LiveState};
use xone_primitives::{Header, WideBalance};
use xone_state::{trie::flat_root, Account, FlatWrite, MemFlat, StateDiff};
use xone_sync::mdbx::codec::{dec_diff, enc_diff};

type ParentRow = (Address, Account, Vec<(B256, U256)>);

fn account(balance: u64, slots: &[(B256, U256)]) -> Account {
    let mut hb = HashBuilder::default();
    for (k, v) in slots {
        hb.add_leaf(Nibbles::unpack(keccak256(k)), &alloy_rlp::encode(v));
    }
    Account {
        nonce: 0,
        balance: WideBalance::from(U256::from(balance)),
        storage_root: if slots.is_empty() {
            alloy_trie::EMPTY_ROOT_HASH
        } else {
            hb.root()
        },
        code_hash: KECCAK256_EMPTY,
    }
}

/// The parent's hashed rows as the catch-up keeps them, and the same rows as a flat state.
fn parent_state(rows: &[ParentRow]) -> (LiveState, MemFlat) {
    let mut live = LiveState::default();
    let mut flat = MemFlat::default();
    for (a, acc, slots) in rows {
        let ha = keccak256(a);
        live.accounts.insert(ha, acc.clone());
        flat.set_hashed_account(ha, Some(acc.clone()));
        for (k, v) in slots {
            let hs = keccak256(k);
            live.storage.entry(ha).or_default().insert(hs, *v);
            flat.set_hashed_slot(ha, hs, *v);
        }
    }
    (live, flat)
}

/// Applies `bal` on top of the parent's rows and returns the diff, with the header's root set to `want`.
fn catch_up(live: &LiveState, flat: &MemFlat, bal: &Bal, want: B256) -> StateDiff {
    let parent = Header {
        number: 10,
        state_root: flat_root(flat),
        ..Header::default()
    };
    let header = Header {
        number: 11,
        parent_hash: parent.hash(),
        state_root: want,
        block_access_list_hash: Some(bal.hash()),
        ..Header::default()
    };
    let mut state = live.clone();
    try_apply_bal_block(&parent, &header, &bal.encode(), &mut state, 24_576)
        .unwrap_or_else(|e| panic!("catch-up refused: {e}"))
}

/// Every wiped account is listed as a surviving one, and the row codec takes the diff back unchanged.
fn assert_storable(diff: &StateDiff) {
    for a in &diff.wiped {
        assert!(
            matches!(diff.accounts.get(a), Some(Some(_))),
            "wiped account {a} is not listed as a surviving account"
        );
    }
    assert_eq!(
        dec_diff(&enc_diff(diff)).as_ref(),
        Some(diff),
        "the row codec does not take the diff back"
    );
}

#[test]
fn a_pre_funded_address_deleted_in_one_transaction_gives_a_storable_diff() {
    let a = Address::repeat_byte(0xa1);
    let beneficiary = Address::repeat_byte(0xb2);
    // the counterfactual address held 5 wei and nothing else before the block
    let (live, flat) = parent_state(&[(a, account(5, &[]), vec![])]);
    // the contract deployed there destroyed itself in the same transaction and sent the 5 wei on
    let mut bal = Bal::default();
    bal.balance(1, a, U256::ZERO);
    bal.balance(1, beneficiary, U256::from(5u64));
    let (_, after) = parent_state(&[(beneficiary, account(5, &[]), vec![])]);
    let diff = catch_up(&live, &flat, &bal, flat_root(&after));
    assert_eq!(diff.accounts.get(&a), Some(&None), "the account is deleted");
    assert_storable(&diff);
    // the diff applied to the parent's rows gives the header's root
    let mut applied = flat.clone();
    diff.apply(&mut applied).unwrap();
    assert_eq!(flat_root(&applied), flat_root(&after));
}

#[test]
fn an_account_deleted_and_recreated_unchanged_keeps_its_record_and_slots() {
    let a = Address::repeat_byte(0xa1);
    let slot = B256::with_last_byte(1);
    let seven = U256::from(7u64);
    let (live, flat) = parent_state(&[(a, account(5, &[(slot, seven)]), vec![(slot, seven)])]);
    // transaction 1 empties the account and its slot, transaction 2 gives both back as they were
    let mut bal = Bal::default();
    bal.balance(1, a, U256::ZERO);
    bal.storage_write(1, a, slot, B256::ZERO);
    bal.balance(2, a, U256::from(5u64));
    bal.storage_write(2, a, slot, B256::from(seven));
    // the block's net effect is nothing: the root is the parent's
    let diff = catch_up(&live, &flat, &bal, flat_root(&flat));
    assert_storable(&diff);
    assert!(diff.wiped.contains(&a), "the recreated account is marked");
    assert!(
        matches!(diff.accounts.get(&a), Some(Some(_))),
        "the recreated account stays listed"
    );
    assert_eq!(
        diff.storage.get(&(a, slot)),
        Some(&seven),
        "the slot that kept its value stays listed"
    );
    // normal execution of the same block writes exactly this: the wipe, then the recreated rows
    let mut applied = flat.clone();
    diff.apply(&mut applied).unwrap();
    assert_eq!(flat_root(&applied), flat_root(&flat), "the state differs");
}
