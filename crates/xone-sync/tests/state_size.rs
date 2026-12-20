#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! `state_size` counts the accounts, slots and distinct codes of a generated state, and stops
//! when asked.

use alloy_primitives::{keccak256, Address, B256, U256};
use std::cell::Cell;
use xone_primitives::{Header, WideBalance};
use xone_state::{flat::MemFlat, Account, FlatWrite, StateDiff, StateRow};
use xone_sync::{
    store::{state_size, state_size_paged, Block, Record, StateSize, Store},
    testkit::MemStore,
};

fn store() -> (MemStore, B256, B256) {
    let code = keccak256(b"code");
    let mut flat = MemFlat::default();
    for i in 1..=3u8 {
        let a = Address::repeat_byte(i);
        let mut acc = Account {
            nonce: 1,
            ..Account::default()
        };
        if i == 1 {
            // two accounts share one code; the first has two slots
            acc.code_hash = code;
            // the flat row may keep the EMPTY root; the slots still count
            flat.set_account(a, Some(acc));
            flat.set_slot(a, B256::with_last_byte(1), U256::from(7));
            flat.set_slot(a, B256::with_last_byte(2), U256::from(8));
            continue;
        }
        if i == 2 {
            acc.code_hash = code;
        }
        flat.set_account(a, Some(acc));
    }
    let h = Header::default();
    let hash = h.hash();
    (MemStore::with_anchor(h, flat, 8, 100), hash, code)
}

#[test]
fn counts_equal_the_generated_state() {
    let (s, hash, code) = store();
    let z = state_size(&s, hash, &|| false, &|h| (h == code).then_some(5))
        .unwrap()
        .unwrap();
    assert_eq!((z.accounts, z.storages, z.codes), (3, 2, 1));
    assert_eq!((z.storage_bytes, z.code_bytes), (128, 5));
    assert!(z.account_bytes > 3 * 32);
    assert_ne!(z, StateSize::default());
}

#[test]
fn a_cancelled_walk_returns_none() {
    let (s, hash, _) = store();
    let n = Cell::new(0);
    let stop = || {
        n.set(n.get() + 1);
        n.get() > 1
    };
    assert_eq!(state_size(&s, hash, &stop, &|_| None).unwrap(), None);
    assert!(state_size(&s, B256::repeat_byte(9), &|| false, &|_| None).is_err());
}

#[test]
fn pages_of_one_account_give_the_same_counts() {
    let (s, hash, code) = store();
    let paged = state_size_paged(
        &|start, f| s.walk_state_page(hash, start, 1, f),
        &|| false,
        &|h| (h == code).then_some(5),
    )
    .unwrap()
    .unwrap();
    let whole = state_size(&s, hash, &|| false, &|h| (h == code).then_some(5))
        .unwrap()
        .unwrap();
    assert_eq!(paged, whole);
    assert_eq!(paged.accounts, 3);
}

#[test]
fn a_writer_gets_the_lock_between_pages() {
    use std::sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        RwLock,
    };
    let (s, hash, _) = store();
    let s = RwLock::new(s);
    let wrote = AtomicBool::new(false);
    let pages = AtomicUsize::new(0);
    let z = state_size_paged(
        &|start, f| {
            let n = pages.fetch_add(1, Ordering::SeqCst);
            if n == 1 {
                // mid-walk: a writer must get the write lock now, not after the walk
                std::thread::scope(|t| {
                    t.spawn(|| {
                        drop(s.write().unwrap());
                        wrote.store(true, Ordering::SeqCst);
                    });
                });
                assert!(wrote.load(Ordering::SeqCst));
            }
            s.read().unwrap().walk_state_page(hash, start, 1, f)
        },
        &|| false,
        &|_| None,
    )
    .unwrap()
    .unwrap();
    assert!(pages.load(Ordering::SeqCst) >= 3);
    assert_eq!(z.accounts, 3);
}

#[test]
fn a_block_that_leaves_the_window_mid_walk_is_an_error() {
    let (s, hash, _) = store();
    let n = Cell::new(0);
    let r = state_size_paged(
        &|start, f| {
            n.set(n.get() + 1);
            // the second page finds the block gone
            let h = if n.get() == 2 {
                B256::repeat_byte(9)
            } else {
                hash
            };
            s.walk_state_page(h, start, 1, f)
        },
        &|| false,
        &|_| None,
    );
    assert!(r.is_err());
}

/// Bytecode shared by two contracts in the known state.
const SHARED: &[u8] = &[0x60, 0x00, 0x60, 0x00, 0x55, 0x00];
/// Bytecode of the contract the next block creates. A different hash from [`SHARED`].
const CREATED: &[u8] = &[0x00];

fn funded(balance: u64) -> Account {
    Account {
        nonce: 1,
        balance: WideBalance::from(U256::from(balance)),
        ..Account::default()
    }
}

fn coded(code: &[u8]) -> Account {
    Account {
        nonce: 1,
        code_hash: keccak256(code),
        ..Account::default()
    }
}

/// 32-byte hashed key plus the slim account RLP: the account-byte sum `state_size` reports.
fn account_bytes(accounts: &[Account]) -> u64 {
    accounts
        .iter()
        .map(|a| 32 + u64::try_from(a.slim_rlp().len()).unwrap())
        .sum()
}

/// One EOA and two contracts that share one code, with one slot. Counts and bytes are those of
/// that state. The next block creates one contract with a new code, so `codes` grows by one, and
/// a page of one account gives the same totals.
#[test]
fn a_known_state_has_exact_counts_and_a_created_contract_adds_one_code() {
    let shared = keccak256(SHARED);
    let created_hash = keccak256(CREATED);
    let (eoa, contract, twin, created) =
        (funded(1_000), coded(SHARED), coded(SHARED), coded(CREATED));
    let mut flat = MemFlat::default();
    flat.set_account(Address::repeat_byte(1), Some(eoa.clone()));
    flat.set_account(Address::repeat_byte(2), Some(contract.clone()));
    flat.set_slot(
        Address::repeat_byte(2),
        B256::with_last_byte(1),
        U256::from(7),
    );
    flat.set_account(Address::repeat_byte(3), Some(twin.clone()));
    let header = Header::default();
    let hash = header.hash();
    let mut s = MemStore::with_anchor(header, flat, 8, 100);
    let len = |h: B256| {
        if h == shared {
            Some(SHARED.len())
        } else if h == created_hash {
            Some(CREATED.len())
        } else {
            None
        }
    };
    let rows = s.state_rows(hash).unwrap();
    let z = state_size(&s, hash, &|| false, &len).unwrap().unwrap();
    assert_eq!(s.state_rows(hash).unwrap(), rows, "the count reads state");
    let want = StateSize {
        accounts: 3,
        account_bytes: account_bytes(&[eoa, contract, twin]),
        storages: 1,
        storage_bytes: 64,
        codes: 1,
        code_bytes: u64::try_from(SHARED.len()).unwrap(),
    };
    assert_eq!(z, want);

    // one account per page: the counter never sees the whole state in one call
    let most = Cell::new(0usize);
    let paged = state_size_paged(
        &|start, f| {
            let n = Cell::new(0usize);
            let next = s.walk_state_page(hash, start, 1, &mut |row| {
                if matches!(row, StateRow::Account(..)) {
                    n.set(n.get() + 1);
                }
                f(row)
            })?;
            most.set(most.get().max(n.get()));
            Ok(next)
        },
        &|| false,
        &len,
    )
    .unwrap()
    .unwrap();
    assert_eq!(paged, want);
    assert_eq!(most.get(), 1);
    assert!(want.accounts > u64::try_from(most.get()).unwrap());

    let child = Header {
        number: 1,
        parent_hash: hash,
        ..Header::default()
    };
    let mut diff = StateDiff::default();
    diff.accounts
        .insert(Address::repeat_byte(4), Some(created.clone()));
    s.commit_block(
        &Record {
            block: Block::new(child.clone(), Default::default()),
            receipts: vec![],
            diff,
            aux: Default::default(),
        },
        None,
    )
    .unwrap();
    let after = state_size(&s, child.hash(), &|| false, &len)
        .unwrap()
        .unwrap();
    assert_eq!(
        after,
        StateSize {
            accounts: want.accounts + 1,
            account_bytes: want.account_bytes + account_bytes(&[created]),
            storages: want.storages,
            storage_bytes: want.storage_bytes,
            codes: want.codes + 1,
            code_bytes: want.code_bytes + u64::try_from(CREATED.len()).unwrap(),
        }
    );
    assert_eq!(
        state_size(&s, hash, &|| false, &len).unwrap().unwrap(),
        want,
        "the earlier block's state is unchanged"
    );
    assert!(state_size(&s, B256::repeat_byte(9), &|| false, &len).is_err());
}
