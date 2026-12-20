//! snap/2 catch-up (EIP-8189): block access lists carry a downloaded state from its pivot
//! to a later head, in place of `GetTrieNodes` healing.
//!
//! Sans-IO, like the rest of the crate. A list is trusted only after two checks: its keccak256
//! equals the `blockAccessListHash` of the block header ([`fetch`]), and the state root after all
//! lists are applied equals the head header's root ([`catch_up`]). On a root mismatch the store is
//! put back as it was, so the caller can fall back to trie healing.
//!
//! A list holds absolute post-values, each keyed by its block access index, so the last one wins
//! and applying lists in block order is correct for a row downloaded at any block between the
//! pivot and the head. The store must hold complete storage for every account a list touches.
//!
//! The wire structs repeat `xone_executor::bal` (xone-snap ranks below xone-executor); the format
//! is EIP-7928 consensus RLP.

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use alloy_rlp::RlpDecodable;
use alloy_trie::EMPTY_ROOT_HASH;
use std::collections::BTreeMap;
use xone_state::Account;

use crate::{
    client::{Fault, PeerError, PeerSource, StateStore},
    codec::{GetAccessLists, Message},
};

#[derive(RlpDecodable)]
struct IndexedValue {
    index: u32,
    value: U256,
}
#[derive(RlpDecodable)]
struct IndexedNonce {
    index: u32,
    nonce: u64,
}
#[derive(RlpDecodable)]
struct IndexedCode {
    index: u32,
    code: Bytes,
}
#[derive(RlpDecodable)]
struct SlotChanges {
    slot: U256,
    changes: Vec<IndexedValue>,
}
#[derive(RlpDecodable)]
struct AccountAccess {
    address: Address,
    storage_changes: Vec<SlotChanges>,
    /// Reads carry no value; the field keeps the list shape.
    _storage_reads: Vec<U256>,
    balance_changes: Vec<IndexedValue>,
    nonce_changes: Vec<IndexedNonce>,
    code_changes: Vec<IndexedCode>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AccessError {
    #[error("malformed access list: {0}")]
    Rlp(String),
    #[error("state root after the access lists is {got}, the header has {want}")]
    Root { got: B256, want: B256 },
}

/// The values one block (or a run of blocks) leaves in one account.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Delta {
    pub balance: Option<U256>,
    pub nonce: Option<u64>,
    pub code: Option<Bytes>,
    /// Slot to its last value.
    pub storage: BTreeMap<B256, U256>,
}

/// The final values of an exact EIP-7928 list: per account and field, the change with the highest
/// block access index. Reads carry no value.
pub fn decode(raw: &[u8]) -> Result<BTreeMap<Address, Delta>, AccessError> {
    let list: Vec<AccountAccess> =
        alloy_rlp::decode_exact(raw).map_err(|e| AccessError::Rlp(e.to_string()))?;
    let mut out: BTreeMap<Address, Delta> = BTreeMap::new();
    for a in list {
        let d = out.entry(a.address).or_default();
        for s in a.storage_changes {
            if let Some(last) = s.changes.into_iter().max_by_key(|c| c.index) {
                d.storage
                    .insert(B256::from(s.slot.to_be_bytes::<32>()), last.value);
            }
        }
        d.balance = a
            .balance_changes
            .into_iter()
            .max_by_key(|c| c.index)
            .map(|c| c.value);
        d.nonce = a
            .nonce_changes
            .into_iter()
            .max_by_key(|c| c.index)
            .map(|c| c.nonce);
        d.code = a
            .code_changes
            .into_iter()
            .max_by_key(|c| c.index)
            .map(|c| c.code);
    }
    Ok(out)
}

/// Merges `later` over `into`: a field `later` sets replaces the one in `into`.
fn merge(into: &mut BTreeMap<Address, Delta>, later: BTreeMap<Address, Delta>) {
    for (a, d) in later {
        let e = into.entry(a).or_default();
        e.balance = d.balance.or(e.balance.take());
        e.nonce = d.nonce.or(e.nonce.take());
        e.code = d.code.or(e.code.take());
        e.storage.extend(d.storage);
    }
}

/// The merged values of `lists`, in block order: the last list that sets a field wins.
pub fn merged(lists: &[Bytes]) -> Result<BTreeMap<Address, Delta>, AccessError> {
    let mut all = BTreeMap::new();
    for raw in lists {
        merge(&mut all, decode(raw)?);
    }
    Ok(all)
}

/// The account row after `d`, given the row before and the storage root after the slots of `d`
/// were applied; `None` when the account is empty (a state holds no empty account).
pub fn account_after(old: Option<Account>, d: &Delta, storage_root: B256) -> Option<Account> {
    let mut acct = old.unwrap_or(Account {
        nonce: 0,
        balance: Default::default(),
        storage_root: EMPTY_ROOT_HASH,
        code_hash: KECCAK256_EMPTY,
    });
    if let Some(b) = d.balance {
        acct.balance = b.into();
    }
    if let Some(n) = d.nonce {
        acct.nonce = n;
    }
    if let Some(code) = &d.code {
        acct.code_hash = if code.is_empty() {
            KECCAK256_EMPTY
        } else {
            keccak256(code)
        };
    }
    acct.storage_root = storage_root;
    let empty = acct.nonce == 0
        && acct.balance == Default::default()
        && acct.code_hash == KECCAK256_EMPTY
        && acct.storage_root == EMPTY_ROOT_HASH;
    (!empty).then_some(acct)
}

/// What a store held for the accounts a catch-up touched, to put them back.
struct Undo {
    rows: Vec<Row>,
}

/// An account hash with its account row and its slots before the catch-up.
type Row = (B256, Option<Account>, Option<BTreeMap<B256, U256>>);

fn apply(store: &mut StateStore, deltas: BTreeMap<Address, Delta>) -> Undo {
    let mut undo = Undo { rows: Vec::new() };
    for (addr, d) in deltas {
        let h = keccak256(addr);
        undo.rows.push((
            h,
            store.accounts.get(&h).cloned(),
            store.storage.get(&h).cloned(),
        ));
        let old = store.accounts.get(&h).cloned();
        if let Some(code) = &d.code {
            if !code.is_empty() {
                store.codes.insert(keccak256(code), code.clone());
            }
        }
        let slots = store.storage.entry(h).or_default();
        for (k, v) in &d.storage {
            if v.is_zero() {
                slots.remove(&keccak256(k));
            } else {
                slots.insert(keccak256(k), *v);
            }
        }
        let root = if slots.is_empty() {
            EMPTY_ROOT_HASH
        } else {
            xone_state::trie::root_of_hashed(slots.iter().map(|(k, v)| (*k, alloy_rlp::encode(v))))
        };
        if slots.is_empty() {
            store.storage.remove(&h);
        }
        match account_after(old, &d, root) {
            Some(a) => store.accounts.insert(h, a),
            None => store.accounts.remove(&h),
        };
    }
    undo
}

fn rollback(store: &mut StateStore, undo: Undo) {
    for (h, acct, slots) in undo.rows.into_iter().rev() {
        match acct {
            Some(a) => store.accounts.insert(h, a),
            None => store.accounts.remove(&h),
        };
        match slots {
            Some(s) => store.storage.insert(h, s),
            None => store.storage.remove(&h),
        };
    }
}

/// Applies the lists (already checked against their headers, [`fetch`]) in block order to a store
/// whose rows were downloaded between the pivot and the head, and checks the state root against
/// `head_root`. On a mismatch the touched rows are restored and the error says so: heal with
/// trie nodes instead. Returns the number of accounts the lists touched.
pub fn catch_up(
    store: &mut StateStore,
    lists: &[Bytes],
    head_root: B256,
) -> Result<usize, AccessError> {
    let all = merged(lists)?;
    let touched = all.len();
    let undo = apply(store, all);
    let got = crate::server::hashed_root(&store.accounts, &store.storage);
    if got != head_root {
        rollback(store, undo);
        return Err(AccessError::Root {
            got,
            want: head_root,
        });
    }
    Ok(touched)
}

/// Asks one peer for the access lists of `blocks` (block hash, `blockAccessListHash` of its
/// header) and returns the longest prefix it answered, each list checked against its header hash.
/// An empty first answer is [`PeerError::Unavailable`]; a list that does not hash to the header's
/// value is a bad answer (the source scores the peer down), and nothing of it is kept.
pub fn fetch<P: PeerSource>(
    src: &mut P,
    id: u64,
    blocks: &[(B256, B256)],
    bytes: u64,
) -> Result<Vec<Bytes>, Fault> {
    let reply = src.exchange(Message::GetAccessLists(GetAccessLists {
        id,
        hashes: blocks.iter().map(|b| b.0).collect(),
        bytes,
    }))?;
    let Message::AccessLists(r) = reply else {
        return Err(Fault::Bad("not an AccessLists"));
    };
    if r.id != id {
        return Err(Fault::Bad("response id does not match the request"));
    }
    if r.lists.len() > blocks.len() {
        return Err(Fault::Bad("more access lists than requested"));
    }
    let mut out = Vec::with_capacity(r.lists.len());
    for (raw, (_, want)) in r.lists.into_iter().zip(blocks) {
        if raw.is_empty() {
            break; // unavailable from here on
        }
        if keccak256(&raw) != *want {
            return Err(Fault::Bad("access list does not match the header hash"));
        }
        out.push(raw);
    }
    if out.is_empty() {
        return Err(PeerError::Unavailable.into());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{codec::AccessLists, server::hashed_root};
    use alloy_rlp::RlpEncodable;

    #[derive(RlpEncodable)]
    struct V {
        index: u32,
        value: U256,
    }
    #[derive(RlpEncodable)]
    struct N {
        index: u32,
        nonce: u64,
    }
    #[derive(RlpEncodable)]
    struct C {
        index: u32,
        code: Bytes,
    }
    #[derive(RlpEncodable)]
    struct S {
        slot: U256,
        changes: Vec<V>,
    }
    #[derive(RlpEncodable)]
    struct A {
        address: Address,
        storage_changes: Vec<S>,
        storage_reads: Vec<U256>,
        balance_changes: Vec<V>,
        nonce_changes: Vec<N>,
        code_changes: Vec<C>,
    }

    fn who(n: u8) -> Address {
        Address::repeat_byte(n)
    }
    fn acct(nonce: u64, bal: u64) -> Account {
        Account {
            nonce,
            balance: U256::from(bal).into(),
            ..Account::default()
        }
    }
    fn bal(list: Vec<A>) -> Bytes {
        Bytes::from(alloy_rlp::encode(list))
    }
    fn plain(a: Address) -> A {
        A {
            address: a,
            storage_changes: vec![],
            storage_reads: vec![],
            balance_changes: vec![],
            nonce_changes: vec![],
            code_changes: vec![],
        }
    }
    /// A store that holds `accounts` (plain address keys) and `slots`.
    fn store(accounts: &[(Address, Account)], slots: &[(Address, u64, u64)]) -> StateStore {
        let mut s = StateStore::new(B256::ZERO);
        for (a, x) in accounts {
            s.accounts.insert(keccak256(a), x.clone());
        }
        for (a, k, v) in slots {
            s.storage.entry(keccak256(a)).or_default().insert(
                keccak256(B256::from(U256::from(*k).to_be_bytes::<32>())),
                U256::from(*v),
            );
        }
        s
    }

    /// Block 1 and block 2 over a pivot state: balances, a nonce, a storage write then a clear,
    /// a new contract with code, and an account emptied away.
    fn blocks() -> (Bytes, Bytes) {
        let b1 = bal(vec![
            A {
                balance_changes: vec![
                    V {
                        index: 1,
                        value: U256::from(50),
                    },
                    V {
                        index: 3,
                        value: U256::from(40),
                    },
                ],
                nonce_changes: vec![N { index: 2, nonce: 7 }],
                ..plain(who(1))
            },
            A {
                storage_changes: vec![S {
                    slot: U256::from(1),
                    changes: vec![V {
                        index: 1,
                        value: U256::from(9),
                    }],
                }],
                ..plain(who(2))
            },
            A {
                balance_changes: vec![V {
                    index: 1,
                    value: U256::ZERO,
                }],
                ..plain(who(4))
            },
        ]);
        let b2 = bal(vec![
            A {
                storage_changes: vec![
                    S {
                        slot: U256::from(1),
                        changes: vec![V {
                            index: 1,
                            value: U256::ZERO,
                        }],
                    },
                    S {
                        slot: U256::from(2),
                        changes: vec![V {
                            index: 2,
                            value: U256::from(5),
                        }],
                    },
                ],
                ..plain(who(2))
            },
            A {
                balance_changes: vec![V {
                    index: 1,
                    value: U256::from(1),
                }],
                nonce_changes: vec![N { index: 1, nonce: 1 }],
                code_changes: vec![C {
                    index: 1,
                    code: Bytes::from_static(&[0x60, 0x00]),
                }],
                ..plain(who(3))
            },
            A {
                storage_reads: vec![U256::from(1)],
                ..plain(who(5))
            },
        ]);
        (b1, b2)
    }

    /// The head state, built by hand.
    fn head() -> StateStore {
        let mut s = store(
            &[
                (who(1), acct(7, 40)),
                (who(2), acct(0, 3)),
                (who(5), acct(1, 1)),
            ],
            &[(who(2), 2, 5)],
        );
        let two = keccak256(who(2));
        s.accounts.get_mut(&two).unwrap().storage_root = xone_state::trie::root_of_hashed(
            s.storage[&two]
                .iter()
                .map(|(k, v)| (*k, alloy_rlp::encode(v))),
        );
        s.accounts.insert(
            keccak256(who(3)),
            Account {
                nonce: 1,
                balance: U256::from(1).into(),
                code_hash: keccak256([0x60, 0x00]),
                ..Account::default()
            },
        );
        s
    }
    fn head_root() -> B256 {
        hashed_root(&head().accounts, &head().storage)
    }

    /// The bytes `xone_executor::bal` writes for: balance 50 (index 1) and 40 (index 3) and nonce 7
    /// (index 2) of 0x01..; slot 1 = 9 of 0x02..; code 6000 of 0x03..; a read of slot 5 of 0x04..
    /// (test `snap_access_vector` there holds the same hex).
    const EXECUTOR_VECTOR: &str = "f881e3940101010101010101010101010101010101010101c0c0c6c20132c20328c3c20207c0e0940202020202020202020202020202020202020202c6c501c3c20109c0c0c0c0df940303030303030303030303030303030303030303c0c0c0c0c5c401826000db940404040404040404040404040404040404040404c0c105c0c0c0";

    #[test]
    fn an_access_lists_reply_with_a_storage_write_decodes() {
        use crate::codec::ACCESS_LISTS;
        // EXECUTOR_VECTOR: the bytes xone_executor::bal writes, incl. slot 1 = 9 of 0x02..
        let raw = alloy_primitives::hex::decode(EXECUTOR_VECTOR).unwrap();
        let msg = Message::AccessLists(AccessLists {
            id: 5,
            lists: vec![raw.into()],
        });
        assert_eq!(
            Message::decode(ACCESS_LISTS, &msg.encode()),
            Ok(msg),
            "a BAL with a storage write is refused by the snap/2 codec"
        );
    }

    #[test]
    fn reads_what_the_executor_writes() {
        let raw = alloy_primitives::hex::decode(EXECUTOR_VECTOR).unwrap();
        let d = decode(&raw).unwrap();
        assert_eq!(d.len(), 4);
        assert_eq!(d[&who(1)].balance, Some(U256::from(40)));
        assert_eq!(d[&who(1)].nonce, Some(7));
        let k = B256::from(U256::from(1).to_be_bytes::<32>());
        assert_eq!(d[&who(2)].storage[&k], U256::from(9));
        assert_eq!(d[&who(3)].code, Some(Bytes::from_static(&[0x60, 0x00])));
        assert_eq!(d[&who(4)], Delta::default());
    }

    #[test]
    fn last_index_wins_and_reads_carry_no_value() {
        let (b1, _) = blocks();
        let d = decode(&b1).unwrap();
        assert_eq!(d[&who(1)].balance, Some(U256::from(40)));
        assert_eq!(d[&who(1)].nonce, Some(7));
        assert_eq!(d[&who(2)].storage.len(), 1);
        assert!(decode(&[0xc1]).is_err() || decode(&[0xc1]).unwrap().is_empty());
        assert!(decode(&[0x01, 0x02]).is_err());
    }

    #[test]
    fn lists_over_a_stale_state_reach_the_head_root() {
        let (b1, b2) = blocks();
        // the pivot state, with account 1 already at its block-2 value (a row fetched late)
        let mut s = store(
            &[
                (who(1), acct(7, 40)),
                (who(2), acct(0, 3)),
                (who(4), acct(0, 8)),
                (who(5), acct(1, 1)),
            ],
            &[(who(2), 1, 4), (who(2), 3, 0)],
        );
        s.storage
            .get_mut(&keccak256(who(2)))
            .unwrap()
            .retain(|_, v| !v.is_zero());
        let n = catch_up(&mut s, &[b1, b2], head_root()).unwrap();
        assert_eq!(n, 5);
        assert_eq!(hashed_root(&s.accounts, &s.storage), head_root());
        assert_eq!(s.accounts, head().accounts);
        assert_eq!(s.storage, head().storage);
        assert!(s.codes.contains_key(&keccak256([0x60, 0x00])));
        // account 4 was emptied away
        assert!(!s.accounts.contains_key(&keccak256(who(4))));
    }

    #[test]
    fn a_wrong_list_restores_the_store_and_names_both_roots() {
        let (b1, _) = blocks();
        let mut s = store(
            &[
                (who(1), acct(1, 1)),
                (who(2), acct(0, 3)),
                (who(4), acct(0, 8)),
            ],
            &[(who(2), 1, 4)],
        );
        let before = s.clone();
        // block 2 is missing, so the root cannot be the head's
        let e = catch_up(&mut s, &[b1], head_root()).unwrap_err();
        assert!(matches!(e, AccessError::Root { want, .. } if want == head_root()));
        assert_eq!(s, before);
        assert!(matches!(
            catch_up(&mut s, &[Bytes::from_static(&[0xff])], B256::ZERO),
            Err(AccessError::Rlp(_))
        ));
        assert_eq!(s, before);
    }

    struct Peer(Option<AccessLists>);
    impl PeerSource for Peer {
        fn exchange(&mut self, _: Message) -> Result<Message, PeerError> {
            Ok(Message::AccessLists(self.0.take().unwrap()))
        }
    }

    #[test]
    fn fetch_checks_each_list_against_the_header_hash() {
        let (b1, b2) = blocks();
        let want = [
            (B256::repeat_byte(1), keccak256(&b1)),
            (B256::repeat_byte(2), keccak256(&b2)),
        ];
        let lists = |v: Vec<Bytes>| Peer(Some(AccessLists { id: 5, lists: v }));
        assert_eq!(
            fetch(&mut lists(vec![b1.clone(), b2.clone()]), 5, &want, 1 << 20).unwrap(),
            vec![b1.clone(), b2.clone()]
        );
        // a prefix is fine; an empty item ends the answer
        assert_eq!(
            fetch(
                &mut lists(vec![b1.clone(), Bytes::new()]),
                5,
                &want,
                1 << 20
            )
            .unwrap(),
            vec![b1.clone()]
        );
        assert_eq!(
            fetch(
                &mut lists(vec![Bytes::new(), Bytes::new()]),
                5,
                &want,
                1 << 20
            ),
            Err(Fault::Peer(PeerError::Unavailable))
        );
        // another block's list under this header, wrong id, too many
        assert!(matches!(
            fetch(&mut lists(vec![b2.clone(), b1.clone()]), 5, &want, 1 << 20),
            Err(Fault::Bad(_))
        ));
        assert!(matches!(
            fetch(&mut lists(vec![b1.clone()]), 6, &want, 1 << 20),
            Err(Fault::Bad(_))
        ));
        assert!(matches!(
            fetch(
                &mut lists(vec![b1.clone(), b2.clone(), b2]),
                5,
                &want,
                1 << 20
            ),
            Err(Fault::Bad(_))
        ));
    }
}
