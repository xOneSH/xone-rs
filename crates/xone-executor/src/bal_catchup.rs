//! Advance SNAP state by one verified block access list.
//!
//! The path is optional: a caller that has no BAL, a pre-fork header, or a
//! refused delta keeps ordinary execution or trie healing. Full block-validation
//! gates are unchanged; this only updates the hashed state and checks the header
//! state root.

use crate::bal::Bal;
use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use alloy_trie::{HashBuilder, Nibbles, EMPTY_ROOT_HASH};
use std::collections::{BTreeMap, BTreeSet};
use xone_chainspec::ChainSpec;
use xone_primitives::{Header, WideBalance};
use xone_state::{Account, StateDiff};

/// Deployed-code bound (EIP-170), the rule before Amsterdam and on every XDC chain.
pub const MAX_CODE_LEN: usize = 24_576;
/// Deployed-code bound from Amsterdam on Ethereum rules (EIP-7954). XDC takes no EIP-7954.
pub const MAX_CODE_LEN_AMSTERDAM: usize = 65_536;

/// The deployed-code bound that applies to `header` under `spec`.
pub fn max_code_len(spec: &ChainSpec, header: &Header) -> usize {
    if spec.ethereum_rules && spec.is_amsterdam_at(header.number, header.timestamp) {
        MAX_CODE_LEN_AMSTERDAM
    } else {
        MAX_CODE_LEN
    }
}

/// Why a BAL delta was not applied. The caller falls back to ordinary execution.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BalRefuse {
    #[error("header has no block-access-list hash: pre-fork or no BAL")]
    Prefork,
    #[error("block {got} does not follow parent {parent}")]
    Order { parent: u64, got: u64 },
    #[error("header parent hash does not match the parent")]
    Parent,
    #[error("BAL encoding is invalid")]
    Encoding,
    #[error("BAL hash does not match the header commitment")]
    Commitment,
    #[error("code at {address} is {len} bytes, above the {max} bound")]
    Code {
        address: Address,
        len: usize,
        max: usize,
    },
    #[error("applying the BAL would overwrite a wide balance at {0}")]
    Wide(Address),
    #[error("state root after the BAL is {got}, header has {want}")]
    Root { got: B256, want: B256 },
}

/// Hashed SNAP state the catch-up path advances.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveState {
    pub accounts: BTreeMap<B256, Account>,
    pub storage: BTreeMap<B256, BTreeMap<B256, U256>>,
    pub codes: BTreeMap<B256, Bytes>,
}

impl LiveState {
    /// Rows above which snap catch-up does not load the state (accounts plus non-zero slots).
    /// The path holds the whole state in memory, copies it and re-roots it for every block, so a
    /// larger state is left to ordinary execution.
    pub const MAX_ROWS: u64 = 1_000_000;

    /// Whether a state of `rows` accounts plus slots is small enough to load.
    pub fn fits(rows: u64) -> bool {
        rows <= Self::MAX_ROWS
    }

    /// The codes added since the last call, taken out of the state: the caller stores them once
    /// and the state does not keep a copy.
    pub fn take_new_codes(&mut self) -> Vec<(B256, Bytes)> {
        std::mem::take(&mut self.codes).into_iter().collect()
    }

    fn root(&self) -> B256 {
        let accounts: Vec<_> = self.accounts.iter().map(|(h, a)| (*h, a.clone())).collect();
        let mut storage = Vec::new();
        for (ha, slots) in &self.storage {
            for (k, v) in slots {
                if !v.is_zero() {
                    storage.push((*ha, *k, *v));
                }
            }
        }
        xone_state::trie::root_of_sorted_rows(&accounts, &storage)
    }
}

fn slots_root(slots: &BTreeMap<B256, U256>) -> B256 {
    let mut hb = HashBuilder::default();
    let mut any = false;
    for (k, v) in slots {
        if !v.is_zero() {
            any = true;
            hb.add_leaf(Nibbles::unpack(*k), &alloy_rlp::encode(v));
        }
    }
    if any {
        hb.root()
    } else {
        EMPTY_ROOT_HASH
    }
}

fn is_empty(a: &Account, slots: &BTreeMap<B256, U256>) -> bool {
    a.nonce == 0
        && !a.balance.is_wide()
        && a.balance == WideBalance::default()
        && a.code_hash == KECCAK256_EMPTY
        && slots.values().all(U256::is_zero)
}

/// Verify header linkage, the BAL commitment and code bounds, apply every
/// indexed delta in order, and refuse unless the resulting state root matches
/// the header.
pub fn try_apply_bal_block(
    parent: &Header,
    header: &Header,
    raw: &[u8],
    state: &mut LiveState,
    max_code: usize,
) -> Result<StateDiff, BalRefuse> {
    let want = header.block_access_list_hash.ok_or(BalRefuse::Prefork)?;
    if header.number != parent.number.saturating_add(1) {
        return Err(BalRefuse::Order {
            parent: parent.number,
            got: header.number,
        });
    }
    if header.parent_hash != parent.hash() {
        return Err(BalRefuse::Parent);
    }
    let bal = Bal::decode(raw).map_err(|_| BalRefuse::Encoding)?;
    if bal.hash() != want {
        return Err(BalRefuse::Commitment);
    }

    let mut next = state.clone();
    let mut diff = StateDiff::default();

    for (address, access) in bal.iter() {
        let ha = keccak256(address);
        let prior_acc = next.accounts.get(&ha).cloned();
        if prior_acc.as_ref().is_some_and(|a| a.balance.is_wide()) && !access.balance.is_empty() {
            return Err(BalRefuse::Wide(address));
        }
        let mut acc = prior_acc.clone().unwrap_or(Account::default());
        let mut slots = match next.storage.get(&ha) {
            Some(s) => s.clone(),
            None => BTreeMap::new(),
        };
        let prior_slots = slots.clone();
        let mut wiped = false;
        let mut indexes: BTreeSet<u32> = BTreeSet::new();
        indexes.extend(access.balance.keys());
        indexes.extend(access.nonce.keys());
        indexes.extend(access.code.keys());
        for w in access.writes.values() {
            indexes.extend(w.keys());
        }
        if indexes.is_empty() {
            continue;
        }
        for i in indexes {
            if let Some(v) = access.balance.get(&i) {
                acc.balance = WideBalance::from(*v);
            }
            if let Some(n) = access.nonce.get(&i) {
                acc.nonce = *n;
            }
            if let Some(code) = access.code.get(&i) {
                if code.len() > max_code {
                    return Err(BalRefuse::Code {
                        address,
                        len: code.len(),
                        max: max_code,
                    });
                }
                if code.is_empty() {
                    acc.code_hash = KECCAK256_EMPTY;
                } else {
                    let h = keccak256(code);
                    next.codes.insert(h, code.clone());
                    acc.code_hash = h;
                }
            }
            for (slot, writes) in &access.writes {
                if let Some(v) = writes.get(&i) {
                    let hs = keccak256(slot);
                    if v.is_zero() {
                        slots.remove(&hs);
                    } else {
                        slots.insert(hs, *v);
                    }
                }
            }
            if is_empty(&acc, &slots) {
                slots.clear();
                acc = Account::default();
                wiped = true;
            }
        }
        acc.storage_root = slots_root(&slots);
        let gone = is_empty(&acc, &slots);
        if gone {
            next.accounts.remove(&ha);
            next.storage.remove(&ha);
            // a deleted entry wipes the account's storage by itself; the row codec refuses it in the
            // wiped set as well
            diff.accounts.insert(address, None);
        } else {
            if wiped {
                diff.wiped.insert(address);
            }
            next.accounts.insert(ha, acc.clone());
            if slots.is_empty() {
                next.storage.remove(&ha);
            } else {
                next.storage.insert(ha, slots.clone());
            }
            // a recreated account stays listed even when its record equals the parent's: the wiped
            // marker is only valid on an account the diff lists
            if wiped || prior_acc.as_ref() != Some(&acc) {
                diff.accounts.insert(address, Some(acc));
            }
        }
        let now = match next.storage.get(&ha) {
            Some(s) => s.clone(),
            None => BTreeMap::new(),
        };
        let keys: BTreeSet<B256> = prior_slots.keys().chain(now.keys()).copied().collect();
        for hs in keys {
            let before = prior_slots.get(&hs).copied().unwrap_or(U256::ZERO);
            let after = now.get(&hs).copied().unwrap_or(U256::ZERO);
            // the wipe clears every slot of a recreated account, so each non-zero one is listed
            let listed = if wiped && !gone {
                !after.is_zero()
            } else {
                before != after
            };
            if listed {
                // recover the plain slot from the BAL writes; a slot the BAL does not name has no
                // plain key here, and a hashed key must never stand in for one
                let Some(plain) = access.writes.keys().find(|s| keccak256(*s) == hs).copied()
                else {
                    continue;
                };
                diff.storage.insert((address, plain), after);
            }
        }
    }

    let got = next.root();
    if got != header.state_root {
        return Err(BalRefuse::Root {
            got,
            want: header.state_root,
        });
    }
    *state = next;
    Ok(diff)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{address, b256};

    fn parent_at(number: u64, state_root: B256) -> Header {
        Header {
            number,
            state_root,
            ..Header::default()
        }
    }

    fn child(parent: &Header, bal: &Bal, state: &LiveState) -> (Header, Vec<u8>) {
        let raw = bal.encode();
        let mut header = Header {
            number: parent.number + 1,
            parent_hash: parent.hash(),
            block_access_list_hash: Some(bal.hash()),
            ..Header::default()
        };
        let mut probe = state.clone();
        // set a dummy root so apply can run once we know the real one: first apply on a copy
        // after temporarily using EMPTY, we compute by applying with a throwaway header root.
        header.state_root = EMPTY_ROOT_HASH;
        match try_apply_bal_block(parent, &header, &raw, &mut probe, MAX_CODE_LEN_AMSTERDAM) {
            Err(BalRefuse::Root { got, .. }) => header.state_root = got,
            Ok(_) => header.state_root = probe.root(),
            Err(e) => panic!("setup apply: {e}"),
        }
        (header, raw)
    }

    #[test]
    fn apply_and_ordinary_replay_share_the_root() {
        let a = address!("00000000000000000000000000000000000000aa");
        let slot = b256!("0000000000000000000000000000000000000000000000000000000000000001");
        let mut parent_state = LiveState::default();
        let ha = keccak256(a);
        let hs = keccak256(slot);
        parent_state.accounts.insert(
            ha,
            Account {
                nonce: 1,
                balance: WideBalance::from(U256::from(100u64)),
                storage_root: slots_root(&BTreeMap::from([(hs, U256::from(7u64))])),
                code_hash: KECCAK256_EMPTY,
            },
        );
        parent_state
            .storage
            .insert(ha, BTreeMap::from([(hs, U256::from(7u64))]));
        let parent = parent_at(10, parent_state.root());

        let mut bal = Bal::default();
        bal.balance(1, a, U256::from(50u64));
        bal.nonce(1, a, 2);
        bal.storage_write(1, a, slot, B256::from(U256::from(9u64).to_be_bytes::<32>()));

        let (header, raw) = child(&parent, &bal, &parent_state);
        let mut via_bal = parent_state.clone();
        let diff = match try_apply_bal_block(&parent, &header, &raw, &mut via_bal, MAX_CODE_LEN) {
            Ok(d) => d,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(via_bal.root(), header.state_root);

        // ordinary replay of the same finals
        let mut ordinary = parent_state;
        let acc = ordinary
            .accounts
            .get_mut(&ha)
            .unwrap_or_else(|| panic!("account"));
        acc.nonce = 2;
        acc.balance = WideBalance::from(U256::from(50u64));
        ordinary
            .storage
            .get_mut(&ha)
            .unwrap_or_else(|| panic!("slots"))
            .insert(hs, U256::from(9u64));
        let acc = ordinary
            .accounts
            .get_mut(&ha)
            .unwrap_or_else(|| panic!("account"));
        acc.storage_root = slots_root(ordinary.storage.get(&ha).unwrap_or_else(|| panic!("slots")));
        assert_eq!(ordinary.root(), via_bal.root());
        assert_eq!(
            diff.accounts.get(&a).map(|x| x.as_ref().map(|a| a.nonce)),
            Some(Some(2))
        );
    }

    #[test]
    fn a_state_above_the_row_cap_does_not_fit() {
        assert!(LiveState::fits(0));
        assert!(LiveState::fits(LiveState::MAX_ROWS));
        assert!(!LiveState::fits(LiveState::MAX_ROWS + 1));
        assert!(!LiveState::fits(u64::MAX));
    }

    #[test]
    fn each_block_gives_only_its_own_new_codes() {
        let a = address!("00000000000000000000000000000000000000cc");
        let b = address!("00000000000000000000000000000000000000dd");
        let mut state = LiveState::default();
        let p0 = parent_at(20, state.root());

        let mut bal = Bal::default();
        bal.nonce(1, a, 1);
        bal.code(1, a, Bytes::from_static(&[0x60, 0x00]));
        let (h1, raw) = child(&p0, &bal, &state);
        if let Err(e) = try_apply_bal_block(&p0, &h1, &raw, &mut state, MAX_CODE_LEN) {
            panic!("{e}");
        }
        let first = state.take_new_codes();
        assert_eq!(
            first,
            vec![(keccak256([0x60, 0x00]), Bytes::from_static(&[0x60, 0x00]))]
        );
        assert!(state.codes.is_empty());

        let mut bal = Bal::default();
        bal.balance(1, b, U256::from(3u64));
        let (h2, raw) = child(&h1, &bal, &state);
        if let Err(e) = try_apply_bal_block(&h1, &h2, &raw, &mut state, MAX_CODE_LEN) {
            panic!("{e}");
        }
        assert!(state.take_new_codes().is_empty(), "block 2 added no code");

        let mut bal = Bal::default();
        bal.nonce(1, b, 1);
        bal.code(1, b, Bytes::from_static(&[0x60, 0x01]));
        let (h3, raw) = child(&h2, &bal, &state);
        if let Err(e) = try_apply_bal_block(&h2, &h3, &raw, &mut state, MAX_CODE_LEN) {
            panic!("{e}");
        }
        assert_eq!(
            state.take_new_codes(),
            vec![(keccak256([0x60, 0x01]), Bytes::from_static(&[0x60, 0x01]))]
        );
    }

    #[test]
    fn a_deleted_account_lists_only_plain_slot_keys() {
        let a = address!("00000000000000000000000000000000000000ee");
        let slot = b256!("0000000000000000000000000000000000000000000000000000000000000002");
        let ha = keccak256(a);
        let hs = keccak256(slot);
        let mut state = LiveState::default();
        let slots = BTreeMap::from([(hs, U256::from(5u64))]);
        state.accounts.insert(
            ha,
            Account {
                nonce: 0,
                balance: WideBalance::from(U256::from(1u64)),
                storage_root: slots_root(&slots),
                code_hash: KECCAK256_EMPTY,
            },
        );
        state.storage.insert(ha, slots);
        let parent = parent_at(30, state.root());

        let mut bal = Bal::default();
        bal.balance(1, a, U256::ZERO);
        bal.storage_write(1, a, slot, B256::ZERO);
        let (header, raw) = child(&parent, &bal, &state);
        let diff = match try_apply_bal_block(&parent, &header, &raw, &mut state, MAX_CODE_LEN) {
            Ok(d) => d,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(diff.accounts.get(&a), Some(&None));
        assert!(!state.accounts.contains_key(&ha));
        for (addr, key) in diff.storage.keys() {
            assert_eq!(*addr, a);
            assert_ne!(*key, hs, "a hashed slot key stood in for a plain one");
        }
    }

    #[test]
    fn code_bound_follows_the_active_rules() {
        use xone_chainspec::ForkBlock;
        let h = Header {
            number: 5,
            timestamp: 100,
            ..Header::default()
        };
        let mut xdc = xone_chainspec::mainnet();
        xdc.amsterdam = ForkBlock::At(0);
        assert_eq!(max_code_len(&xdc, &h), MAX_CODE_LEN, "no EIP-7954 on XDC");
        let mut eth = xdc.clone().with_ethereum_rules();
        assert_eq!(max_code_len(&eth, &h), MAX_CODE_LEN_AMSTERDAM);
        eth.amsterdam = ForkBlock::At(6);
        assert_eq!(max_code_len(&eth, &h), MAX_CODE_LEN);

        // 30,000 bytes: applied under the Amsterdam bound, refused under EIP-170
        let a = address!("00000000000000000000000000000000000000ee");
        let parent = parent_at(40, LiveState::default().root());
        let mut bal = Bal::default();
        bal.nonce(1, a, 1);
        bal.code(1, a, Bytes::from(vec![1u8; 30_000]));
        let (header, raw) = child(&parent, &bal, &LiveState::default());
        let at = |max| try_apply_bal_block(&parent, &header, &raw, &mut LiveState::default(), max);
        assert!(at(MAX_CODE_LEN_AMSTERDAM).is_ok());
        assert!(matches!(
            at(MAX_CODE_LEN),
            Err(BalRefuse::Code { len: 30_000, .. })
        ));

        let mut big = Bal::default();
        big.code(1, a, Bytes::from(vec![1u8; MAX_CODE_LEN_AMSTERDAM + 1]));
        let mut h = header.clone();
        h.block_access_list_hash = Some(big.hash());
        assert!(matches!(
            try_apply_bal_block(&parent, &h, &big.encode(), &mut LiveState::default(), MAX_CODE_LEN_AMSTERDAM),
            Err(BalRefuse::Code { len, .. }) if len == MAX_CODE_LEN_AMSTERDAM + 1
        ));
    }

    #[test]
    fn refuses_order_parent_commitment_code_prefork_and_root() {
        let a = address!("00000000000000000000000000000000000000bb");
        let parent = parent_at(5, EMPTY_ROOT_HASH);
        let mut bal = Bal::default();
        bal.nonce(1, a, 1);
        bal.balance(1, a, U256::from(1u64));
        let raw = bal.encode();
        let mut header = Header {
            number: 6,
            parent_hash: parent.hash(),
            block_access_list_hash: Some(bal.hash()),
            state_root: EMPTY_ROOT_HASH,
            ..Header::default()
        };
        // compute a valid root, then mutate for each refusal
        let mut st = LiveState::default();
        if let Err(BalRefuse::Root { got, .. }) =
            try_apply_bal_block(&parent, &header, &raw, &mut st, MAX_CODE_LEN)
        {
            header.state_root = got;
        }
        let good = header.clone();

        let mut bad = good.clone();
        bad.number = 8;
        assert!(matches!(
            try_apply_bal_block(&parent, &bad, &raw, &mut LiveState::default(), MAX_CODE_LEN),
            Err(BalRefuse::Order { .. })
        ));

        let mut bad = good.clone();
        bad.parent_hash = B256::repeat_byte(9);
        assert_eq!(
            try_apply_bal_block(&parent, &bad, &raw, &mut LiveState::default(), MAX_CODE_LEN),
            Err(BalRefuse::Parent)
        );

        let mut bad = good.clone();
        bad.block_access_list_hash = Some(B256::repeat_byte(1));
        assert_eq!(
            try_apply_bal_block(&parent, &bad, &raw, &mut LiveState::default(), MAX_CODE_LEN),
            Err(BalRefuse::Commitment)
        );

        let mut over = Bal::default();
        over.code(1, a, Bytes::from(vec![0u8; MAX_CODE_LEN + 1]));
        let mut h = good.clone();
        h.block_access_list_hash = Some(over.hash());
        assert!(matches!(
            try_apply_bal_block(&parent, &h, &over.encode(), &mut LiveState::default(), MAX_CODE_LEN),
            Err(BalRefuse::Code { len, .. }) if len == MAX_CODE_LEN + 1
        ));

        let mut bad = good.clone();
        bad.block_access_list_hash = None;
        assert_eq!(
            try_apply_bal_block(&parent, &bad, &raw, &mut LiveState::default(), MAX_CODE_LEN),
            Err(BalRefuse::Prefork)
        );

        let mut bad = good;
        bad.state_root = B256::repeat_byte(2);
        assert!(matches!(
            try_apply_bal_block(&parent, &bad, &raw, &mut LiveState::default(), MAX_CODE_LEN),
            Err(BalRefuse::Root { .. })
        ));
    }
}
