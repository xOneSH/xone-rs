//! A snap/1 view built from the in-memory [`StateProvider`] rows of one canonical
//! block. Disk table walks of a non-head root can return the head tables; these
//! rows are already rewound through the retained changeset window.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, PoisonError},
};

use alloy_primitives::{Bytes, B256};
use xone_snap::{
    codec::{
        AccountData, AccountRange, GetAccountRange, GetStorageRanges, GetTrieNodes, Message,
        StorageData, StorageRanges, TrieNodes, MAX_LOOKUPS, SOFT_RESPONSE_LIMIT,
    },
    mpt::{self, from_compact, LeafProver},
};
use xone_state::{trie::StateView, Missing};

use crate::store::StateRows;

fn hard_limit(bytes: u64) -> u64 {
    bytes.saturating_add(bytes / 10)
}

fn bound(b: &Bytes, default: B256) -> Option<B256> {
    match b.len() {
        0 => Some(default),
        32 => Some(B256::from_slice(b)),
        _ => None,
    }
}

fn dedup(nodes: Vec<Bytes>) -> Vec<Bytes> {
    let mut seen = std::collections::HashSet::new();
    nodes
        .into_iter()
        .filter(|n| seen.insert(n.clone()))
        .collect()
}

/// Snap/1 answers from one shared [`StateView`] of one canonical state. The view (and the
/// account trie, built on the first request that needs it) is shared by every request at this
/// root that holds the same `Arc<RowSnap>`, so a request copies no state.
pub struct RowSnap {
    root: B256,
    view: Arc<StateView>,
    acc_trie: Mutex<Option<Arc<mpt::Trie>>>,
}

impl RowSnap {
    pub fn new(root: B256, rows: StateRows) -> Self {
        Self::from_view(root, Arc::new(StateView::new(rows.accounts, rows.storage)))
    }

    /// A view over an already prepared state.
    pub fn from_view(root: B256, view: Arc<StateView>) -> Self {
        Self {
            root,
            view,
            acc_trie: Mutex::new(None),
        }
    }

    /// The state root this view answers for.
    pub fn root(&self) -> B256 {
        self.root
    }

    /// The prepared state behind this view (also serves `eth_getProof`).
    pub fn view(&self) -> &Arc<StateView> {
        &self.view
    }

    pub fn handle(&self, msg: &Message) -> Result<Message, Missing> {
        Ok(match msg {
            Message::GetAccountRange(r) => Message::AccountRange(self.account_range(r)),
            Message::GetStorageRanges(r) => Message::StorageRanges(self.storage_ranges(r)),
            Message::GetTrieNodes(r) => Message::TrieNodes(self.trie_nodes(r)),
            _ => return Err(Missing::Block(self.root)),
        })
    }

    /// The account trie, built once per shared view.
    fn account_trie(&self) -> Arc<mpt::Trie> {
        let mut slot = self.acc_trie.lock().unwrap_or_else(PoisonError::into_inner);
        slot.get_or_insert_with(|| Arc::new(mpt::Trie::build(self.view.encoded())))
            .clone()
    }

    fn storage_trie(&self, account: B256) -> mpt::Trie {
        let leaves: BTreeMap<_, _> = self
            .view
            .slots(&account)
            .into_iter()
            .flatten()
            .map(|(hs, v)| (*hs, alloy_rlp::encode(v)))
            .collect();
        mpt::Trie::build(&leaves)
    }

    fn node_from_trie(trie: &mpt::Trie, compact: &Bytes) -> Bytes {
        from_compact(compact)
            .and_then(|p| trie.node(&p).cloned())
            .map_or_else(Bytes::new, std::convert::identity)
    }

    fn account_proof(&self, keys: &[B256]) -> Vec<Bytes> {
        let mut prover = LeafProver::new(keys);
        for (h, leaf) in self.view.encoded() {
            prover.add(*h, leaf);
        }
        prover.finish(keys)
    }

    fn storage_proof(&self, account: B256, keys: &[B256]) -> Vec<Bytes> {
        let mut prover = LeafProver::new(keys);
        for (hs, v) in self.view.slots(&account).into_iter().flatten() {
            prover.add(*hs, &alloy_rlp::encode(v));
        }
        prover.finish(keys)
    }

    fn account_range(&self, req: &GetAccountRange) -> AccountRange {
        let empty = AccountRange {
            id: req.id,
            accounts: vec![],
            proof: vec![],
        };
        if req.root != self.root {
            return empty;
        }
        let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
        let (mut accounts, mut size, mut last) = (Vec::new(), 0u64, None);
        for (h, acc) in self.view.accounts().range(req.origin..) {
            let body = Bytes::from(acc.slim_rlp());
            let past = last.is_some() && *h > req.limit;
            size = size.saturating_add(32 + u64::try_from(body.len()).unwrap_or(u64::MAX));
            last = Some(*h);
            accounts.push(AccountData { hash: *h, body });
            if past || *h >= req.limit || size > budget {
                break;
            }
        }
        let mut keys = vec![req.origin];
        if let Some(l) = last {
            if l != req.origin {
                keys.push(l);
            }
        }
        AccountRange {
            id: req.id,
            accounts,
            proof: self.account_proof(&keys),
        }
    }

    fn storage_ranges(&self, req: &GetStorageRanges) -> StorageRanges {
        let empty = StorageRanges {
            id: req.id,
            slots: vec![],
            proof: vec![],
        };
        let (Some(mut origin), Some(mut limit)) = (
            bound(&req.origin, B256::ZERO),
            bound(&req.limit, B256::repeat_byte(0xff)),
        ) else {
            return empty;
        };
        if req.root != self.root {
            return empty;
        }
        let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
        let hard = hard_limit(budget);
        let (mut sets, mut proof, mut size) = (Vec::new(), Vec::new(), 0u64);
        for account in req.accounts.iter().take(MAX_LOOKUPS) {
            if size >= budget {
                break;
            }
            let (o, l) = (
                std::mem::take(&mut origin),
                std::mem::replace(&mut limit, B256::repeat_byte(0xff)),
            );
            if !self.view.accounts().contains_key(account) {
                return empty;
            }
            let (mut set, mut last, mut abort) = (Vec::new(), None, false);
            for (hs, v) in self
                .view
                .slots(account)
                .into_iter()
                .flat_map(|m| m.range(o..))
            {
                if size >= hard {
                    abort = true;
                    break;
                }
                let body = Bytes::from(alloy_rlp::encode(v));
                last = Some(*hs);
                size = size.saturating_add(32 + u64::try_from(body.len()).unwrap_or(u64::MAX));
                set.push(StorageData { hash: *hs, body });
                if *hs >= l {
                    abort = true;
                    break;
                }
            }
            let served = !set.is_empty();
            if served {
                sets.push(set);
            }
            if o != B256::ZERO || (abort && served) {
                let mut keys = vec![o];
                if let Some(x) = last {
                    if x != o {
                        keys.push(x);
                    }
                }
                proof.extend(self.storage_proof(*account, &keys));
                break;
            }
        }
        StorageRanges {
            id: req.id,
            slots: sets,
            proof: dedup(proof),
        }
    }

    /// Every path costs one lookup, a storage set two more, and the answer stops past
    /// [`MAX_LOOKUPS`] as geth `maxTrieNodeLookups` (`eth/protocols/snap/handler.go`) does: a request
    /// of paths that are not in the trie gives an empty answer and must not cost unbounded work.
    /// The account trie is built only when an account path asks for it.
    fn trie_nodes(&self, req: &GetTrieNodes) -> TrieNodes {
        let budget = req.bytes.min(SOFT_RESPONSE_LIMIT);
        let (mut nodes, mut used, mut loads) = (Vec::new(), 0u64, 0usize);
        let done = |used: u64, loads: usize| used > budget || loads > MAX_LOOKUPS;
        if req.root == self.root {
            let mut storage: BTreeMap<B256, mpt::Trie> = BTreeMap::new();
            for set in &req.paths {
                // geth rejects a request that contains an empty path-set
                // (Hive GetTrieNodes test 1: want 0 nodes).
                let Some((first, rest)) = set.split_first() else {
                    return TrieNodes {
                        id: req.id,
                        nodes: vec![],
                    };
                };
                if rest.is_empty() {
                    loads += 1;
                    let trie = self.account_trie();
                    let n = Self::node_from_trie(&trie, first);
                    used = used.saturating_add(u64::try_from(n.len()).unwrap_or(u64::MAX));
                    nodes.push(n);
                } else if first.len() == 32 {
                    loads += 2;
                    let account = B256::from_slice(first);
                    let stor = storage
                        .entry(account)
                        .or_insert_with(|| self.storage_trie(account));
                    for path in rest {
                        loads += 1;
                        let n = Self::node_from_trie(stor, path);
                        used = used.saturating_add(u64::try_from(n.len()).unwrap_or(u64::MAX));
                        nodes.push(n);
                        if done(used, loads) {
                            break;
                        }
                    }
                }
                if done(used, loads) {
                    break;
                }
            }
            return TrieNodes { id: req.id, nodes };
        }
        let Some((account, _)) = self
            .view
            .accounts()
            .iter()
            .find(|(_, acc)| acc.storage_root == req.root)
        else {
            return TrieNodes {
                id: req.id,
                nodes: vec![],
            };
        };
        let trie = self.storage_trie(*account);
        for set in &req.paths {
            let Some((first, rest)) = set.split_first() else {
                return TrieNodes {
                    id: req.id,
                    nodes: vec![],
                };
            };
            let items = if rest.is_empty() {
                std::slice::from_ref(first)
            } else {
                rest
            };
            for compact in items {
                loads += 1;
                let n = Self::node_from_trie(&trie, compact);
                used = used.saturating_add(u64::try_from(n.len()).unwrap_or(u64::MAX));
                nodes.push(n);
                if done(used, loads) {
                    return TrieNodes { id: req.id, nodes };
                }
            }
        }
        TrieNodes { id: req.id, nodes }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;
    use xone_state::Account;

    fn snap() -> RowSnap {
        let accounts = (1u8..=4)
            .map(|i| {
                (
                    B256::repeat_byte(i),
                    Account {
                        nonce: u64::from(i),
                        ..Account::default()
                    },
                )
            })
            .collect();
        let storage = vec![(B256::repeat_byte(1), B256::repeat_byte(9), U256::from(5))];
        RowSnap::new(B256::repeat_byte(0xee), StateRows { accounts, storage })
    }

    /// paths that are not in the trie cost no bytes; the answer still stops past
    /// MAX_LOOKUPS lookups, as geth `maxTrieNodeLookups`, for account and storage path sets.
    #[test]
    fn audit_sec1295_trie_node_lookups_are_bounded_when_nodes_are_missing() {
        let s = snap();
        let missing = Bytes::from_static(&[0x3f, 0xff, 0xff]);
        let accounts = GetTrieNodes {
            id: 1,
            root: s.root,
            paths: vec![vec![missing.clone()]; 10 * MAX_LOOKUPS],
            bytes: SOFT_RESPONSE_LIMIT,
        };
        let got = s.trie_nodes(&accounts);
        assert_eq!(got.nodes.len(), MAX_LOOKUPS + 1);
        assert!(got.nodes.iter().all(|n| n.is_empty()));

        let mut set = vec![Bytes::copy_from_slice(B256::repeat_byte(1).as_slice())];
        set.extend(std::iter::repeat_n(missing.clone(), 10 * MAX_LOOKUPS));
        let storage = GetTrieNodes {
            paths: vec![set],
            ..accounts.clone()
        };
        assert_eq!(s.trie_nodes(&storage).nodes.len(), MAX_LOOKUPS - 1);

        let stor_root = s.view.accounts()[&B256::repeat_byte(1)].storage_root;
        let by_storage_root = GetTrieNodes {
            root: stor_root,
            ..accounts
        };
        assert_eq!(s.trie_nodes(&by_storage_root).nodes.len(), MAX_LOOKUPS + 1);
    }

    /// The root node is still served: the bound changes nothing for a normal request.
    #[test]
    fn a_root_path_still_answers_the_root_node() {
        let s = snap();
        let req = GetTrieNodes {
            id: 2,
            root: s.root,
            paths: vec![vec![Bytes::from_static(&[0x00])]],
            bytes: SOFT_RESPONSE_LIMIT,
        };
        let got = s.trie_nodes(&req);
        assert_eq!(got.nodes.len(), 1);
        assert!(!got.nodes[0].is_empty());
    }
}
