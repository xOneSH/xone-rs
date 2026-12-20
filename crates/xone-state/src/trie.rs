//! Keccak Merkle-Patricia roots over the XDC account leaf.
//!
//! The leaf bytes are encoded here ([`crate::Account::rlp`]) and handed to
//! `HashBuilder::add_leaf` as bytes, so a wide balance is never narrowed. `alloy_trie::TrieAccount`
//! and `alloy_trie::root::state_root*` must not be used after genesis (docs/research/wide-balance-spike-report.md).
//!
//! These functions compute a root from the whole table: they are the reference. The head's root
//! comes from the incremental trie ([`crate::mpt`]), which must equal them after every diff.

use crate::{flat::FlatRead, Account};
use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_trie::{HashBuilder, Nibbles, EMPTY_ROOT_HASH};
use std::collections::{BTreeMap, BTreeSet};

/// Root of a secure trie whose keys are already hashed. Order of `leaves` does not matter.
pub fn root_of_hashed(leaves: impl IntoIterator<Item = (B256, Vec<u8>)>) -> B256 {
    let sorted: BTreeMap<B256, Vec<u8>> = leaves.into_iter().collect();
    if sorted.is_empty() {
        return EMPTY_ROOT_HASH;
    }
    let mut hb = HashBuilder::default();
    for (k, v) in sorted {
        hb.add_leaf(Nibbles::unpack(k), &v);
    }
    hb.root()
}

/// Storage root: key `keccak(slot)`, value the RLP of the trimmed word. Zero values are absent.
pub fn storage_root(slots: impl IntoIterator<Item = (B256, U256)>) -> B256 {
    storage_root_hashed(slots.into_iter().map(|(k, v)| (keccak256(k), v)))
}

/// [`storage_root`] over slots whose keys are already `keccak(slot)`.
pub fn storage_root_hashed(slots: impl IntoIterator<Item = (B256, U256)>) -> B256 {
    root_of_hashed(
        slots
            .into_iter()
            .filter(|(_, v)| !v.is_zero())
            .map(|(k, v)| (k, alloy_rlp::encode(v))),
    )
}

/// State root over the accounts as given: each `storage_root` field is used unchanged.
pub fn state_root(accounts: impl IntoIterator<Item = (Address, Account)>) -> B256 {
    state_root_hashed(accounts.into_iter().map(|(a, acc)| (keccak256(a), acc)))
}

/// [`state_root`] over accounts whose keys are already `keccak(address)`.
pub fn state_root_hashed(accounts: impl IntoIterator<Item = (B256, Account)>) -> B256 {
    root_of_hashed(accounts.into_iter().map(|(h, acc)| (h, acc.rlp())))
}

/// State root of a flat state. Each account's storage root is recomputed from its slots; the
/// `storage_root` field stored in the flat table is ignored.
pub fn flat_root(flat: &impl FlatRead) -> B256 {
    state_root_hashed(flat.hashed_accounts().map(|(h, mut acc)| {
        acc.storage_root = storage_root_hashed(flat.hashed_slots(h));
        (h, acc)
    }))
}

/// [`flat_root`] of rows sorted by key with no repeated key (accounts by hash, slots by account
/// hash then slot hash): each account's storage root from its slots, zero slots absent, slots of
/// an absent account ignored. Streamed through the builder in O(depth) memory, so a state of
/// 100M+ slots is not copied to be hashed.
pub fn root_of_sorted_rows(accounts: &[(B256, Account)], storage: &[(B256, B256, U256)]) -> B256 {
    let mut state = HashBuilder::default();
    let mut i = 0;
    for (h, acc) in accounts {
        while i < storage.len() && storage[i].0 < *h {
            i += 1;
        }
        let mut slots = HashBuilder::default();
        let mut any = false;
        while i < storage.len() && storage[i].0 == *h {
            let (_, k, v) = &storage[i];
            if !v.is_zero() {
                any = true;
                slots.add_leaf(Nibbles::unpack(*k), &alloy_rlp::encode(v));
            }
            i += 1;
        }
        let mut acc = acc.clone();
        acc.storage_root = if any { slots.root() } else { EMPTY_ROOT_HASH };
        state.add_leaf(Nibbles::unpack(*h), &acc.rlp());
    }
    if accounts.is_empty() {
        EMPTY_ROOT_HASH
    } else {
        state.root()
    }
}

/// The storage root of slots in ascending key order (keys already hashed, a zero value is absent),
/// streamed: no copy of the slots is held.
pub fn storage_root_sorted(slots: impl IntoIterator<Item = (B256, U256)>) -> B256 {
    let mut hb = HashBuilder::default();
    let mut any = false;
    for (k, v) in slots {
        if v.is_zero() {
            continue;
        }
        any = true;
        hb.add_leaf(Nibbles::unpack(k), &alloy_rlp::encode(v));
    }
    if any {
        hb.root()
    } else {
        EMPTY_ROOT_HASH
    }
}

/// [`root_of_sorted_rows`] over iterators (accounts by hash, slots by account hash then slot hash,
/// both ascending with no repeated key): the whole state is never held, only one account's slot
/// builder and the account builder, so a state of 100M+ slots is hashed in O(depth) memory. Slots of
/// an absent account are skipped.
pub fn state_root_sorted(
    accounts: impl IntoIterator<Item = (B256, Account)>,
    storage: impl IntoIterator<Item = (B256, B256, U256)>,
) -> B256 {
    let mut storage = storage.into_iter().peekable();
    let mut state = HashBuilder::default();
    let mut any = false;
    for (h, mut acc) in accounts {
        while storage.next_if(|(a, _, _)| *a < h).is_some() {}
        let mut slots = HashBuilder::default();
        let mut have = false;
        while let Some((_, k, v)) = storage.next_if(|(a, _, _)| *a == h) {
            if !v.is_zero() {
                have = true;
                slots.add_leaf(Nibbles::unpack(k), &alloy_rlp::encode(v));
            }
        }
        acc.storage_root = if have { slots.root() } else { EMPTY_ROOT_HASH };
        state.add_leaf(Nibbles::unpack(h), &acc.rlp());
        any = true;
    }
    if any {
        state.root()
    } else {
        EMPTY_ROOT_HASH
    }
}

/// State root of `flat` with `diff` applied, without writing: what [`crate::StateDiff::apply`] followed
/// by [`flat_root`] gives. A deleted account is dropped with its storage, a listed account takes the
/// new record, and slots in `diff.storage` overlay the flat ones (zero removes).
pub fn root_after(flat: &impl FlatRead, diff: &crate::StateDiff) -> B256 {
    let diff = diff.hashed();
    let storage_of = |a: B256| {
        // a recreated account starts from an empty storage (ADR-011)
        let mut slots: BTreeMap<B256, U256> = if diff.wiped.contains(&a) {
            BTreeMap::new()
        } else {
            flat.hashed_slots(a).collect()
        };
        for (&(_, s), &v) in diff
            .storage
            .range((a, B256::ZERO)..=(a, B256::repeat_byte(0xff)))
        {
            slots.insert(s, v);
        }
        storage_root_hashed(slots)
    };
    let mut leaves: BTreeMap<B256, Account> = BTreeMap::new();
    for (a, acc) in flat.hashed_accounts() {
        match diff.accounts.get(&a) {
            Some(None) => {}
            Some(Some(new)) => {
                leaves.insert(a, new.clone());
            }
            None => {
                leaves.insert(a, acc);
            }
        }
    }
    for (a, new) in &diff.accounts {
        if let Some(new) = new {
            leaves.insert(*a, new.clone());
        }
    }
    state_root_hashed(leaves.into_iter().map(|(a, mut acc)| {
        acc.storage_root = storage_of(a);
        (a, acc)
    }))
}

/// A proof walker failed because the supplied leaves do not hash to the claimed root.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    #[error("account trie of the proof leaves does not hash to the claimed state root")]
    AccountRoot,
    #[error("storage trie of the proof leaves does not hash to the claimed storage root")]
    StorageRoot,
    #[error("eth_getMultiProof exceeds the account or slot budget")]
    Budget,
    #[error("eth_getMultiProof output exceeds the byte limit")]
    OutputLimit,
}

/// Most accounts in one `eth_getMultiProof` request.
pub const MAX_MULTI_PROOF_ACCOUNTS: usize = 16;
/// Most storage keys across every account in one `eth_getMultiProof` request.
pub const MAX_MULTI_PROOF_SLOTS: usize = 256;
/// Most proof-node bytes a multi-proof may return.
pub const MAX_MULTI_PROOF_BYTES: usize = 1 << 20;

/// `Ok` when `targets` is within the account and slot budgets. Call this before any trie walk.
pub fn proof_budget(targets: &[(Address, Vec<B256>)]) -> Result<(), ProofError> {
    let slots = targets.iter().map(|(_, s)| s.len()).sum::<usize>();
    if targets.len() > MAX_MULTI_PROOF_ACCOUNTS || slots > MAX_MULTI_PROOF_SLOTS {
        return Err(ProofError::Budget);
    }
    Ok(())
}

fn proof_bytes(nodes: &[alloy_primitives::Bytes]) -> usize {
    nodes.iter().map(|n| n.len()).sum()
}

/// Nodes on the path of `key` (already hashed), root first, from a secure trie of `leaves`.
/// Reuses the snap server's `HashBuilder` + `ProofRetainer` encoder.
pub fn prove_hashed(
    leaves: &BTreeMap<B256, Vec<u8>>,
    key: B256,
) -> (B256, Vec<alloy_primitives::Bytes>) {
    prove_hashed_many(leaves, &[key])
        .map(|(root, mut proofs)| (root, proofs.remove(&key).unwrap_or_else(Vec::new)))
        .unwrap_or((EMPTY_ROOT_HASH, Vec::new()))
}

/// [`prove_hashed`] for several keys in one walk. An empty leaf set is the empty root and empty proofs.
pub fn prove_hashed_many(
    leaves: &BTreeMap<B256, Vec<u8>>,
    keys: &[B256],
) -> Option<(B256, BTreeMap<B256, Vec<alloy_primitives::Bytes>>)> {
    use alloy_trie::proof::ProofRetainer;
    if leaves.is_empty() {
        let proofs = keys.iter().map(|k| (*k, Vec::new())).collect();
        return Some((EMPTY_ROOT_HASH, proofs));
    }
    if keys.is_empty() {
        return Some((
            root_of_hashed(leaves.iter().map(|(k, v)| (*k, v.clone()))),
            BTreeMap::new(),
        ));
    }
    let retainer = ProofRetainer::new(keys.iter().map(Nibbles::unpack).collect());
    let mut hb = HashBuilder::default().with_proof_retainer(retainer);
    for (k, v) in leaves {
        hb.add_leaf(Nibbles::unpack(k), v);
    }
    let root = hb.root();
    let nodes: BTreeMap<Nibbles, alloy_primitives::Bytes> =
        hb.take_proof_nodes().into_inner().into_iter().collect();
    let mut proofs = BTreeMap::new();
    for key in keys {
        let full = Nibbles::unpack(key);
        let proof = (0..=64)
            .filter_map(|n| nodes.get(&full.slice(..n)).cloned())
            .collect();
        proofs.insert(*key, proof);
    }
    Some((root, proofs))
}

/// Every node of one secure trie by path, built once, so a proof is a walk of at most 65 lookups
/// instead of a rebuild over every leaf. Proofs are the bytes [`prove_hashed_many`] returns.
#[derive(Debug)]
struct ProofTrie {
    root: B256,
    nodes: BTreeMap<Nibbles, alloy_primitives::Bytes>,
}

impl ProofTrie {
    fn build(leaves: &BTreeMap<B256, Vec<u8>>) -> Self {
        #[cfg(test)]
        if leaves.len() == proof_tests::RACE_LEN {
            proof_tests::RACE_BUILDS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        use alloy_trie::proof::ProofRetainer;
        if leaves.is_empty() {
            return Self {
                root: EMPTY_ROOT_HASH,
                nodes: BTreeMap::new(),
            };
        }
        let retainer = ProofRetainer::new(leaves.keys().map(Nibbles::unpack).collect());
        let mut hb = HashBuilder::default().with_proof_retainer(retainer);
        for (k, v) in leaves {
            hb.add_leaf(Nibbles::unpack(k), v);
        }
        let root = hb.root();
        let nodes = hb.take_proof_nodes().into_inner().into_iter().collect();
        Self { root, nodes }
    }

    fn prove(&self, key: &B256) -> Vec<alloy_primitives::Bytes> {
        let full = Nibbles::unpack(key);
        (0..=64)
            .filter_map(|n| self.nodes.get(&full.slice(..n)).cloned())
            .collect()
    }
}

/// Account proof of `addr` against `root`, from hashed account leaves (`keccak(address)` → account).
/// The leaf RLP is [`Account::rlp`], so a wide balance is encoded exactly as the trie holds it.
pub fn account_proof(
    accounts: impl IntoIterator<Item = (B256, Account)>,
    root: B256,
    addr: Address,
) -> Result<(Option<Account>, Vec<alloy_primitives::Bytes>), ProofError> {
    let leaves: BTreeMap<B256, Account> = accounts.into_iter().collect();
    let acc = leaves.get(&keccak256(addr)).cloned();
    let encoded: BTreeMap<B256, Vec<u8>> = leaves.iter().map(|(h, a)| (*h, a.rlp())).collect();
    let (got, proof) = prove_hashed(&encoded, keccak256(addr));
    if got != root {
        return Err(ProofError::AccountRoot);
    }
    Ok((acc, proof))
}

/// Storage proof of plain `slot` against `storage_root`, from hashed slot leaves
/// (`keccak(slot)` → value). A zero value is an exclusion proof.
pub fn storage_proof(
    slots: impl IntoIterator<Item = (B256, U256)>,
    storage_root: B256,
    slot: B256,
) -> Result<(U256, Vec<alloy_primitives::Bytes>), ProofError> {
    let leaves: BTreeMap<B256, U256> = slots.into_iter().filter(|(_, v)| !v.is_zero()).collect();
    let value = leaves.get(&keccak256(slot)).copied().unwrap_or(U256::ZERO);
    let encoded: BTreeMap<B256, Vec<u8>> = leaves
        .iter()
        .map(|(h, v)| (*h, alloy_rlp::encode(v)))
        .collect();
    let (got, proof) = prove_hashed(&encoded, keccak256(slot));
    if got != storage_root {
        return Err(ProofError::StorageRoot);
    }
    Ok((value, proof))
}

/// Account proof plus storage proofs of `slots` (plain keys) from hashed state rows.
/// Refresh each account's `storage_root` from the slot rows. The flat may keep a stale root
/// while the header state root was computed from the slots (`root_of_sorted_rows`).
fn accounts_with_storage_roots(
    accounts: BTreeMap<B256, Account>,
    slots: &BTreeMap<B256, BTreeMap<B256, U256>>,
) -> BTreeMap<B256, Account> {
    accounts
        .into_iter()
        .map(|(h, mut acc)| {
            let empty = BTreeMap::new();
            acc.storage_root = storage_root_hashed(
                slots
                    .get(&h)
                    .unwrap_or(&empty)
                    .iter()
                    .map(|(k, v)| (*k, *v)),
            );
            (h, acc)
        })
        .collect()
}

fn slots_by_account(
    storage: impl IntoIterator<Item = (B256, B256, U256)>,
) -> BTreeMap<B256, BTreeMap<B256, U256>> {
    let mut out: BTreeMap<B256, BTreeMap<B256, U256>> = BTreeMap::new();
    for (ha, hs, v) in storage {
        if !v.is_zero() {
            out.entry(ha).or_default().insert(hs, v);
        }
    }
    out
}

pub fn account_and_storage_proofs(
    accounts: impl IntoIterator<Item = (B256, Account)>,
    storage: impl IntoIterator<Item = (B256, B256, U256)>,
    root: B256,
    addr: Address,
    slots: &[B256],
) -> Result<AccountProof, ProofError> {
    StateView::new(accounts, storage).proof(root, addr, slots)
}

/// Account and storage proofs of several addresses in one state-trie walk, then one storage-trie
/// walk per distinct account that requested slots. `targets` is checked against the budgets before
/// any walk. The result is in request order (a repeated address is returned twice, from one walk).
pub fn account_and_storage_proofs_many(
    accounts: impl IntoIterator<Item = (B256, Account)>,
    storage: impl IntoIterator<Item = (B256, B256, U256)>,
    root: B256,
    targets: &[(Address, Vec<B256>)],
) -> Result<Vec<(Address, AccountProof)>, ProofError> {
    proof_budget(targets)?;
    StateView::new(accounts, storage).proofs_many(root, targets)
}

/// A proof trie of a [`StateView`], built by the first caller that takes the lock.
type TrieCell = std::sync::Arc<std::sync::Mutex<Option<std::sync::Arc<ProofTrie>>>>;

/// One state, read-only, prepared once from hashed rows: every account with the storage root of
/// its slots, its leaf encoding, and the slots by account. Proofs and snap/1 answers borrow it, so
/// a caller that keeps one view per state root (behind an `Arc`) serves many requests from one
/// copy of the state instead of one copy per request.
#[derive(Debug, Default)]
pub struct StateView {
    accounts: BTreeMap<B256, Account>,
    encoded: BTreeMap<B256, Vec<u8>>,
    slots: BTreeMap<B256, BTreeMap<B256, U256>>,
    /// Proof tries by id (`None` the account trie, `Some(ha)` the storage trie of `ha`): absent
    /// before the first proof, `None` after it (that proof walked the leaves, as with no cache),
    /// `Some` from the second (all nodes kept). A view asked once costs no more than no cache.
    // ponytail: unbounded for the view's life (one block, or until the --rpc.proof-views-mb LRU
    // drops it; the cap counts rows only, so tries add ~50%); bound to N tries if memory matters
    tries: std::sync::Mutex<BTreeMap<Option<B256>, Option<TrieCell>>>,
}

impl StateView {
    /// From hashed rows; zero slots are dropped and each account's `storage_root` is refreshed
    /// from its slot rows (the flat may keep a stale root).
    pub fn new(
        accounts: impl IntoIterator<Item = (B256, Account)>,
        storage: impl IntoIterator<Item = (B256, B256, U256)>,
    ) -> Self {
        let slots = slots_by_account(storage);
        let accounts = accounts_with_storage_roots(accounts.into_iter().collect(), &slots);
        let encoded = accounts.iter().map(|(h, a)| (*h, a.rlp())).collect();
        Self {
            accounts,
            encoded,
            slots,
            ..Self::default()
        }
    }

    /// Root and proofs of `keys` (hashed) in trie `id` (see [`StateView::tries`]). The first ask
    /// of a trie walks its leaves for `keys` only; the second builds the full-node trie outside
    /// the lock, so a big build does not block proofs of other tries. Concurrent asks of a trie
    /// being built wait for that one build instead of each building it.
    fn prove_keys(
        &self,
        id: Option<B256>,
        keys: &[B256],
    ) -> Option<(B256, BTreeMap<B256, Vec<alloy_primitives::Bytes>>)> {
        let leaves = || -> std::borrow::Cow<'_, BTreeMap<B256, Vec<u8>>> {
            match id {
                None => std::borrow::Cow::Borrowed(&self.encoded),
                Some(ha) => {
                    std::borrow::Cow::Owned(self.slots.get(&ha).map_or_else(BTreeMap::new, |m| {
                        m.iter().map(|(h, v)| (*h, alloy_rlp::encode(v))).collect()
                    }))
                }
            }
        };
        // an account without slots (EOA, missing) has the empty trie: nothing to cache
        if id.is_some_and(|ha| !self.slots.contains_key(&ha)) {
            return prove_hashed_many(&BTreeMap::new(), keys);
        }
        let lock = || {
            self.tries
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        let cell = {
            let mut tries = lock();
            match tries.get(&id) {
                None => {
                    tries.insert(id, None);
                    drop(tries);
                    return prove_hashed_many(&leaves(), keys);
                }
                Some(Some(c)) => c.clone(),
                Some(None) => {
                    let c = std::sync::Arc::default();
                    tries.insert(id, Some(std::sync::Arc::clone(&c)));
                    c
                }
            }
        };
        // one caller builds; concurrent asks of the same trie wait on its cell for it
        let trie = {
            let mut c = cell
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            c.get_or_insert_with(|| std::sync::Arc::new(ProofTrie::build(&leaves())))
                .clone()
        };
        Some((
            trie.root,
            keys.iter().map(|k| (*k, trie.prove(k))).collect(),
        ))
    }

    /// Approximate heap bytes of the view's rows (keys, accounts, leaves, slots, with a map
    /// entry overhead each), not counting the proof tries it builds later.
    pub fn approx_bytes(&self) -> u64 {
        const ENTRY: usize = 48;
        let acc = std::mem::size_of::<Account>() + 2 * (32 + ENTRY);
        let slot = 32 + std::mem::size_of::<U256>() + ENTRY;
        let leaves: usize = self.encoded.values().map(Vec::len).sum();
        let slots: usize = self.slots.values().map(BTreeMap::len).sum();
        let n = self.accounts.len() * acc + leaves + self.slots.len() * (32 + ENTRY) + slots * slot;
        u64::try_from(n).unwrap_or(u64::MAX)
    }

    /// Accounts by hashed address, with their storage roots.
    pub fn accounts(&self) -> &BTreeMap<B256, Account> {
        &self.accounts
    }

    /// Account leaves (`Account::rlp`) by hashed address.
    pub fn encoded(&self) -> &BTreeMap<B256, Vec<u8>> {
        &self.encoded
    }

    /// Non-zero slots of hashed account `ha`, by hashed slot.
    pub fn slots(&self, ha: &B256) -> Option<&BTreeMap<B256, U256>> {
        self.slots.get(ha)
    }

    /// [`account_and_storage_proofs`] against this view.
    pub fn proof(
        &self,
        root: B256,
        addr: Address,
        slots: &[B256],
    ) -> Result<AccountProof, ProofError> {
        let ha = keccak256(addr);
        let acc = self.accounts.get(&ha).cloned();
        let Some((got, mut proofs)) = self.prove_keys(None, &[ha]) else {
            return Err(ProofError::AccountRoot);
        };
        if got != root {
            return Err(ProofError::AccountRoot);
        }
        let account_proof = proofs.remove(&ha).unwrap_or_else(Vec::new);
        let storage_root = acc
            .as_ref()
            .map(|a| a.storage_root)
            .unwrap_or(EMPTY_ROOT_HASH);
        let empty = BTreeMap::new();
        let slot_leaves = self.slots.get(&ha).unwrap_or(&empty);
        let hashed_slots: Vec<B256> = slots.iter().map(keccak256).collect();
        // `prove_keys` answers for every input; a `None` is a failure to prove, not a root
        let Some((got_storage, proofs)) = self.prove_keys(Some(ha), &hashed_slots) else {
            return Err(ProofError::StorageRoot);
        };
        if got_storage != storage_root {
            return Err(ProofError::StorageRoot);
        }
        let storage_proofs = slots
            .iter()
            .map(|slot| {
                let hs = keccak256(slot);
                let value = slot_leaves.get(&hs).copied().unwrap_or(U256::ZERO);
                // a key asked twice (or in two encodings) gets the same proof each time
                let proof = proofs.get(&hs).cloned().unwrap_or_else(Vec::new);
                (*slot, value, proof)
            })
            .collect();
        Ok(AccountProof {
            account: acc,
            account_proof,
            storage_root,
            storage: storage_proofs,
        })
    }

    /// [`account_and_storage_proofs_many`] against this view; `targets` is checked against the
    /// budgets first.
    pub fn proofs_many(
        &self,
        root: B256,
        targets: &[(Address, Vec<B256>)],
    ) -> Result<Vec<(Address, AccountProof)>, ProofError> {
        proof_budget(targets)?;
        let accounts = &self.accounts;
        let mut hashed: Vec<B256> = targets.iter().map(|(a, _)| keccak256(a)).collect();
        hashed.sort();
        hashed.dedup();
        let Some((got, proofs)) = self.prove_keys(None, &hashed) else {
            return Err(ProofError::AccountRoot);
        };
        if got != root {
            return Err(ProofError::AccountRoot);
        }
        let slot_leaves = &self.slots;
        let mut storage_cache: BTreeMap<(B256, B256), (U256, Vec<alloy_primitives::Bytes>)> =
            BTreeMap::new();
        let mut slots_by_addr: BTreeMap<Address, Vec<B256>> = BTreeMap::new();
        for (addr, slots) in targets {
            slots_by_addr
                .entry(*addr)
                .or_default()
                .extend(slots.iter().copied());
        }
        for (addr, slots) in &mut slots_by_addr {
            slots.sort();
            slots.dedup();
            if slots.is_empty() {
                continue;
            }
            let ha = keccak256(addr);
            let storage_root = accounts
                .get(&ha)
                .map(|a| a.storage_root)
                .unwrap_or(EMPTY_ROOT_HASH);
            let leaves = slot_leaves.get(&ha);
            let hashed_slots: Vec<B256> = slots.iter().map(keccak256).collect();
            let Some((got_storage, mut node_proofs)) = self.prove_keys(Some(ha), &hashed_slots)
            else {
                return Err(ProofError::StorageRoot);
            };
            if got_storage != storage_root {
                return Err(ProofError::StorageRoot);
            }
            for slot in slots.iter().copied() {
                let hs = keccak256(slot);
                let value = leaves
                    .and_then(|m| m.get(&hs).copied())
                    .unwrap_or(U256::ZERO);
                let proof = node_proofs.remove(&hs).unwrap_or_else(Vec::new);
                storage_cache.insert((ha, slot), (value, proof));
            }
        }
        let mut out = Vec::with_capacity(targets.len());
        let mut total = 0usize;
        for (addr, slots) in targets {
            let ha = keccak256(addr);
            let acc = accounts.get(&ha).cloned();
            let account_proof = proofs.get(&ha).cloned().unwrap_or_else(Vec::new);
            let storage_root = acc
                .as_ref()
                .map(|a| a.storage_root)
                .unwrap_or(EMPTY_ROOT_HASH);
            total = total.saturating_add(proof_bytes(&account_proof));
            let mut storage_proofs = Vec::with_capacity(slots.len());
            for slot in slots {
                let (value, proof) = if let Some(v) = storage_cache.get(&(ha, *slot)) {
                    v.clone()
                } else {
                    (U256::ZERO, Vec::new())
                };
                total = total.saturating_add(proof_bytes(&proof));
                storage_proofs.push((*slot, value, proof));
            }
            if total > MAX_MULTI_PROOF_BYTES {
                return Err(ProofError::OutputLimit);
            }
            out.push((
                *addr,
                AccountProof {
                    account: acc,
                    account_proof,
                    storage_root,
                    storage: storage_proofs,
                },
            ));
        }
        Ok(out)
    }
}

/// The `eth_getProof` fields derived from one account and its slots.
/// The keys a block takes out of the trie: deleted accounts, and slots set to zero by account
/// (not those of an account that is deleted or whose storage is wiped: that storage trie is not
/// walked). A stateless post-state root needs more than the proofs of these keys: a branch left
/// with one child is merged with that child, so the child's body must be known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Gone {
    pub accounts: Vec<Address>,
    pub slots: Vec<(Address, Vec<B256>)>,
}

impl Gone {
    pub fn of(d: &crate::StateDiff) -> Self {
        let mut slots: BTreeMap<Address, Vec<B256>> = BTreeMap::new();
        for ((a, s), v) in &d.storage {
            if v.is_zero() && !d.wiped.contains(a) && !matches!(d.accounts.get(a), Some(None)) {
                slots.entry(*a).or_default().push(*s);
            }
        }
        Self {
            accounts: d
                .accounts
                .iter()
                .filter(|(_, v)| v.is_none())
                .map(|(a, _)| *a)
                .collect(),
            slots: slots.into_iter().collect(),
        }
    }
}

/// For each key of `gone`, the nearest key of `leaves` below and above it that is not in `gone`.
/// Their paths hold every node a deletion of `gone` merges: a branch left with one child keeps
/// only keys on one side, and the nearest of those on that side is under that child.
pub fn neighbours<V>(leaves: &BTreeMap<B256, V>, gone: &BTreeSet<B256>) -> Vec<B256> {
    use std::ops::Bound::{Excluded, Unbounded};
    let mut out = BTreeSet::new();
    for k in gone {
        let keep = |x: &B256| !gone.contains(x);
        out.extend(leaves.range(..*k).rev().map(|(x, _)| *x).find(keep));
        out.extend(
            leaves
                .range((Excluded(*k), Unbounded))
                .map(|(x, _)| *x)
                .find(keep),
        );
    }
    out.into_iter().collect()
}

impl StateView {
    /// The nodes besides the key proofs that a stateless post-state root of a block that removes
    /// `gone` needs: the paths of the [`neighbours`] of every removed account and slot.
    pub fn collapse_nodes(&self, gone: &Gone) -> Vec<alloy_primitives::Bytes> {
        let mut out = Vec::new();
        let mut prove = |leaves: &BTreeMap<B256, Vec<u8>>, g: BTreeSet<B256>| {
            let keys = neighbours(leaves, &g);
            if keys.is_empty() {
                return;
            }
            if let Some((_, proofs)) = prove_hashed_many(leaves, &keys) {
                out.extend(proofs.into_values().flatten());
            }
        };
        prove(&self.encoded, gone.accounts.iter().map(keccak256).collect());
        for (a, slots) in &gone.slots {
            let Some(m) = self.slots.get(&keccak256(a)) else {
                continue;
            };
            let encoded = m.iter().map(|(h, v)| (*h, alloy_rlp::encode(v))).collect();
            prove(&encoded, slots.iter().map(keccak256).collect());
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountProof {
    pub account: Option<Account>,
    pub account_proof: Vec<alloy_primitives::Bytes>,
    pub storage_root: B256,
    pub storage: Vec<(B256, U256, Vec<alloy_primitives::Bytes>)>,
}

#[cfg(test)]
mod proof_tests {
    use super::*;
    use alloy_primitives::{Address, Bytes, U256};
    use alloy_trie::proof::verify_proof;

    fn acc(nonce: u64, balance: u64) -> Account {
        Account {
            nonce,
            balance: xone_primitives::WideBalance::from(U256::from(balance)),
            ..Account::default()
        }
    }

    #[test]
    fn account_and_storage_proofs_verify() {
        let a = Address::repeat_byte(7);
        let ghost = Address::repeat_byte(0xee);
        let slot = B256::from(U256::from(5));
        let missing = B256::from(U256::from(99));
        let mut accounts = BTreeMap::new();
        let mut storage = Vec::new();
        for i in 1..20u8 {
            let addr = Address::repeat_byte(i);
            let ha = keccak256(addr);
            let mut x = acc(u64::from(i), u64::from(i) * 10);
            if addr == a {
                let slots = [(keccak256(slot), U256::from(35))];
                x.storage_root = storage_root_hashed(slots);
                storage.push((ha, keccak256(slot), U256::from(35)));
            }
            accounts.insert(ha, x);
        }
        let root = state_root_hashed(accounts.clone());
        let proof = account_and_storage_proofs(
            accounts.clone(),
            storage.clone(),
            root,
            a,
            &[slot, missing],
        )
        .unwrap();
        let x = accounts[&keccak256(a)].clone();
        assert_eq!(proof.account.as_ref(), Some(&x));
        verify_proof(
            root,
            Nibbles::unpack(keccak256(a)),
            Some(x.rlp()),
            &proof.account_proof,
        )
        .unwrap();
        assert_eq!(proof.storage[0].1, U256::from(35));
        verify_proof(
            x.storage_root,
            Nibbles::unpack(keccak256(slot)),
            Some(alloy_rlp::encode(U256::from(35))),
            &proof.storage[0].2,
        )
        .unwrap();
        assert_eq!(proof.storage[1].1, U256::ZERO);
        verify_proof(
            x.storage_root,
            Nibbles::unpack(keccak256(missing)),
            None,
            &proof.storage[1].2,
        )
        .unwrap();
        let absent = account_proof(accounts, root, ghost).unwrap();
        assert!(absent.0.is_none());
        verify_proof(root, Nibbles::unpack(keccak256(ghost)), None, &absent.1).unwrap();
        let _ = Bytes::new();
    }

    /// A view of `n_accounts` EOAs, an empty account, and contracts of 1, 3, 100 and `big` slots.
    fn fixture(n_accounts: u64, big: u64) -> (StateView, B256, Vec<(Address, Vec<B256>)>) {
        let mut accounts = BTreeMap::new();
        let mut storage = Vec::new();
        for i in 0..n_accounts {
            let a = Address::left_padding_from(&(i + 1).to_be_bytes());
            accounts.insert(keccak256(a), acc(i, i * 7 + 1));
        }
        let empty = Address::repeat_byte(0xe0);
        accounts.insert(keccak256(empty), Account::default());
        let mut targets = vec![
            (Address::left_padding_from(&1u64.to_be_bytes()), vec![]),
            (empty, vec![B256::ZERO]),
            (Address::repeat_byte(0xdd), vec![B256::ZERO]),
        ];
        for (tag, n) in [(0xc1u8, 1u64), (0xc3, 3), (0xc4, 100), (0xc5, big)] {
            let a = Address::repeat_byte(tag);
            let ha = keccak256(a);
            let mut x = acc(1, 1);
            let slots: Vec<(B256, U256)> = (0..n)
                .map(|k| (keccak256(B256::from(U256::from(k))), U256::from(k + 1)))
                .collect();
            x.storage_root = storage_root_hashed(slots.iter().copied());
            storage.extend(slots.iter().map(|(hs, v)| (ha, *hs, *v)));
            accounts.insert(ha, x);
            let missing = B256::from(U256::from(n + 5));
            targets.push((a, vec![B256::ZERO, B256::from(U256::from(n - 1)), missing]));
        }
        let root = state_root_hashed(accounts.clone());
        (StateView::new(accounts, storage), root, targets)
    }

    #[test]
    fn cached_proofs_are_the_bytes_of_a_full_rebuild() {
        let (view, root, targets) = fixture(300, 500);
        for (addr, slots) in &targets {
            let ha = keccak256(addr);
            let got = view.proof(root, *addr, slots).unwrap();
            let (r, mut want) = prove_hashed_many(view.encoded(), &[ha]).unwrap();
            assert_eq!(r, root);
            assert_eq!(got.account_proof, want.remove(&ha).unwrap(), "{addr}");
            let encoded: BTreeMap<B256, Vec<u8>> =
                view.slots(&ha).map_or_else(BTreeMap::new, |m| {
                    m.iter().map(|(h, v)| (*h, alloy_rlp::encode(v))).collect()
                });
            let hashed: Vec<B256> = slots.iter().map(keccak256).collect();
            let (sr, want) = prove_hashed_many(&encoded, &hashed).unwrap();
            assert_eq!(sr, got.storage_root);
            for (slot, _, proof) in &got.storage {
                assert_eq!(proof, &want[&keccak256(slot)], "{addr} {slot}");
            }
            // the second call is served from the cached tries, with the same bytes
            assert_eq!(view.proof(root, *addr, slots).unwrap(), got);
        }
        let many = view.proofs_many(root, &targets).unwrap();
        for ((addr, p), (want_addr, slots)) in many.iter().zip(&targets) {
            assert_eq!(addr, want_addr);
            assert_eq!(p, &view.proof(root, *addr, slots).unwrap());
        }
    }

    /// The `eth_getProof` baseline at 100k accounts: p50 of a first proof on a fresh view
    /// and of a repeat proof, and the view's row bytes. Run with
    /// `cargo test -p xone-state --release -- --ignored proof_baseline --nocapture`.
    #[test]
    #[ignore = "measurement"]
    fn proof_baseline_100k_accounts() {
        let p50 = |mut v: Vec<std::time::Duration>| {
            v.sort();
            v[v.len() / 2]
        };
        let (view, root, targets) = fixture(100_000, 10);
        let (addr, slots) = targets.last().unwrap().clone();
        let rows = view.approx_bytes();
        let mut first = vec![];
        for _ in 0..5 {
            let (v, _, _) = fixture(100_000, 10);
            let t = std::time::Instant::now();
            v.proof(root, addr, &slots).unwrap();
            first.push(t.elapsed());
        }
        view.proof(root, addr, &slots).unwrap();
        let mut repeat = vec![];
        for _ in 0..101 {
            let t = std::time::Instant::now();
            view.proof(root, addr, &slots).unwrap();
            repeat.push(t.elapsed());
        }
        println!(
            "100k accounts: first proof p50 {:?}, repeat proof p50 {:?}, view rows {} MB",
            p50(first),
            p50(repeat),
            rows >> 20
        );
    }

    /// Leaf count of the trie [`concurrent_asks_build_a_proof_trie_once`] counts builds of.
    pub(super) const RACE_LEN: usize = 100_003;
    pub(super) static RACE_BUILDS: std::sync::atomic::AtomicUsize =
        std::sync::atomic::AtomicUsize::new(0);

    /// Asks of a trie racing its build share one build, not one full build each.
    #[test]
    fn concurrent_asks_build_a_proof_trie_once() {
        use std::sync::atomic::Ordering;
        let accounts = (0..u64::try_from(RACE_LEN).unwrap())
            .map(|i| (B256::from(U256::from(i)), Account::default()));
        let view = StateView::new(accounts, std::iter::empty());
        let key = [B256::from(U256::from(7u64))];
        view.prove_keys(None, &key).unwrap(); // first ask walks, builds nothing
        let gate = std::sync::Barrier::new(8);
        std::thread::scope(|s| {
            for _ in 0..8 {
                s.spawn(|| {
                    gate.wait();
                    view.prove_keys(None, &key).unwrap();
                });
            }
        });
        let n = RACE_BUILDS.load(Ordering::SeqCst);
        println!("{n} full ProofTrie builds for 8 concurrent asks of one trie");
        assert_eq!(n, 1);
    }

    #[test]
    fn a_proof_does_not_rebuild_the_tries_per_call() {
        let (view, root, targets) = fixture(20_000, 6_000);
        let (addr, slots) = targets.last().unwrap().clone();
        let t = std::time::Instant::now();
        view.proof(root, addr, &slots).unwrap();
        let first = t.elapsed();
        // the first proof on a view walks only the asked keys (main's cost): nothing is built
        assert!(view.tries.lock().unwrap().values().all(Option::is_none));
        view.proof(root, addr, &slots).unwrap();
        assert_eq!(view.tries.lock().unwrap().values().flatten().count(), 2);
        let t = std::time::Instant::now();
        for _ in 0..20 {
            view.proof(root, addr, &slots).unwrap();
        }
        let cached = t.elapsed() / 20;
        assert!(cached * 10 < first, "cached {cached:?} vs first {first:?}");
    }

    #[test]
    fn a_duplicate_key_gets_its_proof_each_time() {
        // execution-apis `get-storage-proof-duplicate-keys` / `-key-two-encodings`
        let a = Address::repeat_byte(7);
        let (s1, s2) = (B256::from(U256::from(1)), B256::from(U256::from(2)));
        let ha = keccak256(a);
        let mut x = acc(1, 10);
        x.storage_root = storage_root_hashed([
            (keccak256(s1), U256::from(11)),
            (keccak256(s2), U256::from(22)),
        ]);
        let storage = vec![
            (ha, keccak256(s1), U256::from(11)),
            (ha, keccak256(s2), U256::from(22)),
        ];
        let accounts = vec![
            (ha, x.clone()),
            (keccak256(Address::repeat_byte(1)), acc(2, 2)),
        ];
        let root = state_root_hashed(accounts.clone());
        let p = account_and_storage_proofs(accounts, storage, root, a, &[s2, s1, s1]).unwrap();
        assert_eq!(p.storage.len(), 3);
        assert_eq!(p.storage[1], p.storage[2]);
        assert!(!p.storage[2].2.is_empty());
        verify_proof(
            x.storage_root,
            Nibbles::unpack(keccak256(s1)),
            Some(alloy_rlp::encode(U256::from(11))),
            &p.storage[2].2,
        )
        .unwrap();
    }

    #[test]
    fn a_wrong_root_is_refused() {
        let a = Address::repeat_byte(1);
        let accounts = vec![(keccak256(a), acc(1, 1))];
        let root = state_root_hashed(accounts.clone());
        assert!(account_proof(accounts, B256::repeat_byte(9), a).is_err());
        let _ = root;
    }

    #[test]
    fn multi_account_proofs_verify_in_one_walk() {
        let present = Address::repeat_byte(7);
        let wide_addr = Address::repeat_byte(8);
        let ghost = Address::repeat_byte(0xee);
        let slot = B256::from(U256::from(5));
        let missing = B256::from(U256::from(99));
        let mut accounts = BTreeMap::new();
        let mut storage = Vec::new();
        for i in 1..20u8 {
            let addr = Address::repeat_byte(i);
            let ha = keccak256(addr);
            let mut x = acc(u64::from(i), u64::from(i) * 10);
            if addr == present {
                let slots = [(keccak256(slot), U256::from(35))];
                x.storage_root = storage_root_hashed(slots);
                storage.push((ha, keccak256(slot), U256::from(35)));
            }
            if addr == wide_addr {
                x.balance = xone_primitives::WideBalance::from_be_bytes(&[1u8; 33]);
            }
            accounts.insert(ha, x);
        }
        let root = state_root_hashed(accounts.clone());
        let targets = [
            (present, vec![slot, missing]),
            (ghost, vec![]),
            (wide_addr, vec![]),
            (present, vec![slot]), // repeated target
        ];
        let proofs =
            account_and_storage_proofs_many(accounts.clone(), storage, root, &targets).unwrap();
        assert_eq!(proofs.len(), 4);
        assert_eq!(proofs[0].0, present);
        assert_eq!(proofs[3].0, present);
        assert_eq!(proofs[0].1.storage[0].1, U256::from(35));
        assert_eq!(proofs[0].1.storage[1].1, U256::ZERO);
        assert!(proofs[1].1.account.is_none());
        assert!(proofs[2].1.account.as_ref().unwrap().balance.is_wide());
        for (addr, proof) in &proofs {
            let encoded = proof.account.as_ref().map(|a| a.rlp());
            verify_proof(
                root,
                Nibbles::unpack(keccak256(addr)),
                encoded,
                &proof.account_proof,
            )
            .unwrap();
            if let Some(x) = &proof.account {
                for (key, value, nodes) in &proof.storage {
                    let leaf = if value.is_zero() {
                        None
                    } else {
                        Some(alloy_rlp::encode(value))
                    };
                    verify_proof(x.storage_root, Nibbles::unpack(keccak256(key)), leaf, nodes)
                        .unwrap();
                }
            }
        }
    }

    #[test]
    fn proofs_refresh_stale_storage_roots_from_slot_rows() {
        let a = Address::repeat_byte(7);
        let slot = B256::from(U256::from(5));
        let mut accounts = BTreeMap::new();
        let mut storage = Vec::new();
        let mut rows = Vec::new();
        for i in 1..20u8 {
            let addr = Address::repeat_byte(i);
            let ha = keccak256(addr);
            let x = acc(u64::from(i), u64::from(i) * 10);
            if addr == a {
                storage.push((ha, keccak256(slot), U256::from(35)));
            }
            rows.push((ha, x.clone()));
            accounts.insert(ha, x);
        }
        rows.sort_unstable_by_key(|(h, _)| *h);
        storage.sort_unstable_by_key(|(a, k, _)| (*a, *k));
        let root = root_of_sorted_rows(&rows, &storage);
        let proof = account_and_storage_proofs(accounts.clone(), storage.clone(), root, a, &[slot])
            .unwrap();
        let want = storage_root_hashed([(keccak256(slot), U256::from(35))]);
        assert_eq!(proof.storage_root, want);
        assert_eq!(proof.account.as_ref().unwrap().storage_root, want);
        verify_proof(
            root,
            Nibbles::unpack(keccak256(a)),
            Some(proof.account.as_ref().unwrap().rlp()),
            &proof.account_proof,
        )
        .unwrap();
        let many =
            account_and_storage_proofs_many(accounts, storage, root, &[(a, vec![slot])]).unwrap();
        assert_eq!(many[0].1.storage_root, want);
    }

    #[test]
    fn a_multi_proof_budget_is_checked_before_the_walk() {
        let a = Address::repeat_byte(1);
        let too_many: Vec<_> = (0..MAX_MULTI_PROOF_ACCOUNTS + 1)
            .map(|i| (Address::repeat_byte(u8::try_from(i).unwrap()), Vec::new()))
            .collect();
        assert_eq!(proof_budget(&too_many), Err(ProofError::Budget));
        let too_slots = vec![(a, vec![B256::ZERO; MAX_MULTI_PROOF_SLOTS + 1])];
        assert_eq!(proof_budget(&too_slots), Err(ProofError::Budget));
        // the walk is not started: a wrong root would otherwise be AccountRoot
        assert_eq!(
            account_and_storage_proofs_many(
                Vec::new(),
                Vec::new(),
                B256::repeat_byte(9),
                &too_many
            )
            .unwrap_err(),
            ProofError::Budget
        );
    }
}
