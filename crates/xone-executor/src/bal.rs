//! The EIP-7928 block access list as geth-XDC builds it (`core/types/bal/bal.go`,
//! `bal_encoding.go`) and its hash (`BlockAccessList.Hash`, `bal_encoding.go:107-118`): the accounts
//! sorted by address, each `[address, storage changes, storage reads, balance changes, nonce
//! changes, code changes]`, every change keyed by its block access index (0 the pre-execution
//! system call, `i + 1` transaction `i`, `n + 1` the post-execution phase).

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};
use alloy_rlp::{RlpDecodable, RlpEncodable};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// Upper bounds, bytes, of the stored-list size histogram (`xone_bal_size_bytes`).
pub const BAL_SIZE_BUCKETS: [u64; 8] = [
    1 << 10,
    4 << 10,
    16 << 10,
    64 << 10,
    256 << 10,
    1 << 20,
    4 << 20,
    16 << 20,
];

/// Process-wide tallies of the block access lists kept with imported blocks.
#[derive(Debug)]
pub struct BalTallies {
    pub buckets: [AtomicU64; 8],
    pub count: AtomicU64,
    pub bytes: AtomicU64,
    pub accounts: AtomicU64,
    /// Storage slots listed, written or only read.
    pub slots: AtomicU64,
}

pub static BAL_TALLIES: BalTallies = BalTallies {
    buckets: [const { AtomicU64::new(0) }; 8],
    count: AtomicU64::new(0),
    bytes: AtomicU64::new(0),
    accounts: AtomicU64::new(0),
    slots: AtomicU64::new(0),
};

/// Counts one list kept with an imported block. A list that does not decode is not counted.
pub fn record_bal(raw: &[u8]) {
    let Ok(list) = alloy_rlp::decode_exact::<Vec<AccountAccess>>(raw) else {
        return;
    };
    let t = &BAL_TALLIES;
    let size = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    for (b, n) in BAL_SIZE_BUCKETS.iter().zip(&t.buckets) {
        if size <= *b {
            n.fetch_add(1, Relaxed);
        }
    }
    t.count.fetch_add(1, Relaxed);
    t.bytes.fetch_add(size, Relaxed);
    t.accounts
        .fetch_add(u64::try_from(list.len()).unwrap_or(u64::MAX), Relaxed);
    let slots: usize = list
        .iter()
        .map(|a| a.storage_changes.len() + a.storage_reads.len())
        .sum();
    t.slots
        .fetch_add(u64::try_from(slots).unwrap_or(u64::MAX), Relaxed);
}

/// EIP-7928 `ITEM_COST`: gas-limit divisor of the list size cap.
pub(crate) const ITEM_COST: u64 = 2000;

/// EIP-4788 / EIP-2935 / EIP-7002 / EIP-7251 system caller.
pub(crate) const SYSTEM_ADDRESS: Address = address!("fffffffffffffffffffffffffffffffffffffffe");

#[derive(Default)]
pub(crate) struct Access {
    pub(crate) writes: BTreeMap<B256, BTreeMap<u32, U256>>,
    pub(crate) reads: BTreeSet<B256>,
    pub(crate) balance: BTreeMap<u32, U256>,
    pub(crate) nonce: BTreeMap<u32, u64>,
    pub(crate) code: BTreeMap<u32, Bytes>,
    /// EIP-8298 `AdoptedCodeChange`s (Bogota): the code hash an account adopted through
    /// `SETCODEFROM`, listed instead of the bytecode. An index is in `code` or here, never both.
    pub(crate) adopted: BTreeMap<u32, B256>,
}

#[derive(Default)]
pub struct Bal {
    accounts: BTreeMap<Address, Access>,
}

impl Bal {
    pub(crate) fn iter(&self) -> impl Iterator<Item = (Address, &Access)> {
        self.accounts.iter().map(|(a, x)| (*a, x))
    }

    pub(crate) fn get(&self, a: Address) -> Option<&Access> {
        self.accounts.get(&a)
    }

    /// The list of one transaction (`finalise_bal` of its own run) added after the ones before it,
    /// as the serial loop records it: a slot written in the block is listed under its writes only.
    pub(crate) fn absorb(&mut self, o: Bal) {
        for (a, x) in o.accounts {
            let acc = self.accounts.entry(a).or_default();
            for (k, w) in x.writes {
                acc.reads.remove(&k);
                acc.writes.entry(k).or_default().extend(w);
            }
            for k in x.reads {
                if !acc.writes.contains_key(&k) {
                    acc.reads.insert(k);
                }
            }
            acc.balance.extend(x.balance);
            acc.nonce.extend(x.nonce);
            acc.code.extend(x.code);
            acc.adopted.extend(x.adopted);
        }
    }

    /// How many changes (slot, balance, nonce, code) each block access index holds.
    pub(crate) fn change_counts(&self) -> std::collections::HashMap<u32, usize> {
        let mut n = std::collections::HashMap::new();
        for x in self.accounts.values() {
            let idx = x
                .writes
                .values()
                .flat_map(|w| w.keys())
                .chain(x.balance.keys())
                .chain(x.nonce.keys())
                .chain(x.code.keys())
                .chain(x.adopted.keys());
            for i in idx {
                *n.entry(*i).or_insert(0) += 1;
            }
        }
        n
    }

    /// Whether the changes this list records at `index` are exactly the ones `other` records there;
    /// `want` is `other.change_counts()[index]`.
    pub(crate) fn changes_match(&self, other: &Bal, index: u32, want: usize) -> bool {
        fn same<T: PartialEq>(
            m: &BTreeMap<u32, T>,
            o: Option<&BTreeMap<u32, T>>,
            index: u32,
            n: &mut usize,
        ) -> bool {
            let Some(v) = m.get(&index) else {
                return true;
            };
            *n += 1;
            o.and_then(|o| o.get(&index)) == Some(v)
        }
        let mut n = 0usize;
        for (a, x) in &self.accounts {
            let y = other.accounts.get(a);
            let slots = x
                .writes
                .iter()
                .all(|(k, w)| same(w, y.and_then(|y| y.writes.get(k)), index, &mut n));
            if !(slots
                && same(&x.balance, y.map(|y| &y.balance), index, &mut n)
                && same(&x.nonce, y.map(|y| &y.nonce), index, &mut n)
                && same(&x.code, y.map(|y| &y.code), index, &mut n)
                && same(&x.adopted, y.map(|y| &y.adopted), index, &mut n))
            {
                return false;
            }
        }
        n == want
    }

    /// Inverse of [`Self::json`] (the `blockAccessList` of an EEST block fixture).
    pub fn from_json(v: &Value) -> Option<Self> {
        fn num<T: std::str::FromStr>(v: &Value) -> Option<T> {
            v.as_str()?.parse().ok()
        }
        fn idx(v: &Value) -> Option<u32> {
            u32::from_str_radix(v.as_str()?.strip_prefix("0x")?, 16).ok()
        }
        fn slot(v: &Value) -> Option<B256> {
            num::<U256>(v).map(|s| B256::from(s.to_be_bytes::<32>()))
        }
        /// This client's key, or the EEST fixture's.
        fn at<'a>(v: &'a Value, ours: &str, eest: &str) -> &'a Value {
            match v.get(ours) {
                Some(x) => x,
                None => &v[eest],
            }
        }
        let mut b = Bal::default();
        for a in v.as_array()? {
            let addr: Address = num(&a["address"])?;
            b.read(addr);
            for s in a["storageChanges"].as_array()? {
                let k = slot(&s["slot"])?;
                for c in at(s, "changes", "slotChanges").as_array()? {
                    b.storage_write(
                        idx(at(c, "index", "blockAccessIndex"))?,
                        addr,
                        k,
                        slot(at(c, "value", "postValue"))?,
                    );
                }
            }
            for s in a["storageReads"].as_array()? {
                b.storage_read(addr, slot(s)?);
            }
            for c in a["balanceChanges"].as_array()? {
                b.balance(
                    idx(at(c, "index", "blockAccessIndex"))?,
                    addr,
                    num(at(c, "value", "postBalance"))?,
                );
            }
            for c in a["nonceChanges"].as_array()? {
                let n = num::<U256>(at(c, "nonce", "postNonce"))?;
                b.nonce(
                    idx(at(c, "index", "blockAccessIndex"))?,
                    addr,
                    u64::try_from(n).ok()?,
                );
            }
            for c in a["codeChanges"].as_array()? {
                let i = idx(at(c, "index", "blockAccessIndex"))?;
                match at(c, "codeHash", "newCodeHash") {
                    Value::Null => b.code(i, addr, num(at(c, "code", "newCode"))?),
                    h => b.adopted_code(i, addr, num(h)?),
                }
            }
        }
        Some(b)
    }
}

#[derive(RlpEncodable, RlpDecodable)]
struct IndexedValue {
    index: u32,
    value: U256,
}
#[derive(RlpEncodable, RlpDecodable)]
struct IndexedNonce {
    index: u32,
    nonce: u64,
}
/// `CodeChange` `[index, code]`, or the Bogota `AdoptedCodeChange` `[index, "", code hash]`.
#[derive(RlpEncodable, RlpDecodable)]
#[rlp(trailing)]
struct IndexedCode {
    index: u32,
    code: Bytes,
    hash: Option<B256>,
}
#[derive(RlpEncodable, RlpDecodable)]
struct SlotChanges {
    slot: U256,
    changes: Vec<IndexedValue>,
}
#[derive(RlpEncodable, RlpDecodable)]
struct AccountAccess {
    address: Address,
    storage_changes: Vec<SlotChanges>,
    storage_reads: Vec<U256>,
    balance_changes: Vec<IndexedValue>,
    nonce_changes: Vec<IndexedNonce>,
    code_changes: Vec<IndexedCode>,
}

fn word(k: B256) -> U256 {
    U256::from_be_bytes(k.0)
}

impl Bal {
    /// `AccountRead`: the account was loaded, whether or not it exists.
    pub fn read(&mut self, a: Address) {
        self.accounts.entry(a).or_default();
    }

    /// `StorageRead`: a slot written in the block is listed under its writes only.
    pub fn storage_read(&mut self, a: Address, k: B256) {
        let acc = self.accounts.entry(a).or_default();
        if !acc.writes.contains_key(&k) {
            acc.reads.insert(k);
        }
    }

    /// `StorageWrite`: the post-transaction value of a slot that changed.
    pub fn storage_write(&mut self, index: u32, a: Address, k: B256, v: B256) {
        let acc = self.accounts.entry(a).or_default();
        acc.writes.entry(k).or_default().insert(index, word(v));
        acc.reads.remove(&k);
    }

    pub fn balance(&mut self, index: u32, a: Address, v: U256) {
        self.accounts.entry(a).or_default().balance.insert(index, v);
    }

    pub fn nonce(&mut self, index: u32, a: Address, n: u64) {
        self.accounts.entry(a).or_default().nonce.insert(index, n);
    }

    /// EIP-7928 `bal_items`: distinct addresses plus every storage key (writes and reads).
    pub fn items(&self) -> u64 {
        self.accounts
            .values()
            .map(|x| 1 + u64::try_from(x.writes.len() + x.reads.len()).unwrap_or(u64::MAX))
            .sum()
    }

    /// `CodeChange`: the code after the transaction.
    pub fn code(&mut self, index: u32, a: Address, code: Bytes) {
        let acc = self.accounts.entry(a).or_default();
        acc.adopted.remove(&index);
        acc.code.insert(index, code);
    }

    /// EIP-8298 `AdoptedCodeChange`: the code hash adopted in the transaction.
    pub fn adopted_code(&mut self, index: u32, a: Address, hash: B256) {
        let acc = self.accounts.entry(a).or_default();
        acc.code.remove(&index);
        acc.adopted.insert(index, hash);
    }

    fn account_list(&self) -> Vec<AccountAccess> {
        self.accounts
            .iter()
            .map(|(a, x)| AccountAccess {
                address: *a,
                storage_changes: x
                    .writes
                    .iter()
                    .map(|(k, w)| SlotChanges {
                        slot: word(*k),
                        changes: w
                            .iter()
                            .map(|(i, v)| IndexedValue {
                                index: *i,
                                value: *v,
                            })
                            .collect(),
                    })
                    .collect(),
                storage_reads: x.reads.iter().map(|k| word(*k)).collect(),
                balance_changes: x
                    .balance
                    .iter()
                    .map(|(i, v)| IndexedValue {
                        index: *i,
                        value: *v,
                    })
                    .collect(),
                nonce_changes: x
                    .nonce
                    .iter()
                    .map(|(i, n)| IndexedNonce {
                        index: *i,
                        nonce: *n,
                    })
                    .collect(),
                code_changes: {
                    let mut c: Vec<IndexedCode> = x
                        .code
                        .iter()
                        .map(|(i, c)| IndexedCode {
                            index: *i,
                            code: c.clone(),
                            hash: None,
                        })
                        .chain(x.adopted.iter().map(|(i, h)| IndexedCode {
                            index: *i,
                            code: Bytes::new(),
                            hash: Some(*h),
                        }))
                        .collect();
                    c.sort_by_key(|c| c.index);
                    c
                },
            })
            .collect()
    }

    /// Inverse of [`Self::encode`]. The list must be exact consensus RLP.
    pub fn decode(raw: &[u8]) -> Result<Self, alloy_rlp::Error> {
        let list: Vec<AccountAccess> = alloy_rlp::decode_exact(raw)?;
        let mut accounts = BTreeMap::new();
        for a in list {
            let mut acc = Access::default();
            for s in a.storage_changes {
                let k = B256::from(s.slot.to_be_bytes::<32>());
                for c in s.changes {
                    acc.writes.entry(k).or_default().insert(c.index, c.value);
                }
            }
            for s in a.storage_reads {
                let k = B256::from(s.to_be_bytes::<32>());
                if !acc.writes.contains_key(&k) {
                    acc.reads.insert(k);
                }
            }
            for c in a.balance_changes {
                acc.balance.insert(c.index, c.value);
            }
            for c in a.nonce_changes {
                acc.nonce.insert(c.index, c.nonce);
            }
            for c in a.code_changes {
                match c.hash {
                    Some(h) if c.code.is_empty() => {
                        acc.adopted.insert(c.index, h);
                    }
                    Some(_) => return Err(alloy_rlp::Error::Custom("adopted code with bytecode")),
                    None => {
                        acc.code.insert(c.index, c.code);
                    }
                }
            }
            accounts.insert(a.address, acc);
        }
        Ok(Self { accounts })
    }

    /// Consensus RLP of the sorted account list (`BlockAccessList.Encode`).
    pub fn encode(&self) -> Vec<u8> {
        alloy_rlp::encode(self.account_list())
    }

    /// keccak256 of the RLP of the sorted list.
    pub fn hash(&self) -> B256 {
        keccak256(self.encode())
    }

    /// JSON form of the same list, for `eth_getBlockAccessList`.
    pub fn json(&self) -> Value {
        let hx = |v: U256| format!("{v:#x}");
        Value::Array(
            self.account_list()
                .into_iter()
                .map(|a| {
                    json!({
                        "address": format!("{:#x}", a.address),
                        "storageChanges": a.storage_changes.iter().map(|s| json!({
                            "slot": hx(s.slot),
                            "changes": s.changes.iter().map(|c| json!({
                                "index": format!("{:#x}", c.index),
                                "value": hx(c.value),
                            })).collect::<Vec<_>>(),
                        })).collect::<Vec<_>>(),
                        "storageReads": a.storage_reads.iter().map(|s| hx(*s)).collect::<Vec<_>>(),
                        "balanceChanges": a.balance_changes.iter().map(|c| json!({
                            "index": format!("{:#x}", c.index),
                            "value": hx(c.value),
                        })).collect::<Vec<_>>(),
                        "nonceChanges": a.nonce_changes.iter().map(|c| json!({
                            "index": format!("{:#x}", c.index),
                            "nonce": format!("{:#x}", c.nonce),
                        })).collect::<Vec<_>>(),
                        "codeChanges": a.code_changes.iter().map(|c| match c.hash {
                            None => json!({
                                "index": format!("{:#x}", c.index),
                                "code": format!("{:#x}", c.code),
                            }),
                            Some(h) => json!({
                                "index": format!("{:#x}", c.index),
                                "codeHash": format!("{h:#x}"),
                            }),
                        }).collect::<Vec<_>>(),
                    })
                })
                .collect(),
        )
    }
}

/// Most keys one block access list may ask the parent view to warm. A list is bounded by the
/// block's gas, and a hint is only a read-ahead, so a list above this is cut, not refused.
pub const HINT_KEYS_MAX: usize = 16_384;
/// Verified hints held at once: the payloads of the blocks the engine has accepted and not yet run.
const HINTS_HELD: usize = 4;

/// What a verified block access list tells the executor before it runs a block (EIP-7928):
/// the exact read set for the parent view and the exact write set for the state root worker.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Hint {
    /// Every account the block touches, each followed by its slots read or written.
    pub reads: Vec<(Address, Option<B256>)>,
    /// Accounts the block changes (balance, nonce, code or storage).
    pub accounts: Vec<Address>,
    /// Slots the block writes.
    pub slots: Vec<(Address, B256)>,
}

impl Bal {
    /// The hint of this list, at most `max` read keys.
    pub fn hint(&self, max: usize) -> Hint {
        let mut h = Hint::default();
        for (a, x) in self.iter() {
            if h.reads.len() < max {
                h.reads.push((a, None));
            }
            for k in x.writes.keys().chain(x.reads.iter()) {
                if h.reads.len() < max {
                    h.reads.push((a, Some(*k)));
                }
            }
            if !x.writes.is_empty()
                || !x.balance.is_empty()
                || !x.nonce.is_empty()
                || !x.code.is_empty()
                || !x.adopted.is_empty()
            {
                h.accounts.push(a);
            }
            h.slots.extend(x.writes.keys().map(|k| (a, *k)));
        }
        h
    }
}

/// Why a received list gives no hint. The block then runs with the guessed prefetch of its
/// transactions, as before.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum HintRefuse {
    #[error("the header has no block access list hash")]
    NoCommitment,
    #[error("the block access list is not canonical RLP")]
    Encoding,
    #[error("the block access list does not hash to the header commitment")]
    Commitment,
}

/// The hint of `raw` for the block of `header`, only if `raw` is the exact list the header commits
/// to (decoded, re-encoded and hashed: a list in the wrong order or with trailing bytes is refused).
pub fn verified_hint(header: &xone_primitives::Header, raw: &[u8]) -> Result<Hint, HintRefuse> {
    verified(header, raw).map(|b| b.hint(HINT_KEYS_MAX))
}

fn verified(header: &xone_primitives::Header, raw: &[u8]) -> Result<Bal, HintRefuse> {
    let want = header
        .block_access_list_hash
        .ok_or(HintRefuse::NoCommitment)?;
    let bal = Bal::decode(raw).map_err(|_| HintRefuse::Encoding)?;
    if bal.hash() != want {
        return Err(HintRefuse::Commitment);
    }
    Ok(bal)
}

/// The block hash, its hint, and the list itself for the BAL-scheduled parallel path.
type Held = std::collections::VecDeque<(B256, Hint, Bal)>;

static HINTS: std::sync::Mutex<Held> = std::sync::Mutex::new(std::collections::VecDeque::new());

fn held() -> std::sync::MutexGuard<'static, Held> {
    HINTS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Remember the verified hint of the payload of block `hash`; the oldest of [`HINTS_HELD`] is dropped.
/// Returns whether a hint was kept.
pub fn offer_hint(header: &xone_primitives::Header, raw: &[u8]) -> bool {
    let Ok(bal) = verified(header, raw) else {
        return false;
    };
    let h = bal.hint(HINT_KEYS_MAX);
    let mut q = held();
    let hash = header.hash();
    q.retain(|(b, _, _)| *b != hash);
    if q.len() >= HINTS_HELD {
        q.pop_front();
    }
    q.push_back((hash, h, bal));
    true
}

/// The hint and the verified list offered for block `hash`, once: a block runs one time.
pub(crate) fn take_hint(hash: B256) -> Option<(Hint, Bal)> {
    let mut q = held();
    let i = q.iter().position(|(b, _, _)| *b == hash)?;
    q.remove(i).map(|(_, h, b)| (h, b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{address, b256};

    /// The same bytes are the vector of `xone_snap::access`: both decoders read what this
    /// encoder writes.
    #[test]
    fn snap_access_vector() {
        let a = |n: u8| Address::repeat_byte(n);
        let mut b = Bal::default();
        b.balance(1, a(1), U256::from(50));
        b.balance(3, a(1), U256::from(40));
        b.nonce(2, a(1), 7);
        b.storage_write(
            1,
            a(2),
            B256::from(U256::from(1).to_be_bytes::<32>()),
            B256::from(U256::from(9).to_be_bytes::<32>()),
        );
        b.code(1, a(3), Bytes::from_static(&[0x60, 0x00]));
        b.storage_read(a(4), B256::from(U256::from(5).to_be_bytes::<32>()));
        assert_eq!(alloy_primitives::hex::encode(b.encode()), "f881e3940101010101010101010101010101010101010101c0c0c6c20132c20328c3c20207c0e0940202020202020202020202020202020202020202c6c501c3c20109c0c0c0c0df940303030303030303030303030303030303030303c0c0c0c0c5c401826000db940404040404040404040404040404040404040404c0c105c0c0c0");
        // the JSON form reads back to the same list
        let back = Bal::from_json(&b.json()).expect("the JSON form");
        assert_eq!(back.encode(), b.encode());
    }

    /// Block 21,600 of the net2040 archive: no transactions, so the list holds the EIP-2935 write of
    /// the parent hash at index 0 and nothing else; its header carries this hash.
    #[test]
    fn adopted_code_change_is_index_empty_code_and_hash() {
        let a = Address::repeat_byte(5);
        let h = B256::repeat_byte(7);
        let mut b = Bal::default();
        b.code(1, a, Bytes::from_static(&[0x60, 0x00]));
        b.adopted_code(2, a, h);
        let raw = b.encode();
        let back = Bal::decode(&raw).expect("decodes");
        assert_eq!(back.encode(), raw);
        let x = back.get(a).expect("listed");
        assert_eq!(x.adopted.get(&2), Some(&h));
        assert_eq!(x.code.len(), 1);
        // [2, "", hash]
        let tail = [&[0xe3, 0x02, 0x80, 0xa0][..], h.as_slice()].concat();
        assert!(raw.windows(tail.len()).any(|w| w == tail));
        assert_eq!(Bal::from_json(&back.json()).expect("json").encode(), raw);
    }

    #[test]
    fn empty_block_hash_equals_the_archive_header() {
        let mut b = Bal::default();
        b.storage_write(
            0,
            address!("0000F90827F1C53a10cb7A02335B175320002935"),
            B256::from(U256::from(21_599u64 % 8191).to_be_bytes::<32>()),
            b256!("d3c9c086c34ce7307e96051b0f2f350d01c677add81c06ac34fae98c0ac4777b"),
        );
        let want = b256!("2be18aa6c14f7615351f1e95e1c26c3ed5dc22defe8eecd8b53f8194dace5906");
        assert_eq!(b.hash(), want);
        let again = match Bal::decode(&b.encode()) {
            Ok(x) => x,
            Err(e) => panic!("{e}"),
        };
        assert_eq!(again.hash(), want);
    }
    /// the Engine API check for `blockAccessList`: exact RLP of a list only.
    #[test]
    fn engine_check_accepts_exact_rlp_and_refuses_the_rest() {
        let mut b = Bal::default();
        b.balance(
            1,
            address!("0000F90827F1C53a10cb7A02335B175320002935"),
            U256::from(5u64),
        );
        let raw = b.encode();
        assert!(crate::is_block_access_list(&raw));
        assert!(crate::is_block_access_list(&[0xc0]));
        let mut extra = raw.clone();
        extra.push(0);
        assert!(!crate::is_block_access_list(&extra));
        assert!(!crate::is_block_access_list(&[0x01, 0x02]));
        assert!(!crate::is_block_access_list(&[]));
    }

    /// EIP-7928: `bal_items = addresses + storage_keys`; a written slot is not also a read.
    #[test]
    fn items_count_addresses_and_unique_keys() {
        let k = |n: u64| B256::from(U256::from(n).to_be_bytes::<32>());
        let mut b = Bal::default();
        b.read(Address::repeat_byte(1));
        b.storage_read(Address::repeat_byte(2), k(1));
        b.storage_write(1, Address::repeat_byte(2), k(1), k(9));
        b.storage_write(2, Address::repeat_byte(2), k(1), k(8));
        b.storage_read(Address::repeat_byte(2), k(2));
        assert_eq!(b.items(), 2 + 2);
    }
}
