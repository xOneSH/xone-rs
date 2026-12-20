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

/// EIP-7928 block validity: `bal_items <= gas_limit // ITEM_COST`. `Err((items, limit))` when over.
pub(crate) fn within_cap(items: u64, gas_limit: u64) -> Result<(), (u64, u64)> {
    let limit = gas_limit / ITEM_COST;
    if items > limit {
        Err((items, limit))
    } else {
        Ok(())
    }
}

/// EIP-4788 / EIP-2935 / EIP-7002 / EIP-7251 system caller.
pub(crate) const SYSTEM_ADDRESS: Address = address!("fffffffffffffffffffffffffffffffffffffffe");

#[derive(Default)]
pub(crate) struct Access {
    pub(crate) writes: BTreeMap<B256, BTreeMap<u32, U256>>,
    pub(crate) reads: BTreeSet<B256>,
    pub(crate) balance: BTreeMap<u32, U256>,
    pub(crate) nonce: BTreeMap<u32, u64>,
    pub(crate) code: BTreeMap<u32, Bytes>,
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
                .chain(x.code.keys());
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
                && same(&x.code, y.map(|y| &y.code), index, &mut n))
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
                b.code(i, addr, num(at(c, "code", "newCode"))?);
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
/// `CodeChange` `[index, code]`.
#[derive(RlpEncodable, RlpDecodable)]
struct IndexedCode {
    index: u32,
    code: Bytes,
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
        acc.code.insert(index, code);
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
                code_changes: x
                    .code
                    .iter()
                    .map(|(i, c)| IndexedCode {
                        index: *i,
                        code: c.clone(),
                    })
                    .collect(),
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
                acc.code.insert(c.index, c.code);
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
                        "codeChanges": a.code_changes.iter().map(|c| json!({
                            "index": format!("{:#x}", c.index),
                            "code": format!("{:#x}", c.code),
                        })).collect::<Vec<_>>(),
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

/// The record width a registration runtime names (`PUSH1 width; MUL; PUSH0; RETURN`), when every
/// such sequence names the same width. `None` when the sequence is absent or names two widths.
/// The devnet-0 runtimes (sys-asm `fa4dbd67`) name 140 and 104. The devnet-1 runtimes
/// (sys-asm#62 `bc5fa024`) name 150 and 108. Import uses this so a devnet-1 block is not counted
/// with the devnet-0 widths.
pub fn registration_record_width(code: &[u8]) -> Option<u16> {
    let mut found = None;
    let mut pc = 0;
    while pc < code.len() {
        let op = code[pc];
        if (0x60..=0x7f).contains(&op) {
            let n = usize::from(op - 0x5f);
            if pc.saturating_add(1).saturating_add(n) > code.len() {
                break;
            }
            let after = pc + 1 + n;
            if n == 1
                && code.get(after) == Some(&0x02)
                && code.get(after + 1..after + 3) == Some(&[0x5f, 0xf3])
            {
                let w = u16::from(code[pc + 1]);
                if found.is_some_and(|have| have != w) {
                    return None;
                }
                found = Some(w);
            }
            pc += 1 + n;
            continue;
        }
        pc += 1;
    }
    found
}

/// What the devnet-1 registration runtime encodes: the queue stride (`PUSH1 n; MUL; PUSH1 4; ADD`,
/// 4 is the queue offset), the record width ([`registration_record_width`]), whether slot 0 is an
/// immediate `SLOAD`/`SSTORE` target, and whether slot 1 is.
#[cfg(test)]
struct Devnet1Code {
    slots: u16,
    record: u16,
    slot0: bool,
    slot1: bool,
}

#[cfg(test)]
fn scan_devnet1(hex_text: &[u8]) -> Devnet1Code {
    let text = std::str::from_utf8(hex_text).unwrap().trim();
    let code = alloy_primitives::hex::decode(text).unwrap();
    let mut slots = None;
    let mut record = None;
    let mut slot0 = false;
    let mut slot1 = false;
    let mut pc = 0;
    while pc < code.len() {
        let op = code[pc];
        if op == 0x5f {
            if matches!(code.get(pc + 1), Some(0x54 | 0x55)) {
                slot0 = true;
            }
            pc += 1;
            continue;
        }
        if (0x60..=0x7f).contains(&op) {
            let n = usize::from(op - 0x5f);
            let imm = code.get(pc + 1).copied().unwrap_or(0);
            let next = code.get(pc + 1 + n).copied();
            if n == 1 && next == Some(0x02) {
                let after = pc + 2 + n;
                if code.get(after..after + 3) == Some(&[0x60, 0x04, 0x01]) {
                    let s = u16::from(imm);
                    assert_eq!(slots.unwrap_or(s), s);
                    slots = Some(s);
                }
                if code.get(after..after + 2) == Some(&[0x5f, 0xf3]) {
                    record = Some(u16::from(imm));
                }
            }
            if n == 1 && imm == 1 && matches!(next, Some(0x54 | 0x55)) {
                slot1 = true;
            }
            pc += 1 + n;
            continue;
        }
        pc += 1;
    }
    Devnet1Code {
        slots: slots.expect("stride"),
        record: record.expect("record width"),
        slot0,
        slot1,
    }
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
        // the lazy form (decode the kept bytes, then JSON) equals the eager one
        assert_eq!(Bal::decode(&b.encode()).expect("decodes").json(), b.json());
    }

    /// A code change is `[index, code]` and nothing else: the retired `AdoptedCodeChange`
    /// `[index, "", code hash]` is a decode error.
    #[test]
    fn a_code_change_with_a_third_item_does_not_decode() {
        fn list(body: &[u8]) -> Vec<u8> {
            let mut v = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: body.len(),
            }
            .encode(&mut v);
            v.extend_from_slice(body);
            v
        }
        let a = Address::repeat_byte(5);
        let mut b = Bal::default();
        b.code(1, a, Bytes::from_static(&[0x60, 0x00]));
        let raw = b.encode();
        assert_eq!(Bal::decode(&raw).expect("decodes").encode(), raw);
        // one account: no slots, reads or balance and nonce changes, one adopted code change
        let adopted = list(&[&[0x01, 0x80, 0xa0][..], &[7u8; 32]].concat());
        let account = list(
            &[
                alloy_rlp::encode(a),
                vec![0xc0, 0xc0, 0xc0, 0xc0],
                list(&adopted),
            ]
            .concat(),
        );
        assert!(Bal::decode(&list(&account)).is_err());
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

    /// A list that drains a full EIP-8483 backlog: 5,125 items for validators (one address and
    /// 4 + 5 x 1,024 keys) and 4,101 for builders (one address and 4 + 4 x 1,024 keys).
    fn full_dequeue() -> Bal {
        let k = |n: u64| B256::from(U256::from(n).to_be_bytes::<32>());
        let mut b = Bal::default();
        for n in 0..(4 + 5 * 1024) {
            b.storage_read(Address::repeat_byte(0x10), k(n));
        }
        for n in 0..(4 + 4 * 1024) {
            b.storage_read(Address::repeat_byte(0x11), k(n));
        }
        b
    }

    /// H0-8483-BAL-01: 9,226 items pass at gas limit 18,452,000 and are refused one gas below it.
    /// At 60,000,000 (the gas limit of the EVM test blocks) the cap is 30,000 and the block passes.
    #[test]
    fn h0_8483_bal_01_full_dequeue_against_the_item_cap() {
        let items = full_dequeue().items();
        assert_eq!(items, 5_125 + 4_101);
        assert_eq!(within_cap(items, 18_452_000), Ok(()));
        assert_eq!(within_cap(items, 18_451_999), Err((9_226, 9_225)));
        assert_eq!(within_cap(items, 60_000_000), Ok(()));
    }

    /// EIP-8483 devnet-1 (sys-asm#62 `bc5fa024`, not on devnet-0). The stride, the record size and
    /// which of slots 0 and 1 the runtime touches are read from that bytecode. A full drain touches
    /// the inhibitor (slot 0), the queue head (2) and the tail (3), and not slot 1: three fixed keys,
    /// then 5 x 1,024 validator slots and 4 x 1,024 builder slots. One address per contract.
    /// 5,124 + 4,100 = 9,224 items, so the block needs a gas limit of 18,448,000.
    #[test]
    fn eip8483_devnet1_full_dequeue_item_count_comes_from_the_bytecode() {
        let v = scan_devnet1(include_bytes!("../tests/data/eip8483/validator.hex"));
        let b = scan_devnet1(include_bytes!("../tests/data/eip8483/builder.hex"));
        assert_eq!((v.slots, v.record, v.slot0, v.slot1), (5, 150, true, false));
        assert_eq!((b.slots, b.record, b.slot0, b.slot1), (4, 108, true, false));
        let v_code = alloy_primitives::hex::decode(
            std::str::from_utf8(include_bytes!("../tests/data/eip8483/validator.hex"))
                .unwrap()
                .trim(),
        )
        .unwrap();
        let b_code = alloy_primitives::hex::decode(
            std::str::from_utf8(include_bytes!("../tests/data/eip8483/builder.hex"))
                .unwrap()
                .trim(),
        )
        .unwrap();
        assert_eq!(registration_record_width(&v_code), Some(150));
        assert_eq!(registration_record_width(&b_code), Some(108));
        // the devnet-0 sequence (sys-asm fa4dbd67): PUSH1 140 or 104, MUL, PUSH0, RETURN
        assert_eq!(
            registration_record_width(&[0x60, 0x8c, 0x02, 0x5f, 0xf3]),
            Some(140)
        );
        assert_eq!(
            registration_record_width(&[0x60, 0x68, 0x02, 0x5f, 0xf3]),
            Some(104)
        );
        assert_eq!(registration_record_width(&[0x00]), None);
        // width 0 is a real name: the counter must not divide by it
        assert_eq!(
            registration_record_width(&[0x60, 0x00, 0x02, 0x5f, 0xf3]),
            Some(0)
        );
        let v0 = alloy_primitives::hex::decode(
            std::str::from_utf8(include_bytes!(
                "../tests/data/eip8483/validator-devnet0.hex"
            ))
            .unwrap()
            .trim(),
        )
        .unwrap();
        let b0 = alloy_primitives::hex::decode(
            std::str::from_utf8(include_bytes!("../tests/data/eip8483/builder-devnet0.hex"))
                .unwrap()
                .trim(),
        )
        .unwrap();
        assert_eq!(v0.len(), 1_297);
        assert_eq!(b0.len(), 1_275);
        assert_eq!(registration_record_width(&v0), Some(140));
        assert_eq!(registration_record_width(&b0), Some(104));
        // two widths, or the PUSH1 bytes sitting inside a wider immediate, name nothing
        assert_eq!(
            registration_record_width(&[
                0x60, 0x8c, 0x02, 0x5f, 0xf3, 0x60, 0x96, 0x02, 0x5f, 0xf3
            ]),
            None
        );
        assert_eq!(registration_record_width(&[0x61, 0x60, 0x8c, 0x00]), None);
        const FIXED: u64 = 3;
        let v_items = 1 + FIXED + u64::from(v.slots) * 1024;
        let b_items = 1 + FIXED + u64::from(b.slots) * 1024;
        assert_eq!((v_items, b_items), (5_124, 4_100));
        let items = v_items + b_items;
        assert_eq!(within_cap(items, 18_448_000), Ok(()));
        assert_eq!(within_cap(items, 18_447_999), Err((9_224, 9_223)));
        // the devnet-0 cap (9,226 items at 18,452,000) still holds this smaller list
        assert_eq!(within_cap(items, 18_452_000), Ok(()));
    }

    /// H0-8483-BAL-02 (rule half): a list at the cap passes and one more item is refused. The
    /// builder half is in `xone-node` (`h0_8483_bal_02_builder_leaves_room_for_the_dequeue`).
    #[test]
    fn h0_8483_bal_02_cap_boundary() {
        for gas_limit in [2_000u64, 18_452_000, 60_000_000] {
            let cap = gas_limit / ITEM_COST;
            assert_eq!(within_cap(cap, gas_limit), Ok(()));
            assert_eq!(within_cap(cap + 1, gas_limit), Err((cap + 1, cap)));
        }
    }
}
