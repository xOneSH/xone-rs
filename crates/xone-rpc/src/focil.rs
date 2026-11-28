//! EIP-7805 inclusion lists for the Bogota Engine API (#2086, `execution-apis` `bogota.md`):
//! the list the node offers from its pool (`engine_getInclusionListV1`), the lists it keeps for the
//! payloads it has seen, and whether a payload satisfies a list (`inclusionListSatisfied`).
//! Everything here is behind the Bogota fork gate of the Engine methods; none of it runs before the
//! fork is configured (`bogotaTime` in the genesis config).

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

/// `MAX_TRANSACTIONS_BYTES_PER_INCLUSION_LIST` (`bogota.md`).
pub const MAX_IL_BYTES: usize = 8192;
/// Payloads whose lists are kept (`bogota.md`: kept for ACCEPTED payloads, droppable once the payload
/// is not a tip).
const RETAINED: usize = 64;

/// What the satisfaction check reads of a listed transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub from: Address,
    pub nonce: u64,
    pub gas: u64,
    /// `gas * max fee + value`: the balance the sender needs to run it at the end of the block.
    pub cost: U256,
}

/// The listed transaction, or `None` for bytes that are not a transaction: a malformed entry is
/// tolerated and never makes a payload unsatisfied (`bogota.md`, EIP-7805).
pub fn decode(raw: &[u8], chain_id: u64) -> Option<Listed> {
    let t = xone_executor::tx::decode(raw, chain_id).ok()?;
    let fee = U256::from(t.gas).saturating_mul(U256::from(t.gas_price));
    Some(Listed {
        from: t.from,
        nonce: t.nonce,
        gas: t.gas,
        cost: fee.saturating_add(t.value),
    })
}

/// EIP-7805 `inclusion_list_satisfied`: every listed transaction is in the block, or could not be
/// appended to it: it does not fit in the gas left, or it is invalid on the state after the block
/// (the sender's nonce differs or its balance is below the cost). `account` gives `(nonce, balance)`
/// after the block.
pub fn satisfied(
    list: &[Bytes],
    block_txs: &[Bytes],
    gas_used: u64,
    gas_limit: u64,
    decode: impl Fn(&[u8]) -> Option<Listed>,
    account: impl Fn(Address) -> Option<(u64, U256)>,
) -> bool {
    let included: HashSet<B256> = block_txs.iter().map(keccak256).collect();
    let left = gas_limit.saturating_sub(gas_used);
    list.iter().all(|raw| {
        if included.contains(&keccak256(raw)) {
            return true;
        }
        let Some(t) = decode(raw) else {
            return true;
        };
        if t.gas > left {
            return true;
        }
        let (nonce, balance) = account(t.from).unwrap_or((0, U256::ZERO));
        nonce != t.nonce || balance < t.cost
    })
}

/// The list a pool offers: the lowest-nonce pending transaction of each sender (so every entry is
/// valid on its own), no blob transactions, highest fee cap first, at most [`MAX_IL_BYTES`] of
/// transaction bytes, no empty entry. `pending` is the consensus encoding by sender.
pub fn build(
    pending: impl IntoIterator<Item = Bytes>,
    fee_cap_and_blob: impl Fn(&[u8]) -> Option<(u128, bool)>,
) -> Vec<Bytes> {
    let mut ranked: Vec<(u128, Bytes)> = pending
        .into_iter()
        .filter(|r| !r.is_empty())
        .filter_map(|r| match fee_cap_and_blob(&r) {
            Some((fee, false)) => Some((fee, r)),
            _ => None,
        })
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut out = Vec::new();
    let mut bytes = 0usize;
    for (_, r) in ranked {
        if bytes + r.len() <= MAX_IL_BYTES {
            bytes += r.len();
            out.push(r);
        }
    }
    out
}

type Kept = VecDeque<(B256, Vec<Bytes>)>;
static KEPT: Mutex<Kept> = Mutex::new(VecDeque::new());

fn kept() -> std::sync::MutexGuard<'static, Kept> {
    KEPT.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Keep the list of payload `hash` (the newest [`RETAINED`] are held).
pub fn retain(hash: B256, list: Vec<Bytes>) {
    let mut k = kept();
    k.retain(|(h, _)| *h != hash);
    if k.len() >= RETAINED {
        k.pop_front();
    }
    k.push_back((hash, list));
}

/// The list kept for payload `hash`.
pub fn retained(hash: B256) -> Option<Vec<Bytes>> {
    kept()
        .iter()
        .find(|(h, _)| *h == hash)
        .map(|(_, l)| l.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(n: u8, len: usize) -> Bytes {
        let mut v = vec![n; len];
        v[0] = n;
        Bytes::from(v)
    }

    /// A fake transaction: byte 0 names the sender, byte 1 the nonce, byte 2 the gas in 10k, the
    /// rest is a cost of 100 per byte; `0xff` as the first byte is not a transaction.
    fn dec(r: &[u8]) -> Option<Listed> {
        (r.first() != Some(&0xff)).then(|| Listed {
            from: Address::with_last_byte(r[0]),
            nonce: u64::from(r[1]),
            gas: u64::from(r[2]) * 10_000,
            cost: U256::from(r.len() * 100),
        })
    }

    fn tx(sender: u8, nonce: u8, gas10k: u8) -> Bytes {
        Bytes::from(vec![sender, nonce, gas10k, 0, 0])
    }

    fn state(nonce: u64, bal: u64) -> impl Fn(Address) -> Option<(u64, U256)> {
        move |_| Some((nonce, U256::from(bal)))
    }

    #[test]
    fn a_listed_transaction_in_the_block_satisfies() {
        let t = tx(1, 0, 2);
        assert!(satisfied(
            std::slice::from_ref(&t),
            std::slice::from_ref(&t),
            0,
            1_000_000,
            dec,
            state(1, 1_000_000)
        ));
    }

    #[test]
    fn a_satisfiable_transaction_left_out_does_not() {
        let t = tx(1, 0, 2);
        // the block is not full, the sender's nonce is the transaction's and it can pay
        assert!(!satisfied(
            std::slice::from_ref(&t),
            &[],
            0,
            1_000_000,
            dec,
            state(0, 1_000_000)
        ));
    }

    #[test]
    fn an_unsatisfiable_transaction_left_out_does_satisfy() {
        let t = tx(1, 0, 2);
        // no room: 20k gas needed, 10k left
        assert!(satisfied(
            std::slice::from_ref(&t),
            &[],
            990_000,
            1_000_000,
            dec,
            state(0, 1_000_000)
        ));
        // the sender's nonce moved on (the block holds its own transaction), or it cannot pay
        assert!(satisfied(
            std::slice::from_ref(&t),
            &[],
            0,
            1_000_000,
            dec,
            state(1, 1_000_000)
        ));
        assert!(satisfied(
            std::slice::from_ref(&t),
            &[],
            0,
            1_000_000,
            dec,
            state(0, 499)
        ));
    }

    #[test]
    fn a_malformed_entry_is_tolerated() {
        let bad = Bytes::from(vec![0xff, 1, 2]);
        assert!(satisfied(
            &[bad],
            &[],
            0,
            1_000_000,
            dec,
            state(0, 1_000_000)
        ));
        // an unknown sender has nonce 0 and no balance
        assert!(satisfied(&[tx(9, 0, 1)], &[], 0, 1_000_000, dec, |_| None));
    }

    #[test]
    fn the_list_has_no_blob_no_empty_entry_and_stays_in_the_byte_limit() {
        // fee cap = first byte, blob = second byte is 1
        let fee = |r: &[u8]| Some((u128::from(r[0]), r[1] == 1));
        let mut pool = vec![raw(5, 3000), raw(9, 3000), raw(7, 3000), raw(8, 3000)];
        pool.push(Bytes::new());
        pool.push(Bytes::from(vec![200, 1, 0])); // a blob transaction
        let il = build(pool, fee);
        // 3000 bytes each: two fit in 8192, highest fee cap first
        assert_eq!(il.iter().map(|r| r[0]).collect::<Vec<_>>(), vec![9, 8]);
        assert!(il.iter().map(|r| r.len()).sum::<usize>() <= MAX_IL_BYTES);
        // a large entry that does not fit is skipped, a later small one still goes in
        let il = build(vec![raw(9, 8000), raw(8, 8000), raw(7, 100)], fee);
        assert_eq!(il.iter().map(|r| r[0]).collect::<Vec<_>>(), vec![9, 7]);
        assert!(build(Vec::<Bytes>::new(), fee).is_empty());
    }

    #[test]
    fn lists_are_kept_per_payload_and_the_oldest_go_first() {
        let l = vec![Bytes::from_static(&[1])];
        retain(B256::repeat_byte(1), l.clone());
        assert_eq!(retained(B256::repeat_byte(1)), Some(l));
        for i in 0..70u8 {
            retain(B256::repeat_byte(100 + i % 100), vec![]);
        }
        assert_eq!(retained(B256::repeat_byte(1)), None);
    }
}
