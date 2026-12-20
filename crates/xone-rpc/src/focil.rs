//! EIP-7805 inclusion lists for the Bogota Engine API (`execution-apis` `bogota.md`):
//! the list the node offers from its pool (`engine_getInclusionListV1`), the lists it keeps for the
//! payloads it has seen, and whether a payload satisfies a list (`inclusionListSatisfied`).
//! Everything here is behind the Bogota fork gate of the Engine methods; none of it runs before the
//! fork is configured (`bogotaTime` in the genesis config).
//!
//! Follows the EIP-7805 Execution Layer text at ethereum/EIPs `fa75b0dd` (2 Dec 2026, the last
//! change to `EIPS/eip-7805.md`) and the EIP-8037 transaction validation rules.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use std::collections::{HashSet, VecDeque};
use std::sync::Mutex;

/// `MAX_TRANSACTIONS_BYTES_PER_INCLUSION_LIST` (`bogota.md`).
pub const MAX_IL_BYTES: usize = 8192;
/// EIP-7805 `TX_FRAMING_BYTES`: RLP prefix in the block, SSZ offset in the envelope.
pub const TX_FRAMING_BYTES: usize = 4;
/// EIP-7805 `MAX_IL_PAYLOAD_SIZE`: EIP-7934 `MAX_RLP_BLOCK_SIZE` (8 MiB) less `2**12`.
pub const MAX_IL_PAYLOAD_SIZE: usize = 8_388_608 - 4096;
/// EIP-7825 `MAX_TX_GAS`: the cap on the execution part of a transaction's gas under EIP-8037.
const MAX_TX_GAS: u64 = 1 << 24;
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
    /// The fee cap (the gas price of a legacy transaction): at least the block's base fee.
    pub fee_cap: U256,
    /// The larger of the intrinsic gas and the EIP-7623 floor: the least `gas` may be.
    pub min_gas: u64,
}

/// The sender as `S` holds it: the state after the block's transactions, before withdrawals.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sender {
    pub nonce: u64,
    pub balance: U256,
    /// Code other than an EIP-7702 delegation: the account cannot send (EIP-3607, EIP-7702).
    pub has_code: bool,
}

/// An account `S` does not hold: nonce 0, no balance, no code.
const ABSENT: Sender = Sender {
    nonce: 0,
    balance: U256::ZERO,
    has_code: false,
};

/// What is left of block `B` for an appended transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    pub gas_limit: u64,
    /// EIP-8037 execution and state gas used by the transactions.
    pub exec_used: u64,
    pub state_used: u64,
    pub base_fee: U256,
    /// EIP-7805 `payload_size(B)`.
    pub payload_size: usize,
}

impl Room {
    /// The room of a block with `gas_limit` and header `gas_used`. `dims` are the EIP-8037
    /// counters `(execution, state)` the node kept from executing it; without them both are the
    /// header's `gas_used` (their maximum), which can only leave less room than the block has on
    /// the smaller side.
    pub fn of(
        gas_limit: u64,
        gas_used: u64,
        dims: Option<(u64, u64)>,
        base_fee: U256,
        payload_size: usize,
    ) -> Self {
        let (exec_used, state_used) = dims.unwrap_or((gas_used, gas_used));
        Self {
            gas_limit,
            exec_used,
            state_used,
            base_fee,
            payload_size,
        }
    }
}

/// EIP-7805 step 2: a transaction that carries blobs or is an EIP-8141 frame transaction is never
/// listed and never counts against a payload.
pub fn skipped(ty: u8, blob_hashes: usize) -> bool {
    ty == 3 || ty == 6 || blob_hashes > 0
}

/// EIP-7805 `payload_size(B)` from the `engine_newPayloadV6` arguments.
pub fn payload_size(txs: &[Bytes], block_access_list: Option<&Bytes>, requests: &[Bytes]) -> usize {
    txs.iter()
        .map(|t| t.len() + TX_FRAMING_BYTES)
        .sum::<usize>()
        + block_access_list.map_or(0, |b| b.len())
        + requests
            .iter()
            .filter(|r| r.len() > 1)
            .map(|r| r.len())
            .sum::<usize>()
}

/// EIP-7805 steps 1 and 2, and the stateless part of step 3: `None` for bytes that are not a
/// transaction (a malformed entry never makes a payload unsatisfied), for a blob or frame
/// transaction, and for one no state could make valid (tip above fee cap, a set-code
/// transaction without authorizations or target, init code over `max_initcode`, `gas` over the
/// EIP-8037 total cap or an intrinsic gas over the EIP-7825 cap).
pub fn decode(
    raw: &[u8],
    chain_id: u64,
    rules: &xone_evm::spec::XdcRules,
    gas: &xone_evm::gas::IntrinsicTables,
    max_initcode: usize,
) -> Option<Listed> {
    let profile = rules.frame_profile();
    let t = xone_executor::tx::decode_in(raw, chain_id, None, true, profile).ok()?;
    if skipped(t.ty, t.blob_hashes.len())
        || t.priority_fee.is_some_and(|p| p > t.gas_price)
        || (t.ty == 4 && (t.authorizations.is_empty() || t.to.is_none()))
        || (t.to.is_none() && t.data.len() > max_initcode)
        || t.gas > xone_evm::gas::TX_MAX_TOTAL_GAS_LIMIT
    {
        return None;
    }
    let n = |x: usize| u64::try_from(x).unwrap_or(u64::MAX);
    let keys = t.access_list.iter().map(|i| n(i.keys.len())).sum();
    let (intrinsic, floor) = gas.of_auth(
        &t.data,
        t.to.is_none(),
        n(t.access_list.len()),
        keys,
        n(t.authorizations.len()),
        n(t.blob_hashes.len()),
        xone_evm::gas::eip2780(rules, t.value, t.to == Some(t.from)),
    );
    let min_gas = intrinsic.max(floor);
    if min_gas > MAX_TX_GAS {
        return None;
    }
    let fee = U256::from(t.gas).saturating_mul(t.gas_price);
    Some(Listed {
        from: t.from,
        nonce: t.nonce,
        gas: t.gas,
        cost: fee.saturating_add(t.value),
        fee_cap: t.gas_price,
        min_gas,
    })
}

/// EIP-7805 `inclusion_list_satisfied`: every listed transaction is in the block, or could not be
/// appended to it. Each one is judged on its own against the same state and room: it does not
/// decode or is skipped (steps 1-2), fails validation on `S` (step 3: intrinsic gas, base fee,
/// nonce, balance, sender code), does not fit the execution and state gas left (step 4,
/// EIP-8037), or does not fit `MAX_IL_PAYLOAD_SIZE` (step 5). `sender` reads `S`; an absent
/// account has nonce 0, no balance and no code.
pub fn satisfied(
    list: &[Bytes],
    block_txs: &[Bytes],
    room: &Room,
    decode: impl Fn(&[u8]) -> Option<Listed>,
    sender: impl Fn(Address) -> Option<Sender>,
) -> bool {
    let included: HashSet<B256> = block_txs.iter().map(keccak256).collect();
    let exec_left = room.gas_limit.saturating_sub(room.exec_used);
    let state_left = room.gas_limit.saturating_sub(room.state_used);
    list.iter().all(|raw| {
        if included.contains(&keccak256(raw)) {
            return true;
        }
        let Some(t) = decode(raw) else {
            return true;
        };
        let s = sender(t.from).unwrap_or(ABSENT);
        let valid = t.gas >= t.min_gas
            && t.fee_cap >= room.base_fee
            && !s.has_code
            && s.nonce == t.nonce
            && s.balance >= t.cost;
        let fits = t.gas.min(MAX_TX_GAS) <= exec_left && t.gas <= state_left;
        let sized = room.payload_size + raw.len() + TX_FRAMING_BYTES <= MAX_IL_PAYLOAD_SIZE;
        !(valid && fits && sized)
    })
}

/// The list a pool offers: the lowest-nonce pending transaction of each sender (so every entry is
/// valid on its own), none that EIP-7805 step 2 skips, highest fee cap first, at most
/// [`MAX_IL_BYTES`] of transaction bytes, no empty entry. `pending` is the consensus encoding by
/// sender; `fee_cap_and_skip` gives the fee cap and whether [`skipped`] holds.
pub fn build(
    pending: impl IntoIterator<Item = Bytes>,
    fee_cap_and_skip: impl Fn(&[u8]) -> Option<(u128, bool)>,
) -> Vec<Bytes> {
    let mut ranked: Vec<(u128, Bytes)> = pending
        .into_iter()
        .filter(|r| !r.is_empty())
        .filter_map(|r| match fee_cap_and_skip(&r) {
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

/// A payload's hash, its list and its EIP-7805 `payload_size`.
type Kept = VecDeque<(B256, Vec<Bytes>, usize)>;
static KEPT: Mutex<Kept> = Mutex::new(VecDeque::new());

fn kept() -> std::sync::MutexGuard<'static, Kept> {
    KEPT.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Keep the list and the `payload_size` of payload `hash` (the newest [`RETAINED`] are held).
pub fn retain(hash: B256, list: Vec<Bytes>, size: usize) {
    let mut k = kept();
    k.retain(|(h, _, _)| *h != hash);
    if k.len() >= RETAINED {
        k.pop_front();
    }
    k.push_back((hash, list, size));
}

/// The list and the `payload_size` kept for payload `hash`.
pub fn retained(hash: B256) -> Option<(Vec<Bytes>, usize)> {
    kept()
        .iter()
        .find(|(h, _, _)| *h == hash)
        .map(|(_, l, n)| (l.clone(), *n))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code
mod tests {
    use super::*;

    fn raw(n: u8, len: usize) -> Bytes {
        let mut v = vec![n; len];
        v[0] = n;
        Bytes::from(v)
    }

    /// A fake transaction: byte 0 names the sender, byte 1 the nonce, byte 2 the gas in 10k,
    /// byte 3 the fee cap, byte 4 the least gas in 10k; the cost is 100 per byte. `0xff` as the
    /// first byte is not a transaction.
    fn dec(r: &[u8]) -> Option<Listed> {
        (r.first() != Some(&0xff)).then(|| Listed {
            from: Address::with_last_byte(r[0]),
            nonce: u64::from(r[1]),
            gas: u64::from(r[2]) * 10_000,
            cost: U256::from(r.len() * 100),
            fee_cap: U256::from(r[3]),
            min_gas: u64::from(r[4]) * 10_000,
        })
    }

    /// Sender 1, nonce 0, 20k gas, fee cap 10, at least 10k gas.
    fn tx() -> Bytes {
        Bytes::from(vec![1, 0, 2, 10, 1])
    }

    fn with(i: usize, b: u8) -> Bytes {
        let mut v = tx().to_vec();
        v[i] = b;
        Bytes::from(v)
    }

    fn sender(s: Sender) -> impl Fn(Address) -> Option<Sender> {
        move |_| Some(s)
    }

    const RICH: Sender = Sender {
        nonce: 0,
        balance: U256::from_limbs([1_000_000, 0, 0, 0]),
        has_code: false,
    };

    fn room() -> Room {
        Room {
            gas_limit: 1_000_000,
            exec_used: 0,
            state_used: 0,
            base_fee: U256::from(7),
            payload_size: 0,
        }
    }

    fn one(t: &Bytes, room: &Room, s: Sender) -> bool {
        satisfied(std::slice::from_ref(t), &[], room, dec, sender(s))
    }

    #[test]
    fn a_listed_transaction_in_the_block_satisfies() {
        let t = tx();
        let s = Sender { nonce: 1, ..RICH };
        assert!(satisfied(
            std::slice::from_ref(&t),
            std::slice::from_ref(&t),
            &room(),
            dec,
            sender(s)
        ));
    }

    /// Step 6: a valid transaction that fits, left out.
    #[test]
    fn a_satisfiable_transaction_left_out_does_not() {
        assert!(!one(&tx(), &room(), RICH));
        // one bad entry beside it changes nothing: each is judged on its own
        let list = [Bytes::from(vec![0xff, 1]), tx()];
        assert!(!satisfied(&list, &[], &room(), dec, sender(RICH)));
    }

    /// Step 1: bytes that do not decode are skipped; an unknown sender has nonce 0, no balance.
    #[test]
    fn a_malformed_entry_or_unfunded_sender_is_tolerated() {
        assert!(one(&Bytes::from(vec![0xff, 1, 2]), &room(), RICH));
        assert!(satisfied(&[tx()], &[], &room(), dec, |_| None));
    }

    /// Step 2: blob and frame transactions are skipped.
    #[test]
    fn blob_and_frame_transactions_are_skipped() {
        assert!(skipped(3, 0)); // blob type
        assert!(skipped(6, 0)); // EIP-8141 frame
        assert!(skipped(6, 1)); // frame with a blob hash
        assert!(skipped(2, 1)); // any type with blob hashes
        assert!(!skipped(2, 0));
        assert!(!skipped(0, 0));
        assert!(!skipped(4, 0));
    }

    /// Step 3: intrinsic gas, fee cap against the base fee, sender code, nonce and balance on `S`.
    #[test]
    fn a_transaction_invalid_on_the_state_satisfies() {
        // gas below the intrinsic gas (20k < 30k), and at it
        assert!(one(&with(4, 3), &room(), RICH));
        assert!(!one(&with(4, 2), &room(), RICH));
        // fee cap one below the base fee, and at it
        assert!(one(&with(3, 6), &room(), RICH));
        assert!(!one(&with(3, 7), &room(), RICH));
        // a sender with code (not a delegation)
        let code = Sender {
            has_code: true,
            ..RICH
        };
        assert!(one(&tx(), &room(), code));
        // nonce moved on, or the balance is one below the cost (5 bytes * 100)
        assert!(one(&tx(), &room(), Sender { nonce: 1, ..RICH }));
        let poor = |b: u64| Sender {
            balance: U256::from(b),
            ..RICH
        };
        assert!(one(&tx(), &room(), poor(499)));
        assert!(!one(&tx(), &room(), poor(500)));
    }

    /// Step 4: EIP-8037 execution gas (capped at `MAX_TX_GAS`) and state gas left.
    #[test]
    fn a_transaction_over_the_gas_left_satisfies() {
        // execution gas: 20k needed
        let exec = |used| Room {
            exec_used: used,
            ..room()
        };
        assert!(one(&tx(), &exec(980_001), RICH));
        assert!(!one(&tx(), &exec(980_000), RICH));
        // state gas: the whole `gas` must fit
        let state = |used| Room {
            state_used: used,
            ..room()
        };
        assert!(one(&tx(), &state(980_001), RICH));
        assert!(!one(&tx(), &state(980_000), RICH));
        // above MAX_TX_GAS only the cap counts against execution gas, all of it against state gas
        let big = Bytes::from(vec![1, 0, 200, 10, 1]); // 2M gas
        let limit = Room {
            gas_limit: 40_000_000,
            exec_used: 40_000_000 - MAX_TX_GAS,
            ..room()
        };
        let rich = Sender {
            balance: U256::MAX,
            ..RICH
        };
        assert!(!one(&big, &limit, rich));
        let short = Room {
            state_used: 40_000_000 - 1_999_999,
            ..limit
        };
        assert!(one(&big, &short, rich));
    }

    /// Step 5: `payload_size(B) + len(T) + TX_FRAMING_BYTES` against `MAX_IL_PAYLOAD_SIZE`.
    #[test]
    fn a_transaction_over_the_payload_size_satisfies() {
        let at = |size| Room {
            payload_size: size,
            ..room()
        };
        let edge = MAX_IL_PAYLOAD_SIZE - tx().len() - TX_FRAMING_BYTES;
        assert!(!one(&tx(), &at(edge), RICH));
        assert!(!one(&tx(), &at(edge - 1), RICH));
        assert!(one(&tx(), &at(edge + 1), RICH));
    }

    #[test]
    fn payload_size_counts_framing_the_access_list_and_non_empty_requests() {
        let txs = [raw(1, 10), raw(2, 20)];
        let bal = Bytes::from(vec![0xc0; 7]);
        let requests = [Bytes::from_static(&[0]), Bytes::from_static(&[1, 2, 3])];
        assert_eq!(payload_size(&txs, Some(&bal), &requests), 30 + 8 + 7 + 3);
        assert_eq!(payload_size(&[], None, &[]), 0);
        assert_eq!(MAX_IL_PAYLOAD_SIZE, 8_384_512);
    }

    /// Steps 1-3 on real encodings: a frame transaction and a blob-typed entry never come out of
    /// `decode`; a plain transfer does, with 21k as its least gas.
    #[test]
    fn decode_skips_frame_transactions_and_reads_a_transfer() {
        use xone_evm::frame::{Frame, FrameTx, Mode};
        let spec = xone_chainspec::devnet();
        let rules = xone_evm::spec::rules_at(&spec, 0, 0, U256::ZERO).unwrap();
        let gas = xone_evm::gas::IntrinsicTables::new(&rules);
        let frame = FrameTx {
            chain_id: 1,
            profile: xone_evm::frame::Profile::Hegota0,
            nonce_keys: vec![],
            nonce_seq: 0,
            sender: Address::repeat_byte(9),
            frames: vec![Frame {
                mode: Mode::Verify,
                flags: 3,
                to: None,
                execution_gas: 100_000,
                state_gas: 400_000,
                value: U256::ZERO,
                data: Bytes::new(),
            }],
            max_fee: Bytes::from_static(&[1]),
            max_priority_fee: Bytes::new(),
            blob_hashes: vec![],
        }
        .encode();
        // the executor reads it as a transaction of type 6: only step 2 leaves it out
        let t = xone_executor::tx::decode(&frame, 1).unwrap();
        assert_eq!(t.ty, 6);
        assert_eq!(decode(&frame, 1, &rules, &gas, 49_152), None);
        // a pool holding a transfer, a frame transaction and an undecodable type-3 entry: the
        // list holds only the transfer
        let transfer = Bytes::from(legacy_transfer());
        let l = decode(&transfer, 1, &rules, &gas, 49_152).unwrap();
        assert_eq!((l.gas, l.min_gas, l.nonce), (21_000, 21_000, 0));
        let pool = vec![
            transfer.clone(),
            Bytes::from(frame),
            Bytes::from_static(&[3, 0xc0]),
        ];
        let il = build(pool, |r| {
            let t = xone_executor::tx::decode(r, 1).ok()?;
            Some((t.gas_price_u128(), skipped(t.ty, t.blob_hashes.len())))
        });
        assert_eq!(il, vec![transfer]);
    }

    /// A signed legacy transfer on chain 1: nonce 0, gas price 1, 21k gas, 1 wei.
    fn legacy_transfer() -> Vec<u8> {
        use alloy_rlp::Encodable;
        let key = k256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let list = |f: &dyn Fn(&mut Vec<u8>)| {
            let mut p = Vec::new();
            f(&mut p);
            let mut out = Vec::new();
            alloy_rlp::Header {
                list: true,
                payload_length: p.len(),
            }
            .encode(&mut out);
            out.extend(p);
            out
        };
        let fields = |p: &mut Vec<u8>| {
            0u64.encode(p);
            1u64.encode(p);
            21_000u64.encode(p);
            Address::repeat_byte(0x42).encode(p);
            U256::from(1).encode(p);
            Bytes::new().encode(p);
        };
        let pre = list(&|p| {
            fields(p);
            1u64.encode(p);
            0u8.encode(p);
            0u8.encode(p);
        });
        let (sig, id) = key
            .sign_prehash_recoverable(keccak256(&pre).as_slice())
            .unwrap();
        let b = sig.to_bytes();
        list(&|p| {
            fields(p);
            (37 + u64::from(id.to_byte())).encode(p);
            U256::from_be_slice(&b[..32]).encode(p);
            U256::from_be_slice(&b[32..]).encode(p);
        })
    }

    /// Step 4 under EIP-8037 reads both counters of the block: with execution gas above state
    /// gas, a left-out transaction above `MAX_TX_GAS` still fits the state side, so it is not
    /// satisfied. The header `gas_used` (the larger counter) stands in for both only when the
    /// counters are not held, and it leaves too little state room.
    #[test]
    fn step_four_reads_both_gas_counters_and_not_the_header_gas_used_twice() {
        let listed = Listed {
            from: Address::with_last_byte(1),
            nonce: 0,
            gas: 30_000_000,
            cost: U256::from(100),
            fee_cap: U256::from(10),
            min_gas: 21_000,
        };
        let t = Bytes::from_static(&[1]);
        let judge = |room: &Room| {
            satisfied(
                std::slice::from_ref(&t),
                &[],
                room,
                |_| Some(listed.clone()),
                sender(RICH),
            )
        };
        // limit 60M, execution 40M, state 10M: header gas_used is 40M
        let base = U256::from(7);
        let held = Room::of(
            60_000_000,
            40_000_000,
            Some((40_000_000, 10_000_000)),
            base,
            0,
        );
        assert_eq!((held.exec_used, held.state_used), (40_000_000, 10_000_000));
        // min(30M, 2^24) <= 20M execution left and 30M <= 50M state left: it fits, so left out
        assert!(!judge(&held));
        let header_only = Room::of(60_000_000, 40_000_000, None, base, 0);
        assert_eq!(
            (header_only.exec_used, header_only.state_used),
            (40_000_000, 40_000_000)
        );
        // 30M <= 20M state left fails: the old reading calls the payload satisfied
        assert!(judge(&header_only));
    }

    #[test]
    fn the_list_has_no_skipped_or_empty_entry_and_stays_in_the_byte_limit() {
        // fee cap = first byte, skipped = second byte is 1
        let fee = |r: &[u8]| Some((u128::from(r[0]), r[1] == 1));
        let mut pool = vec![raw(5, 3000), raw(9, 3000), raw(7, 3000), raw(8, 3000)];
        pool.push(Bytes::new());
        pool.push(Bytes::from(vec![200, 1, 0])); // a blob or frame transaction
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
        retain(B256::repeat_byte(1), l.clone(), 42);
        assert_eq!(retained(B256::repeat_byte(1)), Some((l, 42)));
        for i in 0..70u8 {
            retain(B256::repeat_byte(100 + i % 100), vec![], 0);
        }
        assert_eq!(retained(B256::repeat_byte(1)), None);
    }
}
