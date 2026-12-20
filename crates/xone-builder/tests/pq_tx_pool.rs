#![cfg(feature = "pq-devnet")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! Pool admission of type `0x50` from the next block's `pqTxBlock`, with real ML-DSA-65
//! signatures. The cheap checks refuse a transaction before any PQ verify runs (F13), the gas the
//! pool asks for is the gas the block charges, a replacement needs the price bump before it is
//! verified, a masternode registers and keeps its sign transactions, and a flood of bad PQ signatures from one
//! peer is bounded by that peer's verify budget while other peers and classical transactions are
//! still taken.
mod common;

use alloy_primitives::{keccak256, Address, Bytes, TxKind, U256};
use common::account;
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use k256::ecdsa::SigningKey;
use std::sync::Arc;
use xone_builder::txpool::{
    pq::{
        verify_cost, Origin, PqTicket, SLH_SHA2_128S_COST, VERIFY_BURST, VERIFY_CACHE,
        VERIFY_GLOBAL_BURST, VERIFY_GLOBAL_REFILL_PER_SEC, VERIFY_REFILL_PER_SEC,
    },
    propagate::{broadcast, Effect, PeerState, Wire, MAX_TX_BROADCAST_SIZE},
    special::Authority,
    Config, Error, Pool, PoolTx, TX_MAX_SIZE,
};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_primitives::pq_tx::{
    registry_writes, PqTx, MODE_HYBRID, MODE_REGISTER, PQ_REGISTRY_ADDRESS, PQ_TX_TYPE,
};
use xone_state::testkit::MemState;

/// `pqTxBlock`; the pool head is `P - 1`, so the next block is the first at the row.
const P: u64 = 5;
/// `registration` of the chain PQ policy row of [`policy`]: the block from which its account list applies.
const R: u64 = 1800;
const ML_DSA_65: u16 = 0x0002;
const FEE: u128 = 1_000_000_000_000;
const TO: Address = Address::with_last_byte(0x99);
const NOW: u64 = 1_700_000_000;
const GAS_LIMIT: u64 = 30_000_000;
/// The block's gas for a bare transfer at 68 gas per byte (`xone-executor` `pq_tx_exec.rs`).
const MODE0_GAS: u64 = 1_791_858;
const MODE1_GAS: u64 = 396_650;
/// The same at 16 gas per byte (from Prague).
const MODE0_GAS_PRAGUE: u64 = 1_514_906;
const MODE1_GAS_PRAGUE: u64 = 221_202;
/// A mode 0 registration with 4,096 non-zero calldata bytes in an Amsterdam block: the least gas
/// the block takes (`pq_tx_exec.rs` `mode0_with_calldata_least_gas_in_an_amsterdam_block`).
const MODE0_CALLDATA_GAS_AMSTERDAM: u64 = 7_120_170;

struct Key {
    ec: SigningKey,
    sk: ml_dsa_65::PrivateKey,
    pk: Vec<u8>,
    from: Address,
}

fn key(i: u8) -> Key {
    let ec = SigningKey::from_slice(&[i; 32]).unwrap();
    let p = ec.verifying_key().to_encoded_point(false);
    let from = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
    let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(&[i; 32]);
    Key {
        ec,
        sk,
        pk: pk.into_bytes().to_vec(),
        from,
    }
}

/// The executor test's spec: chain 551 keeps 68 gas per calldata byte before Prague.
fn spec() -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.chain_id = 551;
    s.pq_block = ForkBlock::At(1);
    s.pq_tx_block = ForkBlock::At(P);
    s.eip1559 = ForkBlock::At(0);
    s
}

fn prague() -> ChainSpec {
    let mut s = spec();
    s.prague = ForkBlock::At(0);
    s
}

fn pool_on(spec: ChainSpec, head: u64, authority: Authority) -> Pool {
    Pool::new(spec, &Config::default(), authority, head, GAS_LIMIT).unwrap()
}

fn pool() -> Pool {
    pool_on(spec(), P - 1, Authority::Syncing)
}

#[derive(Clone, Copy)]
struct Opt {
    nonce: u64,
    mode: u8,
    to: Address,
    gas: u64,
    fee: u128,
    chain: u64,
}

fn opt(nonce: u64, mode: u8, gas: u64) -> Opt {
    Opt {
        nonce,
        mode,
        to: TO,
        gas,
        fee: FEE,
        chain: 551,
    }
}

fn unsigned(k: &Key, o: Opt) -> PqTx {
    PqTx {
        chain_id: o.chain,
        nonce: o.nonce,
        // 1 at `FEE`, as the executor's test, so the encodings and the gas are the same
        max_priority_fee: U256::from((o.fee - FEE) / 1000 + 1),
        max_fee: U256::from(o.fee),
        gas: o.gas,
        to: TxKind::Call(o.to),
        value: U256::from(5),
        data: Bytes::new(),
        access_list: vec![],
        mode: o.mode,
        pq_alg: ML_DSA_65,
        pq_public_key: if o.mode == MODE_REGISTER {
            k.pk.clone().into()
        } else {
            Bytes::new()
        },
        auth: Bytes::new(),
    }
}

/// `r || s || v` over `keccak256(M_c)`, then ML-DSA-65 over `M'` (`M_c` and the sender).
fn sign(k: &Key, mut t: PqTx) -> PqTx {
    let (sig, id) =
        k.ec.sign_prehash_recoverable(keccak256(t.hybrid_preimage()).as_slice())
            .unwrap();
    let mut auth = sig.to_bytes().to_vec();
    auth.push(id.to_byte());
    auth.extend_from_slice(
        &k.sk
            .try_sign_with_seed(&[9; 32], &t.pq_message(k.from), &[])
            .unwrap(),
    );
    t.auth = auth.into();
    t
}

fn raw(k: &Key, o: Opt) -> Vec<u8> {
    sign(k, unsigned(k, o)).encode()
}

/// Signed by `k` with a valid secp256k1 part and the ML-DSA part flipped in byte `salt`.
fn bad_pq(k: &Key, o: Opt, salt: usize) -> Vec<u8> {
    let mut t = sign(k, unsigned(k, o));
    let mut a = t.auth.to_vec();
    let i = 65 + (salt % 3_000);
    a[i] ^= 0x01;
    t.auth = a.into();
    t.encode()
}

fn decode(raw: &[u8]) -> Result<Arc<PoolTx>, Error> {
    PoolTx::decode(raw, 551)
}

fn funded(keys: &[&Key]) -> MemState {
    let mut s = MemState::default();
    for k in keys {
        s.accounts.insert(
            k.from,
            account(0, U256::from(10u64).pow(U256::from(24)), &[]),
        );
    }
    s
}

fn registered(mut s: MemState, k: &Key) -> MemState {
    s.accounts
        .insert(PQ_REGISTRY_ADDRESS, account(1, U256::ZERO, &[]));
    for (slot, v) in registry_writes(k.from, ML_DSA_65, &k.pk) {
        s = s.with_slot(PQ_REGISTRY_ADDRESS, slot, v);
    }
    s
}

fn add(p: &mut Pool, s: &MemState, raws: &[Vec<u8>]) -> Vec<Result<(), Error>> {
    add_from(p, s, NOW, raws, Origin::Local)
}

fn add_from(
    p: &mut Pool,
    s: &MemState,
    now: u64,
    raws: &[Vec<u8>],
    o: Origin,
) -> Vec<Result<(), Error>> {
    let d = raws.iter().map(|r| decode(r)).collect();
    p.add_decoded_from(s, now, d, o)
}

fn need_of(r: &Result<(), Error>) -> u64 {
    match r {
        Err(Error::IntrinsicGas { need, .. }) => *need,
        r => panic!("not an intrinsic gas refusal: {r:?}"),
    }
}

/// The fork gate is the next block: refused at head `P - 2`, taken at head `P - 1`. A default
/// spec (no row) refuses it too.
#[test]
fn a_0x50_is_taken_only_when_the_next_block_is_at_pq_tx_block() {
    let k = key(1);
    let s = funded(&[&k]);
    let tx = raw(&k, opt(0, MODE_REGISTER, 2_000_000));
    let mut early = pool_on(spec(), P - 2, Authority::Syncing);
    let r = add(&mut early, &s, std::slice::from_ref(&tx));
    assert!(
        matches!(&r[0], Err(Error::TypeNotSupported(m)) if m.contains("pqTxBlock")),
        "{r:?}"
    );
    let mut none = spec();
    none.pq_tx_block = ForkBlock::Never;
    let mut off = pool_on(none, P - 1, Authority::Syncing);
    assert!(matches!(
        &add(&mut off, &s, std::slice::from_ref(&tx))[0],
        Err(Error::TypeNotSupported(_))
    ));
    assert_eq!(early.pq_stats().verifies + off.pq_stats().verifies, 0);
    let mut p = pool();
    assert_eq!(add(&mut p, &s, std::slice::from_ref(&tx)), vec![Ok(())]);
    assert_eq!(p.pq_stats().verifies, 1);
    let t = decode(&tx).unwrap();
    assert_eq!(t.tx.ty, PQ_TX_TYPE);
    assert!(p.get(&t.hash).is_some());
}

/// A checked chain PQ policy row for chain 551 whose account list is `ids`.
fn policy(ids: &[u16]) -> xone_chainspec::PqPolicy {
    let row = serde_json::json!({
        "version": 1,
        "consensus": { "pair": "ecdsa+mldsa65", "mode": "hybrid", "aggregate": "none" },
        "accounts": { "schemes": ids, "mode": "hybrid" },
        "minCategory": 3,
        "activation": { "registration": R, "hybrid": 3600 }
    });
    let ctx = xone_chainspec::PolicyContext {
        chain_id: 551,
        epoch: 900,
        v2_switch: Some(900),
    };
    xone_chainspec::PqPolicy::from_value(&row, ctx).unwrap()
}

/// The chain PQ policy names the account schemes: an ML-DSA-65 registration on a chain whose list
/// holds ML-DSA-87 only is refused before its PQ verify; with ML-DSA-65 in the list it is taken.
#[test]
fn a_0x50_outside_the_chain_policy_is_refused_before_its_verify() {
    let k = key(31);
    let s = funded(&[&k]);
    let tx = raw(&k, opt(0, MODE_REGISTER, 2_000_000));
    let mut sp = spec();
    sp.pq_policy = Some(policy(&[3]));
    let mut p = pool_on(sp.clone(), R - 1, Authority::Syncing);
    let r = add(&mut p, &s, std::slice::from_ref(&tx));
    assert!(
        matches!(&r[0], Err(Error::PqTransition(m)) if m.contains("chain PQ policy")),
        "{r:?}"
    );
    assert_eq!(p.pq_stats().verifies, 0);
    sp.pq_policy = Some(policy(&[2, 3]));
    let mut p = pool_on(sp, R - 1, Authority::Syncing);
    assert_eq!(add(&mut p, &s, std::slice::from_ref(&tx)), vec![Ok(())]);
    assert_eq!(p.pq_stats().verifies, 1);
}

/// The account list applies from the next block being `registration`, not from `pqTxBlock`: the pool
/// takes a registration outside the list while the next block is below `R` and refuses it, before its
/// verify, from `R`.
#[test]
fn the_pool_applies_the_chain_policy_from_its_registration_height() {
    let k = key(32);
    let s = funded(&[&k]);
    let tx = raw(&k, opt(0, MODE_REGISTER, 2_000_000));
    let mut sp = spec();
    sp.pq_policy = Some(policy(&[3]));
    for head in [P - 1, R - 3, R - 2] {
        let mut p = pool_on(sp.clone(), head, Authority::Syncing);
        assert_eq!(
            add(&mut p, &s, std::slice::from_ref(&tx)),
            vec![Ok(())],
            "next block {}",
            head + 1
        );
    }
    for head in [R - 1, R] {
        let mut p = pool_on(sp.clone(), head, Authority::Syncing);
        let r = add(&mut p, &s, std::slice::from_ref(&tx));
        assert!(
            matches!(&r[0], Err(Error::PqTransition(m)) if m.contains("chain PQ policy")),
            "next block {}: {r:?}",
            head + 1
        );
        assert_eq!(p.pq_stats().verifies, 0);
    }
}

/// The pool asks for exactly the gas the block charges (the executor's pinned numbers), in both
/// modes and at both calldata prices; one gas less is refused before the PQ verify.
#[test]
fn the_pool_asks_for_the_gas_the_block_charges() {
    let k = key(2);
    for (sp, m0, m1) in [
        (spec(), MODE0_GAS, MODE1_GAS),
        (prague(), MODE0_GAS_PRAGUE, MODE1_GAS_PRAGUE),
    ] {
        let s0 = funded(&[&k]);
        let s1 = registered(funded(&[&k]), &k);
        for (s, mode, want) in [(&s0, MODE_REGISTER, m0), (&s1, MODE_HYBRID, m1)] {
            let mut p = pool_on(sp.clone(), P - 1, Authority::Syncing);
            let short = add(&mut p, s, &[raw(&k, opt(0, mode, want - 1))]);
            assert_eq!(need_of(&short[0]), want, "mode {mode}");
            assert_eq!(p.pq_stats().verifies, 0, "refused before the verify");
            assert_eq!(add(&mut p, s, &[raw(&k, opt(0, mode, want))]), vec![Ok(())]);
            assert_eq!(p.pq_stats().verifies, 1);
        }
    }
}

/// F13: every cheap rule refuses before a PQ verify runs, from the decode (size, RLP, chain id,
/// gas floor, all before the secp256k1 recovery) to the state (nonce, balance, registry).
#[test]
fn cheap_checks_refuse_before_any_pq_verify() {
    let k = key(3);
    let s = funded(&[&k]);
    let poor = MemState::default();
    let mut p = pool();
    // (what, transaction, state, the start of the refusal)
    let cases: Vec<(&str, Vec<u8>, MemState)> = vec![
        (
            "chain id",
            raw(
                &k,
                Opt {
                    chain: 552,
                    ..opt(0, MODE_REGISTER, 2_000_000)
                },
            ),
            s.clone(),
        ),
        (
            "gas floor",
            raw(&k, opt(0, MODE_REGISTER, 30_000)),
            s.clone(),
        ),
        // below the stateless part (bytes, verify): refused in `basics`
        (
            "intrinsic, no state",
            raw(&k, opt(0, MODE_REGISTER, 300_000)),
            s.clone(),
        ),
        // above it, below the registry writes: refused once the registry is read
        (
            "intrinsic, registry",
            raw(&k, opt(0, MODE_REGISTER, 1_000_000)),
            s.clone(),
        ),
        (
            "nonce too low",
            raw(&k, opt(0, MODE_REGISTER, 2_000_000)),
            {
                let mut s = s.clone();
                s.accounts.insert(
                    k.from,
                    account(1, U256::from(10u64).pow(U256::from(24)), &[]),
                );
                s
            },
        ),
        (
            "nonce too high",
            raw(&k, opt(50, MODE_REGISTER, 2_000_000)),
            s.clone(),
        ),
        ("funds", raw(&k, opt(0, MODE_REGISTER, 2_000_000)), poor),
        (
            "not hybrid",
            raw(&k, opt(0, MODE_HYBRID, 500_000)),
            s.clone(),
        ),
        (
            "already registered",
            raw(&k, opt(0, MODE_REGISTER, 2_000_000)),
            registered(s.clone(), &k),
        ),
        (
            "to 0x89",
            raw(
                &k,
                Opt {
                    to: Address::with_last_byte(0x89),
                    ..opt(0, MODE_HYBRID, 500_000)
                },
            ),
            registered(s.clone(), &k),
        ),
        (
            "sender has code",
            raw(&k, opt(0, MODE_REGISTER, 2_000_000)),
            {
                let mut s = s.clone();
                s.accounts.insert(
                    k.from,
                    account(0, U256::from(10u64).pow(U256::from(24)), &[0x60]),
                );
                s
            },
        ),
    ];
    let want = [
        "invalid sender",
        "intrinsic gas too low",
        "intrinsic gas too low",
        "intrinsic gas too low",
        "nonce too low",
        "nonce too high",
        "insufficient funds for gas * price + value",
        "type 0x50 registry",
        "type 0x50 registry",
        "special transaction sender is not a signer",
        "type 0x50 registry",
    ];
    assert_eq!(cases.len(), want.len());
    for ((what, tx, st), want) in cases.iter().zip(want) {
        let r = add(&mut p, st, std::slice::from_ref(tx));
        let e = r[0].as_ref().expect_err(what);
        assert_eq!(e.name(), want, "{what}: {e}");
        assert_eq!(p.pq_stats().verifies, 0, "{what}: {e}");
    }
    // a signer of the epoch passes the special-sender rule; the route still refuses a 0x50 to 0x89
    // from an account that is no 0x88 candidate
    let mut signer = pool_on(spec(), P - 1, Authority::candidates([k.from]));
    let to89 = raw(
        &k,
        Opt {
            to: Address::with_last_byte(0x89),
            ..opt(0, MODE_HYBRID, 500_000)
        },
    );
    let r = add(&mut signer, &registered(s.clone(), &k), &[to89]);
    assert_eq!(r, vec![Err(Error::PqRoute)]);
    assert_eq!(signer.pq_stats().verifies, 0);
    // the decode stops at the gas floor before it recovers a sender: a garbage secp256k1 part
    // with too little gas is an intrinsic gas refusal, not a signature one
    let mut t = sign(&k, unsigned(&k, opt(0, MODE_REGISTER, 30_000)));
    let mut a = t.auth.to_vec();
    a[..65].fill(0xff);
    t.auth = a.into();
    assert!(matches!(
        decode(&t.encode()),
        Err(Error::IntrinsicGas { .. })
    ));
    t.gas = 2_000_000;
    assert!(matches!(decode(&t.encode()), Err(Error::InvalidSender(_))));
    // above 128 KiB: refused on size before the RLP is read
    let mut big = vec![PQ_TX_TYPE];
    big.resize(128 * 1024 + 1, 0);
    assert!(matches!(decode(&big), Err(Error::Oversized { .. })));
    // only now a PQ verify, and it fails
    let r = add(
        &mut p,
        &s,
        &[bad_pq(&k, opt(0, MODE_REGISTER, 2_000_000), 0)],
    );
    assert!(matches!(&r[0], Err(Error::PqSignature(_))), "{r:?}");
    assert_eq!(p.pq_stats().verifies, 1);
    assert_eq!(p.pq_stats().failed, 1);
}

/// A mode 0 registration of `k` with the SLH-DSA set `S` (scheme `alg`) and `data`, signed by
/// slh-dsa (RustCrypto) over `M'`.
fn slh_registration<S: slh_dsa::ParameterSet>(
    k: &Key,
    alg: u16,
    n: usize,
    data: Vec<u8>,
) -> Vec<u8> {
    let sk = slh_dsa::SigningKey::<S>::slh_keygen_internal(&vec![1; n], &vec![2; n], &vec![3; n]);
    let vk: &slh_dsa::VerifyingKey<S> = sk.as_ref();
    let mut t = unsigned(k, opt(0, MODE_REGISTER, 12_000_000));
    t.pq_alg = alg;
    t.pq_public_key = vk.to_vec().into();
    t.data = data.into();
    let (sig, id) =
        k.ec.sign_prehash_recoverable(keccak256(t.hybrid_preimage()).as_slice())
            .unwrap();
    let mut auth = sig.to_bytes().to_vec();
    auth.push(id.to_byte());
    auth.extend_from_slice(
        &sk.try_sign_with_context(&t.pq_message(k.from), &[], None)
            .unwrap()
            .to_vec(),
    );
    t.auth = auth.into();
    t.encode()
}

/// The largest SLH-DSA signatures fit the pool. A registration of an SLH-DSA-SHAKE-256s key (29,792-byte
/// signature) or an SLH-DSA-SHAKE-256f key (49,856 bytes) is under `TX_MAX_SIZE` (128 KiB) and is taken
/// after one verify. With calldata, a 256f registration of exactly 128 KiB passes the size check and
/// one byte more is refused on size, before any verify.
fn the_largest_slh_dsa_registration_fits<S: slh_dsa::ParameterSet>(
    seed: u8,
    alg: u16,
    sig_len: usize,
) {
    let k = key(seed);
    let raw = slh_registration::<S>(&k, alg, 32, vec![]);
    let size = u64::try_from(raw.len()).unwrap();
    assert!(
        size > u64::try_from(sig_len).unwrap() && size < TX_MAX_SIZE,
        "{alg:#06x}: {size}"
    );
    let mut p = pool();
    let r = add(&mut p, &funded(&[&k]), &[raw]);
    assert!(r[0].is_ok(), "{alg:#06x}: {r:?}");
    assert_eq!((p.pq_stats().verifies, p.pq_stats().failed), (1, 0));
    assert_eq!(p.len().0, 1, "one transaction in the lookup");
}

#[test]
fn an_slh_dsa_shake_256s_registration_fits_the_pool() {
    the_largest_slh_dsa_registration_fits::<slh_dsa::Shake256s>(31, 0x0014, 29_792);
}

#[test]
fn an_slh_dsa_shake_256f_registration_fits_the_pool_up_to_128_kib() {
    the_largest_slh_dsa_registration_fits::<slh_dsa::Shake256f>(32, 0x0015, 49_856);
    let k = key(33);
    let base = slh_registration::<slh_dsa::Shake256f>(&k, 0x0015, 32, vec![]).len();
    // the calldata that makes the encoding exactly `size` bytes (its RLP length prefix grows)
    let sized = |size: usize| {
        let mut len = size - base;
        loop {
            let raw = slh_registration::<slh_dsa::Shake256f>(&k, 0x0015, 32, vec![1; len]);
            match raw.len().cmp(&size) {
                std::cmp::Ordering::Equal => return raw,
                std::cmp::Ordering::Greater => len -= raw.len() - size,
                std::cmp::Ordering::Less => len += size - raw.len(),
            }
        }
    };
    let max = usize::try_from(TX_MAX_SIZE).unwrap();
    assert!(decode(&sized(max)).is_ok());
    assert!(matches!(
        decode(&sized(max + 1)),
        Err(Error::Oversized { size, limit }) if size == TX_MAX_SIZE + 1 && limit == TX_MAX_SIZE
    ));
}

/// Replace-by-fee: a same-nonce `0x50` needs the 10% bump on both caps. One that does not have
/// it is refused before it is verified; one that does replaces the first.
#[test]
fn a_0x50_replacement_needs_the_price_bump_before_its_verify() {
    let k = key(4);
    let s = registered(funded(&[&k]), &k);
    let mut p = pool();
    let first = raw(&k, opt(0, MODE_HYBRID, 500_000));
    assert_eq!(add(&mut p, &s, std::slice::from_ref(&first)), vec![Ok(())]);
    assert_eq!(p.pq_stats().verifies, 1);
    let same = raw(
        &k,
        Opt {
            fee: FEE + FEE / 20,
            ..opt(0, MODE_HYBRID, 500_000)
        },
    );
    assert_eq!(
        add(&mut p, &s, &[same]),
        vec![Err(Error::ReplaceUnderpriced)]
    );
    assert_eq!(
        p.pq_stats().verifies,
        1,
        "no verify for an underpriced replacement"
    );
    let bumped = raw(
        &k,
        Opt {
            fee: FEE + FEE / 10,
            ..opt(0, MODE_HYBRID, 500_000)
        },
    );
    assert_eq!(add(&mut p, &s, std::slice::from_ref(&bumped)), vec![Ok(())]);
    assert_eq!(p.pq_stats().verifies, 2);
    assert!(p.get(&decode(&first).unwrap().hash).is_none());
    assert!(p.get(&decode(&bumped).unwrap().hash).is_some());
    // a replacement with a bad PQ signature is verified, refused, and leaves the held one
    let bad = bad_pq(
        &k,
        Opt {
            fee: 2 * FEE,
            ..opt(0, MODE_HYBRID, 500_000)
        },
        7,
    );
    assert!(matches!(
        &add(&mut p, &s, &[bad])[0],
        Err(Error::PqSignature(_))
    ));
    assert!(p.get(&decode(&bumped).unwrap().hash).is_some());
}

/// A masternode (a signer of the epoch and a `0x88` candidate) may register: its mode 0 is taken
/// like anyone's. Once registered it keeps its classical 0x89 sign transactions (F4: the block
/// takes them from a candidate), sends value with mode 1, and its classical transfers are refused.
/// Its mode 1 `0x50` sign transaction is taken too (the owner's 10 Dec 2026 decision), verified
/// like any mode 1; mode 0 to 0x89, a forged PQ part or a sender that is no candidate is refused.
#[test]
fn a_masternode_registers_and_keeps_its_hybrid_sign_path() {
    let k = key(5);
    // `validatorsState[a].owner` at 0x88, slot keccak256(pad32(a) || pad32(1))
    let mut b = [0u8; 64];
    b[12..32].copy_from_slice(k.from.as_slice());
    b[63] = 1;
    let s = funded(&[&k]).with_slot(
        Address::with_last_byte(0x88),
        keccak256(b),
        U256::from(0xee),
    );
    let mut p = pool_on(spec(), P - 1, Authority::candidates([k.from]));
    assert_eq!(
        add(&mut p, &s, &[raw(&k, opt(0, MODE_REGISTER, 2_000_000))]),
        vec![Ok(())]
    );
    assert_eq!(p.pq_stats().verifies, 1);
    // the registration is in the chain: the next head's state
    let s1 = registered(s, &k);
    let mut p = pool_on(spec(), P, Authority::candidates([k.from]));
    p.reset(&s1, NOW, P, GAS_LIMIT).unwrap();
    // a sign transaction: 68 bytes of `sign(uint256,bytes32)` calldata to 0x89, classical
    let mut data = vec![0xe3, 0x41, 0xea, 0xa4];
    data.extend([0u8; 64]);
    data[35] = u8::try_from(P).unwrap();
    let classical = legacy_to(&k, 0, Address::with_last_byte(0x89), data.clone(), 200_000);
    let transfer = legacy(&k, 0);
    let mode1 = raw(&k, opt(0, MODE_HYBRID, 500_000));
    assert_eq!(add(&mut p, &s1, &[classical]), vec![Ok(())]);
    assert!(matches!(
        &add(&mut p, &s1, &[transfer])[0],
        Err(Error::HybridSender(a)) if *a == k.from
    ));
    let mut q = pool_on(spec(), P, Authority::candidates([k.from]));
    q.reset(&s1, NOW, P, GAS_LIMIT).unwrap();
    assert_eq!(add(&mut q, &s1, &[mode1]), vec![Ok(())]);
    // its hybrid sign transaction: a mode 1 `0x50` with the same calldata, verified, then pending
    let pq_sign = |mode: u8, pq: Option<&Key>| {
        let mut t = unsigned(
            &k,
            Opt {
                to: Address::with_last_byte(0x89),
                ..opt(0, mode, 2_000_000)
            },
        );
        t.data = data.clone().into();
        let mut t = sign(&k, t);
        if let Some(other) = pq {
            let mut a = t.auth.to_vec();
            a.truncate(65);
            a.extend_from_slice(
                &other
                    .sk
                    .try_sign_with_seed(&[9; 32], &t.pq_message(k.from), &[])
                    .unwrap(),
            );
            t.auth = a.into();
        }
        t.encode()
    };
    let fresh = || {
        let mut p = pool_on(spec(), P, Authority::candidates([k.from]));
        p.reset(&s1, NOW, P, GAS_LIMIT).unwrap();
        p
    };
    let mut h = fresh();
    let ok = pq_sign(MODE_HYBRID, None);
    assert_eq!(add(&mut h, &s1, std::slice::from_ref(&ok)), vec![Ok(())]);
    assert_eq!(h.pq_stats().verifies, 1);
    assert_eq!(h.stats(), (1, 0), "pending at once");
    // mode 0 has no sign route: refused before any verify
    let mut h = fresh();
    assert_eq!(
        add(&mut h, &s1, &[pq_sign(MODE_REGISTER, None)]),
        vec![Err(Error::PqRoute)]
    );
    assert_eq!(h.pq_stats().verifies, 0);
    // a PQ part by another key fails closed
    let r = add(&mut h, &s1, &[pq_sign(MODE_HYBRID, Some(&key(9)))]);
    assert!(matches!(&r[0], Err(Error::PqSignature(_))), "{r:?}");
    // once the account is no 0x88 candidate, refused before the verify
    let mut h = fresh();
    let gone = registered(funded(&[&k]), &k);
    assert_eq!(add(&mut h, &gone, &[ok]), vec![Err(Error::PqRoute)]);
    assert_eq!(h.pq_stats().verifies, 0);
}

/// A flood of `0x50`s with bad PQ signatures from one peer: the pool verifies at most
/// `VERIFY_BURST` of them, then refuses that peer's `0x50`s unverified until its budget refills.
/// Another peer's valid `0x50` and the flooding peer's classical transactions are still taken.
#[test]
fn an_invalid_0x50_flood_from_one_peer_is_bounded_and_starves_no_one() {
    let bad = key(6);
    let good = key(7);
    let classic = key(8);
    let s = registered(registered(funded(&[&bad, &good, &classic]), &bad), &good);
    let mut p = pool();
    let flood: Vec<Vec<u8>> = (0..300)
        .map(|i| bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), i))
        .collect();
    let a = Origin::Peer(1);
    let r = add_from(&mut p, &s, NOW, &flood, a);
    let signature = r
        .iter()
        .filter(|r| matches!(r, Err(Error::PqSignature(_))))
        .count();
    let budget = r
        .iter()
        .filter(|r| matches!(r, Err(Error::PqVerifyBudget)))
        .count();
    assert_eq!(
        u64::try_from(signature).unwrap(),
        VERIFY_BURST,
        "{:?}",
        &r[..3]
    );
    assert_eq!(signature + budget, flood.len());
    assert_eq!(p.pq_stats().verifies, VERIFY_BURST);
    assert_eq!(p.pq_verify_left(a), 0);
    // another peer is not affected
    let b = Origin::Peer(2);
    assert_eq!(
        add_from(
            &mut p,
            &s,
            NOW,
            &[raw(&good, opt(0, MODE_HYBRID, 500_000))],
            b
        ),
        vec![Ok(())]
    );
    // the flooding peer's classical transaction is taken: the budget is for PQ verifies only
    let legacy = legacy(&classic, 0);
    assert_eq!(add_from(&mut p, &s, NOW, &[legacy], a), vec![Ok(())]);
    // its valid 0x50 waits for a refill, then is taken without spending a token
    let ok = raw(&bad, opt(0, MODE_HYBRID, 500_000));
    assert_eq!(
        add_from(&mut p, &s, NOW, std::slice::from_ref(&ok), a),
        vec![Err(Error::PqVerifyBudget)]
    );
    assert_eq!(add_from(&mut p, &s, NOW + 1, &[ok], a), vec![Ok(())]);
    assert_eq!(p.pq_verify_left(a), VERIFY_REFILL_PER_SEC);
    // CPU bound: verifies = the burst + the two valid ones
    assert_eq!(p.pq_stats().verifies, VERIFY_BURST + 2);
    // this node's own (RPC) submissions have a budget of their own, shared by all of them; a few
    // bad ones are within it (`a_local_rpc_flood_...` floods it)
    let more: Vec<Vec<u8>> = (0..3)
        .map(|i| bad_pq(&good, opt(1, MODE_HYBRID, 500_000), 100 + i))
        .collect();
    assert!(add(&mut p, &s, &more)
        .iter()
        .all(|r| matches!(r, Err(Error::PqSignature(_)))));
}

/// RPC submissions (`Origin::Local`) share one verify budget, so a flood of bad PQ signatures over
/// `eth_sendRawTransaction` is throttled as a peer's is. The node's own journal, backup and
/// reinjection (`Origin::Internal`) take transactions it held before and have no budget.
#[test]
fn a_local_rpc_flood_of_bad_signatures_is_throttled_and_internal_is_not() {
    let bad = key(10);
    let s = registered(funded(&[&bad]), &bad);
    let flood: Vec<Vec<u8>> = (0..40)
        .map(|i| bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), i))
        .collect();
    let mut p = pool();
    let r = add_from(&mut p, &s, NOW, &flood, Origin::Local);
    let signature = r
        .iter()
        .filter(|r| matches!(r, Err(Error::PqSignature(_))))
        .count();
    let budget = r
        .iter()
        .filter(|r| matches!(r, Err(Error::PqVerifyBudget)))
        .count();
    assert_eq!(u64::try_from(signature).unwrap(), VERIFY_BURST);
    assert_eq!(signature + budget, flood.len());
    assert_eq!(p.pq_stats().verifies, VERIFY_BURST);
    assert_eq!(p.pq_verify_left(Origin::Local), 0);
    // a later RPC submission waits for the refill, whoever sends it
    let more = bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), 1_000);
    assert_eq!(
        add_from(&mut p, &s, NOW, &[more], Origin::Local),
        vec![Err(Error::PqVerifyBudget)]
    );
    // the same flood from the node's own journal is verified in full
    let mut q = pool();
    let r = add_from(&mut q, &s, NOW, &flood, Origin::Internal);
    assert!(r.iter().all(|r| matches!(r, Err(Error::PqSignature(_)))));
    assert_eq!(q.pq_stats().verifies, 40);
}

/// A peer that reconnects under a new node key comes from the same address, so it keeps the verify
/// budget its network prefix spent (IPv4 /24, IPv6 /48); another prefix has its own.
#[test]
fn a_reconnect_under_a_new_peer_id_keeps_the_budget_of_its_network_prefix() {
    let ip = |a: &str| a.parse::<std::net::IpAddr>().unwrap();
    let a = Origin::subnet(ip("203.0.113.7"));
    assert_eq!(a, Origin::subnet(ip("203.0.113.200")), "same /24");
    assert_eq!(a, Origin::subnet(ip("::ffff:203.0.113.9")), "IPv4-mapped");
    assert_ne!(a, Origin::subnet(ip("203.0.114.7")), "another /24");
    assert_eq!(
        Origin::subnet(ip("2001:db8:1::1")),
        Origin::subnet(ip("2001:db8:1:ffff::9")),
        "same /48"
    );
    assert_ne!(
        Origin::subnet(ip("2001:db8:1::1")),
        Origin::subnet(ip("2001:db8:2::1"))
    );
    let bad = key(11);
    let s = registered(funded(&[&bad]), &bad);
    let mut p = pool();
    let first: Vec<Vec<u8>> = (0..32)
        .map(|i| bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), i))
        .collect();
    assert_eq!(u64::try_from(first.len()).unwrap(), VERIFY_BURST);
    let r = add_from(&mut p, &s, NOW, &first, a);
    assert!(r.iter().all(|r| matches!(r, Err(Error::PqSignature(_)))));
    assert_eq!(p.pq_verify_left(a), 0);
    // the peer drops and comes back with a new key from another address of the same /24
    let again = Origin::subnet(ip("203.0.113.200"));
    let next = bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), 1_000);
    assert_eq!(
        add_from(&mut p, &s, NOW, std::slice::from_ref(&next), again),
        vec![Err(Error::PqVerifyBudget)],
        "no fresh burst"
    );
    assert_eq!(p.pq_stats().verifies, VERIFY_BURST);
    // another prefix is not affected
    let r = add_from(&mut p, &s, NOW, &[next], Origin::subnet(ip("198.51.100.1")));
    assert!(matches!(&r[0], Err(Error::PqSignature(_))), "{r:?}");
}

fn verified(tickets: Vec<PqTicket>) -> Vec<(PqTicket, Result<(), Error>)> {
    tickets
        .into_iter()
        .map(|t| {
            let r = t.verify();
            (t, r)
        })
        .collect()
}

/// The verify runs between two short holds of the pool lock: `pq_prepare` (cheap checks and the
/// budget, no verify), then `PqTicket::verify` with no pool borrowed at all, then `pq_record`.
/// Admission uses the verdict and does not verify again, and the origin is charged once.
#[test]
fn the_pq_verify_runs_outside_the_pool_and_is_not_repeated_by_admission() {
    let good = key(12);
    let bad = key(13);
    let s = registered(registered(funded(&[&good, &bad]), &good), &bad);
    let mut p = pool();
    let o = Origin::Peer(5);
    let ok = raw(&good, opt(0, MODE_HYBRID, 500_000));
    let ko = bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), 3);
    let txs: Vec<Arc<PoolTx>> = [&ok, &ko].iter().map(|r| decode(r).unwrap()).collect();
    let tickets = p.pq_prepare(&s, NOW, &txs, o);
    assert_eq!(tickets.len(), 2);
    assert_eq!(p.pq_stats().verifies, 0, "nothing verified under the lock");
    // `p` is not touched here: the signatures are checked from the tickets alone
    let done = verified(tickets);
    assert!(done[0].1.is_ok(), "{:?}", done[0].1);
    assert!(
        matches!(&done[1].1, Err(Error::PqSignature(_))),
        "{:?}",
        done[1].1
    );
    p.pq_record(NOW, o, done);
    assert_eq!(p.pq_stats().verifies, 2);
    assert_eq!(p.pq_stats().failed, 1);
    assert_eq!(p.pq_verify_left(o), VERIFY_BURST - 1);
    let r = add_from(&mut p, &s, NOW, &[ok, ko], o);
    assert_eq!(r[0], Ok(()));
    assert!(matches!(&r[1], Err(Error::PqSignature(_))), "{r:?}");
    assert_eq!(p.pq_stats().verifies, 2, "admission did not verify again");
    assert_eq!(p.pq_verify_left(o), VERIFY_BURST - 1, "charged once");
}

/// A verdict is only as good as the registry it was made against: when the account's registered key
/// changed before admission, the verdict is dropped and the signatures are checked again, in place.
#[test]
fn a_verdict_is_dropped_when_the_registry_changed_before_admission() {
    let k = key(14);
    let other = key(15);
    let s1 = registered(funded(&[&k]), &k);
    let mut s2 = funded(&[&k]);
    s2.accounts
        .insert(PQ_REGISTRY_ADDRESS, account(1, U256::ZERO, &[]));
    for (slot, v) in registry_writes(k.from, ML_DSA_65, &other.pk) {
        s2 = s2.with_slot(PQ_REGISTRY_ADDRESS, slot, v);
    }
    let tx = raw(&k, opt(0, MODE_HYBRID, 500_000));
    let t = decode(&tx).unwrap();
    let mut p = pool();
    let o = Origin::Peer(6);
    let tickets = p.pq_prepare(&s1, NOW, std::slice::from_ref(&t), o);
    assert_eq!(tickets.len(), 1);
    let done = verified(tickets);
    assert!(done[0].1.is_ok(), "{:?}", done[0].1);
    p.pq_record(NOW, o, done);
    let r = add_from(&mut p, &s2, NOW, &[tx], o);
    assert!(
        matches!(&r[0], Err(Error::PqSignature(_))),
        "the new registry wins: {r:?}"
    );
    assert_eq!(p.pq_stats().verifies, 2, "verified again against it");
}

/// `pq_prepare` hands out no ticket for a transaction a cheap rule refuses (F13), and no more
/// tickets than the origin has tokens, so a flood cannot be verified outside the lock for free.
#[test]
fn prepare_takes_no_ticket_for_a_cheap_failure_or_past_the_budget() {
    let bad = key(16);
    let poor = key(17);
    let s = registered(registered(funded(&[&bad]), &bad), &poor);
    let mut p = pool();
    let unfunded = decode(&raw(&poor, opt(0, MODE_HYBRID, 500_000))).unwrap();
    assert!(p
        .pq_prepare(&s, NOW, &[unfunded], Origin::Peer(7))
        .is_empty());
    let flood: Vec<Arc<PoolTx>> = (0..40)
        .map(|i| decode(&bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), i)).unwrap())
        .collect();
    let tickets = p.pq_prepare(&s, NOW, &flood, Origin::Peer(8));
    assert_eq!(u64::try_from(tickets.len()).unwrap(), VERIFY_BURST);
    assert_eq!(
        p.pq_prepare(&s, NOW, &flood, Origin::Internal).len(),
        flood.len(),
        "the node's own transactions have no budget"
    );
    assert_eq!(p.pq_stats().verifies, 0);
}

/// `pq_prepare` spends the budget of the origin it is given, not the shared RPC bucket: a client that
/// drains the `Local` bucket with bad signatures leaves a fresh peer its tickets, a peer's failures
/// are never charged to `Local`, and a drained peer does not take `Local`'s tickets either.
#[test]
fn prepare_uses_the_budget_of_its_own_origin_not_the_rpc_bucket() {
    let bad = key(30);
    let s = registered(funded(&[&bad]), &bad);
    let mut p = pool();
    let flood: Vec<Vec<u8>> = (0..40)
        .map(|i| bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), i))
        .collect();
    let _ = add_from(&mut p, &s, NOW, &flood, Origin::Local);
    assert_eq!(p.pq_verify_left(Origin::Local), 0, "40 bad RPC submissions");
    let tx = |salt| decode(&bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), salt)).unwrap();
    // a fresh peer still gets its ticket, from its own bucket
    let peer = Origin::Peer(77);
    let tickets = p.pq_prepare(&s, NOW, &[tx(900)], peer);
    assert_eq!(tickets.len(), 1, "a fresh peer is not held back by Local");
    assert_eq!(p.pq_verify_left(peer), VERIFY_BURST - 1);
    assert_eq!(
        p.pq_verify_left(Origin::Local),
        0,
        "and does not touch Local"
    );
    // the peer's bad signature costs the peer, never Local
    p.pq_record(NOW, peer, verified(tickets));
    assert_eq!(p.pq_verify_left(peer), VERIFY_BURST - 1);
    assert_eq!(p.pq_verify_left(Origin::Local), 0);
    // the other way round: a drained network prefix leaves Local its tickets
    let subnet = Origin::subnet("203.0.113.9".parse().unwrap());
    let more: Vec<Vec<u8>> = (0..40)
        .map(|i| bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), 2_000 + i))
        .collect();
    let mut fresh = pool();
    let _ = add_from(&mut fresh, &s, NOW, &more, subnet);
    assert_eq!(fresh.pq_verify_left(subnet), 0);
    assert_eq!(
        fresh.pq_prepare(&s, NOW, &[tx(901)], Origin::Local).len(),
        1
    );
    assert_eq!(fresh.pq_verify_left(Origin::Local), VERIFY_BURST - 1);
    // the pool's own origin is back to what it was after a prepare
    assert_eq!(
        add_from(
            &mut p,
            &s,
            NOW,
            &[bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), 3_000)],
            Origin::Local
        ),
        vec![Err(Error::PqVerifyBudget)],
        "Local is still drained after prepares for other origins"
    );
}

/// The token of a ticket is taken at prepare, under the lock: with one token left, any number of
/// prepares before a record hand out one ticket in all, whether they come one by one or in a batch.
/// A failed verify keeps the token spent; a verify that passes gives it back.
#[test]
fn prepares_before_any_record_cannot_hand_out_more_tickets_than_tokens() {
    let bad = key(31);
    let good = key(32);
    let s = registered(registered(funded(&[&bad, &good]), &bad), &good);
    let mut p = pool();
    let o = Origin::Peer(78);
    let first: Vec<Vec<u8>> = (0..31)
        .map(|i| bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), i))
        .collect();
    let _ = add_from(&mut p, &s, NOW, &first, o);
    assert_eq!(p.pq_verify_left(o), 1, "one token left");
    // five callers prepare before any of them records
    let mut held = Vec::new();
    for i in 0..5 {
        let tx = decode(&bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), 2_000 + i)).unwrap();
        held.extend(p.pq_prepare(&s, NOW, &[tx], o));
    }
    assert_eq!(held.len(), 1, "exactly one ticket for one token");
    assert_eq!(p.pq_verify_left(o), 0, "the token is taken at prepare");
    // a batch gets none either
    let batch: Vec<Arc<PoolTx>> = (0..5)
        .map(|i| decode(&bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), 3_000 + i)).unwrap())
        .collect();
    assert!(p.pq_prepare(&s, NOW, &batch, o).is_empty());
    // the one ticket fails: the token stays spent
    let done = verified(held);
    assert!(matches!(&done[0].1, Err(Error::PqSignature(_))));
    p.pq_record(NOW, o, done);
    assert_eq!(p.pq_verify_left(o), 0);
    assert!(p.pq_prepare(&s, NOW, &batch, o).is_empty());
    // with one token, a valid transaction gets the ticket and gives the token back when it verifies
    let o2 = Origin::Peer(79);
    let _ = add_from(&mut p, &s, NOW, &first, o2);
    assert_eq!(p.pq_verify_left(o2), 1);
    let ok = decode(&raw(&good, opt(0, MODE_HYBRID, 500_000))).unwrap();
    let t = p.pq_prepare(&s, NOW, std::slice::from_ref(&ok), o2);
    assert_eq!(t.len(), 1);
    assert!(
        p.pq_prepare(&s, NOW, &batch, o2).is_empty(),
        "none while it is out"
    );
    let done = verified(t);
    assert!(done[0].1.is_ok(), "{:?}", done[0].1);
    p.pq_record(NOW, o2, done);
    assert_eq!(p.pq_verify_left(o2), 1, "a valid signature costs nothing");
    // Internal has no budget to take
    assert_eq!(
        p.pq_prepare(&s, NOW, &batch, Origin::Internal).len(),
        batch.len()
    );
}

/// A signed EIP-155 legacy transfer from `k`.
fn legacy(k: &Key, nonce: u64) -> Vec<u8> {
    legacy_to(k, nonce, TO, vec![], 21_000)
}

/// A signed EIP-155 legacy transaction from `k`.
fn legacy_to(k: &Key, nonce: u64, to: Address, data: Vec<u8>, gas: u64) -> Vec<u8> {
    #[derive(alloy_rlp::RlpEncodable)]
    struct L {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let chain = 551u64;
    let mut l = L {
        nonce,
        gas_price: FEE,
        gas,
        to,
        value: if data.is_empty() {
            U256::from(1)
        } else {
            U256::ZERO
        },
        data: data.into(),
        v: U256::from(chain),
        r: U256::ZERO,
        s: U256::ZERO,
    };
    let (sig, id) =
        k.ec.sign_prehash_recoverable(keccak256(alloy_rlp::encode(&l)).as_slice())
            .unwrap();
    let rs = sig.to_bytes();
    l.v = U256::from(chain * 2 + 35 + u64::from(id.to_byte()));
    l.r = U256::from_be_slice(&rs[..32]);
    l.s = U256::from_be_slice(&rs[32..]);
    alloy_rlp::encode(&l)
}

/// Gossip: a mode 1 `0x50` (about 3.5 KB) fits under the whole-push limit; a mode 0 (about
/// 5.5 KB) is announced with its type 0x50 and its size. Neither takes more than one slot.
#[test]
fn a_0x50_is_pushed_or_announced_by_size_with_its_type() {
    let k = key(9);
    let m1 = decode(&raw(&k, opt(0, MODE_HYBRID, 500_000))).unwrap();
    let m0 = decode(&raw(&k, opt(1, MODE_REGISTER, 2_000_000))).unwrap();
    assert!(
        (3_400..=MAX_TX_BROADCAST_SIZE).contains(&m1.size),
        "{}",
        m1.size
    );
    assert!(m0.size > MAX_TX_BROADCAST_SIZE, "{}", m0.size);
    assert_eq!((m1.slots(), m0.slots()), (1, 1));
    let mut peers: Vec<PeerState> = (1..=4).map(|i| PeerState::new(i, Wire::Announce)).collect();
    let fx = broadcast(&mut peers, &[m1.clone(), m0.clone()], &[0; 16], 0);
    let pushed: Vec<_> = fx
        .iter()
        .filter_map(|e| match e {
            Effect::Transactions { hashes, .. } => Some(hashes.clone()),
            Effect::Announce { .. } => None,
        })
        .flatten()
        .collect();
    assert!(
        pushed.contains(&m1.hash) && !pushed.contains(&m0.hash),
        "{fx:?}"
    );
    for e in &fx {
        if let Effect::Announce {
            hashes,
            kinds,
            sizes,
            ..
        } = e
        {
            for (i, h) in hashes.iter().enumerate() {
                let t = if *h == m0.hash { &m0 } else { &m1 };
                assert_eq!(kinds[i], PQ_TX_TYPE);
                assert_eq!(u64::from(sizes[i]), t.size);
            }
        }
    }
    assert!(fx
        .iter()
        .any(|e| matches!(e, Effect::Announce { hashes, .. } if hashes.contains(&m0.hash))));
}

/// `pqFixedVerifyBlock` of [`fixed_spec`].
const F: u64 = P + 3;

fn fixed_spec() -> ChainSpec {
    let mut s = spec();
    s.pq_fixed_verify_block = ForkBlock::At(F);
    s
}

/// A signed mode 0 registration of the scheme `alg` (key `pk`) by `k` with gas limit `gas`.
fn registration(
    k: &Key,
    (alg, pk): (u16, &[u8]),
    gas: u64,
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let mut t = unsigned(k, opt(0, MODE_REGISTER, gas));
    t.pq_alg = alg;
    t.pq_public_key = pk.to_vec().into();
    let (sig, id) =
        k.ec.sign_prehash_recoverable(keccak256(t.hybrid_preimage()).as_slice())
            .unwrap();
    let mut auth = sig.to_bytes().to_vec();
    auth.push(id.to_byte());
    auth.extend_from_slice(&sign(&t.pq_message(k.from)));
    t.auth = auth.into();
    t.encode()
}

/// The pool asks for the gas the block charges: the old verify base gas before the row
/// `pqFixedVerifyBlock` and the new one from it, judged at the next block (head + 1). Without the row
/// it asks for the old figure at every height.
fn the_pool_prices_the_verify_at_the_fixed_verify_block(
    key: (u16, &[u8]),
    (sig_len, old, new): (usize, u64, u64),
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) {
    let k = key_for_fixed();
    let raw0 = registration(&k, key, 6_000_000, sign);
    let t = PqTx::decode(&raw0).unwrap();
    let words = u64::try_from(registry_writes(k.from, key.0, key.1).len()).unwrap();
    let gas = |base: u64| {
        let verify = base + 6 * u64::try_from(t.pq_message(k.from).len().div_ceil(32)).unwrap();
        21_000 + 68 * u64::try_from(65 + sig_len + key.1.len()).unwrap() + verify + 22_100 * words
    };
    let (g_old, g_new) = (gas(old), gas(new));
    let s = funded(&[&k]);
    let ask = |sp: &ChainSpec, head: u64, limit: u64| {
        let mut p = pool_on(sp.clone(), head, Authority::Syncing);
        let raw = registration(&k, key, limit, sign);
        add(&mut p, &s, &[raw]).remove(0)
    };
    // the next block is P (at the row pqTxBlock) up to F - 1: the old price
    for head in [P - 1, F - 3, F - 2] {
        assert_eq!(ask(&fixed_spec(), head, g_old), Ok(()), "head {head}");
        assert_eq!(
            need_of(&ask(&fixed_spec(), head, g_old - 1)),
            g_old,
            "head {head}"
        );
    }
    // the next block is F or later: the new price
    for head in [F - 1, F, F + 400] {
        assert_eq!(
            need_of(&ask(&fixed_spec(), head, g_old)),
            g_new,
            "head {head}"
        );
        assert_eq!(
            need_of(&ask(&fixed_spec(), head, g_new - 1)),
            g_new,
            "head {head}"
        );
        assert_eq!(ask(&fixed_spec(), head, g_new), Ok(()), "head {head}");
    }
    // no row: the old price at every height
    for head in [P - 1, F - 2, F - 1, F, F + 400] {
        assert_eq!(ask(&spec(), head, g_old), Ok(()), "no row, head {head}");
        assert_eq!(
            need_of(&ask(&spec(), head, g_old - 1)),
            g_old,
            "no row, head {head}"
        );
    }
}

fn key_for_fixed() -> Key {
    key(3)
}

#[test]
fn the_pool_prices_ml_dsa_87_and_44_at_the_fixed_verify_block() {
    let (pk, sk) = fips204::ml_dsa_87::KG::keygen_from_seed(&[7; 32]);
    let pk = pk.into_bytes().to_vec();
    the_pool_prices_the_verify_at_the_fixed_verify_block(
        (0x0003, &pk),
        (4_627, 24_000, 30_000),
        &|m| sk.try_sign_with_seed(&[9; 32], m, &[]).unwrap().to_vec(),
    );
    let (pk, sk) = fips204::ml_dsa_44::KG::keygen_from_seed(&[8; 32]);
    let pk = pk.into_bytes().to_vec();
    the_pool_prices_the_verify_at_the_fixed_verify_block(
        (0x0008, &pk),
        (2_420, 12_000, 13_000),
        &|m| sk.try_sign_with_seed(&[9; 32], m, &[]).unwrap().to_vec(),
    );
}

/// ML-DSA-65 is not moved by the row: the pool asks for the same gas at the next blocks [`F`] - 1, [`F`]
/// and [`F`] + 1.
#[test]
fn the_pool_prices_ml_dsa_65_the_same_across_the_fixed_verify_block() {
    let k = key(2);
    let s = funded(&[&k]);
    for head in [F - 2, F - 1, F] {
        let mut p = pool_on(fixed_spec(), head, Authority::Syncing);
        let short = add(&mut p, &s, &[raw(&k, opt(0, MODE_REGISTER, MODE0_GAS - 1))]);
        assert_eq!(need_of(&short[0]), MODE0_GAS, "head {head}");
        assert_eq!(
            add(&mut p, &s, &[raw(&k, opt(0, MODE_REGISTER, MODE0_GAS))]),
            vec![Ok(())]
        );
    }
}

const SLH_SHA2_128S: u16 = 0x0004;

fn v6(prefix: u16) -> std::net::IpAddr {
    std::net::IpAddr::V6(std::net::Ipv6Addr::new(
        0x2001, 0x0db8, prefix, 0, 0, 0, 0, 1,
    ))
}

/// A mode-1 SLH-DSA-SHA2-128s transaction with one signature byte flipped.
fn slh_bad(signed: &[u8], salt: usize) -> Vec<u8> {
    let mut t = xone_primitives::pq_tx::PqTx::decode(signed).unwrap();
    let mut a = t.auth.to_vec();
    let i = 65 + (salt % a.len().saturating_sub(66));
    a[i] ^= 0x01;
    t.auth = a.into();
    t.encode()
}

fn slh_signed(k: &Key) -> (Vec<u8>, Vec<u8>) {
    let n = 16;
    let sk = slh_dsa::SigningKey::<slh_dsa::Sha2_128s>::slh_keygen_internal(
        &vec![21u8; n],
        &vec![2; n],
        &vec![3; n],
    );
    let vk: &slh_dsa::VerifyingKey<slh_dsa::Sha2_128s> = sk.as_ref();
    let pk = vk.to_vec();
    let mut t = unsigned(k, opt(0, MODE_HYBRID, 1_200_000));
    t.pq_alg = SLH_SHA2_128S;
    let (sig, id) =
        k.ec.sign_prehash_recoverable(keccak256(t.hybrid_preimage()).as_slice())
            .unwrap();
    let mut auth = sig.to_bytes().to_vec();
    auth.push(id.to_byte());
    auth.extend_from_slice(
        &sk.try_sign_with_context(&t.pq_message(k.from), &[], None)
            .unwrap()
            .to_vec(),
    );
    t.auth = auth.into();
    (pk, t.encode())
}

fn count_kind(r: &[Result<(), Error>], bad: bool) -> u64 {
    u64::try_from(
        r.iter()
            .filter(|e| {
                if bad {
                    matches!(e, Err(Error::PqSignature(_)) | Err(Error::PqTransition(_)))
                } else {
                    matches!(e, Err(Error::PqVerifyBudget))
                }
            })
            .count(),
    )
    .unwrap()
}

/// An SLH-DSA-SHA2-128s flood spends [`SLH_SHA2_128S_COST`] tokens a verify, so the same burst
/// runs fewer of them than ML-DSA-65 verifies.
#[test]
fn an_slh_dsa_flood_drains_the_bucket_faster_than_ml_dsa() {
    assert_eq!(verify_cost(ML_DSA_65), 1);
    assert_eq!(verify_cost(SLH_SHA2_128S), SLH_SHA2_128S_COST);
    let ml = key(40);
    let slh = key(41);
    let (pk, signed) = slh_signed(&slh);
    let mut sm = registered(funded(&[&ml]), &ml);
    for (slot, v) in registry_writes(slh.from, SLH_SHA2_128S, &pk) {
        sm = sm.with_slot(PQ_REGISTRY_ADDRESS, slot, v);
    }
    sm.accounts.insert(
        slh.from,
        account(0, U256::from(10u64).pow(U256::from(24)), &[]),
    );
    let ml_flood: Vec<Vec<u8>> = (0..40)
        .map(|i| bad_pq(&ml, opt(0, MODE_HYBRID, 500_000), i))
        .collect();
    let mut p = pool();
    let r = add_from(&mut p, &sm, NOW, &ml_flood, Origin::Peer(1));
    let ml_ran = count_kind(&r, true);
    assert_eq!(ml_ran, VERIFY_BURST);
    assert_eq!(p.pq_stats().verifies, VERIFY_BURST);

    let slh_flood: Vec<Vec<u8>> = (0..40).map(|i| slh_bad(&signed, i)).collect();
    let mut q = pool();
    let r = add_from(&mut q, &sm, NOW, &slh_flood, Origin::Peer(2));
    let slh_ran = count_kind(&r, true);
    assert_eq!(slh_ran, VERIFY_BURST / SLH_SHA2_128S_COST);
    assert!(
        slh_ran < ml_ran,
        "fewer SLH-DSA verifies than ML-DSA verifies"
    );
    assert_eq!(q.pq_stats().verifies, slh_ran);
    assert_eq!(
        count_kind(&r, false),
        u64::try_from(slh_flood.len()).unwrap() - slh_ran
    );
    assert_eq!(
        q.pq_verify_left(Origin::Peer(2)),
        VERIFY_BURST % SLH_SHA2_128S_COST
    );
}

/// A valid transaction the full pool refuses is charged on every resend, and once the bucket is
/// empty the pool stops verifying it.
#[test]
fn a_valid_tx_refused_by_a_full_pool_is_charged_until_the_bucket_is_empty() {
    let hi = key(42);
    let mid = key(43);
    let lo = key(44);
    let s = registered(
        registered(registered(funded(&[&hi, &mid, &lo]), &hi), &mid),
        &lo,
    );
    let cfg = Config {
        global_slots: 1,
        global_queue: 1,
        ..Config::default()
    };
    let mut p = Pool::new(spec(), &cfg, Authority::Syncing, P - 1, GAS_LIMIT).unwrap();
    let pricey = |k: &Key| {
        raw(
            k,
            Opt {
                fee: FEE * 10,
                ..opt(0, MODE_HYBRID, 500_000)
            },
        )
    };
    let o = Origin::Peer(3);
    assert_eq!(
        add_from(&mut p, &s, NOW, &[pricey(&hi), pricey(&mid)], o),
        vec![Ok(()), Ok(())]
    );
    assert_eq!(p.stats().0 + p.stats().1, 2, "both slots are taken");
    let victim = raw(&lo, opt(0, MODE_HYBRID, 500_000));
    let before = p.pq_stats().verifies;
    let mut charged = 0u64;
    loop {
        let r = add_from(&mut p, &s, NOW, std::slice::from_ref(&victim), o);
        match &r[0] {
            Err(Error::Underpriced | Error::PoolOverflow) => {
                charged += 1;
                assert_eq!(
                    p.pq_stats().verifies,
                    before + charged,
                    "each refusal verified"
                );
                assert_eq!(p.pq_verify_left(o), VERIFY_BURST - charged);
            }
            Err(Error::PqVerifyBudget) => break,
            other => panic!("unexpected refusal: {other:?}"),
        }
        assert!(
            charged <= VERIFY_BURST,
            "the bucket did not stop the verifies"
        );
    }
    assert_eq!(charged, VERIFY_BURST, "a full bucket of refusals");
    assert_eq!(p.pq_verify_left(o), 0);
    let stopped = p.pq_stats().verifies;
    assert_eq!(
        add_from(&mut p, &s, NOW, std::slice::from_ref(&victim), o),
        vec![Err(Error::PqVerifyBudget)]
    );
    assert_eq!(
        p.pq_stats().verifies,
        stopped,
        "an empty bucket does not verify"
    );
}

/// Forward-only `check_raw`: the verify runs on the ticket, outside the calls that hold the pool,
/// and repeating the same valid transaction spends the budget.
#[test]
fn repeated_checks_of_one_valid_tx_are_throttled_outside_the_pool_lock() {
    let k = key(45);
    let s = registered(funded(&[&k]), &k);
    let mut p = pool();
    let tx = raw(&k, opt(0, MODE_HYBRID, 500_000));
    let decoded = decode(&tx).unwrap();
    let o = Origin::Local;
    let mut ran = 0u64;
    loop {
        let before = p.pq_stats().verifies;
        let tickets = p.pq_prepare(&s, NOW, std::slice::from_ref(&decoded), o);
        assert_eq!(
            p.pq_stats().verifies,
            before,
            "prepare holds the pool and does not verify"
        );
        if tickets.is_empty() {
            let r = p.check_decoded(&s, &decoded);
            assert!(matches!(r, Err(Error::PqVerifyBudget)), "{r:?}");
            assert_eq!(
                p.pq_stats().verifies,
                before,
                "no verify once the bucket is empty"
            );
            break;
        }
        let n = u64::try_from(tickets.len()).unwrap();
        let done = verified(tickets);
        assert!(done.iter().all(|(_, r)| r.is_ok()));
        p.pq_record_keep(NOW, o, done);
        assert_eq!(
            p.pq_stats().verifies,
            before + n,
            "the verify is counted outside"
        );
        let mid = p.pq_stats().verifies;
        let r = p.check_decoded(&s, &decoded);
        assert_eq!(r, Ok(()), "{r:?}");
        assert_eq!(
            p.pq_stats().verifies,
            mid,
            "check_decoded holds the pool and does not verify again"
        );
        ran += n;
        assert!(ran <= VERIFY_BURST);
    }
    assert_eq!(ran, VERIFY_BURST);
    assert_eq!(p.pq_verify_left(o), 0);
    assert_eq!(p.pq_global_left(), VERIFY_GLOBAL_BURST - VERIFY_BURST);
}

/// A transaction that verified and was admitted is not verified again after it leaves the pool.
/// The cache does not grow without a bound; the bound itself is filled in the bucket unit test.
#[test]
fn a_verified_tx_is_not_verified_again_and_the_cache_stays_bounded() {
    let k = key(46);
    let s = registered(funded(&[&k]), &k);
    let mut p = pool();
    let tx = raw(&k, opt(0, MODE_HYBRID, 500_000));
    let h = decode(&tx).unwrap().hash;
    assert_eq!(add(&mut p, &s, std::slice::from_ref(&tx)), vec![Ok(())]);
    assert_eq!(p.pq_stats().verifies, 1);
    assert_eq!(p.pq_verified_cached(), 1);
    assert!(p.drop_tx(&s, h));
    assert_eq!(add(&mut p, &s, std::slice::from_ref(&tx)), vec![Ok(())]);
    assert_eq!(p.pq_stats().verifies, 1, "resubmit does not verify again");
    assert!(p.pq_verified_cached() <= VERIFY_CACHE);
    // a different signature is not the cached one
    let other = bad_pq(&k, opt(1, MODE_HYBRID, 500_000), 4);
    let r = add(&mut p, &s, &[other]);
    assert!(matches!(&r[0], Err(Error::PqSignature(_))), "{r:?}");
    assert_eq!(p.pq_stats().verifies, 2);
    assert!(p.pq_verified_cached() <= VERIFY_CACHE);
}

/// Bad submissions from many IPv6 prefixes are bounded by the global cap, which refills, and a
/// valid verify returns both the origin token and the global token without passing either burst.
#[test]
fn many_prefixes_share_one_global_cap_that_refills_and_refunds() {
    let bad = key(47);
    let good = key(48);
    let s = registered(registered(funded(&[&bad, &good]), &bad), &good);
    let mut p = pool();
    let mut at = Vec::new();
    for i in 0..8u16 {
        let flood: Vec<Vec<u8>> = (0..40)
            .map(|n| bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), usize::from(i) * 50 + n))
            .collect();
        let _ = add_from(&mut p, &s, NOW, &flood, Origin::subnet(v6(i)));
        at.push(p.pq_stats().verifies);
    }
    assert_eq!(p.pq_stats().verifies, VERIFY_GLOBAL_BURST);
    assert_eq!(at[3], at[7], "more prefixes do not add verifies");
    assert!(8u64 * VERIFY_BURST > p.pq_stats().verifies);
    assert_eq!(p.pq_global_left(), 0);
    let later: Vec<Vec<u8>> = (0..40)
        .map(|n| bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), 5_000 + n))
        .collect();
    let r = add_from(&mut p, &s, NOW + 1, &later, Origin::subnet(v6(20)));
    assert_eq!(count_kind(&r, true), VERIFY_GLOBAL_REFILL_PER_SEC);
    assert_eq!(
        p.pq_stats().verifies,
        VERIFY_GLOBAL_BURST + VERIFY_GLOBAL_REFILL_PER_SEC
    );

    let mut q = pool();
    let o = Origin::Peer(9);
    let raw_ok = raw(&good, opt(0, MODE_HYBRID, 500_000));
    let ok = decode(&raw_ok).unwrap();
    let tickets = q.pq_prepare(&s, NOW, std::slice::from_ref(&ok), o);
    assert_eq!(tickets.len(), 1);
    assert_eq!(q.pq_verify_left(o), VERIFY_BURST - 1);
    assert_eq!(q.pq_global_left(), VERIFY_GLOBAL_BURST - 1);
    q.pq_record(NOW, o, verified(tickets));
    assert_eq!(
        q.pq_verify_left(o),
        VERIFY_BURST,
        "a valid verify refunds the origin"
    );
    assert_eq!(
        q.pq_global_left(),
        VERIFY_GLOBAL_BURST,
        "and the global bucket, not past the burst"
    );
    assert_eq!(
        add_from(&mut q, &s, NOW, std::slice::from_ref(&raw_ok), o),
        vec![Ok(())]
    );
    assert_eq!(q.pq_stats().verifies, 1, "admission uses the verdict");
    assert_eq!(q.pq_verify_left(o), VERIFY_BURST);
    assert_eq!(q.pq_global_left(), VERIFY_GLOBAL_BURST);
}

/// Two peers with no address share [`Origin::Unknown`]. An addressed peer still gets a ticket
/// while that bucket is empty, until the global cap is spent.
#[test]
fn peers_without_an_address_share_one_bucket() {
    let bad = key(49);
    let s = registered(funded(&[&bad]), &bad);
    let mut p = pool();
    let flood: Vec<Vec<u8>> = (0..usize::try_from(VERIFY_BURST).unwrap())
        .map(|i| bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), i))
        .collect();
    let r = add_from(&mut p, &s, NOW, &flood, Origin::Unknown);
    assert!(r.iter().all(|e| matches!(e, Err(Error::PqSignature(_)))));
    assert_eq!(p.pq_verify_left(Origin::Unknown), 0);
    let again = bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), 900);
    assert_eq!(
        add_from(
            &mut p,
            &s,
            NOW,
            std::slice::from_ref(&again),
            Origin::Unknown
        ),
        vec![Err(Error::PqVerifyBudget)],
        "a second node key does not get a fresh burst"
    );
    assert_eq!(p.pq_stats().verifies, VERIFY_BURST);
    let honest = Origin::subnet(v6(30));
    let tx = decode(&bad_pq(&bad, opt(0, MODE_HYBRID, 500_000), 901)).unwrap();
    assert_eq!(
        p.pq_prepare(&s, NOW, std::slice::from_ref(&tx), honest)
            .len(),
        1,
        "an addressed peer still gets a ticket"
    );
    assert!(p.pq_global_left() < VERIFY_GLOBAL_BURST);
    // spend the global bucket with further prefixes; the addressed peer then gets nothing
    for i in 0..4u16 {
        let more: Vec<Vec<u8>> = (0..usize::try_from(VERIFY_BURST).unwrap())
            .map(|n| {
                bad_pq(
                    &bad,
                    opt(0, MODE_HYBRID, 500_000),
                    1_000 + usize::from(i) * 40 + n,
                )
            })
            .collect();
        let _ = add_from(&mut p, &s, NOW, &more, Origin::subnet(v6(40 + i)));
    }
    assert_eq!(p.pq_global_left(), 0);
    assert!(
        p.pq_prepare(&s, NOW, std::slice::from_ref(&tx), honest)
            .is_empty(),
        "the global cap stops a fresh prefix"
    );
    assert!(
        p.pq_verify_left(honest) > 0,
        "its own bucket was not the limit"
    );
}

/// under Amsterdam the EIP-7623 floor binds regular gas only, so a mode 0
/// registration with calldata needs `max(intrinsic + PQ regular + PQ state, floor + PQ regular)`,
/// as the block charges it. The pool asks for that, not the floor plus the PQ state gas.
#[test]
fn a_mode0_registration_with_calldata_needs_the_gas_an_amsterdam_block_charges() {
    let k = key(11);
    let mut sp = prague();
    sp.amsterdam = ForkBlock::At(0);
    let s = funded(&[&k]);
    let mk = |gas: u64| -> Vec<u8> {
        let mut t = unsigned(&k, opt(0, MODE_REGISTER, gas));
        t.data = Bytes::from(vec![0xffu8; 4096]);
        sign(&k, t).encode()
    };
    let want = MODE0_CALLDATA_GAS_AMSTERDAM;
    let mut p = pool_on(sp.clone(), P - 1, Authority::Syncing);
    let short = add(&mut p, &s, &[mk(want - 1)]);
    assert_eq!(need_of(&short[0]), want);
    let mut p = pool_on(sp, P - 1, Authority::Syncing);
    assert_eq!(add(&mut p, &s, &[mk(want)]), vec![Ok(())]);
}
