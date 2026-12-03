#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: the vectors are trusted inputs and a panic is the failure signal"
)]
//! Rules of the pool on hand-built transactions (no signatures: the sender is a field). The oracle scenarios
//! cover the same rules against geth; these name them one by one and fix the clock.
mod common;

use alloy_primitives::{address, Address, Bytes, B256, U256};
use common::{account, MapState};
use std::sync::Arc;
use xone_builder::txpool::validate;
use xone_builder::txpool::{
    propagate::{Intake, Q5_PEER_TXS, Q6_TXS},
    special::{Authority, SIGN_SELECTOR},
    Config, Error, Pool, PoolTx, Status,
};
use xone_chainspec::{ForkBlock, Network};
use xone_executor::tx::Tx;

const HEAD: u64 = 85_000_000; // Apothem: Prague, 625 gwei tier
const TIER: u128 = 625_000_000_000;
const SIGNERS: Address = address!("0000000000000000000000000000000000000089");
const NOW: u64 = 1_700_000_000;

fn who(i: u8) -> Address {
    Address::repeat_byte(i)
}

fn tx(from: Address, nonce: u64, to: Address, price: u128, data: Vec<u8>) -> Arc<PoolTx> {
    let mut h = [0u8; 32];
    h[..20].copy_from_slice(from.as_slice());
    h[20..28].copy_from_slice(&nonce.to_be_bytes());
    h[28..].copy_from_slice(&u32::try_from(price % 1_000_000_007).unwrap().to_be_bytes());
    Arc::new(PoolTx {
        hash: B256::from(h),
        size: 120 + u64::try_from(data.len()).unwrap(),
        tx: Tx {
            ty: 0,
            chain_id: Some(51),
            nonce,
            gas_price: U256::from(price),
            priority_fee: None,
            gas: 200_000,
            to: Some(to),
            value: U256::ZERO,
            data: Bytes::from(data),
            access_list: vec![],
            from,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        },
    })
}

fn sign_data(block: u64) -> Vec<u8> {
    let mut d = SIGN_SELECTOR.to_vec();
    d.extend_from_slice(&U256::from(block).to_be_bytes::<32>());
    d.extend_from_slice(&[7u8; 32]);
    d
}

fn rich(addrs: &[Address]) -> MapState {
    let mut s = MapState::default();
    for a in addrs {
        s.0.insert(*a, account(0, U256::from(10u64).pow(U256::from(24)), &[]));
    }
    s
}

fn pool(cfg: &Config, signers: &[Address]) -> Pool {
    Pool::new(
        Network::Apothem.spec(),
        cfg,
        Authority::candidates(signers.iter().copied()),
        HEAD,
        50_000_000,
    )
    .unwrap()
}

fn one(p: &mut Pool, s: &MapState, t: &Arc<PoolTx>) -> Result<(), Error> {
    p.add_batch(s, NOW, std::slice::from_ref(t)).remove(0)
}

#[test]
fn a_sign_tx_from_a_candidate_is_promoted_and_one_from_anyone_else_is_refused() {
    let (cand, other) = (who(1), who(2));
    let s = rich(&[cand, other]);
    let mut p = pool(&Config::default(), &[cand]);
    let ok = tx(cand, 0, SIGNERS, 0, sign_data(HEAD - 5));
    assert_eq!(one(&mut p, &s, &ok), Ok(()));
    assert_eq!(
        p.status(&ok.hash),
        Status::Pending,
        "promoted straight to pending"
    );
    let bad = tx(other, 0, SIGNERS, 0, sign_data(HEAD - 5));
    assert!(matches!(one(&mut p, &s, &bad), Err(Error::SpecialTxNotFromSigner(a)) if a == other));
    assert!(!p.has(&bad.hash));
    // While syncing nobody is a candidate.
    p.set_authority(Authority::Syncing);
    let again = tx(cand, 1, SIGNERS, 0, sign_data(HEAD - 4));
    assert_eq!(
        one(&mut p, &s, &again).unwrap_err().name(),
        "special transaction sender is not a signer"
    );
}

/// Hacken F-2026-20477: a signing transaction with a non-zero gas price from a seated signer. geth left its
/// cost out of the account total and panicked when the block that held it was imported. Here the transaction
/// is admitted, its block is imported (a reset at a head where the sender's nonce moved on), the pool drops
/// it without a panic and takes the sender's next one.
#[test]
fn audit_f20477_a_signing_tx_with_a_cost_leaves_the_pool_when_its_block_is_imported() {
    let cand = who(1);
    let s = rich(&[cand]);
    let mut p = pool(&Config::default(), &[cand]);
    let paid = tx(cand, 0, SIGNERS, 1, sign_data(HEAD - 5));
    assert_eq!(one(&mut p, &s, &paid), Ok(()));
    assert_eq!(p.status(&paid.hash), Status::Pending);
    let mut after = MapState::default();
    after
        .0
        .insert(cand, account(1, U256::from(10u64).pow(U256::from(24)), &[]));
    p.reset(&after, NOW, HEAD + 1, 50_000_000).unwrap();
    assert!(!p.has(&paid.hash), "the imported transaction is gone");
    assert_eq!(p.len(), (0, 0));
    let next = tx(cand, 1, SIGNERS, 1, sign_data(HEAD - 4));
    assert_eq!(one(&mut p, &after, &next), Ok(()));
    assert_eq!(p.status(&next.hash), Status::Pending);
    let mut later = MapState::default();
    later
        .0
        .insert(cand, account(2, U256::from(10u64).pow(U256::from(24)), &[]));
    p.reset(&later, NOW, HEAD + 2, 50_000_000).unwrap();
    assert_eq!(p.len(), (0, 0));
}

/// Hacken F-2026-19643: a listed sender, then a listed recipient, is refused once the head is at the
/// denylist block (the import side is `check_denylist` in `xone-executor`).
#[test]
fn audit_f19643_a_listed_sender_or_recipient_is_refused_from_the_denylist_block() {
    let listed = xone_chainspec::DENYLIST[1];
    let (user, other) = (who(1), who(2));
    let s = rich(&[user, listed]);
    let mut p = pool(&Config::default(), &[]);
    let to_listed = tx(user, 0, listed, TIER, vec![]);
    assert!(matches!(
        one(&mut p, &s, &to_listed),
        Err(Error::Denylisted { side: "recipient", address }) if address == listed
    ));
    let from_listed = tx(listed, 0, other, TIER, vec![]);
    assert!(matches!(
        one(&mut p, &s, &from_listed),
        Err(Error::Denylisted { side: "sender", address }) if address == listed
    ));
    // sender first when both sides are listed
    let both = tx(listed, 1, listed, TIER, vec![]);
    assert!(matches!(
        one(&mut p, &s, &both),
        Err(Error::Denylisted { side: "sender", .. })
    ));
    assert_eq!(p.len(), (0, 0));
    let fine = tx(user, 0, other, TIER, vec![]);
    assert_eq!(one(&mut p, &s, &fine), Ok(()));
    // one block below the denylist block the same transactions pass the rule
    let spec = Network::Apothem.spec();
    let fork = spec.denylist_block().unwrap();
    assert!(validate::denylist(&spec, fork - 1, &to_listed).is_ok());
    assert!(validate::denylist(&spec, fork - 1, &from_listed).is_ok());
    assert!(validate::denylist(&spec, fork, &to_listed).is_err());
}

#[test]
fn a_special_tx_skips_the_base_fee_floor_and_a_regular_one_below_it_is_refused() {
    let (cand, user) = (who(1), who(2));
    let s = rich(&[cand, user]);
    let mut p = pool(&Config::default(), &[cand]);
    let free = tx(cand, 0, SIGNERS, 0, sign_data(HEAD - 5));
    assert_eq!(
        one(&mut p, &s, &free),
        Ok(()),
        "price 0, below the 625 gwei floor"
    );
    let low = tx(user, 0, who(9), TIER - 1, vec![]);
    assert_eq!(
        one(&mut p, &s, &low).unwrap_err().name(),
        "transaction gas price under xdc tier minimum"
    );
    let at = tx(user, 0, who(9), TIER, vec![]);
    assert_eq!(one(&mut p, &s, &at), Ok(()));
    // The packer's tip filter does not cut a special transaction either (legacypool.go:543-547).
    let pending = p.pending(Some(1), TIER, None);
    assert_eq!(pending[&cand].len(), 1);
    assert!(
        !pending.contains_key(&user),
        "tip at the base fee is zero, below the minimum"
    );
}

#[test]
fn a_candidate_pool_with_penalised_members_authorises_all_of_them() {
    let (masternode, penalised, standby, stranger) = (who(1), who(2), who(3), who(4));
    let s = rich(&[masternode, penalised, standby, stranger]);
    let mut p = pool(&Config::default(), &[masternode, penalised, standby]);
    for (i, a) in [masternode, penalised, standby, stranger]
        .into_iter()
        .enumerate()
    {
        let r = one(
            &mut p,
            &s,
            &tx(
                a,
                0,
                SIGNERS,
                0,
                sign_data(HEAD - 5 - u64::try_from(i).unwrap()),
            ),
        );
        assert_eq!(r.is_ok(), a != stranger, "{a}");
    }
}

#[test]
fn known_calldata_is_exactly_the_sign_shape_and_a_gapped_sign_tx_queues() {
    let cand = who(1);
    let s = rich(&[cand]);
    let mut p = pool(&Config::default(), &[cand]);
    // A gapped nonce is queued, not promoted, even for a candidate with the right calldata.
    let gapped = tx(cand, 3, SIGNERS, 0, sign_data(HEAD - 5));
    assert_eq!(one(&mut p, &s, &gapped), Ok(()));
    assert_eq!(p.status(&gapped.hash), Status::Queued);
    // 69 bytes is not the sign shape (the oracle scenario `special-bad-length-full-pool` shows a full pool
    // refusing it).
    let mut long = sign_data(HEAD - 5);
    long.push(0);
    let t = tx(cand, 0, SIGNERS, 0, long);
    assert!(!xone_builder::txpool::special::known_calldata(&t));
    assert!(xone_builder::txpool::special::known_calldata(&tx(
        cand,
        0,
        SIGNERS,
        0,
        sign_data(1)
    )));
}

#[test]
fn balance_above_2_to_256_is_judged_by_its_true_value() {
    let a = who(1);
    let mut s = MapState::default();
    // 2^256 + 5: wide. Block execution charges the true value, so the pool must
    // not judge it by the low 256 bits, where BALANCE sees 5.
    let wide = xone_primitives::WideBalance::from_be_bytes(&{
        let mut b = vec![1u8];
        b.extend_from_slice(&[0u8; 31]);
        b.push(5);
        b
    });
    assert!(wide.is_wide());
    s.0.insert(
        a,
        xone_state::Account {
            balance: wide,
            ..Default::default()
        },
    );
    let mut p = pool(&Config::default(), &[]);
    // cost 200,000 * 625 gwei is far above 5, the low part
    one(&mut p, &s, &tx(a, 0, who(9), TIER, vec![])).unwrap();
    one(&mut p, &s, &tx(a, 2, who(9), TIER, vec![])).unwrap();
    assert_eq!(p.stats(), (1, 1));
    // the next head keeps the pending and the queued transaction
    p.reset(&s, NOW, HEAD + 1, 50_000_000).unwrap();
    assert_eq!(p.stats(), (1, 1));
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(1_000))]

    /// Property P2 of the wide-balance audit: a balance of `high * 2^256 + low` with `low` below the cost (0 included) pays
    /// for the transaction at admission, promotion and reset; no path judges the low 256 bits.
    #[test]
    fn a_wide_balance_with_a_poor_low_word_is_judged_by_its_true_value(
        high in proptest::strategy::Strategy::prop_filter(
            proptest::collection::vec(proptest::prelude::any::<u8>(), 1..=8),
            "high word not 0",
            |h| h.iter().any(|b| *b != 0),
        ),
        low in 0u64..100_000_000_000_000_000,
    ) {
        let a = who(1);
        let mut s = MapState::default();
        let mut b = high;
        b.extend_from_slice(&U256::from(low).to_be_bytes::<32>());
        let wide = xone_primitives::WideBalance::from_be_bytes(&b);
        proptest::prop_assert!(wide.is_wide());
        s.0.insert(a, xone_state::Account { balance: wide, ..Default::default() });
        let mut p = pool(&Config::default(), &[]);
        // cost 200,000 * 625 gwei = 1.25e17 is above every low word generated
        proptest::prop_assert!(one(&mut p, &s, &tx(a, 0, who(9), TIER, vec![])).is_ok());
        proptest::prop_assert!(one(&mut p, &s, &tx(a, 2, who(9), TIER, vec![])).is_ok());
        proptest::prop_assert_eq!(p.stats(), (1, 1));
        p.reset(&s, NOW, HEAD + 1, 50_000_000).unwrap();
        proptest::prop_assert_eq!(p.stats(), (1, 1));
    }
}

#[test]
fn queued_accounts_expire_after_the_lifetime_on_a_fixed_clock_and_pending_ones_never_do() {
    let (a, b) = (who(1), who(2));
    let s = rich(&[a, b]);
    let cfg = Config::default();
    assert_eq!(
        cfg.lifetime_secs,
        3 * 60 * 60,
        "geth DefaultConfig.Lifetime"
    );
    let mut p = pool(&cfg, &[]);
    let gapped = tx(a, 5, who(9), TIER, vec![]);
    let live = tx(b, 0, who(9), TIER + 1, vec![]);
    one(&mut p, &s, &gapped).unwrap();
    one(&mut p, &s, &live).unwrap();
    assert_eq!(p.stats(), (1, 1));
    assert_eq!(
        p.evict_expired(&s, NOW + cfg.lifetime_secs),
        0,
        "idle for exactly the lifetime is not past it"
    );
    assert_eq!(p.evict_expired(&s, NOW + cfg.lifetime_secs + 1), 1);
    assert_eq!(p.stats(), (1, 0));
    assert_eq!(
        p.evict_expired(&s, NOW + 1000 * cfg.lifetime_secs),
        0,
        "an executable transaction does not age out"
    );
    assert!(p.has(&live.hash));
}

#[test]
fn a_replacement_needs_the_price_bump_and_the_account_bounds_hold() {
    let a = who(1);
    let s = rich(&[a, who(2), who(3), who(4)]);
    let cfg = Config {
        account_queue: 2,
        global_queue: 3,
        ..Config::default()
    };
    let mut p = pool(&cfg, &[]);
    let t0 = tx(a, 0, who(9), TIER + 1000, vec![]);
    assert_eq!(one(&mut p, &s, &t0), Ok(()));
    let t1 = tx(a, 0, who(9), TIER + 1000 + (TIER + 1000) / 10 - 1, vec![]);
    assert_eq!(one(&mut p, &s, &t1), Err(Error::ReplaceUnderpriced));
    let t2 = tx(a, 0, who(9), TIER + 1000 + (TIER + 1000) / 10, vec![]);
    assert_eq!(one(&mut p, &s, &t2), Ok(()));
    // per-account queue: nonces 5..9 gapped, only two stay
    for n in 5..10 {
        let _ = one(
            &mut p,
            &s,
            &tx(who(2), n, who(9), TIER + 10 + n as u128, vec![]),
        );
    }
    assert_eq!(p.content().1[&who(2)].len(), 2, "AccountQueue");
    // global queue: three queued in all
    for n in 5..8 {
        let _ = one(
            &mut p,
            &s,
            &tx(who(3), n, who(9), TIER + 100 + n as u128, vec![]),
        );
        let _ = one(
            &mut p,
            &s,
            &tx(who(4), n, who(9), TIER + 200 + n as u128, vec![]),
        );
    }
    assert!(p.stats().1 <= 3, "GlobalQueue: {}", p.stats().1);
}

#[test]
fn a_nonce_gap_stays_queued_until_the_gap_is_filled() {
    let a = who(1);
    let s = rich(&[a]);
    let mut p = pool(&Config::default(), &[]);
    let late = tx(a, 2, who(9), TIER + 1, vec![]);
    one(&mut p, &s, &late).unwrap();
    assert_eq!(p.status(&late.hash), Status::Queued);
    one(&mut p, &s, &tx(a, 0, who(9), TIER + 2, vec![])).unwrap();
    assert_eq!(
        p.status(&late.hash),
        Status::Queued,
        "nonce 1 is still missing"
    );
    one(&mut p, &s, &tx(a, 1, who(9), TIER + 3, vec![])).unwrap();
    assert_eq!(p.status(&late.hash), Status::Pending);
    assert_eq!(p.nonce(&s, a), 3);
}

#[test]
fn intake_rejects_past_the_adr_007_bounds_without_scoring() {
    let mut i = Intake::default();
    let mut ok = 0;
    for _ in 0..(Q5_PEER_TXS + 10) {
        ok += usize::from(i.admit(1, 200));
    }
    assert_eq!(ok, Q5_PEER_TXS, "Q5: 128 transactions per peer");
    let mut ok = 0;
    for peer in 2..100 {
        for _ in 0..Q5_PEER_TXS {
            ok += usize::from(i.admit(peer, 200));
        }
    }
    assert_eq!(ok + Q5_PEER_TXS, Q6_TXS, "Q6: 4,096 transactions in all");
    for _ in 0..Q5_PEER_TXS {
        i.done(1, 200);
    }
    assert!(
        i.admit(500, 200),
        "room again after the first peer's items left admission"
    );
    let mut j = Intake::default();
    assert!(!j.admit(1, 1024 * 1024 + 1), "a single item over 1 MiB");
    assert!(j.admit(1, 1024 * 1024) && !j.admit(1, 1), "1 MiB per peer");
}

#[test]
fn the_slot_cap_refuses_a_cheaper_tx_when_full_and_evicts_the_cheapest_for_a_dearer_one() {
    let cfg = Config {
        global_slots: 4,
        global_queue: 2,
        ..Config::default()
    };
    let addrs: Vec<Address> = (1..=8).map(who).collect();
    let s = rich(&addrs);
    let mut p = pool(&cfg, &[]);
    for (i, a) in addrs.iter().take(6).enumerate() {
        one(
            &mut p,
            &s,
            &tx(*a, 0, who(99), TIER + 100 + 10 * i as u128, vec![]),
        )
        .unwrap();
    }
    assert_eq!(p.len().1, 6);
    assert_eq!(
        one(&mut p, &s, &tx(addrs[6], 0, who(99), TIER + 50, vec![])),
        Err(Error::Underpriced)
    );
    one(&mut p, &s, &tx(addrs[7], 0, who(99), TIER + 500, vec![])).unwrap();
    assert_eq!(p.len().1, 6, "one in, the cheapest out");
}

/// the dev drop controls remove a transaction by hash (later nonces of the sender go back to
/// the queue, as for a replacement), report an unknown hash, and empty the pool.
#[test]
fn dev_drop_one_and_all() {
    use xone_builder::txpool::Status;
    let a = who(3);
    let s = rich(&[a]);
    let mut p = pool(&Config::default(), &[]);
    let t0 = tx(a, 0, who(9), TIER, vec![]);
    let t1 = tx(a, 1, who(9), TIER, vec![]);
    let t2 = tx(a, 2, who(9), TIER, vec![]);
    for t in [&t0, &t1, &t2] {
        one(&mut p, &s, t).unwrap();
    }
    assert!(matches!(p.status(&t1.hash), Status::Pending));
    assert!(p.drop_tx(&s, t1.hash));
    assert!(matches!(p.status(&t1.hash), Status::Unknown));
    assert!(matches!(p.status(&t0.hash), Status::Pending));
    assert!(
        matches!(p.status(&t2.hash), Status::Queued),
        "a gapped nonce is not executable"
    );
    assert!(!p.drop_tx(&s, t1.hash), "already gone");
    assert_eq!(p.drop_all(&s), 2);
    assert!(p.is_empty());
    assert_eq!(p.stats(), (0, 0));
}

#[test]
fn diagnose_names_the_missing_nonce_the_funds_and_the_replacement() {
    use xone_builder::txpool::diagnose::{Diagnosis, Queued};
    let a = who(1);
    let mut s = rich(&[a]);
    let mut p = pool(&Config::default(), &[]);
    let late = tx(a, 2, who(9), TIER + 1, vec![]);
    one(&mut p, &s, &late).unwrap();
    let gap = |e, m| {
        Diagnosis::Queued(Queued::NonceGap {
            expected: e,
            missing: m,
        })
    };
    assert_eq!(p.diagnose(&s, &late.hash), gap(0, 0));
    one(&mut p, &s, &tx(a, 0, who(9), TIER + 2, vec![])).unwrap();
    assert_eq!(
        p.diagnose(&s, &late.hash),
        gap(1, 1),
        "the predecessor arrived"
    );
    // the sender's funds fall below the cost: the reason changes with the head state
    let poor = s.clone();
    s.0.insert(a, account(0, U256::from(1u64), &[]));
    let Diagnosis::Queued(Queued::Funds { balance, .. }) = p.diagnose(&s, &late.hash) else {
        panic!("{:?}", p.diagnose(&s, &late.hash));
    };
    assert_eq!(balance, U256::from(1u64));
    assert_eq!(
        Queued::NonceGap {
            expected: 0,
            missing: 0
        }
        .code(),
        "nonce_gap"
    );
    // a replacement is named; a hash the pool never had is unknown
    let s = poor;
    let better = tx(a, 2, who(9), TIER * 2, vec![]);
    one(&mut p, &s, &better).unwrap();
    assert_eq!(
        p.diagnose(&s, &late.hash),
        Diagnosis::Replaced { by: better.hash }
    );
    assert_eq!(p.diagnose(&s, &B256::repeat_byte(0xee)), Diagnosis::Unknown);
    one(&mut p, &s, &tx(a, 1, who(9), TIER + 3, vec![])).unwrap();
    assert_eq!(p.diagnose(&s, &better.hash), Diagnosis::Pending);
}

/// clearing a snapshot generation removes only that set, keeps a later arrival and the
/// validator sign transactions unless asked, reports each count, and leaves the indexes consistent.
#[test]
fn clear_generation_removes_only_the_selected_set() {
    let (a, b, cand) = (who(3), who(4), who(1));
    let s = rich(&[a, b, cand]);
    let mut p = pool(&Config::default(), &[cand]);
    let t0 = tx(a, 0, who(9), TIER, vec![]);
    let t1 = tx(a, 1, who(9), TIER, vec![]);
    let q2 = tx(a, 5, who(9), TIER, vec![]); // queued: a gap
    let sign = tx(cand, 0, SIGNERS, 0, sign_data(HEAD - 5));
    for t in [&t0, &t1, &q2, &sign] {
        one(&mut p, &s, t).unwrap();
    }
    let generation = p.generation();
    assert_eq!(generation.len(), 4);
    // arrives after the snapshot
    let late = tx(b, 0, who(9), TIER, vec![]);
    one(&mut p, &s, &late).unwrap();
    // one member already left
    assert!(p.drop_tx(&s, t1.hash));
    let r = p.clear_generation(&s, &generation, false);
    assert_eq!((r.removed, r.already_absent, r.kept_special), (2, 1, 1));
    assert_eq!(r.retained, 2, "the late arrival and the sign transaction");
    assert!(p.has(&late.hash) && p.has(&sign.hash));
    assert!(!p.has(&t0.hash) && !p.has(&q2.hash));
    let (pending, queued) = p.stats();
    assert_eq!(pending + queued, 2, "counters follow the lookup");
    assert_eq!(p.len().0, 2);
    // a second clear of the same generation removes nothing more
    let again = p.clear_generation(&s, &generation, false);
    assert_eq!((again.removed, again.already_absent), (0, 3));
    // with include_special the sign transaction goes too, and the late one still stays
    let r = p.clear_generation(&s, &generation, true);
    assert_eq!((r.removed, r.retained), (1, 1));
    assert!(p.has(&late.hash) && !p.has(&sign.hash));
}

fn typed(from: Address, nonce: u64, ty: u8, price: u128, tip: Option<u128>) -> Arc<PoolTx> {
    let mut t = tx(from, nonce, who(9), price, vec![]);
    let inner = Arc::make_mut(&mut t);
    inner.tx.ty = ty;
    inner.tx.priority_fee = tip.map(U256::from);
    t
}

fn eth_spec() -> xone_chainspec::ChainSpec {
    let mut s = Network::Mainnet.spec().with_ethereum_rules();
    s.berlin = ForkBlock::At(0);
    s.london = ForkBlock::At(27);
    s.eip1559 = ForkBlock::Never;
    s
}

/// under Ethereum rules, type 1 is legal from Berlin and type 2 from London even
/// when `eip1559Block` is unset. The XDC "not yet at EIP-1559" gate and the 250 gwei floor stay.
#[test]
fn ethereum_rules_accept_type1_and_type2_when_eip1559_block_is_unset() {
    let from = who(3);
    let state = rich(&[from]);
    let cfg = Config::default();
    let mut eth = Pool::new(eth_spec(), &cfg, Authority::candidates([]), 60, 50_000_000).unwrap();
    let t1 = typed(from, 0, 1, 1_000_000_000, None);
    let t2 = typed(from, 1, 2, 1_000_000_000, Some(1));
    assert_eq!(validate::basics(&eth, &t1), Ok(()));
    assert_eq!(validate::basics(&eth, &t2), Ok(()));
    assert_eq!(validate::with_state(&mut eth, &state, &t1), Ok(()));
    assert_eq!(validate::with_state(&mut eth, &state, &t2), Ok(()));

    let pre = Pool::new(eth_spec(), &cfg, Authority::candidates([]), 20, 50_000_000).unwrap();
    assert_eq!(
        validate::basics(&pre, &t1),
        Ok(()),
        "type 1 is legal from Berlin"
    );
    let err = validate::basics(&pre, &t2).unwrap_err();
    assert!(
        matches!(&err, Error::TypeNotSupported(m) if m.contains("pool not yet in London")),
        "{err}"
    );

    // XDC: still refused on the eip1559 row, with the XDC wording, even after London.
    let mut xdc = Network::Mainnet.spec();
    xdc.berlin = ForkBlock::At(0);
    xdc.london = ForkBlock::At(0);
    xdc.eip1559 = ForkBlock::Never;
    let p = Pool::new(xdc, &cfg, Authority::candidates([]), 60, 50_000_000).unwrap();
    let err = validate::basics(&p, &t2).unwrap_err();
    assert!(
        matches!(&err, Error::TypeNotSupported(m) if m.contains("XDC pool not yet at EIP-1559")),
        "{err}"
    );
}

/// geth `ValidateTransaction` compares the tip with the fee cap as big integers: a tip of 2^130
/// over a fee cap of 2^128 is refused, though both saturate to the same `u128`; equal wide values
/// pass this check.
#[test]
fn a_wide_tip_above_a_wide_fee_cap_is_refused_at_full_width() {
    let eth = Pool::new(
        eth_spec(),
        &Config::default(),
        Authority::candidates([]),
        60,
        50_000_000,
    )
    .unwrap();
    let wide = |cap: U256, tip: U256| {
        let mut t = typed(who(3), 0, 2, 1, Some(1));
        let inner = Arc::make_mut(&mut t);
        inner.tx.gas_price = cap;
        inner.tx.priority_fee = Some(tip);
        t
    };
    let (two128, two130) = (U256::from(1) << 128, U256::from(1) << 130);
    let above = wide(two128, two130);
    assert_eq!((above.fee_cap(), above.tip_cap()), (u128::MAX, u128::MAX));
    assert_eq!(validate::basics(&eth, &above), Err(Error::TipAboveFeeCap));
    for v in [two130, U256::MAX] {
        assert_ne!(
            validate::basics(&eth, &wide(v, v)),
            Err(Error::TipAboveFeeCap),
            "equal {v:#x}"
        );
    }
}

/// a low-fee Ethereum-rules transaction is not rejected by the XDC 250 gwei / Gas50x floor.
#[test]
fn ethereum_rules_skip_the_xdc_min_gas_price_floor() {
    let from = who(4);
    let state = rich(&[from]);
    let cfg = Config::default();
    let mut eth = Pool::new(eth_spec(), &cfg, Authority::candidates([]), 60, 50_000_000).unwrap();
    let cheap = typed(from, 0, 0, 1, None);
    assert_eq!(validate::with_state(&mut eth, &state, &cheap), Ok(()));

    let mut xdc = Pool::new(
        Network::Apothem.spec(),
        &cfg,
        Authority::candidates([]),
        HEAD,
        50_000_000,
    )
    .unwrap();
    assert_eq!(
        validate::with_state(&mut xdc, &state, &cheap),
        Err(Error::UnderMinGasPrice)
    );
}

/// GETH-AUDIT-1983: the zero-tip exemption needs known special calldata, not only a 0x89 target.
#[test]
fn audit_1983_junk_calldata_to_the_signer_contract_pays_the_minimum_tip() {
    let cand = who(1);
    let s = rich(&[cand]);
    let mut p = pool(&Config::default(), &[cand]);
    let junk = tx(cand, 0, SIGNERS, 0, vec![0xde, 0xad, 0xbe, 0xef]);
    assert!(matches!(
        one(&mut p, &s, &junk),
        Err(Error::GasPriceTooLow { .. })
    ));
    let sign = tx(cand, 0, SIGNERS, 0, sign_data(HEAD - 5));
    assert_eq!(one(&mut p, &s, &sign), Ok(()));
}

/// geth-XDC #1702 parity: a 0x91 to 0x94 transaction runs the empty route and leaves the sender nonce as it
/// was, so after its block the state never passes it. The second build must not hold it again.
#[test]
fn audit_2489_an_included_empty_route_tx_is_not_built_into_the_next_block() {
    use std::collections::BTreeMap;
    use xone_builder::producer::build::{select, Cand, Commit, Params};
    let from = who(1);
    let s = rich(&[from]);
    let mut p = pool(&Config::default(), &[]);
    let t = tx(from, 0, Address::with_last_byte(0x91), TIER, vec![]);
    assert_eq!(one(&mut p, &s, &t), Ok(()));
    let build = |p: &Pool| {
        let pending: BTreeMap<Address, Vec<Cand>> = p
            .pending(None, TIER, None)
            .into_iter()
            .map(|(a, v)| (a, v.into_iter().map(|tx| Cand { tx, seen: 0 }).collect()))
            .collect();
        let params = Params {
            number: HEAD + 1,
            gas_limit: 50_000_000,
            soft_gas_cap: 0,
            base_fee: Some(TIER),
            max_sign_txs: 4,
            fifo: false,
            priority: Default::default(),
        };
        select(pending, &params, |t| Commit::Used(t.tx.gas)).len()
    };
    assert_eq!(build(&p), 1);
    // the block is imported: the nonce did not move
    p.reset(&s, NOW, HEAD + 1, 50_000_000).unwrap();
    p.drop_included_xdcx(&s, &[t.hash]);
    assert_eq!(build(&p), 0, "the same transaction is built twice");
}

/// XDC `LimitThresholdNonceInQueue`: a nonce more than 10 above the pending nonce is
/// refused; Ethereum-rules chains keep the unbounded queue.
#[test]
fn a_nonce_more_than_ten_above_the_pending_nonce_is_refused() {
    let a = who(1);
    let mut s = rich(&[a]);
    s.0.insert(a, account(5, U256::from(10u64).pow(U256::from(24)), &[]));
    let mut p = pool(&Config::default(), &[]);
    let t15 = tx(a, 15, who(9), TIER + 1, vec![]);
    assert_eq!(one(&mut p, &s, &t15), Ok(()));
    assert_eq!(p.status(&t15.hash), Status::Queued);
    assert_eq!(
        one(&mut p, &s, &tx(a, 16, who(9), TIER + 1, vec![])),
        Err(Error::NonceTooHigh { pending: 5, tx: 16 })
    );
    // the window moves with the pending nonce
    one(&mut p, &s, &tx(a, 5, who(9), TIER + 1, vec![])).unwrap();
    assert_eq!(
        one(&mut p, &s, &tx(a, 16, who(9), TIER + 1, vec![])),
        Ok(())
    );

    let mut eth = Pool::new(
        eth_spec(),
        &Config::default(),
        Authority::candidates([]),
        60,
        50_000_000,
    )
    .unwrap();
    let far = typed(who(4), 100, 0, 1_000_000_000, None);
    assert_eq!(
        validate::with_state(&mut eth, &rich(&[who(4)]), &far),
        Ok(())
    );
}

/// canonical `runReorg` `dropWhere(gas-limit-cap)`: a head that crosses Osaka drops every
/// held transaction above the EIP-7825 cap, which admission only checks after the fork.
#[test]
fn crossing_osaka_drops_the_transactions_above_the_gas_cap() {
    let (a, b) = (who(1), who(2));
    let s = rich(&[a, b]);
    let mut spec = Network::Apothem.spec();
    spec.osaka = ForkBlock::At(HEAD + 10);
    let mut p = Pool::new(
        spec,
        &Config::default(),
        Authority::candidates([]),
        HEAD,
        50_000_000,
    )
    .unwrap();
    let mut big = tx(a, 0, who(9), TIER, vec![]);
    Arc::make_mut(&mut big).tx.gas = validate::MAX_TX_GAS + 1;
    let small = tx(b, 0, who(9), TIER, vec![]);
    assert_eq!(one(&mut p, &s, &big), Ok(()));
    assert_eq!(one(&mut p, &s, &small), Ok(()));
    p.reset(&s, NOW, HEAD + 9, 50_000_000).unwrap();
    assert_eq!(p.status(&big.hash), Status::Pending);
    p.reset(&s, NOW, HEAD + 10, 50_000_000).unwrap();
    assert_eq!(p.status(&big.hash), Status::Unknown);
    assert_eq!(p.status(&small.hash), Status::Pending);
    assert_eq!(p.nonce(&s, a), 0);
}
