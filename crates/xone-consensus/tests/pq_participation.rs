#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: fixtures are trusted inputs and a panic is the failure signal"
)]
//! Validator participation accounting under hybrid consensus: what the 0x89 sign
//! transactions still decide once seals, votes, timeouts and QCs are hybrid.
//!
//! These tests pin today's behaviour on a synthetic chain, run with and without its PQ consensus
//! rows. A sign transaction is read as `(sender, signed hash, receipt status)`: nothing in it says
//! whether a hybrid signature protects it, so the hybrid rows change none of the results below.
//! The fixtures carry no vote or QC input: every result here follows from seals and sign
//! transactions alone. When the chosen fix lands (`docs/pq/participation-accounting.md`), the tests
//! named `exposure_*` flip to the fixed expectation; the tests named `seat_*` stay, because they
//! show why counting from QC signers alone cannot replace the parole and standby counts.

use alloy_primitives::{keccak256, Address, B256};
use xone_chainspec::{apothem, ChainSpec, ForkBlock};
use xone_consensus::chain::{HeaderView, SignTx, SignedBlock};
use xone_consensus::penalty::v2 as pv2;
use xone_consensus::reward::RewardWindow;
use xone_consensus::testkit::MemChain;
use xone_consensus::v2::masternodes::calc;

fn a(i: u8) -> Address {
    Address::repeat_byte(i)
}

fn hash(n: u64) -> B256 {
    keccak256(n.to_be_bytes())
}

/// Epoch 30, V2 switch at 10, the post-upgrade parole rule (limit 2 epochs, 2 qualifying sign
/// transactions), and, when `hybrid`, the PQ rows: precompiles from 0, hybrid consensus and the
/// strict row (no classical-only vote) from the epoch at 30.
fn spec(hybrid: bool) -> ChainSpec {
    let mut s = apothem();
    s.xdpos.epoch = 30;
    let v2 = s.xdpos.v2.as_mut().unwrap();
    v2.switch_block = 10;
    for c in v2.configs.values_mut() {
        c.minimum_miner_block_per_epoch = 1;
        c.limit_penalty_epoch = 2;
        c.minimum_signing_tx = 2;
    }
    s.tip_upgrade_penalty = ForkBlock::At(0);
    s.parole_dedup = ForkBlock::Never;
    if hybrid {
        s.pq_block = ForkBlock::At(0);
        s.pq_consensus_block = ForkBlock::At(30);
        s.pq_strict_block = ForkBlock::At(30);
    }
    s
}

/// Blocks 0..=89, epoch switches at 0, 30 and 60. a(1) and a(2) seal in turn. a(3) was penalised
/// at the switches of 30 and 60, so it has no seat in the epoch 61..=89 and seals nothing.
fn chain() -> MemChain {
    let mut c = MemChain {
        history: vec![vec![a(3)], vec![a(3)]],
        ..MemChain::default()
    };
    for n in 0..=89u64 {
        let hv = HeaderView {
            number: n,
            hash: hash(n),
            parent_hash: hash(n.saturating_sub(1)),
            miner: if n % 2 == 0 { a(1) } else { a(2) },
            epoch_switch: n % 30 == 0,
        };
        c.headers.insert(hv.hash, hv);
        c.bodies.insert(hv.hash, Vec::new());
    }
    c
}

fn sign(c: &mut MemChain, in_block: u64, sender: Address, signed_block: u64) {
    c.bodies.get_mut(&hash(in_block)).unwrap().push(SignTx {
        sender,
        signed: hash(signed_block),
        ok: true,
    });
}

const MASTERNODES: [Address; 2] = [Address::repeat_byte(1), Address::repeat_byte(2)];
const POOL: [Address; 3] = [
    Address::repeat_byte(1),
    Address::repeat_byte(2),
    Address::repeat_byte(3),
];

/// The penalties of the switch at 90, and the next set from the pool.
fn switch_at_90(s: &ChainSpec, c: &MemChain) -> (Vec<Address>, Vec<Address>) {
    let input = pv2::Input {
        number: 90,
        parent: hash(89),
        round: 27_400_600,
        parent_masternodes: &MASTERNODES,
        candidates: &POOL,
    };
    let p = pv2::penalties(s, c, &input).unwrap();
    let next = calc(&POOL, &p, 18);
    (p, next)
}

/// "Keep dead nodes in": two sign transactions that name a(3) as sender, for the 15th blocks 60
/// and 75, release it, although it sealed nothing. The fixture has no vote input, so nothing says
/// whether a(3) votes. Only the coinbase ECDSA key signs such a transaction, so whoever holds that
/// key can send them.
#[test]
fn exposure_classical_sign_txs_release_a_node_that_sealed_nothing() {
    for hybrid in [false, true] {
        let s = spec(hybrid);
        let mut c = chain();
        sign(&mut c, 70, a(3), 60);
        sign(&mut c, 80, a(3), 75);
        let (p, next) = switch_at_90(&s, &c);
        assert!(p.is_empty(), "hybrid={hybrid}: released by sign txs alone");
        assert!(next.contains(&a(3)), "hybrid={hybrid}: back in the set");
    }
}

/// "Push honest nodes out": with its sign transactions kept out of the blocks (gas drained, nonces
/// jammed), an honest a(3) stays penalised and stays out of the next set.
#[test]
fn exposure_suppressed_sign_txs_keep_an_honest_node_out() {
    for hybrid in [false, true] {
        let s = spec(hybrid);
        let (p, next) = switch_at_90(&s, &chain());
        assert_eq!(p, vec![a(3)], "hybrid={hybrid}");
        assert!(!next.contains(&a(3)), "hybrid={hybrid}");
        // One qualifying sign transaction is below the minimum of 2: still out.
        let mut c = chain();
        sign(&mut c, 80, a(3), 75);
        assert_eq!(switch_at_90(&s, &c).0, vec![a(3)], "hybrid={hybrid}");
    }
}

/// The parole count is the only V2 penalty input that reads sign transactions, and it is read
/// only for nodes that are penalised, so out of the set: they have no seat, and the QC signers of
/// an epoch are drawn from its set. A count from QC signers alone would never release a penalised
/// node. A masternode that keeps sealing is never penalised, whatever its sign transactions. The
/// fixture has no QC input; the seat is the masternode list of the epoch that ends.
#[test]
fn seat_a_penalised_node_is_outside_the_set_that_signs_qcs() {
    for hybrid in [false, true] {
        let (p, next) = switch_at_90(&spec(hybrid), &chain());
        assert!(
            p.contains(&a(3)) && !next.contains(&a(3)),
            "hybrid={hybrid}"
        );
        assert!(
            !MASTERNODES.contains(&a(3)),
            "hybrid={hybrid}: no seat in the epoch that ends"
        );
        // a(1) and a(2) sent no sign transaction at all and sealed: neither is penalised.
        assert_eq!(next, vec![a(1), a(2)], "hybrid={hybrid}");
    }
}

/// Blocks 1..=61 (rewarded 1..=60) with the sign transactions `(signed block, sender)` sent one
/// block after the block they sign.
fn window(
    signs: &[(u64, Address)],
    masternodes: &[Address],
    protectors: &[Address],
) -> RewardWindow {
    let blocks = (1..=61u64)
        .map(|n| SignedBlock {
            number: n,
            hash: hash(n),
            signs: signs
                .iter()
                .filter(|(k, _)| *k + 1 == n)
                .map(|&(k, sender)| SignTx {
                    sender,
                    signed: hash(k),
                    ok: true,
                })
                .collect(),
        })
        .collect();
    RewardWindow::new(
        1,
        60,
        blocks,
        masternodes.to_vec(),
        protectors.to_vec(),
        vec![],
    )
    .unwrap()
}

/// Masternode rewards follow the sign transactions alone: the reward window carries no vote or QC
/// input, so a(4) is paid for four 15th blocks through sign transactions in its name, and a(2),
/// whose sign transactions are kept out, is paid nothing. The count runs under both specs, so a
/// fix gated on the PQ rows flips this test.
#[test]
fn exposure_masternode_rewards_follow_sign_txs_alone() {
    let signs: Vec<(u64, Address)> = [15, 30, 45, 60]
        .into_iter()
        .flat_map(|k| [(k, a(1)), (k, a(4))])
        .collect();
    for hybrid in [false, true] {
        let c = window(&signs, &[a(1), a(2), a(4)], &[]).flat_counts(&spec(hybrid), false);
        assert_eq!(c.signs.get(&a(1)), Some(&4), "hybrid={hybrid}");
        assert_eq!(c.signs.get(&a(4)), Some(&4), "hybrid={hybrid}");
        assert_eq!(c.signs.get(&a(2)), None, "hybrid={hybrid}");
        assert_eq!(c.total, 8, "hybrid={hybrid}");
    }
}

/// The tiered rewards also count protectors (standby nodes), which have no seat: their only
/// participation record is the sign transaction. `tier_counts` takes no chain spec today, so this
/// test cannot run under the PQ rows; a fix gated on them must first give it a spec input.
#[test]
fn seat_standby_tiers_have_only_sign_txs_to_count() {
    let t = window(&[(15, a(5)), (30, a(5))], &[a(1)], &[a(5)]).tier_counts();
    assert_eq!(t.protector.get(&a(5)), Some(&2));
    assert_eq!(t.masternode.get(&a(1)), None);
    assert_eq!(t.slots, 4);
}
