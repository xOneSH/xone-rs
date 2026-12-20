#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: a panic is the failure signal"
)]
//! Property group P1, reward slice: the reward map of a checkpoint equals an inline model of the
//! pinned geth-XDC reward code, not the code under test. The model is written from these places
//! (pin `18c63c68`):
//!
//! - signer count `GetRewardForCheckpoint`, `consensus/XDPoS/reward.go:71-221` (flat, with the
//!   pre-`TIPSigning` receipt rule at `:136-144` and the multiple-of-15 rule at `:187`);
//! - tiered count `GetSigningTxCountTiered`, `eth/hooks/engine_v2_hooks.go:1022-1043`;
//! - `CalculateRewardForSigner` `reward.go:228` (divide first), `...Fixed` `:260`,
//!   `...Proportional` `:289`;
//! - `GetRewardBalancesRate` `reward.go:473-553` (owner share skipped when the owner is the
//!   foundation, voter dedup, foundation share accumulated) and `GetRewardBalancesRateUpgrade`
//!   `:333-391` (owner share always paid);
//! - `RewardInflation` `eth/util/util.go:18-31` with `XDCBlocksPerYear` (`params/config.go:3245`);
//! - the tier reward `floor(reward * 1e18)`, `engine_v2_hooks.go:133-138`;
//! - the first-V2-block skip `engine_v2_hooks.go:76`, and an empty one-block-epoch window
//!   (`GetSigningTxCount` loops `start..=end` zero times).
//!
//! Generators bias the checkpoint number around the halving heights (2 and 5 blocks-per-year),
//! the fork rows (TIP2019, TIPSigning, no-halving) around the window, one-block and empty windows,
//! a foundation that owns or votes, duplicate voters, zero stakes and senders that are no
//! masternode. Every map is compared whole, zero entries included.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{keccak256, Address, B256, U256};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestRunner};
use xone_chainspec::{apothem, ChainSpec, ForkBlock};
use xone_consensus::chain::{SignTx, SignedBlock};
use xone_consensus::reward::{
    self, proportional, tiered, v1, v2, Holders, RewardMap, RewardWindow,
};

const ETHER: u64 = 1_000_000_000_000_000_000;
/// geth `common.OneYear` (`common/constants.go:20`) and `common.BlocksPerYear`.
const ONE_YEAR: u64 = 365 * 24 * 3600;
const BLOCKS_PER_YEAR: u64 = 15_768_000;
const NODES: usize = 5;
const SENDERS: usize = 7;

fn runner(cases: u32) -> TestRunner {
    TestRunner::new(Config {
        cases,
        failure_persistence: None,
        ..Config::default()
    })
}

fn a(i: u8) -> Address {
    Address::repeat_byte(i)
}

fn hash(n: u64) -> B256 {
    keccak256(n.to_be_bytes())
}

fn active(f: ForkBlock, n: u64) -> bool {
    matches!(f, ForkBlock::At(x) if n >= x)
}

// ----------------------------------------------------------------------------------- the model

/// `RewardInflation` over `XDCBlocksPerYear`.
fn model_inflation(period: u64, no_halving: ForkBlock, number: u64, reward: U256) -> U256 {
    if active(no_halving, number) {
        return reward;
    }
    let bpy = ONE_YEAR.checked_div(period).unwrap_or(BLOCKS_PER_YEAR);
    let mut r = reward;
    if bpy * 2 <= number && number < bpy * 5 {
        r /= U256::from(2u64);
    }
    if bpy * 5 <= number {
        r /= U256::from(4u64);
    }
    r
}

/// What the contract says of one masternode: its owner and its voters with stake.
#[derive(Debug, Clone)]
struct Node {
    owner: Address,
    voters: Vec<(Address, u64)>,
}

/// `GetRewardBalancesRate` (`upgrade == false`) or `GetRewardBalancesRateUpgrade` (`true`) for a
/// foundation share that is paid in the tiered window (the fork gate is open there).
fn model_balances(
    foundation: Address,
    node: &Node,
    total: U256,
    number: u64,
    upgrade: bool,
) -> BTreeMap<Address, U256> {
    let mut b: BTreeMap<Address, U256> = BTreeMap::new();
    let hundred = U256::from(100u64);
    let master = total * U256::from(90u64) / hundred;
    // reward.go:499 skips it for a foundation owner; :341 never skips.
    if upgrade || node.owner != foundation {
        b.insert(node.owner, master);
    }
    if !node.voters.is_empty() {
        let pool = total * U256::ZERO / hundred;
        let mut caps: BTreeMap<Address, U256> = BTreeMap::new();
        let mut total_cap = U256::ZERO;
        for &(v, c) in &node.voters {
            // TIP2019Block is 1 (reward.go:511)
            if caps.contains_key(&v) && 1 <= number {
                continue;
            }
            total_cap += U256::from(c);
            caps.insert(v, U256::from(c));
        }
        if total_cap > U256::ZERO {
            for (addr, cap) in &caps {
                if *cap > U256::ZERO {
                    *b.entry(*addr).or_default() += pool * *cap / total_cap;
                }
            }
        }
    }
    *b.entry(foundation).or_default() += total * U256::from(10u64) / hundred;
    b
}

fn add_into(out: &mut BTreeMap<Address, U256>, m: BTreeMap<Address, U256>) {
    for (k, v) in m {
        *out.entry(k).or_default() += v;
    }
}

/// One generated window: `signs` are (block offset it is carried in, sender, offset of the block
/// it signs, success flag).
#[derive(Debug, Clone)]
struct Plan {
    start: u64,
    /// Rewarded blocks `start..=end`; `end + 1 == start` is empty.
    end: u64,
    /// Blocks carried after `end` up to the checkpoint block.
    extra: u64,
    signs: Vec<(u64, usize, u64, bool)>,
    /// Bit i set: node i is in the set of the tier.
    masternodes: u8,
    protectors: u8,
    observers: u8,
    nodes: Vec<Node>,
}

fn sender_addr(i: usize) -> Address {
    a(10 + u8::try_from(i).unwrap())
}

fn set_of(bits: u8) -> Vec<Address> {
    (0..NODES)
        .filter(|i| bits >> i & 1 == 1)
        .map(sender_addr)
        .collect()
}

fn blocks_of(p: &Plan) -> Vec<SignedBlock> {
    (p.start..=p.end + p.extra)
        .map(|n| SignedBlock {
            number: n,
            hash: hash(n),
            signs: p
                .signs
                .iter()
                .filter(|(inb, ..)| p.start + inb == n)
                .map(|&(_, s, tgt, ok)| SignTx {
                    sender: sender_addr(s),
                    // one before the window is allowed: it is never counted
                    signed: hash((p.start + tgt).saturating_sub(1)),
                    ok,
                })
                .collect(),
        })
        .collect()
}

fn holders_of(p: &Plan, root: B256) -> Holders {
    Holders::new(
        root,
        p.nodes.iter().enumerate().map(|(i, n)| {
            (
                sender_addr(i),
                n.owner,
                n.voters.iter().map(|&(v, c)| (v, U256::from(c))).collect(),
            )
        }),
    )
}

/// signed hash -> senders, over every block of the window, as `data` in `reward.go:150-166`.
fn model_data(p: &Plan, keep: impl Fn(u64, bool) -> bool) -> BTreeMap<B256, Vec<Address>> {
    let mut data: BTreeMap<B256, Vec<Address>> = BTreeMap::new();
    for b in blocks_of(p) {
        for tx in &b.signs {
            let ok = tx.ok;
            if keep(b.number, ok) {
                data.entry(tx.signed).or_default().push(tx.sender);
            }
        }
    }
    data
}

fn unique_in(addrs: Option<&Vec<Address>>, set: &[Address]) -> BTreeSet<Address> {
    let mut out = BTreeSet::new();
    for addr in addrs.into_iter().flatten() {
        if set.contains(addr) {
            out.insert(*addr);
        }
    }
    out
}

// -------------------------------------------------------------------------------- generators

fn node_strategy() -> impl Strategy<Value = Node> {
    let who = prop_oneof![
        Just(Address::ZERO),
        Just(apothem().xdpos.foundation_wallet),
        (1u8..8).prop_map(a),
    ];
    (
        who.clone(),
        prop::collection::vec((who, prop_oneof![Just(0u64), 1u64..1000]), 0..5),
    )
        .prop_map(|(owner, voters)| Node { owner, voters })
}

fn plan_strategy(start: impl Strategy<Value = u64>, len: u64) -> impl Strategy<Value = Plan> {
    (
        start,
        0..=len,
        0u64..3,
        prop::collection::vec(
            (
                0u64..=len + 3,
                0..SENDERS,
                0u64..=len + 3,
                prop::bool::weighted(0.8),
            ),
            0..40,
        ),
        any::<u8>(),
        any::<u8>(),
        any::<u8>(),
        prop::collection::vec(node_strategy(), NODES),
    )
        .prop_map(
            |(start, n, extra, signs, masternodes, protectors, observers, nodes)| Plan {
                start,
                // n == 0 is the empty window of a one-block epoch
                end: start + n - 1,
                extra,
                signs,
                masternodes: masternodes & 0x1f,
                protectors: protectors & 0x1f,
                observers: observers & 0x1f,
                nodes,
            },
        )
}

fn fork_strategy(around: u64) -> impl Strategy<Value = ForkBlock> {
    prop_oneof![
        Just(ForkBlock::Never),
        Just(ForkBlock::At(0)),
        (around.saturating_sub(5)..around + 40).prop_map(ForkBlock::At),
    ]
}

/// A checkpoint number, biased to the halving heights of a chain with this block period.
fn number_strategy(period: u64, min: u64) -> impl Strategy<Value = u64> {
    let bpy = ONE_YEAR.checked_div(period).unwrap_or(BLOCKS_PER_YEAR);
    prop_oneof![
        (min..min + 100),
        (0u64..6).prop_map(move |d| bpy * 2 + d + min.min(30)),
        (0u64..6).prop_map(move |d| (bpy * 2 + min.min(30)).saturating_sub(d)),
        (0u64..6).prop_map(move |d| bpy * 5 + d + min.min(30)),
        (0u64..6).prop_map(move |d| (bpy * 5 + min.min(30)).saturating_sub(d)),
        (min..500_000_000u64),
    ]
}

// ------------------------------------------------------------------------------------- flat

#[test]
fn the_flat_reward_map_is_the_geth_map() {
    // (v2 path, period, reward, checkpoint period, plan, forks, switch offset, number picks)
    let strat = (
        any::<bool>(),
        prop_oneof![Just(0u64), Just(1), Just(2), Just(3), 1u64..40],
        0u64..20_000,
        1u64..=24,
    )
        .prop_flat_map(|(is_v2, period, reward, r)| {
            let number = number_strategy(period, 2 * r + 1);
            (
                Just((is_v2, period, reward, r)),
                number.prop_flat_map(move |n| {
                    (
                        Just(n),
                        // V1: the window the checkpoint names; V2: any window, as the walk finds it
                        plan_strategy(1u64..2000, 24),
                        fork_strategy(n),
                        fork_strategy(n),
                        fork_strategy(n),
                        0u64..4,
                    )
                }),
            )
        });
    runner(3000)
        .run(
            &strat,
            |(
                (is_v2, period, reward, r),
                (number, mut plan, tip2019, tip_signing, no_halving, sw),
            )| {
                let mut spec = apothem();
                spec.xdpos.period = period;
                spec.xdpos.reward = reward;
                spec.xdpos.reward_checkpoint = r;
                spec.effective.tip2019 = tip2019;
                spec.effective.tip_signing = tip_signing;
                spec.effective.tip_no_halving_mn_reward = no_halving;
                let foundation = spec.xdpos.foundation_wallet;
                let root = hash(9_999);
                // the switch block: below the checkpoint block, or the block just before it (then
                // `number == switch + 1` pays nothing)
                let switch = number.saturating_sub(sw);
                if is_v2 {
                    spec.xdpos.v2.as_mut().unwrap().switch_block = switch;
                    plan.start = plan.start.max(1);
                } else {
                    spec.xdpos.v2 = None;
                    // the window the checkpoint names (reward.go:80-82)
                    plan.start = number - 2 * r + 1;
                    plan.end = plan.start + r - 1;
                    plan.extra = (number - 1) - plan.end;
                    let len = r + plan.extra;
                    for s in &mut plan.signs {
                        s.0 %= len;
                        s.2 %= len;
                    }
                }
                let w = RewardWindow::new(
                    plan.start,
                    plan.end,
                    blocks_of(&plan),
                    set_of(plan.masternodes),
                    vec![],
                    vec![],
                )
                .unwrap();
                let h = holders_of(&plan, root);
                let got = if is_v2 {
                    v2::rewards(&spec, number, &w, &h, root)
                } else {
                    v1::rewards(&spec, number, &w, &h, root)
                }
                .unwrap();

                // ---- model
                let receipts = !is_v2;
                let want: RewardMap = if is_v2 && number == switch + 1 {
                    RewardMap::new()
                } else {
                    let chain = model_inflation(
                        period,
                        no_halving,
                        number,
                        U256::from(reward) * U256::from(ETHER),
                    );
                    // reward.go:136-144: before TIPSigning a sign tx needs a successful receipt
                    let data =
                        model_data(&plan, |blk, ok| !receipts || active(tip_signing, blk) || ok);
                    let masters = set_of(plan.masternodes);
                    let mut signers: BTreeMap<Address, u64> = BTreeMap::new();
                    let mut total = 0u64;
                    for i in plan.start..=plan.end {
                        // reward.go:187
                        if i % 15 == 0 || !active(tip2019, i) {
                            for addr in unique_in(data.get(&hash(i)), &masters) {
                                *signers.entry(addr).or_default() += 1;
                                total += 1;
                            }
                        }
                    }
                    let mut out = RewardMap::new();
                    if total > 0 {
                        for (&addr, &sign) in &signers {
                            // reward.go:228: divide first
                            let paid = chain / U256::from(total) * U256::from(sign);
                            let idx = (0..NODES).find(|&i| sender_addr(i) == addr).unwrap();
                            add_into(
                                &mut out,
                                model_balances(foundation, &plan.nodes[idx], paid, number, false),
                            );
                        }
                    }
                    out
                };
                prop_assert_eq!(got, want);
                Ok(())
            },
        )
        .unwrap();
}

// ----------------------------------------------------------------------------------- tiered

#[test]
fn the_tiered_reward_map_is_the_geth_map() {
    let strat = (
        any::<bool>(),
        prop_oneof![Just(0u64), Just(2), 1u64..40],
        // tier rewards as quarters: exact in a float, so the model needs no float path
        (0u32..40_000, 0u32..40_000, 0u32..40_000),
    )
        .prop_flat_map(|(proportional, period, q)| {
            (
                Just((proportional, period, q)),
                number_strategy(period, 2).prop_flat_map(|n| {
                    (
                        Just(n),
                        plan_strategy(1u64..2000, 45),
                        fork_strategy(n),
                        0u64..3,
                    )
                }),
            )
        });
    runner(3000)
        .run(
            &strat,
            |((prop_on, period, (qm, qp, qo)), (number, plan, no_halving, sw))| {
                let mut spec = apothem();
                spec.xdpos.period = period;
                spec.effective.tip_no_halving_mn_reward = no_halving;
                spec.tip_proportional_reward = if prop_on {
                    ForkBlock::At(0)
                } else {
                    ForkBlock::Never
                };
                let switch = number.saturating_sub(sw);
                spec.xdpos.v2.as_mut().unwrap().switch_block = switch;
                let foundation = spec.xdpos.foundation_wallet;
                let mut cfg = spec
                    .xdpos
                    .v2
                    .as_ref()
                    .unwrap()
                    .configs
                    .values()
                    .next()
                    .unwrap()
                    .clone();
                cfg.masternode_reward = f64::from(qm) / 4.0;
                cfg.protector_reward = f64::from(qp) / 4.0;
                cfg.observer_reward = f64::from(qo) / 4.0;
                let root = hash(9_999);
                let w = RewardWindow::new(
                    plan.start,
                    plan.end,
                    blocks_of(&plan),
                    set_of(plan.masternodes),
                    set_of(plan.protectors),
                    set_of(plan.observers),
                )
                .unwrap();
                let h = holders_of(&plan, root);
                let got = tiered::rewards(&spec, number, &cfg, &w, &h, root).unwrap();

                let mut want = RewardMap::new();
                if number != switch + 1 {
                    // engine_v2_hooks.go:1022-1043: multiples of 15 only; every one is a slot
                    let data = model_data(&plan, |_, _| true);
                    let slots = (plan.start..=plan.end).filter(|i| i % 15 == 0).count() as u64;
                    for (q, bits) in [
                        (qm, plan.masternodes),
                        (qp, plan.protectors),
                        (qo, plan.observers),
                    ] {
                        let set = set_of(bits);
                        let mut signers: BTreeMap<Address, u64> = BTreeMap::new();
                        for i in (plan.start..=plan.end).filter(|i| i % 15 == 0) {
                            for addr in unique_in(data.get(&hash(i)), &set) {
                                *signers.entry(addr).or_default() += 1;
                            }
                        }
                        // floor(q/4 * 1e18), exact: ETHER is a multiple of 4
                        let chain = model_inflation(
                            period,
                            no_halving,
                            number,
                            U256::from(q) * U256::from(ETHER / 4),
                        );
                        for (&addr, &sign) in &signers {
                            let paid = if prop_on {
                                // reward.go:289
                                if slots == 0 {
                                    U256::ZERO
                                } else {
                                    chain * U256::from(sign.min(slots)) / U256::from(slots)
                                }
                            } else {
                                // reward.go:260
                                chain
                            };
                            let idx = (0..NODES).find(|&i| sender_addr(i) == addr).unwrap();
                            add_into(
                                &mut want,
                                model_balances(foundation, &plan.nodes[idx], paid, number, true),
                            );
                        }
                    }
                }
                prop_assert_eq!(got, want);
                Ok(())
            },
        )
        .unwrap();
}

// ------------------------------------------------------------------------------ small pieces

/// The tier reward `floor(r * 1e18)` is exact for `m / 2^k` (the product has at most 64 significant
/// bits (m < 2^22, 1e18 = 2^18 * 5^18), so the 64-bit float rounding of `engine_v2_hooks.go:133` changes nothing).
#[test]
fn the_tier_reward_of_a_dyadic_amount_is_exact() {
    runner(2000)
        .run(&(0u64..1 << 22, 0u32..=18), |(m, k)| {
            let got = reward::tier_reward(m as f64 / f64::from(1u32 << k)).unwrap();
            let want = U256::from(m) * U256::from(ETHER) / U256::from(1u64 << k);
            prop_assert_eq!(got, want);
            Ok(())
        })
        .unwrap();
}

/// `RewardInflation` alone, on the full u64 range of heights and any block period.
#[test]
fn inflation_is_the_geth_halving() {
    let strat = (
        any::<u64>().prop_map(|n| n % 2_000_000_000),
        0u64..100,
        fork_strategy(31_536_000),
        any::<u64>(),
    );
    runner(3000)
        .run(&strat, |(number, period, no_halving, r)| {
            let mut spec: ChainSpec = apothem();
            spec.xdpos.period = period;
            spec.effective.tip_no_halving_mn_reward = no_halving;
            let r = U256::from(r) * U256::from(ETHER);
            prop_assert_eq!(
                reward::inflation(&spec, number, r),
                model_inflation(period, no_halving, number, r)
            );
            Ok(())
        })
        .unwrap();
}

/// `proportional::payout` and the standby-pool split against reward.go:289 and
/// `engine_v2_hooks.go:984-990`.
#[test]
fn proportional_payout_and_tier_split_follow_geth() {
    let strat = (
        any::<u64>(),
        prop::collection::btree_map(0u8..20, 0u64..200, 0..8),
        0u64..120,
        prop::collection::vec(1u8..200, 0..30),
        0u64..40,
        0u64..40,
    );
    runner(2000)
        .run(&strat, |(chain, signs, slots, pool, mp, mo)| {
            let signers: BTreeMap<Address, u64> =
                signs.into_iter().map(|(k, v)| (a(k), v)).collect();
            let got = proportional::payout(U256::from(chain), &signers, slots);
            for (addr, &sign) in &signers {
                let want = if slots == 0 {
                    U256::ZERO
                } else {
                    U256::from(chain) * U256::from(sign.min(slots)) / U256::from(slots)
                };
                prop_assert_eq!(got[addr], want);
            }
            prop_assert_eq!(got.len(), signers.len());
            let pool: Vec<Address> = pool.into_iter().map(a).collect();
            let cfg = xone_chainspec::V2Config {
                max_protector_nodes: mp,
                max_observer_nodes: mo,
                ..Default::default()
            };
            let (p, o) = tiered::tiers(&cfg, &pool);
            let np = (mp as usize).min(pool.len());
            let no = (mo as usize).min(pool.len() - np);
            prop_assert_eq!(p, pool[..np].to_vec());
            prop_assert_eq!(o, pool[np..np + no].to_vec());
            Ok(())
        })
        .unwrap();
}
