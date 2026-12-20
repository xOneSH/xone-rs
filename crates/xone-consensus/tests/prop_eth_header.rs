#![allow(
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a panic is the failure signal"
)]
//! Property group P1a: post-Merge Ethereum header rules against an inline reference model.
//!
//! The model below is written from ethereum/execution-specs (`validate_header`,
//! `calculate_base_fee_per_gas`, `check_gas_limit`, `calculate_excess_blob_gas`,
//! `fake_exponential`) in unbounded-width (`U512`) arithmetic. It shares no code with
//! `verify::eth_header` or `xone_evm::basefee`. Each case builds a parent and a child the model
//! accepts, then applies at most one field mutation, and checks that `validate_header` and the
//! model give the same verdict. Fork schedules are drawn per fork (`Never` or a small block), so
//! out-of-order schedules occur; a fork includes every earlier one (the repo's cascade rule).
//!
//! Domain: parent gas limits below 2^62 (geth's `int64` gas-limit arithmetic and execution-specs
//! agree there), parent base fees around 1, 2^32, 2^64 - 2^61 and 2^64, excess blob gas up to
//! 40 × the update fraction.

use alloy_primitives::{B256, U256, U512};
use proptest::prelude::*;
use proptest::test_runner::TestRunner;
use xone_chainspec::{ChainSpec, EthereumNetwork, ForkBlock};
use xone_consensus::verify::{next_excess_blob_gas, validate_header, EMPTY_OMMERS};
use xone_primitives::Header;

const GAS_PER_BLOB: u64 = 1 << 17;
const BLOB_BASE_COST: u64 = 1 << 13;
const INITIAL_BASE_FEE: u64 = 1_000_000_000;

/// Fork flags at the child block, cascaded: a fork is on when it or any later fork is on.
#[derive(Debug, Clone, Copy)]
struct Forks {
    shanghai: bool,
    cancun: bool,
    prague: bool,
    osaka: bool,
    amsterdam: bool,
}

fn forks_at(rows: [ForkBlock; 5], n: u64) -> Forks {
    let on = |f: ForkBlock| matches!(f, ForkBlock::At(b) if n >= b);
    let mut f = [false; 5];
    for i in (0..5).rev() {
        f[i] = on(rows[i]) || f.get(i + 1).copied().unwrap_or(false);
    }
    Forks {
        shanghai: f[0],
        cancun: f[1],
        prague: f[2],
        osaka: f[3],
        amsterdam: f[4],
    }
}

fn wide(v: u64) -> U512 {
    U512::from(v)
}

fn u512(v: U256) -> U512 {
    U512::from_limbs_slice(v.as_limbs())
}

/// execution-specs `calculate_base_fee_per_gas`.
fn model_base_fee(parent: &Header) -> U512 {
    let Some(pf) = parent.base_fee.map(u512) else {
        return wide(INITIAL_BASE_FEE);
    };
    let target = parent.gas_limit / 2;
    let used = parent.gas_used;
    if used == target {
        pf
    } else if used > target {
        let d = pf * wide(used - target) / wide(target) / wide(8);
        pf + d.max(U512::from(1))
    } else {
        pf - pf * wide(target - used) / wide(target) / wide(8)
    }
}

/// execution-specs `check_gas_limit`.
fn model_gas_limit(parent_limit: u64, limit: u64) -> bool {
    let delta = parent_limit / 1024;
    let (p, l) = (u128::from(parent_limit), u128::from(limit));
    l < p + u128::from(delta) && l + u128::from(delta) > p && limit >= 5000
}

/// EIP-4844 `fake_exponential`.
fn fake_exponential(factor: u64, numerator: u64, denominator: u64) -> U512 {
    let (num, den) = (wide(numerator), wide(denominator));
    let (mut i, mut out, mut acc) = (1u64, U512::ZERO, wide(factor) * den);
    while acc > U512::ZERO {
        out += acc;
        acc = acc * num / (den * wide(i));
        i += 1;
    }
    out / den
}

/// execution-specs `calculate_excess_blob_gas` (Cancun, Prague, Osaka with EIP-7918).
fn model_excess_blob_gas(f: Forks, parent: &Header) -> u64 {
    let (target, max, fraction) = if f.prague {
        (6, 9, 5_007_716)
    } else {
        (3, 6, 3_338_477)
    };
    let excess = parent.excess_blob_gas.unwrap_or(0);
    let used = parent.blob_gas_used.unwrap_or(0);
    let target_gas = target * GAS_PER_BLOB;
    if excess + used < target_gas {
        return 0;
    }
    let parent_fee = parent.base_fee.map_or(U512::ZERO, u512);
    if f.osaka
        && wide(BLOB_BASE_COST) * parent_fee
            > wide(GAS_PER_BLOB) * fake_exponential(1, excess, fraction)
    {
        return excess + used * (max - target) / max;
    }
    excess + used - target_gas
}

/// The model's verdict on `h` as a child of `parent`.
fn model_valid(f: Forks, h: &Header, parent: &Header) -> bool {
    let parent_limit = if parent.base_fee.is_some() {
        parent.gas_limit
    } else {
        parent.gas_limit * 2
    };
    h.gas_limit <= 0x7fff_ffff_ffff_ffff
        && h.gas_used <= h.gas_limit
        && model_gas_limit(parent_limit, h.gas_limit)
        && h.base_fee.map(u512) == Some(model_base_fee(parent))
        && h.timestamp > parent.timestamp
        && h.difficulty.is_zero()
        && h.nonce.0 == [0u8; 8]
        && h.extra_data.len() <= 32
        && h.uncle_hash == EMPTY_OMMERS
        && f.shanghai == h.withdrawals_hash.is_some()
        && f.cancun == h.parent_beacon_root.is_some()
        && f.prague == h.requests_hash.is_some()
        && f.amsterdam == h.slot_number.is_some()
        && match (f.cancun, h.excess_blob_gas, h.blob_gas_used) {
            (false, None, None) => true,
            (true, Some(x), Some(u)) => {
                u % GAS_PER_BLOB == 0 && x == model_excess_blob_gas(f, parent)
            }
            _ => false,
        }
}

fn fork_row() -> impl Strategy<Value = ForkBlock> {
    prop_oneof![Just(ForkBlock::Never), (0u64..4).prop_map(ForkBlock::At)]
}

/// Base fees biased around the boundaries where clamping or truncation would show.
fn parent_fee() -> impl Strategy<Value = Option<U256>> {
    let near = |k: usize| (0u64..4).prop_map(move |d| Some((U256::from(1u8) << k) + U256::from(d)));
    prop_oneof![
        Just(None),
        (1u64..=u64::from(u32::MAX)).prop_map(|v| Some(U256::from(v))),
        (u64::MAX - (1 << 61)..=u64::MAX - (1 << 60)).prop_map(|v| Some(U256::from(v))),
        (0u64..8).prop_map(|d| Some(U256::from(u64::MAX - d))),
        near(32),
        near(64),
        near(128),
        (1u64..4).prop_map(|d| Some(U256::MAX - U256::from(d))),
    ]
}

#[derive(Debug, Clone)]
struct Case {
    rows: [ForkBlock; 5],
    parent: Header,
    mutation: u8,
    pick: u64,
}

fn case() -> impl Strategy<Value = Case> {
    (
        [fork_row(), fork_row(), fork_row(), fork_row(), fork_row()],
        0u64..5,
        5000u64..(1 << 40),
        any::<u64>(),
        parent_fee(),
        0u64..10,
        0u64..40,
        0u8..25,
        any::<u64>(),
    )
        .prop_map(
            |(rows, number, gas_limit, used_seed, base_fee, blobs, excess_mul, mutation, pick)| {
                let parent_forks = forks_at(rows, number);
                let cancun = parent_forks.cancun;
                let parent = Header {
                    number,
                    gas_limit,
                    gas_used: used_seed % (gas_limit + 1),
                    timestamp: 1_000 + number * 12,
                    base_fee,
                    uncle_hash: EMPTY_OMMERS,
                    layout: xone_primitives::HeaderLayout::Ethereum,
                    blob_gas_used: cancun.then_some(blobs * GAS_PER_BLOB),
                    excess_blob_gas: cancun.then_some(excess_mul * (pick % 5_007_716)),
                    ..Default::default()
                };
                Case {
                    rows,
                    parent,
                    mutation,
                    pick,
                }
            },
        )
}

fn spec_with(base: &ChainSpec, rows: [ForkBlock; 5]) -> ChainSpec {
    let mut s = base.clone();
    s.eip7910 = None;
    [s.shanghai, s.cancun, s.prague, s.osaka, s.amsterdam] = rows;
    s
}

/// A child the model accepts, then mutation `m` (0..=11 leave it alone).
fn child(f: Forks, p: &Header, m: u8, pick: u64) -> Header {
    let parent_limit = if p.base_fee.is_some() {
        p.gas_limit
    } else {
        p.gas_limit * 2
    };
    let base_fee = model_base_fee(p);
    let mut h = Header {
        number: p.number + 1,
        gas_limit: parent_limit,
        gas_used: pick % (parent_limit + 1),
        timestamp: p.timestamp + 12,
        base_fee: (base_fee <= u512(U256::MAX))
            .then(|| U256::from_limbs_slice(&base_fee.as_limbs()[..4])),
        uncle_hash: EMPTY_OMMERS,
        layout: xone_primitives::HeaderLayout::Ethereum,
        withdrawals_hash: f.shanghai.then_some(B256::with_last_byte(1)),
        parent_beacon_root: f.cancun.then_some(B256::ZERO),
        requests_hash: f.prague.then_some(B256::with_last_byte(2)),
        slot_number: f.amsterdam.then_some(7),
        blob_gas_used: f.cancun.then_some((pick % 7) * GAS_PER_BLOB),
        excess_blob_gas: f.cancun.then(|| model_excess_blob_gas(f, p)),
        ..Default::default()
    };
    let delta = parent_limit / 1024;
    let flip = |o: &mut Option<B256>| *o = if o.is_some() { None } else { Some(B256::ZERO) };
    match m {
        12 => h.gas_limit = parent_limit + delta - (pick % 2),
        13 => h.gas_limit = parent_limit - delta + (pick % 2),
        14 => h.gas_used = h.gas_limit + 1,
        15 => h.base_fee = h.base_fee.map(|b| b ^ U256::from(1 + pick % 2)),
        16 => h.base_fee = h.base_fee.map(|_| U256::from(u64::MAX)),
        17 => h.timestamp = p.timestamp,
        18 => flip(&mut h.withdrawals_hash),
        19 => flip(&mut h.parent_beacon_root),
        20 => flip(&mut h.requests_hash),
        21 => h.excess_blob_gas = Some(h.excess_blob_gas.unwrap_or(0) ^ GAS_PER_BLOB),
        22 => h.blob_gas_used = Some(h.blob_gas_used.unwrap_or(0) + 1 + pick % 2),
        23 => (h.blob_gas_used, h.excess_blob_gas) = (None, None),
        24 => {
            h.slot_number = if h.slot_number.is_some() {
                None
            } else {
                Some(1)
            }
        }
        _ => {}
    }
    h
}

/// The parent's base fee and the child's reference base fee both fit in 64 bits.
fn fee_in_u64(p: &Header) -> bool {
    let max = wide(u64::MAX);
    p.base_fee.is_none_or(|b| u512(b) <= max) && model_base_fee(p) <= max
}

fn check(base: &ChainSpec, c: &Case) -> Result<(), TestCaseError> {
    let spec = spec_with(base, c.rows);
    let f = forks_at(c.rows, c.parent.number + 1);
    let h = child(f, &c.parent, c.mutation, c.pick);
    let want = model_valid(f, &h, &c.parent);
    let have = validate_header(&spec, &h, &c.parent);
    prop_assert_eq!(have.is_ok(), want, "production {:?}, model {}", have, want);
    // a payload builder takes `excessBlobGas` from `next_excess_blob_gas`: it must be the value
    // the importer requires
    if f.cancun {
        prop_assert_eq!(
            next_excess_blob_gas(&spec, &c.parent, h.number, h.timestamp),
            model_excess_blob_gas(f, &c.parent),
            "builder excessBlobGas"
        );
    }
    Ok(())
}

/// Runs 4096 cases; `in_u64` picks the cases whose base fees fit in 64 bits, or the others.
fn run(in_u64: bool) {
    let base = EthereumNetwork::Hoodi.spec().expect("hoodi spec");
    let mut runner = TestRunner::new(ProptestConfig::with_cases(4096));
    let r = runner.run(&case(), |c| {
        if fee_in_u64(&c.parent) == in_u64 {
            check(&base, &c)?;
        }
        Ok(())
    });
    if let Err(e) = r {
        panic!("{e}");
    }
}

/// `validate_header` accepts a child exactly when the reference model does, for base fees
/// within 64 bits.
#[test]
fn eth_header_verdict_equals_reference() {
    run(true);
}

/// Decided rule: base fees stay in 64 bits. A parent base fee above `u64::MAX` is
/// refused, whatever the child carries, and the child's base fee saturates at `u64::MAX`.
/// This differs from execution-specs (unbounded integers) only from 18 ETH/gas on Ethereum
/// rules; XDC is unaffected (fixed tiered price), and alloy and reth also carry the base fee
/// as `u64`. See `spec/evm/eip1559-bundle.md`.
#[test]
fn eth_header_refuses_a_parent_fee_above_u64_and_saturates_the_child() {
    let base = EthereumNetwork::Hoodi.spec().expect("hoodi spec");
    let rows = [ForkBlock::At(0); 5];
    let spec = spec_with(&base, rows);
    let f = forks_at(rows, 6);
    let parent = |fee: U256| Header {
        number: 5,
        gas_limit: 30_000_000,
        gas_used: 30_000_000, // a full block: the true child fee is 12.5% above the parent's
        timestamp: 1_000,
        base_fee: Some(fee),
        uncle_hash: EMPTY_OMMERS,
        layout: xone_primitives::HeaderLayout::Ethereum,
        blob_gas_used: Some(0),
        excess_blob_gas: Some(0),
        ..Default::default()
    };
    let max = U256::from(u64::MAX);
    // a parent above 64 bits is refused, even for the child the reference accepts
    for fee in [
        max + U256::from(1),
        U256::from(1u8) << 128,
        U256::MAX - U256::from(1),
    ] {
        let p = parent(fee);
        let h = child(f, &p, 0, 0);
        assert!(validate_header(&spec, &h, &p).is_err(), "parent fee {fee}");
        let mut h = h;
        h.base_fee = Some(max);
        assert!(
            validate_header(&spec, &h, &p).is_err(),
            "parent fee {fee}, child u64::MAX"
        );
    }
    // a parent at u64::MAX: the reference fee is above 64 bits; the child at u64::MAX is
    // accepted and the child at the true fee is refused
    let p = parent(max);
    assert!(model_base_fee(&p) > wide(u64::MAX));
    let mut h = child(f, &p, 0, 0);
    assert!(
        validate_header(&spec, &h, &p).is_err(),
        "true fee above u64::MAX"
    );
    h.base_fee = Some(max);
    assert!(validate_header(&spec, &h, &p).is_ok(), "saturated child");
}
