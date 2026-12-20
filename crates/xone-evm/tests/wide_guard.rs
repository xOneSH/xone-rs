#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)] // integration test: a panic is the failure report
//! Proof that the option-D guard (`xone_evm::wide_guard`) never lets a 256-bit engine commit a
//! transaction whose result differs from geth-XDC's wide-balance semantics.
//!
//! Two models run the same operations from the same state:
//!
//! * `Geth`: true balances (512-bit), a credit above 2^264-1 faults the transaction, CanTransfer
//!   on the true balance, BALANCE returns the value mod 2^256 (geth-XDC `GetBalance`).
//! * `Narrow`: the evm2 1.0.0 balance arithmetic. `transfer` subtracts with `checked_sub` and
//!   credits with `saturating_add` (`evm/state/mod.rs:758`), a create endowment and `add_balance`
//!   (fee, refund, SELFDESTRUCT beneficiary) use `wrapping_add` (`:822`, `account.rs:576`).
//!   Loaded accounts stay loaded across a revert, as evm2's overlay does.
//!
//! The claim checked: whenever the two differ (end state, any BALANCE read, or a geth fault),
//! `route` returns `Err`. The rows are the cases the wide-balance issue names, at the boundaries
//! 2^256-1, 2^256 and 2^264-1, a seeded random sweep, the geth-XDC oracle matrix
//! (`conformance/vectors/wide-balance/vectors/matrix.json`), and three weakened guards that must miss, which
//! shows each part of the guard is needed and that the checks here can fail.

use alloy_primitives::{Address, U256, U512};
use serde::Deserialize;
use std::collections::BTreeMap;
use xone_evm::wide_guard::{conservation, headroom, route, start_sum, Touched, WideTrigger};

fn wide(v: U256) -> U512 {
    U512::from_limbs_slice(v.as_limbs())
}
fn low(v: U512) -> U256 {
    U256::from_limbs_slice(&v.as_limbs()[..4])
}
fn p2(n: usize) -> U512 {
    U512::from(1u8) << n
}
fn a(n: u8) -> Address {
    Address::with_last_byte(n)
}

#[derive(Debug, Clone, Copy)]
enum Op {
    /// CALL with value: fails (no state change) if `from` cannot pay.
    Call {
        from: u8,
        to: u8,
        value: U256,
    },
    /// CREATE/CREATE2 endowment into `to`, which may already hold a balance.
    Create {
        from: u8,
        to: u8,
        value: U256,
    },
    /// SELFDESTRUCT of `from` to `to`; `from == to` burns the balance (pre-Cancun rule).
    SelfDestruct {
        from: u8,
        to: u8,
    },
    /// Buy gas from `payer`, credit the fee to `coinbase` (fee, or refund when `payer` is the
    /// coinbase's counterpart); a payer that cannot pay leaves both unchanged.
    Fee {
        payer: u8,
        coinbase: u8,
        amount: U256,
    },
    /// Destroy value (a burned base fee or blob fee on Ethereum rules).
    Burn {
        from: u8,
        amount: U256,
    },
    /// BALANCE / SELFBALANCE.
    Read {
        who: u8,
    },
    Enter,
    Revert,
    Exit,
}

#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    fault: bool,
    end: BTreeMap<u8, U512>,
    reads: Vec<U256>,
}

/// geth-XDC reference.
fn run_geth(init: &BTreeMap<u8, U512>, ops: &[Op]) -> Outcome {
    let max = p2(264) - U512::from(1u8);
    let mut bal = init.clone();
    let mut stack: Vec<BTreeMap<u8, U512>> = Vec::new();
    let mut reads = Vec::new();
    let get = |b: &BTreeMap<u8, U512>, k: u8| b.get(&k).copied().unwrap_or_default();
    for op in ops {
        let ok = match *op {
            Op::Call { from, to, value } | Op::Create { from, to, value } => {
                let v = wide(value);
                if get(&bal, from) >= v {
                    let f = get(&bal, from) - v;
                    bal.insert(from, f);
                    let t = get(&bal, to) + v;
                    bal.insert(to, t);
                    t <= max
                } else {
                    true
                }
            }
            Op::SelfDestruct { from, to } => {
                let v = get(&bal, from);
                bal.insert(from, U512::ZERO);
                if from != to {
                    let t = get(&bal, to) + v;
                    bal.insert(to, t);
                    t <= max
                } else {
                    true
                }
            }
            Op::Fee {
                payer,
                coinbase,
                amount,
            } => {
                let v = wide(amount);
                if get(&bal, payer) >= v {
                    let f = get(&bal, payer) - v;
                    bal.insert(payer, f);
                    let t = get(&bal, coinbase) + v;
                    bal.insert(coinbase, t);
                    t <= max
                } else {
                    true
                }
            }
            Op::Burn { from, amount } => {
                let v = wide(amount);
                if get(&bal, from) >= v {
                    let f = get(&bal, from) - v;
                    bal.insert(from, f);
                }
                true
            }
            Op::Read { who } => {
                reads.push(low(get(&bal, who)));
                true
            }
            Op::Enter => {
                stack.push(bal.clone());
                true
            }
            Op::Revert => {
                if let Some(s) = stack.pop() {
                    bal = s;
                }
                true
            }
            Op::Exit => {
                stack.pop();
                true
            }
        };
        if !ok {
            return Outcome {
                fault: true,
                end: init.clone(),
                reads,
            };
        }
    }
    Outcome {
        fault: false,
        end: bal,
        reads,
    }
}

struct NarrowRun {
    outcome: Outcome,
    touched: Vec<Touched>,
    /// Accounts whose end balance differs from their start: what a changed-only set would see.
    changed: Vec<Touched>,
    burned: U256,
}

/// evm2 1.0.0 balance arithmetic. The engine loads the low part of a wide account.
struct Narrow<'i> {
    init: &'i BTreeMap<u8, U512>,
    bal: BTreeMap<u8, U256>,
    /// The loaded set with tx-start balances; a revert does not shrink it, as in evm2's overlay.
    start: BTreeMap<u8, U256>,
    burned: U256,
}

impl Narrow<'_> {
    fn load(&mut self, k: u8) -> U256 {
        let init = self.init;
        let v = *self
            .bal
            .entry(k)
            .or_insert_with(|| low(init.get(&k).copied().unwrap_or_default()));
        self.start.entry(k).or_insert(v);
        v
    }
    /// Debit `from` and credit `to` with `credit`, both loaded first; `false` if `from` cannot
    /// pay (low part only, as evm2 checks).
    fn move_value(&mut self, from: u8, to: u8, v: U256, credit: fn(U256, U256) -> U256) {
        self.load(from);
        self.load(to);
        let f = self.bal[&from];
        if let Some(nf) = f.checked_sub(v) {
            self.bal.insert(from, nf);
            let t = self.bal[&to];
            self.bal.insert(to, credit(t, v));
        }
    }
}

fn run_narrow(init: &BTreeMap<u8, U512>, ops: &[Op]) -> NarrowRun {
    let mut n = Narrow {
        init,
        bal: BTreeMap::new(),
        start: BTreeMap::new(),
        burned: U256::ZERO,
    };
    let mut stack: Vec<(BTreeMap<u8, U256>, U256)> = Vec::new();
    let mut reads = Vec::new();
    for op in ops {
        match *op {
            Op::Call { from, to, value } => n.move_value(from, to, value, U256::saturating_add),
            Op::Create { from, to, value } => n.move_value(from, to, value, U256::wrapping_add),
            Op::Fee {
                payer,
                coinbase,
                amount,
            } => n.move_value(payer, coinbase, amount, U256::wrapping_add),
            Op::SelfDestruct { from, to } => {
                let f = n.load(from);
                n.load(to);
                n.bal.insert(from, U256::ZERO);
                if from == to {
                    n.burned = n.burned.wrapping_add(f);
                } else {
                    let t = n.bal[&to];
                    n.bal.insert(to, t.wrapping_add(f));
                }
            }
            Op::Burn { from, amount } => {
                let f = n.load(from);
                if let Some(nf) = f.checked_sub(amount) {
                    n.bal.insert(from, nf);
                    n.burned = n.burned.wrapping_add(amount);
                }
            }
            Op::Read { who } => reads.push(n.load(who)),
            Op::Enter => stack.push((n.bal.clone(), n.burned)),
            Op::Revert => {
                if let Some((snap, b)) = stack.pop() {
                    // An account first loaded inside the frame goes back to its loaded value
                    // but stays in the loaded set.
                    let keys: Vec<u8> = n.bal.keys().copied().collect();
                    for k in keys {
                        let v = snap.get(&k).copied().unwrap_or(n.start[&k]);
                        n.bal.insert(k, v);
                    }
                    n.burned = b;
                }
            }
            Op::Exit => {
                stack.pop();
            }
        }
    }
    let touched: Vec<Touched> = n
        .start
        .iter()
        .map(|(k, s)| Touched {
            address: a(*k),
            start: *s,
            end: n.bal[k],
        })
        .collect();
    let changed = touched
        .iter()
        .copied()
        .filter(|t| t.start != t.end)
        .collect();
    // The state after commit: the engine writes back only accounts it changed.
    let mut end: BTreeMap<u8, U512> = init.clone();
    for t in &touched {
        if t.start != t.end {
            end.insert(t.address.0[19], wide(t.end));
        }
    }
    NarrowRun {
        outcome: Outcome {
            fault: false,
            end,
            reads,
        },
        touched,
        changed,
        burned: n.burned,
    }
}

/// Compare end states over the union of keys (absent means zero).
fn differs(g: &Outcome, n: &Outcome) -> bool {
    if g.fault != n.fault || g.reads != n.reads {
        return true;
    }
    let keys: std::collections::BTreeSet<u8> = g.end.keys().chain(n.end.keys()).copied().collect();
    keys.into_iter().any(|k| {
        g.end.get(&k).copied().unwrap_or_default() != n.end.get(&k).copied().unwrap_or_default()
    })
}

struct Verdict {
    differs: bool,
    route: Result<(), WideTrigger>,
}

fn judge(init: &BTreeMap<u8, U512>, ops: &[Op]) -> (Verdict, NarrowRun) {
    let g = run_geth(init, ops);
    let n = run_narrow(init, ops);
    let is_wide = |x: &Address| init.iter().any(|(k, v)| a(*k) == *x && *v >= p2(256));
    let r = route(&n.touched, is_wide, n.burned);
    (
        Verdict {
            differs: differs(&g, &n.outcome),
            route: r,
        },
        n,
    )
}

fn st(rows: &[(u8, U512)]) -> BTreeMap<u8, U512> {
    rows.iter().copied().collect()
}
fn u(v: u64) -> U256 {
    U256::from(v)
}
fn max256() -> U512 {
    p2(256) - U512::from(1u8)
}
fn max264() -> U512 {
    p2(264) - U512::from(1u8)
}

/// A named row: name, state, ops, whether geth and the narrow engine must differ.
type Row = (&'static str, BTreeMap<u8, U512>, Vec<Op>, bool);

fn named() -> Vec<Row> {
    let m = U256::MAX;
    vec![
        (
            "max256_transfer_out_is_exact",
            st(&[(1, max256())]),
            vec![
                Op::Call {
                    from: 1,
                    to: 2,
                    value: u(7),
                },
                Op::Read { who: 1 },
            ],
            false,
        ),
        (
            "max256_receives_one_saturates",
            st(&[(1, max256()), (2, U512::from(1u8))]),
            vec![Op::Call {
                from: 2,
                to: 1,
                value: u(1),
            }],
            true,
        ),
        (
            "max256_receives_in_reverted_frame_read_differs",
            st(&[(1, max256()), (2, U512::from(1u8))]),
            vec![
                Op::Enter,
                Op::Call {
                    from: 2,
                    to: 1,
                    value: u(1),
                },
                Op::Read { who: 1 },
                Op::Revert,
            ],
            true,
        ),
        (
            "two_pow_256_on_load_transfer_out",
            st(&[(1, p2(256))]),
            vec![Op::Call {
                from: 1,
                to: 2,
                value: u(1),
            }],
            true,
        ),
        (
            "two_pow_256_can_transfer_on_true_balance",
            st(&[(1, p2(256))]),
            vec![Op::Call {
                from: 1,
                to: 2,
                value: m,
            }],
            true,
        ),
        (
            "wide_read_only_is_flagged_anyway",
            st(&[(1, p2(256) + U512::from(5u8)), (2, U512::from(1u8))]),
            vec![Op::Read { who: 1 }],
            false,
        ),
        (
            "max264_credit_faults_in_geth",
            st(&[(1, max264()), (2, U512::from(1u8))]),
            vec![Op::Call {
                from: 2,
                to: 1,
                value: u(1),
            }],
            true,
        ),
        (
            "max264_transfer_out",
            st(&[(1, max264())]),
            vec![Op::Call {
                from: 1,
                to: 2,
                value: u(1),
            }],
            true,
        ),
        (
            "create_endowment_into_funded_address_wraps",
            st(&[(1, U512::from(1u8)), (3, max256())]),
            vec![Op::Create {
                from: 1,
                to: 3,
                value: u(1),
            }],
            true,
        ),
        (
            "create_endowment_small_is_exact",
            st(&[(1, U512::from(1_000_000u64))]),
            vec![Op::Create {
                from: 1,
                to: 3,
                value: u(5000),
            }],
            false,
        ),
        (
            "selfdestruct_to_max256_wraps",
            st(&[(1, U512::from(2u8)), (2, max256())]),
            vec![Op::SelfDestruct { from: 1, to: 2 }],
            true,
        ),
        (
            "selfdestruct_wide_contract_moves_low_part_only",
            st(&[(1, p2(256) + U512::from(9u8))]),
            vec![Op::SelfDestruct { from: 1, to: 2 }],
            true,
        ),
        (
            "selfdestruct_to_self_burn_is_exact",
            st(&[(1, U512::from(77u8)), (2, U512::from(1u8))]),
            vec![Op::SelfDestruct { from: 1, to: 1 }, Op::Read { who: 1 }],
            false,
        ),
        (
            "fee_to_max256_coinbase_wraps",
            st(&[(1, U512::from(100u8)), (9, max256())]),
            vec![Op::Fee {
                payer: 1,
                coinbase: 9,
                amount: u(21),
            }],
            true,
        ),
        (
            "fee_refund_crosses_up",
            st(&[(1, max256() - U512::from(10u8)), (9, U512::from(50u8))]),
            vec![Op::Fee {
                payer: 9,
                coinbase: 1,
                amount: u(11),
            }],
            true,
        ),
        (
            "fee_small_is_exact",
            st(&[(1, U512::from(10u64.pow(18))), (9, U512::from(5u8))]),
            vec![Op::Fee {
                payer: 1,
                coinbase: 9,
                amount: u(21_000),
            }],
            false,
        ),
        (
            "value_call_nested_revert_is_exact",
            st(&[(1, U512::from(1000u64)), (2, U512::from(3u8))]),
            vec![
                Op::Enter,
                Op::Call {
                    from: 1,
                    to: 2,
                    value: u(10),
                },
                Op::Enter,
                Op::Call {
                    from: 2,
                    to: 3,
                    value: u(13),
                },
                Op::Revert,
                Op::Exit,
                Op::Read { who: 2 },
            ],
            false,
        ),
        (
            "burn_is_exact",
            st(&[(1, U512::from(1000u64))]),
            vec![Op::Burn {
                from: 1,
                amount: u(10),
            }],
            false,
        ),
    ]
}

#[test]
fn named_rows_never_miss() {
    for (name, init, ops, want_diff) in named() {
        let (v, _) = judge(&init, &ops);
        assert_eq!(v.differs, want_diff, "{name}: model expectation");
        if v.differs {
            assert!(v.route.is_err(), "{name}: guard missed a difference");
        }
    }
}

#[test]
fn narrow_rows_are_accepted() {
    // The guard is not "always fall back": the exact rows that hold no wide account and less
    // than 2^256 in total are committed from the 256-bit engine.
    for (name, init, ops, want_diff) in named() {
        let total = init.values().fold(U512::ZERO, |s, v| s + *v);
        if !want_diff && total < p2(256) {
            let (v, _) = judge(&init, &ops);
            assert_eq!(v.route, Ok(()), "{name}");
        }
    }
}

#[test]
fn every_trigger_fires_on_its_row() {
    let rows = named();
    let get = |n: &str| rows.iter().find(|r| r.0 == n).unwrap();
    let r = get("two_pow_256_on_load_transfer_out");
    assert_eq!(
        judge(&r.1, &r.2).0.route,
        Err(WideTrigger::WideAccount(a(1)))
    );
    let r = get("max256_receives_one_saturates");
    assert_eq!(judge(&r.1, &r.2).0.route, Err(WideTrigger::Headroom));
}

/// Mutant 1: conservation without headroom. The read inside the reverted frame differs, the end
/// state is conserved, so it passes.
#[test]
fn conservation_alone_misses_an_overflow_in_a_reverted_frame() {
    let rows = named();
    let r = rows
        .iter()
        .find(|r| r.0 == "max256_receives_in_reverted_frame_read_differs")
        .unwrap();
    let (v, n) = judge(&r.1, &r.2);
    assert!(v.differs);
    assert_eq!(conservation(&n.touched, n.burned), Ok(()));
    assert_eq!(v.route, Err(WideTrigger::Headroom));
}

/// Mutant 2: the guard fed only the accounts whose balance changed. After the revert nothing
/// changed, so it sees an empty set.
#[test]
fn changed_only_set_misses_an_overflow_in_a_reverted_frame() {
    let rows = named();
    let r = rows
        .iter()
        .find(|r| r.0 == "max256_receives_in_reverted_frame_read_differs")
        .unwrap();
    let (v, n) = judge(&r.1, &r.2);
    assert!(v.differs);
    assert!(n.changed.is_empty());
    assert_eq!(route(&n.changed, |_| false, n.burned), Ok(()));
    assert!(route(&n.touched, |_| false, n.burned).is_err());
}

/// Mutant 3: headroom off by one (accepts a sum of exactly 2^256).
#[test]
fn headroom_off_by_one_misses_the_boundary() {
    let rows = named();
    let r = rows
        .iter()
        .find(|r| r.0 == "max256_receives_in_reverted_frame_read_differs")
        .unwrap();
    let (v, n) = judge(&r.1, &r.2);
    assert!(v.differs);
    assert_eq!(start_sum(&n.touched), p2(256));
    let mutant_accepts =
        start_sum(&n.touched) <= p2(256) && conservation(&n.touched, n.burned).is_ok();
    assert!(mutant_accepts);
    assert_eq!(headroom(&n.touched), Err(WideTrigger::Headroom));
}

/// xorshift64*, fixed seed: the same cases on every run.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn pick<T: Copy>(&mut self, xs: &[T]) -> T {
        xs[(self.next() % xs.len() as u64) as usize]
    }
}

#[test]
fn seeded_sweep_never_misses() {
    let balances = [
        U512::ZERO,
        U512::from(1u8),
        U512::from(10u64.pow(18)),
        p2(255),
        max256() - U512::from(1u8),
        max256(),
        p2(256),
        p2(256) + U512::from(1u8),
        p2(260),
        max264(),
    ];
    let values = [
        U256::ZERO,
        u(1),
        u(2),
        U256::from(10u64.pow(18)),
        U256::from(1) << 255,
        U256::MAX - u(1),
        U256::MAX,
    ];
    let accts = [1u8, 2, 3, 4];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let (mut accepted, mut flagged, mut diffs) = (0u64, 0u64, 0u64);
    for case in 0..100_000u64 {
        let mut init = BTreeMap::new();
        for k in accts {
            // Mostly narrow small balances so that accepted cases are common.
            let b = if rng.next().is_multiple_of(3) {
                rng.pick(&balances)
            } else {
                U512::from(rng.next() % 1_000_000)
            };
            init.insert(k, b);
        }
        let mut ops = Vec::new();
        for _ in 0..(1 + rng.next() % 8) {
            let (x, y) = (rng.pick(&accts), rng.pick(&accts));
            let v = if rng.next().is_multiple_of(2) {
                rng.pick(&values)
            } else {
                u(rng.next() % 1_000_000)
            };
            ops.push(match rng.next() % 9 {
                0 => Op::Call {
                    from: x,
                    to: y,
                    value: v,
                },
                1 => Op::Create {
                    from: x,
                    to: y,
                    value: v,
                },
                2 => Op::SelfDestruct { from: x, to: y },
                3 => Op::Fee {
                    payer: x,
                    coinbase: y,
                    amount: v,
                },
                4 => Op::Burn { from: x, amount: v },
                5 => Op::Read { who: x },
                6 => Op::Enter,
                7 => Op::Revert,
                _ => Op::Exit,
            });
        }
        let (v, _) = judge(&init, &ops);
        if v.differs {
            diffs += 1;
            assert!(v.route.is_err(), "case {case}: miss: {init:?} {ops:?}");
        }
        if v.route.is_ok() {
            accepted += 1;
        } else {
            flagged += 1;
        }
    }
    eprintln!("seeded sweep: 100000 cases, {accepted} accepted, {flagged} flagged, {diffs} differ");
    assert!(accepted > 10_000 && diffs > 1_000, "degenerate sweep");
}

#[derive(Deserialize)]
struct MatrixAcct {
    balance: String,
}
#[derive(Deserialize)]
struct MatrixOp {
    op: String,
    #[serde(default)]
    coinbase: String,
}
#[derive(Deserialize)]
struct MatrixOut {
    #[serde(default)]
    r#true: String,
}
#[derive(Deserialize)]
struct MatrixExpect {
    accounts: BTreeMap<String, MatrixOut>,
}
#[derive(Deserialize)]
struct MatrixRow {
    id: String,
    accounts: BTreeMap<String, MatrixAcct>,
    ops: Vec<MatrixOp>,
    expect: MatrixExpect,
}

fn parse(s: &str) -> U512 {
    let h = s.trim_start_matches("0x");
    if h.is_empty() {
        U512::ZERO
    } else {
        U512::from_str_radix(h, 16).unwrap()
    }
}

/// The geth-XDC oracle rows that run transactions. The guard sees every account of the row (a
/// superset of what the transaction loads, which can only make it stricter). Every row where
/// geth starts or ends with a balance of 2^256 or more must be flagged before execution, by
/// check 1 or 2; a row that is not flagged must end narrow in geth.
#[test]
fn oracle_matrix_rows_are_flagged() {
    let rows: Vec<MatrixRow> = serde_json::from_str(include_str!(
        "../../../conformance/vectors/wide-balance/vectors/matrix.json"
    ))
    .unwrap();
    let (mut tx_rows, mut wide_rows, mut flagged) = (0, 0, 0);
    for row in &rows {
        if !row.ops.iter().all(|o| o.op == "tx") {
            continue; // statedb rows (block reward, journal ops) run outside the EVM
        }
        tx_rows += 1;
        let mut touched: BTreeMap<Address, U512> = row
            .accounts
            .iter()
            .map(|(k, v)| (k.parse().unwrap(), parse(&v.balance)))
            .collect();
        for o in &row.ops {
            if !o.coinbase.is_empty() {
                touched.entry(o.coinbase.parse().unwrap()).or_default();
            }
        }
        let rows_in: Vec<Touched> = touched
            .iter()
            .map(|(k, v)| Touched {
                address: *k,
                start: low(*v),
                end: low(*v),
            })
            .collect();
        let pre_wide = touched.values().any(|v| *v >= p2(256));
        let is_wide = |x: &Address| touched.get(x).is_some_and(|v| *v >= p2(256));
        let post_wide = row
            .expect
            .accounts
            .values()
            .any(|o| parse(&o.r#true) >= p2(256));
        let pre =
            xone_evm::wide_guard::wide_account(&rows_in, is_wide).and_then(|()| headroom(&rows_in));
        if pre_wide || post_wide {
            wide_rows += 1;
            assert!(pre.is_err(), "{}: wide in geth but not flagged", row.id);
        }
        if pre.is_err() {
            flagged += 1;
        } else {
            assert!(!post_wide, "{}", row.id);
        }
    }
    eprintln!(
        "oracle matrix: {tx_rows} tx rows, {wide_rows} touch 2^256+ in geth, {flagged} flagged"
    );
    assert!(tx_rows >= 30 && wide_rows > 0);
}
