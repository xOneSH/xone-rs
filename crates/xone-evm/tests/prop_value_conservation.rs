#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)] // integration test: a panic is the failure report; PROPTEST_CASES sets the depth
//! Conservation property: a transaction never creates value and loses it only by the burn rule.
//! At gas price zero (no fee, no tip) the sum of the true balances of every account never rises
//! over any generated transaction, on every engine, and it stays exact wherever the value flow is
//! known to avoid an account the transaction destroyed (see [`exact`]). One contract may hold a
//! wide balance (2^256 or more) under `wide_balance_fix` (the custom-genesis row; the built-in
//! networks keep geth-XDC's low-256-bit SELFDESTRUCT, which loses the high part), so a value moved
//! as its low 256 bits only is lost here.
//!
//! The bug class: revm dropped a SELFDESTRUCT inside a writable STATICCALL, so the
//! destroyed balance existed twice, and a wide contract's SELFDESTRUCT moved
//! only its low 256 bits. Three cases in four come from the shared generator; the fourth has the
//! STATICCALL shape: an early block (before `TIPXDCXCancellationFee`, so a STATICCALL is writable), A
//! STATICCALLs B and B ends in SELFDESTRUCT. With the `api::finish` filter of the STATICCALL fix
//! reverted fresh runs fail. The fix's other half (the block overlay's `Changed::touched`,
//! engine.rs) is not on this path; the xone-executor test
//! `a_callee_destroyed_in_a_writable_staticcall_is_deleted_by_the_block` covers it.
//! `the_exact_check_covers_most_generated_cases` measures how many cases get the equality check.
//!
//! Cases: 64 by default; `PROPTEST_CASES` raises it (nightly profile: 5000).

#[path = "support/gen.rs"]
mod gen;
use alloy_primitives::{aliases::U512, Address, U256};
use gen::{case, op_push, prestate, run_priced, snippet, terminator, Case, Mem, Out, B};
use proptest::prelude::*;
use std::collections::BTreeSet;
use xone_evm::api::Engine;
use xone_primitives::WideBalance;

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .map(|s| s.parse().expect("PROPTEST_CASES is a number"))
        .unwrap_or(64)
}

fn wide_u512(w: &WideBalance) -> U512 {
    U512::from_be_slice(&w.to_be_bytes())
}

/// The instructions of `code` as the EVM decodes them: each opcode with its PUSH immediate (`None`
/// for a non-PUSH). PUSH data is skipped, so a 0xf1 inside a PUSH is not a CALL; a jump cannot land
/// in PUSH data, so this is every instruction that can run. A PUSH cut short by the end of the
/// code reads as zero-padded, as the EVM reads it.
fn instructions(code: &[u8]) -> Vec<(u8, Option<U256>)> {
    let mut out = Vec::new();
    let mut pc = 0;
    while pc < code.len() {
        let op = code[pc];
        if (0x60..=0x7f).contains(&op) {
            let n = usize::from(op - 0x5f);
            let mut word = [0u8; 32];
            let data = &code[pc + 1..code.len().min(pc + 1 + n)];
            word[32 - n..32 - n + data.len()].copy_from_slice(data);
            out.push((op, Some(U256::from_be_bytes(word))));
            pc += 1 + n;
        } else {
            out.push((op, None));
            pc += 1;
        }
    }
    out
}

/// Whether no value can be burned, so the total must stay exact. Value burns only when it lands
/// on an account this transaction destroyed: a SELFDESTRUCT naming its own account, or value sent
/// (by SELFDESTRUCT, CALL or CALLCODE) to an account after it self-destructed. Only A and B can
/// self-destruct (the empty account, the coinbase and precompiles have no code; created contracts
/// run a fixed init code without SELFDESTRUCT), and only when code holding a SELFDESTRUCT runs as
/// them: A runs its own code, B's through a DELEGATECALL or CALLCODE; B runs its own code (A's
/// under an EIP-7702 delegation), A's through a DELEGATECALL or CALLCODE. So the total is exact
/// when no account that can die is paid: every SELFDESTRUCT names a pushed beneficiary that cannot
/// die, every CALL pushes a zero value or a target that cannot die, every CALLCODE pushes a zero
/// value. An unknown operand counts as paying one that can die. A necessary-condition predicate:
/// it says when value may be lost, not how much.
fn exact(c: &Case) -> bool {
    let a = instructions(&c.a);
    let b = if c.b_delegates {
        a.clone()
    } else {
        instructions(&c.b)
    };
    let has = |ins: &[(u8, Option<U256>)], ops: &[u8]| ins.iter().any(|(op, _)| ops.contains(op));
    let borrows = [0xf2, 0xf4];
    let mut sinks = Vec::new();
    if has(&a, &[0xff]) || (has(&b, &[0xff]) && has(&a, &borrows)) {
        sinks.push(U256::from_be_slice(gen::A.as_slice()));
    }
    if has(&b, &[0xff]) || (has(&a, &[0xff]) && has(&b, &borrows)) {
        sinks.push(U256::from_be_slice(B.as_slice()));
    }
    let pays_no_sink = |ins: &[(u8, Option<U256>)]| {
        // the value pushed `back` instructions before index `i` (0 = the one just before)
        let pushed = |i: usize, back: usize| {
            i.checked_sub(back + 1)
                .and_then(|k| ins.get(k))
                .and_then(|(_, v)| *v)
        };
        ins.iter().enumerate().all(|(i, (op, _))| match op {
            // SELFDESTRUCT: beneficiary on top
            0xff => pushed(i, 0).is_some_and(|t| !sinks.contains(&t)),
            // CALL: gas, target, value from the top (the last three pushes)
            0xf1 => match (pushed(i, 1), pushed(i, 2)) {
                (Some(t), Some(v)) => v.is_zero() || !sinks.contains(&t),
                _ => false,
            },
            0xf2 => pushed(i, 2).is_some_and(|v| v.is_zero()),
            _ => true,
        })
    };
    sinks.is_empty() || (pays_no_sink(&a) && pays_no_sink(&b))
}

/// The STATICCALL shape: an early block, where a STATICCALL neither touches its callee nor runs
/// read-only; A STATICCALLs B with 0xffff gas, and B ends in `PUSH1 <beneficiary> SELFDESTRUCT`
/// (A, an empty account, the coinbase or a precompile).
fn staticcall_selfdestruct_case() -> impl Strategy<Value = Case> {
    (
        prop::sample::select(vec![
            xone_chainspec::Network::Apothem,
            xone_chainspec::Network::Mainnet,
        ]),
        1u64..100,
        prop::collection::vec(snippet(), 0..2),
        prop::collection::vec(snippet(), 0..2),
        prop_oneof![3 => Just(vec![0x00]), 1 => terminator()],
        prop::collection::vec(snippet(), 0..2),
        prop::sample::select(vec![0xe1u8, 0xcb, 0xc1, 0x01, 0x04, 0x09]),
        (0u64..3, 0u64..3, 1_000_000u64..5_000_000),
    )
        .prop_map(
            |(network, n, pre, post, end, b_pre, to, (value, a_balance, gas_limit))| {
                let call = op_push(
                    &[
                        U256::from(0xffff),
                        U256::from_be_slice(B.as_slice()),
                        U256::ZERO,
                        U256::ZERO,
                        U256::ZERO,
                        U256::ZERO,
                    ],
                    &[0xfa, 0x60, 0x40, 0x52],
                );
                Case {
                    network,
                    n,
                    a: [pre.concat(), call, post.concat(), end].concat(),
                    b: [b_pre.concat(), vec![0x60, to, 0xff]].concat(),
                    b_delegates: false,
                    slots: vec![],
                    value,
                    gas_limit,
                    eip1559: false,
                    create: false,
                    calldata: vec![],
                    a_balance,
                }
            },
        )
}

/// The sum of every true balance: the prestate, or the prestate with the diff applied.
fn total(pre: &Mem, wide: &[(Address, WideBalance)], out: Option<&Out>) -> U512 {
    let pre_of = |a: &Address| {
        wide.iter()
            .find(|(x, _)| x == a)
            .map(|(_, w)| wide_u512(w))
            .unwrap_or_else(|| U512::from(pre.accounts[a].balance))
    };
    let diff = match out {
        Some(Ok((_, d))) => Some(d),
        _ => None,
    };
    let mut all: BTreeSet<Address> = pre.accounts.keys().copied().collect();
    if let Some(d) = diff {
        all.extend(d.keys().copied());
    }
    all.iter()
        .map(|a| match diff.and_then(|d| d.get(a)) {
            Some(x) if x.deleted => U512::ZERO,
            Some(x) => x
                .wide
                .as_ref()
                .map(wide_u512)
                .unwrap_or_else(|| U512::from(x.balance)),
            None if pre.accounts.contains_key(a) => pre_of(a),
            None => U512::ZERO,
        })
        .fold(U512::ZERO, |s, v| s + v)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), max_shrink_iters: 2_000, ..ProptestConfig::default() })]

    #[test]
    fn a_transaction_never_creates_value_and_loses_it_only_by_the_burn_rule(
        mut c in prop_oneof![3 => case(), 1 => staticcall_selfdestruct_case()],
        wide_b in any::<bool>(),
    ) {
        prop_assume!(xone_evm::spec::rules(&c.network.spec(), c.n).is_ok());
        let exact = exact(&c);
        c.eip1559 = false;
        // B's true balance is 2^256 + 7: its view balance (the low 256 bits) stays 7
        let wide: Vec<(Address, WideBalance)> = if wide_b {
            vec![(B, WideBalance::from(U256::MAX).checked_add(U256::from(8)).unwrap())]
        } else {
            vec![]
        };
        let pre = prestate(&c);
        let before = total(&pre, &wide, None);
        // (engine, refused) for every engine that ran the transaction (not `unsupported`)
        let mut ran: Vec<(Engine, bool)> = Vec::new();
        for engine in [Engine::Revm, Engine::Evm2].into_iter().filter(|e| e.built()) {
            let (out, fallback) = run_priced(engine, &c, 0, &wide, wide_b);
            // every narrow balance is far below 2^256: evm2 must keep its own result, so the
            // engine checked here is the one named
            prop_assert!(wide_b || fallback.is_none(), "{:?} handed a narrow-balance tx to revm: {:?}", engine, fallback);
            if let Err(m) = &out {
                prop_assert!(m.starts_with("rejected") || m.starts_with("unsupported"), "{:?}: {}", engine, m);
                if m.starts_with("rejected") {
                    ran.push((engine, true));
                }
                continue;
            }
            ran.push((engine, false));
            let after = total(&pre, &wide, Some(&out));
            // value is never created; it is never lost either unless it can land on a destroyed account
            prop_assert!(after <= before, "{:?} created value: {} -> {} (wide hand-over: {:?})", engine, before, after, fallback);
            if exact {
                prop_assert_eq!(after, before, "{:?} lost value (wide hand-over: {:?})", engine, fallback);
            }
        }
        if let [(_, revm), (_, evm2)] = ran[..] {
            prop_assert_eq!(revm, evm2, "revm and evm2 disagree on refusing the transaction");
        }
    }
}

/// The share of generated cases (that run at their height) whose total is checked for equality,
/// for the shared generator and for the property's mix; the loss half bites only there.
#[test]
fn the_exact_check_covers_most_generated_cases() {
    use proptest::{strategy::ValueTree, test_runner::TestRunner};
    let share = |s: proptest::strategy::BoxedStrategy<Case>| {
        let mut runner = TestRunner::deterministic();
        let (mut runs, mut exacts) = (0u32, 0u32);
        while runs < 4_000 {
            let c = s.new_tree(&mut runner).unwrap().current();
            if xone_evm::spec::rules(&c.network.spec(), c.n).is_ok() {
                runs += 1;
                exacts += u32::from(exact(&c));
            }
        }
        f64::from(exacts) / f64::from(runs)
    };
    let shared = share(case().boxed());
    let mixed = share(prop_oneof![3 => case(), 1 => staticcall_selfdestruct_case()].boxed());
    eprintln!("exact share: shared generator {shared:.3}, property mix {mixed:.3}");
    assert!(
        shared >= 0.7 && mixed >= 0.7,
        "exact share: shared {shared:.3}, mix {mixed:.3}"
    );
}
