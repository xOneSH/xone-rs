//! The devnet verify precompiles ML-DSA-65 (0x0113) and SLH-DSA-SHA2-128s (0x0115) run on
//! the evm2 backend as on revm. Needs both features:
//! `cargo test -p xone-evm --features evm2-backend,pq-devnet --test evm2_pq_devnet`.
//!
//! - the executing and warm sets of a `pq_devnet` row hold both addresses on both engines, and a row
//!   without the flag (every named network but QNet from its `pqBlock` 1) holds neither;
//! - for each precompile, a matrix of inputs (valid, tampered key, signature and message, a longer
//!   message, short, empty, zero and 0xff filled, the other algorithm's input) at plenty of gas,
//!   the exact charge, one gas short, base minus one, 1 and 0 ends the same on both engines:
//!   status, gas used and output;
//! - the same contract call through `api::run_tx_on` (the block path) gives the same result and
//!   state diff on both engines, and the valid input stores a success with output 1.
#![cfg(all(feature = "evm2-backend", feature = "pq-devnet"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::disallowed_methods
)] // integration test: a panic is the failure report

use alloy_primitives::{hex, keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use evm2::evm::precompile::PrecompileProvider;
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_evm::{
    api::{run_tx_on, AccountView, Engine, State, TxInput},
    evm2_precompiles::{call, XdcEvm2Precompiles},
    precompiles::{row, Outcome, PrecompileRow},
    spec::{rules, XdcBlock, BASEFEE_OPCODE_WITHOUT_HEADER_FEE},
};

const PQ_VERIFY: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01,
]);
const MLDSA: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x13,
]);
const SLH: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x15,
]);
const MLDSA_TSV: &str = include_str!("../../../labs/pq/testdata/bor-2516/mldsa65.tsv");
const SLH_TSV: &str = include_str!("../../../labs/pq/testdata/bor-2516/slhdsa-sha2-128s.tsv");

struct Alg {
    name: &'static str,
    addr: Address,
    pk: usize,
    fixed: usize,
    base: u64,
    tsv: &'static str,
    /// Bor row of a valid signature over a non-empty message.
    valid_row: &'static str,
}

const ALGS: [Alg; 2] = [
    Alg {
        name: "ML-DSA-65",
        addr: MLDSA,
        pk: 1952,
        fixed: 1952 + 3309,
        base: 16_000,
        tsv: MLDSA_TSV,
        valid_row: "apple-se-hello_world",
    },
    Alg {
        name: "SLH-DSA-SHA2-128s",
        addr: SLH,
        pk: 32,
        fixed: 32 + 7_856,
        base: 60_000,
        tsv: SLH_TSV,
        valid_row: "selfgen-circl-00033_0",
    },
];

fn bor(tsv: &str, name: &str) -> Vec<u8> {
    tsv.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .find(|l| l.split('\t').next() == Some(name))
        .map(|l| hex::decode(l.split('\t').nth(2).unwrap()).unwrap())
        .unwrap_or_else(|| panic!("no row {name}"))
}

fn net(pq: bool) -> ChainSpec {
    let mut spec = Network::Net2040.spec();
    spec.set_pq_devnet(pq);
    spec
}

fn devnet_row(pq: bool) -> PrecompileRow {
    let spec = net(pq);
    row(&spec, &rules(&spec, 19_800).unwrap(), 19_800)
}

fn flip(v: &[u8], at: usize) -> Vec<u8> {
    let mut v = v.to_vec();
    v[at] ^= 1;
    v
}

/// The named input cases of one algorithm.
fn cases(a: &Alg, other_valid: &[u8]) -> Vec<(&'static str, Vec<u8>)> {
    let valid = bor(a.tsv, a.valid_row);
    assert!(valid.len() > a.fixed, "a non-empty message");
    let mut long = valid.clone();
    long.extend(std::iter::repeat_n(0x5a, 4_099));
    let mut cut = valid.clone();
    cut.truncate(a.fixed);
    vec![
        ("valid", valid.clone()),
        ("tampered key", flip(&valid, 5)),
        ("tampered signature", flip(&valid, a.pk + 10)),
        ("tampered message", flip(&valid, valid.len() - 1)),
        ("valid sig, longer message", long),
        ("valid sig, message cut to empty", cut),
        ("short by one byte", valid[..a.fixed - 1].to_vec()),
        ("half of key and signature", valid[..a.fixed / 2].to_vec()),
        ("one byte", vec![1]),
        ("empty", vec![]),
        ("zeros, fixed length", vec![0; a.fixed]),
        ("0xff, fixed length plus message", vec![0xff; a.fixed + 40]),
        ("other algorithm's valid input", other_valid.to_vec()),
    ]
}

fn limits(plenty: &Outcome, base: u64) -> Vec<u64> {
    let mut l = vec![1 << 30, 0, 1, base - 1, base];
    if let Outcome::Success(g, _) = plenty {
        l.extend([*g, g - 1, g + 1]);
    }
    l.sort_unstable();
    l.dedup();
    l
}

fn big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

#[test]
fn absent_without_the_flag_on_both_engines_present_with_it() {
    for pq in [false, true] {
        let r = devnet_row(pq);
        let p = XdcEvm2Precompiles::new(&r).unwrap();
        let mut warm = evm2::evm::PrewarmSet::new();
        p.warm_addresses(&mut warm);
        for a in [MLDSA, SLH] {
            assert_eq!(r.executing().contains(&a), pq, "revm executing {a}");
            assert_eq!(r.warm().contains(&a), pq, "revm warm {a}");
            assert_eq!(p.contains(&a), pq, "evm2 executing {a}");
            assert_eq!(warm.is_warm(&a), pq, "evm2 warm {a}");
            assert_eq!(r.call(&a, &[], 1 << 30).is_some(), pq);
            assert_eq!(call(&r, &a, &[], 1 << 30).is_some(), pq);
        }
        let revm: std::collections::BTreeSet<_> = r.executing();
        let evm2: std::collections::BTreeSet<_> = p.addresses().into_iter().collect();
        assert_eq!(revm, evm2, "executing set, pq={pq}");
        let evm2_warm: std::collections::BTreeSet<_> = p.warm().into_iter().collect();
        assert_eq!(r.warm(), evm2_warm, "warm set, pq={pq}");
    }
    // a named network never sets the flag, so neither engine has the precompiles there, except
    // QNet (chain 5051) from its pqBlock 1, where both engines run exactly 0x0113 and 0x0115;
    // the height and the set are literals so a change to QNet's row fails here
    const QNET_PQ_BLOCK: u64 = 1;
    let mut qnet_live = 0;
    for net in Network::ALL {
        let spec = net.spec();
        for h in [QNET_PQ_BLOCK - 1, QNET_PQ_BLOCK, 19_800] {
            let Ok(ru) = rules(&spec, h) else { continue };
            let want = net == Network::Qnet && h >= QNET_PQ_BLOCK;
            let r = row(&spec, &ru, h);
            let p = XdcEvm2Precompiles::new(&r).unwrap();
            assert_eq!(r.pq_devnet, want, "{} at {h}", net.name());
            for a in [MLDSA, SLH] {
                assert_eq!(
                    r.executing().contains(&a),
                    want,
                    "revm {a} {} at {h}",
                    net.name()
                );
                assert_eq!(p.contains(&a), want, "evm2 {a} {} at {h}", net.name());
                assert_eq!(r.call(&a, &[], 1 << 30).is_some(), want, "revm call {a}");
                assert_eq!(call(&r, &a, &[], 1 << 30).is_some(), want, "evm2 call {a}");
            }
            // nothing else in the 0x0100..=0x01ff range runs there besides P256VERIFY (0x0100)
            let pq: std::collections::BTreeSet<_> = r
                .executing()
                .into_iter()
                .filter(|a| a[18] == 0x01 && a[..18].iter().all(|b| *b == 0) && a[19] != 0)
                .collect();
            let want_set: std::collections::BTreeSet<_> = if want {
                // QNet also runs the generic `PQ_VERIFY` at 0x0101 from its `pqVerifyBlock` 1
                [PQ_VERIFY, MLDSA, SLH].into_iter().collect()
            } else {
                std::collections::BTreeSet::new()
            };
            assert_eq!(pq, want_set, "{} at {h}", net.name());
            qnet_live += usize::from(want);
        }
    }
    assert_eq!(qnet_live, 2, "QNet rows from pqBlock checked");
}

/// `pqBlock` gates both precompiles per block on both engines: at `pqBlock` 1800 they are
/// absent at block 1799 and a valid ML-DSA-65 input verifies at block 1800.
#[test]
fn pq_block_gates_the_precompiles_per_block_on_both_engines() {
    big_stack(|| {
        let mut spec = Network::Net2040.spec();
        spec.pq_block = ForkBlock::At(1800);
        spec.pq_consensus_block = ForkBlock::At(2700);
        let valid = bor(MLDSA_TSV, ALGS[0].valid_row);
        for (n, on) in [(1799, false), (1800, true)] {
            let r = row(&spec, &rules(&spec, n).unwrap(), n);
            let p = XdcEvm2Precompiles::new(&r).unwrap();
            for a in [MLDSA, SLH] {
                assert_eq!(r.executing().contains(&a), on, "revm {a} at {n}");
                assert_eq!(p.contains(&a), on, "evm2 {a} at {n}");
            }
            let (x, y) = (
                r.call(&MLDSA, &valid, 1 << 30),
                call(&r, &MLDSA, &valid, 1 << 30),
            );
            assert_eq!(x, y, "revm vs evm2 at {n}");
            assert_eq!(
                matches!(&x, Some(Outcome::Success(_, o)) if o[31] == 1),
                on,
                "valid input at {n}: {x:?}"
            );
        }
    });
}

#[test]
fn every_input_and_gas_limit_ends_the_same_on_both_engines() {
    big_stack(|| {
        let r = devnet_row(true);
        let valid: Vec<Vec<u8>> = ALGS.iter().map(|a| bor(a.tsv, a.valid_row)).collect();
        let (mut n, mut ones, mut halts) = (0, 0, 0);
        for (i, a) in ALGS.iter().enumerate() {
            for (case, input) in cases(a, &valid[1 - i]) {
                let plenty = r.call(&a.addr, &input, 1 << 30).unwrap();
                // never a revert; a success is a 32-byte word of 0 or 1
                let Outcome::Success(gas, out) = &plenty else {
                    panic!("{} {case}: {plenty:?}", a.name)
                };
                let words = u64::try_from(input.len().saturating_sub(a.fixed))
                    .unwrap()
                    .div_ceil(32);
                assert_eq!(*gas, a.base + 6 * words, "{} {case} gas", a.name);
                assert_eq!(out.len(), 32, "{} {case}", a.name);
                assert!(out[..31].iter().all(|b| *b == 0), "{} {case}", a.name);
                // only the untouched signature verifies
                assert_eq!(out[31], u8::from(case == "valid"), "{} {case}", a.name);
                for g in limits(&plenty, a.base) {
                    let (x, y) = (r.call(&a.addr, &input, g), call(&r, &a.addr, &input, g));
                    assert_eq!(x, y, "{} {case} at gas {g}: revm vs evm2", a.name);
                    n += 1;
                    ones += usize::from(matches!(&x, Some(Outcome::Success(_, o)) if o[31] == 1));
                    halts += usize::from(x == Some(Outcome::Halt));
                }
            }
        }
        eprintln!("{n} calls agree ({ones} verify, {halts} out of gas)");
        assert!(ones >= 2 && halts >= 10, "{ones} {halts}");
    });
}

#[test]
fn every_bor_row_ends_the_same_on_both_engines() {
    big_stack(|| {
        let r = devnet_row(true);
        let mut n = 0;
        for a in &ALGS {
            for l in a
                .tsv
                .lines()
                .filter(|l| !l.starts_with('#') && !l.is_empty())
            {
                let mut c = l.split('\t');
                let (name, want, input) = (c.next().unwrap(), c.next().unwrap(), c.next().unwrap());
                let input = hex::decode(input).unwrap();
                let (x, y) = (
                    r.call(&a.addr, &input, 1 << 30),
                    call(&r, &a.addr, &input, 1 << 30),
                );
                assert_eq!(x, y, "{} {name}", a.name);
                let Some(Outcome::Success(_, out)) = x else {
                    panic!("{name}")
                };
                assert_eq!(out[31].to_string(), want, "{} {name}", a.name);
                n += 1;
            }
        }
        eprintln!("{n} Bor rows agree");
        assert!(n >= 30);
    });
}

// ---- the block path: a contract calls the precompile through run_tx_on ----

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
}

impl State for &mut Mem {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.accounts.get(&a).cloned())
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self.code.get(&h).cloned().unwrap_or_default())
    }
    fn storage(&mut self, _: Address, _: U256) -> Result<U256, Infallible> {
        Ok(U256::ZERO)
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

const SENDER: Address = Address::with_last_byte(0xa1);
const CONTRACT: Address = Address::with_last_byte(0xc1);

/// CALL `target` with `gas` and the calldata; slot 0 = success, slot 1 = keccak of the return
/// data, slot 2 = its size.
fn caller_code(target: Address, gas: u32) -> Vec<u8> {
    let mut c = vec![0x36, 0x60, 0, 0x60, 0, 0x37];
    c.extend([0x60, 0, 0x60, 0, 0x36, 0x60, 0, 0x60, 0, 0x73]);
    c.extend(target.0);
    c.push(0x62);
    c.extend(&gas.to_be_bytes()[1..]);
    c.push(0xf1);
    c.extend([0x60, 0, 0x55, 0x3d, 0x60, 2, 0x55]);
    c.extend([0x3d, 0x60, 0, 0x60, 0, 0x3e]);
    c.extend([0x3d, 0x60, 0, 0x20, 0x60, 1, 0x55, 0x00]);
    c
}

fn world(target: Address, gas: u32) -> Mem {
    let mut m = Mem::default();
    m.accounts.insert(
        SENDER,
        AccountView {
            balance: U256::from(10u64).pow(U256::from(21)),
            code_hash: KECCAK256_EMPTY,
            ..Default::default()
        },
    );
    let code = Bytes::from(caller_code(target, gas));
    let code_hash = keccak256(&code);
    m.code.insert(code_hash, code);
    m.accounts.insert(
        CONTRACT,
        AccountView {
            code_hash,
            ..Default::default()
        },
    );
    m
}

#[test]
fn a_block_transaction_calling_the_precompile_ends_the_same_on_both_engines() {
    big_stack(|| {
        let spec = net(true);
        let mut ru = rules(&spec, 19_800).unwrap();
        ru.fee_to_owner = false; // not on evm2 yet; every other rule is the network's
        let block = XdcBlock {
            number: 19_800,
            gas_limit: 30_000_000,
            difficulty: U256::from(1),
            base_fee: Some(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
            ..Default::default()
        };
        let r = row(&spec, &ru, 19_800);
        let valid: Vec<Vec<u8>> = ALGS.iter().map(|a| bor(a.tsv, a.valid_row)).collect();
        let (mut n, mut verified, mut failed_calls) = (0, 0, 0);
        for (i, a) in ALGS.iter().enumerate() {
            for (case, input) in cases(a, &valid[1 - i]) {
                let Some(Outcome::Success(used, _)) = r.call(&a.addr, &input, 1 << 30) else {
                    panic!("{case}")
                };
                let used = u32::try_from(used).unwrap();
                for gas in [1_000_000u32, used, used - 1, 5_000] {
                    let tx = TxInput {
                        caller: SENDER,
                        to: Some(CONTRACT),
                        gas_limit: 5_000_000,
                        gas_price: u128::from(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
                        data: Bytes::from(input.clone()),
                        ..Default::default()
                    };
                    let run = |e| {
                        run_tx_on(
                            e,
                            &mut world(a.addr, gas),
                            &spec,
                            ru.clone(),
                            &block,
                            None,
                            [],
                            &tx,
                        )
                        .unwrap_or_else(|e| panic!("{} {case} {gas}: {e:?}", a.name))
                    };
                    let ((x, dx), (y, dy)) = (run(Engine::Revm), run(Engine::Evm2));
                    let key = |r: &xone_evm::api::ExecResult| {
                        (
                            r.gas_used,
                            r.execution_gas,
                            r.state_gas,
                            r.success,
                            r.created,
                            r.logs.clone(),
                        )
                    };
                    assert_eq!(key(&x), key(&y), "{} {case} gas {gas}: result", a.name);
                    assert_eq!(dx, dy, "{} {case} gas {gas}: state diff", a.name);
                    let slots = &dx.get(&CONTRACT).expect("contract written").slots;
                    let ok = slots.get(&U256::ZERO) == Some(&U256::from(1));
                    if ok && case == "valid" {
                        // returned the 32-byte word 1
                        assert_eq!(slots.get(&U256::from(2)), Some(&U256::from(32)));
                        let mut one = [0u8; 32];
                        one[31] = 1;
                        assert_eq!(
                            slots.get(&U256::from(1)),
                            Some(&U256::from_be_bytes(keccak256(one).0))
                        );
                        verified += 1;
                    }
                    failed_calls += usize::from(!ok);
                    n += 1;
                }
            }
        }
        eprintln!("{n} transactions agree ({verified} verified a signature, {failed_calls} calls ran out of gas)");
        assert!(
            verified >= 4 && failed_calls >= 10,
            "{verified} {failed_calls}"
        );
    });
}

/// The list a node serves is what evm2 adds for the flag, as it is for revm.
#[test]
fn the_listed_precompiles_are_what_evm2_adds_for_the_flag() {
    let evm2 = |pq: bool| -> std::collections::BTreeSet<Address> {
        let r = devnet_row(pq);
        XdcEvm2Precompiles::new(&r)
            .unwrap()
            .addresses()
            .into_iter()
            .collect()
    };
    let (off, on) = (evm2(false), evm2(true));
    let listed: std::collections::BTreeSet<Address> = devnet_row(true)
        .pq_verify_precompiles()
        .iter()
        .map(|v| v.address)
        .collect();
    assert_eq!(listed, [MLDSA, SLH].into());
    assert_eq!(
        on.difference(&off)
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        listed
    );
    assert!(devnet_row(false).pq_verify_precompiles().is_empty());
}
