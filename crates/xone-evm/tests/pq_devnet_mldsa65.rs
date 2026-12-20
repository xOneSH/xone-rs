//! Devnet-only ML-DSA-65 verify at 0x0113 (feature `pq-devnet`): live only in a row that sets
//! `pq_devnet`, which `row()` sets from the chain-spec `pqBlock` (never on a named network but
//! QNet, chain 5051, where it is block 1). Vectors: the Bor subset in `labs/pq/testdata/bor-2516`
//! (`pk ++ sig ++ msg`, empty context, expected 1 or 0) and the ML-DSA-65 rows of the committed
//! Wycheproof file `labs/pq/testdata/mldsa_wycheproof.tsv` (empty-context cases only; Wycheproof
//! cases with a context are the Bor `wycheproof-verify-*-ctx` rows, which must give 0).
//! Run with `--features pq-devnet`.
//!
//! The rule crates may not read the environment at run time, so the full Bor file (every row but
//! the ACVP ones) is picked at build time: set `XONE_PQ_DEVNET_BOR_MLDSA65_TSV` to the absolute
//! path of the `mldsa65.tsv` that `subset.py --all` writes, then run this test (a relative path
//! is read from `crates/xone-evm`, where the test runs).

#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{hex, Address};
use xone_chainspec::Network;
use xone_evm::{
    precompiles::{row, Outcome, PrecompileRow},
    spec::rules,
};

const ADDR: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x13,
]);
const VECTORS: &str = include_str!("../../../labs/pq/testdata/bor-2516/mldsa65.tsv");
const WYCHEPROOF: &str = include_str!("../../../labs/pq/testdata/mldsa_wycheproof.tsv");
const FIXED: usize = 1952 + 3309;

/// The committed Bor subset, or the file named by `XONE_PQ_DEVNET_BOR_MLDSA65_TSV` at build time.
fn bor_vectors() -> String {
    option_env!("XONE_PQ_DEVNET_BOR_MLDSA65_TSV").map_or_else(
        || VECTORS.to_owned(),
        |p| std::fs::read_to_string(p).expect("XONE_PQ_DEVNET_BOR_MLDSA65_TSV"),
    )
}

/// One call that must succeed: the gas charged and the 32-byte output.
fn call(r: &PrecompileRow, input: &[u8]) -> (u64, [u8; 32]) {
    let Some(Outcome::Success(gas, out)) = r.call(&ADDR, input, 1 << 30) else {
        panic!("not a success");
    };
    (gas, out.as_ref().try_into().unwrap())
}

fn word(ok: bool) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[31] = u8::from(ok);
    w
}

/// Devnet `VERIFY_MLDSA65` placeholder: 16,000 plus 6 per 32-byte message word.
fn gas_for(input: &[u8]) -> u64 {
    16_000
        + 6 * u64::try_from(input.len().saturating_sub(FIXED))
            .unwrap()
            .div_ceil(32)
}

fn osaka() -> PrecompileRow {
    let spec = Network::Net2040.spec();
    row(&spec, &rules(&spec, 19_800).unwrap(), 19_800)
}

fn devnet() -> PrecompileRow {
    PrecompileRow {
        pq_devnet: true,
        ..osaka()
    }
}

fn big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

/// QNet's `pqBlock` (chain 5051 genesis), a literal so a change to its row fails the test.
const QNET_PQ_BLOCK: u64 = 1;

#[test]
fn absent_in_every_network_row_and_without_the_flag() {
    assert!(!osaka().executing().contains(&ADDR));
    let mut qnet_live = 0;
    for net in Network::ALL {
        let spec = net.spec();
        for n in [
            0u64,
            1,
            QNET_PQ_BLOCK - 1,
            QNET_PQ_BLOCK,
            18_000,
            19_800,
            1 << 40,
        ] {
            if let Ok(r) = rules(&spec, n) {
                // absent on every named network row, except QNet from its pqBlock on
                let want = net == Network::Qnet && n >= QNET_PQ_BLOCK;
                let row = row(&spec, &r, n);
                assert_eq!(row.pq_devnet, want, "{} at {n}", net.name());
                assert_eq!(
                    row.executing().contains(&ADDR),
                    want,
                    "{} at {n}",
                    net.name()
                );
                qnet_live += usize::from(want);
            }
        }
    }
    assert_eq!(qnet_live, 5, "QNet rows from pqBlock checked");
    assert!(devnet().executing().contains(&ADDR));
    // Only the chain-spec flag of a custom devnet genesis puts it in the row
    let mut spec = Network::Devnet.spec();
    spec.set_pq_devnet(true);
    let r = rules(&spec, 1).unwrap();
    assert!(row(&spec, &r, 1).pq_devnet);
    assert!(row(&spec, &r, 1).executing().contains(&ADDR));
}

#[test]
fn bor_vectors_give_one_or_zero_and_never_revert() {
    big_stack(|| {
        let r = devnet();
        let (mut ones, mut n) = (0, 0);
        for l in bor_vectors()
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let mut c = l.split('\t');
            let (name, want, input) = (
                c.next().unwrap(),
                c.next().unwrap() == "1",
                c.next().unwrap(),
            );
            // Inputs shorter than pk ++ sig (wrong-length rows of the full set) pay the base.
            let input = hex::decode(input).unwrap();
            let (gas, out) = call(&r, &input);
            assert_eq!(out, word(want), "{name}");
            assert_eq!(gas, gas_for(&input), "{name} gas");
            ones += usize::from(want);
            n += 1;
        }
        assert!(n >= 20 && ones >= 10 && ones < n, "{ones} valid of {n}");
        eprintln!("bor mldsa65: {n} rows, {ones} valid, all match");
    });
}

#[test]
fn wycheproof_mldsa65_rows_give_expected_word_and_gas() {
    big_stack(|| {
        let r = devnet();
        let (mut ones, mut n) = (0, 0);
        for l in WYCHEPROOF
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let c: Vec<&str> = l.split('\t').collect();
            let [set, id, pk, msg, sig, result] = c[..] else {
                panic!("bad row: {} columns", c.len());
            };
            if set != "65" {
                continue;
            }
            let want = match result {
                "valid" => true,
                "invalid" => false,
                other => panic!("tcId {id}: unexpected result {other}"),
            };
            let input = [pk, sig, msg]
                .iter()
                .flat_map(|h| hex::decode(h).unwrap())
                .collect::<Vec<u8>>();
            let (gas, out) = call(&r, &input);
            assert_eq!(out, word(want), "tcId {id}");
            assert_eq!(gas, gas_for(&input), "tcId {id} gas");
            ones += usize::from(want);
            n += 1;
        }
        // Committed subset: 12 ML-DSA-65 rows, 5 valid (see wycheproof-tsv.py --subset).
        assert_eq!((n, ones), (12, 5), "wycheproof mldsa65 rows");
    });
}

#[test]
fn short_or_empty_input_is_zero_and_gas_is_checked_first() {
    let r = devnet();
    for input in [vec![], vec![0u8; 1952 + 3308], vec![0u8; 1952 + 3309]] {
        let Outcome::Success(gas, out) = r.call(&ADDR, &input, 100_000).unwrap() else {
            panic!("not a success");
        };
        assert_eq!((gas, out.as_ref()), (16_000, [0u8; 32].as_slice()));
    }
    assert!(matches!(r.call(&ADDR, &[], 15_999), Some(Outcome::Halt)));
}

/// `pq_devnet_verify`, the PQ part of a devnet type `0x50` transaction, gives the
/// precompile's answer on every full-length Bor row, and refuses any id but 0x0002 and 0x0004.
#[test]
fn tx_verify_agrees_with_the_precompile() {
    big_stack(|| {
        let r = devnet();
        let mut n = 0;
        for l in VECTORS
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            let input = hex::decode(l.split('\t').nth(2).unwrap()).unwrap();
            if input.len() < FIXED {
                continue;
            }
            let (pk, rest) = input.split_at(1952);
            let (sig, msg) = rest.split_at(3309);
            let ok = xone_evm::precompiles::pq_devnet_verify(0x0002, pk, msg, sig);
            assert_eq!(word(ok), call(&r, &input).1);
            assert!(!xone_evm::precompiles::pq_devnet_verify(
                0x0003, pk, msg, sig
            ));
            n += 1;
        }
        assert!(n >= 20, "{n}");
    });
}
