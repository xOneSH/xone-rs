//! Devnet-only SLH-DSA-SHA2-128s verify at 0x0115 (feature `pq-devnet`): live only in a row that
//! sets `pq_devnet`, which `row()` sets from the chain-spec `pqBlock` (never on a named network
//! but QNet, chain 5051, where it is block 1). Vectors: the Bor subset in
//! `labs/pq/testdata/bor-2516` (`pk ++ sig ++ msg`, empty context). The rule crates may not read
//! the environment, so the full Bor file (76 rows without the ACVP ones) runs by pointing `VECTORS`
//! at a TSV made by `subset.py --all`. Run with `--features pq-devnet`.

#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{hex, Address};
use xone_chainspec::Network;
use xone_evm::{
    precompiles::{row, Outcome, PrecompileRow},
    spec::rules,
};

const ADDR: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x15,
]);
const FIXED: usize = 32 + 7_856;
const VECTORS: &str = include_str!("../../../labs/pq/testdata/bor-2516/slhdsa-sha2-128s.tsv");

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

fn word(ok: bool) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[31] = u8::from(ok);
    w
}

fn call(r: &PrecompileRow, input: &[u8]) -> (u64, [u8; 32]) {
    let Some(Outcome::Success(gas, out)) = r.call(&ADDR, input, 1 << 30) else {
        panic!("not a success");
    };
    (gas, out.as_ref().try_into().unwrap())
}

fn rows() -> Vec<(String, bool, Vec<u8>)> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let mut c = l.split('\t');
            let (n, want, input) = (c.next().unwrap(), c.next().unwrap(), c.next().unwrap());
            (n.to_owned(), want == "1", hex::decode(input).unwrap())
        })
        .collect()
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
}

#[test]
fn bor_vectors_give_one_with_gas_and_every_tamper_gives_zero() {
    let r = devnet();
    let rows = rows();
    assert!(rows.len() >= 8, "{} rows", rows.len());
    for (name, want, input) in &rows {
        let msg = u64::try_from(input.len() - FIXED).unwrap();
        let (gas, out) = call(&r, input);
        assert_eq!(out, word(*want), "{name}");
        assert_eq!(gas, 60_000 + 6 * msg.div_ceil(32), "{name} gas");
        if *want {
            // A flipped bit in the key, the signature, the message, or a cut input must give 0.
            for at in [0, 32 + 3, FIXED - 1, FIXED] {
                if at < input.len() {
                    let mut bad = input.clone();
                    bad[at] ^= 1;
                    assert_eq!(call(&r, &bad).1, word(false), "{name}: flip at {at}");
                }
            }
            assert_eq!(call(&r, &input[..FIXED - 1]).1, word(false), "{name}: cut");
        }
    }
}

#[test]
fn short_or_empty_input_is_zero_and_gas_is_checked_first() {
    let r = devnet();
    for input in [vec![], vec![0u8; FIXED - 1], vec![0u8; FIXED]] {
        assert_eq!(call(&r, &input), (60_000, word(false)));
    }
    assert!(matches!(r.call(&ADDR, &[], 59_999), Some(Outcome::Halt)));
}
