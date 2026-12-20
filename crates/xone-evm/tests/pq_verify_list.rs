//! The list of PQ verify precompiles of a precompile row (`PrecompileRow::pq_verify_precompiles`)
//! equals what the executor runs: on every network row, with the row flag `pq_devnet` on and off,
//! the listed addresses are exactly the PQ verify addresses (0x0026, 0x0101, 0x0113, 0x0114,
//! 0x0115) the row executes, which include 0x0101 from `pqVerifyBlock` and the fixed verifiers
//! from `pqFixedVerifyBlock`, not only what the `pq_devnet` flag adds.
//! Without feature `pq-devnet` the list is empty and the flag adds nothing. Run both ways:
//! `cargo test -p xone-evm --test pq_verify_list` and the same with `--features pq-devnet`.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report

use alloy_primitives::Address;
use std::collections::BTreeSet;
use xone_chainspec::Network;
use xone_evm::{
    precompiles::{row, PrecompileRow},
    spec::rules,
};

const MLDSA: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x13,
]);
const SLH: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x15,
]);

/// Every named network at blocks before, at and after its fork rows (QNet has `pqBlock` 1).
fn rows() -> Vec<(String, PrecompileRow)> {
    let mut out = Vec::new();
    for net in Network::ALL {
        let spec = net.spec();
        for n in [0, 1, 1_800, 1_801, 19_800, 80_000_000, 120_000_000] {
            let r = row(&spec, &rules(&spec, n).unwrap(), n);
            out.push((format!("{} block {n}", net.name()), r));
        }
    }
    out
}

fn listed(r: &PrecompileRow) -> BTreeSet<Address> {
    r.pq_verify_precompiles()
        .iter()
        .map(|v| v.address)
        .collect()
}

/// The addresses the flag `pq_devnet` adds to the executing set, and to the warm set.
fn added(r: &PrecompileRow) -> (BTreeSet<Address>, BTreeSet<Address>) {
    let off = PrecompileRow {
        pq_devnet: false,
        ..*r
    };
    (
        r.executing()
            .difference(&off.executing())
            .copied()
            .collect(),
        r.warm().difference(&off.warm()).copied().collect(),
    )
}

/// Every PQ verify precompile address this build knows.
const PQ_VERIFY_ADDRESSES: [Address; 5] = [
    Address::new([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x26,
    ]),
    PQ_VERIFY_0101,
    MLDSA,
    Address::new([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x14,
    ]),
    SLH,
];

const PQ_VERIFY_0101: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01,
]);

/// The PQ verify addresses the row executes.
fn executed_pq(r: &PrecompileRow) -> BTreeSet<Address> {
    let exec = r.executing();
    PQ_VERIFY_ADDRESSES
        .into_iter()
        .filter(|a| exec.contains(a))
        .collect()
}

#[test]
fn the_list_is_every_pq_verify_precompile_the_executor_runs_on_every_network_row() {
    let rows = rows();
    assert_eq!(rows.len(), 6 * 7);
    for (name, r) in rows {
        for flag in [false, true] {
            let r = PrecompileRow {
                pq_devnet: flag,
                ..r
            };
            let want = if cfg!(feature = "pq-devnet") {
                executed_pq(&r)
            } else {
                BTreeSet::new()
            };
            assert_eq!(listed(&r), want, "{name}, flag {flag}");
            // the flag `pq_devnet` alone adds 0x0113 and 0x0115 to the executing and warm sets
            let by_flag: BTreeSet<Address> = if cfg!(feature = "pq-devnet") && flag {
                [MLDSA, SLH].into()
            } else {
                BTreeSet::new()
            };
            assert_eq!(
                added(&r),
                (by_flag.clone(), by_flag.clone()),
                "{name}, flag {flag}"
            );
            for a in &want {
                assert!(r.call(a, &[], 1 << 30).is_some(), "{name}: {a}");
            }
        }
    }
}

/// Only QNet has the flag from its own row, from block 1; chains 50 and 51 never.
#[test]
fn only_qnet_lists_a_verifier_from_its_own_row() {
    for (name, r) in rows() {
        let qnet_active = name.starts_with("qnet") && !matches!(name.as_str(), "qnet block 0");
        // a build without the feature has no QNet row
        assert_eq!(
            r.pq_devnet,
            qnet_active && cfg!(feature = "pq-devnet"),
            "{name}"
        );
        let n = r.pq_verify_precompiles().len();
        // QNet also runs the generic 0x0101 PQ_VERIFY from `pqVerifyBlock` 1
        assert_eq!(
            n,
            if cfg!(feature = "pq-devnet") && qnet_active {
                3
            } else {
                0
            },
            "{name}"
        );
    }
}

#[cfg(feature = "pq-devnet")]
mod with_feature {
    use super::*;
    use xone_evm::precompiles::Outcome;

    /// A call with a message of `words` words after the key and signature: the gas it charges.
    fn charged(r: &PrecompileRow, a: Address, fixed: usize, msg: usize) -> u64 {
        match r.call(&a, &vec![0u8; fixed + msg], 1 << 30) {
            Some(Outcome::Success(gas, _)) => gas,
            other => panic!("not a success: {other:?}"),
        }
    }

    #[test]
    fn each_entry_states_the_sizes_and_gas_the_precompile_charges() {
        let spec = Network::Net2040.spec();
        let r = PrecompileRow {
            pq_devnet: true,
            ..row(&spec, &rules(&spec, 19_800).unwrap(), 19_800)
        };
        let list = r.pq_verify_precompiles();
        let got: Vec<_> = list
            .iter()
            .map(|v| {
                (
                    v.name,
                    v.address,
                    v.scheme_id,
                    v.public_key,
                    v.signature,
                    v.base_gas,
                    v.word_gas,
                    v.gas_is_placeholder,
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "VERIFY_MLDSA65",
                    MLDSA,
                    0x0002,
                    1_952,
                    3_309,
                    16_000,
                    6,
                    true
                ),
                (
                    "VERIFY_SLHDSA_SHA2_128S",
                    SLH,
                    0x0004,
                    32,
                    7_856,
                    60_000,
                    6,
                    true
                ),
            ]
        );
        for v in &list {
            let fixed = v.public_key + v.signature;
            assert_eq!(charged(&r, v.address, fixed, 0), v.base_gas, "{}", v.name);
            // a message of 32 bytes (a user operation hash), 116 bytes (the lab account's
            // tag, chain id, account address and hash) and 33 bytes
            for (msg, words) in [(32, 1), (116, 4), (33, 2)] {
                assert_eq!(
                    charged(&r, v.address, fixed, msg),
                    v.base_gas + words * v.word_gas,
                    "{} with a message of {msg} bytes",
                    v.name
                );
            }
        }
    }
}

// ---- qnet lists every PQ_VERIFY precompile it executes ----
#[cfg(feature = "pq-devnet")]
#[test]
fn hunt_h44_qnet_lists_every_pq_verify_precompile_it_executes() {
    let spec = Network::Qnet.spec();
    let r = row(&spec, &rules(&spec, 1_000).unwrap(), 1_000);
    let exec = r.executing();
    let list = listed(&r);
    assert!(
        exec.contains(&PQ_VERIFY_0101),
        "sanity: 0x0101 PQ_VERIFY runs on qnet"
    );
    assert!(
        list.contains(&PQ_VERIFY_0101),
        "eth_getPqPrecompiles must list the active 0x0101 PQ_VERIFY precompile (docs/pq/builders.md)"
    );
    let e = r
        .pq_verify_precompiles()
        .into_iter()
        .find(|v| v.address == PQ_VERIFY_0101)
        .unwrap();
    assert_eq!(e.name, "PQ_VERIFY");
    assert_eq!(
        e.input,
        "abi.encode(uint256 schemeId, bytes publicKey, bytes message, bytes signature)"
    );
    assert_eq!((e.base_gas, e.word_gas), (0, 6));
    // before pqVerifyBlock / pqBlock nothing is listed
    let r0 = row(&spec, &rules(&spec, 0).unwrap(), 0);
    assert!(listed(&r0).is_empty());
}

/// A row with `pq_fixed_verify` lists 0x0026 and 0x0114 with their fixed layouts and fixed gas.
#[cfg(feature = "pq-devnet")]
#[test]
fn fixed_layout_verifiers_are_listed_when_pq_fixed_verify_is_on() {
    let spec = Network::Net2040.spec();
    let base = row(&spec, &rules(&spec, 19_800).unwrap(), 19_800);
    let r = PrecompileRow {
        pq_devnet: true,
        pq_fixed_verify: true,
        ..base
    };
    let list = r.pq_verify_precompiles();
    assert_eq!(listed(&r), executed_pq(&r));
    let got: Vec<_> = list
        .iter()
        .map(|v| (v.name, v.base_gas, v.word_gas, v.input))
        .collect();
    assert_eq!(
        got,
        [
            (
                "VERIFY_MLDSA87",
                30_000,
                0,
                "message(32) || signature || publicKey"
            ),
            (
                "VERIFY_MLDSA65",
                16_000,
                6,
                "publicKey || signature || message"
            ),
            (
                "MLDSA44VERIFY",
                13_000,
                0,
                "publicKey || message(32) || signature"
            ),
            (
                "VERIFY_SLHDSA_SHA2_128S",
                60_000,
                6,
                "publicKey || signature || message"
            ),
        ]
    );
    // the fixed gas is what a call is charged
    for v in list.iter().filter(|v| v.word_gas == 0) {
        let len = if v.name == "VERIFY_MLDSA87" {
            32 + v.signature + v.public_key
        } else {
            v.public_key + 32 + v.signature
        };
        match r.call(&v.address, &vec![0u8; len], 1 << 30) {
            Some(xone_evm::precompiles::Outcome::Success(gas, _)) => {
                assert_eq!(gas, v.base_gas, "{}", v.name)
            }
            other => panic!("not a success: {other:?}"),
        }
    }
}
