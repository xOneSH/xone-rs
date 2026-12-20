//! The evm2 precompile provider (`xone_evm::evm2_precompiles`) behaves as the revm one on
//! every precompile xOneRS runs, at every fork row of the built-in networks:
//!
//! - the executing and warmed sets and the gas of each precompile equal the geth-XDC oracle
//!   (`conformance/vectors/evm/precompiles.json`), as `vectors.rs` checks for revm;
//! - the 623-input backend corpus gives the digest recorded in `tests/data/precompile_backends.txt`;
//! - on every row, every address and a structured input set, a call ends the same way on both
//!   engines (status, gas, output) with plenty of gas, exactly enough gas, one gas short and none;
//! - the XDCx golden vectors (XDPoSChain, geth-XDC) run the same on both engines;
//! - a Bogota row runs EIP-8151 ECRECOVER.
//!
//! `cargo test -p xone-evm --features evm2-backend --test evm2_precompiles`.
#![cfg(feature = "evm2-backend")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    clippy::indexing_slicing
)] // integration test: a panic is the failure report

use alloy_primitives::{hex, Address, U256};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_evm::{
    evm2_precompiles::{call, XdcEvm2Precompiles},
    precompiles::{self, Outcome, PrecompileRow},
    spec,
};

#[path = "support/precompile_corpus.rs"]
mod precompile_corpus;
use precompile_corpus::{addr, corpus, g1_gen, g2_gen, prague_row, small_fp, Rng};

#[derive(Deserialize)]
struct File {
    pin: String,
    networks: BTreeMap<String, Net>,
    probes: BTreeMap<String, String>,
}
#[derive(Deserialize)]
struct Net {
    rows: Vec<PcRow>,
}
#[derive(Deserialize)]
struct PcRow {
    number: u64,
    active: Vec<String>,
    executing: Vec<Contract>,
}
#[derive(Deserialize)]
struct Contract {
    address: String,
    #[serde(rename = "gasProbe")]
    gas_probe: Option<u64>,
}

fn oracle() -> File {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/vectors/evm/precompiles.json"
    );
    let f: File = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert_eq!(f.pin, include_str!("../../../conformance/PIN").trim());
    f
}

/// The networks of `vectors.rs`: the built-in ones and devnet551 with EIP-1559 at genesis.
fn specs() -> Vec<(&'static str, ChainSpec)> {
    let mut at_genesis = Network::Devnet551.spec();
    at_genesis.eip1559 = ForkBlock::At(0);
    let mut v: Vec<_> = Network::ALL.iter().map(|n| (n.name(), n.spec())).collect();
    v.push(("devnet551-eip1559-at-0", at_genesis));
    v
}

fn addrs<'a>(v: impl IntoIterator<Item = &'a String>) -> BTreeSet<Address> {
    v.into_iter()
        .map(|a| Address::from_str(a).unwrap())
        .collect()
}

/// The devnet verify precompiles ML-DSA-65 (0x0113) and SLH-DSA-SHA2-128s (0x0115) that QNet runs
/// from its `pqBlock` in a `pq-devnet` build. geth-XDC has neither, so the oracle rows do not hold
/// them; they are added to the oracle's sets here, from literals (not from the chain spec), so
/// every other address still has to equal geth's and a change to QNet's row fails the test.
fn qnet_pq_verifiers(name: &str, n: u64) -> BTreeSet<Address> {
    const QNET_PQ_BLOCK: u64 = 1;
    if cfg!(feature = "pq-devnet") && name == "qnet" && n >= QNET_PQ_BLOCK {
        pq_pair()
    } else {
        BTreeSet::new()
    }
}

/// 0x0101 (generic `PQ_VERIFY`, from `pqVerifyBlock` 1) and 0x0113 and 0x0115, the devnet verify
/// precompiles.
fn pq_pair() -> BTreeSet<Address> {
    [0x0101u16, 0x0113, 0x0115]
        .into_iter()
        .map(|a| {
            let mut b = [0u8; 20];
            b[18..].copy_from_slice(&a.to_be_bytes());
            Address::from(b)
        })
        .collect()
}

/// The oracle's set plus the PQ verifiers. The oracle comes from the pinned XDC reference client, which has no PQ
/// precompile, so a row that lists 0x0101, 0x0113 or 0x0115 is wrong and fails here rather than
/// vanish in the union.
fn oracle_plus(oracle: BTreeSet<Address>, pq: &BTreeSet<Address>, what: &str) -> BTreeSet<Address> {
    let pair = pq_pair();
    let stray: Vec<_> = oracle.intersection(&pair).collect();
    assert!(
        stray.is_empty(),
        "oracle {what} lists a PQ precompile: {stray:?}"
    );
    oracle.union(pq).copied().collect()
}

fn evm2_set(row: &PrecompileRow) -> (BTreeSet<Address>, BTreeSet<Address>) {
    use evm2_provider::PrecompileProvider;
    let p = XdcEvm2Precompiles::new(row).unwrap();
    (
        p.addresses().into_iter().collect(),
        p.warm().into_iter().collect(),
    )
}

/// evm2's provider trait, by the path the engine uses.
mod evm2_provider {
    pub use evm2::evm::precompile::PrecompileProvider;
}

/// Every distinct row of the oracle's networks, plus the Ethereum-rules rows (Frontier to Osaka).
fn rows() -> Vec<(String, PrecompileRow)> {
    let f = oracle();
    let mut seen = BTreeMap::new();
    for (name, spec) in specs() {
        for r in &f.networks[name].rows {
            let rules = spec::rules(&spec, r.number).unwrap();
            let row = precompiles::row(&spec, &rules, r.number);
            seen.entry(format!("{row:?}"))
                .or_insert_with(|| (format!("{name} block {}", r.number), row));
        }
    }
    for (byz, ist, cancun, prague, osaka, eip2565) in [
        (false, false, false, false, false, false),
        (true, false, false, false, false, false),
        (true, true, false, false, false, false),
        (true, true, false, false, false, true),
        (true, true, true, false, false, true),
        (true, true, true, true, false, true),
        (true, true, true, true, true, true),
    ] {
        let row = PrecompileRow {
            byzantium: byz,
            istanbul: ist,
            prague,
            osaka,
            modexp_eip2565: eip2565,
            xdcx: false,
            ethereum_kzg: cancun,
            bogota: false,
            restricted_ecrecover: false,
            eip8151_base_2800: false,
            pq_devnet: false,
            pq_fixed_verify: false,
            pq_verify: false,
            pq_verify_extended: false,
        };
        seen.entry(format!("{row:?}"))
            .or_insert_with(|| (format!("ethereum {row:?}"), row));
    }
    seen.into_values().collect()
}

#[test]
fn sets_and_gas_equal_geth_at_every_fork_row_on_evm2() {
    let f = oracle();
    let (mut rows, mut probed) = (0, 0);
    for (name, spec) in specs() {
        for r in &f.networks[name].rows {
            let rules = spec::rules(&spec, r.number).unwrap();
            let row = precompiles::row(&spec, &rules, r.number);
            let ctx = format!("{name} block {}", r.number);
            let (executing, warm) = evm2_set(&row);
            let pq = qnet_pq_verifiers(name, r.number);
            let want_executing = oracle_plus(
                addrs(r.executing.iter().map(|c| &c.address)),
                &pq,
                &format!("executing set, {ctx}"),
            );
            let want_warm = oracle_plus(addrs(&r.active), &pq, &format!("access-list set, {ctx}"));
            assert_eq!(executing, want_executing, "executing set, {ctx}");
            assert_eq!(warm, want_warm, "access-list set, {ctx}");
            assert_eq!(executing, row.executing(), "same as revm, {ctx}");
            assert_eq!(warm, row.warm(), "same as revm, {ctx}");
            for c in &r.executing {
                let (Some(want), Some(input)) = (c.gas_probe, f.probes.get(&c.address)) else {
                    continue;
                };
                let a = Address::from_str(&c.address).unwrap();
                let input = hex::decode(input).unwrap();
                let got = call(&row, &a, &input, u64::MAX).unwrap();
                assert_eq!(got, row.call(&a, &input, u64::MAX).unwrap(), "{a}, {ctx}");
                if let Outcome::Success(gas, _) = got {
                    assert_eq!(gas, want, "gas of {a}, {ctx}");
                    probed += 1;
                }
            }
            rows += 1;
        }
    }
    eprintln!("{rows} rows, {probed} gas probes");
    assert!(rows >= 60, "{rows} rows");
    assert!(probed >= 300, "{probed} gas probes compared");
}

#[test]
fn backend_corpus_digest_equals_the_golden_on_evm2() {
    let row = prague_row();
    let got = corpus(&mut |n, input| {
        call(&row, &addr(n), input, u64::MAX).expect("precompile is active at Prague")
    })
    .by_precompile();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/precompile_backends.txt"
    );
    assert_eq!(got, std::fs::read_to_string(path).unwrap());
}

fn word(v: U256) -> Vec<u8> {
    v.to_be_bytes::<32>().to_vec()
}

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

const BN_P: &str = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47";
const BN_R: &str = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";

/// The G2 generator of BN254 in EIP-197 order (x_im, x_re, y_im, y_re).
fn bn_g2() -> Vec<u8> {
    h(concat!(
        "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
        "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
        "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
        "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa"
    ))
}

fn modexp(base: &[u8], exp: &[u8], m: &[u8]) -> Vec<u8> {
    let mut v = word(U256::from(base.len()));
    v.extend(word(U256::from(exp.len())));
    v.extend(word(U256::from(m.len())));
    v.extend(base);
    v.extend(exp);
    v.extend(m);
    v
}

/// EIP-152 test vector 5 (rounds 12, "abc"), and `f` and `rounds` variants of it.
fn blake2f(rounds: u32, f: u8) -> Vec<u8> {
    let mut v = rounds.to_be_bytes().to_vec();
    v.extend(h(concat!(
        "48c9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5",
        "d182e6ad7f520e511f6c3e2b8c68059b6bbd41fbabd9831f79217e1319cde05b"
    )));
    let mut m = vec![0u8; 128];
    m[..3].copy_from_slice(b"abc");
    v.extend(m);
    let mut t = vec![0u8; 16];
    t[0] = 3;
    v.extend(t);
    v.push(f);
    v
}

/// Inputs for `a`: random lengths for every address, plus valid and edge inputs per precompile.
fn inputs(a: &Address, r: &mut Rng) -> Vec<Vec<u8>> {
    let mut v: Vec<Vec<u8>> = [0usize, 1, 31, 32, 63, 64, 96, 128, 160, 192, 213, 288, 384]
        .iter()
        .map(|n| r.bytes(*n))
        .collect();
    let p = U256::from_str_radix(BN_P, 16).unwrap();
    let fr = U256::from_str_radix(BN_R, 16).unwrap();
    let g1 = [word(U256::from(1)), word(U256::from(2))].concat();
    let neg_g1 = [word(U256::from(1)), word(p - U256::from(2))].concat();
    match a.0[19] {
        0x01 if a.0[18] == 0 => v.push(h(concat!(
            "456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3",
            "000000000000000000000000000000000000000000000000000000000000001c",
            "9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac8038825608",
            "4f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada"
        ))),
        0x05 => {
            v.push(modexp(&[3], &[5], &[7]));
            v.push(modexp(&[3], &[5], &[0]));
            v.push(modexp(&r.bytes(32), &r.bytes(64), &r.bytes(32)));
            v.push(modexp(&r.bytes(200), &[0xff; 40], &r.bytes(200)));
            // BN254 inverses (the xOne and evm2 Fermat fast paths)
            for m in [p, fr] {
                v.push(modexp(&r.bytes(32), &word(m - U256::from(2)), &word(m)));
                v.push(modexp(&word(m), &word(m - U256::from(2)), &word(m)));
            }
            // EIP-7823: a length above 1024 bytes
            v.push(modexp(&r.bytes(1025), &[1], &[7]));
            let mut huge = word(U256::from(1));
            huge.extend(word(U256::MAX));
            huge.extend(word(U256::from(1)));
            v.push(huge);
        }
        0x06 => {
            v.push([g1.clone(), g1.clone()].concat());
            v.push([g1.clone(), neg_g1.clone()].concat());
            v.push([word(U256::from(1)), word(U256::from(3)), g1.clone()].concat());
            v.push([word(p), word(U256::from(2)), g1.clone()].concat());
        }
        0x07 => {
            v.push([g1.clone(), r.bytes(32)].concat());
            v.push([g1.clone(), word(fr)].concat());
            v.push([g1.clone(), word(U256::MAX)].concat());
            v.push([word(U256::from(1)), word(U256::from(3)), r.bytes(32)].concat());
        }
        0x08 => {
            v.push(vec![]);
            v.push([g1.clone(), bn_g2()].concat());
            v.push([g1.clone(), bn_g2(), neg_g1.clone(), bn_g2()].concat());
            v.push([vec![0u8; 64], bn_g2()].concat());
            v.push([g1.clone(), vec![0u8; 128]].concat());
            let mut off = bn_g2();
            off[127] ^= 1; // not on the twist
            v.push([g1.clone(), off].concat());
            let mut big = bn_g2();
            big[..32].copy_from_slice(&word(p)); // not a field element
            v.push([g1.clone(), big].concat());
            v.push([g1.clone(), bn_g2(), vec![0u8; 1]].concat());
        }
        0x09 => {
            v.push(blake2f(12, 1));
            v.push(blake2f(12, 0));
            v.push(blake2f(12, 2));
            v.push(blake2f(0, 1));
            v.push(blake2f(100_000, 1));
        }
        0x0b => v.push([g1_gen(), g1_gen()].concat()),
        0x0c => {
            v.push([g1_gen(), r.bytes(32)].concat());
            v.push([g1_gen(), vec![0xff; 32], g1_gen(), r.bytes(32)].concat());
        }
        0x0d => v.push([g2_gen(), g2_gen()].concat()),
        0x0e => v.push([g2_gen(), vec![0xff; 32]].concat()),
        0x0f => v.push([g1_gen(), g2_gen()].concat()),
        0x10 => v.push(small_fp(r)),
        0x11 => v.push([small_fp(r), small_fp(r)].concat()),
        0x1e => v.push(vec![0u8; 80]),
        0x28 => v.push(vec![0u8; 400]),
        _ => {}
    }
    v
}

/// "Unlimited" gas for the structured inputs: above any block gas limit, but not `u64::MAX`, at
/// which a MODEXP with a 2^256-byte exponent length is affordable and both engines try to
/// allocate it.
const PLENTY: u64 = 1 << 36;

/// The limits a call is compared at: plenty, and for a success exactly its gas, one short, none
/// and three times its gas.
fn limits(revm_plenty: &Outcome) -> Vec<u64> {
    match revm_plenty {
        Outcome::Success(g, _) | Outcome::Revert(g, _) => {
            vec![PLENTY, *g, g.saturating_sub(1), 0, g.saturating_mul(3)]
        }
        Outcome::Halt | Outcome::Fatal => vec![PLENTY, 0, 100_000],
    }
}

#[test]
fn every_row_and_address_ends_the_same_on_both_engines() {
    let mut r = Rng(0x3866_3866_3866_3866);
    let (mut calls, mut ok, mut halts) = (0usize, 0usize, 0usize);
    let mut diffs = Vec::new();
    for (ctx, row) in rows() {
        for a in row.executing() {
            for input in inputs(&a, &mut r) {
                let plenty = row.call(&a, &input, PLENTY).unwrap();
                for gas in limits(&plenty) {
                    let want = row.call(&a, &input, gas).unwrap();
                    let got = call(&row, &a, &input, gas).unwrap();
                    calls += 1;
                    match &want {
                        Outcome::Success(..) => ok += 1,
                        Outcome::Halt => halts += 1,
                        _ => {}
                    }
                    if got != want {
                        diffs.push(format!(
                            "{ctx}: {a} gas {gas} input {}: revm {want:?} evm2 {got:?}",
                            hex::encode(&input)
                        ));
                    }
                }
            }
        }
    }
    eprintln!(
        "{calls} calls ({ok} succeeded, {halts} halted on revm), {} differ",
        diffs.len()
    );
    assert!(diffs.is_empty(), "{}", diffs.join("\n"));
    assert!(
        calls > 5_000 && ok > 1_000 && halts > 1_000,
        "{calls} {ok} {halts}"
    );
}

#[cfg(not(xone_no_xdcx_privacy))]
#[test]
fn xdcx_golden_vectors_end_the_same_on_both_engines() {
    #[derive(Deserialize)]
    struct Golden {
        name: String,
        address: String,
        input: String,
        required_gas: u64,
    }
    #[derive(Deserialize)]
    struct G {
        vectors: Vec<Golden>,
    }
    let f: G = serde_json::from_str(include_str!(
        "../../xone-xdcx-precompiles/src/testdata/golden.json"
    ))
    .unwrap();
    let spec = Network::Mainnet.spec();
    let n = 1_000; // XDCx precompiles are present
    let row = precompiles::row(&spec, &spec::rules(&spec, n).unwrap(), n);
    assert!(row.xdcx);
    let mut seen = 0;
    for v in &f.vectors {
        let a = addr(u8::from_str_radix(v.address.trim_start_matches("0x"), 16).unwrap());
        let input = h(&v.input);
        for gas in [u64::MAX, v.required_gas, v.required_gas - 1, 0] {
            let want = row.call(&a, &input, gas).unwrap();
            assert_eq!(
                call(&row, &a, &input, gas).unwrap(),
                want,
                "{} gas {gas}",
                v.name
            );
            seen += 1;
        }
    }
    assert_eq!(seen, 4 * f.vectors.len());
}

/// A Bogota row runs on evm2 with EIP-8151: a recovery also pays a cold access of the recovered
/// account plus its code read (3,000 + 100) and warms it. Parity with revm, which applies it only
/// in a transaction (the recovered account's state), is `tests/evm2_bogota.rs`.
#[test]
fn a_bogota_row_runs_eip8151_on_evm2() {
    // geth `core/vm/contracts_test.go` ecrecover: it recovers 0x7156...8c8a
    let input = hex::decode("456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3000000000000000000000000000000000000000000000000000000000000001c9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac80388256084f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada").unwrap();
    let mut row = prague_row();
    let Some(Outcome::Success(stock, out)) = call(&row, &addr(1), &input, 100_000) else {
        panic!("ecrecover")
    };
    row.bogota = true;
    assert!(XdcEvm2Precompiles::new(&row).is_ok());
    assert_eq!(
        call(&row, &addr(1), &input, 100_000),
        Some(Outcome::Success(stock + 3_100, out))
    );
    assert_eq!(
        call(&row, &addr(1), &input, stock + 3_099),
        Some(Outcome::Halt)
    );
}

#[cfg(feature = "pq-devnet")]
#[test]
fn pq_devnet_verifiers_match_revm() {
    let stock = prague_row();
    let devnet = PrecompileRow {
        pq_devnet: true,
        ..stock
    };
    for (address, vectors) in [
        (
            0x0113u64,
            include_str!("../../../labs/pq/testdata/bor-2516/mldsa65.tsv"),
        ),
        (
            0x0115u64,
            include_str!("../../../labs/pq/testdata/bor-2516/slhdsa-sha2-128s.tsv"),
        ),
    ] {
        let address = Address::from_word(U256::from(address).into());
        let vector = vectors
            .lines()
            .find_map(|line| {
                let (_, value) = line.split_once('\t')?;
                value.strip_prefix("1\t")
            })
            .unwrap();
        let mut input = hex::decode(vector).unwrap();
        assert_eq!(call(&stock, &address, &input, 100_000), None);
        for valid in [true, false] {
            let Some(Outcome::Success(gas, output)) = devnet.call(&address, &input, 100_000) else {
                panic!("revm verifier did not return a result");
            };
            assert_eq!(output.last().copied(), Some(u8::from(valid)));
            for limit in [100_000, gas, gas - 1] {
                assert_eq!(
                    call(&devnet, &address, &input, limit),
                    devnet.call(&address, &input, limit),
                );
            }
            *input.last_mut().unwrap() ^= 1;
        }
    }
}
