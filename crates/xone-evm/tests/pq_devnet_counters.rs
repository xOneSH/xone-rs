//! `xone_evm_pq_verify_total{precompile,outcome}` and `xone_evm_pq_verify_gas_total{precompile}`
//! (feature `pq-devnet`): each call to 0x0113, 0x0115, 0x0026 or 0x0114 moves exactly its own outcome counter, gas
//! adds the charge of a call that did not run out of gas, and the output and gas do not change.
//! One test in its own binary: the counters are process-wide and no other test here calls the
//! precompiles at the same time. Run with `--features pq-devnet`.

#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{hex, Address};
use xone_chainspec::Network;
use xone_evm::precompiles::{pq_verify_counters as c, row, Outcome, PrecompileRow};
use xone_evm::spec::rules;

const MLDSA: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x13,
]);
const SLH: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x15,
]);
const MLDSA_TSV: &str = include_str!("../../../labs/pq/testdata/bor-2516/mldsa65.tsv");
const SLH_TSV: &str = include_str!("../../../labs/pq/testdata/bor-2516/slhdsa-sha2-128s.tsv");
const WYCHEPROOF: &str = include_str!("../../../labs/pq/testdata/mldsa_wycheproof.tsv");
const MLDSA87: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x00, 0x26,
]);
const MLDSA44: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x14,
]);
const PQ_VERIFY: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01,
]);

fn encode_pq_verify(scheme_id: u16, pk: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
    fn push_u256(out: &mut Vec<u8>, v: usize) {
        let mut w = [0u8; 32];
        w[24..].copy_from_slice(&u64::try_from(v).unwrap().to_be_bytes());
        out.extend_from_slice(&w);
    }
    fn push_bytes(out: &mut Vec<u8>, b: &[u8]) {
        push_u256(out, b.len());
        out.extend_from_slice(b);
        let pad = (32 - (b.len() % 32)) % 32;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    let padded = |n: usize| 32 + n.div_ceil(32) * 32;
    let off_pk = 128;
    let off_msg = off_pk + padded(pk.len());
    let off_sig = off_msg + padded(msg.len());
    let mut out = Vec::new();
    push_u256(&mut out, usize::from(scheme_id));
    push_u256(&mut out, off_pk);
    push_u256(&mut out, off_msg);
    push_u256(&mut out, off_sig);
    push_bytes(&mut out, pk);
    push_bytes(&mut out, msg);
    push_bytes(&mut out, sig);
    out
}

fn devnet() -> PrecompileRow {
    let spec = Network::Net2040.spec();
    PrecompileRow {
        pq_devnet: true,
        pq_fixed_verify: true,
        pq_verify: true,
        ..row(&spec, &rules(&spec, 19_800).unwrap(), 19_800)
    }
}

/// The first valid Wycheproof row of `set` with a 32-byte message, as `(pk, msg, sig)`.
fn wycheproof_32(set: &str) -> [Vec<u8>; 3] {
    let c: Vec<&str> = WYCHEPROOF
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .find(|c| c[0] == set && c[5] == "valid" && c[3].len() == 64)
        .unwrap();
    [2, 3, 4].map(|i| hex::decode(c[i]).unwrap())
}

/// The first valid row of a Bor TSV.
fn valid_row(tsv: &str) -> Vec<u8> {
    let l = tsv
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .find(|l| l.split('\t').nth(1) == Some("1"))
        .unwrap();
    hex::decode(l.split('\t').nth(2).unwrap()).unwrap()
}

/// `[valid, invalid, malformed, out_of_gas]` and gas of precompile `p`.
fn read(p: usize) -> ([u64; 4], u64) {
    ([0, 1, 2, 3].map(|o| c::calls(p, o)), c::gas(p))
}

/// One call, and the counters it moved: the outcome deltas and the gas delta.
fn delta(
    r: &PrecompileRow,
    p: usize,
    addr: &Address,
    input: &[u8],
    gas: u64,
) -> ([u64; 4], u64, Option<Outcome>) {
    let (b, bg) = read(p);
    let out = r.call(addr, input, gas);
    let (a, ag) = read(p);
    (std::array::from_fn(|i| a[i] - b[i]), ag - bg, out)
}

fn word(o: &Option<Outcome>) -> (u64, u8) {
    let Some(Outcome::Success(gas, out)) = o else {
        panic!("not a success: {o:?}");
    };
    (*gas, out[31])
}

#[test]
fn each_verify_outcome_moves_only_its_own_counter() {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(|| {
            assert_eq!(
                c::PRECOMPILES,
                ["mldsa65", "slhdsa", "mldsa87", "mldsa44", "pq_verify_0101"]
            );
            assert_eq!(c::OUTCOMES, ["valid", "invalid", "malformed", "out_of_gas"]);
            let r = devnet();
            for (p, addr, tsv, fixed, base) in [
                (0, MLDSA, MLDSA_TSV, 1952 + 3309, 16_000u64),
                (1, SLH, SLH_TSV, 32 + 7_856, 60_000),
            ] {
                let ok = valid_row(tsv);
                let msg_gas = 6 * u64::try_from(ok.len() - fixed).unwrap().div_ceil(32);
                let (d, g, o) = delta(&r, p, &addr, &ok, 1 << 30);
                assert_eq!((d, g), ([1, 0, 0, 0], base + msg_gas), "{p} valid");
                assert_eq!(word(&o), (base + msg_gas, 1));

                let mut bad = ok.clone();
                *bad.last_mut().unwrap() ^= 1; // the message: the key and signature still decode
                let (d, g, o) = delta(&r, p, &addr, &bad, 1 << 30);
                assert_eq!((d, g), ([0, 1, 0, 0], base + msg_gas), "{p} invalid");
                assert_eq!(word(&o), (base + msg_gas, 0));

                let (d, g, o) = delta(&r, p, &addr, &ok[..fixed - 1], 1 << 30);
                assert_eq!((d, g), ([0, 0, 1, 0], base), "{p} malformed");
                assert_eq!(word(&o), (base, 0));

                let (d, g, o) = delta(&r, p, &addr, &ok, base - 1);
                assert_eq!((d, g), ([0, 0, 0, 1], 0), "{p} out of gas: no gas added");
                assert!(matches!(o, Some(Outcome::Halt)));
            }
            // the fixed layouts: EIP-8051 `msg ++ sig ++ pk` and BEP-736 `pk ++ msg ++ sig`, fixed gas
            let [pk87, m87, s87] = wycheproof_32("87");
            let [pk44, m44, s44] = wycheproof_32("44");
            for (p, addr, ok, msg_at, base) in [
                (2, MLDSA87, [m87, s87, pk87].concat(), 0, 30_000u64),
                (
                    3,
                    MLDSA44,
                    [pk44.clone(), m44, s44].concat(),
                    pk44.len(),
                    13_000,
                ),
            ] {
                let (d, g, o) = delta(&r, p, &addr, &ok, 1 << 30);
                assert_eq!((d, g), ([1, 0, 0, 0], base), "{p} valid");
                assert_eq!(word(&o), (base, 1));

                let mut bad = ok.clone();
                bad[msg_at] ^= 1;
                let (d, g, o) = delta(&r, p, &addr, &bad, 1 << 30);
                assert_eq!((d, g), ([0, 1, 0, 0], base), "{p} invalid");
                assert_eq!(word(&o), (base, 0));

                let (d, g, o) = delta(&r, p, &addr, &ok[..ok.len() - 1], 1 << 30);
                assert_eq!((d, g), ([0, 0, 1, 0], base), "{p} malformed");
                assert_eq!(word(&o), (base, 0));

                let (d, g, o) = delta(&r, p, &addr, &ok, base - 1);
                assert_eq!((d, g), ([0, 0, 0, 1], 0), "{p} out of gas: no gas added");
                assert!(matches!(o, Some(Outcome::Halt)));
            }
            // 0x0101 generic PQ_VERIFY (index 4): ML-DSA-65 (scheme 0x0002)
            let [pk65, m65, s65] = wycheproof_32("65");
            let ok0101 = encode_pq_verify(0x0002, &pk65, &m65, &s65);
            let gas0101 = 16_000u64 + 6; // 32-byte message => 1 word
            let (d, g, o) = delta(&r, 4, &PQ_VERIFY, &ok0101, 1 << 30);
            assert_eq!((d, g), ([1, 0, 0, 0], gas0101), "0x0101 valid");
            assert_eq!(word(&o), (gas0101, 1));

            let mut m65_bad = m65.clone();
            m65_bad[0] ^= 1;
            let bad0101 = encode_pq_verify(0x0002, &pk65, &m65_bad, &s65);
            let (d, g, o) = delta(&r, 4, &PQ_VERIFY, &bad0101, 1 << 30);
            assert_eq!((d, g), ([0, 1, 0, 0], gas0101), "0x0101 invalid");
            assert_eq!(word(&o), (gas0101, 0));

            let (d, g, o) = delta(&r, 4, &PQ_VERIFY, &[0u8; 31], 1 << 30);
            assert_eq!((d, g), ([0, 0, 1, 0], 5_000), "0x0101 malformed abi");
            assert_eq!(word(&o), (5_000, 0));

            let unk0101 = encode_pq_verify(0x9999, &pk65, &m65, &s65);
            let (d, g, o) = delta(&r, 4, &PQ_VERIFY, &unk0101, 1 << 30);
            assert_eq!((d, g), ([0, 0, 1, 0], 5_000), "0x0101 unknown scheme");
            assert_eq!(word(&o), (5_000, 0));

            let (d, g, o) = delta(&r, 4, &PQ_VERIFY, &ok0101, gas0101 - 1);
            assert_eq!((d, g), ([0, 0, 0, 1], 0), "0x0101 out of gas");
            assert!(matches!(o, Some(Outcome::Halt)));

            let (d, g, o) = delta(&r, 4, &PQ_VERIFY, &[0u8; 31], 4_999);
            assert_eq!((d, g), ([0, 0, 0, 1], 0), "0x0101 reject out of gas");
            assert!(matches!(o, Some(Outcome::Halt)));

            assert_eq!((c::calls(5, 0), c::calls(0, 4), c::gas(5)), (0, 0, 0));
        })
        .unwrap()
        .join()
        .unwrap();
}
