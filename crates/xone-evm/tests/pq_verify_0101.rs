//! Devnet generic `PQ_VERIFY(schemeId, pk, msg, sig) -> bool` precompile at 0x0101
//! (XDPoS PQ Consensus v0.5, feature `pq-devnet`, fork key `pqVerifyBlock`).
//!
//! Run with `--features pq-devnet`, and with `--features evm2-backend,pq-devnet` for engine parity.
#![cfg(feature = "pq-devnet")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use alloy_primitives::{hex, Address};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_evm::precompiles::{row, Outcome, PrecompileRow};
use xone_evm::spec::rules;

const WYCHEPROOF: &str = include_str!("../../../labs/pq/testdata/mldsa_wycheproof.tsv");
const SLH_TSV: &str = include_str!("../../../labs/pq/testdata/bor-2516/slhdsa-sha2-128s.tsv");
const MAX_INPUT: usize = 24 * 1024;
const REJECT_GAS: u64 = 5_000;
const WORD_GAS: u64 = 6;

fn addr(n: u16) -> Address {
    let mut a = [0u8; 20];
    a[18..].copy_from_slice(&n.to_be_bytes());
    Address::from(a)
}

fn abi_encode(scheme_id: u16, pk: &[u8], msg: &[u8], sig: &[u8]) -> Vec<u8> {
    let mut head = Vec::with_capacity(128);
    head.extend_from_slice(&[0u8; 30]);
    head.extend_from_slice(&scheme_id.to_be_bytes());
    let mut tail = Vec::new();
    for part in [pk, msg, sig] {
        let off = 128 + tail.len();
        head.extend_from_slice(&[0u8; 24]);
        head.extend_from_slice(&u64::try_from(off).unwrap().to_be_bytes());
        tail.extend_from_slice(&[0u8; 24]);
        tail.extend_from_slice(&u64::try_from(part.len()).unwrap().to_be_bytes());
        tail.extend_from_slice(part);
        tail.resize(tail.len().next_multiple_of(32), 0);
    }
    [head, tail].concat()
}

fn devnet_spec(verify_block: Option<u64>) -> ChainSpec {
    let mut s = Network::Net2040.spec();
    s.pq_verify_block = verify_block.map_or(ForkBlock::Never, ForkBlock::At);
    s
}

fn row_on() -> PrecompileRow {
    let s = devnet_spec(Some(1802));
    row(&s, &rules(&s, 19_800).unwrap(), 19_800)
}

fn word(o: &Option<Outcome>) -> (u64, u8) {
    match o {
        Some(Outcome::Success(gas, out))
            if out.len() == 32 && out[..31].iter().all(|&b| b == 0) =>
        {
            (*gas, out[31])
        }
        other => panic!("expected 32-byte success word, got {other:?}"),
    }
}

fn wycheproof_valid(set: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let cols: Vec<&str> = WYCHEPROOF
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .find(|c| c[0] == set && c[5] == "valid")
        .unwrap();
    (
        hex::decode(cols[2]).unwrap(),
        hex::decode(cols[3]).unwrap(),
        hex::decode(cols[4]).unwrap(),
    )
}

fn slhdsa_valid() -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let cols: Vec<&str> = SLH_TSV
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('\t').collect::<Vec<_>>())
        .next()
        .unwrap();
    let raw = hex::decode(cols[2]).unwrap();
    let pk = raw[..32].to_vec();
    let sig = raw[32..32 + 7_856].to_vec();
    let msg = raw[32 + 7_856..].to_vec();
    (pk, msg, sig)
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
fn fork_key_off_on_all_named_networks_and_before_fork_block() {
    let pc = addr(0x0101);
    for net in Network::ALL {
        let s = net.spec();
        // QNet (chain 5051) is the v0.5 chain: `pqVerifyBlock` 1 in a `pq-devnet` build
        let qnet_v05 = net == Network::Qnet && cfg!(feature = "pq-devnet");
        let want_row = if qnet_v05 {
            ForkBlock::At(1)
        } else {
            ForkBlock::Never
        };
        assert_eq!(s.pq_verify_block, want_row, "{net:?}");
        for n in [0u64, 1, 1801, 19_800, 100_000_000] {
            let Ok(r) = rules(&s, n) else { continue };
            let live = qnet_v05 && n >= 1;
            assert_eq!(r.pq_verify, live, "{net:?} at {n}");
            let pr = row(&s, &r, n);
            assert_eq!(pr.executing().contains(&pc), live, "{net:?} at {n}");
            assert_eq!(pr.warm().contains(&pc), live, "{net:?} at {n}");
        }
    }
    let s = devnet_spec(Some(1802));
    let before = row(&s, &rules(&s, 1801).unwrap(), 1801);
    let at = row(&s, &rules(&s, 1802).unwrap(), 1802);
    assert!(!before.executing().contains(&pc));
    assert!(before.call(&pc, &[], 1 << 20).is_none());
    assert!(at.executing().contains(&pc));
    assert!(at.warm().contains(&pc));
}

#[test]
fn valid_and_invalid_signatures_charge_exact_scheme_gas() {
    big_stack(|| {
        let r = row_on();
        let pc = addr(0x0101);
        let cases = [
            (0x0008, 13_000, wycheproof_valid("44")),
            (0x0002, 16_000, wycheproof_valid("65")),
            (0x0003, 30_000, wycheproof_valid("87")),
            (0x0004, 60_000, slhdsa_valid()),
        ];
        for (id, base, (pk, msg, sig)) in cases {
            let words = u64::try_from(msg.len()).unwrap().div_ceil(32);
            let want_gas = base + WORD_GAS * words;
            let good = abi_encode(id, &pk, &msg, &sig);
            assert!(good.len() <= MAX_INPUT);
            assert_eq!(
                word(&r.call(&pc, &good, 1 << 30)),
                (want_gas, 1),
                "id {id:#06x}"
            );

            // Tampered signature returns 0 at the same verify gas, never reverts
            let mut bad_sig = sig.clone();
            bad_sig[0] ^= 1;
            let bad = abi_encode(id, &pk, &msg, &bad_sig);
            assert_eq!(
                word(&r.call(&pc, &bad, 1 << 30)),
                (want_gas, 0),
                "bad sig {id:#06x}"
            );

            // Gas shortfall (one gas below exact charge) halts
            assert!(matches!(
                r.call(&pc, &good, want_gas - 1),
                Some(Outcome::Halt)
            ));
        }
    });
}

#[test]
fn unknown_scheme_oversize_and_malformed_abi_reject_at_flat_5000_gas() {
    let r = row_on();
    let pc = addr(0x0101);

    // Unknown and unwired scheme IDs (0x0006 leanXMSS is wired; see pq_verify_0101_leanxmss.rs)
    for id in [0x0000u16, 0x0001, 0x0009, 0xffff] {
        let input = abi_encode(id, &[1; 32], &[2; 32], &[3; 64]);
        assert_eq!(
            word(&r.call(&pc, &input, 1 << 20)),
            (REJECT_GAS, 0),
            "id {id:#06x}"
        );
    }

    // Upper bits non-zero in schemeId word
    let mut bad_hi = abi_encode(0x0002, &[1; 32], &[2; 32], &[3; 64]);
    bad_hi[0] = 1;
    assert_eq!(word(&r.call(&pc, &bad_hi, 1 << 20)), (REJECT_GAS, 0));

    // Oversize (> 24 KiB)
    let oversize = vec![0u8; MAX_INPUT + 1];
    assert_eq!(word(&r.call(&pc, &oversize, 1 << 20)), (REJECT_GAS, 0));

    // Malformed ABI: empty, short head, non-zero tail padding
    assert_eq!(word(&r.call(&pc, &[], 1 << 20)), (REJECT_GAS, 0));
    assert_eq!(word(&r.call(&pc, &[0u8; 64], 1 << 20)), (REJECT_GAS, 0));
    let mut bad_pad = abi_encode(0x0002, &[1; 3], &[2; 3], &[3; 3]);
    let last = bad_pad.len() - 1;
    bad_pad[last] = 0xff;
    assert_eq!(word(&r.call(&pc, &bad_pad, 1 << 20)), (REJECT_GAS, 0));

    // Shortfall below flat 5,000 reject gas halts
    assert!(matches!(
        r.call(&pc, &[], REJECT_GAS - 1),
        Some(Outcome::Halt)
    ));
}

#[cfg(feature = "evm2-backend")]
#[test]
fn revm_and_evm2_agree_on_0x0101() {
    big_stack(|| {
        let r = row_on();
        let pc = addr(0x0101);
        let (pk, msg, sig) = wycheproof_valid("65");
        let good = abi_encode(0x0002, &pk, &msg, &sig);
        let unknown = abi_encode(0x0009, &[1; 32], &[2; 32], &[3; 32]);
        let oversize = vec![0u8; MAX_INPUT + 1];
        for input in [&good, &unknown, &oversize] {
            let a = r.call(&pc, input, 1 << 24);
            let b = xone_evm::evm2_precompiles::call(&r, &pc, input, 1 << 24);
            assert_eq!(a, b);
        }
    });
}
