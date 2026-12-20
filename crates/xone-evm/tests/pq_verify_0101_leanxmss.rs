//! leanXMSS-Keccak256-2L16 (`0x0006`) through the devnet generic `PQ_VERIFY` precompile at
//! 0x0101 (feature `pq-devnet`). Vectors: the public EthLib known-answer cases
//! (`tests/data/ethlib.tsv`, EthLib `c4474ed4`, CC0-1.0).
//!
//! Side-channel note: the precompile reads only public calldata.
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

const ETHLIB: &str = include_str!("data/ethlib.tsv");
const XMSS: u16 = 0x0006;
const BASE: u64 = 25_000;
const WORD_GAS: u64 = 6;
const REJECT_GAS: u64 = 5_000;
const MAX_INPUT: usize = 24 * 1024;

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

fn row_on() -> PrecompileRow {
    let mut s: ChainSpec = Network::Net2040.spec();
    s.pq_verify_block = ForkBlock::At(1802);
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

/// `(name, pk, msg, sig, expected)` of every EthLib `verify` row.
/// One EthLib `verify` row: `(name, pk, msg, sig, expected)`.
struct Case {
    name: String,
    pk: Vec<u8>,
    msg: Vec<u8>,
    sig: Vec<u8>,
    expected: String,
}

fn cases() -> Vec<Case> {
    ETHLIB
        .lines()
        .filter(|l| l.starts_with("verify\t"))
        .map(|l| {
            let c: Vec<&str> = l.split('\t').collect();
            Case {
                name: c[1].to_string(),
                pk: hex::decode(c[5]).unwrap(),
                msg: hex::decode(c[4]).unwrap(),
                sig: hex::decode(c[6]).unwrap(),
                expected: c[7].to_string(),
            }
        })
        .collect()
}

fn case(name: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let Case { pk, msg, sig, .. } = cases().into_iter().find(|c| c.name == name).unwrap();
    (pk, msg, sig)
}

fn gas_for(msg_len: usize) -> u64 {
    BASE + WORD_GAS * u64::try_from(msg_len).unwrap().div_ceil(32)
}

#[test]
fn ethlib_cases_through_0x0101() {
    let r = row_on();
    let pc = addr(0x0101);
    let all = cases();
    assert_eq!(all.len(), 6);
    for Case {
        name,
        pk,
        msg,
        sig,
        expected: out,
    } in all
    {
        let want = u8::from(out == "true");
        let input = abi_encode(XMSS, &pk, &msg, &sig);
        assert_eq!(
            word(&r.call(&pc, &input, 1 << 24)),
            (gas_for(msg.len()), want),
            "{name}"
        );
    }
}

#[test]
fn valid_signature_returns_1_and_each_corrupted_part_returns_0() {
    let r = row_on();
    let pc = addr(0x0101);
    let (pk, msg, sig) = case("verify_valid_known_answer");
    let g = gas_for(msg.len());
    assert_eq!(
        word(&r.call(&pc, &abi_encode(XMSS, &pk, &msg, &sig), 1 << 24)),
        (g, 1)
    );

    // Corrupted signature: first chain value of the bottom layer, last path node of the top layer.
    for at in [4 + 16, sig.len() - 1] {
        let mut bad = sig.clone();
        bad[at] ^= 0x01;
        assert_eq!(
            word(&r.call(&pc, &abi_encode(XMSS, &pk, &msg, &bad), 1 << 24)),
            (g, 0),
            "sig byte {at}"
        );
    }
    // Changed leaf index: the leaf index is bound into the signature.
    let mut leaf = sig.clone();
    leaf[0] ^= 0x01;
    assert_eq!(
        word(&r.call(&pc, &abi_encode(XMSS, &pk, &msg, &leaf), 1 << 24)),
        (g, 0)
    );
    // Corrupted public key: root half and public-parameter half.
    for at in [0, 31] {
        let mut bad = pk.clone();
        bad[at] ^= 0x80;
        assert_eq!(
            word(&r.call(&pc, &abi_encode(XMSS, &bad, &msg, &sig), 1 << 24)),
            (g, 0),
            "pk byte {at}"
        );
    }
    // Corrupted message.
    let mut bad_msg = msg.clone();
    bad_msg[0] ^= 0x01;
    assert_eq!(
        word(&r.call(&pc, &abi_encode(XMSS, &pk, &bad_msg, &sig), 1 << 24)),
        (g, 0)
    );
}

#[test]
fn wrong_lengths_return_0_at_the_scheme_gas() {
    let r = row_on();
    let pc = addr(0x0101);
    let (pk, msg, sig) = case("verify_valid_known_answer");
    let mut long_sig = sig.clone();
    long_sig.push(0);
    let inputs = [
        (pk[..31].to_vec(), msg.clone(), sig.clone()),
        ([pk.clone(), vec![0]].concat(), msg.clone(), sig.clone()),
        (pk.clone(), msg.clone(), sig[..sig.len() - 1].to_vec()),
        (pk.clone(), msg.clone(), long_sig),
        (pk.clone(), msg[..31].to_vec(), sig.clone()),
        (pk.clone(), [msg.clone(), vec![0]].concat(), sig.clone()),
        (pk.clone(), msg.clone(), Vec::new()),
        (Vec::new(), msg.clone(), sig.clone()),
    ];
    for (p, m, s) in inputs {
        let input = abi_encode(XMSS, &p, &m, &s);
        assert!(input.len() <= MAX_INPUT);
        assert_eq!(
            word(&r.call(&pc, &input, 1 << 24)),
            (gas_for(m.len()), 0),
            "pk {} msg {} sig {}",
            p.len(),
            m.len(),
            s.len()
        );
    }
}

#[test]
fn gas_shortfall_halts_and_malformed_or_oversize_input_rejects_at_5000() {
    let r = row_on();
    let pc = addr(0x0101);
    let (pk, msg, sig) = case("verify_valid_known_answer");
    let good = abi_encode(XMSS, &pk, &msg, &sig);
    let g = gas_for(msg.len());
    assert_eq!(word(&r.call(&pc, &good, g)), (g, 1));
    assert!(matches!(r.call(&pc, &good, g - 1), Some(Outcome::Halt)));
    assert!(matches!(
        r.call(&pc, &good, REJECT_GAS - 1),
        Some(Outcome::Halt)
    ));

    // Malformed ABI under scheme 0x0006: non-zero tail padding.
    let mut bad_pad = good.clone();
    let last = bad_pad.len() - 1;
    bad_pad[last] = 0xff;
    assert_eq!(word(&r.call(&pc, &bad_pad, 1 << 24)), (REJECT_GAS, 0));
    // Non-canonical offset.
    let mut bad_off = good.clone();
    bad_off[63] = 0xff;
    assert_eq!(word(&r.call(&pc, &bad_off, 1 << 24)), (REJECT_GAS, 0));

    // Oversize input (> 24 KiB) naming 0x0006.
    let big = abi_encode(XMSS, &pk, &vec![0u8; MAX_INPUT], &sig);
    assert!(big.len() > MAX_INPUT);
    assert_eq!(word(&r.call(&pc, &big, 1 << 24)), (REJECT_GAS, 0));
    assert_eq!(2404 % 32, 4);
}

#[test]
fn leaf_index_is_little_endian_and_pop_leaf_0_is_the_registry_rule() {
    // The EthLib signature index case: the first four signature bytes are the leaf index, little endian.
    let row_ = ETHLIB
        .lines()
        .find(|l| l.starts_with("signature_index\t"))
        .unwrap();
    let c: Vec<&str> = row_.split('\t').collect();
    let sig = hex::decode(c[6]).unwrap();
    let idx = u32::from_le_bytes(sig[..4].try_into().unwrap());
    assert_eq!(idx.to_string(), c[7]);
    // The valid vector is not a leaf-0 proof of possession; the registry checks leaf 0 itself
    // before it calls 0x0101, and the precompile verifies whatever leaf the signature carries.
    let (_, _, sig) = case("verify_valid_known_answer");
    assert_ne!(u32::from_le_bytes(sig[..4].try_into().unwrap()), 0);
}

#[cfg(feature = "evm2-backend")]
#[test]
fn revm_and_evm2_agree_on_leanxmss_at_0x0101() {
    let r = row_on();
    let pc = addr(0x0101);
    for Case { pk, msg, sig, .. } in cases() {
        let input = abi_encode(XMSS, &pk, &msg, &sig);
        let a = r.call(&pc, &input, 1 << 24);
        let b = xone_evm::evm2_precompiles::call(&r, &pc, &input, 1 << 24);
        assert_eq!(a, b);
    }
    let (pk, msg, sig) = case("verify_valid_known_answer");
    let good = abi_encode(XMSS, &pk, &msg, &sig);
    let g = gas_for(msg.len());
    for limit in [g, g - 1, REJECT_GAS - 1] {
        assert_eq!(
            r.call(&pc, &good, limit),
            xone_evm::evm2_precompiles::call(&r, &pc, &good, limit)
        );
    }
}
