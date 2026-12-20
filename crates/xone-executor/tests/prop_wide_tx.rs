#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! the value and fee fields of a legacy, type-1 or type-2 transaction decode
//! at any width the rule allows. geth keeps them as `big.Int`: a field up to 256 bits decodes with
//! its exact value for every target (a TRC21 token call never pays with the fee); a wider one
//! decodes (saturated) only to a target geth may apply before `buyGas` (0x89 sign route, 0x91 to
//! 0x94 empty route) and is refused for every other, `0x90` included. A 128-bit fee gate
//! (the state before the fix) or a refusal of every wide value (an earlier state) fails here.

use alloy_primitives::{keccak256, Address, TxKind, U256};
use alloy_rlp::{Encodable, Header};
use k256::ecdsa::SigningKey;
use proptest::prelude::*;
use xone_executor::tx::decode;

const CHAIN: u64 = 51;

/// Targets: an ordinary account and a TRC21-like one, the sign route, the empty route, and 0x90
/// (always the EVM).
fn target(i: usize) -> Address {
    const LOW: [u8; 6] = [0x89, 0x91, 0x92, 0x93, 0x94, 0x90];
    match i {
        0 => Address::repeat_byte(0x42),
        1 => Address::repeat_byte(0x77),
        j => {
            let mut a = [0u8; 20];
            a[19] = LOW[j - 2];
            Address::from(a)
        }
    }
}

fn skips_fees(to: Address) -> bool {
    matches!(to.0[19], 0x89 | 0x91..=0x94) && to.0[..19].iter().all(|b| *b == 0)
}

fn list(payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend(payload);
    out
}

/// A big-endian integer of `len` bytes (minimal: the top byte is not zero; `len` 0 is zero).
fn int(len: usize, seed: [u8; 40]) -> Vec<u8> {
    let mut b = seed[..len].to_vec();
    if let Some(f) = b.first_mut() {
        *f |= 1;
    }
    b
}

/// A signed transaction of `ty` (0 legacy, 1, 2) with the fee fields `fees` (one for 0 and 1; tip
/// then cap for 2) and `value`, all as raw integers.
fn signed(ty: u8, to: Address, fees: &[Vec<u8>], value: &[u8]) -> Vec<u8> {
    let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let body = |p: &mut Vec<u8>| {
        match ty {
            0 => {
                0u64.encode(p);
                fees[0].as_slice().encode(p);
                100_000u64.encode(p);
            }
            1 => {
                CHAIN.encode(p);
                0u64.encode(p);
                fees[0].as_slice().encode(p);
                100_000u64.encode(p);
            }
            _ => {
                CHAIN.encode(p);
                0u64.encode(p);
                fees[0].as_slice().encode(p);
                fees[1].as_slice().encode(p);
                100_000u64.encode(p);
            }
        }
        TxKind::Call(to).encode(p);
        value.encode(p);
        Vec::<u8>::new().as_slice().encode(p);
        if ty != 0 {
            p.push(alloy_rlp::EMPTY_LIST_CODE);
        }
    };
    let mut unsigned = Vec::new();
    body(&mut unsigned);
    let pre = if ty == 0 {
        CHAIN.encode(&mut unsigned);
        0u8.encode(&mut unsigned);
        0u8.encode(&mut unsigned);
        list(unsigned)
    } else {
        let mut v = vec![ty];
        v.extend(list(unsigned));
        v
    };
    let (sig, id) = key
        .sign_prehash_recoverable(keccak256(&pre).as_slice())
        .unwrap();
    let rs = sig.to_bytes();
    let y = u64::from(id.to_byte());
    let mut out = Vec::new();
    body(&mut out);
    if ty == 0 {
        (35 + 2 * CHAIN + y).encode(&mut out);
    } else {
        y.encode(&mut out);
    }
    U256::from_be_slice(&rs[..32]).encode(&mut out);
    U256::from_be_slice(&rs[32..]).encode(&mut out);
    if ty == 0 {
        list(out)
    } else {
        let mut v = vec![ty];
        v.extend(list(out));
        v
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    #[test]
    fn a_field_decodes_to_its_value_up_to_256_bits_and_wider_only_where_fees_are_skipped(
        ty in 0u8..3,
        to in 0usize..7,
        // byte lengths 0..=34 straddle 16 (the old 128-bit gate) and 32 (256 bits)
        lens in proptest::collection::vec(0usize..=34, 3),
        seed in proptest::array::uniform32(any::<u8>()),
        seed2 in proptest::array::uniform8(any::<u8>()),
    ) {
        let mut s = [0u8; 40];
        s[..32].copy_from_slice(&seed);
        s[32..].copy_from_slice(&seed2);
        let to = target(to);
        let (value, fees) = (int(lens[0], s), if ty == 2 {
            vec![int(lens[1], s), int(lens[2], s)]
        } else {
            vec![int(lens[1], s)]
        });
        let wide = value.len() > 32 || fees.iter().any(|f| f.len() > 32);
        let r = decode(&signed(ty, to, &fees, &value), CHAIN);
        if wide && !skips_fees(to) {
            prop_assert!(r.is_err(), "{ty} {lens:?} to {to}");
        } else {
            let t = r.map_err(|e| TestCaseError::fail(format!("{ty} {lens:?} to {to}: {e:?}")))?;
            let at = |b: &Vec<u8>| {
                if b.len() > 32 { U256::MAX } else { U256::from_be_slice(b) }
            };
            prop_assert_eq!(t.value, at(&value));
            prop_assert_eq!(t.gas_price, at(fees.last().unwrap()));
            prop_assert_eq!(t.priority_fee, (ty == 2).then(|| at(&fees[0])));
        }
    }
}
