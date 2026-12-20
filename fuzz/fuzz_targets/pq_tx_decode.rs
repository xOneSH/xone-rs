//! Lab PQ groundwork: the strict type 0x50 decode (`PqTx::decode`). data[0] bit 7 set: the rest is
//! decoded as is. Otherwise data[0] picks one account scheme from the scheme table and the rest is
//! (u16 offset, xor byte) triples applied to a valid encoding for it, in register mode (full key)
//! or hybrid mode (no key). Nothing may panic, and whatever decodes must encode back to the same
//! bytes, with the key and auth lengths of the scheme table.
#![no_main]
use alloy_primitives::{Bytes, TxKind, U256};
use libfuzzer_sys::fuzz_target;
use xone_primitives::pq_scheme::SCHEMES;
use xone_primitives::pq_tx::PqTx;
use xone_primitives::{hybrid_signature_len, pq_sizes};

fn valid(id: u16, register: bool) -> Vec<u8> {
    let key = if register {
        pq_sizes(id).map_or(0, |s| s.public_key)
    } else {
        0
    };
    PqTx {
        chain_id: 1,
        nonce: 0,
        max_priority_fee: U256::ZERO,
        max_fee: U256::ZERO,
        gas: 21_000,
        to: TxKind::Create,
        value: U256::ZERO,
        data: Bytes::new(),
        access_list: vec![],
        mode: u8::from(!register),
        pq_alg: id,
        pq_public_key: Bytes::from(vec![0x33; key]),
        auth: Bytes::from(vec![0x44; hybrid_signature_len(id).unwrap_or(0)]),
    }
    .encode()
}

fn check(input: &[u8]) {
    if let Ok(t) = PqTx::decode(input) {
        assert_eq!(t.encode(), input);
        let sizes = pq_sizes(t.pq_alg).expect("an accepted account id is in the scheme table");
        assert!(t.pq_public_key.is_empty() || t.pq_public_key.len() == sizes.public_key);
        assert_eq!(Some(t.auth.len()), hybrid_signature_len(t.pq_alg));
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else {
        return;
    };
    if first & 0x80 != 0 {
        check(rest);
        return;
    }
    let accounts: Vec<u16> = SCHEMES.iter().filter(|s| s.account).map(|s| s.id).collect();
    let id = accounts[usize::from(first & 0x3f) % accounts.len()];
    let mut enc = valid(id, first & 0x40 != 0);
    for t in rest.as_chunks::<3>().0 {
        let at = usize::from(u16::from_be_bytes([t[0], t[1]])) % enc.len();
        enc[at] ^= t[2];
    }
    check(&enc);
});
