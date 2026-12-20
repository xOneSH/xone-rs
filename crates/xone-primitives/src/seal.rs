//! Seal hashes and signer recovery (geth-XDC `consensus/XDPoS/xdpos.go`
//! `encodeSigHeader`, `ecrecover`, and `engines/engine_v2/engine.go` `sigHash`,
//! `ecrecover`).

use alloy_primitives::{keccak256, Address, B256, U256};
use alloy_rlp::Encodable;
use secp256k1::{
    ecdsa::{RecoverableSignature, RecoveryId},
    Message,
};
use thiserror::Error;

use crate::header::{enc, list};
use crate::Header;

/// Length of the V1 proposer signature at the end of `extra_data`.
pub const EXTRA_SEAL: usize = 65;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SealError {
    #[error("no signature in the header")]
    Missing,
    #[error("signature does not recover a public key")]
    Invalid,
}

/// geth `crypto.Ecrecover` followed by the address derivation: `sig` is
/// `r || s || v` with `v` in 0..=3, `hash` the signed digest.
///
/// The public key is recovered by libsecp256k1 (`secp256k1_ecdsa_recover`), the library geth calls
/// (`crypto/signature_cgo.go`). `r` and `s` must be in `1..N`; a high `s` recovers like its low twin.
/// It is about twice as fast as the k256 recovery it replaces; the tests compare the two on every case.
pub fn ecrecover(hash: &B256, sig: &[u8]) -> Result<Address, SealError> {
    if sig.len() != EXTRA_SEAL || sig[64] > 3 {
        return Err(SealError::Invalid);
    }
    // secp256k1 0.33 recovers on its per-thread context: built once per thread, never randomised for
    // verification, so a call allocates nothing.
    let id = RecoveryId::try_from(i32::from(sig[64])).map_err(|_| SealError::Invalid)?;
    let sig = RecoverableSignature::from_compact(&sig[..64], id).map_err(|_| SealError::Invalid)?;
    let key = sig
        .recover_ecdsa(Message::from_digest(hash.0))
        .map_err(|_| SealError::Invalid)?;
    Ok(Address::from_slice(
        &keccak256(&key.serialize_uncompressed()[1..])[12..],
    ))
}

/// secp256k1 N (geth `crypto.secp256k1N`), the curve order.
pub const SECP256K1_N: U256 = U256::from_limbs([
    0xbfd25e8cd0364141,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    0xffffffffffffffff,
]);

/// secp256k1 N / 2 (geth `crypto.secp256k1halfN`): from Homestead (EIP-2) a transaction signature
/// with a larger `s` is invalid.
pub const SECP256K1_HALF_N: U256 = U256::from_limbs([
    0xdfe92f46681b20a0,
    0x5d576e7357a4501d,
    0xffffffffffffffff,
    0x7fffffffffffffff,
]);

/// The low-S form of a 65-byte `r || s || v` signature: `s` in `1..=N/2` and `v` in {0, 1}
/// (EIP-2, as type 2 transactions). [`ecrecover`] does not check it: the `(r, N - s, v ^ 1)` twin
/// recovers the same address, so a caller that must not accept two signatures for one message
/// checks this first. `r` is left to [`ecrecover`].
pub fn is_low_s(sig: &[u8]) -> bool {
    if sig.len() != EXTRA_SEAL || sig[64] > 1 {
        return false;
    }
    let s = U256::from_be_slice(&sig[32..64]);
    !s.is_zero() && s <= SECP256K1_HALF_N
}

impl Header {
    /// V1 seal hash (`SealHash`): the 15 standard fields with the last 65 bytes
    /// of `extra_data` removed, then each of base fee, withdrawals hash, blob
    /// gas used, excess blob gas and parent beacon root that is set, without
    /// placeholders. Later optional fields, `validators`, `validator` and
    /// `penalties` are not sealed.
    pub fn seal_hash(&self) -> B256 {
        let extra = match self.extra_data.len().checked_sub(EXTRA_SEAL) {
            Some(n) => &self.extra_data[..n],
            None => &self.extra_data[..],
        };
        let mut p = self.standard_payload(extra);
        let tail = [
            self.base_fee.as_ref().map(enc),
            self.withdrawals_hash.as_ref().map(enc),
            self.blob_gas_used.as_ref().map(enc),
            self.excess_blob_gas.as_ref().map(enc),
            self.parent_beacon_root.as_ref().map(enc),
        ];
        for item in tail.iter().flatten() {
            p.extend_from_slice(item);
        }
        keccak256(list(&p))
    }

    /// V2 signature hash (`engine_v2.sigHash`): the 15 standard fields with the
    /// whole `extra_data`, then `validators`, `penalties` and the base fee if
    /// set. `validator` holds the signature and is not part of it.
    pub fn v2_sig_hash(&self) -> B256 {
        self.v2_sig_hash_with(false)
    }

    /// [`Self::v2_sig_hash`], plus the block access list hash when `bind_bal` is set (geth
    /// `sigHashWith(header, bindBAL)`, xdc.24, F-2026-19601). `bind_bal` comes from the chain's
    /// `balSealBlock` (`V2::is_bal_seal`), never from the field being present.
    pub fn v2_sig_hash_with(&self, bind_bal: bool) -> B256 {
        if self.is_subnet_layout() {
            // Official XDC-Subnet engine_v2.sigHash (utils.go): the 15 standard
            // fields, then the validators list and the penalties list. The
            // validator signature and nextValidators are not in the digest.
            // This is not HashNoValidator, which inserts an empty string
            // between the two lists.
            let mut p = self.standard_payload(&self.extra_data);
            crate::header::encode_addr_list(&mut p, &self.validators);
            crate::header::encode_addr_list(&mut p, &self.penalties);
            return keccak256(list(&p));
        }
        let mut p = self.standard_payload(&self.extra_data);
        self.validators.encode(&mut p);
        self.penalties.encode(&mut p);
        if let Some(fee) = &self.base_fee {
            fee.encode(&mut p);
        }
        if let Some(bal) = self.block_access_list_hash.as_ref().filter(|_| bind_bal) {
            bal.encode(&mut p);
        }
        keccak256(list(&p))
    }

    /// Creator of a V1 block: signer of the seal hash, signature in `extra_data`.
    pub fn v1_signer(&self) -> Result<Address, SealError> {
        let n = self
            .extra_data
            .len()
            .checked_sub(EXTRA_SEAL)
            .ok_or(SealError::Missing)?;
        signer_cache::recover(&self.seal_hash(), &self.extra_data[n..])
    }

    /// Creator of a V2 block: signer of the V2 signature hash, signature in `validator`.
    pub fn v2_signer(&self) -> Result<Address, SealError> {
        self.v2_signer_with(false)
    }

    /// [`Self::v2_signer`] for a seal made under [`Self::v2_sig_hash_with`] with `bind_bal`.
    pub fn v2_signer_with(&self, bind_bal: bool) -> Result<Address, SealError> {
        if self.validator.is_empty() {
            return Err(SealError::Missing);
        }
        signer_cache::recover(&self.v2_sig_hash_with(bind_bal), &self.validator)
    }
}

/// recovered block signers, reused across header verification, snapshot building, fee
/// attribution and RPC reads of the same header. The key is the exact signed digest (it commits to
/// the whole header content under the V1 or V2 rule that produced it) and the exact signature
/// bytes, so a different header, rule or signature never shares an entry. Only successful
/// recoveries are kept: a failed one is recomputed (and fails) every time. Two generations of at
/// most [`signer_cache::CAPACITY`] entries each bound the memory (~200 KiB per generation).
pub mod signer_cache {
    use super::{ecrecover, SealError, EXTRA_SEAL};
    use alloy_primitives::{Address, B256};
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Mutex;

    /// Entries per generation.
    pub const CAPACITY: usize = 2048;

    type Key = (B256, [u8; EXTRA_SEAL]);

    struct Gens {
        cur: HashMap<Key, Address>,
        old: HashMap<Key, Address>,
    }

    /// Sized for [`CAPACITY`] at the start, so the heap stays flat while the cache fills.
    impl Default for Gens {
        fn default() -> Self {
            Self {
                cur: HashMap::with_capacity(CAPACITY),
                old: HashMap::with_capacity(CAPACITY),
            }
        }
    }

    static CACHE: Mutex<Option<Gens>> = Mutex::new(None);
    static RECOVERIES: AtomicU64 = AtomicU64::new(0);
    static HITS: AtomicU64 = AtomicU64::new(0);

    /// `(secp256k1 recoveries done here, cache hits)` since the start.
    pub fn stats() -> (u64, u64) {
        (
            RECOVERIES.load(Ordering::Relaxed),
            HITS.load(Ordering::Relaxed),
        )
    }

    /// Empties the cache, so the next recovery of every signature is a real one; [`stats`] keeps
    /// counting. Lab timing only (feature `pq-profiles-lab`): the verify-time record calls it before
    /// each timed call.
    #[cfg(feature = "pq-profiles-lab")]
    pub fn clear() {
        if let Some(g) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
            g.cur.clear();
            g.old.clear();
        }
    }

    /// [`ecrecover`] through the cache.
    pub fn recover(hash: &B256, sig: &[u8]) -> Result<Address, SealError> {
        let Ok(raw) = <[u8; EXTRA_SEAL]>::try_from(sig) else {
            return ecrecover(hash, sig);
        };
        let key = (*hash, raw);
        {
            let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(a) = lookup(g.get_or_insert_with(Gens::default), &key, CAPACITY) {
                HITS.fetch_add(1, Ordering::Relaxed);
                return Ok(a);
            }
        }
        RECOVERIES.fetch_add(1, Ordering::Relaxed);
        let a = ecrecover(hash, sig)?;
        let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        insert(g.get_or_insert_with(Gens::default), key, a, CAPACITY);
        Ok(a)
    }

    /// The cached signer, or `None`: no recovery is done. A hit counts in [`stats`].
    pub fn get(hash: &B256, sig: &[u8]) -> Option<Address> {
        let key = (*hash, <[u8; EXTRA_SEAL]>::try_from(sig).ok()?);
        let mut g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        let a = lookup(g.get_or_insert_with(Gens::default), &key, CAPACITY)?;
        HITS.fetch_add(1, Ordering::Relaxed);
        Some(a)
    }

    /// A hit in the current generation, or one in the old generation moved to the current one.
    fn lookup(g: &mut Gens, key: &Key, cap: usize) -> Option<Address> {
        if let Some(a) = g.cur.get(key) {
            return Some(*a);
        }
        let a = g.old.remove(key)?;
        insert(g, *key, a, cap);
        Some(a)
    }

    /// `cap` is [`CAPACITY`]; the loom model uses 1 so that every insert rotates the generations.
    fn insert(g: &mut Gens, key: Key, a: Address, cap: usize) {
        if g.cur.len() >= cap {
            g.old = std::mem::take(&mut g.cur);
        }
        g.cur.insert(key, a);
    }

    /// Entries held now (both generations).
    pub fn len() -> usize {
        let g = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        g.as_ref().map_or(0, |g| g.cur.len() + g.old.len())
    }

    /// the lock protocol of [`recover`] (lookup under the lock, recover outside it, insert
    /// under the lock again) on a loom mutex, over every interleaving of two threads and a
    /// generation of capacity 1. Run with `RUSTFLAGS="--cfg loom" cargo test -p xone-primitives
    /// --lib loom_ --release`.
    #[cfg(all(test, loom))]
    mod loom_tests {
        use super::*;
        use loom::sync::{Arc, Mutex};

        fn key(i: u8) -> Key {
            (B256::repeat_byte(i), [i; EXTRA_SEAL])
        }

        fn recover_in(m: &Mutex<Gens>, k: Key, want: Address) -> Address {
            if let Some(a) = lookup(&mut m.lock().unwrap_or_else(|e| e.into_inner()), &k, 1) {
                return a;
            }
            // the recovery runs with the lock released, as in `recover`
            let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
            insert(&mut g, k, want, 1);
            want
        }

        #[test]
        fn loom_two_threads_never_see_a_wrong_or_lost_signer() {
            loom::model(|| {
                let m = Arc::new(Mutex::new(Gens::default()));
                let t = {
                    let m = m.clone();
                    loom::thread::spawn(move || {
                        let a = recover_in(&m, key(1), Address::repeat_byte(1));
                        let b = recover_in(&m, key(2), Address::repeat_byte(2));
                        (a, b)
                    })
                };
                let c = recover_in(&m, key(2), Address::repeat_byte(2));
                let d = recover_in(&m, key(1), Address::repeat_byte(1));
                let Ok((a, b)) = t.join() else {
                    panic!("worker thread panicked")
                };
                assert_eq!(
                    (a, b, c, d),
                    (
                        Address::repeat_byte(1),
                        Address::repeat_byte(2),
                        Address::repeat_byte(2),
                        Address::repeat_byte(1),
                    )
                );
                let g = m.lock().unwrap_or_else(|e| e.into_inner());
                // the last inserted or promoted key is always held; no generation exceeds CAPACITY
                assert!(g.cur.len() <= 1 && g.old.len() <= 1);
                assert!(g.cur.contains_key(&key(1)) || g.cur.contains_key(&key(2)));
                for k in [key(1), key(2)] {
                    if let Some(a) = g.cur.get(&k).or(g.old.get(&k)) {
                        assert_eq!(*a, Address::repeat_byte(k.0[0]));
                    }
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The header of the Go vectors below (`sigHashWith`, geth v1.17.10-xdc.24 `engine_v2/engine.go`).
    fn xdc24_header(base_fee: bool, bal: bool) -> Header {
        Header {
            parent_hash: B256::repeat_byte(1),
            uncle_hash: B256::repeat_byte(2),
            coinbase: Address::repeat_byte(0xc0),
            state_root: B256::repeat_byte(3),
            tx_root: B256::repeat_byte(4),
            receipt_root: B256::repeat_byte(5),
            difficulty: alloy_primitives::U256::from(1u64),
            number: 1_000_000,
            gas_limit: 420_000_000,
            gas_used: 21_000,
            timestamp: 1_700_000_000,
            extra_data: [&[2u8, 0, 0, 0][..], &[0u8; 8]].concat().into(),
            validators: vec![0x11; 40].into(),
            penalties: vec![0x22; 20].into(),
            base_fee: base_fee.then(|| alloy_primitives::U256::from(12_500_000_000u64)),
            block_access_list_hash: bal.then(|| B256::repeat_byte(0xba)),
            ..Header::default()
        }
    }

    /// F-2026-19601, geth xdc.24 `sigHashWith(header, bindBAL)`. The digests are the output of the Go
    /// function's encoding (its field list and the go-ethereum `rlp` package, run on the same header) for the
    /// four cases: not bound, bound, bound with no field set, bound without a base fee.
    #[test]
    fn audit_f19601_v2_sig_hash_with_matches_the_xdc24_go_digests() {
        let hex = |s: &str| B256::from_slice(&alloy_primitives::hex::decode(s).unwrap());
        let unbound = hex("5e720571c430cfed14ca5c6bddbdc92a94c9b4bd2d21f1d2d501bb99af515cc9");
        let bound = hex("70b641733e0aedbae305e320ee8089d7e3ac9e0d3d8ebaa3f17559f67654a7ff");
        let no_fee = hex("700c590cb2a2a1016dedb111d901c1efb75497bad6bb390cb463911cbb652534");
        let h = xdc24_header(true, true);
        assert_eq!(h.v2_sig_hash_with(false), unbound);
        assert_eq!(h.v2_sig_hash(), unbound);
        assert_eq!(h.v2_sig_hash_with(true), bound);
        // no field to bind: the same as unbound
        assert_eq!(xdc24_header(true, false).v2_sig_hash_with(true), unbound);
        assert_eq!(xdc24_header(false, true).v2_sig_hash_with(true), no_fee);
    }

    /// F-2026-19601 in geth xdc.24: the V2 seal binds `BlockAccessListHash` only from a configured
    /// `balSealBlock`, unset by default. xOne has no such setting, so its V2 digest is the default one:
    /// the same with and without the field (xdc.22 and xdc.23 bound it whenever present and rejected
    /// every seal made without it on a chain that carries the field).
    #[test]
    fn audit_f19601_v2_sig_hash_does_not_bind_the_block_access_list_hash() {
        let mut h = Header {
            validators: vec![0xaa; 20].into(),
            base_fee: Some(alloy_primitives::U256::from(12_500_000_000u64)),
            ..Header::default()
        };
        let without = h.v2_sig_hash();
        h.block_access_list_hash = Some(B256::repeat_byte(1));
        let one = h.v2_sig_hash();
        h.block_access_list_hash = Some(B256::repeat_byte(2));
        assert_eq!(without, one);
        assert_eq!(without, h.v2_sig_hash());
    }

    #[test]
    #[cfg_attr(miri, ignore = "libsecp256k1 is C, which miri cannot run")]
    fn signer_cache_reuses_recovery_and_never_caches_failure() {
        let key = secp256k1::SecretKey::from_secret_bytes([7u8; 32]).unwrap();
        let hash = keccak256(b"490 header");
        let (id, rs) =
            RecoverableSignature::sign_ecdsa_recoverable(Message::from_digest(hash.0), &key)
                .serialize_compact();
        let mut sig = rs.to_vec();
        sig.push(u8::from(id));
        let want = ecrecover(&hash, &sig).unwrap();
        let (r0, _) = signer_cache::stats();
        for _ in 0..5 {
            assert_eq!(signer_cache::recover(&hash, &sig), Ok(want));
        }
        let (r1, h1) = signer_cache::stats();
        assert!(r1 - r0 <= 1 && h1 >= 4, "{r0} {r1} {h1}");
        // another digest with the same signature recovers on its own
        let other = keccak256(b"490 other");
        assert_eq!(signer_cache::recover(&other, &sig), ecrecover(&other, &sig));
        // a failing signature is never cached as success
        let mut bad = sig.clone();
        bad[64] = 9;
        for _ in 0..3 {
            assert_eq!(signer_cache::recover(&hash, &bad), Err(SealError::Invalid));
        }
        assert!(signer_cache::len() <= 2 * signer_cache::CAPACITY);
    }
    use k256::ecdsa::SigningKey;

    /// geth recovers the same address from `(r, s, v)` and from `(r, N - s, v ^ 1)`; only a
    /// caller that checks low-S (a QC) refuses the second.
    #[test]
    #[cfg_attr(miri, ignore = "libsecp256k1 is C, which miri cannot run")]
    fn high_s_signature_recovers_the_same_address() {
        let key = SigningKey::from_slice(&[7u8; 32]).unwrap();
        let hash = keccak256(b"high s");
        let (sig, id) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
        let mut low = sig.to_bytes().to_vec();
        low.push(id.to_byte());
        let want = ecrecover(&hash, &low).unwrap();

        let n = alloy_primitives::U256::from_be_slice(&hex_n());
        let s = alloy_primitives::U256::from_be_slice(&low[32..64]);
        let mut high = low.clone();
        high[32..64].copy_from_slice(&(n - s).to_be_bytes::<32>());
        high[64] ^= 1;
        assert_eq!(ecrecover(&hash, &high), Ok(want));
    }

    /// The constants are the curve order and its floor half; [`is_low_s`] takes `s` up to N/2 and
    /// `v` 0 or 1 only.
    #[test]
    fn half_n_is_n_over_two_and_bounds_is_low_s() {
        assert_eq!(SECP256K1_N, U256::from_be_slice(&hex_n()));
        assert_eq!(SECP256K1_HALF_N, SECP256K1_N >> 1);
        let with = |s: U256, v: u8| {
            let mut sig = [1u8; 65];
            sig[32..64].copy_from_slice(&s.to_be_bytes::<32>());
            sig[64] = v;
            sig
        };
        assert!(is_low_s(&with(SECP256K1_HALF_N, 0)));
        assert!(is_low_s(&with(U256::from(1u8), 1)));
        assert!(!is_low_s(&with(SECP256K1_HALF_N + U256::from(1u8), 0)));
        assert!(!is_low_s(&with(U256::ZERO, 0)));
        assert!(!is_low_s(&with(U256::from(1u8), 2)));
        assert!(!is_low_s(&with(U256::from(1u8), 27)));
        assert!(!is_low_s(&[1u8; 64]));
    }

    /// k256's own recovery (with its verify), the implementation before libsecp256k1, as the reference.
    fn reference(hash: &B256, sig: &[u8]) -> Option<Address> {
        use k256::ecdsa::{RecoveryId, Signature, VerifyingKey};
        let signature = Signature::from_slice(sig.get(..64)?).ok()?;
        let id = RecoveryId::from_byte(*sig.get(64)?)?;
        let (signature, id) = match signature.normalize_s() {
            Some(low) => (low, RecoveryId::from_byte(sig[64] ^ 1)?),
            None => (signature, id),
        };
        let key = VerifyingKey::recover_from_prehash(hash.as_slice(), &signature, id).ok()?;
        let point = key.to_encoded_point(false);
        Some(Address::from_slice(
            &keccak256(&point.as_bytes()[1..])[12..],
        ))
    }

    /// 2,000 keys and digests, each signature in its low and high form and with every `v` byte
    /// 0..=4, plus a zero and an out-of-range `r` and `s`: the same answer as k256's recovery.
    #[test]
    #[cfg_attr(miri, ignore = "libsecp256k1 is C, which miri cannot run")]
    fn recovery_equals_k256() {
        let n = alloy_primitives::U256::from_be_slice(&hex_n());
        for i in 0u32..2_000 {
            let seed = keccak256(i.to_be_bytes());
            let Ok(key) = SigningKey::from_slice(seed.as_slice()) else {
                continue;
            };
            let hash = keccak256(seed);
            let (sig, id) = key.sign_prehash_recoverable(hash.as_slice()).unwrap();
            let mut low = sig.to_bytes().to_vec();
            low.push(id.to_byte());
            let mut high = low.clone();
            let s = alloy_primitives::U256::from_be_slice(&low[32..64]);
            high[32..64].copy_from_slice(&(n - s).to_be_bytes::<32>());
            for base in [&low, &high] {
                for v in 0u8..=4 {
                    let mut x = base.clone();
                    x[64] = v;
                    assert_eq!(ecrecover(&hash, &x).ok(), reference(&hash, &x), "{i} {v}");
                }
            }
            for (at, bytes) in [(0, [0u8; 32]), (32, [0u8; 32]), (0, hex_n()), (32, hex_n())] {
                let mut x = low.clone();
                x[at..at + 32].copy_from_slice(&bytes);
                assert_eq!(ecrecover(&hash, &x).ok(), reference(&hash, &x), "{i} {at}");
                assert!(ecrecover(&hash, &x).is_err());
            }
        }
    }

    /// `r` below `P - N`, so `v` 2 and 3 take the `r + N` branch: the same answer as k256 for every
    /// `v`, whether a point exists at that x or not.
    #[test]
    #[cfg_attr(miri, ignore = "libsecp256k1 is C, which miri cannot run")]
    fn small_r_equals_k256() {
        let hash = keccak256(b"small r");
        for r in 1u8..=64 {
            for v in 0u8..=3 {
                let mut x = vec![0u8; 65];
                x[31] = r;
                x[32..64].copy_from_slice(keccak256([r]).as_slice());
                x[64] = v;
                assert_eq!(ecrecover(&hash, &x).ok(), reference(&hash, &x), "{r} {v}");
            }
        }
    }

    fn hex_n() -> [u8; 32] {
        alloy_primitives::hex!("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
    }
}
