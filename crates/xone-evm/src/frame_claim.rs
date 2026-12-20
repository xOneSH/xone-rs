//! EIP-8141 claims (ethereum/EIPs `2a8d5a46622e`, `hegota-devnet-0`): the
//! claim `(verifier, key, msg)` a proof frame asserts, the set of claims a transaction proves
//! (what `HASCLAIM`, opcode 0xb4, looks up), and the native secp256k1 and P-256 protocol
//! verifiers.
//!
//! This is the stateless part of proof execution; [`crate::frame_proof`] runs the frames. It
//! applies to [`crate::frame::Profile::Hegota0`] transactions.

use crate::frame::{Frame, FrameTx, Mode, Profile};
use alloy_primitives::{address, keccak256, Address, B256, U256};
use std::collections::HashSet;

/// `SECP256K1_VERIFIER`, a provisional devnet address in the pinned text.
pub const SECP256K1_VERIFIER: Address = address!("00000000000000000000000000000000000081a1");
/// `P256_VERIFIER`, a provisional devnet address in the pinned text.
pub const P256_VERIFIER: Address = address!("00000000000000000000000000000000000081a2");

/// `LEANSPHINCS_VERIFIER`, a provisional devnet address in the pinned text. Reserved as
/// claim-only here; its post-quantum verification is not in this tree.
pub const LEANSPHINCS_VERIFIER: Address = address!("00000000000000000000000000000000000081a3");

/// secp256k1 order.
pub(crate) const SECP256K1_N: U256 = U256::from_limbs([
    0xbfd25e8cd0364141,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    0xffffffffffffffff,
]);
/// secp256r1 order.
pub(crate) const N_R1: U256 = U256::from_limbs([
    0xf3b9cac2fc632551,
    0xbce6faada7179e84,
    0xffffffffffffffff,
    0xffffffff00000000,
]);

/// Whether `a` is a claim-only protocol verifier under `profile`. [`Profile::Hegota0`] has the
/// secp256k1 and leanSPHINCS verifiers only (`0x81a2` is removed).
pub fn is_protocol_verifier_on(profile: Profile, a: Address) -> bool {
    match profile {
        Profile::Hegota0 | Profile::Hegota0Lean160 => {
            matches!(a, SECP256K1_VERIFIER | LEANSPHINCS_VERIFIER)
        }
    }
}

/// [`protocol_gas`] under `profile`: leanSPHINCS is evaluated natively at the gas of the profile's
/// parameter set ([`Profile::lean_sphincs`]: 21,200 on [`Profile::Hegota0`]) and `0x81a2` is no
/// verifier.
pub fn protocol_gas_on(profile: Profile, verifier: Address) -> Option<u64> {
    match verifier {
        LEANSPHINCS_VERIFIER => Some(profile.lean_sphincs().gas),
        P256_VERIFIER => None,
        _ => protocol_gas(verifier),
    }
}

/// [`protocol_verify`] under `profile`, as [`protocol_gas_on`].
pub fn protocol_verify_on(profile: Profile, verifier: Address, input: &[u8]) -> Option<bool> {
    match verifier {
        LEANSPHINCS_VERIFIER => Some(leansphincs_verifier_with(profile.lean_sphincs(), input)),
        P256_VERIFIER => None,
        _ => protocol_verify(verifier, input),
    }
}

/// The fixed `key || msg || pk || signature` length of the leanSPHINCS verifier under `profile`.
pub fn leansphincs_input_len(profile: Profile) -> usize {
    let p = profile.lean_sphincs();
    64 + p.public_key_len + p.signature_len
}

/// `leansphincs_verifier` of hegota-devnet-0: `input` is `key (keccak256(pk)) || msg || pk (36) ||
/// signature (5646)`; the scheme signs `msg` followed by four zero bytes.
pub fn leansphincs_verifier(input: &[u8]) -> bool {
    leansphincs_verifier_with(&crate::frame_sphincs::LEAN_SPHINCS_144, input)
}

/// The leanSPHINCS verifier for the parameter set `p`: `input` is `key (keccak256(pk)) || msg || pk
/// || signature` at `p`'s lengths; the scheme signs `msg` followed by `p.message_len - 32` zero bytes.
pub fn leansphincs_verifier_with(p: &crate::frame_sphincs::Params, input: &[u8]) -> bool {
    let tail = p.public_key_len + p.signature_len;
    let m: Vec<u8> = if input.len() == 64 + tail {
        // a 32-byte claim message, followed by `message_len - 32` zero bytes
        let mut m = input[32..64].to_vec();
        m.resize(p.message_len, 0);
        m
    } else if p.message_len == 40 && input.len() == 72 + tail {
        // the 160-bit set: the full 40-byte SHAKE256 signing digest
        input[32..72].to_vec()
    } else {
        return false;
    };
    let key = &input[..32];
    let at = input.len() - tail;
    let (pk, sig) = input[at..].split_at(p.public_key_len);
    if key != keccak256(pk).as_slice() {
        return false;
    }
    p.verify(pk, &m, sig)
}

/// Gas of the protocol verifiers (the pinned table): the frame's remaining execution gas must
/// cover it for the claim to hold.
pub mod gas {
    pub const SECP256K1_VERIFIER: u64 = 3_000;
    pub const P256_VERIFIER: u64 = 6_900;
    /// Hegota0 only: 830 Keccak permutations at 25.5 gas, rounded up.
    pub const LEANSPHINCS_VERIFIER: u64 = 21_200;
    /// [`crate::frame::Profile::Hegota0Lean160`] only. TARGET, OPEN until EIP-8141 pins a 160-bit
    /// gas: the devnet-0 rule above applied to the 160-bit set, 921 Keccak permutations at 25.5 gas,
    /// rounded up to the next hundred (ARITHMETIC). lean-sphincs `b8baf1bf` measures at most 91,330
    /// gas for its EVM reference contract (`evm/gas.json`); that is contract execution, not a
    /// protocol price.
    pub const LEANSPHINCS_160_VERIFIER: u64 = 23_500;
}

/// A claim: `verifier` attests that `key` authorizes `msg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Claim {
    pub verifier: Address,
    pub key: B256,
    pub msg: B256,
}

/// `resolve_claim`: `key`, `msg` (a zero `msg` stands for `sig_hash`) and the proof. `None` when
/// the data is shorter than the 64-byte claim, which static validation already refuses.
pub fn resolve_claim(data: &[u8], sig_hash: B256) -> Option<(B256, B256, &[u8])> {
    let key = B256::from_slice(data.get(..32)?);
    let mut msg = B256::from_slice(data.get(32..64)?);
    if msg.is_zero() {
        msg = sig_hash;
    }
    Some((key, msg, &data[64..]))
}

/// The set of claims the proof frames of one transaction prove. `HASCLAIM` depends on the set
/// only: not on frame order, on repeats, or on the proofs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClaimSet(HashSet<Claim>);

impl ClaimSet {
    /// The claims of `tx`'s proof frames, each message resolved against the canonical signature
    /// hash. Empty for a transaction without proof frames.
    pub fn of(tx: &FrameTx) -> Self {
        let mut proofs = tx
            .frames
            .iter()
            .filter(|f| f.mode == Mode::Proof)
            .peekable();
        if proofs.peek().is_none() {
            return Self::default();
        }
        let sig_hash = tx.signature_hash();
        Self(proofs.filter_map(|f| claim_of(tx, f, sig_hash)).collect())
    }

    /// `HASCLAIM(verifier, key, msg)` on whole stack words. A `verifier` with any of its upper 12
    /// bytes set matches no claim.
    pub fn has(&self, verifier: U256, key: U256, msg: U256) -> bool {
        let word = verifier.to_be_bytes::<32>();
        if word[..12].iter().any(|b| *b != 0) {
            return false;
        }
        self.0.contains(&Claim {
            verifier: Address::from_slice(&word[12..]),
            key: B256::from(key.to_be_bytes::<32>()),
            msg: B256::from(msg.to_be_bytes::<32>()),
        })
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn claim_of(tx: &FrameTx, f: &Frame, sig_hash: B256) -> Option<Claim> {
    let (key, msg, _) = resolve_claim(&f.data, sig_hash)?;
    Some(Claim {
        verifier: tx.target(f),
        key,
        msg,
    })
}

/// Execution gas a protocol verifier charges, `None` when `verifier` is not one this module
/// evaluates.
pub fn protocol_gas(verifier: Address) -> Option<u64> {
    match verifier {
        SECP256K1_VERIFIER => Some(gas::SECP256K1_VERIFIER),
        P256_VERIFIER => Some(gas::P256_VERIFIER),
        _ => None,
    }
}

/// Native evaluation of a protocol verifier on `key || msg || proof` (`msg` already resolved).
/// `None` when `verifier` is not a protocol verifier here; otherwise whether the signature is
/// valid. The gas check is the caller's: see [`protocol_gas`].
pub fn protocol_verify(verifier: Address, input: &[u8]) -> Option<bool> {
    match verifier {
        SECP256K1_VERIFIER => Some(secp256k1_verifier(input)),
        P256_VERIFIER => Some(p256_verifier(input)),
        _ => None,
    }
}

/// `secp256k1_verifier`: `input` is `key (signer address, left-padded) || msg || v || r || s`,
/// 129 bytes, with `v` in 0..=1 and a canonical low-`s` signature.
pub fn secp256k1_verifier(input: &[u8]) -> bool {
    if input.len() != 129 {
        return false;
    }
    let (key, msg, v) = (&input[0..32], &input[32..64], input[64]);
    let r = U256::from_be_slice(&input[65..97]);
    let s = U256::from_be_slice(&input[97..129]);
    if v > 1 || r.is_zero() || r >= SECP256K1_N || s.is_zero() || s > SECP256K1_N >> 1 {
        return false;
    }
    let mut rsv = [0u8; 65];
    rsv[..64].copy_from_slice(&input[65..129]);
    rsv[64] = v;
    match xone_primitives::ecrecover(&B256::from_slice(msg), &rsv) {
        Ok(who) => key[..12].iter().all(|b| *b == 0) && key[12..] == who[..],
        Err(_) => false,
    }
}

/// `p256_verifier`: `input` is `key (address of the public key, left-padded) || msg || r || s ||
/// qx || qy`, 192 bytes, with a canonical low-`s` signature. The address is
/// `keccak256(qx || qy)[12:]`.
pub fn p256_verifier(input: &[u8]) -> bool {
    if input.len() != 192 {
        return false;
    }
    let key = &input[0..32];
    let r = U256::from_be_slice(&input[64..96]);
    let s = U256::from_be_slice(&input[96..128]);
    if r.is_zero() || r >= N_R1 || s.is_zero() || s > N_R1 >> 1 {
        return false;
    }
    let who = keccak256(&input[128..192]);
    if key[..12].iter().any(|b| *b != 0) || key[12..] != who[12..] {
        return false;
    }
    // P256VERIFY takes `msg || r || s || qx || qy`.
    revm::precompile::secp256r1::verify_impl(&input[32..192])
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{hex, Bytes};

    fn word(n: u8) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[31] = n;
        w
    }

    fn data(key: [u8; 32], msg: [u8; 32], proof: &[u8]) -> Bytes {
        let mut d = key.to_vec();
        d.extend_from_slice(&msg);
        d.extend_from_slice(proof);
        Bytes::from(d)
    }

    fn proof_frame(to: Address, data: Bytes) -> Frame {
        Frame {
            mode: Mode::Proof,
            flags: 0,
            to: Some(to),
            execution_gas: 80_000,
            state_gas: 0,
            value: U256::ZERO,
            data,
        }
    }

    fn tx(frames: Vec<Frame>) -> FrameTx {
        FrameTx {
            chain_id: 1,
            profile: Profile::Hegota0,
            nonce_keys: vec![],
            nonce_seq: 1,
            sender: Address::repeat_byte(1),
            frames,
            max_fee: Bytes::from_static(&[1]),
            max_priority_fee: Bytes::new(),
            blob_hashes: vec![],
        }
    }

    fn left_pad(a: Address) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(a.as_slice());
        w
    }

    /// A known answer made outside this tree (a plain-Python secp256k1 signer, key `0x0707..07`,
    /// deterministic nonce): `msg`, `v || r || s` with low `s`, and the signer's address from the
    /// public key `px || py`.
    fn secp_vector() -> (B256, [u8; 65], Address) {
        let msg = B256::from(hex!(
            "dd1b3c312cf7d816130354452e9629ce39355b0c534129dd26a08cd9a4502ede"
        ));
        let mut sig = [0u8; 65];
        sig[0] = 1;
        sig[1..33].copy_from_slice(&hex!(
            "700ea290a943cb8d620ae69698d9ead8dd1bb303ce31fe74594fe75718236a26"
        ));
        sig[33..].copy_from_slice(&hex!(
            "0084b25105021c40724aa58b25da684625c3fa2cee0fe5b6f60833d1ab1ea0c5"
        ));
        let public = [
            hex!("989c0b76cb563971fdc9bef31ec06c3560f3249d6ee9e5d83c57625596e05f6f"),
            hex!("631f4d05b3ae518776ee08755a7703e64b2ebc32547504de0b55a142d4ecdf80"),
        ]
        .concat();
        (msg, sig, Address::from_slice(&keccak256(public)[12..]))
    }

    fn secp_input(key: [u8; 32], msg: B256, sig: &[u8; 65]) -> Vec<u8> {
        let mut i = key.to_vec();
        i.extend_from_slice(msg.as_slice());
        i.extend_from_slice(sig);
        i
    }

    #[test]
    fn resolve_claim_substitutes_the_signature_hash_for_a_zero_msg() {
        let sig_hash = B256::repeat_byte(0xaa);
        let d = data(word(1), [0; 32], &[7, 8]);
        let (key, msg, proof) = resolve_claim(&d, sig_hash).unwrap();
        assert_eq!(
            (key, msg, proof),
            (B256::from(word(1)), sig_hash, &[7u8, 8][..])
        );
        let d = data(word(1), word(5), &[]);
        let (_, msg, proof) = resolve_claim(&d, sig_hash).unwrap();
        assert_eq!((msg, proof.len()), (B256::from(word(5)), 0));
        assert!(resolve_claim(&d[..63], sig_hash).is_none());
    }

    #[test]
    fn has_claim_follows_the_set_of_claims_only() {
        let v = Address::repeat_byte(2);
        let a = proof_frame(v, data(word(1), word(5), &[1]));
        // Same claim, another proof, repeated; and another claim under another verifier.
        let b = proof_frame(v, data(word(1), word(5), &[2, 2]));
        let c = proof_frame(Address::repeat_byte(3), data(word(1), word(5), &[]));
        let t = tx(vec![a.clone(), b.clone(), c.clone()]);
        let set = ClaimSet::of(&t);
        assert_eq!(set.len(), 2);
        let yes = |v: Address, k: u8, m: u8| {
            set.has(
                U256::from_be_bytes(left_pad(v)),
                U256::from(k),
                U256::from(m),
            )
        };
        assert!(yes(v, 1, 5));
        assert!(yes(Address::repeat_byte(3), 1, 5));
        assert!(!yes(v, 2, 5), "another key");
        assert!(!yes(v, 1, 6), "another message");
        assert!(!yes(Address::repeat_byte(4), 1, 5), "another verifier");
        // Order does not matter.
        assert_eq!(set, ClaimSet::of(&tx(vec![c, b, a])));
        // A verifier word with an upper byte set matches nothing, whatever its low 20 bytes.
        let mut w = left_pad(v);
        w[0] = 1;
        assert!(!set.has(U256::from_be_bytes(w), U256::from(1), U256::from(5)));
    }

    #[test]
    fn a_zero_msg_claim_is_testable_by_the_signature_hash_and_not_by_zero() {
        let v = Address::repeat_byte(2);
        let t = tx(vec![
            proof_frame(v, data(word(1), [0; 32], &[9])),
            Frame {
                mode: Mode::Default,
                flags: 0,
                to: Some(Address::repeat_byte(5)),
                execution_gas: 1,
                state_gas: 0,
                value: U256::ZERO,
                data: Bytes::new(),
            },
        ]);
        let set = ClaimSet::of(&t);
        let vw = U256::from_be_bytes(left_pad(v));
        assert!(set.has(vw, U256::from(1), U256::from_be_bytes(t.signature_hash().0)));
        assert!(!set.has(vw, U256::from(1), U256::ZERO));
        assert_eq!(set.len(), 1, "only proof frames make claims");
    }

    #[test]
    fn a_proof_frame_without_a_target_claims_under_the_sender_and_a_tx_without_proofs_has_none() {
        let mut f = proof_frame(Address::ZERO, data(word(1), word(5), &[]));
        f.to = None;
        let t = tx(vec![f]);
        let set = ClaimSet::of(&t);
        assert!(set.has(
            U256::from_be_bytes(left_pad(t.sender)),
            U256::from(1),
            U256::from(5)
        ));
        let none = ClaimSet::of(&tx(vec![]));
        assert!(none.is_empty());
    }

    /// The leanSPHINCS verifier takes the parameter set of the profile: devnet-0's 144-bit set and
    /// 21,200 gas by default, the 160-bit set and its target gas on `Hegota0Lean160`; the address
    /// table is the same.
    #[test]
    fn the_leansphincs_verifier_follows_the_profile_set() {
        use crate::frame::Profile;
        assert_eq!(
            protocol_gas_on(Profile::Hegota0, LEANSPHINCS_VERIFIER),
            Some(21_200)
        );
        assert_eq!(
            protocol_gas_on(Profile::Hegota0Lean160, LEANSPHINCS_VERIFIER),
            Some(23_500)
        );
        assert_eq!(leansphincs_input_len(Profile::Hegota0), 64 + 36 + 5_646);
        assert_eq!(
            leansphincs_input_len(Profile::Hegota0Lean160),
            64 + 40 + 6_772
        );
        for p in [Profile::Hegota0, Profile::Hegota0Lean160] {
            assert!(is_protocol_verifier_on(p, LEANSPHINCS_VERIFIER));
            assert!(is_protocol_verifier_on(p, SECP256K1_VERIFIER));
            assert!(!is_protocol_verifier_on(p, P256_VERIFIER));
            assert_eq!(protocol_gas_on(p, P256_VERIFIER), None);
            assert_eq!(protocol_gas_on(p, SECP256K1_VERIFIER), Some(3_000));
        }
        // a 160-bit-length input whose key is keccak256(pk) but whose signature is zero is refused,
        // and a devnet-0-length input is refused by the 160-bit set by length
        let pk = [7u8; 40];
        let input = [keccak256(pk).as_slice(), &[1u8; 32], &pk, &[0u8; 6_772]].concat();
        assert_eq!(
            protocol_verify_on(Profile::Hegota0Lean160, LEANSPHINCS_VERIFIER, &input),
            Some(false)
        );
        assert_eq!(
            protocol_verify_on(Profile::Hegota0, LEANSPHINCS_VERIFIER, &input),
            Some(false)
        );
        let short = vec![0u8; leansphincs_input_len(Profile::Hegota0)];
        assert!(!leansphincs_verifier_with(
            Profile::Hegota0Lean160.lean_sphincs(),
            &short
        ));
    }

    #[test]
    fn protocol_verifier_gas_and_addresses() {
        assert_eq!(protocol_gas(SECP256K1_VERIFIER), Some(3_000));
        assert_eq!(protocol_gas(P256_VERIFIER), Some(6_900));
        assert_eq!(protocol_gas(Address::repeat_byte(2)), None);
        assert_eq!(protocol_verify(Address::repeat_byte(2), &[]), None);
        assert_eq!(&SECP256K1_VERIFIER.0[18..], &[0x81, 0xa1]);
        assert_eq!(&P256_VERIFIER.0[18..], &[0x81, 0xa2]);
    }

    #[test]
    fn proof_frame_counters_count_each_outcome() {
        use crate::frame_proof::{counters as c, protocol_proof};
        let p = Profile::Hegota0;
        let before: Vec<u64> = (0..4).map(|o| c::calls(0, o)).collect();
        let gas = c::gas(0);
        let (msg, sig, who) = secp_vector();
        let good = secp_input(left_pad(who), msg, &sig);
        assert_eq!(
            protocol_proof(p, SECP256K1_VERIFIER, &good, 100_000),
            Some(true)
        );
        let mut other_msg = good.clone();
        other_msg[40] ^= 1;
        assert_eq!(
            protocol_proof(p, SECP256K1_VERIFIER, &other_msg, 100_000),
            Some(false)
        );
        assert_eq!(
            protocol_proof(p, SECP256K1_VERIFIER, &good[..100], 100_000),
            Some(false)
        );
        // below the warm access plus 3,000: nothing verified, no gas
        assert_eq!(
            protocol_proof(p, SECP256K1_VERIFIER, &good, 3_099),
            Some(false)
        );
        // not a protocol verifier: not counted
        assert_eq!(
            protocol_proof(p, Address::repeat_byte(2), &good, 100_000),
            None
        );
        // other tests may evaluate the same verifier at the same time: at least one each
        for (o, b) in before.iter().enumerate() {
            assert!(c::calls(0, o) > *b, "{}", c::OUTCOMES[o]);
        }
        assert!(c::gas(0) >= gas + 3 * 3_000);
        assert_eq!(c::calls(9, 0), 0);
        assert_eq!(c::VERIFIERS, ["0x81a1", "0x81a3"]);
    }

    #[test]
    fn secp256k1_verifier_accepts_the_signer_and_nothing_else() {
        let (msg, sig, who) = secp_vector();
        let key = left_pad(who);
        let good = secp_input(key, msg, &sig);
        assert!(secp256k1_verifier(&good));
        assert_eq!(protocol_verify(SECP256K1_VERIFIER, &good), Some(true));

        let mut other_key = good.clone();
        other_key[31] ^= 1;
        assert!(!secp256k1_verifier(&other_key), "another signer");
        let mut other_msg = good.clone();
        other_msg[40] ^= 1;
        assert!(!secp256k1_verifier(&other_msg), "another message");
        let mut high_bits = good.clone();
        high_bits[0] = 1;
        assert!(!secp256k1_verifier(&high_bits), "key with upper bytes set");
        assert!(!secp256k1_verifier(&good[..128]), "short");
        let mut long = good.clone();
        long.push(0);
        assert!(!secp256k1_verifier(&long), "long");
        let mut v2 = good.clone();
        v2[64] = 2;
        assert!(!secp256k1_verifier(&v2), "v above 1");
        let mut flipped = good.clone();
        flipped[64] ^= 1;
        assert!(!secp256k1_verifier(&flipped), "the other recovery id");
        let mut zero_r = good.clone();
        zero_r[65..97].fill(0);
        assert!(!secp256k1_verifier(&zero_r), "r is zero");
        // The high-s twin recovers the same signer under libsecp256k1 but is not canonical.
        let s = U256::from_be_slice(&good[97..129]);
        let high = (SECP256K1_N - s).to_be_bytes::<32>();
        let mut twin = good.clone();
        twin[97..129].copy_from_slice(&high);
        twin[64] ^= 1;
        assert!(!secp256k1_verifier(&twin), "high s");
    }

    #[test]
    fn p256_verifier_checks_the_key_address_the_range_and_the_signature() {
        let h = |s: &str| hex::decode(s).unwrap();
        let msg = h("dd1b3c312cf7d816130354452e9629ce39355b0c534129dd26a08cd9a4502ede");
        let r = h("0753c1399db2f11314e6a2e667ea7edf667592d0ec17d49dc2aa44fad4607740");
        let s = h("354f994ba7fb75d22153bd331b53401960b1f5489f0e12587cf341c30ea9b045");
        let qx = h("471c3e758c4904285bba7e53118ed0f524adeb0757d25bd2f8e7b0d76dfa714c");
        let qy = h("dd520f7aca8a8b917acc37f51de8f0c9bbe3ad858382e702dc25a12d09f7a858");
        let who = Address::from_slice(&keccak256([qx.clone(), qy.clone()].concat())[12..]);
        let build = |key: [u8; 32], msg: &[u8], r: &[u8], s: &[u8]| {
            [&key[..], msg, r, s, &qx, &qy].concat()
        };
        let good = build(left_pad(who), &msg, &r, &s);
        assert!(p256_verifier(&good));
        assert_eq!(protocol_verify(P256_VERIFIER, &good), Some(true));

        assert!(!p256_verifier(&build(
            left_pad(Address::repeat_byte(9)),
            &msg,
            &r,
            &s
        )));
        let mut high_key = left_pad(who);
        high_key[0] = 1;
        assert!(!p256_verifier(&build(high_key, &msg, &r, &s)));
        let mut other_msg = msg.clone();
        other_msg[0] ^= 1;
        assert!(!p256_verifier(&build(left_pad(who), &other_msg, &r, &s)));
        assert!(!p256_verifier(&good[..191]), "short");
        assert!(
            !p256_verifier(&build(left_pad(who), &msg, &[0; 32], &s)),
            "r is zero"
        );
        // P256VERIFY accepts the high-s twin; the claim must not.
        let n_r1 = N_R1;
        let high = (n_r1 - U256::from_be_slice(&s)).to_be_bytes::<32>();
        let twin = build(left_pad(who), &msg, &r, &high);
        let mut raw = twin[32..].to_vec();
        raw.truncate(160);
        assert!(
            revm::precompile::secp256r1::verify_impl(&raw),
            "the precompile takes high s"
        );
        assert!(!p256_verifier(&twin), "high s");
    }
    /// The 160-bit set takes the full 40-byte SHAKE256 signing digest as
    /// key || digest (40) || pk || signature. The same signature is not accepted for the digest's
    /// first 32 bytes followed by eight zero bytes, and the 32-byte form stays the only one on
    /// the 144-bit set.
    #[test]
    fn the_160_bit_set_verifies_the_full_40_byte_digest() {
        let unhex = |h: &str| -> Vec<u8> {
            (0..h.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                .collect()
        };
        let rows: Vec<Vec<&str>> = include_str!("../testdata/lean_sphincs_160_vectors.tsv")
            .lines()
            .map(|l| l.split('\t').collect())
            .collect();
        let r = rows.iter().find(|r| r[1] == "1").unwrap();
        let (pk, m, sig) = (unhex(r[2]), unhex(r[3]), unhex(r[4]));
        assert!(
            m[32..].iter().any(|b| *b != 0),
            "the vector's tail is not zero"
        );
        let key = keccak256(&pk);
        let p160 = Profile::Hegota0Lean160.lean_sphincs();
        let full = [key.as_slice(), &m, &pk, &sig].concat();
        assert!(leansphincs_verifier_with(p160, &full), "40-byte digest");
        let padded = [key.as_slice(), &m[..32], &pk, &sig].concat();
        assert!(
            !leansphincs_verifier_with(p160, &padded),
            "32-byte prefix with eight zero bytes"
        );
        assert!(!leansphincs_verifier_with(
            Profile::Hegota0.lean_sphincs(),
            &full
        ));
        // a wrong key binding is refused on the 40-byte form too
        let mut bad = full.clone();
        bad[0] ^= 1;
        assert!(!leansphincs_verifier_with(p160, &bad));
        // other lengths are refused
        assert!(!leansphincs_verifier_with(p160, &full[..full.len() - 1]));
    }
}
