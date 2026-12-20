//! The proof of possession of a post-quantum key (EIP-8483 rule): signed once, at leaf 0, over a
//! message bound to the chain id, the profile id, the validator address and the public key. Its
//! domain tag and trailer code (4) belong to no consensus kind, so a proof never verifies as a
//! vote, timeout or seal, and a consensus signature never verifies as a proof. The leaf log never
//! hands out leaf 0, so a proof is never re-signed.

use crate::keys::{PqSigningKey, SignError};
use crate::msg::{Msg36, TRAILER_MAGIC};
use crate::pair::PqPair;
use alloy_primitives::keccak256;

/// Trailer code of a proof of possession. Not a [`crate::msg::Kind`].
pub const POP_CODE: u8 = 4;
/// Domain tag, also the ML-DSA context string.
pub const POP_TAG: &[u8] = b"xone-pq/v1/pop";

/// The 36 bytes a key signs to prove possession. Fixed big-endian layout, the tag length first.
pub fn pop_msg36(chain_id: u64, profile_id: u32, owner: &[u8; 20], pk: &[u8]) -> Msg36 {
    let mut v = Vec::with_capacity(2 + POP_TAG.len() + 8 + 4 + 20 + 4 + pk.len());
    v.push(u8::try_from(POP_TAG.len()).unwrap_or(u8::MAX));
    v.extend_from_slice(POP_TAG);
    v.push(POP_CODE);
    v.extend_from_slice(&chain_id.to_be_bytes());
    v.extend_from_slice(&profile_id.to_be_bytes());
    v.extend_from_slice(owner);
    v.extend_from_slice(&u32::try_from(pk.len()).unwrap_or(u32::MAX).to_be_bytes());
    v.extend_from_slice(pk);
    let mut m = [0u8; 36];
    m[..32].copy_from_slice(keccak256(&v).as_slice());
    m[32..35].copy_from_slice(&TRAILER_MAGIC);
    m[35] = POP_CODE;
    m
}

/// Signs the proof of possession of `key` for `owner` at leaf 0. For the genesis ceremony and
/// tests: it does not go through the leaf log. A leanXMSS key needs leaf 0 in its range.
pub fn sign_pop(
    key: &dyn PqSigningKey,
    chain_id: u64,
    profile_id: u32,
    owner: &[u8; 20],
) -> Result<Vec<u8>, SignError> {
    let m = pop_msg36(chain_id, profile_id, owner, &key.public_key());
    key.sign_raw(0, &m, POP_TAG)
}

/// Whether `sig` is a valid proof of possession of `pk` for `owner` on this chain and profile:
/// exact key and signature lengths, a valid signature over the rebuilt message, and for a
/// stateful pair the carried leaf is 0.
pub fn verify_pop(
    pair: PqPair,
    chain_id: u64,
    profile_id: u32,
    owner: &[u8; 20],
    pk: &[u8],
    sig: &[u8],
) -> bool {
    let (pk_len, sig_len) = pair.sizes();
    if pk.len() != pk_len || sig.len() != sig_len {
        return false;
    }
    let m = pop_msg36(chain_id, profile_id, owner, pk);
    let want_leaf = pair.stateful().then_some(0);
    pair.verify_raw(pk, &m, POP_TAG, sig) == Some(want_leaf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{Falcon1024Key, FalconKey, LeanKey, LeanKey160, MlDsaKey};
    use crate::msg::{trailer_ok, Intent, Kind};

    const OWNER: [u8; 20] = [0xaa; 20];

    fn keys() -> Vec<(PqPair, Box<dyn PqSigningKey>)> {
        vec![
            (
                PqPair::EcdsaLeanXmss,
                Box::new(LeanKey::pruned(&[0x50; 32], 0, 7).unwrap()),
            ),
            (
                PqPair::EcdsaLeanXmss160,
                Box::new(LeanKey160::pruned(&[0x51; 32], 0, 7).unwrap()),
            ),
            (
                PqPair::EcdsaMlDsa65,
                Box::new(MlDsaKey::from_seed(&[0x60; 32])),
            ),
            (
                PqPair::EcdsaFalcon512,
                Box::new(FalconKey::from_seed(&[0x61; 32])),
            ),
            (
                PqPair::EcdsaFalcon1024,
                Box::new(Falcon1024Key::from_seed(&[0x62; 32])),
            ),
        ]
    }

    fn vote() -> Intent {
        Intent {
            kind: Kind::Vote,
            chain_id: 9762,
            genesis: [0x11; 32],
            fork_id: 11,
            profile_id: 7,
            round: 1791,
            epoch: 1,
            gap: 0,
            keyset_version: 1,
            keyset_hash: [0x22; 32],
            payload: [0x33; 32],
        }
    }

    #[test]
    fn valid_pop_accepted_for_both_pairs() {
        for (pair, k) in keys() {
            let sig = sign_pop(k.as_ref(), 9762, 7, &OWNER).unwrap();
            assert!(verify_pop(pair, 9762, 7, &OWNER, &k.public_key(), &sig));
        }
    }

    #[test]
    fn pop_for_another_address_chain_profile_or_key_refused() {
        let ks = keys();
        for (pair, k) in &ks {
            let pk = k.public_key();
            let sig = sign_pop(k.as_ref(), 9762, 7, &OWNER).unwrap();
            assert!(!verify_pop(*pair, 9762, 7, &[0xab; 20], &pk, &sig));
            assert!(!verify_pop(*pair, 9763, 7, &OWNER, &pk, &sig));
            assert!(!verify_pop(*pair, 9762, 8, &OWNER, &pk, &sig));
            // the same proof against a different key
            let mut other_pk = pk.clone();
            other_pk[0] ^= 1;
            assert!(!verify_pop(*pair, 9762, 7, &OWNER, &other_pk, &sig));
            // wrong lengths
            assert!(!verify_pop(*pair, 9762, 7, &OWNER, &pk, &sig[1..]));
            assert!(!verify_pop(*pair, 9762, 7, &OWNER, &pk[1..], &sig));
        }
        // the proof of one pair is not a proof of the other
        let (lean_pair, lean) = &ks[0];
        let (_, ml) = &ks[1];
        let sig = sign_pop(lean.as_ref(), 9762, 7, &OWNER).unwrap();
        assert!(!verify_pop(
            PqPair::EcdsaMlDsa65,
            9762,
            7,
            &OWNER,
            &ml.public_key(),
            &sig
        ));
        assert!(verify_pop(
            *lean_pair,
            9762,
            7,
            &OWNER,
            &lean.public_key(),
            &sig
        ));
    }

    #[test]
    fn leanxmss_pop_must_be_at_leaf_zero() {
        let (pair, k) = &keys()[0];
        let pk = k.public_key();
        let m = pop_msg36(9762, 7, &OWNER, &pk);
        let at_one = k.sign_raw(1, &m, POP_TAG).unwrap();
        assert!(!verify_pop(*pair, 9762, 7, &OWNER, &pk, &at_one));
    }

    #[test]
    fn sign_raw_refuses_a_trailer_that_is_not_its_context() {
        for (_, k) in keys() {
            let pk = k.public_key();
            let pop = pop_msg36(9762, 7, &OWNER, &pk);
            // a proof message under a consensus context, and a consensus-shaped message under the proof tag
            assert_eq!(
                k.sign_raw(0, &pop, Kind::Vote.tag()),
                Err(SignError::Trailer)
            );
            let mut not_pop = pop;
            not_pop[35] = POP_CODE.wrapping_add(1);
            assert_eq!(k.sign_raw(0, &not_pop, POP_TAG), Err(SignError::Trailer));
        }
    }

    #[test]
    fn consensus_signature_is_not_a_pop_and_the_reverse() {
        let msg_pop = pop_msg36(9762, 7, &OWNER, &[]);
        assert!(Kind::ALL.iter().all(|k| !trailer_ok(&msg_pop, *k)));
        for (pair, k) in keys() {
            let pk = k.public_key();
            // every consensus kind, signed at leaf 0 and at leaf 1
            for kind in Kind::ALL {
                let i = Intent { kind, ..vote() };
                for leaf in [0, 1] {
                    let sig = k.sign(leaf, &i.msg36(), kind).unwrap();
                    assert!(!verify_pop(pair, 9762, 7, &OWNER, &pk, &sig));
                }
            }
            // a proof under every consensus kind: the verifier refuses its trailer; and a proof
            // signature does not verify over a vote message
            let pop = sign_pop(k.as_ref(), 9762, 7, &OWNER).unwrap();
            let pop_m = pop_msg36(9762, 7, &OWNER, &pk);
            for kind in Kind::ALL {
                assert_eq!(pair.verify(&pk, &pop_m, kind, &pop), None);
                let i = Intent { kind, ..vote() };
                assert_eq!(pair.verify(&pk, &i.msg36(), kind, &pop), None);
            }
        }
    }
}
