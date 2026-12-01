//! Lab prototype of PQ masternode signatures: a hybrid (secp256k1 AND ML-DSA-65) QC verifier behind the crypto-agility
//! `PqVerifier` interface. Research only: it is never linked by a shipping crate
//! (`tests/no_ship.rs`), and the shipping rule `never_active` refuses every PQ id, so nothing here
//! can run on a public network. The format and rules are `docs/pq/proposals/validators-qc-tc.md`
//! and `docs/pq/apothem-activation.md` section 4.

use alloy_primitives::B256;
use alloy_primitives::{keccak256, Address, Bytes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, Signer as _};
use fips204::traits::{SerDes, Verifier as _};
use k256::ecdsa::SigningKey;
use xone_primitives::{
    verify_hybrid, AlgorithmId, CryptoError, Domain, HybridKey, HybridSignature, PqVerifier,
    PublicKey, Secp256k1Verifier, Signature,
};

/// ML-DSA-65 (`0x0002`) through `fips204 =0.5.0` (lab input only).
pub struct MlDsa65;

impl PqVerifier for MlDsa65 {
    fn algorithm(&self) -> u16 {
        0x0002
    }
    fn verify(&self, ctx: &[u8], digest: &B256, key: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        let key: [u8; ml_dsa_65::PK_LEN] = key.try_into().map_err(|_| CryptoError::Mismatch)?;
        let sig: &[u8; ml_dsa_65::SIG_LEN] = sig.try_into().map_err(|_| CryptoError::Mismatch)?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(key).map_err(|_| CryptoError::Mismatch)?;
        pk.verify(digest.as_slice(), sig, ctx)
            .then_some(())
            .ok_or(CryptoError::Mismatch)
    }
}

/// The verdict on one QC.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// At least the threshold of distinct masternodes signed with both parts.
    Accept { counted: usize },
    /// Fewer counted votes than the threshold.
    Below { counted: usize, need: usize },
    /// Larger than the byte cap: refused before any signature is verified (V-B7).
    TooLarge { bytes: usize, cap: usize },
}

/// `count >= masternodes * 0.667`, in integers.
pub fn threshold(masternodes: usize) -> usize {
    (masternodes * 667).div_ceil(1000)
}

/// Judges `votes` (masternode index, hybrid signature over `digest`) against the masternode set
/// `set`. A vote counts once per masternode, only if both parts verify (AND, never OR) and only if
/// `active` allows its PQ id. The byte cap is checked first.
pub fn verdict(
    set: &[HybridKey],
    votes: &[(usize, HybridSignature)],
    digest: &B256,
    active: &dyn Fn(u16) -> bool,
    byte_cap: usize,
) -> Verdict {
    let bytes: usize = votes.iter().map(|(_, s)| s.encode().len()).sum();
    if bytes > byte_cap {
        return Verdict::TooLarge {
            bytes,
            cap: byte_cap,
        };
    }
    let mut seen = vec![false; set.len()];
    let mut counted = 0;
    for (i, sig) in votes {
        let Some(key) = set.get(*i) else { continue };
        if seen[*i] {
            continue;
        }
        let ok = verify_hybrid(
            &Secp256k1Verifier,
            &MlDsa65,
            active,
            Domain::VoteV2,
            digest,
            key,
            sig,
        );
        if ok.is_ok() {
            seen[*i] = true;
            counted += 1;
        }
    }
    let need = threshold(set.len());
    if counted >= need {
        Verdict::Accept { counted }
    } else {
        Verdict::Below { counted, need }
    }
}

pub struct Node {
    ec: SigningKey,
    pq: ml_dsa_65::PrivateKey,
    key: HybridKey,
}

pub fn node(i: u8) -> Node {
    let ec = SigningKey::from_slice(&[i + 1; 32]).unwrap();
    let (pk, pq) = ml_dsa_65::KG::keygen_from_seed(&[i + 1; 32]);
    let p = ec.verifying_key().to_encoded_point(false);
    let addr = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
    let key = HybridKey {
        classical: PublicKey {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: Bytes::copy_from_slice(addr.as_slice()),
        },
        pq_algorithm: 0x0002,
        pq: pk.into_bytes().to_vec().into(),
    };
    Node { ec, pq, key }
}

pub fn vote(n: &Node, d: &B256) -> HybridSignature {
    let (s, id) = n.ec.sign_prehash_recoverable(d.as_slice()).unwrap();
    let mut b = s.to_bytes().to_vec();
    b.push(id.to_byte());
    let ctx = Domain::VoteV2.tag().as_bytes();
    let pq =
        n.pq.try_sign_with_seed(&[9; 32], d.as_slice(), ctx)
            .unwrap();
    HybridSignature {
        classical: Signature {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: b.into(),
        },
        pq_algorithm: 0x0002,
        pq: pq.to_vec().into(),
    }
}

/// `--qc N`: N masternodes sign one digest; times one whole QC verdict (all N votes verified,
/// both parts) over 20 rounds, one JSON line. Arithmetic of the bytes is in the line too.
pub fn bench(n: usize) {
    let n = n.clamp(1, 254);
    let nodes: Vec<Node> = (0..n)
        .map(|i| node(u8::try_from(i).unwrap_or(u8::MAX)))
        .collect();
    let set: Vec<HybridKey> = nodes.iter().map(|x| x.key.clone()).collect();
    let d = alloy_primitives::keccak256(b"bench round");
    let votes: Vec<_> = nodes
        .iter()
        .enumerate()
        .map(|(i, x)| (i, vote(x, &d)))
        .collect();
    let bytes: usize = votes.iter().map(|(_, s)| s.encode().len()).sum();
    let mut t: Vec<u64> = (0..20)
        .map(|_| {
            let s = std::time::Instant::now();
            let v = verdict(&set, &votes, &d, &|id| id == 0x0002, usize::MAX);
            assert!(matches!(v, Verdict::Accept { .. }));
            u64::try_from(s.elapsed().as_nanos()).unwrap_or(u64::MAX)
        })
        .collect();
    t.sort_unstable();
    println!(
        "{{\"op\":\"hybrid_qc_verdict\",\"masternodes\":{n},\"rounds\":20,\"min_ns\":{},\"p50_ns\":{},\"max_ns\":{},\"qc_bytes\":{bytes}}}",
        t[0], t[10], t[19]
    );
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use alloy_primitives::keccak256;
    use xone_primitives::never_active;

    fn lab_active(id: u16) -> bool {
        id == 0x0002
    }

    /// V-B1..V-B4 and V-B7 of the proposal, with 4 masternodes (threshold 3).
    #[test]
    fn hybrid_qc_rules() {
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(|| {
                let nodes: Vec<Node> = (0..4).map(node).collect();
                let set: Vec<HybridKey> = nodes.iter().map(|n| n.key.clone()).collect();
                let d = keccak256(b"round 7 block");
                let cap = 1 << 20;
                let all: Vec<_> = nodes
                    .iter()
                    .enumerate()
                    .map(|(i, n)| (i, vote(n, &d)))
                    .collect();
                assert_eq!(threshold(4), 3);
                // V-B1: a full hybrid QC is accepted
                assert_eq!(
                    verdict(&set, &all, &d, &lab_active, cap),
                    Verdict::Accept { counted: 4 }
                );
                // the shipping rule activates nothing: no vote counts
                assert_eq!(
                    verdict(&set, &all, &d, &never_active, cap),
                    Verdict::Below {
                        counted: 0,
                        need: 3
                    }
                );
                // V-B3: q-1 valid plus one with a broken PQ part is below the threshold
                let mut v = all[..3].to_vec();
                let mut bad = v[2].1.pq.to_vec();
                bad[100] ^= 1;
                v[2].1.pq = bad.into();
                assert_eq!(
                    verdict(&set, &v, &d, &lab_active, cap),
                    Verdict::Below {
                        counted: 2,
                        need: 3
                    }
                );
                // V-B4: a valid ECDSA part with another node's PQ part is not counted (AND)
                let mut v = all[..3].to_vec();
                v[2].1.pq = all[3].1.pq.clone();
                assert_eq!(
                    verdict(&set, &v, &d, &lab_active, cap),
                    Verdict::Below {
                        counted: 2,
                        need: 3
                    }
                );
                // a duplicate vote counts once
                let v = vec![all[0].clone(), all[0].clone(), all[1].clone()];
                assert_eq!(
                    verdict(&set, &v, &d, &lab_active, cap),
                    Verdict::Below {
                        counted: 2,
                        need: 3
                    }
                );
                // V-B7: over the byte cap, refused before verification
                let one = all[0].1.encode().len();
                assert_eq!(one, 3_385, "hybrid ML-DSA-65 vote, hybrid.md");
                assert_eq!(
                    verdict(&set, &all, &d, &lab_active, 4 * one - 1),
                    Verdict::TooLarge {
                        bytes: 4 * one,
                        cap: 4 * one - 1
                    }
                );
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
