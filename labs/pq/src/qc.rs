//! Lab prototype of PQ masternode signatures: a hybrid (secp256k1 AND ML-DSA-65) QC verifier behind the crypto-agility
//! `PqVerifier` interface. Research only: it is never linked by a shipping crate
//! (`tests/no_ship.rs`), and the shipping rule `never_active` refuses every PQ id, so nothing here
//! can run on a public network. The format and rules are `docs/pq/proposals/validators-qc-tc.md`
//! and `docs/pq/apothem-activation.md` section 4.

// The domain-tagged TC and seal model is exercised by the tests only; the bench uses the QC path.
#![cfg_attr(not(test), allow(dead_code))]

use alloy_primitives::{keccak256, Address, Bytes};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen, Signer as _};
use fips204::traits::{SerDes, Verifier as _};
use k256::ecdsa::SigningKey;
use xone_primitives::{
    hybrid_message, verify_hybrid, AlgorithmId, CryptoError, Domain, HybridKey, HybridSignature,
    PqVerifier, PublicKey, Secp256k1Verifier, Signature,
};

/// ML-DSA-65 (`0x0002`) through `fips204 =0.5.0` (lab input only).
pub struct MlDsa65;

impl PqVerifier for MlDsa65 {
    fn algorithm(&self) -> u16 {
        0x0002
    }
    fn verify(&self, ctx: &[u8], msg: &[u8], key: &[u8], sig: &[u8]) -> Result<(), CryptoError> {
        let key: [u8; ml_dsa_65::PK_LEN] = key.try_into().map_err(|_| CryptoError::Mismatch)?;
        let sig: &[u8; ml_dsa_65::SIG_LEN] = sig.try_into().map_err(|_| CryptoError::Mismatch)?;
        let pk = ml_dsa_65::PublicKey::try_from_bytes(key).map_err(|_| CryptoError::Mismatch)?;
        pk.verify(msg, sig, ctx)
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

/// Judges `votes` (masternode index, hybrid signature over `msg`, the preimage) against the masternode set
/// `set`. A vote counts once per masternode, only if both parts verify (AND, never OR) and only if
/// `active` allows its PQ id. The byte cap is checked first.
pub fn verdict(
    set: &[HybridKey],
    votes: &[(usize, HybridSignature)],
    msg: &[u8],
    active: &dyn Fn(u16) -> bool,
    byte_cap: usize,
) -> Verdict {
    verdict_in(Domain::VoteV2, set, votes, msg, active, byte_cap)
}

/// [`verdict`] for one domain: `VoteV2` for a QC, `TimeoutV2` for a TC (the same rules).
pub fn verdict_in(
    domain: Domain,
    set: &[HybridKey],
    votes: &[(usize, HybridSignature)],
    msg: &[u8],
    active: &dyn Fn(u16) -> bool,
    byte_cap: usize,
) -> Verdict {
    let bytes: usize = votes
        .iter()
        .map(|(_, s)| s.classical.bytes.len() + s.pq.len())
        .sum();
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
        let ok = verify_hybrid(&Secp256k1Verifier, &MlDsa65, active, domain, msg, key, sig);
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

impl Node {
    /// The masternode's hybrid public key.
    #[allow(dead_code)] // used by the roundsim bin, not by the bench bin
    pub fn key(&self) -> &HybridKey {
        &self.key
    }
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

/// Classical part over `keccak256(M')`, PQ part over `M'`, `M'` = `hybrid_message(..)`.
pub fn vote(n: &Node, m: &[u8]) -> HybridSignature {
    sign_in(n, Domain::VoteV2, m, &[9; 32])
}

/// [`vote`] for one domain, with the ML-DSA signing randomness `rnd` (a different `rnd` gives a
/// different valid signature over the same message).
pub fn sign_in(n: &Node, domain: Domain, m: &[u8], rnd: &[u8; 32]) -> HybridSignature {
    let framed = hybrid_message(domain, AlgorithmId::Secp256k1Keccak.id(), 0x0002, m);
    let (s, id) =
        n.ec.sign_prehash_recoverable(keccak256(&framed).as_slice())
            .unwrap();
    let mut b = s.to_bytes().to_vec();
    b.push(id.to_byte());
    let pq = n.pq.try_sign_with_seed(rnd, &framed, &[]).unwrap();
    HybridSignature {
        classical: Signature {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: b.into(),
        },
        pq_algorithm: 0x0002,
        pq: pq.to_vec().into(),
    }
}

/// `--qc N`: N masternodes sign one message; times one whole QC verdict (all N votes verified,
/// both parts) over 20 rounds, one JSON line. Arithmetic of the bytes is in the line too.
pub fn bench(n: usize) {
    let n = n.clamp(1, 254);
    let nodes: Vec<Node> = (0..n)
        .map(|i| node(u8::try_from(i).unwrap_or(u8::MAX)))
        .collect();
    let set: Vec<HybridKey> = nodes.iter().map(|x| x.key.clone()).collect();
    let d = b"bench round".as_slice();
    let votes: Vec<_> = nodes
        .iter()
        .enumerate()
        .map(|(i, x)| (i, vote(x, d)))
        .collect();
    let bytes: usize = votes
        .iter()
        .map(|(_, s)| s.classical.bytes.len() + s.pq.len())
        .sum();
    let mut t: Vec<u64> = (0..20)
        .map(|_| {
            let s = std::time::Instant::now();
            let v = verdict(&set, &votes, d, &|id| id == 0x0002, usize::MAX);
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

/// The proposed fork preimage (`docs/pq/qc-format.md` section 1):
/// An ECDSA signature by the node over a bare 32-byte digest (today's classical vote: no hybrid framing).
pub fn sign_digest(n: &Node, digest: &alloy_primitives::B256) -> Signature {
    let (s, id) = n.ec.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut b = s.to_bytes().to_vec();
    b.push(id.to_byte());
    Signature {
        algorithm: AlgorithmId::Secp256k1Keccak,
        bytes: b.into(),
    }
}

/// `u8(len(tag)) || tag || u64be(chain_id) || genesis_hash || payload`. Lab only; the shipping
/// crates do not build it yet.
pub fn preimage(
    tag: &[u8],
    chain_id: u64,
    genesis_hash: &alloy_primitives::B256,
    payload: &[u8],
) -> Vec<u8> {
    let mut m = vec![u8::try_from(tag.len()).expect("tag is at most 255 bytes")];
    m.extend_from_slice(tag);
    m.extend_from_slice(&chain_id.to_be_bytes());
    m.extend_from_slice(genesis_hash.as_slice());
    m.extend_from_slice(payload);
    m
}

/// The chain a message is bound to: chain id and genesis hash.
#[derive(Debug, Clone, Copy)]
pub struct Chain {
    pub id: u64,
    pub genesis: alloy_primitives::B256,
}

/// The message `msg` of a hybrid signature for the PQ-gate domains `VoteV2`, `TimeoutV2` and
/// `SealV2`: the framed preimage with the domain tag, the chain id and the genesis hash. Today's
/// digests of these domains are not changed by this (proposal section 3.2).
pub fn signed_message(domain: Domain, chain: &Chain, payload: &[u8]) -> Vec<u8> {
    preimage(domain.tag().as_bytes(), chain.id, &chain.genesis, payload)
}

/// `keccak256(signed_message(..))`, the digest the lab uses to compare messages.
pub fn digest(domain: Domain, chain: &Chain, payload: &[u8]) -> alloy_primitives::B256 {
    keccak256(signed_message(domain, chain, payload))
}

#[derive(alloy_rlp::RlpEncodable)]
struct BlockInfo {
    hash: alloy_primitives::B256,
    round: u64,
    number: u64,
}

#[derive(alloy_rlp::RlpEncodable)]
struct VoteForSign {
    info: BlockInfo,
    gap: u64,
}

#[derive(alloy_rlp::RlpEncodable)]
struct TimeoutForSign {
    round: u64,
    gap: u64,
}

/// `rlp(VoteForSign)` = `rlp([[hash, round, number], gap_number])`, the payload of
/// `docs/pq/qc-format.md` section 1.
pub fn vote_payload(block: &alloy_primitives::B256, round: u64, number: u64, gap: u64) -> Vec<u8> {
    alloy_rlp::encode(VoteForSign {
        info: BlockInfo {
            hash: *block,
            round,
            number,
        },
        gap,
    })
}

/// `rlp(TimeoutForSign)` = `rlp([round, gap_number])`.
pub fn timeout_payload(round: u64, gap: u64) -> Vec<u8> {
    alloy_rlp::encode(TimeoutForSign { round, gap })
}

/// A hybrid vote for `payload` on `chain`.
pub fn vote_v2(n: &Node, chain: &Chain, payload: &[u8]) -> HybridSignature {
    sign_in(
        n,
        Domain::VoteV2,
        &signed_message(Domain::VoteV2, chain, payload),
        &[9; 32],
    )
}

/// A hybrid timeout for `payload` on `chain`.
pub fn timeout_v2(n: &Node, chain: &Chain, payload: &[u8]) -> HybridSignature {
    sign_in(
        n,
        Domain::TimeoutV2,
        &signed_message(Domain::TimeoutV2, chain, payload),
        &[9; 32],
    )
}

/// A hybrid proposer seal over `payload` (the header hash) on `chain`.
pub fn seal_v2(n: &Node, chain: &Chain, payload: &[u8]) -> HybridSignature {
    sign_in(
        n,
        Domain::SealV2,
        &signed_message(Domain::SealV2, chain, payload),
        &[9; 32],
    )
}

/// QC verdict: hybrid votes over `payload` on `chain`.
pub fn qc_verdict(
    set: &[HybridKey],
    votes: &[(usize, HybridSignature)],
    chain: &Chain,
    payload: &[u8],
    active: &dyn Fn(u16) -> bool,
    byte_cap: usize,
) -> Verdict {
    let m = signed_message(Domain::VoteV2, chain, payload);
    verdict_in(Domain::VoteV2, set, votes, &m, active, byte_cap)
}

/// TC verdict: hybrid timeouts over `payload` on `chain`.
pub fn tc_verdict(
    set: &[HybridKey],
    timeouts: &[(usize, HybridSignature)],
    chain: &Chain,
    payload: &[u8],
    active: &dyn Fn(u16) -> bool,
    byte_cap: usize,
) -> Verdict {
    let m = signed_message(Domain::TimeoutV2, chain, payload);
    verdict_in(Domain::TimeoutV2, set, timeouts, &m, active, byte_cap)
}

/// The proposer seal of one block: both parts must verify, `active` must allow the PQ id.
pub fn seal_ok(
    proposer: &HybridKey,
    seal: &HybridSignature,
    chain: &Chain,
    header_hash: &[u8],
    active: &dyn Fn(u16) -> bool,
) -> bool {
    verify_hybrid(
        &Secp256k1Verifier,
        &MlDsa65,
        active,
        Domain::SealV2,
        &signed_message(Domain::SealV2, chain, header_hash),
        proposer,
        seal,
    )
    .is_ok()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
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
                let d = b"round 7 block".as_slice();
                let cap = 1 << 20;
                let all: Vec<_> = nodes
                    .iter()
                    .enumerate()
                    .map(|(i, n)| (i, vote(n, d)))
                    .collect();
                assert_eq!(threshold(4), 3);
                // V-B1: a full hybrid QC is accepted
                assert_eq!(
                    verdict(&set, &all, d, &lab_active, cap),
                    Verdict::Accept { counted: 4 }
                );
                // the shipping rule activates nothing: no vote counts
                assert_eq!(
                    verdict(&set, &all, d, &never_active, cap),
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
                    verdict(&set, &v, d, &lab_active, cap),
                    Verdict::Below {
                        counted: 2,
                        need: 3
                    }
                );
                // V-B4: a valid ECDSA part with another node's PQ part is not counted (AND)
                let mut v = all[..3].to_vec();
                v[2].1.pq = all[3].1.pq.clone();
                assert_eq!(
                    verdict(&set, &v, d, &lab_active, cap),
                    Verdict::Below {
                        counted: 2,
                        need: 3
                    }
                );
                // a duplicate vote counts once
                let v = vec![all[0].clone(), all[0].clone(), all[1].clone()];
                assert_eq!(
                    verdict(&set, &v, d, &lab_active, cap),
                    Verdict::Below {
                        counted: 2,
                        need: 3
                    }
                );
                // V-B7: over the byte cap, refused before verification
                let one = all[0].1.encode().unwrap().len();
                assert_eq!(one, 3_374, "hybrid ML-DSA-65 vote, hybrid.md");
                assert_eq!(
                    verdict(&set, &all, d, &lab_active, 4 * one - 1),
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

    /// Tags "a" and "ab" are synthetic. The old text (`tag || chain_id || genesis_hash || payload`, chain id as
    /// minimal big-endian bytes) gives the same bytes for two different messages; the framed form does not.
    #[test]
    fn preimage_framing_separates_a_from_ab() {
        fn old(tag: &[u8], chain_id: u64, g: &B256, p: &[u8]) -> Vec<u8> {
            let be = chain_id.to_be_bytes();
            let skip = be.iter().take_while(|b| **b == 0).count().min(7);
            [tag, &be[skip..], g.as_slice(), p].concat()
        }
        let g = B256::repeat_byte(7);
        // 'a' || 0x62 0x01 and 'a' 'b' || 0x01 are the same bytes.
        assert_eq!(old(b"a", 0x6201, &g, b"x"), old(b"ab", 1, &g, b"x"));
        assert_ne!(
            preimage(b"a", 0x6201, &g, b"x"),
            preimage(b"ab", 1, &g, b"x")
        );
        let m = preimage(b"ab", 1, &g, b"x");
        assert_eq!(m.len(), 1 + 2 + 8 + 32 + 1);
        assert_eq!(&m[..3], b"\x02ab");
        assert_eq!(&m[3..11], &1u64.to_be_bytes());
    }

    fn big_stack(f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap();
    }

    fn chain_a() -> Chain {
        Chain {
            id: 50,
            genesis: B256::repeat_byte(0xaa),
        }
    }

    fn chain_b() -> Chain {
        Chain {
            id: 51,
            genesis: B256::repeat_byte(0xbb),
        }
    }

    const CAP: usize = 1 << 20;

    fn four() -> (Vec<Node>, Vec<HybridKey>) {
        let nodes: Vec<Node> = (0..4).map(node).collect();
        let set = nodes.iter().map(|n| n.key.clone()).collect();
        (nodes, set)
    }

    /// The payload bytes are the RLP of the documented structs (pinned; arithmetic, lab).
    #[test]
    fn payloads_are_rlp() {
        // [round 7, gap 450]: c4 07 82 01 c2
        assert_eq!(timeout_payload(7, 450), vec![0xc4, 0x07, 0x82, 0x01, 0xc2]);
        let v = vote_payload(&B256::repeat_byte(3), 8, 100, 0);
        // inner list: 33 + 1 + 1 = 35 bytes (0xe3); outer: 36 + 1 = 37 bytes (0xe5)
        assert_eq!(&v[..3], &[0xe5, 0xe3, 0xa0]);
        assert_eq!((v[3], v[34]), (3, 3));
        assert_eq!(&v[35..], &[0x08, 0x64, 0x80]);
        assert_eq!(v.len(), 38);
    }

    /// The three PQ-gate domains give different digests for the same payload, and a different
    /// chain id or genesis hash changes each of them. No tx prefix starts a preimage.
    #[test]
    fn domain_digests_are_separated() {
        let p = timeout_payload(7, 450);
        let (a, b) = (chain_a(), chain_b());
        let ds = [Domain::VoteV2, Domain::TimeoutV2, Domain::SealV2];
        for (i, x) in ds.iter().enumerate() {
            for y in &ds[i + 1..] {
                assert_ne!(digest(*x, &a, &p), digest(*y, &a, &p), "{x:?} vs {y:?}");
            }
            assert_ne!(digest(*x, &a, &p), digest(*x, &b, &p), "chain {x:?}");
            let only_genesis = Chain {
                id: a.id,
                genesis: b.genesis,
            };
            assert_ne!(
                digest(*x, &a, &p),
                digest(*x, &only_genesis, &p),
                "genesis {x:?}"
            );
            let only_id = Chain {
                id: b.id,
                genesis: a.genesis,
            };
            assert_ne!(digest(*x, &a, &p), digest(*x, &only_id, &p), "id {x:?}");
            // starts with len(tag): not a typed-tx type byte (0x01..0x05) and not an RLP list
            let first = signed_message(*x, &a, &p)[0];
            assert!(first > 0x05 && first < 0xc0, "{first:#x}");
        }
        assert_eq!(
            &signed_message(Domain::VoteV2, &a, &p)[..13],
            b"\x0cxone/vote-v2"
        );
    }

    /// V-B5, hybrid: a timeout set for chain A, and its TC, are refused on chain B.
    #[test]
    fn vb5_cross_chain_timeout_replay() {
        big_stack(|| {
            let (nodes, set) = four();
            let (a, b) = (chain_a(), chain_b());
            let p = timeout_payload(7, 450);
            let ts: Vec<_> = nodes
                .iter()
                .enumerate()
                .map(|(i, n)| (i, timeout_v2(n, &a, &p)))
                .collect();
            assert_eq!(
                tc_verdict(&set, &ts, &a, &p, &lab_active, CAP),
                Verdict::Accept { counted: 4 }
            );
            // chain B, same payload and keys: no timeout counts
            assert_eq!(
                tc_verdict(&set, &ts, &b, &p, &lab_active, CAP),
                Verdict::Below {
                    counted: 0,
                    need: 3
                }
            );
            // same chain id, other genesis: no timeout counts either
            let fork = Chain {
                id: a.id,
                genesis: b.genesis,
            };
            assert_eq!(
                tc_verdict(&set, &ts, &fork, &p, &lab_active, CAP),
                Verdict::Below {
                    counted: 0,
                    need: 3
                }
            );
            // each part on its own is bound to the chain: the signature checked straight against
            // chain B's message is refused
            let m_b = signed_message(Domain::TimeoutV2, &b, &p);
            assert_eq!(
                verdict_in(Domain::TimeoutV2, &set, &ts, &m_b, &lab_active, CAP),
                Verdict::Below {
                    counted: 0,
                    need: 3
                }
            );
            // the shipping rule activates nothing
            assert_eq!(
                tc_verdict(&set, &ts, &a, &p, &never_active, CAP),
                Verdict::Below {
                    counted: 0,
                    need: 3
                }
            );
        });
    }

    /// V-B6, hybrid: a vote signature replayed as a timeout, as a seal, and under the transaction
    /// domains of the hybrid verifier. The transaction paths themselves (their signing digests)
    /// are not exercised here: a vote preimage only never starts with a type byte or an RLP list byte.
    #[test]
    fn vb6_vote_replayed_as_timeout_or_tx() {
        big_stack(|| {
            let (nodes, set) = four();
            let a = chain_a();
            // a payload with the same bytes in every role: only the tag can separate them
            let p = timeout_payload(7, 450);
            let votes: Vec<_> = nodes
                .iter()
                .enumerate()
                .map(|(i, n)| (i, vote_v2(n, &a, &p)))
                .collect();
            assert_eq!(
                qc_verdict(&set, &votes, &a, &p, &lab_active, CAP),
                Verdict::Accept { counted: 4 }
            );
            // as a timeout: the TC check refuses all four
            assert_eq!(
                tc_verdict(&set, &votes, &a, &p, &lab_active, CAP),
                Verdict::Below {
                    counted: 0,
                    need: 3
                }
            );
            // the vote domain applied to the timeout message (a verifier that is wrong about
            // the role but right about the outer domain): still refused, by the tag in the message
            let m_t = signed_message(Domain::TimeoutV2, &a, &p);
            assert_eq!(
                verdict_in(Domain::VoteV2, &set, &votes, &m_t, &lab_active, CAP),
                Verdict::Below {
                    counted: 0,
                    need: 3
                }
            );
            // as a seal
            let m_s = signed_message(Domain::SealV2, &a, &p);
            assert_eq!(
                verdict_in(Domain::VoteV2, &set, &votes, &m_s, &lab_active, CAP),
                Verdict::Below {
                    counted: 0,
                    need: 3
                }
            );
            assert!(!seal_ok(&set[0], &votes[0].1, &a, &p, &lab_active));
            // under the transaction domains of the hybrid verifier
            for d in [
                Domain::TxLegacy,
                Domain::TxEip155,
                Domain::TxTyped,
                Domain::SignTx,
            ] {
                assert_eq!(
                    verdict_in(
                        d,
                        &set,
                        &votes,
                        &signed_message(Domain::VoteV2, &a, &p),
                        &lab_active,
                        CAP
                    ),
                    Verdict::Below {
                        counted: 0,
                        need: 3
                    },
                    "{d:?}"
                );
            }
        });
    }

    /// Hybrid timeouts and TC: threshold, AND rule, one count per signer.
    #[test]
    fn hybrid_tc_rules() {
        big_stack(|| {
            let (nodes, set) = four();
            let a = chain_a();
            let p = timeout_payload(9, 450);
            let ts: Vec<_> = nodes
                .iter()
                .enumerate()
                .map(|(i, n)| (i, timeout_v2(n, &a, &p)))
                .collect();
            // q signers are enough, q-1 are not
            assert_eq!(
                tc_verdict(&set, &ts[..3], &a, &p, &lab_active, CAP),
                Verdict::Accept { counted: 3 }
            );
            assert_eq!(
                tc_verdict(&set, &ts[..2], &a, &p, &lab_active, CAP),
                Verdict::Below {
                    counted: 2,
                    need: 3
                }
            );
            // a timeout for another round does not count
            let other = timeout_payload(10, 450);
            assert_eq!(
                tc_verdict(&set, &ts, &a, &other, &lab_active, CAP),
                Verdict::Below {
                    counted: 0,
                    need: 3
                }
            );
            // AND: a valid ECDSA part with another node's PQ part is not counted
            let mut v = ts[..3].to_vec();
            v[2].1.pq = ts[3].1.pq.clone();
            assert_eq!(
                tc_verdict(&set, &v, &a, &p, &lab_active, CAP),
                Verdict::Below {
                    counted: 2,
                    need: 3
                }
            );
            // byte cap: refused before verification
            let one = ts[0].1.encode().unwrap().len();
            assert_eq!(
                tc_verdict(&set, &ts, &a, &p, &lab_active, 4 * one - 1),
                Verdict::TooLarge {
                    bytes: 4 * one,
                    cap: 4 * one - 1
                }
            );
        });
    }

    /// Duplicate-signer rule, hybrid: a masternode counts once per message, whatever the number or
    /// bytes of its signatures; an out-of-set index is ignored; a bad entry does not hide a good
    /// later one from the same signer.
    #[test]
    fn duplicate_signer_counts_once() {
        big_stack(|| {
            let (nodes, set) = four();
            let a = chain_a();
            let p = vote_payload(&B256::repeat_byte(3), 8, 100, 0);
            let m = signed_message(Domain::VoteV2, &a, &p);
            let v0 = vote_v2(&nodes[0], &a, &p);
            // a second, different, valid signature of the same signer over the same message
            let v0b = sign_in(&nodes[0], Domain::VoteV2, &m, &[5; 32]);
            assert_ne!(v0.pq, v0b.pq);
            let v1 = vote_v2(&nodes[1], &a, &p);
            let below2 = Verdict::Below {
                counted: 2,
                need: 3,
            };
            assert_eq!(
                qc_verdict(
                    &set,
                    &[
                        (0, v0.clone()),
                        (0, v0.clone()),
                        (0, v0b.clone()),
                        (1, v1.clone())
                    ],
                    &a,
                    &p,
                    &lab_active,
                    CAP
                ),
                below2
            );
            assert_eq!(
                qc_verdict(
                    &set,
                    &[(0, v0.clone()), (0, v0b), (4, v0.clone()), (1, v1.clone())],
                    &a,
                    &p,
                    &lab_active,
                    CAP
                ),
                below2
            );
            // a bad first entry for node 0 is not counted, the good second one is, once
            let mut bad = v0.clone();
            let mut pq = bad.pq.to_vec();
            pq[7] ^= 1;
            bad.pq = pq.into();
            assert_eq!(
                qc_verdict(
                    &set,
                    &[(0, bad), (0, v0.clone()), (1, v1.clone())],
                    &a,
                    &p,
                    &lab_active,
                    CAP
                ),
                below2
            );
            // with a third distinct signer the QC is accepted, still three counted
            let v2 = vote_v2(&nodes[2], &a, &p);
            assert_eq!(
                qc_verdict(
                    &set,
                    &[(0, v0.clone()), (0, v0), (1, v1), (2, v2)],
                    &a,
                    &p,
                    &lab_active,
                    CAP
                ),
                Verdict::Accept { counted: 3 }
            );
        });
    }

    /// Hybrid proposer seal: both parts, bound to the chain, the header and the SealV2 domain.
    #[test]
    fn hybrid_seal_rules() {
        big_stack(|| {
            let (nodes, set) = four();
            let (a, b) = (chain_a(), chain_b());
            let h = B256::repeat_byte(0x42);
            let seal = seal_v2(&nodes[0], &a, h.as_slice());
            assert!(seal_ok(&set[0], &seal, &a, h.as_slice(), &lab_active));
            // never_active: nothing is accepted by the shipping rule
            assert!(!seal_ok(&set[0], &seal, &a, h.as_slice(), &never_active));
            // another proposer's key, another header, another chain
            assert!(!seal_ok(&set[1], &seal, &a, h.as_slice(), &lab_active));
            assert!(!seal_ok(
                &set[0],
                &seal,
                &a,
                B256::repeat_byte(0x43).as_slice(),
                &lab_active
            ));
            assert!(!seal_ok(&set[0], &seal, &b, h.as_slice(), &lab_active));
            // AND: each part replaced by another node's part
            let other = seal_v2(&nodes[1], &a, h.as_slice());
            let mut s = seal.clone();
            s.pq = other.pq.clone();
            assert!(!seal_ok(&set[0], &s, &a, h.as_slice(), &lab_active));
            let mut s = seal.clone();
            s.classical = other.classical;
            assert!(!seal_ok(&set[0], &s, &a, h.as_slice(), &lab_active));
            // a seal is not a vote or a timeout for the same bytes
            let vs = [(0, seal.clone())];
            assert_eq!(
                verdict_in(
                    Domain::VoteV2,
                    &set,
                    &vs,
                    &signed_message(Domain::SealV2, &a, h.as_slice()),
                    &lab_active,
                    CAP
                ),
                Verdict::Below {
                    counted: 0,
                    need: 3
                }
            );
            assert_eq!(
                verdict_in(
                    Domain::TimeoutV2,
                    &set,
                    &vs,
                    &signed_message(Domain::SealV2, &a, h.as_slice()),
                    &lab_active,
                    CAP
                ),
                Verdict::Below {
                    counted: 0,
                    need: 3
                }
            );
        });
    }
}
