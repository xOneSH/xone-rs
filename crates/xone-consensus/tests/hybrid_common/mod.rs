#![allow(dead_code, reason = "each test binary uses a part")]
//! Shared by the devnet hybrid header tests: four stand-in masternodes with ECDSA and
//! ML-DSA-65 keys, a role-key registry state, and real ordinary V2 headers of the corpus re-made
//! with their QC and seal.

use std::collections::BTreeMap;

use crate::vector::{self, Vector};
use alloy_primitives::{keccak256, Address, Bytes, B256};
use fips204::ml_dsa_65;
use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
use k256::ecdsa::SigningKey;
use xone_chainspec::ChainSpec;
use xone_consensus::v2::{
    cert,
    hybrid::{self, ML_DSA_65},
    masternodes,
};
use xone_consensus::verify::{Context, HeaderError, HeaderVerifier, PqKeys, V2Context};
use xone_primitives::pq_registry::{writes, Role, RoleKey, PQ_ROLE_REGISTRY_ADDRESS};
use xone_primitives::{Domain, ExtraFieldsV2, Header};
use xone_state::testkit::MemState;

pub fn header_of(b: &Bytes) -> Header {
    alloy_rlp::decode_exact(b).unwrap()
}

/// A few ordinary V2 vectors past the switch block (ML-DSA signing is slow in a debug build).
pub fn vectors() -> Vec<Vector> {
    let mut all = vec![];
    for net in ["apothem", "net2040"] {
        all.extend(
            vector::load_file(&vector::vectors_dir().join(format!("valid/{net}.jsonl")))
                .into_iter()
                .filter(|v| v.class == "v2")
                .filter(|v| {
                    let spec = vector::spec(&v.network);
                    header_of(&v.parent).number > spec.xdpos.v2.as_ref().unwrap().switch_block
                })
                .take(2),
        );
    }
    assert!(all.len() >= 2, "{}", all.len());
    all
}

/// A stand-in masternode: an ECDSA key and an ML-DSA-65 key.
pub struct Node {
    pub ec: SigningKey,
    pub pq: ml_dsa_65::PrivateKey,
    pub pk: Bytes,
    pub who: Address,
}

/// Node `i` with the ML-DSA-65 key of seed `pq_seed`.
pub fn node(i: u8, pq_seed: u8) -> Node {
    let ec = SigningKey::from_slice(&keccak256([b'h', i])[..]).unwrap();
    let (pk, pq) = ml_dsa_65::KG::keygen_from_seed(&[pq_seed; 32]);
    let p = ec.verifying_key().to_encoded_point(false);
    Node {
        who: Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]),
        ec,
        pq,
        pk: pk.into_bytes().to_vec().into(),
    }
}

pub fn ecdsa(n: &Node, digest: &B256) -> Bytes {
    let (s, id) = n.ec.sign_prehash_recoverable(digest.as_slice()).unwrap();
    let mut b = s.to_bytes().to_vec();
    b.push(id.to_byte());
    b.into()
}

pub fn hybrid_sig(n: &Node, m: &[u8]) -> Bytes {
    let pq = n.pq.try_sign_with_seed(&[9; 32], m, &[]).unwrap();
    [ecdsa(n, &keccak256(m)).to_vec(), pq.to_vec()]
        .concat()
        .into()
}

/// How a QC vote or the seal is signed.
#[derive(Clone, Copy, PartialEq)]
pub enum Sig {
    Classical,
    Hybrid,
}

pub const E: u64 = 5;

/// Four masternodes and their keys in two consecutive epochs: `old` signs in the parent's epoch E,
/// `new` (other ML-DSA-65 keys, same ECDSA keys) in the header's epoch E + 1.
pub struct Set {
    pub old: Vec<Node>,
    pub new: Vec<Node>,
    pub list: Vec<Address>,
}

pub fn set() -> Set {
    let old: Vec<Node> = (0..4).map(|i| node(i, i + 1)).collect();
    let new: Vec<Node> = (0..4).map(|i| node(i, i + 101)).collect();
    let list = old.iter().map(|n| n.who).collect();
    Set { old, new, list }
}

/// The registry: every masternode's vote and seal keys, `old` until E + 1, `new` from E + 1.
pub fn registry(s: &Set) -> MemState {
    let rec = |who, role, k, key: &Bytes, from, to| {
        writes(
            who,
            role,
            k,
            &RoleKey {
                alg_id: ML_DSA_65,
                public_key: key.clone(),
                valid_from_epoch: from,
                valid_to_epoch: to,
            },
        )
    };
    MemState::slots(
        s.old
            .iter()
            .zip(&s.new)
            .flat_map(|(o, n)| {
                [Role::Vote, Role::Seal].into_iter().flat_map(move |role| {
                    let mut w = rec(o.who, role, 0, &o.pk, 0, E + 1);
                    w.extend(rec(n.who, role, 1, &n.pk, E + 1, 0));
                    w
                })
            })
            .map(|(slot, val)| ((PQ_ROLE_REGISTRY_ADDRESS, slot), val)),
    )
}

/// The key maps as a node reads them: vote keys of the parent's epoch E, seal keys of the
/// header's epoch E + 1.
pub fn maps(spec: &ChainSpec, s: &Set) -> (BTreeMap<Address, Bytes>, BTreeMap<Address, Bytes>) {
    let st = registry(s);
    let vote = hybrid::registry_keys(spec, &st, &s.list, Role::Vote, E).unwrap();
    let seal = hybrid::registry_keys(spec, &st, &s.list, Role::Seal, E + 1).unwrap();
    (vote, seal)
}

pub fn devnet(v: &Vector) -> ChainSpec {
    let mut spec = vector::spec_of(v);
    spec.set_pq_devnet(true);
    spec
}

/// One vector made into a block of the four stand-in masternodes.
pub struct Case {
    pub v: Vector,
    pub parent: Header,
    pub header: Header,
}

impl Case {
    pub fn new(v: Vector) -> Self {
        let (header, parent) = (header_of(&v.header), header_of(&v.parent));
        Self { v, parent, header }
    }

    pub fn ctx(
        &self,
        s: &Set,
        vote: Option<BTreeMap<Address, Bytes>>,
        seal: Option<BTreeMap<Address, Bytes>>,
    ) -> V2Context {
        V2Context {
            masternodes: s.list.clone(),
            penalties: Vec::new(),
            next_validators: Vec::new(),
            parent_masternodes: Some(s.list.clone()),
            parent_epoch_switch: self.v.context.parent_epoch_switch.unwrap(),
            pq_keys: PqKeys {
                vote_keys: vote,
                seal_keys: seal,
            },
        }
    }

    pub fn verify(&self, spec: &ChainSpec, h: &Header, ctx: V2Context) -> Result<(), HeaderError> {
        HeaderVerifier::new(spec).verify(h, &self.parent, self.v.context.now, &Context::V2(ctx))
    }

    /// The header with its QC signed by `voters` (each with its kind of signature) and `edit` applied
    /// to the extra, sealed by the round's leader of `sealers` with `seal`, the leader as coinbase.
    pub fn make(
        &self,
        spec: &ChainSpec,
        voters: &[(&Node, Sig)],
        sealers: &[Node],
        seal: Sig,
        edit: impl FnOnce(&mut ExtraFieldsV2),
    ) -> Header {
        let mut extra = self.header.extra_fields_v2().unwrap();
        let qc = &mut extra.quorum_cert;
        let m = hybrid::message(
            Domain::VoteV2,
            spec,
            &cert::vote_payload(&qc.proposed_block_info, qc.gap_number),
        );
        qc.signatures = voters
            .iter()
            .map(|(n, how)| match how {
                Sig::Classical => ecdsa(n, &cert::qc_digest(qc)),
                Sig::Hybrid => hybrid_sig(n, &m),
            })
            .collect();
        edit(&mut extra);
        let list: Vec<Address> = sealers.iter().map(|n| n.who).collect();
        let leader = masternodes::leader(extra.round, spec.xdpos.epoch, &list).unwrap();
        let proposer = sealers.iter().find(|n| n.who == leader).unwrap();
        let mut out = self.header.clone();
        out.extra_data = extra.encode_extra().into();
        out.coinbase = leader;
        let hash = spec.v2_sig_hash(&out);
        out.validator = match seal {
            Sig::Classical => ecdsa(proposer, &hash),
            Sig::Hybrid => hybrid_sig(
                proposer,
                &hybrid::message(Domain::SealV2, spec, hash.as_slice()),
            ),
        };
        out
    }
}

pub fn all(nodes: &[Node], how: Sig) -> Vec<(&Node, Sig)> {
    nodes.iter().map(|n| (n, how)).collect()
}
