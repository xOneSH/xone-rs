//! Lab model of the per-role PQ key registry and its change authority rules
//! (`docs/pq/proposals/validators-qc-tc.md` section 3.1). Research only: it is never linked by a
//! shipping crate (`tests/no_ship.rs`) and registers nothing on any network.
//!
//! Rules modelled: a first registration needs ECDSA and a proof of possession by the new key. After
//! that, every change needs a signature by the CURRENT PQ key of the role, plus ECDSA while the
//! validator is hybrid. A rotation also needs a new-key proof; a revocation does not. A revoked
//! role stays revoked. At most one change is pending per validator and role per epoch, and a change
//! takes effect at the next epoch boundary only. The signed change binds the validator, the role,
//! the hash of the current key, the new key, the chain id and the target epoch.
//!
//! The signing helpers are those of `qc.rs`. No registry domain exists in `xone-primitives`
//! (shipping crates stay untouched), so the lab frames these messages under the reserved
//! `SyncInfoV2` domain and puts its own tag in the signed message.

// A model driven by its tests: not every role, kind and accessor is used outside them.
#![allow(dead_code)]

use std::collections::HashMap;

use crate::qc::{preimage, signed_message, Chain, MlDsa65};
use alloy_primitives::{keccak256, Address, Bytes, B256};
use xone_primitives::{
    hybrid_message, verify_hybrid, AlgorithmId, Domain, HybridKey, HybridSignature, PqVerifier,
    PublicKey, Secp256k1Verifier, Signature, Verifier,
};

/// The framing domain of the lab (see the module comment).
pub const FRAME: Domain = Domain::SyncInfoV2;
const CHANGE_TAG: &[u8] = b"xone/registry-change-v1";
const POP_TAG: &[u8] = b"xone/registry-pop-v1";
const LAB_ALG: u16 = 0x0002;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Role {
    Seal,
    Vote,
    Timeout,
    SignTx,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// ECDSA only: no PQ key is effective yet.
    Classical,
    /// ECDSA and the registered PQ key sign, both must verify.
    Hybrid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Register,
    Rotate,
    Revoke,
    /// A rotation to a key of another algorithm id.
    AlgorithmChange,
}

/// A registered PQ key: algorithm id and public key bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqKey {
    pub alg: u16,
    pub bytes: Bytes,
}

impl PqKey {
    /// `keccak256(u16be(alg) || bytes)`.
    pub fn hash(&self) -> B256 {
        let mut b = self.alg.to_be_bytes().to_vec();
        b.extend_from_slice(&self.bytes);
        keccak256(b)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub validator: Address,
    pub role: Role,
    pub kind: Kind,
    /// Hash of the current key, zero for a first registration.
    pub current_hash: B256,
    pub new_key: Option<PqKey>,
    pub target_epoch: u64,
}

/// The signatures that authorise a [`Change`]. Each part is optional so a test can leave one out.
#[derive(Debug, Clone, Default)]
pub struct Auth {
    pub ecdsa: Option<Signature>,
    pub current_pq: Option<Bytes>,
    pub new_key_proof: Option<Bytes>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    UnknownValidator,
    /// Only the next epoch boundary is a valid target.
    WrongEpoch,
    /// A change for this validator and role is already pending.
    Pending,
    /// The role is revoked for good.
    Revoked,
    AlreadyRegistered,
    NotRegistered,
    /// The change was built against another key than the current one.
    StaleKey,
    /// A rotation or registration without a new key, or a revocation with one.
    NewKeyShape,
    UnsupportedAlgorithm,
    BadEcdsa,
    MissingCurrentPq,
    BadCurrentPq,
    BadNewKeyProof,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    Active(PqKey),
    Revoked,
}

struct Validator {
    mode: Mode,
    roles: HashMap<Role, State>,
}

#[derive(Default)]
pub struct Registry {
    epoch: u64,
    validators: HashMap<Address, Validator>,
    pending: HashMap<(Address, Role), Change>,
}

fn role_byte(r: Role) -> u8 {
    match r {
        Role::Seal => 0,
        Role::Vote => 1,
        Role::Timeout => 2,
        Role::SignTx => 3,
    }
}

fn kind_byte(k: Kind) -> u8 {
    match k {
        Kind::Register => 0,
        Kind::Rotate => 1,
        Kind::Revoke => 2,
        Kind::AlgorithmChange => 3,
    }
}

/// The payload both the change signatures and the new-key proof cover.
fn payload(c: &Change) -> Vec<u8> {
    let mut p = c.validator.to_vec();
    p.push(role_byte(c.role));
    p.push(kind_byte(c.kind));
    p.extend_from_slice(c.current_hash.as_slice());
    match &c.new_key {
        Some(k) => {
            p.extend_from_slice(&k.alg.to_be_bytes());
            p.extend_from_slice(&k.bytes);
        }
        None => p.extend_from_slice(&[0, 0]),
    }
    p.extend_from_slice(&c.target_epoch.to_be_bytes());
    p
}

/// The message the current key and ECDSA sign (chain id and genesis hash inside).
pub fn change_message(chain: &Chain, c: &Change) -> Vec<u8> {
    preimage(CHANGE_TAG, chain.id, &chain.genesis, &payload(c))
}

/// The message the new key signs as its proof of possession.
pub fn proof_message(chain: &Chain, c: &Change) -> Vec<u8> {
    preimage(POP_TAG, chain.id, &chain.genesis, &payload(c))
}

fn pq_ok(key: &PqKey, msg: &[u8], sig: &[u8]) -> bool {
    let framed = hybrid_message(FRAME, AlgorithmId::Secp256k1Keccak.id(), LAB_ALG, msg);
    key.alg == LAB_ALG && MlDsa65.verify(&[], &framed, &key.bytes, sig).is_ok()
}

fn ecdsa_ok(who: &Address, msg: &[u8], sig: &Signature) -> bool {
    let framed = hybrid_message(FRAME, AlgorithmId::Secp256k1Keccak.id(), LAB_ALG, msg);
    Secp256k1Verifier
        .recover(FRAME, &keccak256(&framed), sig)
        .is_ok_and(|a| a.as_slice() == who.as_slice())
}

/// A vote as received: with the ECDSA part only, or with both parts.
pub enum Vote {
    EcdsaOnly(Signature),
    Hybrid(HybridSignature),
}

impl Registry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn add_validator(&mut self, addr: Address) {
        // Idempotent: a second call never erases role state, a revocation included.
        self.validators.entry(addr).or_insert(Validator {
            mode: Mode::Classical,
            roles: HashMap::new(),
        });
    }

    pub fn mode(&self, v: &Address) -> Option<Mode> {
        self.validators.get(v).map(|x| x.mode)
    }

    /// The key in force now for the role (not a pending one).
    pub fn active_key(&self, v: &Address, role: Role) -> Option<&PqKey> {
        match self.validators.get(v)?.roles.get(&role)? {
            State::Active(k) => Some(k),
            State::Revoked => None,
        }
    }

    pub fn is_revoked(&self, v: &Address, role: Role) -> bool {
        matches!(
            self.validators.get(v).and_then(|x| x.roles.get(&role)),
            Some(State::Revoked)
        )
    }

    /// Checks a change and queues it for the next epoch boundary.
    pub fn submit(&mut self, chain: &Chain, c: &Change, auth: &Auth) -> Result<(), Refused> {
        let v = self
            .validators
            .get(&c.validator)
            .ok_or(Refused::UnknownValidator)?;
        if c.target_epoch != self.epoch + 1 {
            return Err(Refused::WrongEpoch);
        }
        if self.pending.contains_key(&(c.validator, c.role)) {
            return Err(Refused::Pending);
        }
        let current = match v.roles.get(&c.role) {
            Some(State::Revoked) => return Err(Refused::Revoked),
            Some(State::Active(k)) => Some(k),
            None => None,
        };
        match (current, c.kind) {
            (None, Kind::Register) => {}
            (None, _) => return Err(Refused::NotRegistered),
            (Some(_), Kind::Register) => return Err(Refused::AlreadyRegistered),
            (Some(k), _) if c.current_hash != k.hash() => return Err(Refused::StaleKey),
            (Some(_), _) => {}
        }
        if current.is_none() && c.current_hash != B256::ZERO {
            return Err(Refused::StaleKey);
        }
        match (&c.new_key, c.kind) {
            (None, Kind::Revoke) => {}
            (Some(k), Kind::Register | Kind::Rotate) if k.alg == LAB_ALG => {}
            (Some(k), Kind::AlgorithmChange) if current.is_some_and(|o| o.alg != k.alg) => {}
            _ => return Err(Refused::NewKeyShape),
        }
        if c.new_key.as_ref().is_some_and(|k| k.alg != LAB_ALG) {
            return Err(Refused::UnsupportedAlgorithm);
        }
        let msg = change_message(chain, c);
        let ecdsa_needed = current.is_none() || v.mode == Mode::Hybrid;
        if ecdsa_needed {
            let ok = auth
                .ecdsa
                .as_ref()
                .is_some_and(|s| ecdsa_ok(&c.validator, &msg, s));
            if !ok {
                return Err(Refused::BadEcdsa);
            }
        }
        if let Some(cur) = current {
            let sig = auth.current_pq.as_ref().ok_or(Refused::MissingCurrentPq)?;
            if !pq_ok(cur, &msg, sig) {
                return Err(Refused::BadCurrentPq);
            }
        }
        if let Some(new) = &c.new_key {
            let proof = auth.new_key_proof.as_ref();
            if !proof.is_some_and(|p| pq_ok(new, &proof_message(chain, c), p)) {
                return Err(Refused::BadNewKeyProof);
            }
        }
        self.pending.insert((c.validator, c.role), c.clone());
        Ok(())
    }

    /// The epoch boundary: pending changes whose target is the new epoch take effect.
    pub fn advance_epoch(&mut self) {
        self.epoch += 1;
        self.apply(self.epoch);
    }

    fn apply(&mut self, epoch: u64) {
        let due: Vec<_> = self
            .pending
            .iter()
            .filter(|(_, c)| c.target_epoch == epoch)
            .map(|(k, _)| *k)
            .collect();
        for k in due {
            let Some(c) = self.pending.remove(&k) else {
                continue;
            };
            let Some(v) = self.validators.get_mut(&c.validator) else {
                continue;
            };
            match (c.kind, c.new_key) {
                (Kind::Revoke, _) => {
                    v.roles.insert(c.role, State::Revoked);
                }
                (_, Some(key)) => {
                    v.roles.insert(c.role, State::Active(key));
                    v.mode = Mode::Hybrid;
                }
                _ => {}
            }
        }
    }

    /// Whether `vote` for `payload` counts for `v` as a vote signer, judged by the state of the
    /// vote role. No key registered: today's classical vote, ECDSA over `keccak256(payload)`. A key
    /// in force (V-B2): both parts must verify, an ECDSA-only vote is not counted. Revoked: nothing
    /// counts. Other roles do not change this.
    pub fn vote_counts(&self, v: &Address, chain: &Chain, payload: &[u8], vote: &Vote) -> bool {
        let Some(val) = self.validators.get(v) else {
            return false;
        };
        match (val.roles.get(&Role::Vote), vote) {
            (None, Vote::EcdsaOnly(s)) => Secp256k1Verifier
                .recover(Domain::VoteV2, &keccak256(payload), s)
                .is_ok_and(|a| a.as_slice() == v.as_slice()),
            (Some(State::Active(k)), Vote::Hybrid(s)) => {
                let key = HybridKey {
                    classical: PublicKey {
                        algorithm: AlgorithmId::Secp256k1Keccak,
                        bytes: Bytes::copy_from_slice(v.as_slice()),
                    },
                    pq_algorithm: k.alg,
                    pq: k.bytes.clone(),
                };
                let msg = signed_message(Domain::VoteV2, chain, payload);
                verify_hybrid(
                    &Secp256k1Verifier,
                    &MlDsa65,
                    &|id| id == LAB_ALG,
                    Domain::VoteV2,
                    &msg,
                    &key,
                    s,
                )
                .is_ok()
            }
            _ => false,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::qc::{node, sign_digest, sign_in, vote_payload, vote_v2, Node};

    fn big_stack(f: impl FnOnce() + Send + 'static) {
        std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(f)
            .unwrap()
            .join()
            .unwrap();
    }

    fn chain() -> Chain {
        Chain {
            id: 551,
            genesis: B256::repeat_byte(7),
        }
    }

    fn addr(n: &Node) -> Address {
        Address::from_slice(&n.key().classical.bytes)
    }

    fn pq_key(n: &Node) -> PqKey {
        PqKey {
            alg: LAB_ALG,
            bytes: n.key().pq.clone(),
        }
    }

    /// Signs `c` as the validator `v` (ECDSA), its current key `cur` and the new key `new`.
    fn auth(chain: &Chain, c: &Change, v: &Node, cur: Option<&Node>, new: Option<&Node>) -> Auth {
        let m = change_message(chain, c);
        let by = |n: &Node, msg: &[u8]| sign_in(n, FRAME, msg, &[5; 32]);
        Auth {
            ecdsa: Some(by(v, &m).classical),
            current_pq: cur.map(|n| by(n, &m).pq),
            new_key_proof: new.map(|n| by(n, &proof_message(chain, c)).pq),
        }
    }

    fn change(
        v: &Node,
        kind: Kind,
        cur: Option<&PqKey>,
        new: Option<&PqKey>,
        epoch: u64,
    ) -> Change {
        Change {
            validator: addr(v),
            role: Role::Vote,
            kind,
            current_hash: cur.map_or(B256::ZERO, PqKey::hash),
            new_key: new.cloned(),
            target_epoch: epoch,
        }
    }

    /// A registry with validator `v` registered for the vote role with `k1`, effective.
    fn registered(v: &Node, k1: &Node) -> Registry {
        let mut r = Registry::new();
        r.add_validator(addr(v));
        let c = change(v, Kind::Register, None, Some(&pq_key(k1)), 1);
        r.submit(&chain(), &c, &auth(&chain(), &c, v, None, Some(k1)))
            .unwrap();
        r.advance_epoch();
        r
    }

    #[test]
    fn first_registration_needs_ecdsa_and_new_key_proof() {
        big_stack(|| {
            let (v, k1) = (node(0), node(1));
            let mut r = Registry::new();
            r.add_validator(addr(&v));
            let c = change(&v, Kind::Register, None, Some(&pq_key(&k1)), 1);
            let full = auth(&chain(), &c, &v, None, Some(&k1));
            let no_proof = Auth {
                new_key_proof: None,
                ..full.clone()
            };
            let no_ecdsa = Auth {
                ecdsa: None,
                ..full.clone()
            };
            assert_eq!(
                r.submit(&chain(), &c, &no_proof),
                Err(Refused::BadNewKeyProof)
            );
            assert_eq!(r.submit(&chain(), &c, &no_ecdsa), Err(Refused::BadEcdsa));
            assert_eq!(r.submit(&chain(), &c, &full), Ok(()));
        });
    }

    /// V-B2: after the cut-over a hybrid validator's ECDSA-only vote is not counted.
    #[test]
    fn v_b2_ecdsa_only_vote_of_hybrid_validator_not_counted() {
        big_stack(|| {
            let (v, k1) = (node(0), node(1));
            let r = registered(&v, &k1);
            assert_eq!(r.mode(&addr(&v)), Some(Mode::Hybrid));
            let p = vote_payload(&B256::repeat_byte(1), 7, 100, 450);
            // the validator's own ECDSA key signs with the ECDSA part only: today's vote digest, and
            // the ECDSA part of a hybrid vote
            for ecdsa in [
                sign_digest(&v, &keccak256(&p)),
                vote_v2(&v, &chain(), &p).classical,
            ] {
                assert!(!r.vote_counts(&addr(&v), &chain(), &p, &Vote::EcdsaOnly(ecdsa)));
            }
            // a full hybrid vote (ECDSA by the validator, PQ by the registered key) counts
            let mut full = vote_v2(&v, &chain(), &p);
            full.pq = vote_v2(&k1, &chain(), &p).pq;
            assert!(r.vote_counts(&addr(&v), &chain(), &p, &Vote::Hybrid(full)));
        });
    }

    /// Before any registration the same ECDSA-only vote counts (control for V-B2).
    #[test]
    fn classical_validator_ecdsa_only_vote_counts() {
        big_stack(|| {
            let v = node(0);
            let mut r = Registry::new();
            r.add_validator(addr(&v));
            let p = vote_payload(&B256::repeat_byte(1), 7, 100, 450);
            let ecdsa = sign_digest(&v, &keccak256(&p));
            assert!(r.vote_counts(&addr(&v), &chain(), &p, &Vote::EcdsaOnly(ecdsa.clone())));
            // a registration for another role leaves the vote role classical
            let k1 = node(1);
            let mut seal = change(&v, Kind::Register, None, Some(&pq_key(&k1)), 1);
            seal.role = Role::Seal;
            r.submit(&chain(), &seal, &auth(&chain(), &seal, &v, None, Some(&k1)))
                .unwrap();
            r.advance_epoch();
            assert!(r.vote_counts(&addr(&v), &chain(), &p, &Vote::EcdsaOnly(ecdsa)));
        });
    }

    /// V-B10: a rotation with ECDSA and a new-key proof but no current-key signature, or one by the
    /// wrong key, is rejected.
    #[test]
    fn v_b10_rotation_without_current_key_rejected() {
        big_stack(|| {
            let (v, k1, k2, other) = (node(0), node(1), node(2), node(3));
            let mut r = registered(&v, &k1);
            let c = change(&v, Kind::Rotate, Some(&pq_key(&k1)), Some(&pq_key(&k2)), 2);
            let mut a = auth(&chain(), &c, &v, None, Some(&k2));
            assert_eq!(r.submit(&chain(), &c, &a), Err(Refused::MissingCurrentPq));
            // signed by a key that is not the current one (the new key itself, or a stranger)
            for wrong in [&k2, &other] {
                a.current_pq =
                    Some(sign_in(wrong, FRAME, &change_message(&chain(), &c), &[5; 32]).pq);
                assert_eq!(r.submit(&chain(), &c, &a), Err(Refused::BadCurrentPq));
            }
            // a change built against a key that is not the current one
            let stale = change(
                &v,
                Kind::Rotate,
                Some(&pq_key(&k2)),
                Some(&pq_key(&other)),
                2,
            );
            let a = auth(&chain(), &stale, &v, Some(&k1), Some(&other));
            assert_eq!(r.submit(&chain(), &stale, &a), Err(Refused::StaleKey));
        });
    }

    /// V-B11: the full rotation is accepted, and the new key is in force from the next boundary only.
    #[test]
    fn v_b11_rotation_accepted_effective_at_next_boundary() {
        big_stack(|| {
            let (v, k1, k2) = (node(0), node(1), node(2));
            let mut r = registered(&v, &k1);
            let c = change(&v, Kind::Rotate, Some(&pq_key(&k1)), Some(&pq_key(&k2)), 2);
            let a = auth(&chain(), &c, &v, Some(&k1), Some(&k2));
            assert_eq!(r.submit(&chain(), &c, &a), Ok(()));
            // not before the boundary: the old key is still the one in force
            assert_eq!(r.active_key(&addr(&v), Role::Vote), Some(&pq_key(&k1)));
            let p = vote_payload(&B256::repeat_byte(2), 8, 101, 450);
            let mk = |pq: &Node| {
                let mut s = vote_v2(&v, &chain(), &p);
                s.pq = vote_v2(pq, &chain(), &p).pq;
                Vote::Hybrid(s)
            };
            assert!(r.vote_counts(&addr(&v), &chain(), &p, &mk(&k1)));
            assert!(!r.vote_counts(&addr(&v), &chain(), &p, &mk(&k2)));
            r.advance_epoch();
            assert_eq!(r.active_key(&addr(&v), Role::Vote), Some(&pq_key(&k2)));
            assert!(r.vote_counts(&addr(&v), &chain(), &p, &mk(&k2)));
            assert!(!r.vote_counts(&addr(&v), &chain(), &p, &mk(&k1)));
        });
    }

    /// A revocation needs the current key and ECDSA but no new-key proof.
    #[test]
    fn revocation_needs_current_key_and_no_new_key_proof() {
        big_stack(|| {
            let (v, k1) = (node(0), node(1));
            let mut r = registered(&v, &k1);
            let c = change(&v, Kind::Revoke, Some(&pq_key(&k1)), None, 2);
            let no_cur = auth(&chain(), &c, &v, None, None);
            assert_eq!(
                r.submit(&chain(), &c, &no_cur),
                Err(Refused::MissingCurrentPq)
            );
            let a = auth(&chain(), &c, &v, Some(&k1), None);
            assert_eq!(r.submit(&chain(), &c, &a), Ok(()));
            assert!(!r.is_revoked(&addr(&v), Role::Vote));
            r.advance_epoch();
            assert!(r.is_revoked(&addr(&v), Role::Vote));
        });
    }

    /// V-B12: a revoked role stays revoked: a registration with ECDSA and a new-key proof is rejected.
    #[test]
    fn v_b12_revoked_role_cannot_register_again() {
        big_stack(|| {
            let (v, k1, k2) = (node(0), node(1), node(2));
            let mut r = registered(&v, &k1);
            let c = change(&v, Kind::Revoke, Some(&pq_key(&k1)), None, 2);
            r.submit(&chain(), &c, &auth(&chain(), &c, &v, Some(&k1), None))
                .unwrap();
            r.advance_epoch();
            let again = change(&v, Kind::Register, None, Some(&pq_key(&k2)), 3);
            let a = auth(&chain(), &again, &v, None, Some(&k2));
            assert_eq!(r.submit(&chain(), &again, &a), Err(Refused::Revoked));
            // also after more epochs, and no change of any kind revives it
            r.advance_epoch();
            let again = change(&v, Kind::Register, None, Some(&pq_key(&k2)), 4);
            let a = auth(&chain(), &again, &v, None, Some(&k2));
            assert_eq!(r.submit(&chain(), &again, &a), Err(Refused::Revoked));
            let rot = change(&v, Kind::Rotate, Some(&pq_key(&k1)), Some(&pq_key(&k2)), 4);
            let a = auth(&chain(), &rot, &v, Some(&k1), Some(&k2));
            assert_eq!(r.submit(&chain(), &rot, &a), Err(Refused::Revoked));
            assert!(r.active_key(&addr(&v), Role::Vote).is_none());
        });
    }

    /// V-B13: a second change for the same validator and role in one epoch is rejected; the next
    /// epoch accepts one again, and another role is not affected.
    #[test]
    fn v_b13_one_pending_change_per_validator_and_role_per_epoch() {
        big_stack(|| {
            let (v, k1, k2, k3) = (node(0), node(1), node(2), node(3));
            let mut r = registered(&v, &k1);
            let c1 = change(&v, Kind::Rotate, Some(&pq_key(&k1)), Some(&pq_key(&k2)), 2);
            let a1 = auth(&chain(), &c1, &v, Some(&k1), Some(&k2));
            assert_eq!(r.submit(&chain(), &c1, &a1), Ok(()));
            let c2 = change(&v, Kind::Rotate, Some(&pq_key(&k1)), Some(&pq_key(&k3)), 2);
            let a2 = auth(&chain(), &c2, &v, Some(&k1), Some(&k3));
            assert_eq!(r.submit(&chain(), &c2, &a2), Err(Refused::Pending));
            // another role of the same validator is a separate slot
            let mut seal = change(&v, Kind::Register, None, Some(&pq_key(&k3)), 2);
            seal.role = Role::Seal;
            let a = auth(&chain(), &seal, &v, None, Some(&k3));
            assert_eq!(r.submit(&chain(), &seal, &a), Ok(()));
            r.advance_epoch();
            let c3 = change(&v, Kind::Rotate, Some(&pq_key(&k2)), Some(&pq_key(&k3)), 3);
            let a3 = auth(&chain(), &c3, &v, Some(&k2), Some(&k3));
            assert_eq!(r.submit(&chain(), &c3, &a3), Ok(()));
        });
    }

    /// The signed change binds chain id and target epoch (and the new key).
    #[test]
    fn change_is_bound_to_chain_epoch_and_new_key() {
        big_stack(|| {
            let (v, k1, k2, k3) = (node(0), node(1), node(2), node(3));
            let mut r = registered(&v, &k1);
            let c = change(&v, Kind::Rotate, Some(&pq_key(&k1)), Some(&pq_key(&k2)), 2);
            // signed for another chain id, and for the same id with another genesis
            for other in [
                Chain { id: 552, ..chain() },
                Chain {
                    genesis: B256::repeat_byte(8),
                    ..chain()
                },
            ] {
                let a = auth(&other, &c, &v, Some(&k1), Some(&k2));
                assert_eq!(r.submit(&chain(), &c, &a), Err(Refused::BadEcdsa));
            }
            // signed for target epoch 3, submitted as epoch 2
            let far = change(&v, Kind::Rotate, Some(&pq_key(&k1)), Some(&pq_key(&k2)), 3);
            let a = auth(&chain(), &far, &v, Some(&k1), Some(&k2));
            assert_eq!(r.submit(&chain(), &far, &a), Err(Refused::WrongEpoch));
            assert_eq!(r.submit(&chain(), &c, &a), Err(Refused::BadEcdsa));
            // signed for key k2, submitted with k3 (the proof and signatures do not carry over)
            let swapped = change(&v, Kind::Rotate, Some(&pq_key(&k1)), Some(&pq_key(&k3)), 2);
            let a = auth(&chain(), &c, &v, Some(&k1), Some(&k2));
            assert_eq!(r.submit(&chain(), &swapped, &a), Err(Refused::BadEcdsa));
            // the untouched change is accepted
            let a = auth(&chain(), &c, &v, Some(&k1), Some(&k2));
            assert_eq!(r.submit(&chain(), &c, &a), Ok(()));
        });
    }

    /// A revoked vote role counts nothing, and adding the validator again does not erase that.
    #[test]
    fn revoked_vote_role_counts_nothing_and_add_validator_is_idempotent() {
        big_stack(|| {
            let (v, k1) = (node(0), node(1));
            let mut r = registered(&v, &k1);
            let c = change(&v, Kind::Revoke, Some(&pq_key(&k1)), None, 2);
            r.submit(&chain(), &c, &auth(&chain(), &c, &v, Some(&k1), None))
                .unwrap();
            r.advance_epoch();
            r.add_validator(addr(&v));
            assert!(r.is_revoked(&addr(&v), Role::Vote));
            let p = vote_payload(&B256::repeat_byte(1), 7, 100, 450);
            let ecdsa = sign_digest(&v, &keccak256(&p));
            assert!(!r.vote_counts(&addr(&v), &chain(), &p, &Vote::EcdsaOnly(ecdsa)));
        });
    }
}
