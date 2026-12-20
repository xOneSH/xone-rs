//! Lab: a model of the validator role-key registry with key-specific revocation
//! (`docs/pq/proposals/validators-qc-tc.md` section 3.1.1 and scenario S13 of the migration plan).
//!
//! Pure model, no chain code. The signatures are lab ECDSA test keys standing in for the PQ key
//! and for the ECDSA key: the rules do not depend on the scheme. Epochs are plain numbers. The
//! revocation design is an option list and is not chosen; this model follows the epoch-start
//! option and the change authority rule of section 3.1 so that the vectors can run.
//! Every write counts as made before the gap block of its epoch (vector R-10 is not modelled).

use std::collections::{BTreeMap, BTreeSet};

use k256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

pub type Addr = [u8; 20];
pub type Epoch = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Role {
    Seal,
    Vote,
    Timeout,
    SignTx,
}

/// The registry entry of the issue: (validator, role, alg_id, key, valid_from, valid_to, revoked_at).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub validator: Addr,
    pub role: Role,
    pub alg_id: u8,
    pub key: Vec<u8>,
    /// First epoch in which the key counts.
    pub valid_from: Epoch,
    /// First epoch in which the key no longer counts (rotation), if any.
    pub valid_to: Option<Epoch>,
    /// First epoch in which the key no longer counts (revocation), if any.
    pub revoked_at: Option<Epoch>,
}

impl Entry {
    /// The single place that decides whether a key counts in `epoch`.
    pub fn counts_in(&self, epoch: Epoch) -> bool {
        epoch >= self.valid_from
            && self.valid_to.is_none_or(|t| epoch < t)
            && self.revoked_at.is_none_or(|r| epoch < r)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Classical,
    Hybrid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refuse {
    NotCandidate,
    AlreadyRegistered,
    /// The role was revoked: first registration is not available again.
    RevokedRole,
    NoSuchKey,
    BadCurrentKeySig,
    BadEcdsaCosign,
    BadNewKeyProof,
    /// A second change for the same validator and role in one epoch.
    SecondChangeInEpoch,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QcRefuse {
    RevokedKey,
    UnknownKey,
}

pub fn sign(sk: &SigningKey, msg: &[u8]) -> Vec<u8> {
    let sig: Signature = sk.sign_prehash(&Sha256::digest(msg)).expect("sign");
    sig.to_bytes().to_vec()
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(vk), Ok(sig)) = (
        VerifyingKey::from_sec1_bytes(pk),
        Signature::from_slice(sig),
    ) else {
        return false;
    };
    vk.verify_prehash(&Sha256::digest(msg), &sig).is_ok()
}

pub fn pubkey(sk: &SigningKey) -> Vec<u8> {
    sk.verifying_key().to_sec1_bytes().to_vec()
}

/// What the current key (and the ECDSA key while hybrid) sign for a revocation.
pub fn revoke_msg(v: &Addr, role: Role, key: &[u8], effective: Epoch) -> Vec<u8> {
    let mut m = b"xone-key-revoke-lab-1".to_vec();
    m.extend_from_slice(v);
    m.push(role as u8);
    m.extend_from_slice(key);
    m.extend_from_slice(&effective.to_be_bytes());
    m
}

/// What the current key signs for a rotation, and what the new key signs as proof of possession.
pub fn rotate_msg(v: &Addr, role: Role, old: &[u8], new: &[u8], effective: Epoch) -> Vec<u8> {
    let mut m = b"xone-key-rotate-lab-1".to_vec();
    m.extend_from_slice(v);
    m.push(role as u8);
    m.extend_from_slice(old);
    m.extend_from_slice(new);
    m.extend_from_slice(&effective.to_be_bytes());
    m
}

#[derive(Clone, Debug)]
pub enum Op {
    Revoke {
        validator: Addr,
        role: Role,
        key: Vec<u8>,
        current_sig: Vec<u8>,
        ecdsa_cosign: Option<Vec<u8>>,
    },
    Rotate {
        validator: Addr,
        role: Role,
        old_key: Vec<u8>,
        new_key: Vec<u8>,
        current_sig: Vec<u8>,
        ecdsa_cosign: Option<Vec<u8>>,
        new_key_proof: Vec<u8>,
    },
}

/// One input as the chain orders it: the block height and the index in the block decide the order.
#[derive(Clone, Debug)]
pub struct Input {
    pub height: u64,
    pub index: u32,
    pub op: Op,
}

#[derive(Default, Clone, PartialEq, Eq, Debug)]
pub struct Registry {
    pub entries: Vec<Entry>,
    /// The candidate pool. A revocation never changes it; only `resign` does.
    pub pool: BTreeSet<Addr>,
    modes: BTreeMap<Addr, (Mode, Vec<u8>)>,
    /// (validator, role) -> epoch of the last accepted change.
    last_change: BTreeMap<(Addr, Role), Epoch>,
    epoch_len: u64,
}

impl Registry {
    pub fn new(epoch_len: u64) -> Self {
        Self {
            epoch_len,
            ..Self::default()
        }
    }

    pub fn epoch_of(&self, height: u64) -> Epoch {
        height / self.epoch_len
    }

    /// A candidate with its mode and ECDSA key (the co-signer while hybrid).
    pub fn add_candidate(&mut self, v: Addr, mode: Mode, ecdsa_pk: Vec<u8>) {
        self.pool.insert(v);
        self.modes.insert(v, (mode, ecdsa_pk));
    }

    /// The 0x88 resign: the whole candidate leaves the pool. Entries stay as they are.
    pub fn resign(&mut self, v: &Addr) {
        self.pool.remove(v);
    }

    /// First registration of a role, valid from `valid_from`. Refused if the role has any entry:
    /// a revoked role cannot fall back to this path.
    pub fn register_first(
        &mut self,
        v: Addr,
        role: Role,
        alg_id: u8,
        key: Vec<u8>,
        valid_from: Epoch,
    ) -> Result<(), Refuse> {
        if !self.pool.contains(&v) {
            return Err(Refuse::NotCandidate);
        }
        let existing: Vec<&Entry> = self
            .entries
            .iter()
            .filter(|e| e.validator == v && e.role == role)
            .collect();
        if existing.iter().any(|e| e.revoked_at.is_some()) {
            return Err(Refuse::RevokedRole);
        }
        if !existing.is_empty() {
            return Err(Refuse::AlreadyRegistered);
        }
        self.entries.push(Entry {
            validator: v,
            role,
            alg_id,
            key,
            valid_from,
            valid_to: None,
            revoked_at: None,
        });
        Ok(())
    }

    fn current_idx(&self, v: &Addr, role: Role, key: &[u8]) -> Option<usize> {
        // The latest entry of the role is the only one that can authorise a change.
        self.entries
            .iter()
            .rposition(|e| e.validator == *v && e.role == role)
            .filter(|&i| self.entries[i].key == key)
    }

    fn check_cosign(&self, v: &Addr, msg: &[u8], cosign: &Option<Vec<u8>>) -> Result<(), Refuse> {
        match self.modes.get(v) {
            Some((Mode::Hybrid, pk)) => match cosign {
                Some(s) if verify(pk, msg, s) => Ok(()),
                _ => Err(Refuse::BadEcdsaCosign),
            },
            _ => Ok(()),
        }
    }

    /// Apply one op that was ordered at `height`. The effect is the next epoch start.
    pub fn apply(&mut self, height: u64, op: &Op) -> Result<(), Refuse> {
        let eff = self.epoch_of(height) + 1;
        match op {
            Op::Revoke {
                validator,
                role,
                key,
                current_sig,
                ecdsa_cosign,
            } => {
                let i = self
                    .current_idx(validator, *role, key)
                    .ok_or(Refuse::NoSuchKey)?;
                if self.entries[i].revoked_at.is_some() {
                    return Err(Refuse::RevokedRole);
                }
                let msg = revoke_msg(validator, *role, key, eff);
                if !verify(key, &msg, current_sig) {
                    return Err(Refuse::BadCurrentKeySig);
                }
                self.check_cosign(validator, &msg, ecdsa_cosign)?;
                self.check_one_change(validator, *role, eff)?;
                self.entries[i].revoked_at = Some(eff);
                self.last_change.insert((*validator, *role), eff);
                Ok(())
            }
            Op::Rotate {
                validator,
                role,
                old_key,
                new_key,
                current_sig,
                ecdsa_cosign,
                new_key_proof,
            } => {
                let i = self
                    .current_idx(validator, *role, old_key)
                    .ok_or(Refuse::NoSuchKey)?;
                if self.entries[i].revoked_at.is_some() {
                    return Err(Refuse::RevokedRole);
                }
                let msg = rotate_msg(validator, *role, old_key, new_key, eff);
                if !verify(old_key, &msg, current_sig) {
                    return Err(Refuse::BadCurrentKeySig);
                }
                self.check_cosign(validator, &msg, ecdsa_cosign)?;
                if !verify(new_key, &msg, new_key_proof) {
                    return Err(Refuse::BadNewKeyProof);
                }
                self.check_one_change(validator, *role, eff)?;
                let alg_id = self.entries[i].alg_id;
                self.entries[i].valid_to = Some(eff);
                self.entries.push(Entry {
                    validator: *validator,
                    role: *role,
                    alg_id,
                    key: new_key.clone(),
                    valid_from: eff,
                    valid_to: None,
                    revoked_at: None,
                });
                self.last_change.insert((*validator, *role), eff);
                Ok(())
            }
        }
    }

    fn check_one_change(&self, v: &Addr, role: Role, eff: Epoch) -> Result<(), Refuse> {
        if self.last_change.get(&(*v, role)) == Some(&eff) {
            Err(Refuse::SecondChangeInEpoch)
        } else {
            Ok(())
        }
    }

    /// Apply a set of inputs in the canonical order (height, index). The order the caller
    /// supplies them in does not matter. Returns the refusal per input, in canonical order.
    pub fn apply_all(&mut self, inputs: &[Input]) -> Vec<Result<(), Refuse>> {
        let mut sorted: Vec<&Input> = inputs.iter().collect();
        sorted.sort_by_key(|i| (i.height, i.index));
        sorted
            .into_iter()
            .map(|i| self.apply(i.height, &i.op))
            .collect()
    }

    /// The keys that count for `role` in `epoch`, read from the registry state.
    pub fn signer_set(&self, role: Role, epoch: Epoch) -> BTreeSet<(Addr, Vec<u8>)> {
        self.entries
            .iter()
            .filter(|e| e.role == role && e.counts_in(epoch))
            .map(|e| (e.validator, e.key.clone()))
            .collect()
    }

    /// QC check for the votes of `epoch`: one revoked or unknown key makes the QC invalid.
    pub fn check_qc(&self, epoch: Epoch, votes: &[(Addr, Vec<u8>)]) -> Result<(), QcRefuse> {
        for (v, k) in votes {
            let hit: Vec<&Entry> = self
                .entries
                .iter()
                .filter(|e| e.validator == *v && e.role == Role::Vote && e.key == *k)
                .collect();
            if hit.iter().any(|e| e.revoked_at.is_some_and(|r| epoch >= r)) {
                return Err(QcRefuse::RevokedKey);
            }
            if !hit.iter().any(|e| e.counts_in(epoch)) {
                return Err(QcRefuse::UnknownKey);
            }
        }
        Ok(())
    }
}
