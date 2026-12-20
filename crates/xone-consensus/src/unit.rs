//! The safety unit (ADR-010 sections 6 and 10): the one owner of the validator key.
//!
//! Every signature of the node's validator key leaves through [`SafetyUnit`]. The key is moved into the
//! unit and has no accessor. A signature needs an [`Authorized`] token, which only this module can
//! build, and the token is built after the record is on disk:
//!
//! ```text
//! intent -> fence open? -> decide(record, intent) -> persist_intent (write + sync) -> Authorized -> sign
//! ```
//!
//! A retry of an intent the record already holds writes nothing and signs the same bytes again (the
//! signer is deterministic). A store error stops the unit for good: no later call signs (ADR-005
//! section 9). Layering (`ci/layering.py`): only `xone-consensus` and `xone-node` may depend on
//! `xone-signer`; `xone-builder` signs by asking the unit through [`Sealer`].
//!
//! The token cannot be made outside this module:
//!
//! ```compile_fail,E0451
//! use xone_consensus::unit::Authorized;
//! let _ = Authorized { digest: &Default::default(), domain: xone_primitives::Domain::SealV2 };
//! ```

use alloy_primitives::{Address, B256};
use xone_primitives::{CryptoError, Domain, Durability, SafetyStore, Signature, StoreError};
use xone_signer::{
    remote::{FencingToken, Refusal as RemoteRefusal, RemoteSigner, SignRequest},
    LocalSigner,
};

use crate::v2::safety::{decide, DecodeError, Fence, Intent, Kind, Refusal, SafetyRecord};

/// Why a call was not signed.
#[derive(Debug, thiserror::Error)]
pub enum UnitError {
    #[error("refused: {0}")]
    Refused(#[from] Refusal),
    #[error("the fence is closed: a start is unproven until the quiet window has passed")]
    FenceClosed,
    #[error("safety store: {0}")]
    Store(#[from] StoreError),
    #[error("safety record: {0}")]
    Record(#[from] DecodeError),
    #[error("the record is of {have}, the key is {want}")]
    Identity { have: Address, want: Address },
    #[error("the safety store was never initialised")]
    NotInitialised,
    #[error("the safety store already holds a record")]
    NotEmpty,
    #[error("the unit stopped after a store failure; restart the node")]
    Stopped,
    #[error("signer: {0}")]
    Sign(String),
    /// Lab only: a signature under the post-quantum signature profile was withheld.
    #[cfg(feature = "pq-profiles-lab")]
    #[error("signature profile: {0}")]
    Profile(#[from] crate::v2::profile_sign::ProfileSignError),
}

/// What the signature is for, and proof that the record is durable. Built only by [`SafetyUnit`].
pub struct Authorized<'a> {
    digest: &'a B256,
    domain: Domain,
}

impl Authorized<'_> {
    pub fn digest(&self) -> &B256 {
        self.digest
    }
    pub fn domain(&self) -> Domain {
        self.domain
    }
}

/// A key behind the unit: the local key or a remote signer with its fencing token. Its `sign` takes an
/// [`Authorized`], so only the unit can call it.
pub trait Backend {
    fn address(&self) -> Address;
    fn sign(&self, auth: &Authorized<'_>) -> Result<Signature, UnitError>;
    /// Lab only: a backend that signs somewhere else. A signature profile refuses it.
    #[cfg(feature = "pq-profiles-lab")]
    fn is_remote(&self) -> bool {
        false
    }
    /// Devnet only: the ML-DSA-65 half of a hybrid signature over `message` (the `M'` whose
    /// keccak256 is `auth.digest()`), by the role key of `auth.domain()` that the same remote signer
    /// holds. A local key has none.
    #[cfg(feature = "pq-devnet")]
    fn sign_pq(&self, _auth: &Authorized<'_>, _message: &[u8]) -> Result<Vec<u8>, UnitError> {
        Err(UnitError::Sign(
            "this key backend holds no ML-DSA-65 role key".into(),
        ))
    }
}

impl Backend for LocalSigner {
    fn address(&self) -> Address {
        LocalSigner::address(self)
    }
    fn sign(&self, a: &Authorized<'_>) -> Result<Signature, UnitError> {
        xone_primitives::Signer::sign(self, a.domain, a.digest)
            .map_err(|e: CryptoError| UnitError::Sign(e.to_string()))
    }
}

/// A remote signer, with the fencing token of this holder and the address of its key. The signer ratchets
/// the token and refuses an older one (`xone_signer::remote`).
pub struct Fenced<R> {
    pub signer: R,
    pub fence: FencingToken,
    pub address: Address,
}

impl<R: RemoteSigner> Backend for Fenced<R> {
    fn address(&self) -> Address {
        self.address
    }
    fn sign(&self, a: &Authorized<'_>) -> Result<Signature, UnitError> {
        self.signer
            .sign(&SignRequest {
                domain: a.domain,
                digest: *a.digest,
                fence: self.fence,
            })
            .map_err(|e: RemoteRefusal| UnitError::Sign(e.to_string()))
    }
    #[cfg(feature = "pq-profiles-lab")]
    fn is_remote(&self) -> bool {
        true
    }
    /// The same holder and fence as the ECDSA half: a signer that refuses this fence gives neither.
    #[cfg(feature = "pq-devnet")]
    fn sign_pq(&self, a: &Authorized<'_>, message: &[u8]) -> Result<Vec<u8>, UnitError> {
        if alloy_primitives::keccak256(message) != *a.digest {
            return Err(UnitError::Sign(
                "the message is not the bytes of the authorized digest".into(),
            ));
        }
        self.signer
            .sign_pq(&xone_signer::remote::PqSignRequest {
                domain: a.domain,
                message: message.to_vec().into(),
                fence: self.fence,
            })
            .map(|s| s.to_vec())
            .map_err(|e: RemoteRefusal| UnitError::Sign(e.to_string()))
    }
}

/// What the producer may ask of the unit. `xone-builder` sees only this trait.
pub trait Sealer {
    /// The address of the validator key.
    fn address(&self) -> Address;
    /// The highest block number or round the unit already signed as `kind` (a V2 round or a V1 height).
    fn signed_up_to(&self, kind: Kind) -> u64;
    /// Sign `intent.digest`: decided, persisted, then signed.
    fn sign(&mut self, intent: Intent) -> Result<Signature, UnitError>;
    /// The same for an intent of the BFT machine, whose record (its observations) is joined into the one written.
    /// A double without a record signs as `sign` does.
    fn sign_joined(
        &mut self,
        intent: Intent,
        _machine: &SafetyRecord,
    ) -> Result<Signature, UnitError> {
        self.sign(intent)
    }
    /// A V2 vote, timeout or proposal with the bytes its digest is of: `keccak256(payload)` is
    /// `intent.digest` for a vote or timeout, `payload` is the digest for a proposal. `machine` as
    /// in [`Self::sign_joined`]. Only a unit with PQ keys (`pq-devnet`) uses `payload`, to
    /// sign hybrid; every other unit signs exactly what `sign` / `sign_joined` sign.
    fn sign_payload(
        &mut self,
        intent: Intent,
        _payload: &[u8],
        machine: Option<&SafetyRecord>,
    ) -> Result<Signature, UnitError> {
        match machine {
            Some(m) => self.sign_joined(intent, m),
            None => self.sign(intent),
        }
    }
    /// Lab only: as [`Self::sign_payload`], with the typed action of the signature. A unit with a signature
    /// profile signs a hybrid item for `typed`; every other unit signs exactly what `sign_payload` signs.
    #[cfg(feature = "pq-profiles-lab")]
    fn sign_typed(
        &mut self,
        intent: Intent,
        _typed: &crate::v2::profile_sign::Typed,
        payload: &[u8],
        machine: Option<&SafetyRecord>,
    ) -> Result<Signature, UnitError> {
        self.sign_payload(intent, payload, machine)
    }
    /// The M2 co-signature of a V1 block (the same digest as M1, `Domain::ValidatorV1`).
    fn cosign_v1(&mut self, number: u64, digest: B256) -> Result<Signature, UnitError>;
    /// A sign transaction (to 0x89): the key signs it, the record does not change (a transaction is
    /// bound to its nonce and carries no equivocation risk).
    fn sign_tx(&mut self, digest: &B256) -> Result<Signature, UnitError>;
}

pub struct SafetyUnit<St, B> {
    store: St,
    backend: B,
    rec: SafetyRecord,
    dur: Durability,
    fence: Fence,
    stopped: bool,
    #[cfg(feature = "pq-devnet")]
    pq: Option<crate::v2::hybrid::PqKeys>,
    /// Devnet only: the SLH-DSA backup key, and whether the next votes and timeouts are in the
    /// backup family ([`Self::set_pq_backup_active`]).
    #[cfg(feature = "pq-devnet")]
    backup: (Option<crate::v2::hybrid::BackupKey>, bool),
    #[cfg(feature = "pq-profiles-lab")]
    profile: Option<crate::v2::profile_sign::ProfileSigner>,
}

impl<St: SafetyStore, B: Backend> SafetyUnit<St, B> {
    /// Opens a store that was initialised. A record of another key is never adopted.
    pub fn open(mut store: St, backend: B, quiet_ticks: u32) -> Result<Self, UnitError> {
        let loaded = store.load()?.ok_or(UnitError::NotInitialised)?;
        let rec = SafetyRecord::decode(&loaded.record)?;
        let want = backend.address();
        if rec.identity != want {
            return Err(UnitError::Identity {
                have: rec.identity,
                want,
            });
        }
        Ok(Self {
            store,
            backend,
            rec,
            dur: Durability::Durable,
            fence: Fence::start(quiet_ticks),
            stopped: false,
            #[cfg(feature = "pq-devnet")]
            pq: None,
            #[cfg(feature = "pq-devnet")]
            backup: (None, false),
            #[cfg(feature = "pq-profiles-lab")]
            profile: None,
        })
    }

    /// `xone signer init`: a zero record for the key, written once. For a private devnet the node
    /// calls this on its own; a public network refuses to mine in this slice.
    pub fn init(store: &mut St, identity: Address) -> Result<(), UnitError> {
        let zero = SafetyRecord::new(identity);
        store.persist_intent(
            &Intent::new(Kind::Vote, 0, B256::ZERO).to_bytes(),
            &zero.encode(),
        )?;
        Ok(())
    }

    pub fn open_or_init(mut store: St, backend: B, quiet_ticks: u32) -> Result<Self, UnitError> {
        if store.load()?.is_none() {
            Self::init(&mut store, backend.address())?;
        }
        Self::open(store, backend, quiet_ticks)
    }

    /// Moves the unit onto `store`, which must hold no record, with a zero record for the same
    /// key: what a new datadir starts with. Only a `--dev` chain that takes back its own blocks
    /// uses it: its in-memory key exists in no other place. A store that holds a
    /// record is refused, so no existing record is ever lowered; the key never leaves the unit.
    pub fn restart_on(&mut self, mut store: St) -> Result<(), UnitError> {
        if store.load()?.is_some() {
            return Err(UnitError::NotEmpty);
        }
        Self::init(&mut store, self.backend.address())?;
        let loaded = store.load()?.ok_or(UnitError::NotInitialised)?;
        self.rec = SafetyRecord::decode(&loaded.record)?;
        self.store = store;
        self.stopped = false;
        Ok(())
    }

    pub fn record(&self) -> &SafetyRecord {
        &self.rec
    }

    /// Closes the store (its lock is released) and gives the key back, so the caller can reopen
    /// the same identity later, for example after a failed run-time key swap.
    pub fn into_backend(self) -> B {
        self.backend
    }

    pub fn fence_mut(&mut self) -> &mut Fence {
        &mut self.fence
    }

    /// ADR-010 section 8.3: a signature of our key seen on the network (a vote, a timeout, the
    /// validator of a sealed header), verified by the caller. When the record does not explain it (a
    /// stale record, or a second signer on the key) the window restarts and the record is raised to
    /// it and written. `Ok(true)` for an unexplained sighting.
    pub fn sight(&mut self, kind: Kind, round: u64, digest: B256) -> Result<bool, UnitError> {
        if self.stopped {
            return Err(UnitError::Stopped);
        }
        let mut next = self.rec.clone();
        if !next.sight(kind, round, digest) {
            return Ok(false);
        }
        // closed first: a failed write leaves the unit stopped and the fence closed
        self.fence.sighted();
        if next != self.rec {
            if let Err(e) = self
                .store
                .persist_intent(&Intent::new(kind, round, digest).to_bytes(), &next.encode())
            {
                self.stopped = true;
                return Err(e.into());
            }
            self.rec = next;
        }
        Ok(true)
    }

    /// Devnet only: from now on V2 votes, timeouts and proposals asked through
    /// [`Sealer::sign_payload`] are hybrid: the key behind the unit signs `keccak256(M')`, then
    /// the PQ key of the role signs `M'` (`v2::hybrid::message`). V1 seals stay classical.
    #[cfg(feature = "pq-devnet")]
    pub fn set_pq_keys(&mut self, keys: crate::v2::hybrid::PqKeys) {
        self.pq = Some(keys);
    }

    /// Devnet tests only: whether [`Self::set_pq_keys`] has given the unit its role keys.
    #[cfg(all(feature = "pq-devnet", any(test, feature = "testkit")))]
    pub fn has_pq_keys(&self) -> bool {
        self.pq.is_some()
    }

    /// Devnet only: whether the next signatures are hybrid. A masternode signs hybrid only in an
    /// epoch whose registry keys hold its own key (the verifiers check that epoch with the hybrid scheme);
    /// in any other epoch it signs as today. No effect on a unit without PQ keys.
    #[cfg(feature = "pq-devnet")]
    pub fn set_pq_active(&mut self, on: bool) {
        if let Some(k) = self.pq.as_mut() {
            k.active = on;
        }
    }

    /// Devnet only: the SLH-DSA-SHA2-128s backup key that signs votes and timeouts in a backup-family
    /// epoch ([`Self::set_pq_backup_active`]). Needs the role keys ([`Self::set_pq_keys`]) too: their
    /// chain spec frames `M'`.
    #[cfg(feature = "pq-devnet")]
    pub fn set_pq_backup_key(&mut self, key: crate::v2::hybrid::BackupKey) {
        self.backup.0 = Some(key);
    }

    /// Devnet only: whether the next votes and timeouts are in the backup family: the registry
    /// map of their epoch holds our backup commitment, so the switch row is active
    /// (`v2::hybrid::Family::Backup`). Never set before the switch epoch, so no backup item is
    /// signed before it. Proposals stay ML-DSA-65. No effect without a backup key.
    #[cfg(feature = "pq-devnet")]
    pub fn set_pq_backup_active(&mut self, on: bool) {
        self.backup.1 = on;
    }

    /// Lab only: from now on every V2 vote, timeout and proposal is a hybrid item of the chain spec's
    /// signature profile, signed through the leaf log; a V2 message is never signed without it. A remote
    /// backend is refused, and so is a leaf log that is empty while the safety record has signed before.
    #[cfg(feature = "pq-profiles-lab")]
    pub fn set_profile(
        &mut self,
        p: crate::v2::profile_sign::ProfileSigner,
    ) -> Result<(), UnitError> {
        use crate::v2::profile_sign::ProfileSignError;
        if self.backend.is_remote() {
            return Err(ProfileSignError::RemoteBackend.into());
        }
        p.check_record(&self.rec)?;
        self.profile = Some(p);
        Ok(())
    }

    /// Lab only: whether the unit signs under a signature profile.
    #[cfg(feature = "pq-profiles-lab")]
    pub fn has_profile(&self) -> bool {
        self.profile.is_some()
    }

    /// Lab only: the round of the chain head, read by a timeout under the profile's `HeadView` rule.
    #[cfg(feature = "pq-profiles-lab")]
    pub fn set_profile_head_round(&mut self, round: u64) {
        if let Some(p) = self.profile.as_mut() {
            p.set_head_round(round);
        }
    }

    pub fn set_durability(&mut self, d: Durability) {
        self.dur = d;
    }

    /// A vote, timeout or proposal intent. `machine` is the record of the BFT machine: its observations
    /// (QCs, TC, lock) are joined into the record that is written, so neither copy lowers the other.
    pub fn sign_with(
        &mut self,
        intent: Intent,
        machine: Option<&SafetyRecord>,
    ) -> Result<Signature, UnitError> {
        // under a signature profile a V2 message is signed only as a hybrid item, never classical-only
        #[cfg(feature = "pq-profiles-lab")]
        if self.profile.is_some() && intent.kind != Kind::SealV1 {
            return Err(crate::v2::profile_sign::ProfileSignError::NoTypedAction.into());
        }
        let domain = match intent.kind {
            Kind::Vote => Domain::VoteV2,
            Kind::Timeout => Domain::TimeoutV2,
            Kind::Propose => Domain::SealV2,
            Kind::SealV1 => Domain::SealV1,
        };
        self.persist_then_sign(intent, domain, machine)
    }

    fn persist_then_sign(
        &mut self,
        intent: Intent,
        domain: Domain,
        machine: Option<&SafetyRecord>,
    ) -> Result<Signature, UnitError> {
        self.persist(&intent, machine)?;
        let auth = Authorized {
            digest: &intent.digest,
            domain,
        };
        self.backend.sign(&auth)
    }

    /// The record step of every signature: fence, decide, write and sync.
    fn persist(
        &mut self,
        intent: &Intent,
        machine: Option<&SafetyRecord>,
    ) -> Result<(), UnitError> {
        if self.stopped {
            return Err(UnitError::Stopped);
        }
        if !self.fence.open() {
            return Err(UnitError::FenceClosed);
        }
        let mut next = decide(&self.rec, intent, self.dur)?;
        if let Some(m) = machine {
            next = next.join(m);
        }
        if next != self.rec {
            // the write and the sync come first; the token below exists only after they returned
            if let Err(e) = self
                .store
                .persist_intent(&intent.to_bytes(), &next.encode())
            {
                self.stopped = true;
                return Err(e.into());
            }
            self.rec = next;
        }
        Ok(())
    }

    /// Lab only: a hybrid item of the signature profile. The order is: the typed action is built and
    /// checked against the safety intent, the leaf log is checked against the safety record (nothing
    /// is written yet), the classical safety record is written and synced, the leaf is reserved, the
    /// post-quantum signature is made and stored, and only then does the key behind the unit sign the
    /// ECDSA half. Any refusal withholds the message and falls back to nothing.
    #[cfg(feature = "pq-profiles-lab")]
    fn sign_profiled(
        &mut self,
        intent: Intent,
        typed: &crate::v2::profile_sign::Typed,
        payload: &[u8],
        machine: Option<&SafetyRecord>,
    ) -> Result<Signature, UnitError> {
        use crate::v2::profile_sign::{ProfileSignError, ProfileSigner};
        if !ProfileSigner::same_action(typed, intent.kind, &intent.digest, payload) {
            return Err(ProfileSignError::ActionMismatch.into());
        }
        let domain = match intent.kind {
            Kind::Vote => Domain::VoteV2,
            Kind::Timeout => Domain::TimeoutV2,
            Kind::Propose => Domain::SealV2,
            Kind::SealV1 => return Err(ProfileSignError::ActionMismatch.into()),
        };
        let p = self.profile.as_ref().ok_or(ProfileSignError::NoProfile)?;
        let (typed_intent, keyset_version) = p.intent(typed)?;
        p.check_record(&self.rec)?;
        // the classical record, exactly as for a classical signature
        self.persist(&intent, machine)?;
        let p = self.profile.as_mut().ok_or(ProfileSignError::NoProfile)?;
        let (digest, pq) = p.pq_half(&typed_intent, keyset_version)?;
        let ec = self.backend.sign(&Authorized {
            digest: &digest,
            domain,
        })?;
        Ok(Signature {
            algorithm: ec.algorithm,
            bytes: ProfileSigner::join(&ec.bytes, &pq)?.into(),
        })
    }

    /// A backup-family signature `ecdsa(keccak256(M')) || pk || slh_dsa(M')` over `M'` with PQ id 4
    /// (`v2::hybrid::BACKUP_SIG`), or `None` unless the unit is set to the backup family, holds the
    /// role keys and a backup key, and `intent` is a vote or timeout. The record is written first,
    /// as for every signature.
    #[cfg(feature = "pq-devnet")]
    fn sign_backup(
        &mut self,
        intent: Intent,
        payload: &[u8],
        machine: Option<&SafetyRecord>,
    ) -> Option<Result<Signature, UnitError>> {
        let domain = match intent.kind {
            Kind::Vote => Domain::VoteV2,
            Kind::Timeout => Domain::TimeoutV2,
            Kind::Propose | Kind::SealV1 => return None,
        };
        if !self.backup.1 || self.backup.0.is_none() {
            return None;
        }
        let spec = &self.pq.as_ref()?.spec;
        if alloy_primitives::keccak256(payload) != intent.digest {
            return Some(Err(UnitError::Sign(
                "the payload is not the bytes of the intent's digest".into(),
            )));
        }
        let m = xone_evm::fees::hybrid_message_for(
            spec,
            domain,
            xone_primitives::pq_registry::BACKUP_ALG,
            payload,
        );
        if let Err(e) = self.persist(&intent, machine) {
            return Some(Err(e));
        }
        let digest = alloy_primitives::keccak256(&m);
        let ec = match self.backend.sign(&Authorized {
            digest: &digest,
            domain,
        }) {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };
        let key = self.backup.0.as_ref()?;
        Some(match key.sign(&m) {
            Ok(pq) => Ok(Signature {
                algorithm: ec.algorithm,
                bytes: [ec.bytes.as_ref(), key.public_key().as_ref(), &pq]
                    .concat()
                    .into(),
            }),
            Err(e) => Err(UnitError::Sign(e)),
        })
    }

    /// A hybrid signature `ecdsa(keccak256(M')) || ml_dsa_65(M')`, or `None` for a unit without
    /// PQ keys or a V1 seal.
    #[cfg(feature = "pq-devnet")]
    fn sign_hybrid(
        &mut self,
        intent: Intent,
        payload: &[u8],
        machine: Option<&SafetyRecord>,
    ) -> Option<Result<Signature, UnitError>> {
        let (domain, m) = match self.pq.as_ref().filter(|k| k.active)?.prepare(
            intent.kind,
            &intent.digest,
            payload,
        )? {
            Ok(p) => p,
            Err(()) => {
                return Some(Err(UnitError::Sign(
                    "the payload is not the bytes of the intent's digest".into(),
                )))
            }
        };
        if let Err(e) = self.persist(&intent, machine) {
            return Some(Err(e));
        }
        let digest = alloy_primitives::keccak256(&m);
        let auth = Authorized {
            digest: &digest,
            domain,
        };
        let ec = match self.backend.sign(&auth) {
            Ok(s) => s,
            Err(e) => return Some(Err(e)),
        };
        // A role key the remote signer holds signs there, under the same token and fence as the
        // ECDSA half; its answer counts only if it verifies under the key the unit was given.
        let key = self.pq.as_ref()?.key(intent.kind);
        let pq = match key.is_remote() {
            true => match self.backend.sign_pq(&auth, &m) {
                Ok(pq) if key.verifies(&m, &pq) => pq,
                Ok(_) => {
                    return Some(Err(UnitError::Sign(
                        "the remote ML-DSA-65 signature does not verify under the role key".into(),
                    )))
                }
                Err(e) => return Some(Err(e)),
            },
            false => match key.sign(&m) {
                Ok(pq) => pq,
                Err(e) => return Some(Err(UnitError::Sign(e))),
            },
        };
        Some(Ok(Signature {
            algorithm: ec.algorithm,
            bytes: [ec.bytes.as_ref(), &pq].concat().into(),
        }))
    }
}

impl<St: SafetyStore, B: Backend> Sealer for SafetyUnit<St, B> {
    fn address(&self) -> Address {
        self.backend.address()
    }
    fn signed_up_to(&self, kind: Kind) -> u64 {
        self.rec.signed[match kind {
            Kind::Vote => 0,
            Kind::Timeout => 1,
            Kind::Propose => 2,
            Kind::SealV1 => 3,
        }]
        .round
    }
    fn sign(&mut self, intent: Intent) -> Result<Signature, UnitError> {
        self.sign_with(intent, None)
    }
    fn sign_joined(
        &mut self,
        intent: Intent,
        machine: &SafetyRecord,
    ) -> Result<Signature, UnitError> {
        self.sign_with(intent, Some(machine))
    }
    fn sign_payload(
        &mut self,
        intent: Intent,
        _payload: &[u8],
        machine: Option<&SafetyRecord>,
    ) -> Result<Signature, UnitError> {
        #[cfg(feature = "pq-devnet")]
        if let Some(r) = self.sign_backup(intent, _payload, machine) {
            return r;
        }
        #[cfg(feature = "pq-devnet")]
        if let Some(r) = self.sign_hybrid(intent, _payload, machine) {
            return r;
        }
        self.sign_with(intent, machine)
    }
    #[cfg(feature = "pq-profiles-lab")]
    fn sign_typed(
        &mut self,
        intent: Intent,
        typed: &crate::v2::profile_sign::Typed,
        payload: &[u8],
        machine: Option<&SafetyRecord>,
    ) -> Result<Signature, UnitError> {
        if self.profile.is_some() {
            return self.sign_profiled(intent, typed, payload, machine);
        }
        self.sign_payload(intent, payload, machine)
    }
    fn cosign_v1(&mut self, number: u64, digest: B256) -> Result<Signature, UnitError> {
        self.persist_then_sign(
            Intent::new(Kind::SealV1, number, digest),
            Domain::ValidatorV1,
            None,
        )
    }
    fn sign_tx(&mut self, digest: &B256) -> Result<Signature, UnitError> {
        if self.stopped {
            return Err(UnitError::Stopped);
        }
        self.backend.sign(&Authorized {
            digest,
            domain: Domain::SignTx,
        })
    }
}
