//! Lab only (feature `pq-profiles-lab`): signing of V2 votes, timeouts and proposer seals under the
//! post-quantum signature profile row of a chain spec. The counterpart of [`super::profile`]: the intent a
//! [`ProfileSigner`] signs is built by the functions the verifier uses, so what is signed here is exactly
//! what [`super::profile::ProfileScheme`] checks.
//!
//! Nothing here runs unless a node is given a [`ProfileSigner`], which needs a chain spec that carries a
//! profile row; no built-in network has one. The signer does not call the devnet hybrid code
//! (`v2::hybrid`) and shares no byte format with it.
//!
//! The leaf log is the post-quantum half's own durable record (`xone_pq_profile::leaflog`): the unit
//! writes its classical safety record first, then this signer reserves the leaf, signs and stores the
//! signature, and only then does the key behind the unit sign the ECDSA half. Any refusal of the leaf
//! log, or any missing input, withholds the message: there is no classical-only fallback and no other leaf.

use std::{path::Path, sync::Arc};

use alloy_primitives::{keccak256, Address, B256};
use xone_chainspec::{ChainSpec, PqKeyRow, PqPair as RowPair, PqProfile, SwitchCommittee};
use xone_pq_profile::{
    keys::{Falcon1024Key, FalconKey, LeanKey, MlDsaKey, PqSigningKey, SignError},
    leaflog::{self, Audit, FileStore, LeafLog, LogStore, Refusal},
    msg::{Intent, Kind, LeafRule},
    pair::PqPair,
};
use xone_primitives::BlockInfo;

use super::{
    cert::{timeout_payload, vote_payload},
    pq_metrics,
    profile::{
        epoch_number, scheme, seal_intent, timeout_epoch, timeout_intent, vote_intent,
        ProfileError, ECDSA_LEN,
    },
};
use crate::v2::safety::{Kind as SafetyKind, SafetyRecord};

/// The typed action of one signature: what the profile's message is built from. The unit checks that
/// it is the action of the safety intent it persisted before it signs anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Typed {
    /// A vote of `info` in the epoch of `gap`.
    Vote { info: BlockInfo, gap: u64 },
    /// A timeout of `round` with `gap`.
    Timeout { round: u64, gap: u64 },
    /// A proposer seal of round `round`, epoch of `gap`, over the seal hash `hash`.
    Seal { round: u64, gap: u64, hash: B256 },
}

/// Why a profile signature was withheld.
#[derive(Debug, thiserror::Error)]
pub enum ProfileSignError {
    #[error(
        "the unit has a signature profile and this call carries no typed action: nothing is signed"
    )]
    NoTypedAction,
    #[error("the typed action is not the action of the safety intent")]
    ActionMismatch,
    #[error("a remote signer backend is refused under a signature profile")]
    RemoteBackend,
    #[error("the chain spec has no signature profile row")]
    NoProfile,
    #[error("{0}")]
    Profile(#[from] ProfileError),
    #[error("leaf log refused: {0:?}")]
    Leaf(Refusal),
    #[error(
        "the safety record has signed up to round {signed_round} but a leaf log holds no record: a lost leaf log is not a fresh one"
    )]
    LeafLogLost { signed_round: u64 },
    #[error(
        "the safety record has signed up to round {signed_round} but the leaf log covers only round {log_round}: the log is older than the signer's state; restore it with the chain floor (xone pq profile-leaf-restore)"
    )]
    LeafLogBehind { signed_round: u64, log_round: u64 },
    #[error("the key behind the unit made an ECDSA half of {0} bytes, not 65")]
    EcdsaLength(usize),
    #[error("{0}")]
    Key(String),
    /// No loaded key belongs to key set `0` of the profile row: nothing is signed in an epoch
    /// of that set, and the signer does not fall back to another set's key.
    #[error(
        "no key of keyset version {0} is loaded: --mine.pq-profile-key needs that key set's file"
    )]
    NoKeyForKeyset(u32),
}

/// The first round of the earliest key set of `spec`'s profile row that starts in an epoch after the
/// epoch of `round`: the round of the next key set switch. `None` without a profile row, before the V2
/// switch, or when no later key set is scheduled. Read from the genesis row only.
pub fn next_switch_round(spec: &ChainSpec, round: u64) -> Option<u64> {
    let switch_epoch = spec.xdpos.v2.as_ref()?.switch_epoch;
    let now = epoch_number(spec, round)?;
    let next = spec
        .pq_profile()?
        .keysets()
        .map(|k| k.from_epoch)
        .filter(|e| *e > now)
        .min()?;
    next.checked_sub(switch_epoch)?
        .checked_mul(spec.xdpos.epoch)
}

/// A leaf log store behind a pointer, so the unit holds one concrete type.
struct BoxStore(Box<dyn LogStore + Send>);

impl LogStore for BoxStore {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.0.load()
    }
    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.append(bytes)
    }
    fn sync(&mut self) -> std::io::Result<()> {
        self.0.sync()
    }
    fn sync_dir(&mut self) -> std::io::Result<()> {
        self.0.sync_dir()
    }
}

/// A signing key behind a pointer (the leaf log is generic over a sized key).
pub struct DynKey(pub Box<dyn PqSigningKey + Send>);

impl PqSigningKey for DynKey {
    fn key_range(&self) -> (u32, u32) {
        self.0.key_range()
    }
    fn public_key(&self) -> Vec<u8> {
        self.0.public_key()
    }
    fn sign(
        &self,
        leaf: u32,
        m: &xone_pq_profile::msg::Msg36,
        kind: Kind,
    ) -> Result<Vec<u8>, SignError> {
        self.0.sign(leaf, m, kind)
    }
    fn sign_raw(
        &self,
        leaf: u32,
        m: &xone_pq_profile::msg::Msg36,
        ctx: &[u8],
    ) -> Result<Vec<u8>, SignError> {
        self.0.sign_raw(leaf, m, ctx)
    }
}

/// One key of the signer: the key set it belongs to, the key and its own durable leaf log.
struct Slot {
    keyset_version: u32,
    key: DynKey,
    log: LeafLog<BoxStore>,
    /// The last round the key's leaf range can sign (`LeafRule::last_round`).
    last_round: Option<u64>,
}

impl Slot {
    /// The row of this key set on the scrape: its last round and the leaves of its range that have
    /// no record in the leaf log.
    fn metrics_row(&self) -> pq_metrics::KeySetRow {
        let (lo, hi) = self.key.0.key_range();
        let range = u64::from(hi)
            .saturating_sub(u64::from(lo))
            .saturating_add(1);
        pq_metrics::KeySetRow {
            keyset_version: self.keyset_version,
            last_round: self.last_round,
            leaves_unused: range
                .saturating_sub(u64::try_from(self.log.records()).unwrap_or(u64::MAX)),
        }
    }
}

/// The `reason` label of a leaf log refusal ([`pq_metrics::REFUSAL_REASONS`]).
fn refusal_reason(r: &Refusal) -> &'static str {
    match r {
        Refusal::Leaf(_) => "leaf_range",
        Refusal::LeafUsedForOtherMessage => "leaf_used_for_other_message",
        Refusal::Corrupt => "corrupt",
        Refusal::Burned => "burned",
        Refusal::BelowRestoreFloor => "below_restore_floor",
        Refusal::NoChainFloor => "no_chain_floor",
        Refusal::Fenced => "fenced",
        Refusal::KeyRange => "key_range",
        Refusal::WrongKey => "wrong_key",
        Refusal::Sign(_) => "sign",
    }
}

/// The post-quantum half of a node's signatures: the chain spec with its profile row, and per key set of
/// the row the key and its durable leaf log. A message is signed with the key of the key set its
/// epoch is checked against, as the verifier picks it; a key set with no loaded key signs nothing.
pub struct ProfileSigner {
    spec: Arc<ChainSpec>,
    slots: Vec<Slot>,
    /// The round of the chain head, for a timeout under the `HeadView` rule ([`timeout_epoch`]).
    head_round: Option<u64>,
    /// Refuse to start on a leaf log that is behind the safety record ([`Self::log_behind`]).
    /// On by default. The node sets it from `--mine.pq-leaf-log-strict`.
    require_current_log: bool,
}

impl ProfileSigner {
    /// The signer of `spec`'s profile over `store`. The key must be the pair's: a leanXMSS key for
    /// `EcdsaLeanXmss`, an ML-DSA-65 key for `EcdsaMlDsa65`, a Falcon-512 key for `EcdsaFalcon512`, a Falcon-1024 key for `EcdsaFalcon1024`, and a log that names another key, pair or
    /// range is refused by the log.
    pub fn new(
        spec: Arc<ChainSpec>,
        key: Box<dyn PqSigningKey + Send>,
        store: Box<dyn LogStore + Send>,
    ) -> Result<Self, ProfileSignError> {
        let mut s = Self {
            spec,
            slots: Vec::new(),
            head_round: None,
            require_current_log: true,
        };
        s.add(key, store)?;
        Ok(s)
    }

    /// Adds the key of another key set of the row, with its own leaf log. The key set is the one
    /// whose rows hold this public key; a key no key set names, or a second key of one key set, is
    /// refused.
    pub fn add(
        &mut self,
        key: Box<dyn PqSigningKey + Send>,
        store: Box<dyn LogStore + Send>,
    ) -> Result<(), ProfileSignError> {
        let p = self.profile()?;
        let key = DynKey(key);
        let pk = key.public_key();
        let (keyset_version, from_epoch) = p
            .keysets()
            .find(|ks| {
                ks.keys
                    .iter()
                    .any(|r| r.public_key.as_ref() == pk.as_slice())
            })
            .map(|ks| (ks.keyset_version, ks.from_epoch))
            .ok_or_else(|| {
                ProfileSignError::Key("no key set of the profile row names this key".into())
            })?;
        if self
            .slots
            .iter()
            .any(|s| s.keyset_version == keyset_version)
        {
            return Err(ProfileSignError::Key(format!(
                "a second key of keyset version {keyset_version}"
            )));
        }
        // the rule and geometry are the verifier's for this key set: the intent is only a carrier
        let probe = timeout_intent(&self.spec, 0, 0, from_epoch);
        let rule = scheme(&self.spec, p, &probe).leaf_rule()?;
        let last_round = rule.last_round(key.key_range().1);
        let log = LeafLog::open_store(BoxStore(store), &key, lib_pair(p.pair), rule)
            .map_err(ProfileSignError::Leaf)?;
        self.slots.push(Slot {
            keyset_version,
            key,
            log,
            last_round,
        });
        self.slots.sort_by_key(|s| s.keyset_version);
        if let Some(slot) = self
            .slots
            .iter()
            .find(|s| s.keyset_version == keyset_version)
        {
            pq_metrics::set_keyset(slot.metrics_row(), false);
        }
        Ok(())
    }

    /// As [`ProfileSigner::add`] over the leaf log file `path`.
    pub fn add_file(
        &mut self,
        key: Box<dyn PqSigningKey + Send>,
        path: &Path,
    ) -> Result<(), ProfileSignError> {
        let store = FileStore::open(path).map_err(ProfileSignError::Leaf)?;
        self.add(key, Box::new(store))
    }

    /// The key sets this signer holds a key for, each with the last round its range can sign.
    pub fn coverage(&self) -> Vec<(u32, Option<u64>)> {
        self.slots
            .iter()
            .map(|s| (s.keyset_version, s.last_round))
            .collect()
    }

    /// As [`ProfileSigner::new`] over the leaf log file `path`, which takes the file's exclusive lock.
    pub fn open(
        spec: Arc<ChainSpec>,
        key: Box<dyn PqSigningKey + Send>,
        path: &Path,
    ) -> Result<Self, ProfileSignError> {
        let store = FileStore::open(path).map_err(ProfileSignError::Leaf)?;
        Self::new(spec, key, Box::new(store))
    }

    /// The last round the latest loaded key can sign; after it every message is refused
    /// (`OutsideKeyRange`) unless a later key set takes over first.
    pub fn last_round(&self) -> Option<u64> {
        self.slots.last().and_then(|s| s.last_round)
    }

    /// The round of the chain head, read by a `HeadView` timeout; the node sets it before each step.
    /// It also sets the next key set switch round of the PQ series ([`next_switch_round`]).
    pub fn set_head_round(&mut self, round: u64) {
        self.head_round = Some(round);
        pq_metrics::set_next_switch_round(next_switch_round(&self.spec, round));
    }

    fn profile(&self) -> Result<&PqProfile, ProfileSignError> {
        self.spec.pq_profile().ok_or(ProfileSignError::NoProfile)
    }

    /// A missing log must not look like a fresh one. When the safety record has signed and every
    /// log is empty, or a key set it has signed with has an empty log, nothing is signed
    /// ([`ProfileSignError::LeafLogLost`]). A key set that has not signed yet may keep an empty
    /// log. A log that is merely behind the record is [`Self::log_behind`].
    pub fn check_record(&self, rec: &SafetyRecord) -> Result<(), ProfileSignError> {
        let signed_round = highest_signed(rec);
        // every log empty, or one key set the record has signed with and whose log is empty
        if signed_round > 0
            && (self.slots.iter().all(|s| s.log.records() == 0)
                || self
                    .slots
                    .iter()
                    .any(|s| s.log.records() == 0 && self.keyset_has_signed(s.keyset_version, rec)))
        {
            return Err(ProfileSignError::LeafLogLost { signed_round });
        }
        if let Some((signed_round, log_round)) = self.log_behind(rec) {
            if self.require_current_log {
                return Err(ProfileSignError::LeafLogBehind {
                    signed_round,
                    log_round,
                });
            }
            tracing::warn!(
                target: "producer",
                signed_round,
                log_round,
                "the leaf log is behind the safety record: it may be a restored copy; restore it with the chain floor (xone pq profile-leaf-restore)"
            );
        }
        Ok(())
    }

    /// Refuse to start on a leaf log that is behind the safety record instead of warning
    /// (`--mine.pq-leaf-log-strict`, lab builds). On by default; false warns and starts.
    pub fn set_require_current_log(&mut self, on: bool) {
        self.require_current_log = on;
    }

    /// Whether key set `version` signed a vote, a proposal, or a timeout whose epoch is the
    /// round's. A `HeadView` timeout takes the head's epoch, which the record does not store, so
    /// it is not attributed here: an empty log of every key set is still
    /// [`ProfileSignError::LeafLogLost`]. The record keeps only the highest round of each kind, so
    /// an earlier key set is checked when one of those rounds falls in its epoch.
    fn keyset_has_signed(&self, version: u32, rec: &SafetyRecord) -> bool {
        let Ok(p) = self.profile() else {
            return true;
        };
        let owns = |round: u64| -> bool {
            if round == 0 {
                return false;
            }
            let Some(epoch) = epoch_number(&self.spec, round) else {
                return true;
            };
            p.keyset_at(epoch).keyset_version == version
        };
        if owns(rec.signed[kind_index(SafetyKind::Vote)].round)
            || owns(rec.signed[kind_index(SafetyKind::Propose)].round)
        {
            return true;
        }
        if !matches!(p.switch_committee, SwitchCommittee::HeadView) {
            return owns(rec.signed[kind_index(SafetyKind::Timeout)].round);
        }
        false
    }

    /// `(signed round, covered round)` when the safety record has signed a round that no leaf log
    /// covers. Every message is recorded in the log before it is signed, so a log whose highest
    /// record (or restore floor plus one) is below the record's highest signed round is older than
    /// the signer's state: a copy put back behind its back. `None` for a log that keeps up, and
    /// when every log is empty (that is [`ProfileSignError::LeafLogLost`]). An empty log of one
    /// key set the record has signed with is also lost, and is not reported here. A crash between
    /// the record and the first leaf line of a round looks the same, so strict mode fails closed on it.
    pub fn log_behind(&self, rec: &SafetyRecord) -> Option<(u64, u64)> {
        let signed_round = highest_signed(rec);
        if signed_round == 0 || self.slots.iter().all(|s| s.log.records() == 0) {
            return None;
        }
        let covered = self
            .slots
            .iter()
            .flat_map(|s| {
                [
                    s.log.last_round(),
                    s.log.floor().map(|f| f.saturating_add(1)),
                ]
            })
            .flatten()
            .max()
            .unwrap_or(0);
        (signed_round > covered).then_some((signed_round, covered))
    }

    /// The intent of `t`, built by the verifier's functions, with the profile's own fields, and the
    /// version of the key set in force in the epoch of the action. A round-only timeout is signed with
    /// its key-set version zeroed, so the signer takes the key by that epoch, not by the signed bytes.
    pub(crate) fn intent(&self, t: &Typed) -> Result<(Intent, u32), ProfileSignError> {
        let (spec, p) = (&*self.spec, self.profile()?);
        let pending = |what| ProfileError::Pending(what);
        let intent = match t {
            Typed::Vote { info, gap } => {
                let epoch =
                    epoch_number(spec, info.round).ok_or(pending("the vote's epoch number"))?;
                vote_intent(spec, info, *gap, epoch)
            }
            Typed::Timeout { round, gap } => {
                let epoch = timeout_epoch(spec, p, *round, self.head_round)?;
                timeout_intent(spec, *round, *gap, epoch)
            }
            Typed::Seal { round, gap, hash } => {
                let epoch = epoch_number(spec, *round).ok_or(pending("the seal's epoch number"))?;
                seal_intent(spec, *round, *gap, epoch, *hash)
            }
        };
        // the profile's fields are written over it and a round-only timeout is zeroed, as for a verifier
        let keyset_version = p.keyset_at(intent.epoch).keyset_version;
        Ok((*scheme(spec, p, &intent).intent(), keyset_version))
    }

    /// The digest the ECDSA half signs (the first 32 bytes of the message, as the verifier reads it) and
    /// the post-quantum signature of `intent`: reserve, sign, store, in the leaf log's order. A retry of
    /// the same message gives the stored bytes.
    pub(crate) fn pq_half(
        &mut self,
        intent: &Intent,
        keyset_version: u32,
    ) -> Result<(B256, Vec<u8>), ProfileSignError> {
        // the key of the key set the verifier checks this epoch against
        let slot = self
            .slots
            .iter_mut()
            .find(|s| s.keyset_version == keyset_version)
            .ok_or(ProfileSignError::NoKeyForKeyset(keyset_version))
            .inspect_err(|_| pq_metrics::record_refusal("no_key_for_keyset"))?;
        let sig = slot
            .log
            .sign(&slot.key, intent)
            .inspect_err(|e| pq_metrics::record_refusal(refusal_reason(e)))
            .map_err(ProfileSignError::Leaf)?;
        pq_metrics::set_keyset(slot.metrics_row(), true);
        Ok((B256::from_slice(&intent.msg36()[..32]), sig))
    }

    /// Whether `t` is the action of the safety intent `(kind, digest)` whose bytes are `payload`.
    pub(crate) fn same_action(t: &Typed, kind: SafetyKind, digest: &B256, payload: &[u8]) -> bool {
        match (t, kind) {
            (Typed::Vote { info, gap }, SafetyKind::Vote) => {
                payload == vote_payload(info, *gap) && keccak256(payload) == *digest
            }
            (Typed::Timeout { round, gap }, SafetyKind::Timeout) => {
                payload == timeout_payload(*round, *gap) && keccak256(payload) == *digest
            }
            (Typed::Seal { hash, .. }, SafetyKind::Propose) => {
                payload == hash.as_slice() && hash == digest
            }
            _ => false,
        }
    }

    /// Joins the halves: `ecdsa (65 bytes) || post-quantum signature`.
    pub(crate) fn join(ecdsa: &[u8], pq: &[u8]) -> Result<Vec<u8>, ProfileSignError> {
        if ecdsa.len() != ECDSA_LEN {
            return Err(ProfileSignError::EcdsaLength(ecdsa.len()));
        }
        Ok([ecdsa, pq].concat())
    }
}

fn highest_signed(rec: &SafetyRecord) -> u64 {
    [SafetyKind::Vote, SafetyKind::Timeout, SafetyKind::Propose]
        .into_iter()
        .map(|k| rec.signed[kind_index(k)].round)
        .max()
        .unwrap_or(0)
}

pub(crate) fn kind_index(k: SafetyKind) -> usize {
    match k {
        SafetyKind::Vote => 0,
        SafetyKind::Timeout => 1,
        SafetyKind::Propose => 2,
        SafetyKind::SealV1 => 3,
    }
}

/// Reads a whole leaf log with the public data of `spec`'s profile row only: the key row whose public key
/// the log header names, the pair, the leaf rule a signer of this chain uses and the row's leaf range.
/// Returns the row's address and what the log holds. A log no row names, or a chain with no row, is
/// refused. It writes nothing and takes no lock (`xone pq profile-leaf-audit`).
pub fn audit_leaf_log(
    spec: &ChainSpec,
    bytes: &[u8],
) -> Result<(Address, Audit), ProfileSignError> {
    let (p, row, rule) = log_row(spec, bytes)?;
    let audit = leaflog::audit(bytes, lib_pair(p.pair), &row.public_key, rule, row.leaves)
        .map_err(ProfileSignError::Leaf)?;
    Ok((row.address, audit))
}

/// [`leaflog::restore_bytes`] for the log `bytes` of one key of the genesis profile, with no key and no
/// password: the bytes of the restored log (the backup with the restore floor appended) and their audit.
/// `chain_floor` is the highest certified round of the synced chain; `None` is refused with
/// [`Refusal::NoChainFloor`]. It refuses what [`audit_leaf_log`] refuses and writes nothing.
pub fn restore_leaf_log(
    spec: &ChainSpec,
    bytes: &[u8],
    chain_floor: Option<u64>,
) -> Result<(Address, Vec<u8>, Audit), ProfileSignError> {
    let (p, row, rule) = log_row(spec, bytes)?;
    let (out, audit) = leaflog::restore_bytes(
        bytes,
        lib_pair(p.pair),
        &row.public_key,
        rule,
        row.leaves,
        chain_floor.map(leaflog::ChainFloor),
    )
    .map_err(ProfileSignError::Leaf)?;
    Ok((row.address, out, audit))
}

/// The profile, key row and leaf rule that a log belongs to; a log belongs to one key of one key set.
fn log_row<'a>(
    spec: &'a ChainSpec,
    bytes: &[u8],
) -> Result<(&'a PqProfile, &'a PqKeyRow, LeafRule), ProfileSignError> {
    let p = spec.pq_profile().ok_or(ProfileSignError::NoProfile)?;
    let digest = leaflog::log_key_digest(bytes).map_err(ProfileSignError::Leaf)?;
    // a log belongs to one key of one key set; search them all
    let mut rows = p.keysets().flat_map(|ks| {
        ks.keys
            .iter()
            .filter(move |r| keccak256(&r.public_key).0 == digest)
            .map(move |r| (ks.from_epoch, r))
    });
    let (from_epoch, row) = rows
        .next()
        .ok_or(ProfileSignError::Leaf(Refusal::WrongKey))?;
    if rows.next().is_some() {
        return Err(ProfileSignError::Leaf(Refusal::WrongKey));
    }
    // the rule as `ProfileSigner::add` takes it for that key set: the intent is only a carrier
    let rule = scheme(spec, p, &timeout_intent(spec, 0, 0, from_epoch)).leaf_rule()?;
    Ok((p, row, rule))
}

fn lib_pair(p: RowPair) -> PqPair {
    match p {
        RowPair::EcdsaLeanXmss => PqPair::EcdsaLeanXmss,
        RowPair::EcdsaLeanXmss160 => PqPair::EcdsaLeanXmss160,
        RowPair::EcdsaMlDsa65 => PqPair::EcdsaMlDsa65,
        RowPair::EcdsaFalcon512 => PqPair::EcdsaFalcon512,
        RowPair::EcdsaFalcon1024 => PqPair::EcdsaFalcon1024,
    }
}

/// [`key_from_secret`] for a leanXMSS secret whose tree cache (`LeanKey::cache`) is stored beside the
/// keystore: the key loads from the cache and `public_key` instead of hashing every one-time key of its
/// range, which for the full 2^32-leaf range takes the better part of two days. The cache must match
/// the public key and the secret's seed and leaf range. Only the leanXMSS pair has a cache.
pub fn key_from_secret_cached(
    pair: RowPair,
    algorithm: u16,
    secret: &[u8],
    public_key: &[u8],
    cache: &[u8],
) -> Result<Box<dyn PqSigningKey + Send>, ProfileSignError> {
    let bad = |why: &str| ProfileSignError::Key(why.to_owned());
    let is160 = match (pair, algorithm) {
        (RowPair::EcdsaLeanXmss, xone_signer::pq_keystore::LEAN_XMSS_144_ID) => false,
        (RowPair::EcdsaLeanXmss160, xone_signer::pq_keystore::LEAN_XMSS_160_ID) => true,
        _ => {
            return Err(bad(
                "a tree cache is for a leanXMSS key of a leanXMSS profile only",
            ))
        }
    };
    let (seed, range) = secret
        .split_at_checked(32)
        .ok_or(bad("short leanXMSS secret"))?;
    let seed: [u8; 32] = seed.try_into().map_err(|_| bad("seed length"))?;
    let range: [u8; 8] = range.try_into().map_err(|_| bad("range"))?;
    let lo = u32::from_be_bytes([range[0], range[1], range[2], range[3]]);
    let hi = u32::from_be_bytes([range[4], range[5], range[6], range[7]]);
    let k: Box<dyn PqSigningKey + Send> = if is160 {
        Box::new(
            xone_pq_profile::keys::LeanKey160::from_cache(&seed, public_key, cache)
                .ok_or(bad("the tree cache does not match the key"))?,
        )
    } else {
        Box::new(
            LeanKey::from_cache(&seed, public_key, cache)
                .ok_or(bad("the tree cache does not match the key"))?,
        )
    };
    if k.key_range() != (lo, hi) {
        return Err(bad("the tree cache covers another leaf range than the key"));
    }
    Ok(k)
}

/// The signing key of a keystore secret (`xone_signer::pq_keystore`, lab rows): `0x0007` is a leanXMSS key
/// (seed, first leaf, last leaf), `0x0002` an ML-DSA-65 seed, `0x0009` a Falcon-512 seed, `0x000a` a Falcon-1024 seed. The key must be
/// the pair of the profile.
pub fn key_from_secret(
    pair: RowPair,
    algorithm: u16,
    secret: &[u8],
) -> Result<Box<dyn PqSigningKey + Send>, ProfileSignError> {
    let bad = |why: &str| ProfileSignError::Key(why.to_owned());
    match (pair, algorithm) {
        (RowPair::EcdsaLeanXmss, xone_signer::pq_keystore::LEAN_XMSS_144_ID) => {
            let (seed, range) = secret
                .split_at_checked(32)
                .ok_or(bad("short leanXMSS secret"))?;
            let seed: [u8; 32] = seed.try_into().map_err(|_| bad("seed length"))?;
            let lo = u32::from_be_bytes(
                range
                    .get(..4)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(bad("range"))?,
            );
            let hi = u32::from_be_bytes(
                range
                    .get(4..)
                    .and_then(|b| b.try_into().ok())
                    .ok_or(bad("range"))?,
            );
            let k = LeanKey::pruned(&seed, lo, hi).ok_or(bad("empty leaf range"))?;
            Ok(Box::new(k))
        }
        (RowPair::EcdsaLeanXmss160, xone_signer::pq_keystore::LEAN_XMSS_160_ID) => {
            let (seed, range) = secret
                .split_at_checked(32)
                .ok_or(bad("short leanXMSS secret"))?;
            let seed: [u8; 32] = seed.try_into().map_err(|_| bad("seed length"))?;
            let range: [u8; 8] = range.try_into().map_err(|_| bad("range"))?;
            let lo = u32::from_be_bytes([range[0], range[1], range[2], range[3]]);
            let hi = u32::from_be_bytes([range[4], range[5], range[6], range[7]]);
            let k = xone_pq_profile::keys::LeanKey160::pruned(&seed, lo, hi)
                .ok_or(bad("empty leaf range"))?;
            Ok(Box::new(k))
        }
        (RowPair::EcdsaMlDsa65, 0x0002) => {
            let seed: [u8; 32] = secret
                .try_into()
                .map_err(|_| bad("ML-DSA-65 seed length"))?;
            Ok(Box::new(MlDsaKey::from_seed(&seed)))
        }
        (RowPair::EcdsaFalcon512, xone_signer::pq_keystore::FALCON_512_ID) => {
            let seed: [u8; 32] = secret
                .try_into()
                .map_err(|_| bad("Falcon-512 seed length"))?;
            Ok(Box::new(FalconKey::from_seed(&seed)))
        }
        (RowPair::EcdsaFalcon1024, xone_signer::pq_keystore::FALCON_1024_ID) => {
            let seed: [u8; 32] = secret
                .try_into()
                .map_err(|_| bad("Falcon-1024 seed length"))?;
            Ok(Box::new(Falcon1024Key::from_seed(&seed)))
        }
        _ => Err(bad("the key file's algorithm is not the profile's pair")),
    }
}
