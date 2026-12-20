//! Devnet only (feature `pq-devnet`): hybrid ECDSA + ML-DSA-65 votes, timeouts, QC/TC and
//! proposer seal. Every entry refuses a chain spec without `pq_devnet`, which no named network sets,
//! and `bin/xone` does not enable the feature. Format and rules: `docs/pq/qc-format.md`; the lab
//! model is `labs/pq/src/qc.rs`.
//!
//! The PQ half is ML-DSA-65 unless the chain PQ policy row names `ecdsa+mldsa87`: then it is
//! ML-DSA-87 (4,627 B) and `M'` carries id `0x0003` ([`pq_id`], [`hybrid_sig`]); a key, signature
//! or certificate of the other size is refused before any verification.
//!
//! A hybrid signature is `r || s || v` (65 B) then ML-DSA-65 (3,309 B). Both parts sign
//! `M' = hybrid_message(domain, secp256k1, ML-DSA-65, preimage)` (secp256k1 over `keccak256(M')`),
//! with `preimage = u8(len(tag)) || tag || u64be(chain_id) || genesis_hash || payload` and the tags
//! `VoteV2`, `TimeoutV2`, `SealV2`. ECDSA recovers the signer (low-S as today); the PQ part is then
//! checked against that masternode's registered key. A masternode with no registered key signs as
//! today (65 bytes over today's digest); one with a key must sign hybrid. Any bad signature refuses
//! the certificate and a signer counts once, as in [`super::cert`].
//!
//! Kill switch (`docs/pq/proposals/validators-qc-tc.md` section 3.7): from the epoch whose
//! switch block is at or after the chain spec's `pqBackupSwitchBlock`, the vote and timeout key map
//! holds each validator's SLH-DSA-SHA2-128s backup commitment instead of its ML-DSA-65 key
//! ([`registry_keys`]). A vote or timeout then counts only as `r || s || v` (65 B), the revealed
//! backup key (32 B) and SLH-DSA-SHA2-128s (7,856 B) over `M'` with PQ id 4; the key must open the
//! registered commitment. ML-DSA-65 and ECDSA-only votes count for nothing in such an epoch, and a
//! validator without a backup has no counted vote. Seals stay ML-DSA-65.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, Bytes, B256};
use xone_chainspec::ChainSpec;
use xone_evm::precompiles::pq_devnet_verify;
use xone_primitives::pq_registry::{self, KeyState, Role, BACKUP_ALG, PQ_ROLE_REGISTRY_ADDRESS};
use xone_primitives::{Domain, QuorumCert, TimeoutCert, CLASSICAL_SIG};
use xone_state::StateRead;
use zeroize::Zeroizing;

use super::cert::{self, Scheme, Secp, TcContext};
use super::safety::Kind;
use super::Error;

/// ML-DSA-65, the only PQ id allowed for votes (SLH-DSA signs too slowly for a 2 s round).
pub const ML_DSA_65: u16 = 0x0002;
/// Bytes of one hybrid signature: 65 + 3,309.
pub const HYBRID_SIG: usize = CLASSICAL_SIG + 3_309;
/// V-B7: the signature bytes of a certificate are at most 108 hybrid signatures (the limits model).
pub const BYTE_CAP: usize = 108 * HYBRID_SIG;
/// ML-DSA-87, the PQ id of the `ecdsa+mldsa87` policy pair (FIPS 204 category 5).
pub const ML_DSA_87: u16 = 0x0003;
/// Bytes of one ML-DSA-87 hybrid signature: 65 + 4,627.
pub const HYBRID_SIG_87: usize = CLASSICAL_SIG + 4_627;
/// V-B7 for the ML-DSA-87 pair: 108 ML-DSA-87 hybrid signatures.
pub const BYTE_CAP_87: usize = 108 * HYBRID_SIG_87;

/// The PQ id of the hybrid half on the chain of `spec`: [`ML_DSA_65`], or [`ML_DSA_87`] for an
/// `ecdsa+mldsa87` policy row. It is [`xone_evm::fees::hybrid_pq_id`], the one mapping that the
/// block author's recovery uses too. `None` for any other id: no role key is taken and no hybrid
/// signature counts on such a chain (the policy loader refuses every other pair).
pub fn pq_id(spec: &ChainSpec) -> Option<u16> {
    xone_evm::fees::hybrid_pq_id(spec)
}

/// Bytes of one hybrid signature on the chain of `spec` ([`HYBRID_SIG`] or [`HYBRID_SIG_87`]);
/// `None` where [`pq_id`] is `None`.
pub fn hybrid_sig(spec: &ChainSpec) -> Option<usize> {
    match pq_id(spec)? {
        ML_DSA_65 => Some(HYBRID_SIG),
        ML_DSA_87 => Some(HYBRID_SIG_87),
        _ => None,
    }
}
/// Bytes of one backup-family signature after the kill switch: 65 + the revealed 32-byte
/// SLH-DSA-SHA2-128s key + 7,856 (FIPS 205 Table 2).
pub const BACKUP_SIG: usize = CLASSICAL_SIG + 32 + 7_856;
/// The certificate byte cap of a backup-family epoch: 108 backup signatures.
pub const BACKUP_BYTE_CAP: usize = 108 * BACKUP_SIG;
/// The key-map value of a validator with a backup in a backup-family epoch: `BACKUP_ALG (u16 BE) || C`.
pub const BACKUP_ENTRY: usize = 2 + 32;

// the node's decode limits (`pq_limits`) are sized from the same item bytes
const _: () = assert!(HYBRID_SIG == xone_primitives::pq_limits::HYBRID_MLDSA65.sig_len);
const _: () = assert!(HYBRID_SIG_87 == xone_primitives::pq_limits::HYBRID_MLDSA87.sig_len);
const _: () = assert!(BACKUP_SIG == xone_primitives::pq_limits::BACKUP_SLH128S.sig_len);

/// The signature family that counts for votes and timeouts in one epoch. It is fixed by the chain
/// spec and the epoch index alone ([`Family::of_epoch`]), never read back from the shape of a key map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    /// ML-DSA-65 hybrid signatures ([`HYBRID_SIG`]), before the switch row.
    MlDsa,
    /// The SLH-DSA-SHA2-128s backup ([`BACKUP_SIG`]), from the epoch of `pqBackupSwitchBlock`.
    Backup,
}

impl Family {
    /// The family of the epoch with registry index `epoch` ([`pq_registry::epoch_index`] of its
    /// epoch-switch block): its window starts at `epoch` times the epoch length.
    pub fn of_epoch(spec: &ChainSpec, epoch: u64) -> Self {
        match spec.is_pq_backup_epoch(epoch.saturating_mul(spec.xdpos.epoch)) {
            true => Self::Backup,
            false => Self::MlDsa,
        }
    }

    /// V-B7: the most signature bytes a certificate of this family may carry (ML-DSA-65 pair).
    pub const fn byte_cap(self) -> usize {
        match self {
            Self::MlDsa => BYTE_CAP,
            Self::Backup => BACKUP_BYTE_CAP,
        }
    }

    /// [`Self::byte_cap`] on the chain of `spec`: [`BYTE_CAP_87`] for an ML-DSA family epoch of the
    /// `ecdsa+mldsa87` pair.
    pub fn byte_cap_on(self, spec: &ChainSpec) -> usize {
        match (self, pq_id(spec)) {
            (Self::MlDsa, Some(ML_DSA_87)) => BYTE_CAP_87,
            _ => self.byte_cap(),
        }
    }
}

/// `M'` for `payload` in `domain` on the chain of `spec` (shared with the block author's recovery,
/// `xone_evm::fees::hybrid_message`).
/// The PQ id in `M'` is the chain's pair ([`pq_id`]): `0x0002` unless the policy names ML-DSA-87.
pub fn message(domain: Domain, spec: &ChainSpec, payload: &[u8]) -> Vec<u8> {
    xone_evm::fees::hybrid_message(spec, domain, payload)
}

/// Passing PQ verdicts, one process-wide set read and written only by [`HybridScheme::pq_counts`].
/// It widens the per-certificate dedupe: a vote checked on arrival is a lookup when the same
/// signature is checked again inside a certificate or a seal. The key is the signer, the domain,
/// the message, the PQ half and the key-map bytes the verify reads. A failed verify is not stored.
/// Two generations of [`verdict_cache::CAPACITY`] entries, and the two newest epoch gaps, bound it.
/// Epoch tag `None` (a seal, which has no gap) does not move that window.
mod verdict_cache {
    use std::collections::HashMap;
    use std::sync::Mutex;

    use alloy_primitives::{Address, B256};
    use xone_primitives::Domain;

    /// Entries in the current generation. The previous generation holds the same number, so a
    /// certificate that arrives after the generation turns still finds the votes it carries.
    pub(super) const CAPACITY: usize = 2048;

    /// Signer, domain, `keccak256` of the message, of the PQ half, and of the key-map bytes.
    #[derive(Clone, Copy, PartialEq, Eq, Hash)]
    pub(super) struct Key {
        pub who: Address,
        pub domain: Domain,
        pub msg: B256,
        pub pq: B256,
        pub key: B256,
    }

    struct Cache {
        cur: HashMap<Key, Option<u64>>,
        old: HashMap<Key, Option<u64>>,
        /// The key-map hash last seen for a signer. A different hash drops that signer's entries.
        signer_key: HashMap<Address, B256>,
        /// The two newest epoch gaps, newest first. `None` until a gap is seen.
        window: [Option<u64>; 2],
    }

    impl Cache {
        fn new() -> Self {
            Self {
                cur: HashMap::with_capacity(CAPACITY),
                old: HashMap::with_capacity(CAPACITY),
                signer_key: HashMap::new(),
                window: [None, None],
            }
        }

        fn observe_key(&mut self, who: Address, key_hash: B256) {
            match self.signer_key.get(&who).copied() {
                Some(prev) if prev != key_hash => {
                    self.cur.retain(|k, _| k.who != who);
                    self.old.retain(|k, _| k.who != who);
                    self.signer_key.insert(who, key_hash);
                }
                Some(_) => {}
                None => {
                    self.signer_key.insert(who, key_hash);
                }
            }
        }

        /// `epoch` is the certificate gap, or `None` for a seal. A gap older than the newest one
        /// does not move the window: a late check must not drop a newer epoch.
        fn note_epoch(&mut self, epoch: Option<u64>) {
            let Some(epoch) = epoch else {
                return;
            };
            if self.window[0] == Some(epoch) || self.window[1] == Some(epoch) {
                return;
            }
            if self.window[0].is_some_and(|cur| epoch < cur) {
                return;
            }
            self.window = [Some(epoch), self.window[0]];
            self.cur.retain(|_, e| kept(e, self.window));
            self.old.retain(|_, e| kept(e, self.window));
        }

        fn contains(&mut self, key: &Key, cap: usize) -> bool {
            if self.cur.contains_key(key) {
                return true;
            }
            let Some(epoch) = self.old.remove(key) else {
                return false;
            };
            self.insert_cur(*key, epoch, cap);
            true
        }

        fn insert(&mut self, key: Key, epoch: Option<u64>, cap: usize) {
            self.observe_key(key.who, key.key);
            self.note_epoch(epoch);
            if self.cur.contains_key(&key) {
                self.trim_signers(cap);
                return;
            }
            self.old.remove(&key);
            self.insert_cur(key, epoch, cap);
            self.signer_key.insert(key.who, key.key);
            self.trim_signers(cap);
        }

        fn insert_cur(&mut self, key: Key, epoch: Option<u64>, cap: usize) {
            if self.cur.len() >= cap && !self.cur.contains_key(&key) {
                self.old = std::mem::take(&mut self.cur);
            }
            self.cur.insert(key, epoch);
        }

        /// The signer table is rebuilt from the entries still held once it passes two generations.
        fn trim_signers(&mut self, cap: usize) {
            if self.signer_key.len() <= cap.saturating_mul(2) {
                return;
            }
            self.signer_key.clear();
            for k in self.cur.keys().chain(self.old.keys()) {
                self.signer_key.insert(k.who, k.key);
            }
        }

        #[cfg(test)]
        fn len(&self) -> usize {
            self.cur.len() + self.old.len()
        }
    }

    /// An entry with no epoch (a seal) stays. The two gaps in `window` stay. Any older gap goes.
    fn kept(epoch: &Option<u64>, window: [Option<u64>; 2]) -> bool {
        epoch.is_none() || *epoch == window[0] || *epoch == window[1]
    }

    fn with_cache<R>(f: impl FnOnce(&mut Cache) -> R) -> R {
        let mut slot = CACHE.lock().unwrap_or_else(|e| e.into_inner());
        f(slot.get_or_insert_with(Cache::new))
    }

    static CACHE: Mutex<Option<Cache>> = Mutex::new(None);

    /// A passing verdict for `key` is already stored. A changed key for the signer drops that
    /// signer's entries first, so the lookup cannot hit them.
    pub(super) fn get(key: &Key, epoch: Option<u64>) -> bool {
        with_cache(|g| {
            g.observe_key(key.who, key.key);
            g.note_epoch(epoch);
            g.contains(key, CAPACITY)
        })
    }

    /// Stores a passing verdict. A failed verify never calls this.
    pub(super) fn insert(key: Key, epoch: Option<u64>) {
        with_cache(|g| g.insert(key, epoch, CAPACITY));
    }

    /// How many times the PQ verify ran for this message hash. Test builds only, so a counter
    /// test can name its own message and ignore every other test in the process.
    #[cfg(test)]
    static VERIFIES: Mutex<Option<HashMap<B256, usize>>> = Mutex::new(None);

    #[cfg(test)]
    pub(super) fn note_verify(msg: B256) {
        let mut g = VERIFIES.lock().unwrap_or_else(|e| e.into_inner());
        *g.get_or_insert_with(HashMap::new).entry(msg).or_insert(0) += 1;
    }

    #[cfg(test)]
    pub(super) fn verifies_of(msg: &B256) -> usize {
        VERIFIES
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .and_then(|m| m.get(msg).copied())
            .unwrap_or(0)
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        fn key(who: u8, pq: u8, key_byte: u8) -> Key {
            Key {
                who: Address::repeat_byte(who),
                domain: Domain::VoteV2,
                msg: B256::repeat_byte(0x11),
                pq: B256::repeat_byte(pq),
                key: B256::repeat_byte(key_byte),
            }
        }

        #[test]
        fn an_older_epoch_is_dropped_and_a_seal_tag_is_kept() {
            let mut c = Cache::new();
            let cap = 8;
            c.insert(key(1, 1, 1), Some(0), cap);
            c.insert(key(1, 2, 1), None, cap);
            c.insert(key(1, 3, 1), Some(900), cap);
            c.insert(key(1, 4, 1), Some(1_800), cap);
            assert!(c.contains(&key(1, 4, 1), cap));
            assert!(c.contains(&key(1, 3, 1), cap));
            assert!(c.contains(&key(1, 2, 1), cap));
            assert!(!c.contains(&key(1, 1, 1), cap));
        }

        #[test]
        fn a_late_older_gap_does_not_evict_the_newer_window() {
            let mut c = Cache::new();
            c.insert(key(1, 1, 1), Some(900), 8);
            c.insert(key(1, 2, 1), Some(50), 8);
            assert!(c.contains(&key(1, 1, 1), 8));
            assert!(c.contains(&key(1, 2, 1), 8));
        }

        #[test]
        fn a_full_generation_keeps_at_most_two_and_drops_the_oldest() {
            let mut c = Cache::new();
            for i in 0..5u8 {
                c.insert(key(1, i, 1), Some(50), 2);
            }
            assert!(c.len() <= 4);
            assert!(c.contains(&key(1, 4, 1), 2));
            assert!(!c.contains(&key(1, 0, 1), 2));
        }

        #[test]
        fn a_changed_key_drops_that_signers_entries_only() {
            let mut c = Cache::new();
            c.insert(key(1, 1, 1), Some(50), 8);
            c.insert(key(2, 1, 1), Some(50), 8);
            c.observe_key(Address::repeat_byte(1), B256::repeat_byte(9));
            assert!(!c.contains(&key(1, 1, 1), 8));
            assert!(c.contains(&key(2, 1, 1), 8));
        }
    }
}

/// The hybrid [`Scheme`] for one message: `keys` are the registered public keys of the chain's
/// pair ([`pq_id`]) by masternode address.
pub struct HybridScheme<'a> {
    pub keys: &'a BTreeMap<Address, Bytes>,
    /// The PQ id of the pair and the bytes of one hybrid signature under it; `None` on a chain
    /// whose pair has no hybrid id ([`pq_id`]), where every hybrid-sized signature is refused.
    pair: Option<(u16, usize)>,
    domain: Domain,
    /// The certificate gap, when the caller has one ([`Self::with_epoch`]). A seal leaves this
    /// unset. It bounds the verdict cache; it is not part of the verdict.
    epoch: Option<u64>,
    /// Block number of a seal ([`Self::with_block`]), used for the Stage 4 decision when no gap
    /// is set.
    block: Option<u64>,
    /// Chain spec, for the v0.5 migration stage of this message.
    spec: &'a ChainSpec,
    msg: Vec<u8>,
    /// `M'` with PQ id 4, the bytes a backup-family signature signs.
    backup_msg: Vec<u8>,
}

impl<'a> HybridScheme<'a> {
    /// `None` unless the chain spec sets `pq_devnet`.
    pub fn new(
        spec: &'a ChainSpec,
        keys: &'a BTreeMap<Address, Bytes>,
        domain: Domain,
        payload: &[u8],
    ) -> Option<Self> {
        (spec.pq_devnet() || matches!(spec.pq_v05_stage2_block, xone_chainspec::ForkBlock::At(_)))
            .then(|| Self {
                spec,
                block: None,
                keys,
                pair: pq_id(spec).zip(hybrid_sig(spec)),
                domain,
                epoch: None,
                msg: message(domain, spec, payload),
                backup_msg: xone_evm::fees::hybrid_message_for(spec, domain, BACKUP_ALG, payload),
            })
    }

    /// The epoch gap of the certificate this scheme checks. Votes, quorum certificates and timeout
    /// certificates of one gap share it, so a later gap can drop the one before the previous.
    pub(crate) fn with_epoch(mut self, epoch: u64) -> Self {
        self.epoch = Some(epoch);
        self
    }

    /// The block of a seal ([`Self::with_block`]), used for the Stage 4 decision.
    pub(crate) fn with_block(mut self, block: u64) -> Self {
        self.block = Some(block);
        self
    }

    /// Whether this message is verified under v0.5 Stage 4 (pure PQ): the PQ signature alone
    /// names and authenticates the signer, and ECDSA is not required. Decided by the epoch of
    /// the gap when one is set, otherwise by the seal's block.
    fn pure_pq(&self) -> bool {
        match (self.epoch, self.block) {
            (Some(gap), _) => self.spec.is_pq_v05_pure_pq_gap(gap),
            (None, Some(block)) => {
                self.spec.pq_migration_stage(block)
                    == xone_chainspec::PqMigrationStage::Stage4PurePq
            }
            (None, None) => false,
        }
    }

    /// Stage 4: the masternode whose registered PQ key verifies `pq` over `M'`. The signer is the
    /// unique registered address whose key passes; none, or more than one, is a refusal.
    fn pure_pq_signer(&self, pq: &[u8]) -> Result<Address, Error> {
        let Some((id, hybrid_len)) = self.pair else {
            return Err(Error::SignatureUnrecoverable);
        };
        let pq_len = hybrid_len - CLASSICAL_SIG;
        if pq.len() != pq_len && pq.len() != hybrid_len {
            return Err(Error::SignatureUnrecoverable);
        }
        let pq = if pq.len() == hybrid_len {
            &pq[CLASSICAL_SIG..]
        } else {
            pq
        };
        let mut found = None;
        for (&who, key) in self.keys {
            if key.is_empty() {
                continue;
            }
            if self.pq_counts(who, pq, &self.msg, key, || {
                pq_devnet_verify(id, key, &self.msg, pq)
            }) {
                if found.is_some() {
                    return Err(Error::PqSignature(who));
                }
                found = Some(who);
            }
        }
        found.ok_or(Error::SignatureUnrecoverable)
    }

    /// Whether `pq` (the part after the ECDSA half) of `who` passes `verify`. `msg` and `key_mat`
    /// are the bytes `verify` reads. A pass already stored for this signer, domain, message, PQ
    /// half and key is a lookup; `verify` runs at most once for that tuple, and a failure is not
    /// stored.
    fn pq_counts(
        &self,
        who: Address,
        pq: &[u8],
        msg: &[u8],
        key_mat: &[u8],
        verify: impl FnOnce() -> bool,
    ) -> bool {
        let key = verdict_cache::Key {
            who,
            domain: self.domain,
            msg: keccak256(msg),
            pq: keccak256(pq),
            key: keccak256(key_mat),
        };
        if verdict_cache::get(&key, self.epoch) {
            return true;
        }
        #[cfg(test)]
        verdict_cache::note_verify(key.msg);
        let ok = verify();
        if ok {
            verdict_cache::insert(key, self.epoch);
        }
        ok
    }
}

impl Scheme for HybridScheme<'_> {
    /// `digest` is today's digest, used only by a masternode with no registered key.
    fn recover(&self, digest: &B256, sig: &[u8]) -> Result<Address, Error> {
        // Stage 4 pure-PQ signatures are allowed for BFT votes/timeouts/sync-info, whose bytes
        // are not hashed into a block hash. For proposer seals (`Domain::SealV2`), `Header::hash()`
        // covers `validator`, so accepting PQ-only or an unverified ECDSA half lets any relayer
        // derive distinct block hashes for the same signed seal payload. Seals
        // therefore accept only the single canonical hybrid encoding with a low-S ECDSA half that
        // recovers to the same registered PQ signer.
        if self.pure_pq() && self.domain != Domain::SealV2 && sig.len() != BACKUP_SIG {
            return self.pure_pq_signer(sig);
        }
        if sig.len() == CLASSICAL_SIG {
            if self.pure_pq() {
                return Err(Error::SignatureUnrecoverable);
            }
            let who = Secp.recover(digest, sig)?;
            return match self.keys.contains_key(&who) {
                true => Err(Error::PqSignature(who)),
                false => Ok(who),
            };
        }
        if sig.len() == BACKUP_SIG {
            let (ec, rest) = sig.split_at(CLASSICAL_SIG);
            let (pk, pq) = rest.split_at(32);
            let who = Secp.recover(&keccak256(&self.backup_msg), ec)?;
            return match self.keys.get(&who) {
                Some(e)
                    if self.pq_counts(who, rest, &self.backup_msg, e, || {
                        backup_counts(e, pk, &self.backup_msg, pq)
                    }) =>
                {
                    Ok(who)
                }
                _ => Err(Error::PqSignature(who)),
            };
        }
        // a hybrid signature of the other ML-DSA size, or any on a chain whose pair has no hybrid
        // id, is refused here, before any verification
        let Some((id, _)) = self.pair.filter(|&(_, len)| len == sig.len()) else {
            return Err(Error::SignatureUnrecoverable);
        };
        let (ec, pq) = sig.split_at(CLASSICAL_SIG);
        let who = Secp.recover(&keccak256(&self.msg), ec)?;
        match self.keys.get(&who) {
            Some(key)
                if self.pq_counts(who, pq, &self.msg, key, || {
                    pq_devnet_verify(id, key, &self.msg, pq)
                }) =>
            {
                Ok(who)
            }
            _ => Err(Error::PqSignature(who)),
        }
    }
}

/// Whether `pq` by the revealed key `pk` counts for the key-map value `entry`: a backup entry whose
/// commitment `pk` opens, and a valid SLH-DSA-SHA2-128s signature over `msg`.
fn backup_counts(entry: &[u8], pk: &[u8], msg: &[u8], pq: &[u8]) -> bool {
    let Some((id, c)) = entry.split_first_chunk::<2>() else {
        return false;
    };
    entry.len() == BACKUP_ENTRY
        && u16::from_be_bytes(*id) == BACKUP_ALG
        && pq_registry::reveals(B256::from_slice(c), BACKUP_ALG, pk)
        && pq_devnet_verify(BACKUP_ALG, pk, msg, pq)
}

/// Whether gap `gap` must be verified with its loaded key set. A gap at or after
/// `pqConsensusBlock` must, when the gap block itself is above the V2 switch: import reads
/// the keys only for such a block. A gap at or below the switch has no V2 gap block, so
/// that epoch stays classical. The legacy `pqDevnet` switch puts `pqConsensusBlock` at 0,
/// and the first V2 epoch's gap is still below the switch.
pub fn keys_required(spec: &ChainSpec, gap: u64) -> bool {
    let Some(switch) = spec.xdpos.v2.as_ref().map(|v| v.switch_block) else {
        return false;
    };
    gap > switch && spec.is_pq_consensus_gap(gap)
}

/// The refusal when [`keys_required`] holds and the epoch's key set is not loaded.
pub fn missing_keys(gap: u64) -> Error {
    Error::Missing {
        what: "PQ keys of the epoch",
        number: gap,
    }
}

/// The [`HybridScheme`] key map of `role` in `epoch`: each of `validators` with a key,
/// read from the role-key registry in `state`, the post-state of the gap block that fixes the
/// epoch's pool, so every node reads the same set. A revoked role maps to an empty key, so none of
/// its signatures counts. `None`, with no read, unless the chain spec sets `pq_devnet`. `epoch` is
/// [`pq_registry::epoch_index`] of the epoch-switch block, not the v2 round epoch.
///
/// In a backup-family epoch ([`ChainSpec::is_pq_backup_epoch`]) the vote and timeout maps hold
/// every validator: `BACKUP_ALG || C` ([`BACKUP_ENTRY`]) for one with a backup commitment, an empty
/// value (nothing counts) for one without.
pub fn registry_keys<S: StateRead + ?Sized>(
    spec: &ChainSpec,
    state: &S,
    validators: &[Address],
    role: Role,
    epoch: u64,
) -> Option<BTreeMap<Address, Bytes>> {
    if !spec.pq_devnet() && !matches!(spec.pq_v05_stage2_block, xone_chainspec::ForkBlock::At(_)) {
        return None;
    }
    // a chain that schedules the v0.5 migration reads PQRegistry 0x...009b only (no legacy fallback)
    if super::pq_registry_a1::v05_registry_scheduled(spec) {
        return Some(v05_registry_keys(spec, state, validators, role, epoch));
    }
    let sload = |slot| state.storage(PQ_ROLE_REGISTRY_ADDRESS, slot);
    let backup = matches!(role, Role::Vote | Role::Timeout)
        && Family::of_epoch(spec, epoch) == Family::Backup;
    if backup {
        return Some(
            validators
                .iter()
                .map(|&v| match pq_registry::read_backup(v, epoch, sload) {
                    Some(c) => (
                        v,
                        [&BACKUP_ALG.to_be_bytes()[..], c.as_slice()]
                            .concat()
                            .into(),
                    ),
                    None => (v, Bytes::new()),
                })
                .collect(),
        );
    }
    // from `pqStrictBlock` an unregistered masternode maps to an empty key, as a revoked one does:
    // its classical-only signature no longer counts (no classical fallback)
    let strict = spec.is_pq_strict_switch(epoch.saturating_mul(spec.xdpos.epoch));
    Some(
        validators
            .iter()
            .filter_map(|&v| match pq_registry::read(v, role, epoch, sload) {
                KeyState::Unregistered if strict => Some((v, Bytes::new())),
                KeyState::Unregistered => None,
                KeyState::Active(k) => Some((v, k.public_key)),
                KeyState::Revoked => Some((v, Bytes::new())),
            })
            .collect(),
    )
}

/// [`registry_keys`] on a chain that schedules `pqV05Stage1Block`: each validator's candidate
/// key from slot 3 of `PQRegistry` at `0x...009b`, the same key for the seal, vote and timeout
/// roles ([`super::pq_registry_a1::candidate_role_state`]). The legacy registry at `0x...5051` is
/// not read, so a key registered only there does not count. A backup-family epoch has no backup
/// commitment on `0x...009b`: every validator maps to an empty value and nothing counts.
fn v05_registry_keys<S: StateRead + ?Sized>(
    spec: &ChainSpec,
    state: &S,
    validators: &[Address],
    role: Role,
    epoch: u64,
) -> BTreeMap<Address, Bytes> {
    use super::pq_registry_a1::{candidate_role_state, PQ_REGISTRY_A1_ADDRESS};
    let backup = matches!(role, Role::Vote | Role::Timeout)
        && Family::of_epoch(spec, epoch) == Family::Backup;
    if backup {
        return validators.iter().map(|&v| (v, Bytes::new())).collect();
    }
    let strict = spec.is_pq_strict_switch(epoch.saturating_mul(spec.xdpos.epoch));
    let scheme = pq_id(spec);
    validators
        .iter()
        .filter_map(|&v| {
            let st = candidate_role_state(v, role, epoch, scheme, |slot| {
                state.storage(PQ_REGISTRY_A1_ADDRESS, slot)
            });
            match st {
                KeyState::Unregistered if strict => Some((v, Bytes::new())),
                KeyState::Unregistered => None,
                KeyState::Active(k) => Some((v, k.public_key)),
                KeyState::Revoked => Some((v, Bytes::new())),
            }
        })
        .collect()
}

/// V-B7, before any verification: the byte cap of `family` on the chain of `spec`.
fn byte_cap(spec: &ChainSpec, family: Family, signatures: &[Bytes]) -> Result<(), Error> {
    let cap = family.byte_cap_on(spec);
    let bytes = signatures.iter().map(|s| s.len()).sum();
    if bytes > cap {
        return Err(Error::SignatureBytes { bytes, cap });
    }
    Ok(())
}

/// [`cert::verify_qc`] with hybrid votes (`VoteV2`).
pub fn verify_qc(
    spec: &ChainSpec,
    family: Family,
    keys: &BTreeMap<Address, Bytes>,
    qc: &QuorumCert,
    masternodes: &[Address],
    threshold: f64,
) -> Result<(), Error> {
    let r = verify_qc_unrecorded(spec, family, keys, qc, masternodes, threshold);
    #[cfg(any(feature = "pq-devnet", feature = "pq-profiles-lab"))]
    super::pq_metrics::record_qc(&r, &qc.signatures);
    r
}

fn verify_qc_unrecorded(
    spec: &ChainSpec,
    family: Family,
    keys: &BTreeMap<Address, Bytes>,
    qc: &QuorumCert,
    masternodes: &[Address],
    threshold: f64,
) -> Result<(), Error> {
    byte_cap(spec, family, &qc.signatures)?;
    let payload = cert::vote_payload(&qc.proposed_block_info, qc.gap_number);
    let scheme = HybridScheme::new(spec, keys, Domain::VoteV2, &payload)
        .map(|s| s.with_epoch(qc.gap_number))
        .ok_or(Error::PqDevnetOff)?;
    if masternodes.is_empty() {
        return Err(Error::NoMasternodes);
    }
    cert::verify_qc_batched(&scheme, qc, masternodes, threshold)
}

/// [`cert::verify_tc`] with hybrid timeouts (`TimeoutV2`).
pub fn verify_tc(
    spec: &ChainSpec,
    family: Family,
    keys: &BTreeMap<Address, Bytes>,
    tc: &TimeoutCert,
    ctx: &TcContext<'_>,
) -> Result<(), Error> {
    let r = verify_tc_unrecorded(spec, family, keys, tc, ctx);
    #[cfg(any(feature = "pq-devnet", feature = "pq-profiles-lab"))]
    super::pq_metrics::record_tc(&r, &tc.signatures, cert::is_blank_tc(tc));
    r
}

fn verify_tc_unrecorded(
    spec: &ChainSpec,
    family: Family,
    keys: &BTreeMap<Address, Bytes>,
    tc: &TimeoutCert,
    ctx: &TcContext<'_>,
) -> Result<(), Error> {
    byte_cap(spec, family, &tc.signatures)?;
    let payload = cert::timeout_payload(tc.round, tc.gap_number);
    let scheme = HybridScheme::new(spec, keys, Domain::TimeoutV2, &payload)
        .map(|s| s.with_epoch(tc.gap_number))
        .ok_or(Error::PqDevnetOff)?;
    cert::verify_tc_with(&scheme, tc, ctx)
}

/// The proposer of a block whose seal hash is `seal_hash`, from a hybrid seal (`SealV2`).
pub fn seal_signer(
    spec: &ChainSpec,
    keys: &BTreeMap<Address, Bytes>,
    seal_hash: &B256,
    sig: &[u8],
) -> Result<Address, Error> {
    seal_signer_at(spec, keys, seal_hash, sig, None)
}

/// [`seal_signer`] for the seal of block `block`, so v0.5 Stage 4 is decided by that block.
pub fn seal_signer_at(
    spec: &ChainSpec,
    keys: &BTreeMap<Address, Bytes>,
    seal_hash: &B256,
    sig: &[u8],
    block: Option<u64>,
) -> Result<Address, Error> {
    let scheme = HybridScheme::new(spec, keys, Domain::SealV2, seal_hash.as_slice())
        .ok_or(Error::PqDevnetOff)?;
    match block {
        Some(b) => scheme.with_block(b),
        None => scheme,
    }
    .recover(seal_hash, sig)
}

/// A producer's ML-DSA-65 (or, for the `ecdsa+mldsa87` pair, ML-DSA-87) key of one registry role,
/// from an `xone-pq-2` or `xone-pq-1` keystore file
/// (`xone_signer::pq_keystore`), or held by the remote signer behind the safety unit
/// ([`Self::remote`]). It signs only inside the safety unit, after the intent is on
/// disk ([`crate::unit::SafetyUnit::set_pq_keys`]); its `Debug` prints nothing of the key. The seed
/// and the expanded key are wiped from memory when it is dropped (ml-dsa feature `zeroize`).
pub struct PqKey(Held);

/// Where the key of a role is.
enum Held {
    /// In this process.
    Local(ml_dsa::SigningKey<ml_dsa::MlDsa65>),
    /// In this process, ML-DSA-87 (`ecdsa+mldsa87` pair).
    Local87(ml_dsa::SigningKey<ml_dsa::MlDsa87>),
    /// In the remote signer; only the encoded public key is here.
    Remote(Bytes),
}

impl std::fmt::Debug for PqKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            Held::Local(_) => "PqKey(ML-DSA-65)",
            Held::Local87(_) => "PqKey(ML-DSA-87)",
            Held::Remote(_) => "PqKey(ML-DSA-65, remote)",
        })
    }
}

/// The pairwise check of `decrypt_checked`: the public key the stored seed derives.
struct Pair;

impl xone_signer::pq_keystore::PairCheck for Pair {
    fn public_key(&self, id: u16, secret: &[u8]) -> Option<Vec<u8>> {
        if secret.len() != 32 {
            return None;
        }
        // Filled in place: no unwiped copy of the seed is left on the stack.
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(secret);
        PqKey::from_seed_for(id, &seed).map(|k| k.public_key().to_vec())
    }
}

/// Rewrites an `xone-pq-1` (GP5 geth) or `xone-pq-2` keystore file as `xone-pq-2` under the same
/// password, after the pair check (`xone pq convert`). Errors never name the key.
pub fn convert_key_file(
    json: &[u8],
    password: &xone_signer::Password,
    kdf: xone_signer::keystore_dir::Kdf,
) -> Result<String, String> {
    xone_signer::pq_keystore::convert(json, password, &Pair, kdf).map_err(|e| e.to_string())
}

/// A new ML-DSA-65 `xone-pq-2` keystore file of the FIPS 204 seed `xi` under `password`
/// (`xone pq keygen`), and the key's encoded public key. Errors never name the key.
pub fn new_key_file(
    xi: &[u8; 32],
    password: &xone_signer::Password,
    kdf: xone_signer::keystore_dir::Kdf,
) -> Result<(String, Bytes), String> {
    new_key_file_for(ML_DSA_65, xi, password, kdf)
}

/// [`new_key_file`] for the PQ id `id`: [`ML_DSA_65`] or [`ML_DSA_87`]; any other id is refused.
pub fn new_key_file_for(
    id: u16,
    xi: &[u8; 32],
    password: &xone_signer::Password,
    kdf: xone_signer::keystore_dir::Kdf,
) -> Result<(String, Bytes), String> {
    let public_key = PqKey::from_seed_for(id, xi)
        .ok_or_else(|| format!("PQ id {id:#06x} is not a hybrid consensus scheme"))?
        .public_key();
    let json = xone_signer::pq_keystore::encrypt(id, xi, &public_key, password, kdf)
        .map_err(|e| e.to_string())?;
    Ok((json, public_key))
}

impl PqKey {
    /// The key of the FIPS 204 seed `xi`. `xi` is borrowed as the seed array, not copied.
    pub fn from_seed(xi: &[u8; 32]) -> Self {
        Self(Held::Local(ml_dsa::SigningKey::from_seed(xi.into())))
    }

    /// The key of PQ id `id` ([`ML_DSA_65`] or [`ML_DSA_87`]) from the FIPS 204 seed `xi`; `None`
    /// for any other id.
    pub fn from_seed_for(id: u16, xi: &[u8; 32]) -> Option<Self> {
        match id {
            ML_DSA_65 => Some(Self::from_seed(xi)),
            ML_DSA_87 => Some(Self(Held::Local87(ml_dsa::SigningKey::from_seed(
                xi.into(),
            )))),
            _ => None,
        }
    }

    /// The PQ id of the key: [`ML_DSA_87`] for an ML-DSA-87 key, else [`ML_DSA_65`] (a remote key
    /// is always ML-DSA-65).
    pub fn id(&self) -> u16 {
        match self.0 {
            Held::Local87(_) => ML_DSA_87,
            Held::Local(_) | Held::Remote(_) => ML_DSA_65,
        }
    }

    /// The role key that the remote signer behind the safety unit holds, by its encoded public key
    /// (`xone_signer::remote::RemoteSigner::pq_public_keys`). The unit asks that signer for each
    /// signature ([`crate::unit::Backend::sign_pq`]) and checks the answer against this key.
    pub fn remote(public_key: Bytes) -> Result<Self, String> {
        if public_key.len() != xone_signer::remote::ML_DSA_65_PK {
            return Err(format!(
                "an ML-DSA-65 public key is {} bytes, not {}",
                public_key.len(),
                xone_signer::remote::ML_DSA_65_PK
            ));
        }
        Ok(Self(Held::Remote(public_key)))
    }

    /// Whether the remote signer holds this key.
    pub(crate) fn is_remote(&self) -> bool {
        matches!(self.0, Held::Remote(_))
    }

    /// Whether `sig` is a signature of this key's scheme over `m` by this key.
    pub fn verifies(&self, m: &[u8], sig: &[u8]) -> bool {
        pq_devnet_verify(self.id(), &self.public_key(), m, sig)
    }

    /// Opens an ML-DSA-65 or ML-DSA-87 `xone-pq-2` or `xone-pq-1` keystore file. On unix the file must not be readable or
    /// writable by group or others (0600 or tighter). Errors name the file, never the key.
    pub fn open(path: &std::path::Path, password: &xone_signer::Password) -> Result<Self, String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{}: mode {:o}, a PQ key file must be 0600",
                    path.display(),
                    mode & 0o777
                ));
            }
        }
        let json = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let s = xone_signer::pq_keystore::decrypt_checked(&json, password, &Pair)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if s.secret.len() != 32 {
            return Err(format!(
                "{}: not an ML-DSA-65 or ML-DSA-87 key",
                path.display()
            ));
        }
        // Filled in place: no unwiped copy of the seed is left on the stack.
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&s.secret);
        Self::from_seed_for(s.algorithm, &seed)
            .ok_or_else(|| format!("{}: not an ML-DSA-65 or ML-DSA-87 key", path.display()))
    }

    /// The encoded public key (1,952 B; ML-DSA-87 2,592 B), as the registry holds it.
    pub fn public_key(&self) -> Bytes {
        match &self.0 {
            Held::Local(k) => k.expanded_key().verifying_key().encode().to_vec().into(),
            Held::Local87(k) => k.expanded_key().verifying_key().encode().to_vec().into(),
            Held::Remote(pk) => pk.clone(),
        }
    }

    /// ML-DSA-65 over `m`, empty context, deterministic: a retry of a persisted intent signs the
    /// same bytes, as the ECDSA half does.
    pub fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        match &self.0 {
            Held::Local(k) => k
                .expanded_key()
                .sign_deterministic(m, &[])
                .map(|s| s.encode().to_vec())
                .map_err(|_| "ML-DSA-65 signing failed".into()),
            Held::Local87(k) => k
                .expanded_key()
                .sign_deterministic(m, &[])
                .map(|s| s.encode().to_vec())
                .map_err(|_| "ML-DSA-87 signing failed".into()),
            Held::Remote(_) => Err("the remote signer holds this ML-DSA-65 key".into()),
        }
    }
}

/// The PQ keys of a producer, one per registry role, and the chain they sign for.
#[derive(Debug)]
pub struct PqKeys {
    pub(crate) spec: ChainSpec,
    pub(crate) vote: PqKey,
    pub(crate) timeout: PqKey,
    pub(crate) seal: PqKey,
    /// Whether the next signatures are hybrid ([`crate::unit::SafetyUnit::set_pq_active`]).
    pub(crate) active: bool,
}

impl PqKeys {
    /// `None` unless the chain spec sets `pq_devnet` (so never on a named network), and unless
    /// every key is of the chain's pair ([`pq_id`]): an ML-DSA-65 key on an `ecdsa+mldsa87` chain,
    /// or the reverse, would sign nothing that counts. `None` too on a chain whose pair has no
    /// hybrid id ([`pq_id`]).
    pub fn new(spec: &ChainSpec, vote: PqKey, timeout: PqKey, seal: PqKey) -> Option<Self> {
        let id = pq_id(spec);
        let same = [&vote, &timeout, &seal].iter().all(|k| Some(k.id()) == id);
        (spec.pq_devnet() && same).then(|| Self {
            spec: spec.clone(),
            vote,
            timeout,
            seal,
            active: true,
        })
    }

    /// The domain and `M'` of a vote, timeout or proposal whose today's digest is `digest` and
    /// whose payload is `payload` (`keccak256(payload)` for a vote or timeout, the seal hash
    /// itself for a proposal). `None` for a V1 seal, which stays classical. A payload that is not
    /// the digest's is refused, so the hybrid signature binds the persisted intent.
    pub(crate) fn prepare(
        &self,
        kind: Kind,
        digest: &B256,
        payload: &[u8],
    ) -> Option<Result<(Domain, Vec<u8>), ()>> {
        let (domain, bound) = match kind {
            Kind::Vote => (Domain::VoteV2, keccak256(payload) == *digest),
            Kind::Timeout => (Domain::TimeoutV2, keccak256(payload) == *digest),
            Kind::Propose => (Domain::SealV2, payload == digest.as_slice()),
            Kind::SealV1 => return None,
        };
        Some(match bound {
            true => Ok((domain, message(domain, &self.spec, payload))),
            false => Err(()),
        })
    }

    /// The keys of a producer whose three role keys its remote signer holds; `keys` is that
    /// signer's list. Refused unless the chain spec sets `pq_devnet` and the list has a key for each
    /// of `VoteV2`, `TimeoutV2` and `SealV2`.
    pub fn remote(spec: &ChainSpec, keys: &[(Domain, Bytes)]) -> Result<Self, String> {
        let key = |d: Domain| {
            let (_, pk) = keys.iter().find(|(k, _)| *k == d).ok_or_else(|| {
                format!("the remote signer holds no ML-DSA-65 key for {}", d.tag())
            })?;
            PqKey::remote(pk.clone()).map_err(|e| format!("{}: {e}", d.tag()))
        };
        Self::new(
            spec,
            key(Domain::VoteV2)?,
            key(Domain::TimeoutV2)?,
            key(Domain::SealV2)?,
        )
        .ok_or_else(|| {
            "the chain spec does not set pqDevnet, or its policy pair is not ML-DSA-65 (the remote signer holds ML-DSA-65 keys only)".into()
        })
    }

    /// The key of the role that signs `kind`.
    pub(crate) fn key(&self, kind: Kind) -> &PqKey {
        match kind {
            Kind::Vote => &self.vote,
            Kind::Timeout => &self.timeout,
            Kind::Propose | Kind::SealV1 => &self.seal,
        }
    }
}

/// The three local role keys of the reference remote signer (`xone pq signer`), served to a node
/// that holds none of them (`xone_signer::custody::Custody::with_pq`).
pub struct RoleKeys {
    vote: PqKey,
    timeout: PqKey,
    seal: PqKey,
}

impl RoleKeys {
    /// Refused for a key that is itself remote: the reference signer holds the keys it serves.
    pub fn new(vote: PqKey, timeout: PqKey, seal: PqKey) -> Result<Self, String> {
        if [&vote, &timeout, &seal].iter().any(|k| k.is_remote()) {
            return Err("the reference signer serves only keys it holds".into());
        }
        Ok(Self {
            vote,
            timeout,
            seal,
        })
    }

    fn key(&self, domain: Domain) -> Option<&PqKey> {
        match domain {
            Domain::VoteV2 => Some(&self.vote),
            Domain::TimeoutV2 => Some(&self.timeout),
            Domain::SealV2 => Some(&self.seal),
            _ => None,
        }
    }
}

impl xone_signer::custody::PqKeyBackend for RoleKeys {
    fn public_key(&self, domain: Domain) -> Option<Bytes> {
        self.key(domain).map(PqKey::public_key)
    }
    fn sign(
        &self,
        domain: Domain,
        message: &[u8],
    ) -> Result<Vec<u8>, xone_primitives::CryptoError> {
        self.key(domain)
            .ok_or(xone_primitives::CryptoError::Sign)?
            .sign(message)
            .map_err(|_| xone_primitives::CryptoError::Sign)
    }
}

/// A producer's SLH-DSA-SHA2-128s backup key ([`BACKUP_ALG`]), from an `xone-pq-2` keystore file
/// beside its role keys (`<prefix>-backup.json`). From the epoch of `pqBackupSwitchBlock` it signs
/// the producer's votes and timeouts in the backup family ([`BACKUP_SIG`]), inside the safety unit
/// after the intent is on disk ([`crate::unit::SafetyUnit::set_pq_backup_key`]). Its `Debug` prints
/// nothing of the key; fips205 wipes the key when it is dropped.
pub struct BackupKey(fips205::slh_dsa_sha2_128s::PrivateKey);

impl std::fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupKey(SLH-DSA-SHA2-128s)")
    }
}

/// The pairwise check of a backup keystore: the public key that FIPS 205 key generation derives
/// from the stored `SK.seed || SK.prf || PK.seed` (the root is computed again, not read back).
struct BackupPair;

impl xone_signer::pq_keystore::PairCheck for BackupPair {
    fn public_key(&self, id: u16, secret: &[u8]) -> Option<Vec<u8>> {
        let seeds = <&[u8; 48]>::try_from(secret.get(..48).filter(|_| secret.len() == 64)?).ok()?;
        (id == BACKUP_ALG).then(|| BackupKey::from_secret(seeds).public_key().to_vec())
    }
}

impl BackupKey {
    /// The key of `SK.seed || SK.prf || PK.seed` (16 bytes each, FIPS 205 Algorithm 18): fresh
    /// seeds, or the first 48 bytes of a stored secret key, whose `PK.root` is computed again.
    pub fn from_secret(seeds: &[u8; 48]) -> Self {
        use fips205::traits::KeyGen as _;
        let mut s = Zeroizing::new([[0u8; 16]; 3]);
        for (i, part) in s.iter_mut().enumerate() {
            part.copy_from_slice(&seeds[16 * i..16 * (i + 1)]);
        }
        let (_, sk) = fips205::slh_dsa_sha2_128s::KG::keygen_from_seed(&s[0], &s[1], &s[2]);
        Self(sk)
    }

    /// Opens an SLH-DSA-SHA2-128s `xone-pq-2` keystore file (0600 on unix). Errors name the file,
    /// never the key.
    pub fn open(path: &std::path::Path, password: &xone_signer::Password) -> Result<Self, String> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(path)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .permissions()
                .mode();
            if mode & 0o077 != 0 {
                return Err(format!(
                    "{}: mode {:o}, a PQ key file must be 0600",
                    path.display(),
                    mode & 0o777
                ));
            }
        }
        let json = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
        let s = xone_signer::pq_keystore::decrypt_checked(&json, password, &BackupPair)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if s.algorithm != BACKUP_ALG || s.secret.len() != 64 {
            return Err(format!("{}: not an SLH-DSA-SHA2-128s key", path.display()));
        }
        let seeds = <&[u8; 48]>::try_from(&s.secret[..48])
            .map_err(|_| format!("{}: not an SLH-DSA-SHA2-128s key", path.display()))?;
        Ok(Self::from_secret(seeds))
    }

    /// The 64-byte secret key, as an `xone-pq-2` keystore stores it (`xone network init --pq-backup`).
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 64]> {
        use fips205::traits::SerDes as _;
        Zeroizing::new(self.0.clone().into_bytes())
    }

    /// The 32-byte public key `PK.seed || PK.root`, whose commitment the registry holds
    /// ([`pq_registry::backup_commitment`]).
    pub fn public_key(&self) -> Bytes {
        use fips205::traits::{SerDes as _, Signer as _};
        self.0.get_public_key().into_bytes().to_vec().into()
    }

    /// SLH-DSA-SHA2-128s over `m`, empty context, deterministic (`opt_rand = PK.seed`): a retry of
    /// a persisted intent signs the same bytes, as the ECDSA half does.
    pub fn sign(&self, m: &[u8]) -> Result<Vec<u8>, String> {
        use fips205::traits::Signer as _;
        self.0
            .try_sign(m, &[], false)
            .map(|s| s.to_vec())
            .map_err(|_| "SLH-DSA-SHA2-128s signing failed".into())
    }
}

#[cfg(test)]
mod tests {
    use fips204::ml_dsa_65;
    use fips204::traits::{KeyGen as _, SerDes as _, Signer as _};
    use k256::ecdsa::SigningKey;
    use xone_chainspec::Network;
    use xone_primitives::BlockInfo;

    use super::*;

    struct Node {
        ec: SigningKey,
        pq: ml_dsa_65::PrivateKey,
        pk: Bytes,
        who: Address,
    }

    fn node(i: u8) -> Node {
        let ec = SigningKey::from_slice(&[i + 1; 32]).unwrap();
        let (pk, pq) = ml_dsa_65::KG::keygen_from_seed(&[i + 1; 32]);
        let p = ec.verifying_key().to_encoded_point(false);
        let who = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
        Node {
            ec,
            pq,
            pk: pk.into_bytes().to_vec().into(),
            who,
        }
    }

    fn ecdsa(n: &Node, digest: &B256) -> Vec<u8> {
        let (s, id) = n.ec.sign_prehash_recoverable(digest.as_slice()).unwrap();
        let mut b = s.to_bytes().to_vec();
        b.push(id.to_byte());
        b
    }

    /// A hybrid signature over `M'`, with ML-DSA randomness `rnd`.
    fn hybrid(n: &Node, m: &[u8], rnd: u8) -> Bytes {
        let pq = n.pq.try_sign_with_seed(&[rnd; 32], m, &[]).unwrap();
        [ecdsa(n, &keccak256(m)), pq.to_vec()].concat().into()
    }

    fn devnet() -> ChainSpec {
        let mut s = Network::Devnet.spec();
        s.set_pq_devnet(true);
        s
    }

    struct Set {
        nodes: Vec<Node>,
        keys: BTreeMap<Address, Bytes>,
        list: Vec<Address>,
    }

    /// Four masternodes, all with a registered key.
    fn set() -> Set {
        let nodes: Vec<Node> = (0..4).map(node).collect();
        let keys = nodes.iter().map(|n| (n.who, n.pk.clone())).collect();
        let list = nodes.iter().map(|n| n.who).collect();
        Set { nodes, keys, list }
    }

    fn info() -> BlockInfo {
        BlockInfo {
            hash: B256::repeat_byte(7),
            round: 9,
            number: 100,
        }
    }

    fn qc(spec: &ChainSpec, s: &Set, signers: &[usize]) -> QuorumCert {
        let m = message(Domain::VoteV2, spec, &cert::vote_payload(&info(), 50));
        QuorumCert {
            proposed_block_info: info(),
            signatures: signers
                .iter()
                .map(|&i| hybrid(&s.nodes[i], &m, 9))
                .collect(),
            gap_number: 50,
        }
    }

    fn tc(spec: &ChainSpec, s: &Set, signers: &[usize]) -> TimeoutCert {
        let m = message(Domain::TimeoutV2, spec, &cert::timeout_payload(9, 50));
        TimeoutCert {
            round: 9,
            signatures: signers
                .iter()
                .map(|&i| hybrid(&s.nodes[i], &m, 9))
                .collect(),
            gap_number: 50,
        }
    }

    fn ctx(list: &[Address]) -> TcContext<'_> {
        TcContext {
            snapshot_candidates: 4,
            masternodes: list,
            threshold: 0.667,
        }
    }

    #[test]
    fn a_hybrid_qc_and_tc_at_the_threshold_pass_and_a_signer_counts_once() {
        let (spec, s) = (devnet(), set());
        assert_eq!(
            verify_qc(
                &spec,
                Family::MlDsa,
                &s.keys,
                &qc(&spec, &s, &[0, 1, 2]),
                &s.list,
                0.667
            ),
            Ok(())
        );
        assert_eq!(
            verify_tc(
                &spec,
                Family::MlDsa,
                &s.keys,
                &tc(&spec, &s, &[1, 2, 3]),
                &ctx(&s.list)
            ),
            Ok(())
        );
        // a second valid signature of node 0 (other ML-DSA randomness, other bytes) counts once
        let mut q = qc(&spec, &s, &[0, 1]);
        let m = message(Domain::VoteV2, &spec, &cert::vote_payload(&info(), 50));
        q.signatures.push(hybrid(&s.nodes[0], &m, 3));
        assert_ne!(q.signatures[0], q.signatures[2]);
        assert!(matches!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Err(Error::BelowThreshold { unique: 2, .. })
        ));
    }

    /// V-B2: an ECDSA-only vote over today's digest from a masternode with a registered key; a
    /// masternode with no registered key still votes as today.
    #[test]
    fn v_b2_ecdsa_only_vote_of_a_keyed_masternode_is_refused() {
        let (spec, mut s) = (devnet(), set());
        let mut q = qc(&spec, &s, &[0, 1]);
        let legacy = ecdsa(&s.nodes[2], &cert::qc_digest(&q));
        q.signatures.push(legacy.into());
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Err(Error::PqSignature(s.nodes[2].who))
        );
        s.keys.remove(&s.nodes[2].who);
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Ok(())
        );
        // and a hybrid signature from a masternode without a registered key is refused
        let q = qc(&spec, &s, &[0, 1, 2]);
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Err(Error::PqSignature(s.nodes[2].who))
        );
    }

    /// V-B3: q-1 valid votes and one with a valid ECDSA part and a wrong PQ part.
    #[test]
    fn v_b3_a_wrong_pq_part_is_not_counted() {
        let (spec, s) = (devnet(), set());
        let mut q = qc(&spec, &s, &[0, 1, 2]);
        let mut bad = q.signatures[2].to_vec();
        bad[CLASSICAL_SIG + 10] ^= 1;
        q.signatures[2] = bad.into();
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Err(Error::PqSignature(s.nodes[2].who))
        );
    }

    /// V-B5: a TC of chain A on chain B (other chain id, or same id and other genesis hash).
    #[test]
    fn v_b5_a_timeout_of_another_chain_is_refused() {
        let (spec, s) = (devnet(), set());
        let t = tc(&spec, &s, &[0, 1, 2]);
        let mut other_id = devnet();
        other_id.chain_id += 1;
        let mut other_genesis = devnet();
        other_genesis.genesis_hash = B256::repeat_byte(1);
        for b in [other_id, other_genesis] {
            assert!(matches!(
                verify_tc(&b, Family::MlDsa, &s.keys, &t, &ctx(&s.list)),
                Err(Error::PqSignature(_) | Error::SignerNotMasternode(_))
            ));
        }
    }

    /// V-B6: a vote signature replayed as a timeout and as a seal.
    #[test]
    fn v_b6_a_vote_is_neither_a_timeout_nor_a_seal() {
        let (spec, s) = (devnet(), set());
        // the timeout payload equal to the vote payload: only the tag tells them apart
        let payload = cert::vote_payload(&info(), 50);
        let vote = hybrid(&s.nodes[0], &message(Domain::VoteV2, &spec, &payload), 9);
        for domain in [Domain::TimeoutV2, Domain::SealV2] {
            let scheme = HybridScheme::new(&spec, &s.keys, domain, &payload).unwrap();
            assert!(scheme.recover(&B256::ZERO, &vote).is_err(), "{domain:?}");
        }
        let scheme = HybridScheme::new(&spec, &s.keys, Domain::VoteV2, &payload).unwrap();
        assert_eq!(scheme.recover(&B256::ZERO, &vote), Ok(s.nodes[0].who));
    }

    /// V-B7: over the byte cap is refused before any signature is looked at (these would not recover).
    #[test]
    fn v_b7_byte_cap_comes_before_verification() {
        let (spec, s) = (devnet(), set());
        let junk = |n: usize| vec![Bytes::from(vec![0u8; HYBRID_SIG]); n];
        let big = QuorumCert {
            proposed_block_info: info(),
            signatures: junk(109),
            gap_number: 50,
        };
        let refused = Err(Error::SignatureBytes {
            bytes: 109 * HYBRID_SIG,
            cap: BYTE_CAP,
        });
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &big, &s.list, 0.667),
            refused
        );
        let t = TimeoutCert {
            round: 9,
            signatures: junk(109),
            gap_number: 50,
        };
        assert_eq!(
            verify_tc(&spec, Family::MlDsa, &s.keys, &t, &ctx(&s.list)),
            refused
        );
        let at_cap = QuorumCert {
            signatures: junk(108),
            ..big
        };
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &at_cap, &s.list, 0.667),
            Err(Error::SignatureUnrecoverable)
        );
        assert_eq!(
            Some(HYBRID_SIG),
            xone_primitives::hybrid_signature_len(ML_DSA_65)
        );
    }

    /// The devnet with the `ecdsa+mldsa87` policy pair. Only the pair is read by the
    /// consensus code; the row's other fields are those of the issue.
    fn devnet87() -> ChainSpec {
        use xone_chainspec::{
            PolicyAccounts, PolicyActivation, PolicyAggregate, PolicyConsensus, PolicyMode,
            PolicyPair, PqPolicy,
        };
        let mut s = devnet();
        s.pq_policy = Some(PqPolicy {
            version: 1,
            consensus: PolicyConsensus {
                pair: PolicyPair::EcdsaMlDsa87,
                mode: PolicyMode::Hybrid,
                aggregate: PolicyAggregate::None,
            },
            accounts: PolicyAccounts {
                schemes: vec![3],
                mode: PolicyMode::Hybrid,
            },
            min_category: 5,
            activation: PolicyActivation {
                registration: 1800,
                hybrid: 3600,
                pq_only: None,
            },
        });
        s
    }

    /// The nodes with their ML-DSA-87 keys, the key map and the masternode list of [`set87`].
    type Set87 = (Vec<(Node, PqKey)>, BTreeMap<Address, Bytes>, Vec<Address>);

    /// Four masternodes with ML-DSA-87 keys (`PqKey::from_seed_for`), and their hybrid signature
    /// over `m`: ECDSA over keccak256(M') then deterministic ML-DSA-87 (4,627 B).
    fn set87() -> Set87 {
        let nodes: Vec<(Node, PqKey)> = (0..4)
            .map(|i| {
                (
                    node(i),
                    PqKey::from_seed_for(ML_DSA_87, &[i + 40; 32]).unwrap(),
                )
            })
            .collect();
        let keys = nodes.iter().map(|(n, k)| (n.who, k.public_key())).collect();
        let list = nodes.iter().map(|(n, _)| n.who).collect();
        (nodes, keys, list)
    }

    fn hybrid87(n: &(Node, PqKey), m: &[u8]) -> Bytes {
        [ecdsa(&n.0, &keccak256(m)), n.1.sign(m).unwrap()]
            .concat()
            .into()
    }

    /// On an `ecdsa+mldsa87` chain a QC, a TC and a seal of 65 + 4,627-byte hybrid
    /// signatures verify; `M'` carries id 3, so the same keys over the ML-DSA-65 `M'` do not count;
    /// a 4,626 or 4,628-byte PQ half and an ML-DSA-65-sized item are refused before verification;
    /// and the ML-DSA-87 byte cap is 108 items of 4,692 bytes.
    #[test]
    fn the_mldsa87_pair_verifies_its_own_size_only() {
        let (spec, spec65) = (devnet87(), devnet());
        assert_eq!(
            (pq_id(&spec), hybrid_sig(&spec)),
            (Some(ML_DSA_87), Some(4_692))
        );
        assert_eq!(
            (pq_id(&spec65), hybrid_sig(&spec65)),
            (Some(ML_DSA_65), Some(HYBRID_SIG))
        );
        assert_eq!(
            Some(HYBRID_SIG_87),
            xone_primitives::hybrid_signature_len(ML_DSA_87)
        );
        let (nodes, keys, list) = set87();
        assert!(keys.values().all(|k| k.len() == 2_592));
        let vm = message(Domain::VoteV2, &spec, &cert::vote_payload(&info(), 50));
        assert_ne!(
            vm,
            message(Domain::VoteV2, &spec65, &cert::vote_payload(&info(), 50))
        );
        let q = QuorumCert {
            proposed_block_info: info(),
            signatures: nodes[..3].iter().map(|n| hybrid87(n, &vm)).collect(),
            gap_number: 50,
        };
        assert!(q.signatures.iter().all(|s| s.len() == HYBRID_SIG_87));
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &keys, &q, &list, 0.667),
            Ok(())
        );
        let tm = message(Domain::TimeoutV2, &spec, &cert::timeout_payload(9, 50));
        let t = TimeoutCert {
            round: 9,
            signatures: nodes[1..].iter().map(|n| hybrid87(n, &tm)).collect(),
            gap_number: 50,
        };
        assert_eq!(
            verify_tc(&spec, Family::MlDsa, &keys, &t, &ctx(&list)),
            Ok(())
        );
        let h = B256::repeat_byte(0x33);
        let seal = hybrid87(&nodes[2], &message(Domain::SealV2, &spec, h.as_slice()));
        assert_eq!(seal_signer(&spec, &keys, &h, &seal), Ok(nodes[2].0.who));
        // the same keys signing the ML-DSA-65 `M'` (id 2): the ECDSA half recovers another
        // address or the PQ half fails, never a counted vote
        let m65 = xone_evm::fees::hybrid_message_for(
            &spec,
            Domain::VoteV2,
            ML_DSA_65,
            &cert::vote_payload(&info(), 50),
        );
        let wrong = QuorumCert {
            signatures: nodes[..3].iter().map(|n| hybrid87(n, &m65)).collect(),
            ..q.clone()
        };
        assert!(verify_qc(&spec, Family::MlDsa, &keys, &wrong, &list, 0.667).is_err());
        // a PQ half one byte short or long, and an ML-DSA-65-sized item: refused before verification
        let scheme = HybridScheme::new(
            &spec,
            &keys,
            Domain::VoteV2,
            &cert::vote_payload(&info(), 50),
        )
        .unwrap();
        let good = q.signatures[0].to_vec();
        let short = good[..good.len() - 1].to_vec();
        let long = [&good[..], &[0u8]].concat();
        assert_eq!((short.len(), long.len()), (65 + 4_626, 65 + 4_628));
        for bad in [short, long, vec![0u8; HYBRID_SIG]] {
            assert_eq!(
                scheme.recover(&B256::ZERO, &bad),
                Err(Error::SignatureUnrecoverable),
                "{} bytes",
                bad.len()
            );
            assert!(!xone_evm::precompiles::pq_devnet_verify(
                ML_DSA_87,
                &keys[&nodes[0].0.who],
                &vm,
                &bad[CLASSICAL_SIG.min(bad.len())..]
            ));
        }
        assert_eq!(scheme.recover(&B256::ZERO, &good), Ok(nodes[0].0.who));
        // an ML-DSA-65 chain refuses the ML-DSA-87 item by size
        let s65 = HybridScheme::new(
            &spec65,
            &keys,
            Domain::VoteV2,
            &cert::vote_payload(&info(), 50),
        )
        .unwrap();
        assert_eq!(
            s65.recover(&B256::ZERO, &good),
            Err(Error::SignatureUnrecoverable)
        );
        // V-B7 under the ML-DSA-87 cap
        assert_eq!(BYTE_CAP_87, 108 * 4_692);
        assert_eq!(Family::MlDsa.byte_cap_on(&spec), BYTE_CAP_87);
        assert_eq!(Family::MlDsa.byte_cap_on(&spec65), BYTE_CAP);
        assert_eq!(Family::Backup.byte_cap_on(&spec), BACKUP_BYTE_CAP);
        let junk = QuorumCert {
            signatures: vec![Bytes::from(vec![0u8; HYBRID_SIG_87]); 109],
            ..q
        };
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &keys, &junk, &list, 0.667),
            Err(Error::SignatureBytes {
                bytes: 109 * HYBRID_SIG_87,
                cap: BYTE_CAP_87
            })
        );
    }

    /// One mapping of the policy pair to the hybrid PQ id, shared with the block author's recovery
    /// (`xone_evm::fees::hybrid_pq_id`): ids 2 and 3 map to themselves, and a pair with no hybrid
    /// id (the `ecdsa+leanxmss` row, which the policy loader refuses) maps to none. On such a chain
    /// no role key is taken, and every hybrid-sized signature, a real ML-DSA-65 one too, is refused
    /// before verification.
    #[test]
    fn a_pair_without_a_hybrid_id_is_refused() {
        let (spec, spec65) = (devnet87(), devnet());
        assert_eq!(pq_id(&spec), xone_evm::fees::hybrid_pq_id(&spec));
        assert_eq!(pq_id(&spec65), xone_evm::fees::hybrid_pq_id(&spec65));
        let mut lean = devnet87();
        lean.pq_policy.as_mut().unwrap().consensus.pair = xone_chainspec::PolicyPair::EcdsaLeanXmss;
        assert_eq!(lean.pq_consensus_id(), 0x0006);
        assert_eq!((pq_id(&lean), hybrid_sig(&lean)), (None, None));
        assert_eq!(xone_evm::fees::hybrid_pq_id(&lean), None);
        let k65 = || PqKey::from_seed(&[9; 32]);
        let k87 = || PqKey::from_seed_for(ML_DSA_87, &[9; 32]).unwrap();
        assert!(PqKeys::new(&lean, k65(), k65(), k65()).is_none());
        assert!(PqKeys::new(&lean, k87(), k87(), k87()).is_none());
        let s = set();
        let payload = cert::vote_payload(&info(), 50);
        let scheme = HybridScheme::new(&lean, &s.keys, Domain::VoteV2, &payload).unwrap();
        for len in [HYBRID_SIG, HYBRID_SIG_87] {
            assert_eq!(
                scheme.recover(&B256::ZERO, &vec![0u8; len]),
                Err(Error::SignatureUnrecoverable),
                "{len} bytes"
            );
        }
        let sig = hybrid(&s.nodes[0], &message(Domain::VoteV2, &lean, &payload), 9);
        assert_eq!(
            scheme.recover(&B256::ZERO, &sig),
            Err(Error::SignatureUnrecoverable)
        );
    }

    /// `PqKeys` takes role keys of the chain's pair only, and an ML-DSA-87 key file round
    /// trips through the keystore with id 3.
    #[test]
    fn role_keys_must_be_of_the_chain_pair() {
        let (spec, spec65) = (devnet87(), devnet());
        let k87 = || PqKey::from_seed_for(ML_DSA_87, &[9; 32]).unwrap();
        let k65 = || PqKey::from_seed(&[9; 32]);
        assert!(PqKeys::new(&spec, k87(), k87(), k87()).is_some());
        assert!(PqKeys::new(&spec, k87(), k65(), k87()).is_none());
        assert!(PqKeys::new(&spec65, k65(), k65(), k65()).is_some());
        assert!(PqKeys::new(&spec65, k87(), k87(), k87()).is_none());
        assert!(PqKey::from_seed_for(0x0004, &[9; 32]).is_none());
        let m = b"m";
        assert!(k87().verifies(m, &k87().sign(m).unwrap()));
        assert_eq!(k87().sign(m).unwrap().len(), 4_627);
        let pw = xone_signer::Password::new(b"pw".to_vec());
        let (json, pk) = new_key_file_for(
            ML_DSA_87,
            &[9; 32],
            &pw,
            xone_signer::keystore_dir::Kdf::Light,
        )
        .unwrap();
        assert_eq!(pk, k87().public_key());
        let s = xone_signer::pq_keystore::decrypt_checked(json.as_bytes(), &pw, &Pair).unwrap();
        assert_eq!(s.algorithm, ML_DSA_87);
        assert!(
            new_key_file_for(0x0004, &[9; 32], &pw, xone_signer::keystore_dir::Kdf::Light).is_err()
        );
    }

    #[test]
    fn the_seal_is_bound_to_chain_header_and_domain() {
        let (spec, s) = (devnet(), set());
        let h = B256::repeat_byte(0x33);
        let seal = hybrid(
            &s.nodes[1],
            &message(Domain::SealV2, &spec, h.as_slice()),
            9,
        );
        assert_eq!(seal_signer(&spec, &s.keys, &h, &seal), Ok(s.nodes[1].who));
        assert!(seal_signer(&spec, &s.keys, &B256::repeat_byte(0x34), &seal).is_err());
        let mut other = devnet();
        other.chain_id += 1;
        assert!(seal_signer(&other, &s.keys, &h, &seal).is_err());
    }

    /// No named network reaches the hybrid scheme, even with valid hybrid signatures.
    #[test]
    fn hybrid_is_unreachable_on_every_named_network() {
        let s = set();
        for n in classical_networks() {
            let spec = n.spec();
            assert!(!spec.pq_devnet());
            let mut on = spec.clone();
            on.set_pq_devnet(true);
            let q = qc(&on, &s, &[0, 1, 2]);
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
                Err(Error::PqDevnetOff),
                "{n:?}"
            );
            let t = tc(&on, &s, &[0, 1, 2]);
            assert_eq!(
                verify_tc(&spec, Family::MlDsa, &s.keys, &t, &ctx(&s.list)),
                Err(Error::PqDevnetOff)
            );
            assert_eq!(
                seal_signer(&spec, &s.keys, &B256::ZERO, &q.signatures[0]),
                Err(Error::PqDevnetOff)
            );
            assert!(HybridScheme::new(
                &spec,
                &s.keys,
                Domain::VoteV2,
                &cert::vote_payload(&info(), 50)
            )
            .is_none());
        }
    }

    // The key map read from the role-key registry.

    use xone_primitives::pq_registry::{writes, RoleKey};
    use xone_state::testkit::MemState;

    /// `(validator, role, record, key, valid_from_epoch, valid_to_epoch)`
    type Rec = (Address, Role, u8, Bytes, u64, u64);

    /// A registry state with record `k` of `(validator, role)` set to `key`, `from..to` epochs.
    fn registry(records: &[Rec]) -> MemState {
        MemState::slots(records.iter().flat_map(|(v, role, k, key, from, to)| {
            let rk = RoleKey {
                alg_id: ML_DSA_65,
                public_key: key.clone(),
                valid_from_epoch: *from,
                valid_to_epoch: *to,
            };
            writes(*v, *role, *k, &rk)
                .into_iter()
                .map(|(slot, val)| ((PQ_ROLE_REGISTRY_ADDRESS, slot), val))
        }))
    }

    const E: u64 = 7;

    /// V-B1: seal, vote and timeout keys registered during epoch E count from E + 1, not before.
    #[test]
    fn v_b1_registration_counts_from_the_next_epoch_boundary() {
        let (spec, s) = (devnet(), set());
        let n = &s.nodes[0];
        let st = registry(&[
            (n.who, Role::Seal, 0, n.pk.clone(), E + 1, 0),
            (n.who, Role::Vote, 0, n.pk.clone(), E + 1, 0),
            (n.who, Role::Timeout, 0, n.pk.clone(), E + 1, 0),
        ]);
        let keys = |role, e| registry_keys(&spec, &st, &s.list, role, e).unwrap();
        let h = B256::repeat_byte(0x33);
        let classical = ecdsa(n, &h);
        let hy = hybrid(n, &message(Domain::SealV2, &spec, h.as_slice()), 9);
        for role in [Role::Seal, Role::Vote, Role::Timeout] {
            assert!(keys(role, E).is_empty(), "{role:?}");
            assert_eq!(keys(role, E + 1), BTreeMap::from([(n.who, n.pk.clone())]));
        }
        // epoch E: node 0 still signs classical; a hybrid seal has no key to check against
        assert_eq!(
            seal_signer(&spec, &keys(Role::Seal, E), &h, &classical),
            Ok(n.who)
        );
        assert!(seal_signer(&spec, &keys(Role::Seal, E), &h, &hy).is_err());
        // epoch E + 1: hybrid only
        assert_eq!(
            seal_signer(&spec, &keys(Role::Seal, E + 1), &h, &hy),
            Ok(n.who)
        );
        assert_eq!(
            seal_signer(&spec, &keys(Role::Seal, E + 1), &h, &classical),
            Err(Error::PqSignature(n.who))
        );
    }

    /// L3: from `pqStrictBlock` a masternode with no registered key counts like a revoked
    /// one, so its classical-only seal is refused; in an earlier epoch it is still accepted, and a
    /// registered node's hybrid seal is unaffected.
    #[test]
    fn strict_epoch_refuses_a_classical_seal_from_an_unregistered_masternode() {
        let mut spec = devnet();
        let s = set();
        let (reg, bare) = (&s.nodes[0], &s.nodes[1]);
        let st = registry(&[(reg.who, Role::Seal, 0, reg.pk.clone(), 0, 0)]);
        spec.pq_strict_block = xone_chainspec::ForkBlock::At((E + 1) * spec.xdpos.epoch);
        let keys = |e| registry_keys(&spec, &st, &s.list, Role::Seal, e).unwrap();
        let h = B256::repeat_byte(0x44);
        let classical = ecdsa(bare, &h);
        let hy = hybrid(reg, &message(Domain::SealV2, &spec, h.as_slice()), 9);
        assert!(!keys(E).contains_key(&bare.who));
        assert_eq!(seal_signer(&spec, &keys(E), &h, &classical), Ok(bare.who));
        assert_eq!(keys(E + 1).get(&bare.who), Some(&Bytes::new()));
        assert_eq!(
            seal_signer(&spec, &keys(E + 1), &h, &classical),
            Err(Error::PqSignature(bare.who))
        );
        assert_eq!(seal_signer(&spec, &keys(E + 1), &h, &hy), Ok(reg.who));
    }

    /// Node 0 with its ECDSA key and the ML-DSA-65 key of `node(10)`.
    fn rotated() -> Node {
        let mut r = node(0);
        let fresh = node(10);
        r.pq = fresh.pq;
        r.pk = fresh.pk;
        r
    }

    /// The registry after node 0 rotated its vote key at the E + 1 boundary.
    fn rotation(old: &Bytes, new: &Bytes, who: Address) -> Vec<Rec> {
        vec![
            (who, Role::Vote, 0, old.clone(), 0, E + 1),
            (who, Role::Vote, 1, new.clone(), E + 1, 0),
        ]
    }

    /// V-B8: across a vote-key rotation at an epoch switch, two nodes reading the same gap state
    /// compute the same key map, and a QC counts the old key in E and the new one from E + 1.
    #[test]
    fn v_b8_rotation_at_the_epoch_switch_gives_every_node_the_same_set() {
        let spec = devnet();
        let s = set();
        let new = rotated();
        let recs = rotation(&s.nodes[0].pk, &new.pk, s.nodes[0].who);
        let a = registry(&recs);
        let mut rev = recs.clone();
        rev.reverse();
        let b = registry(&rev);
        let read = |st: &MemState, e| registry_keys(&spec, st, &s.list, Role::Vote, e).unwrap();
        for e in [E - 1, E, E + 1, E + 2] {
            assert_eq!(read(&a, e), read(&b, e), "epoch {e}");
        }
        assert_eq!(read(&a, E)[&s.nodes[0].who], s.nodes[0].pk);
        assert_eq!(read(&a, E + 1)[&s.nodes[0].who], new.pk);

        // every node's key in the registry, node 0 rotated
        let mut recs = recs;
        for n in &s.nodes[1..] {
            recs.push((n.who, Role::Vote, 0, n.pk.clone(), 0, 0));
        }
        let st = registry(&recs);
        let after = Set {
            nodes: vec![rotated(), node(1), node(2), node(3)],
            keys: BTreeMap::new(),
            list: s.list.clone(),
        };
        let old_qc = qc(&spec, &s, &[0, 1, 2]);
        let new_qc = qc(&spec, &after, &[0, 1, 2]);
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &read(&st, E), &old_qc, &s.list, 0.667),
            Ok(())
        );
        assert!(verify_qc(&spec, Family::MlDsa, &read(&st, E), &new_qc, &s.list, 0.667).is_err());
        assert_eq!(
            verify_qc(
                &spec,
                Family::MlDsa,
                &read(&st, E + 1),
                &new_qc,
                &s.list,
                0.667
            ),
            Ok(())
        );
        assert!(verify_qc(
            &spec,
            Family::MlDsa,
            &read(&st, E + 1),
            &old_qc,
            &s.list,
            0.667
        )
        .is_err());
    }

    /// V-B9 (stale state): the map is a pure function of the gap state and the epoch. A node that
    /// restarts and rebuilds its state from the same slots gets the same map, and after the
    /// rotation the old key never comes back, also once revoked or when record 0 is reused.
    #[test]
    fn v_b9_a_restart_never_restores_the_older_key() {
        let spec = devnet();
        let s = set();
        let (who, old, new) = (s.nodes[0].who, s.nodes[0].pk.clone(), rotated().pk);
        let recs = rotation(&old, &new, who);
        let live = registry(&recs);
        let restarted = MemState::slots(live.slots.clone().into_iter().rev());
        let read = |st: &MemState, e| registry_keys(&spec, st, &s.list, Role::Vote, e).unwrap();
        for e in E + 1..E + 64 {
            assert_eq!(read(&live, e), read(&restarted, e));
            assert_ne!(read(&live, e)[&who], old, "epoch {e}");
        }
        // a second rotation reuses record 0 for a third key; then a revocation
        let third = node(11).pk;
        let mut recs = recs;
        recs[1].5 = E + 3;
        recs[0] = (who, Role::Vote, 0, third.clone(), E + 3, E + 5);
        let st = registry(&recs);
        assert_eq!(read(&st, E + 2)[&who], new);
        assert_eq!(read(&st, E + 3)[&who], third);
        for e in E + 5..E + 64 {
            assert_eq!(read(&st, e)[&who], Bytes::new(), "revoked at {e}");
        }
        // revoked: neither a classical nor an old-key vote counts
        let h = B256::repeat_byte(1);
        let keys = read(&st, E + 5);
        assert!(seal_signer(&spec, &keys, &h, &ecdsa(&s.nodes[0], &h)).is_err());
    }

    /// S13 (key-specific revocation, R-1 and R-3 of validators-qc-tc.md section 3.1.1): node 0's
    /// vote key is revoked from E + 1 and its timeout key stays. In E its vote counts. From E + 1 a
    /// QC that carries its vote, hybrid or classical, is refused as a whole, also when the other
    /// votes reach the threshold. Node 0 stays in the masternode list, the other three still form a
    /// QC, and its timeout still counts.
    #[test]
    fn s13_a_revoked_vote_key_refuses_a_qc_from_its_epoch() {
        let spec = devnet();
        let s = set();
        let n0 = &s.nodes[0];
        let mut recs = vec![
            (n0.who, Role::Vote, 0, n0.pk.clone(), 0, E + 1),
            (n0.who, Role::Timeout, 0, n0.pk.clone(), 0, 0),
        ];
        for n in &s.nodes[1..] {
            recs.push((n.who, Role::Vote, 0, n.pk.clone(), 0, 0));
            recs.push((n.who, Role::Timeout, 0, n.pk.clone(), 0, 0));
        }
        let st = registry(&recs);
        let keys = |role, e| registry_keys(&spec, &st, &s.list, role, e).unwrap();
        let refused = Err(Error::PqSignature(n0.who));
        assert_eq!(
            verify_qc(
                &spec,
                Family::MlDsa,
                &keys(Role::Vote, E),
                &qc(&spec, &s, &[0, 1, 2]),
                &s.list,
                0.667
            ),
            Ok(())
        );
        for e in [E + 1, E + 2, E + 30] {
            let vote = keys(Role::Vote, e);
            assert_eq!(vote[&n0.who], Bytes::new(), "epoch {e}");
            for signers in [&[0, 1, 2][..], &[0, 1, 2, 3]] {
                let q = qc(&spec, &s, signers);
                assert_eq!(
                    verify_qc(&spec, Family::MlDsa, &vote, &q, &s.list, 0.667),
                    refused,
                    "epoch {e}"
                );
            }
            let mut q = qc(&spec, &s, &[1, 2]);
            q.signatures.push(ecdsa(n0, &cert::qc_digest(&q)).into());
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &vote, &q, &s.list, 0.667),
                refused,
                "epoch {e}"
            );
            let q = qc(&spec, &s, &[1, 2, 3]);
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &vote, &q, &s.list, 0.667),
                Ok(())
            );
            let t = tc(&spec, &s, &[0, 1, 2]);
            assert_eq!(
                verify_tc(
                    &spec,
                    Family::MlDsa,
                    &keys(Role::Timeout, e),
                    &t,
                    &ctx(&s.list)
                ),
                Ok(())
            );
        }
    }

    /// The named networks without the PQ rows: every one but QNet (5051), whose spec reads its
    /// `pqBlock` and `pqConsensusBlock` in a `pq-devnet` build.
    fn classical_networks() -> impl Iterator<Item = Network> {
        Network::ALL.into_iter().filter(|n| *n != Network::Qnet)
    }

    struct NoState;

    impl StateRead for NoState {
        fn account(&self, _: Address) -> Option<xone_state::Account> {
            panic!("the registry was read")
        }
        fn storage(&self, _: Address, _: B256) -> alloy_primitives::U256 {
            panic!("the registry was read")
        }
    }

    /// The registry read never runs for a named network.
    #[test]
    fn the_registry_is_never_read_on_a_named_network() {
        let s = set();
        for n in classical_networks() {
            for role in [Role::Seal, Role::Vote, Role::Timeout, Role::SignTx] {
                assert_eq!(
                    registry_keys(&n.spec(), &NoState, &s.list, role, 1),
                    None,
                    "{n:?}"
                );
            }
        }
        assert!(
            registry_keys(&devnet(), &MemState::default(), &s.list, Role::Vote, 1)
                .unwrap()
                .is_empty()
        );
    }

    /// The BFT machine (node wiring): a vote, a timeout and a SyncInfo QC verify with the hybrid
    /// scheme where the chain has the registry keys of their epoch; there today's bytes of a registered
    /// signer are refused, and without the keys a hybrid signature is refused.
    mod machine {
        use std::sync::Arc;

        use xone_primitives::{Durability, SyncInfo, Timeout, Vote};

        use super::*;
        use crate::v2::bft::{Bft, Chain, Config, Effect, EpochFacts, Event, HeaderFacts};
        use crate::v2::safety::SafetyRecord;

        const SWITCH: B256 = B256::repeat_byte(1);
        const B1: B256 = B256::repeat_byte(2);

        struct C {
            spec: ChainSpec,
            s: Set,
            keyed: bool,
            /// A hybrid gap with no loaded set is `Error::Missing`.
            enforce: bool,
            /// When `keyed`, only this role has a loaded set. `None` loads every role.
            only: Option<Role>,
        }

        fn facts(hash: B256, number: u64, round: u64) -> Arc<HeaderFacts> {
            Arc::new(HeaderFacts {
                number,
                hash,
                parent: B256::ZERO,
                round,
                qc: None,
            })
        }

        impl Chain for C {
            fn header(&self, h: &B256) -> Option<Arc<HeaderFacts>> {
                match *h {
                    SWITCH => Some(facts(SWITCH, 100, 0)),
                    B1 => Some(facts(B1, 101, 1)),
                    _ => None,
                }
            }
            fn head(&self) -> Option<Arc<HeaderFacts>> {
                self.header(&SWITCH)
            }
            fn epoch(&self, _: &B256) -> Result<Arc<EpochFacts>, Error> {
                Ok(Arc::new(EpochFacts {
                    masternodes: self.s.list.clone(),
                    gap: 50,
                    switch: SWITCH,
                }))
            }
            fn epoch_of_round(&self, _: u64) -> Result<Arc<EpochFacts>, Error> {
                self.epoch(&SWITCH)
            }
            fn candidates(&self, _: u64) -> Option<Arc<[Address]>> {
                Some(self.s.list.clone().into())
            }
            fn timeout_gap(&self, _: u64) -> Result<u64, Error> {
                Ok(50)
            }
            fn pq_keys(
                &self,
                role: Role,
                gap: u64,
            ) -> Option<(&ChainSpec, &BTreeMap<Address, Bytes>)> {
                if !self.keyed || gap != 50 || self.only.is_some_and(|r| r != role) {
                    return None;
                }
                Some((&self.spec, &self.s.keys))
            }
            fn pq_spec(&self) -> Option<&ChainSpec> {
                self.enforce.then_some(&self.spec)
            }
        }

        fn chain(spec: ChainSpec, keyed: bool, enforce: bool, only: Option<Role>) -> C {
            C {
                spec,
                s: set(),
                keyed,
                enforce,
                only,
            }
        }

        fn blank_tc() -> TimeoutCert {
            TimeoutCert {
                round: 0,
                signatures: vec![],
                gap_number: 0,
            }
        }

        fn classical_qc(c: &C) -> QuorumCert {
            let q = QuorumCert {
                proposed_block_info: b1(),
                signatures: vec![],
                gap_number: 50,
            };
            let digest = cert::qc_digest(&q);
            QuorumCert {
                signatures: (0..3)
                    .map(|i| ecdsa(&c.s.nodes[i], &digest).into())
                    .collect(),
                ..q
            }
        }

        fn hybrid_qc(c: &C) -> QuorumCert {
            let m = message(Domain::VoteV2, &c.spec, &cert::vote_payload(&b1(), 50));
            QuorumCert {
                proposed_block_info: b1(),
                signatures: (0..3).map(|i| hybrid(&c.s.nodes[i], &m, 1)).collect(),
                gap_number: 50,
            }
        }

        fn classical_tc(c: &C) -> TimeoutCert {
            let digest = cert::timeout_digest(1, 50);
            TimeoutCert {
                round: 1,
                signatures: (0..3)
                    .map(|i| ecdsa(&c.s.nodes[i], &digest).into())
                    .collect(),
                gap_number: 50,
            }
        }

        fn missing(gap: u64) -> Error {
            Error::Missing {
                what: "PQ keys of the epoch",
                number: gap,
            }
        }

        fn assert_missing<T>(r: Result<T, Error>, gap: u64) {
            match r {
                Err(e) => assert_eq!(e, missing(gap)),
                Ok(_) => panic!("accepted without the key set"),
            }
        }

        fn machine() -> Bft {
            let row = xone_chainspec::V2Config {
                timeout_period: 10,
                cert_threshold: 0.667,
                max_masternodes: 108,
                ..Default::default()
            };
            let v2 = xone_chainspec::V2 {
                switch_block: 100,
                switch_epoch: 1,
                bal_seal_block: None,
                configs: [(0, row)].into_iter().collect(),
            };
            let cfg = Config {
                v2,
                gap: 50,
                me: None,
            };
            Bft::new(cfg, cert::Secp, SafetyRecord::new(Address::ZERO)).unwrap()
        }

        fn b1() -> BlockInfo {
            BlockInfo {
                hash: B1,
                round: 1,
                number: 101,
            }
        }

        /// (verified, scored) of one event on a fresh machine.
        fn run(c: &C, ev: Event) -> (bool, bool) {
            let mut m = machine();
            let fx = m.step(c, Durability::Durable, ev);
            let scored = fx.iter().any(|e| matches!(e, Effect::ScorePeer { .. }));
            (m.verified(), scored)
        }

        fn vote(c: &C, i: usize, hybrid_sig: bool) -> Event {
            let payload = cert::vote_payload(&b1(), 50);
            let signature = match hybrid_sig {
                true => hybrid(
                    &c.s.nodes[i],
                    &message(Domain::VoteV2, &c.spec, &payload),
                    1,
                ),
                false => ecdsa(&c.s.nodes[i], &keccak256(&payload)).into(),
            };
            Event::Vote(
                Vote {
                    proposed_block_info: b1(),
                    signature,
                    gap_number: 50,
                },
                Some(7),
            )
        }

        fn timeout(c: &C, i: usize, hybrid_sig: bool) -> Event {
            let payload = cert::timeout_payload(1, 50);
            let signature = match hybrid_sig {
                true => hybrid(
                    &c.s.nodes[i],
                    &message(Domain::TimeoutV2, &c.spec, &payload),
                    1,
                ),
                false => ecdsa(&c.s.nodes[i], &keccak256(&payload)).into(),
            };
            Event::Timeout(
                Timeout {
                    round: 1,
                    signature,
                    gap_number: 50,
                },
                Some(7),
            )
        }

        fn sync_info(c: &C) -> Event {
            let m = message(Domain::VoteV2, &c.spec, &cert::vote_payload(&b1(), 50));
            Event::SyncInfo(
                SyncInfo {
                    highest_quorum_cert: QuorumCert {
                        proposed_block_info: b1(),
                        signatures: (0..3).map(|i| hybrid(&c.s.nodes[i], &m, 1)).collect(),
                        gap_number: 50,
                    },
                    highest_timeout_cert: TimeoutCert {
                        round: 0,
                        signatures: vec![],
                        gap_number: 0,
                    },
                },
                Some(7),
            )
        }

        #[test]
        fn votes_timeouts_and_sync_info_verify_with_the_keys_of_their_epoch() {
            let keyed = C {
                spec: devnet(),
                s: set(),
                keyed: true,
                enforce: false,
                only: None,
            };
            assert_eq!(run(&keyed, vote(&keyed, 0, true)), (true, false));
            assert_eq!(run(&keyed, timeout(&keyed, 1, true)), (true, false));
            assert_eq!(run(&keyed, sync_info(&keyed)), (true, false));
            // a registered signer must sign hybrid in a keyed epoch
            assert!(!run(&keyed, vote(&keyed, 0, false)).0);
            assert!(!run(&keyed, timeout(&keyed, 1, false)).0);
            // an epoch without keys is today's check: classical passes, hybrid is refused and scored
            let classical = C {
                keyed: false,
                ..keyed
            };
            assert_eq!(run(&classical, vote(&classical, 0, false)), (true, false));
            assert_eq!(
                run(&classical, timeout(&classical, 1, false)),
                (true, false)
            );
            assert_eq!(run(&classical, vote(&classical, 0, true)), (false, true));
            assert_eq!(run(&classical, sync_info(&classical)), (false, true));
        }

        /// After `pqStrictBlock`, an epoch with no loaded key set refuses a classical vote, QC and TC.
        #[test]
        fn a_strict_epoch_with_no_key_set_refuses_classical_messages() {
            use crate::v2::syncinfo;
            let mut spec = gap_can_be_loaded(devnet());
            spec.pq_strict_block = xone_chainspec::ForkBlock::At(0);
            assert!(spec.is_pq_consensus_gap(50) && spec.is_pq_strict_switch(0));
            assert!(keys_required(&spec, 50));
            assert!(!keys_required(&spec, 0), "gap 0 stays classical");
            let c = chain(spec, false, true, None);
            let (verified, scored) = run(&c, vote(&c, 0, false));
            assert!(!verified && !scored, "classical vote");
            let (verified, scored) = run(&c, timeout(&c, 0, false));
            assert!(!verified && !scored, "classical timeout");
            let m = machine();
            assert_missing(
                m.pick(&c, Role::Vote, 50, || cert::vote_payload(&b1(), 50)),
                50,
            );
            assert_missing(
                m.pick(&c, Role::Timeout, 50, || cert::timeout_payload(1, 50)),
                50,
            );
            assert_missing(syncinfo::verify(&m, &c, &classical_qc(&c), &blank_tc()), 50);
            let keyed = chain(devnet_strict(), true, true, Some(Role::Vote));
            assert_missing(
                syncinfo::verify(
                    &machine(),
                    &keyed,
                    &hybrid_qc(&keyed),
                    &classical_tc(&keyed),
                ),
                50,
            );
        }

        /// The harness signs gap 50. That number is a V2 gap block only when the spec's
        /// switch is below it. The Devnet switch is 2700, which would leave gap 50 classical.
        fn gap_can_be_loaded(mut spec: ChainSpec) -> ChainSpec {
            spec.xdpos.v2.as_mut().expect("devnet has V2").switch_block = 0;
            spec
        }

        fn devnet_strict() -> ChainSpec {
            let mut spec = gap_can_be_loaded(devnet());
            spec.pq_strict_block = xone_chainspec::ForkBlock::At(0);
            spec
        }

        /// S13: a classical QC that carries the revoked signer's vote is Missing when the epoch
        /// has no PqGap. The loaded vote map still refuses that vote.
        #[test]
        fn s13_classical_qc_is_refused_when_the_epoch_has_no_key_set() {
            use crate::v2::syncinfo;
            let spec = gap_can_be_loaded(devnet());
            assert!(keys_required(&spec, 50));
            assert!(spec.is_pq_consensus_gap(50));
            assert!(!spec.is_pq_strict_switch(0));
            let s = set();
            let n0 = &s.nodes[0];
            let mut recs = vec![(n0.who, Role::Vote, 0, n0.pk.clone(), 0, E + 1)];
            for n in &s.nodes[1..] {
                recs.push((n.who, Role::Vote, 0, n.pk.clone(), 0, 0));
            }
            let vote = registry_keys(&spec, &registry(&recs), &s.list, Role::Vote, E + 1).unwrap();
            assert_eq!(vote[&n0.who], Bytes::new());
            let c = chain(spec, false, true, None);
            let q = classical_qc(&c);
            assert_eq!(
                verify_qc(&c.spec, Family::MlDsa, &vote, &q, &s.list, 0.667),
                Err(Error::PqSignature(n0.who))
            );
            assert_missing(syncinfo::verify(&machine(), &c, &q, &blank_tc()), 50);
        }

        /// A backup-family epoch with no PqGap refuses a classical vote.
        #[test]
        fn a_backup_epoch_with_no_key_set_refuses_a_classical_vote() {
            let mut spec = gap_can_be_loaded(devnet());
            spec.pq_backup_switch_block = xone_chainspec::ForkBlock::At(0);
            assert_eq!(Family::of_epoch(&spec, 0), Family::Backup);
            assert!(spec.is_pq_consensus_gap(50));
            assert!(!spec.is_pq_strict_switch(0));
            let c = chain(spec, false, true, None);
            let (verified, scored) = run(&c, vote(&c, 0, false));
            assert!(!verified && !scored);
            assert_missing(
                machine().pick(&c, Role::Vote, 50, || cert::vote_payload(&b1(), 50)),
                50,
            );
        }

        /// Before `pqConsensusBlock` the same classical vote and QC still verify.
        #[test]
        fn before_pq_consensus_block_an_epoch_verifies_classically() {
            use crate::v2::syncinfo;
            let mut spec = devnet();
            spec.pq_consensus_block = xone_chainspec::ForkBlock::At(spec.xdpos.epoch);
            assert!(!spec.is_pq_consensus_gap(50));
            let c = chain(spec, false, true, None);
            assert_eq!(run(&c, vote(&c, 0, false)), (true, false));
            assert_eq!(
                syncinfo::verify(&machine(), &c, &classical_qc(&c), &blank_tc()),
                Ok(())
            );
        }
    }

    /// The signing side: the safety unit of a producer with PQ keys.
    mod signing {
        use xone_primitives::{Ack, AlgorithmId, Loaded, SafetyStore, Signature, StoreError};

        use super::*;
        use crate::unit::{Authorized, Backend, SafetyUnit, Sealer, UnitError};
        use crate::v2::safety::Intent;

        #[derive(Default)]
        struct Mem(Option<Loaded>);

        impl SafetyStore for Mem {
            fn load(&mut self) -> Result<Option<Loaded>, StoreError> {
                Ok(self.0.clone())
            }
            fn persist_intent(&mut self, i: &[u8], r: &[u8]) -> Result<Ack, StoreError> {
                self.0 = Some(Loaded {
                    intent: i.to_vec(),
                    record: r.to_vec(),
                });
                Ok(Ack { seq: 0 })
            }
        }

        struct Key(SigningKey);

        impl Backend for Key {
            fn address(&self) -> Address {
                let p = self.0.verifying_key().to_encoded_point(false);
                Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
            }
            fn sign(&self, a: &Authorized<'_>) -> Result<Signature, UnitError> {
                let (s, id) = self
                    .0
                    .sign_prehash_recoverable(a.digest().as_slice())
                    .unwrap();
                let mut b = s.to_bytes().to_vec();
                b.push(id.to_byte());
                Ok(Signature {
                    algorithm: AlgorithmId::Secp256k1Keccak,
                    bytes: b.into(),
                })
            }
        }

        fn unit(i: u8) -> SafetyUnit<Mem, Key> {
            SafetyUnit::open_or_init(Mem::default(), Key(node(i).ec), 0).unwrap()
        }

        /// The unit of node `i` with its seed as all three role keys.
        fn hybrid_unit(spec: &ChainSpec, i: u8) -> SafetyUnit<Mem, Key> {
            let mut u = unit(i);
            let k = || PqKey::from_seed(&[i + 1; 32]);
            u.set_pq_keys(PqKeys::new(spec, k(), k(), k()).unwrap());
            u
        }

        /// A dropped PQ key wipes its seed and expanded key: this only builds when the
        /// ml-dsa `zeroize` feature is on.
        #[test]
        fn a_pq_key_is_wiped_on_drop() {
            fn wiped_on_drop<T: zeroize::ZeroizeOnDrop>() {}
            wiped_on_drop::<ml_dsa::SigningKey<ml_dsa::MlDsa65>>();
            wiped_on_drop::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>();
        }

        /// The key the unit signs with is the one the registry holds (fips204 derives the same).
        #[test]
        fn a_pq_key_has_the_registered_public_key() {
            assert_eq!(PqKey::from_seed(&[3; 32]).public_key(), node(2).pk);
        }

        /// A 4-signer hybrid QC, TC and seal made by four safety units verify with the verifier.
        #[test]
        fn hybrid_qc_tc_and_seal_signed_by_the_unit_verify() {
            let (spec, s) = (devnet(), set());
            let payload = cert::vote_payload(&info(), 50);
            let vote = Intent::new(Kind::Vote, 9, keccak256(&payload));
            let tpay = cert::timeout_payload(9, 50);
            let timeout = Intent::new(Kind::Timeout, 9, keccak256(&tpay));
            let (mut votes, mut timeouts) = (vec![], vec![]);
            for i in 0..4 {
                let mut u = hybrid_unit(&spec, i);
                let v = u.sign_payload(vote, &payload, None).unwrap().bytes;
                assert_eq!(v.len(), HYBRID_SIG);
                // a retry of the persisted intent signs the same bytes
                assert_eq!(u.sign_payload(vote, &payload, None).unwrap().bytes, v);
                votes.push(v);
                timeouts.push(u.sign_payload(timeout, &tpay, None).unwrap().bytes);
            }
            let q = QuorumCert {
                proposed_block_info: info(),
                signatures: votes,
                gap_number: 50,
            };
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
                Ok(())
            );
            let t = TimeoutCert {
                round: 9,
                signatures: timeouts,
                gap_number: 50,
            };
            assert_eq!(
                verify_tc(&spec, Family::MlDsa, &s.keys, &t, &ctx(&s.list)),
                Ok(())
            );
            let seal = B256::repeat_byte(5);
            let sig = hybrid_unit(&spec, 1)
                .sign_payload(Intent::new(Kind::Propose, 9, seal), seal.as_slice(), None)
                .unwrap();
            assert_eq!(
                seal_signer(&spec, &s.keys, &seal, &sig.bytes),
                Ok(s.list[1])
            );
        }

        /// A payload that is not the bytes of the intent's digest is refused before any write.
        #[test]
        fn a_payload_of_another_intent_is_refused() {
            let mut u = hybrid_unit(&devnet(), 0);
            let vote = Intent::new(Kind::Vote, 9, keccak256(cert::vote_payload(&info(), 50)));
            assert!(matches!(
                u.sign_payload(vote, &cert::vote_payload(&info(), 51), None),
                Err(UnitError::Sign(_))
            ));
            assert_eq!(u.signed_up_to(Kind::Vote), 0);
        }

        /// A unit set inactive signs today's bytes again (an epoch without our registry key).
        #[test]
        fn an_inactive_unit_signs_classical_bytes() {
            let payload = cert::vote_payload(&info(), 50);
            let vote = Intent::new(Kind::Vote, 9, keccak256(&payload));
            let mut u = hybrid_unit(&devnet(), 0);
            u.set_pq_active(false);
            let a = u.sign_payload(vote, &payload, None).unwrap();
            assert_eq!(a, unit(0).sign(vote).unwrap());
        }

        /// Without PQ keys the unit signs exactly what it signs today, and no named network
        /// takes PQ keys.
        #[test]
        fn a_unit_without_pq_keys_signs_classical_bytes() {
            let payload = cert::vote_payload(&info(), 50);
            let vote = Intent::new(Kind::Vote, 9, keccak256(&payload));
            let a = unit(0).sign_payload(vote, &payload, None).unwrap();
            assert_eq!(a, unit(0).sign(vote).unwrap());
            assert_eq!(a.bytes.len(), CLASSICAL_SIG);
            for n in classical_networks() {
                let k = || PqKey::from_seed(&[1; 32]);
                assert!(PqKeys::new(&n.spec(), k(), k(), k()).is_none(), "{n:?}");
            }
        }

        /// A unit with a backup key signs votes in the backup family only while it is set to
        /// it (from the switch epoch), deterministically; its proposal stays ML-DSA-65. Four units'
        /// backup QC is refused in the epoch before the switch and counts from it, where the ML-DSA-65
        /// QC no longer counts; the vote of a validator without a registered backup is not counted.
        #[test]
        fn backup_votes_signed_by_the_unit_count_only_from_the_switch_epoch() {
            use xone_chainspec::ForkBlock;
            use xone_primitives::pq_registry::{backup_commitment, backup_writes};
            let mut spec = devnet();
            spec.pq_backup_switch_block = ForkBlock::At((E + 1) * spec.xdpos.epoch);
            let s = set();
            let backup = |i: u8| BackupKey::from_secret(&[i + 1; 48]);
            let mut recs: Vec<Rec> = vec![];
            for n in &s.nodes {
                for role in [Role::Seal, Role::Vote, Role::Timeout] {
                    recs.push((n.who, role, 0, n.pk.clone(), 0, 0));
                }
            }
            // nodes 0..3 register a backup, node 3 none
            let backups = (0..3u8).flat_map(|i| {
                let c = backup_commitment(BACKUP_ALG, &backup(i).public_key());
                backup_writes(s.nodes[usize::from(i)].who, BACKUP_ALG, c, 0, 0)
                    .into_iter()
                    .map(|(k, v)| ((PQ_ROLE_REGISTRY_ADDRESS, k), v))
            });
            let st = MemState::slots(registry(&recs).slots.into_iter().chain(backups));
            let pre = registry_keys(&spec, &st, &s.list, Role::Vote, E).unwrap();
            let post = registry_keys(&spec, &st, &s.list, Role::Vote, E + 1).unwrap();
            let payload = cert::vote_payload(&info(), 50);
            let vote = Intent::new(Kind::Vote, 9, keccak256(&payload));
            let seal = B256::repeat_byte(5);
            let (mut before, mut after) = (vec![], vec![]);
            for i in 0..4u8 {
                let unit_with_backup = |on: bool| {
                    let mut u = hybrid_unit(&spec, i);
                    u.set_pq_backup_key(backup(i));
                    u.set_pq_backup_active(on);
                    u
                };
                let v = unit_with_backup(false)
                    .sign_payload(vote, &payload, None)
                    .unwrap()
                    .bytes;
                assert_eq!(v.len(), HYBRID_SIG, "no backup item before the switch");
                before.push(v);
                let mut u = unit_with_backup(true);
                let v = u.sign_payload(vote, &payload, None).unwrap().bytes;
                assert_eq!(v.len(), BACKUP_SIG);
                assert_eq!(u.sign_payload(vote, &payload, None).unwrap().bytes, v);
                after.push(v);
                let p = unit_with_backup(true)
                    .sign_payload(Intent::new(Kind::Propose, 9, seal), seal.as_slice(), None)
                    .unwrap();
                assert_eq!(p.bytes.len(), HYBRID_SIG, "seals stay ML-DSA-65");
            }
            let q = |sigs: Vec<Bytes>| QuorumCert {
                proposed_block_info: info(),
                signatures: sigs,
                gap_number: 50,
            };
            assert!(matches!(
                verify_qc(
                    &spec,
                    Family::MlDsa,
                    &pre,
                    &q(after[..3].to_vec()),
                    &s.list,
                    0.667
                ),
                Err(Error::PqSignature(_))
            ));
            assert_eq!(
                verify_qc(
                    &spec,
                    Family::MlDsa,
                    &pre,
                    &q(before[..3].to_vec()),
                    &s.list,
                    0.667
                ),
                Ok(())
            );
            assert_eq!(
                verify_qc(
                    &spec,
                    Family::Backup,
                    &post,
                    &q(after[..3].to_vec()),
                    &s.list,
                    0.667
                ),
                Ok(())
            );
            assert!(verify_qc(
                &spec,
                Family::Backup,
                &post,
                &q(before[..3].to_vec()),
                &s.list,
                0.667
            )
            .is_err());
            let no_backup = vec![after[0].clone(), after[1].clone(), after[3].clone()];
            assert_eq!(
                verify_qc(&spec, Family::Backup, &post, &q(no_backup), &s.list, 0.667),
                Err(Error::PqSignature(s.list[3]))
            );
        }
    }

    /// The kill switch (`docs/pq/proposals/validators-qc-tc.md` section 3.7, drill S19):
    /// the SLH-DSA-SHA2-128s backup counts only from the epoch of `pqBackupSwitchBlock`.
    mod kill_switch {
        use fips205::slh_dsa_sha2_128s as slh;
        use fips205::traits::{KeyGen as _, SerDes as _, Signer as _};
        use xone_chainspec::ForkBlock;
        use xone_primitives::pq_registry::{backup_commitment, backup_writes};

        use super::*;

        /// Node `i`'s backup key pair (fixed seeds, the ACVP keyGen call).
        fn backup_key(i: u8) -> (Vec<u8>, slh::PrivateKey) {
            let (pk, sk) =
                slh::KG::keygen_from_seed(&[i + 1; 16], &[i ^ 0xff; 16], &[i ^ 0x55; 16]);
            (pk.into_bytes().to_vec(), sk)
        }

        /// `r || s || v` of node `n`, the backup key and SLH-DSA over `M'` with PQ id `pq_id`.
        fn backup_sig(n: &Node, key: &(Vec<u8>, slh::PrivateKey), m: &[u8]) -> Bytes {
            let pq = key.1.try_sign(m, &[], false).unwrap();
            [ecdsa(n, &keccak256(m)), key.0.clone(), pq.to_vec()]
                .concat()
                .into()
        }

        fn vote_m(pq_id: u16) -> Vec<u8> {
            let payload = cert::vote_payload(&info(), 50);
            xone_evm::fees::hybrid_message_for(&devnet(), Domain::VoteV2, pq_id, &payload)
        }

        fn timeout_m() -> Vec<u8> {
            let payload = cert::timeout_payload(9, 50);
            xone_evm::fees::hybrid_message_for(&devnet(), Domain::TimeoutV2, BACKUP_ALG, &payload)
        }

        /// The backup signatures of one test.
        struct Fx {
            backups: Vec<Vec<u8>>,
            votes: Vec<Bytes>,
            timeouts: Vec<Bytes>,
            /// Node 0's ECDSA half with node 4's backup key.
            wrong_key: Bytes,
            /// Node 0's backup over `M'` with the ML-DSA-65 id.
            wrong_id: Bytes,
        }

        fn fx() -> Fx {
            let keys: Vec<_> = (0..5).map(backup_key).collect();
            let nodes: Vec<Node> = (0..4).map(node).collect();
            Fx {
                backups: keys.iter().map(|k| k.0.clone()).collect(),
                votes: (0..4)
                    .map(|i| backup_sig(&nodes[i], &keys[i], &vote_m(BACKUP_ALG)))
                    .collect(),
                timeouts: (0..3)
                    .map(|i| backup_sig(&nodes[i], &keys[i], &timeout_m()))
                    .collect(),
                wrong_key: backup_sig(&nodes[0], &keys[4], &vote_m(BACKUP_ALG)),
                wrong_id: backup_sig(&nodes[0], &keys[0], &vote_m(ML_DSA_65)),
            }
        }

        /// The devnet with the switch row at the first block of epoch window E + 1.
        fn switched() -> ChainSpec {
            let mut s = devnet();
            assert!(s.xdpos.epoch > 0);
            s.pq_backup_switch_block = ForkBlock::At((E + 1) * s.xdpos.epoch);
            s
        }

        /// Every node with ML-DSA-65 seal, vote and timeout keys from epoch 0, and a backup
        /// commitment of id `alg` for the nodes in `with_backup`.
        fn state(s: &Set, with_backup: &[usize], alg: u16) -> MemState {
            let mut recs: Vec<Rec> = vec![];
            for n in &s.nodes {
                for role in [Role::Seal, Role::Vote, Role::Timeout] {
                    recs.push((n.who, role, 0, n.pk.clone(), 0, 0));
                }
            }
            let backups = with_backup.iter().flat_map(|&i| {
                let c = backup_commitment(BACKUP_ALG, &backup_key(u8::try_from(i).unwrap()).0);
                backup_writes(s.nodes[i].who, alg, c, 0, 0)
                    .into_iter()
                    .map(|(k, v)| ((PQ_ROLE_REGISTRY_ADDRESS, k), v))
            });
            MemState::slots(registry(&recs).slots.into_iter().chain(backups))
        }

        fn backup_qc(signatures: Vec<Bytes>) -> QuorumCert {
            QuorumCert {
                proposed_block_info: info(),
                signatures,
                gap_number: 50,
            }
        }

        /// S19: ML-DSA-65 counts up to the switch epoch and the backup family from it, for votes and
        /// timeouts, with the same commitments for both roles; seals stay ML-DSA-65; without the row
        /// a stored backup never counts.
        #[test]
        fn s19_the_backup_family_counts_only_from_the_switch_epoch() {
            let (spec, s, f) = (switched(), set(), fx());
            let st = state(&s, &[0, 1, 2, 3], BACKUP_ALG);
            let keys =
                |spec: &ChainSpec, role, e| registry_keys(spec, &st, &s.list, role, e).unwrap();
            assert!(!spec.is_pq_backup_epoch(E * spec.xdpos.epoch));
            assert!(spec.is_pq_backup_epoch((E + 1) * spec.xdpos.epoch));
            assert_eq!(keys(&spec, Role::Vote, E), s.keys);
            for e in E + 1..E + 6 {
                let vote = keys(&spec, Role::Vote, e);
                assert!(vote.values().all(|k| k.len() == BACKUP_ENTRY), "epoch {e}");
                assert_eq!(
                    keys(&spec, Role::Timeout, e),
                    vote,
                    "one backup for both roles"
                );
                assert_eq!(keys(&spec, Role::Seal, e), s.keys, "seals stay ML-DSA-65");
            }
            let (pre, post) = (keys(&spec, Role::Vote, E), keys(&spec, Role::Vote, E + 1));
            let ml = qc(&spec, &s, &[0, 1, 2]);
            let bk = backup_qc(f.votes[..3].to_vec());
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &pre, &ml, &s.list, 0.667),
                Ok(())
            );
            assert_eq!(
                verify_qc(&spec, Family::Backup, &post, &bk, &s.list, 0.667),
                Ok(())
            );
            assert!(matches!(
                verify_qc(&spec, Family::Backup, &post, &ml, &s.list, 0.667),
                Err(Error::PqSignature(_))
            ));
            assert!(matches!(
                verify_qc(&spec, Family::MlDsa, &pre, &bk, &s.list, 0.667),
                Err(Error::PqSignature(_))
            ));
            let post_t = keys(&spec, Role::Timeout, E + 1);
            let bt = TimeoutCert {
                round: 9,
                signatures: f.timeouts.clone(),
                gap_number: 50,
            };
            assert_eq!(
                verify_tc(&spec, Family::Backup, &post_t, &bt, &ctx(&s.list)),
                Ok(())
            );
            assert!(verify_tc(
                &spec,
                Family::Backup,
                &post_t,
                &tc(&spec, &s, &[0, 1, 2]),
                &ctx(&s.list)
            )
            .is_err());
            // no row: the stored backups change nothing
            let plain = devnet();
            assert_eq!(keys(&plain, Role::Vote, E + 1), s.keys);
            assert!(verify_qc(
                &plain,
                Family::Backup,
                &keys(&plain, Role::Vote, E + 1),
                &bk,
                &s.list,
                0.667
            )
            .is_err());
        }

        /// After the switch a validator without a backup has no counted vote: a QC that carries any
        /// signature of it (ML-DSA-65 hybrid or ECDSA only) is refused as a whole.
        #[test]
        fn a_validator_without_a_backup_has_no_counted_vote_after_the_switch() {
            let (spec, s, f) = (switched(), set(), fx());
            let st = state(&s, &[0, 1, 2], BACKUP_ALG);
            let post = registry_keys(&spec, &st, &s.list, Role::Vote, E + 1).unwrap();
            assert_eq!(post[&s.list[3]], Bytes::new());
            assert_eq!(post.len(), 4);
            assert_eq!(
                verify_qc(
                    &spec,
                    Family::Backup,
                    &post,
                    &backup_qc(f.votes[..3].to_vec()),
                    &s.list,
                    0.667
                ),
                Ok(())
            );
            let m = message(Domain::VoteV2, &spec, &cert::vote_payload(&info(), 50));
            let digest = keccak256(cert::vote_payload(&info(), 50));
            for third in [
                hybrid(&s.nodes[3], &m, 9),
                ecdsa(&s.nodes[3], &digest).into(),
                f.votes[3].clone(),
            ] {
                let q = backup_qc(vec![f.votes[0].clone(), f.votes[1].clone(), third]);
                assert_eq!(
                    verify_qc(&spec, Family::Backup, &post, &q, &s.list, 0.667),
                    Err(Error::PqSignature(s.list[3]))
                );
            }
        }

        /// A key that does not open the commitment, a signature over `M'` of another PQ id or of the
        /// timeout domain, a flipped signature byte and a backup record of another id never count.
        #[test]
        fn a_wrong_key_id_or_domain_is_refused() {
            let (spec, s, f) = (switched(), set(), fx());
            let st = state(&s, &[0, 1, 2, 3], BACKUP_ALG);
            let post = registry_keys(&spec, &st, &s.list, Role::Vote, E + 1).unwrap();
            let mut flipped = f.votes[0].to_vec();
            *flipped.last_mut().unwrap() ^= 1;
            let mut other_c = f.votes[0].to_vec();
            other_c[CLASSICAL_SIG..CLASSICAL_SIG + 32].copy_from_slice(&f.backups[1]);
            for bad in [
                f.wrong_key.clone(),
                f.wrong_id.clone(),
                f.timeouts[0].clone(),
                flipped.into(),
                other_c.into(),
            ] {
                let q = backup_qc(vec![bad, f.votes[1].clone(), f.votes[2].clone()]);
                assert!(verify_qc(&spec, Family::Backup, &post, &q, &s.list, 0.667).is_err());
            }
            // a backup record of id 6 (stateful) or of the primary family reads as no backup
            for id in [0x0006, ML_DSA_65] {
                let st = state(&s, &[0, 1, 2, 3], id);
                let keys = registry_keys(&spec, &st, &s.list, Role::Vote, E + 1).unwrap();
                assert!(keys.values().all(|k| k.is_empty()), "id {id}");
                let q = backup_qc(f.votes[..3].to_vec());
                assert!(verify_qc(&spec, Family::Backup, &keys, &q, &s.list, 0.667).is_err());
            }
        }

        /// The byte cap comes before any verification: 108 backup signatures in a backup epoch, and
        /// the ML-DSA-65 cap before it.
        #[test]
        fn the_backup_byte_cap_comes_before_verification() {
            let (spec, s, f) = (switched(), set(), fx());
            let st = state(&s, &[0, 1, 2, 3], BACKUP_ALG);
            let keys = |e| registry_keys(&spec, &st, &s.list, Role::Vote, e).unwrap();
            assert_eq!((BACKUP_SIG, BACKUP_BYTE_CAP), (7_953, 858_924));
            let many = |n: usize| backup_qc(vec![f.votes[0].clone(); n]);
            assert_eq!(
                verify_qc(
                    &spec,
                    Family::Backup,
                    &keys(E + 1),
                    &many(109),
                    &s.list,
                    0.667
                ),
                Err(Error::SignatureBytes {
                    bytes: 109 * BACKUP_SIG,
                    cap: BACKUP_BYTE_CAP
                })
            );
            assert!(matches!(
                verify_qc(
                    &spec,
                    Family::Backup,
                    &keys(E + 1),
                    &many(108),
                    &s.list,
                    0.667
                ),
                Err(Error::BelowThreshold { unique: 1, .. })
            ));
            let n = BYTE_CAP / BACKUP_SIG + 1;
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &keys(E), &many(n), &s.list, 0.667),
                Err(Error::SignatureBytes {
                    bytes: n * BACKUP_SIG,
                    cap: BYTE_CAP
                })
            );
        }

        /// The cap follows the family of the epoch, not the shape of the key map: in a backup epoch in
        /// which no validator has a backup (every value empty) the backup cap still applies.
        #[test]
        fn the_byte_cap_follows_the_family_not_the_key_map() {
            let (spec, s, f) = (switched(), set(), fx());
            assert_eq!(Family::of_epoch(&spec, E), Family::MlDsa);
            assert_eq!(Family::of_epoch(&spec, E + 1), Family::Backup);
            assert_eq!(
                (Family::MlDsa.byte_cap(), Family::Backup.byte_cap()),
                (BYTE_CAP, BACKUP_BYTE_CAP)
            );
            let none = state(&s, &[], BACKUP_ALG);
            let keys = registry_keys(&spec, &none, &s.list, Role::Vote, E + 1).unwrap();
            assert!(keys.values().all(|k| k.is_empty()));
            let q = backup_qc(vec![f.votes[0].clone(); 108]);
            assert!(matches!(
                verify_qc(&spec, Family::Backup, &keys, &q, &s.list, 0.667),
                Err(Error::PqSignature(_))
            ));
            assert_eq!(
                verify_qc(&spec, Family::MlDsa, &keys, &q, &s.list, 0.667),
                Err(Error::SignatureBytes {
                    bytes: 108 * BACKUP_SIG,
                    cap: BYTE_CAP
                })
            );
        }

        /// The row need not sit on a multiple of the epoch in the epoch-switch block: the switch is by
        /// round, and the registry index is the switch block divided by the epoch. With the row at
        /// 4 epochs, a switch block one below it reads index 3 (ML-DSA-65), and the row itself, five
        /// past it and the last block of that epoch read index 4 (backup). Votes of the other family
        /// never count.
        #[test]
        fn the_family_follows_the_registry_index_of_a_switch_block_off_the_epoch() {
            use xone_primitives::pq_registry::epoch_index;
            let (mut spec, s, f) = (devnet(), set(), fx());
            let ep = spec.xdpos.epoch;
            let row = 4 * ep;
            spec.pq_backup_switch_block = ForkBlock::At(row);
            let st = state(&s, &[0, 1, 2, 3], BACKUP_ALG);
            let ml = qc(&spec, &s, &[0, 1, 2]);
            let bk = backup_qc(f.votes[..3].to_vec());
            let cases = [
                (row - ep, false),
                (row - 1, false),
                (row, true),
                (row + 5, true),
                (row + ep - 1, true),
                (row + ep, true),
            ];
            for (switch_block, backup) in cases {
                let index = epoch_index(switch_block, ep);
                let family = Family::of_epoch(&spec, index);
                let keys = registry_keys(&spec, &st, &s.list, Role::Vote, index).unwrap();
                let (right, wrong) = if backup { (&bk, &ml) } else { (&ml, &bk) };
                assert_eq!(
                    family == Family::Backup,
                    backup,
                    "switch block {switch_block}"
                );
                assert_eq!(
                    keys.values().all(|k| k.len() == BACKUP_ENTRY),
                    backup,
                    "switch block {switch_block}"
                );
                assert_eq!(
                    verify_qc(&spec, family, &keys, right, &s.list, 0.667),
                    Ok(()),
                    "switch block {switch_block}"
                );
                assert!(
                    matches!(
                        verify_qc(&spec, family, &keys, wrong, &s.list, 0.667),
                        Err(Error::PqSignature(_))
                    ),
                    "switch block {switch_block}"
                );
            }
        }

        /// A [`Scheme`] that counts the signatures it is asked to recover: each one that gets here runs
        /// one PQ verification.
        struct Counting<'a>(HybridScheme<'a>, std::sync::atomic::AtomicUsize);

        impl Scheme for Counting<'_> {
            fn recover(&self, digest: &B256, sig: &[u8]) -> Result<Address, Error> {
                self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                self.0.recover(digest, sig)
            }
        }

        /// One signature repeated in a certificate costs one PQ verification, not one per copy: the
        /// certificate drops byte-identical copies before it recovers any (a QC and a TC, both
        /// families), and the scheme runs the PQ check at most once for one signer and one PQ half
        /// (the copy of a signer whose ECDSA half differs). A check that fails is never remembered.
        #[test]
        fn a_repeated_signature_is_verified_once() {
            use std::sync::atomic::Ordering::Relaxed;
            let (spec, s, f) = (switched(), set(), fx());
            let st = state(&s, &[0, 1, 2, 3], BACKUP_ALG);
            let keys = |e| registry_keys(&spec, &st, &s.list, Role::Vote, e).unwrap();
            let (pre, post) = (keys(E), keys(E + 1));
            let vote = cert::vote_payload(&info(), 50);
            let counting = |keys, domain, payload: &[u8]| {
                Counting(
                    HybridScheme::new(&spec, keys, domain, payload).unwrap(),
                    Default::default(),
                )
            };
            // a QC, in the batched path: 108 copies, then two signers with 50 copies each
            let c = counting(&post, Domain::VoteV2, &vote);
            let q = backup_qc(vec![f.votes[0].clone(); 108]);
            assert!(matches!(
                cert::verify_qc_batched(&c, &q, &s.list, 0.667),
                Err(Error::BelowThreshold { unique: 1, .. })
            ));
            assert_eq!(c.1.load(Relaxed), 1);
            let c = counting(&post, Domain::VoteV2, &vote);
            let two = [vec![f.votes[0].clone(); 50], vec![f.votes[1].clone(); 50]].concat();
            assert!(cert::verify_qc_batched(&c, &backup_qc(two), &s.list, 0.667).is_err());
            assert_eq!(c.1.load(Relaxed), 2);
            // a TC, in signature order
            let c = counting(&post, Domain::TimeoutV2, &cert::timeout_payload(9, 50));
            let t = TimeoutCert {
                round: 9,
                signatures: vec![f.timeouts[0].clone(); 108],
                gap_number: 50,
            };
            assert!(cert::verify_tc_with(&c, &t, &ctx(&s.list)).is_err());
            assert_eq!(c.1.load(Relaxed), 1);
            // ML-DSA-65, the same
            let c = counting(&pre, Domain::VoteV2, &vote);
            let m = message(Domain::VoteV2, &spec, &vote);
            let ml = backup_qc(vec![hybrid(&s.nodes[0], &m, 1); 108]);
            assert!(cert::verify_qc_batched(&c, &ml, &s.list, 0.667).is_err());
            assert_eq!(c.1.load(Relaxed), 1);
            // the scheme: the same signer and PQ half runs the check once, a failure never sticks
            let scheme = HybridScheme::new(&spec, &post, Domain::VoteV2, &vote).unwrap();
            let (who, half, other) = (s.list[0], [1u8; 8], [2u8; 8]);
            let runs = std::cell::Cell::new(0usize);
            let run = |who, half: &[u8], ok| {
                scheme.pq_counts(who, half, &scheme.msg, b"dedupe-key", || {
                    runs.set(runs.get() + 1);
                    ok
                })
            };
            assert!(run(who, &half, true) && run(who, &half, true));
            assert_eq!(runs.get(), 1);
            assert!(run(who, &other, true) && run(s.list[1], &half, true));
            assert_eq!(runs.get(), 3);
            assert!(!run(who, &[3u8; 8], false) && !run(who, &[3u8; 8], false));
            assert_eq!(runs.get(), 5);
        }
    }

    /// Each vote is checked on a fresh scheme, as `Bft::pick` does, and the quorum certificate is
    /// checked on another, as header import does. The count is the PQ verifies of this message.
    #[test]
    fn a_qc_whose_votes_were_already_verified_runs_no_new_pq_verify() {
        let (spec, s) = (devnet(), set());
        let info = BlockInfo {
            hash: B256::repeat_byte(0x61),
            round: 9,
            number: 100,
        };
        let payload = cert::vote_payload(&info, 77);
        let signed = message(Domain::VoteV2, &spec, &payload);
        let msg = keccak256(&signed);
        let signatures: Vec<_> = (0..3).map(|i| hybrid(&s.nodes[i], &signed, 9)).collect();
        let before = verdict_cache::verifies_of(&msg);
        for (i, sig) in signatures.iter().enumerate() {
            let scheme = HybridScheme::new(&spec, &s.keys, Domain::VoteV2, &payload)
                .unwrap()
                .with_epoch(77);
            assert_eq!(scheme.recover(&B256::ZERO, sig), Ok(s.nodes[i].who));
        }
        let after_votes = verdict_cache::verifies_of(&msg);
        let q = QuorumCert {
            proposed_block_info: info,
            signatures,
            gap_number: 77,
        };
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Ok(())
        );
        let votes = after_votes - before;
        let qc = verdict_cache::verifies_of(&msg) - after_votes;
        assert_eq!(votes, 3, "vote_pq_verifies={votes} qc_pq_verifies={qc}");
        assert_eq!(qc, 0, "vote_pq_verifies={votes} qc_pq_verifies={qc}");
    }

    /// A pass is stored for one signer, domain, message, PQ half and key. Changing any of those
    /// runs the verify again, and a new key drops the signer's earlier entries.
    #[test]
    fn a_changed_message_domain_key_or_signature_never_hits_the_pq_cache() {
        let spec = devnet();
        let keys = BTreeMap::new();
        let who = Address::repeat_byte(0xE1);
        let payload = b"pq-cache-negative-6209";
        let vote = HybridScheme::new(&spec, &keys, Domain::VoteV2, payload).unwrap();
        let runs = std::cell::Cell::new(0usize);
        let check = |scheme: &HybridScheme<'_>, msg: &[u8], pq: &[u8], key: &[u8]| {
            scheme.pq_counts(who, pq, msg, key, || {
                runs.set(runs.get() + 1);
                true
            })
        };
        let (msg, pq, key) = (b"msg-a", b"sig-a", b"key-a");
        assert!(check(&vote, msg, pq, key));
        assert!(check(&vote, msg, pq, key));
        assert_eq!(runs.get(), 1);
        assert!(check(&vote, b"msg-b", pq, key));
        assert!(check(&vote, msg, b"sig-b", key));
        assert!(check(&vote, msg, pq, b"key-b"));
        assert_eq!(runs.get(), 4);
        // the signer's entries under key-a were dropped when key-b was seen
        assert!(check(&vote, msg, pq, key));
        assert_eq!(runs.get(), 5);
        let timeout = HybridScheme::new(&spec, &keys, Domain::TimeoutV2, payload).unwrap();
        assert!(check(&timeout, msg, pq, key));
        assert_eq!(runs.get(), 6);
    }

    /// A verify that returns false is run again the next time. Only the following pass is stored.
    #[test]
    fn a_failed_pq_verify_is_never_cached() {
        let spec = devnet();
        let keys = BTreeMap::new();
        let scheme =
            HybridScheme::new(&spec, &keys, Domain::SealV2, b"pq-cache-failure-6209").unwrap();
        let who = Address::repeat_byte(0xE2);
        let runs = std::cell::Cell::new(0usize);
        let check = |ok| {
            scheme.pq_counts(who, b"bad-sig", b"same-msg", b"same-key", || {
                runs.set(runs.get() + 1);
                ok
            })
        };
        assert!(!check(false) && !check(false));
        assert_eq!(runs.get(), 2);
        assert!(check(true));
        assert_eq!(runs.get(), 3);
        assert!(check(true));
        assert_eq!(runs.get(), 3);
    }

    fn stage4_spec() -> ChainSpec {
        let mut spec = devnet();
        let switch = 50 + spec.xdpos.gap;
        spec.pq_v05_stage1_block = xone_chainspec::ForkBlock::At(1);
        spec.pq_v05_stage2_block = xone_chainspec::ForkBlock::At(1);
        spec.pq_v05_stage3_block = xone_chainspec::ForkBlock::At(1);
        spec.pq_v05_stage4_block = xone_chainspec::ForkBlock::At(switch);
        spec
    }

    #[test]
    fn stage4_accepts_the_pq_signature_alone_and_hybrid_but_not_ecdsa_alone() {
        let s = set();
        let before = devnet();
        let spec = stage4_spec();
        assert!(spec.is_pq_v05_pure_pq_gap(50));
        assert!(!before.is_pq_v05_pure_pq_gap(50));
        let scheme = HybridScheme::new(
            &spec,
            &s.keys,
            Domain::VoteV2,
            &cert::vote_payload(&info(), 50),
        )
        .unwrap()
        .with_epoch(50);
        let m = message(Domain::VoteV2, &spec, &cert::vote_payload(&info(), 50));
        let h = hybrid(&s.nodes[0], &m, 1);
        // hybrid signature still passes
        assert_eq!(scheme.recover(&B256::ZERO, &h), Ok(s.nodes[0].who));
        // the PQ part alone passes and names the same signer
        assert_eq!(
            scheme.recover(&B256::ZERO, &h[CLASSICAL_SIG..]),
            Ok(s.nodes[0].who)
        );
        // ECDSA alone is refused in Stage 4
        let classical = ecdsa(&s.nodes[0], &keccak256(cert::vote_payload(&info(), 50)));
        assert!(scheme.recover(&B256::ZERO, &classical).is_err());
        // a PQ signature that does not verify is refused
        let mut bad = h[CLASSICAL_SIG..].to_vec();
        bad[10] ^= 1;
        assert!(scheme.recover(&B256::ZERO, &bad).is_err());
        // before Stage 4 the PQ part alone is refused and the hybrid form passes
        let old = HybridScheme::new(
            &before,
            &s.keys,
            Domain::VoteV2,
            &cert::vote_payload(&info(), 50),
        )
        .unwrap()
        .with_epoch(50);
        assert!(old.recover(&B256::ZERO, &h[CLASSICAL_SIG..]).is_err());
        assert_eq!(old.recover(&B256::ZERO, &h), Ok(s.nodes[0].who));
    }

    #[test]
    fn stage4_qc_with_pq_only_votes_passes() {
        let s = set();
        let spec = stage4_spec();
        let m = message(Domain::VoteV2, &spec, &cert::vote_payload(&info(), 50));
        let mut q = qc(&spec, &s, &[0, 1, 2]);
        for sig in &mut q.signatures {
            *sig = sig[CLASSICAL_SIG..].to_vec().into();
        }
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Ok(())
        );
        let mut q = qc(&spec, &s, &[0, 1, 2]);
        q.signatures[0] = hybrid(&s.nodes[0], &m, 2);
        assert_eq!(
            verify_qc(&spec, Family::MlDsa, &s.keys, &q, &s.list, 0.667),
            Ok(())
        );
    }

    #[test]
    fn stage4_seal_uses_the_block_number() {
        let s = set();
        let spec = stage4_spec();
        let hash = B256::repeat_byte(3);
        let m = message(Domain::SealV2, &spec, hash.as_slice());
        let h = hybrid(&s.nodes[1], &m, 4);
        let pq = &h[CLASSICAL_SIG..];
        let at4 = spec.pq_v05_stage4_block;
        let xone_chainspec::ForkBlock::At(b4) = at4 else {
            panic!("stage 4 scheduled")
        };
        // Stage 4 seals accept only the canonical hybrid encoding (low-S ECDSA + matching PQ);
        // stripped PQ-only seals and classical-only seals are rejected.
        assert!(seal_signer_at(&spec, &s.keys, &hash, pq, Some(b4)).is_err());
        assert!(seal_signer_at(&spec, &s.keys, &hash, pq, Some(b4 - 1)).is_err());
        let classical = ecdsa(&s.nodes[1], &hash);
        assert!(seal_signer_at(&spec, &s.keys, &hash, &classical, Some(b4)).is_err());
        assert_eq!(
            seal_signer_at(&spec, &s.keys, &hash, &h, Some(b4)),
            Ok(s.nodes[1].who)
        );
    }

    /// A v0.5 chain: PQ devnet rows plus `pqV05Stage1Block`.
    fn v05() -> ChainSpec {
        let mut s = devnet();
        s.pq_v05_stage1_block = xone_chainspec::ForkBlock::At(0);
        s
    }

    /// State with `slots` of `PQRegistry` 0x...009b and, when given, legacy records at 0x...5051.
    fn v05_state(cands: &[(Address, u16, u64, Bytes)], legacy: &[Rec]) -> MemState {
        use super::super::pq_registry_a1::{candidate_genesis_writes, PQ_REGISTRY_A1_ADDRESS};
        let mut all: Vec<((Address, B256), alloy_primitives::U256)> = Vec::new();
        for (a, scheme, from, pk) in cands {
            for (slot, v) in candidate_genesis_writes(*a, *scheme, *from, pk) {
                all.push(((PQ_REGISTRY_A1_ADDRESS, slot), v));
            }
        }
        for (v, role, k, key, from, to) in legacy {
            let rk = RoleKey {
                alg_id: ML_DSA_65,
                public_key: key.clone(),
                valid_from_epoch: *from,
                valid_to_epoch: *to,
            };
            for (slot, val) in writes(*v, *role, *k, &rk) {
                all.push(((PQ_ROLE_REGISTRY_ADDRESS, slot), val));
            }
        }
        MemState::slots(all)
    }

    /// On a chain that schedules `pqV05Stage1Block`, the BFT key reader takes each validator's
    /// candidate key from `PQRegistry` 0x...009b for the seal, vote and timeout roles, and never
    /// falls back to a key that is only in the legacy registry 0x...5051. A chain without the row
    /// keeps reading 0x...5051.
    #[test]
    fn v05_registry_keys_read_009b_and_never_fall_back_to_5051() {
        use super::super::pq_registry_a1::v05_registry_scheduled;
        let s = set();
        let legacy_only = s.nodes[1].pk.clone();
        let st = v05_state(
            &[
                (s.nodes[0].who, ML_DSA_65, 0, s.nodes[0].pk.clone()),
                (s.nodes[2].who, ML_DSA_65, E + 1, s.nodes[2].pk.clone()),
            ],
            &[
                (
                    s.nodes[0].who,
                    Role::Vote,
                    0,
                    Bytes::from(vec![0xee; 1_952]),
                    0,
                    0,
                ),
                (s.nodes[1].who, Role::Vote, 0, legacy_only.clone(), 0, 0),
                (s.nodes[1].who, Role::Seal, 0, legacy_only.clone(), 0, 0),
            ],
        );
        let (spec, plain) = (v05(), devnet());
        assert!(v05_registry_scheduled(&spec));
        assert!(!v05_registry_scheduled(&plain));
        for role in [Role::Seal, Role::Vote, Role::Timeout] {
            let keys = registry_keys(&spec, &st, &s.list, role, E).unwrap();
            assert_eq!(keys.get(&s.nodes[0].who), Some(&s.nodes[0].pk), "{role:?}");
            // registered only on 0x...5051: not found on the v0.5 chain
            assert_eq!(keys.get(&s.nodes[1].who), None, "{role:?}");
            // activates at E + 1
            assert_eq!(keys.get(&s.nodes[2].who), None, "{role:?}");
            let next = registry_keys(&spec, &st, &s.list, role, E + 1).unwrap();
            assert_eq!(next.get(&s.nodes[2].who), Some(&s.nodes[2].pk), "{role:?}");
        }
        assert_eq!(
            registry_keys(&spec, &st, &s.list, Role::SignTx, E).unwrap(),
            BTreeMap::new()
        );
        // the same state on a chain without the v0.5 row: the legacy registry answers
        let old = registry_keys(&plain, &st, &s.list, Role::Vote, E).unwrap();
        assert_eq!(old.get(&s.nodes[1].who), Some(&legacy_only));
        assert_eq!(
            old.get(&s.nodes[0].who),
            Some(&Bytes::from(vec![0xee; 1_952]))
        );
    }

    /// A v0.5 candidate key of another scheme (or a wrong length) maps to an empty key: none of
    /// its signatures counts, and it is not treated as unregistered (no classical fallback).
    #[test]
    fn v05_candidate_key_of_another_scheme_counts_for_nothing() {
        let s = set();
        let st = v05_state(
            &[(s.nodes[0].who, 0x0004, 0, Bytes::from(vec![7u8; 32]))],
            &[],
        );
        let keys = registry_keys(&v05(), &st, &s.list, Role::Vote, E).unwrap();
        assert_eq!(keys.get(&s.nodes[0].who), Some(&Bytes::new()));
    }

    /// In v0.5 Stage 4, a proposer seal must accept only one canonical
    /// encoding (hybrid with a low-S ECDSA half recovering to the same PQ signer). Stripping
    /// the ECDSA half, replacing it with junk, swapping in another signer's ECDSA half, or
    /// flipping the ECDSA half to high-S must all be rejected so one signed seal payload gives
    /// exactly one valid block hash.
    #[test]
    fn hunt_h48_stage4_seal_twins_have_distinct_hashes_and_all_verify() {
        let s = set();
        let spec = stage4_spec();
        let xone_chainspec::ForkBlock::At(b4) = spec.pq_v05_stage4_block else {
            panic!("stage 4 scheduled")
        };
        let leader = s.nodes[1].who;
        let mut h = xone_primitives::Header {
            number: b4 + 1,
            coinbase: leader,
            ..Default::default()
        };
        let sh = spec.v2_sig_hash(&h);
        let m = message(Domain::SealV2, &spec, sh.as_slice());
        let seal = hybrid(&s.nodes[1], &m, 4);
        h.validator = seal.clone();

        // twin 1: the ECDSA half stripped (PQ-only form, 3,309 B)
        let mut strip = h.clone();
        strip.validator = seal[CLASSICAL_SIG..].to_vec().into();

        // twin 2: the ECDSA half replaced by junk
        let mut junk = h.clone();
        let mut j = seal.to_vec();
        for b in &mut j[..CLASSICAL_SIG] {
            *b = 0xAB;
        }
        junk.validator = j.into();

        // twin 3: high-S malleable ECDSA half (r, N-s, v^1)
        let mut high_s = h.clone();
        let mut hs = seal.to_vec();
        let n = alloy_primitives::U256::from_be_slice(&[
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C,
            0xD0, 0x36, 0x41, 0x41,
        ]);
        let s_val = alloy_primitives::U256::from_be_slice(&hs[32..64]);
        let flipped = n - s_val;
        hs[32..64].copy_from_slice(&flipped.to_be_bytes::<32>());
        hs[64] ^= 1;
        high_s.validator = hs.into();

        // twin 4: another validator's valid ECDSA half paired with the leader's PQ half
        let mut wrong_ec = h.clone();
        let other = hybrid(&s.nodes[0], &m, 4);
        let mut we = seal.to_vec();
        we[..CLASSICAL_SIG].copy_from_slice(&other[..CLASSICAL_SIG]);
        wrong_ec.validator = we.into();

        let mut ok_hashes = std::collections::BTreeSet::new();
        for (name, x) in [
            ("hybrid", &h),
            ("stripped", &strip),
            ("junk-ecdsa", &junk),
            ("high-s-ecdsa", &high_s),
            ("wrong-ecdsa", &wrong_ec),
        ] {
            let sig_hash = spec.v2_sig_hash(x);
            let who = seal_signer_at(&spec, &s.keys, &sig_hash, &x.validator, Some(x.number));
            assert_eq!(sig_hash, sh, "the seal hash does not cover validator");
            if who == Ok(leader) {
                ok_hashes.insert(x.hash());
            } else {
                assert_ne!(name, "hybrid", "canonical hybrid seal must verify: {who:?}");
            }
        }
        assert_eq!(
            ok_hashes.len(),
            1,
            "one signed seal payload must give one valid block hash"
        );
    }
}
