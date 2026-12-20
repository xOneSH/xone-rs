//! B0 shared XDPoS fixture contract. One contract, run unchanged against both parallel
//! consensus candidates (leanXMSS and ML-DSA-65). Neither candidate is a default here or
//! anywhere else, and ML-DSA-44 is not a candidate. Lab and test code only: no chainspec row,
//! no node code and no fork date selects anything in this crate.
//!
//! The contract has five parts:
//! 1. the typed consensus intent and its fixed 36-byte reduction, with a 4-byte trailer whose
//!    last byte is the kind code (the verifier rebuilds the bytes and checks the trailer);
//! 2. the leaf rule `leaf = 1 + stride * (round - r_f) + slot`, checked arithmetic only, for the
//!    3-kind rule of white paper section 12.2 and for the 4-kind timeout-parity candidate;
//! 3. hybrid verify: ECDSA (secp256k1) and one post-quantum signature, both required;
//! 4. a durable signer that writes its record before a signature leaves the process, burns a
//!    leaf whose signature was not recorded, and takes its restore floor from the chain;
//! 5. a small model of the timeout cases F1 to F7 (F8 and F9 are reported as blocked).
//!
//! Every case returns a verdict. A case that is not run is `Blocked`, never `Pass`.

#![forbid(unsafe_code)]

use k256::ecdsa::{RecoveryId, Signature as EcdsaSig, SigningKey, VerifyingKey};
use sha3::{Digest, Keccak256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub type Msg36 = [u8; 36];

pub fn keccak(data: &[u8]) -> [u8; 32] {
    Keccak256::digest(data).into()
}

/// Trailer bytes 0..3: profile magic `X`, `D` and the lab profile version. Byte 3: kind code.
pub const TRAILER_MAGIC: [u8; 3] = [0x58, 0x44, 0x01];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Vote,
    Timeout,
    Seal,
    /// Registration proof of possession at leaf 0. Not a consensus kind: not in `ALL`, no slot.
    Pop,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Vote, Kind::Timeout, Kind::Seal];
    pub fn code(self) -> u8 {
        match self {
            Kind::Vote => 1,
            Kind::Timeout => 2,
            Kind::Seal => 3,
            Kind::Pop => 4,
        }
    }
    pub fn from_code(c: u8) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.code() == c)
    }
    /// Domain tag, also the ML-DSA context string.
    pub fn tag(self) -> &'static [u8] {
        match self {
            Kind::Vote => b"xone-pq/v1/vote",
            Kind::Timeout => b"xone-pq/v1/timeout",
            Kind::Seal => b"xone-pq/v1/seal",
            Kind::Pop => b"xone-pq/v1/pop",
        }
    }
}

/// The typed consensus intent both halves and both candidates authenticate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Intent {
    pub kind: Kind,
    pub chain_id: u64,
    pub genesis: [u8; 32],
    pub fork_id: u32,
    pub profile_id: u32,
    pub round: u64,
    pub epoch: u64,
    pub gap: u64,
    pub keyset_version: u32,
    pub keyset_hash: [u8; 32],
    /// Vote: hash of the block info. Seal: hash of the parent and sealed header fields.
    /// Timeout: zero (the timeout signs round and gap only).
    pub payload: [u8; 32],
}

impl Intent {
    /// Fixed big-endian layout. The tag length is a prefix, so no two kinds share a preimage.
    pub fn preimage(&self) -> Vec<u8> {
        let tag = self.kind.tag();
        let mut v = Vec::with_capacity(1 + tag.len() + 1 + 8 + 32 + 4 + 4 + 8 * 3 + 4 + 32 + 32);
        v.push(u8::try_from(tag.len()).expect("tag below 256 bytes"));
        v.extend_from_slice(tag);
        v.push(self.kind.code());
        v.extend_from_slice(&self.chain_id.to_be_bytes());
        v.extend_from_slice(&self.genesis);
        v.extend_from_slice(&self.fork_id.to_be_bytes());
        v.extend_from_slice(&self.profile_id.to_be_bytes());
        v.extend_from_slice(&self.epoch.to_be_bytes());
        v.extend_from_slice(&self.round.to_be_bytes());
        v.extend_from_slice(&self.gap.to_be_bytes());
        v.extend_from_slice(&self.keyset_version.to_be_bytes());
        v.extend_from_slice(&self.keyset_hash);
        v.extend_from_slice(&self.payload);
        v
    }

    pub fn msg36(&self) -> Msg36 {
        let mut m = [0u8; 36];
        m[..32].copy_from_slice(&keccak(&self.preimage()));
        m[32..35].copy_from_slice(&TRAILER_MAGIC);
        m[35] = self.kind.code();
        m
    }
}

/// The trailer check a verifier runs on the rebuilt bytes before any signature check.
pub fn trailer_ok(m: &Msg36, kind: Kind) -> bool {
    m[32..35] == TRAILER_MAGIC && m[35] == kind.code()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeafError {
    BeforeOrigin,
    UnassignedSlot,
    Overflow,
    PastLastLeaf,
    OutsideKeyRange,
}

/// `leaf = 1 + stride * (round - r_f) + slot`. Leaf 0 is the proof of possession.
#[derive(Clone, Copy, Debug)]
pub struct LeafRule {
    pub r_f: u64,
    /// 3: vote 0, timeout 1, seal 2 (section 12.2). 4: vote 0, timeout 1 or 2 by the parity of
    /// the derived epoch index `(gap + Gap) / Epoch`, seal 3 (the open timeout-parity candidate).
    pub stride: u64,
    pub epoch_len: u64,
    /// Blocks between a switch block and its gap block (450 on XDPoS).
    pub gap_len: u64,
}

impl LeafRule {
    pub fn slot(&self, kind: Kind, gap: u64) -> u64 {
        match (self.stride, kind) {
            (_, Kind::Vote) => 0,
            (3, Kind::Timeout) => 1,
            (3, Kind::Seal) => 2,
            (_, Kind::Timeout) => 1 + self.gap_index(gap) % 2,
            (_, Kind::Seal) => 3,
            (_, Kind::Pop) => self.stride,
        }
    }

    /// Gap index derived from the signed gap alone, `(gap + Gap) / Epoch`; there is no extra
    /// signed field. It is not the epoch number: two consecutive epochs can share it when the
    /// second switch block lands in the same 900-block window. The first gap is clamped to 0, so
    /// `gap / Epoch` alone would put gaps 0 and 450 in one class. Computed as a quotient plus a
    /// carry, so no `u64` gap can overflow.
    fn gap_index(&self, gap: u64) -> u64 {
        gap / self.epoch_len + (gap % self.epoch_len + self.gap_len) / self.epoch_len
    }

    pub fn leaf_for_slot(&self, round: u64, slot: u64) -> Result<u32, LeafError> {
        if slot >= self.stride {
            return Err(LeafError::UnassignedSlot);
        }
        let d = round.checked_sub(self.r_f).ok_or(LeafError::BeforeOrigin)?;
        let leaf = d
            .checked_mul(self.stride)
            .and_then(|x| x.checked_add(1))
            .and_then(|x| x.checked_add(slot))
            .ok_or(LeafError::Overflow)?;
        u32::try_from(leaf).map_err(|_| LeafError::PastLastLeaf)
    }

    pub fn leaf(&self, i: &Intent) -> Result<u32, LeafError> {
        self.leaf_for_slot(i.round, self.slot(i.kind, i.gap))
    }
}

/// A post-quantum candidate under test.
pub trait PqScheme {
    const NAME: &'static str;
    /// Stateful schemes carry a leaf index that must equal the leaf rule.
    const STATEFUL: bool;
    /// Leaves this key may sign (stateful only).
    fn key_range(&self) -> (u32, u32);
    fn pk_bytes(&self) -> Vec<u8>;
    /// Called only after the signer checked the leaf range.
    fn pq_sign(&self, leaf: u32, m: &Msg36, kind: Kind) -> Vec<u8>;
    /// Unmodified primitive verify. Returns the carried leaf for stateful schemes.
    fn pq_verify(&self, m: &Msg36, kind: Kind, sig: &[u8]) -> Option<Option<u32>>;
}

pub struct Classical(pub SigningKey);

impl Classical {
    pub fn from_seed(b: u8) -> Self {
        Classical(SigningKey::from_bytes(&[b; 32].into()).expect("valid scalar"))
    }
    pub fn sign(&self, i: &Intent) -> [u8; 65] {
        let (s, rid) = self
            .0
            .sign_prehash_recoverable(&keccak(&i.preimage()))
            .expect("sign");
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&s.to_bytes());
        out[64] = rid.to_byte();
        out
    }
    pub fn verify(vk: &VerifyingKey, i: &Intent, sig: &[u8]) -> bool {
        let Ok(arr) = <[u8; 65]>::try_from(sig) else {
            return false;
        };
        let (Ok(s), Some(rid)) = (
            EcdsaSig::from_slice(&arr[..64]),
            RecoveryId::from_byte(arr[64]),
        ) else {
            return false;
        };
        VerifyingKey::recover_from_prehash(&keccak(&i.preimage()), &s, rid).is_ok_and(|k| &k == vk)
    }
}

/// The account address of a classical key: the last 20 bytes of keccak256 over the uncompressed
/// public key without its `0x04` prefix.
pub fn eth_address(vk: &VerifyingKey) -> [u8; 20] {
    let p = vk.to_encoded_point(false);
    let h = keccak(&p.as_bytes()[1..]);
    let mut a = [0u8; 20];
    a.copy_from_slice(&h[12..]);
    a
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hybrid {
    pub ecdsa: Vec<u8>,
    pub pq: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Reject(&'static str),
}

/// The verifier: rebuild the bytes from the intent (the kind-code trailer included, so a
/// signature over another trailer fails the signature check), both halves, and for a stateful
/// scheme the carried leaf against the rule. Never trusts sender bytes.
pub fn verify_hybrid<S: PqScheme>(
    s: &S,
    vk: &VerifyingKey,
    rule: &LeafRule,
    i: &Intent,
    h: &Hybrid,
) -> Verdict {
    if i.kind == Kind::Pop {
        return Verdict::Reject("pop-not-consensus");
    }
    let m = i.msg36();
    if !Classical::verify(vk, i, &h.ecdsa) {
        return Verdict::Reject("ecdsa");
    }
    let Some(carried) = s.pq_verify(&m, i.kind, &h.pq) else {
        return Verdict::Reject("pq");
    };
    if S::STATEFUL {
        match rule.leaf(i) {
            Ok(want) if carried == Some(want) => {}
            Ok(_) => return Verdict::Reject("leaf-mismatch"),
            Err(_) => return Verdict::Reject("leaf-rule"),
        }
    }
    Verdict::Accept
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Leaf(LeafError),
    LeafUsedForOtherMessage,
    Corrupt,
    /// A record with no signature line was found at open: a crash came between the record and
    /// the signature, so the leaf is burned and nothing is signed at it again.
    Burned,
    /// After a restore: the round is at or below the restore floor plus one.
    BelowRestoreFloor,
    /// A restore needs the highest certified round from the chain; without it the signer halts.
    NoChainFloor,
    /// The log changed under this handle (another instance restored or wrote it).
    Fenced,
    /// The key range recorded in the log header differs from this key's range (stateful scheme).
    KeyRange,
}

/// Where the signer log lives. `append` then `sync`: a record is durable only once `sync` returns.
pub trait LogStore {
    /// The whole log, or `None` when it does not exist yet. Any other error fails closed.
    fn load(&self) -> std::io::Result<Option<Vec<u8>>>;
    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()>;
    fn sync(&mut self) -> std::io::Result<()>;
}

/// The log as a file, held under an exclusive lock for the life of the handle, so a second
/// signer on the same host cannot open it. A new log is durable only once its directory entry is.
pub struct FileStore {
    path: PathBuf,
    file: File,
    created: bool,
}

impl FileStore {
    /// Opens (or creates) the log and takes its lock. A lock held by another handle: `Fenced`.
    /// Any other error: `Corrupt`.
    pub fn open(path: &Path) -> Result<Self, Refusal> {
        let created = !path.exists();
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .map_err(|_| Refusal::Corrupt)?;
        lock_refusal(file.try_lock())?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
            created,
        })
    }
}

impl LogStore for FileStore {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        let mut bytes = Vec::new();
        File::open(&self.path)?.read_to_end(&mut bytes)?;
        Ok((!bytes.is_empty()).then_some(bytes))
    }

    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.file.write_all(bytes)
    }

    fn sync(&mut self) -> std::io::Result<()> {
        self.file.sync_all()?;
        if std::mem::take(&mut self.created) {
            let dir = self.path.parent().filter(|d| !d.as_os_str().is_empty());
            File::open(dir.unwrap_or(Path::new(".")))?.sync_all()?;
        }
        Ok(())
    }
}

/// The open's answer to a lock attempt: a lock another handle holds is `Fenced`; any other lock
/// error (no lock support on the filesystem, for one) is `Corrupt`, so the open never proceeds
/// without the lock.
fn lock_refusal(r: Result<(), std::fs::TryLockError>) -> Result<(), Refusal> {
    match r {
        Ok(()) => Ok(()),
        Err(std::fs::TryLockError::WouldBlock) => Err(Refusal::Fenced),
        Err(std::fs::TryLockError::Error(_)) => Err(Refusal::Corrupt),
    }
}

/// A store whose next append, sync or load fails, for the fail-closed cases.
#[derive(Clone, Debug, Default)]
pub(crate) struct FailStore {
    pub inner: CrashStore,
    pub fail_append: bool,
    pub fail_sync: bool,
    pub fail_load: bool,
}

impl LogStore for FailStore {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        if self.fail_load {
            return Err(std::io::Error::other("load"));
        }
        self.inner.load()
    }

    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        if self.fail_append {
            return Err(std::io::Error::other("append"));
        }
        self.inner.append(bytes)
    }

    fn sync(&mut self) -> std::io::Result<()> {
        if self.fail_sync {
            return Err(std::io::Error::other("sync"));
        }
        self.inner.sync()
    }
}

/// An in-memory log that models a power cut: bytes not yet synced are lost, or only a prefix of
/// them survives (a torn write).
#[derive(Clone, Debug, Default)]
pub(crate) struct CrashStore {
    pub durable: Vec<u8>,
    pub pending: Vec<u8>,
}

impl CrashStore {
    /// The bytes on disk after a power cut that kept `torn` bytes of the unsynced tail.
    pub fn crash(&self, torn: usize) -> CrashStore {
        let mut durable = self.durable.clone();
        durable.extend(self.pending.iter().take(torn));
        CrashStore {
            durable,
            pending: Vec::new(),
        }
    }
}

impl LogStore for CrashStore {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        let all = [self.durable.as_slice(), self.pending.as_slice()].concat();
        Ok((!all.is_empty()).then_some(all))
    }

    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.pending.extend_from_slice(bytes);
        Ok(())
    }

    fn sync(&mut self) -> std::io::Result<()> {
        let tail = std::mem::take(&mut self.pending);
        self.durable.extend(tail);
        Ok(())
    }
}

/// The highest round of a verified vote or timeout certificate on the chain. Only a restore takes
/// it. The restore floor is the largest of it, the highest round recorded in the backup and the
/// backup's own floor lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainFloor(pub u64);

struct Record {
    slot: u32,
    msg: Msg36,
    sig: Option<Vec<u8>>,
    /// Found at open with no signature line: burned.
    burned: bool,
}

/// Durable signer. Log lines: `R <slot> <msg hex>` written and synced before signing, then
/// `S <slot> <sig hex>`, and `F <round>` for a restore floor. Same message at a used slot: the
/// stored signature. A record found at open with no signature line: the leaf is burned. A
/// different message at a used slot: refused. A torn last line: the signer refuses to open (fail
/// closed). After a restore every round at or below the restore floor plus one is refused (the floor
/// is the largest of the chain floor, the backup's highest recorded round and its floor lines), and the
/// floor is in the log, so a restart keeps it. For ML-DSA-65 the slot is the same (round, kind,
/// gap) rule, as double-sign protection.
pub struct DurableSigner<'a, S: PqScheme, L: LogStore = FileStore> {
    pub scheme: &'a S,
    pub classical: &'a Classical,
    pub rule: LeafRule,
    store: L,
    /// The log as this handle wrote or read it; a different log on disk means another writer.
    seen: Vec<u8>,
    recs: Vec<Record>,
    floor: Option<u64>,
    /// The log carries its `K <lo> <hi>` key-range header (stateful scheme only).
    has_range: bool,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

impl<'a, S: PqScheme> DurableSigner<'a, S, FileStore> {
    pub fn open(
        scheme: &'a S,
        classical: &'a Classical,
        rule: LeafRule,
        path: &Path,
    ) -> Result<Self, Refusal> {
        Self::open_store(scheme, classical, rule, FileStore::open(path)?)
    }

    pub fn restore(
        scheme: &'a S,
        classical: &'a Classical,
        rule: LeafRule,
        path: &Path,
        floor: Option<ChainFloor>,
    ) -> Result<Self, Refusal> {
        Self::restore_store(scheme, classical, rule, FileStore::open(path)?, floor)
    }
}

impl<'a, S: PqScheme, L: LogStore> DurableSigner<'a, S, L> {
    pub fn open_store(
        scheme: &'a S,
        classical: &'a Classical,
        rule: LeafRule,
        store: L,
    ) -> Result<Self, Refusal> {
        let seen = store
            .load()
            .map_err(|_| Refusal::Corrupt)?
            .unwrap_or_default();
        let text = std::str::from_utf8(&seen).map_err(|_| Refusal::Corrupt)?;
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(Refusal::Corrupt);
        }
        let mut recs: Vec<Record> = Vec::new();
        let mut floor: Option<u64> = None;
        let mut has_range = false;
        for line in text.lines() {
            let mut p = line.split(' ');
            if let (Some("K"), Some(lo), Some(hi), None) = (p.next(), p.next(), p.next(), p.next())
            {
                // Key-range header: stateful schemes only, once, and equal to this key's range.
                let (lo, hi): (u32, u32) = (
                    lo.parse().map_err(|_| Refusal::Corrupt)?,
                    hi.parse().map_err(|_| Refusal::Corrupt)?,
                );
                if !S::STATEFUL || has_range {
                    return Err(Refusal::Corrupt);
                }
                if (lo, hi) != scheme.key_range() {
                    return Err(Refusal::KeyRange);
                }
                has_range = true;
                continue;
            }
            let mut p = line.split(' ');
            if let (Some("F"), Some(h), None) = (p.next(), p.next(), p.next()) {
                let h: u64 = h.parse().map_err(|_| Refusal::Corrupt)?;
                floor = floor.max(Some(h));
                continue;
            }
            let mut p = line.split(' ');
            let (Some(t), Some(slot), Some(data), None) = (p.next(), p.next(), p.next(), p.next())
            else {
                return Err(Refusal::Corrupt);
            };
            let slot: u32 = slot.parse().map_err(|_| Refusal::Corrupt)?;
            let data = unhex(data).ok_or(Refusal::Corrupt)?;
            match t {
                "R" => {
                    if recs.iter().any(|r| r.slot == slot) {
                        return Err(Refusal::Corrupt);
                    }
                    recs.push(Record {
                        slot,
                        msg: data.try_into().map_err(|_| Refusal::Corrupt)?,
                        sig: None,
                        burned: false,
                    });
                }
                "S" => {
                    let r = recs
                        .iter_mut()
                        .find(|r| r.slot == slot)
                        .ok_or(Refusal::Corrupt)?;
                    // One signature per record, and it must verify for the recorded message
                    // (and, for a stateful scheme, carry the recorded leaf).
                    let kind = match (slot, r.msg[35]) {
                        (0, c) if c == Kind::Pop.code() => Kind::Pop,
                        (0, _) => return Err(Refusal::Corrupt),
                        (_, c) => Kind::from_code(c).ok_or(Refusal::Corrupt)?,
                    };
                    let want = if S::STATEFUL {
                        Some(Some(slot))
                    } else {
                        Some(None)
                    };
                    if r.sig.is_some() || scheme.pq_verify(&r.msg, kind, &data) != want {
                        return Err(Refusal::Corrupt);
                    }
                    r.sig = Some(data);
                }
                _ => return Err(Refusal::Corrupt),
            }
        }
        for r in recs.iter_mut() {
            r.burned = r.sig.is_none();
        }
        Ok(Self {
            scheme,
            classical,
            rule,
            store,
            seen,
            recs,
            floor,
            has_range,
        })
    }

    /// Restore from a backup log already in `store`. The floor is the largest of the chain floor,
    /// the highest round recorded in the backup and the backup's floor lines; with no chain floor
    /// the signer does not start. The floor is written and synced before any signing.
    pub fn restore_store(
        scheme: &'a S,
        classical: &'a Classical,
        rule: LeafRule,
        store: L,
        floor: Option<ChainFloor>,
    ) -> Result<Self, Refusal> {
        let ChainFloor(chain) = floor.ok_or(Refusal::NoChainFloor)?;
        let mut s = Self::open_store(scheme, classical, rule, store)?;
        // The backup's own records count too: a round it signed at is never signed again, even
        // when the chain view lags behind it.
        let recorded = s.recs.iter().map(|r| s.round_of(r.slot)).max();
        let h = s.floor.max(recorded).map_or(chain, |x| x.max(chain));
        s.ensure_range()?;
        s.append(&format!("F {h}\n"))?;
        s.floor = Some(h);
        Ok(s)
    }

    /// The round of a recorded slot, by the inverse of the leaf rule (`r_f` for the leaf-0 slot).
    /// Known limit: it uses this signer's rule, so a backup written under another stride (3 vs 4)
    /// would map its slots to the wrong rounds. Writing the round into the record line would
    /// remove that; it is not done here.
    fn round_of(&self, slot: u32) -> u64 {
        let d = u64::from(slot).saturating_sub(1) / self.rule.stride.max(1);
        self.rule.r_f.saturating_add(d)
    }

    /// Writes the key-range header before the first record of a stateful log. A log that already
    /// holds records without a header (written before the header existed) is accepted as is and
    /// gets its header at the next record; nothing can be said about the range it was written for.
    fn ensure_range(&mut self) -> Result<(), Refusal> {
        if S::STATEFUL && !self.has_range {
            let (lo, hi) = self.scheme.key_range();
            self.append(&format!("K {lo} {hi}\n"))?;
            self.has_range = true;
        }
        Ok(())
    }

    fn append(&mut self, line: &str) -> Result<(), Refusal> {
        let now = self
            .store
            .load()
            .map_err(|_| Refusal::Corrupt)?
            .unwrap_or_default();
        if now != self.seen {
            return Err(Refusal::Fenced);
        }
        self.store
            .append(line.as_bytes())
            .map_err(|_| Refusal::Corrupt)?;
        self.store.sync().map_err(|_| Refusal::Corrupt)?;
        self.seen.extend_from_slice(line.as_bytes());
        Ok(())
    }

    /// Slot of an intent: the leaf for stateful schemes; the same rule for ML-DSA-65.
    pub fn slot(&self, i: &Intent) -> Result<u32, Refusal> {
        let leaf = if i.kind == Kind::Pop {
            0
        } else {
            self.rule.leaf(i).map_err(Refusal::Leaf)?
        };
        if S::STATEFUL {
            let (lo, hi) = self.scheme.key_range();
            if leaf < lo || leaf > hi {
                return Err(Refusal::Leaf(LeafError::OutsideKeyRange));
            }
        }
        Ok(leaf)
    }

    /// Records the intent durably, before any signature exists (the crash tests stop here).
    pub fn reserve(&mut self, i: &Intent) -> Result<u32, Refusal> {
        // At or below the floor plus one is refused; a floor of u64::MAX refuses every round.
        if let Some(h) = self.floor
            && h.checked_add(1).is_none_or(|f| i.round <= f)
        {
            return Err(Refusal::BelowRestoreFloor);
        }
        let slot = self.slot(i)?;
        let m = i.msg36();
        match self.recs.iter().find(|r| r.slot == slot) {
            Some(r) if r.msg != m => return Err(Refusal::LeafUsedForOtherMessage),
            Some(r) if r.burned => return Err(Refusal::Burned),
            Some(_) => {}
            None => {
                self.ensure_range()?;
                self.append(&format!("R {slot} {}\n", hex(&m)))?;
                self.recs.push(Record {
                    slot,
                    msg: m,
                    sig: None,
                    burned: false,
                });
            }
        }
        Ok(slot)
    }

    pub fn sign(&mut self, i: &Intent) -> Result<Hybrid, Refusal> {
        let slot = self.reserve(i)?;
        let m = i.msg36();
        let stored = self
            .recs
            .iter()
            .find(|r| r.slot == slot)
            .and_then(|r| r.sig.clone());
        let pq = match stored {
            Some(pq) => pq,
            None => {
                let pq = self.scheme.pq_sign(slot, &m, i.kind);
                if let Err(e) = self.append(&format!("S {slot} {}\n", hex(&pq))) {
                    // The signature never left; the leaf is burned like a crash at this point.
                    if let Some(r) = self.recs.iter_mut().find(|r| r.slot == slot) {
                        r.burned = true;
                    }
                    return Err(e);
                }
                if let Some(r) = self.recs.iter_mut().find(|r| r.slot == slot) {
                    r.sig = Some(pq.clone());
                }
                pq
            }
        };
        Ok(Hybrid {
            ecdsa: self.classical.sign(i).to_vec(),
            pq,
        })
    }

    pub fn records(&self) -> usize {
        self.recs.len()
    }

    /// The log store, for the crash cases.
    pub fn store(&self) -> &L {
        &self.store
    }

    /// The log store, for the failing-store cases.
    pub(crate) fn store_mut(&mut self) -> &mut L {
        &mut self.store
    }
}

/// One case outcome. `Blocked` is never counted as a pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail(String),
    Blocked(&'static str),
    /// The case does not exist for this candidate (a leaf check on a stateless scheme).
    NotApplicable,
}

#[derive(Default)]
pub struct Report {
    pub rows: Vec<(String, Outcome)>,
}

impl Report {
    pub fn check(&mut self, id: &str, ok: bool, why: &str) {
        let o = if ok {
            Outcome::Pass
        } else {
            Outcome::Fail(why.to_string())
        };
        self.rows.push((id.to_string(), o));
    }
    pub fn blocked(&mut self, id: &str, why: &'static str) {
        self.rows.push((id.to_string(), Outcome::Blocked(why)));
    }
    pub fn na(&mut self, id: &str) {
        self.rows.push((id.to_string(), Outcome::NotApplicable));
    }
    /// (pass, fail, blocked, not applicable).
    pub fn counts(&self) -> (usize, usize, usize, usize) {
        let p = self.rows.iter().filter(|r| r.1 == Outcome::Pass).count();
        let b = self
            .rows
            .iter()
            .filter(|r| matches!(r.1, Outcome::Blocked(_)))
            .count();
        let n = self
            .rows
            .iter()
            .filter(|r| r.1 == Outcome::NotApplicable)
            .count();
        (p, self.rows.len() - p - b - n, b, n)
    }
    /// One line per case; its hash is compared between debug and release builds.
    pub fn transcript(&self) -> String {
        let mut s = String::new();
        for (id, o) in &self.rows {
            let v = match o {
                Outcome::Pass => "pass".to_string(),
                Outcome::Fail(w) => format!("fail:{w}"),
                Outcome::Blocked(w) => format!("blocked:{w}"),
                Outcome::NotApplicable => "n/a".to_string(),
            };
            s.push_str(&format!("{id}\t{v}\n"));
        }
        s
    }
}

pub fn base_intent(kind: Kind, round: u64) -> Intent {
    Intent {
        kind,
        chain_id: 0x007a_69b0,
        genesis: [0x11; 32],
        fork_id: 0xb0b0_0001,
        profile_id: 1,
        round,
        epoch: round / EPOCH_LEN,
        gap: gap_block_number(
            lab_number(round / EPOCH_LEN * EPOCH_LEN),
            EPOCH_LEN,
            RULE4.gap_len,
        ),
        keyset_version: 1,
        keyset_hash: [0x22; 32],
        payload: if kind == Kind::Timeout {
            [0; 32]
        } else {
            [0x33; 32]
        },
    }
}

pub const R_F: u64 = 1790;
/// XDPoS epoch length and gap length, in blocks.
pub const EPOCH_LEN: u64 = 900;
pub const GAP_LEN: u64 = 450;
pub const RULE3: LeafRule = LeafRule {
    r_f: R_F,
    stride: 3,
    epoch_len: EPOCH_LEN,
    gap_len: GAP_LEN,
};
const _: () = assert!(RULE3.epoch_len > 0 && RULE4.epoch_len > 0);
const _: () = assert!(RULE3.gap_len <= RULE3.epoch_len && RULE4.gap_len <= RULE4.epoch_len);
pub const RULE4: LeafRule = LeafRule {
    r_f: R_F,
    stride: 4,
    epoch_len: EPOCH_LEN,
    gap_len: GAP_LEN,
};

/// Typed-message known-answer rows: one per kind plus the field variants.
pub fn typed_message_rows() -> Vec<(String, Msg36)> {
    let mut rows = Vec::new();
    for k in Kind::ALL {
        rows.push((format!("{k:?}-r1001"), base_intent(k, 1791).msg36()));
    }
    let b = base_intent(Kind::Vote, 1791);
    rows.push((
        "Vote-chain+1".into(),
        Intent {
            chain_id: b.chain_id + 1,
            ..b
        }
        .msg36(),
    ));
    rows.push((
        "Vote-genesis^1".into(),
        Intent {
            genesis: [0x10; 32],
            ..b
        }
        .msg36(),
    ));
    rows.push((
        "Vote-fork+1".into(),
        Intent {
            fork_id: b.fork_id + 1,
            ..b
        }
        .msg36(),
    ));
    rows.push((
        "Timeout-round-only-r1800".into(),
        round_only_timeout(&base_intent(Kind::Timeout, 2 * EPOCH_LEN)).msg36(),
    ));
    rows.push((
        "Pop-chain50".into(),
        pop_intent(50, [0xaa; 20], &[0x36; 36]).msg36(),
    ));
    rows
}

/// Leaf-rule vectors for one rule: checked arithmetic, before origin, far future, no wrap.
pub fn leaf_vectors(r: &mut Report, rule: &LeafRule, tag: &str) {
    let last_slot = rule.stride - 1;
    r.check(
        &format!("{tag}/leaf-first-vote"),
        rule.leaf_for_slot(rule.r_f, 0) == Ok(1),
        "first leaf",
    );
    r.check(
        &format!("{tag}/leaf0-never"),
        (0..rule.stride).all(|s| rule.leaf_for_slot(rule.r_f, s) != Ok(0)),
        "leaf 0",
    );
    r.check(
        &format!("{tag}/pre-fork-round"),
        rule.leaf_for_slot(rule.r_f - 1, last_slot) == Err(LeafError::BeforeOrigin),
        "r_f-1",
    );
    r.check(
        &format!("{tag}/round-zero"),
        rule.leaf_for_slot(0, 0) == Err(LeafError::BeforeOrigin),
        "round 0",
    );
    r.check(
        &format!("{tag}/unassigned-slot"),
        rule.leaf_for_slot(rule.r_f, rule.stride) == Err(LeafError::UnassignedSlot),
        "slot",
    );
    r.check(
        &format!("{tag}/far-future-u64-overflow"),
        rule.leaf_for_slot(u64::MAX, 0) == Err(LeafError::Overflow),
        "u64::MAX",
    );
    let mul_edge = rule.r_f + u64::MAX / rule.stride + 1;
    r.check(
        &format!("{tag}/mul-overflow-edge"),
        rule.leaf_for_slot(mul_edge, 0) == Err(LeafError::Overflow),
        "mul edge",
    );
    let last_round = rule.r_f + (u64::from(u32::MAX) - 1 - last_slot) / rule.stride;
    let last = rule.leaf_for_slot(last_round, last_slot);
    r.check(
        &format!("{tag}/last-leaf"),
        last.is_ok_and(|l| u64::from(l) + rule.stride > u64::from(u32::MAX)),
        "last",
    );
    // The first round past `last_round` can be partial (stride 4: slots 0 to 2 still fit, slot 3
    // does not); its last slot is always past the last leaf and never wraps.
    r.check(
        &format!("{tag}/past-last-never-wraps"),
        rule.leaf_for_slot(last_round + 1, last_slot) == Err(LeafError::PastLastLeaf),
        "wrap",
    );
    let partial = (0..rule.stride)
        .filter(|s| rule.leaf_for_slot(last_round + 1, *s).is_ok())
        .count();
    r.check(
        &format!("{tag}/partial-last-round-{partial}-slots"),
        partial < usize::try_from(rule.stride).unwrap_or(0),
        "partial",
    );
    let mut next = 1u32;
    let mut contiguous = true;
    for round in rule.r_f..rule.r_f + 500 {
        for s in 0..rule.stride {
            contiguous &= rule.leaf_for_slot(round, s) == Ok(next);
            next += 1;
        }
    }
    r.check(
        &format!("{tag}/contiguous-no-repeat"),
        contiguous,
        "contiguous",
    );
}

/// The signing view of one timeout as one line: sign (with its gap, index, slot and leaf) or
/// refuse. It is a function of the signer's head and the round only, and it names the head. The
/// admission verdict of a certificate under a verifier's head is not modelled here.
pub fn timeout_verdict(rule: &LeafRule, head_round: u64, round: u64) -> String {
    timeout_verdict_on(&LabChain::FLAT, rule, head_round, round)
}

/// [`timeout_verdict`] on a given lab chain.
pub fn timeout_verdict_on(
    chain: &LabChain,
    rule: &LeafRule,
    head_round: u64,
    round: u64,
) -> String {
    let head = chain.head(head_round, rule.epoch_len);
    let Some(gap) = send_timeout_gap_in_view(head, round, rule) else {
        return format!("refuse\thead={head_round}\tround={round}");
    };
    let leaf = match rule.leaf_for_slot(round, rule.slot(Kind::Timeout, gap)) {
        Ok(l) => l.to_string(),
        Err(e) => format!("{e:?}"),
    };
    format!(
        "sign\thead={head_round}\tround={round}\tgap={gap}\tindex={}\tslot={}\tleaf={leaf}",
        rule.gap_index(gap),
        rule.slot(Kind::Timeout, gap),
    )
}

/// Committed stride-4 timeout-slot vectors: bare gaps first (the first two epochs and the
/// boundaries), then signer views whose gap comes from `send_timeout_gap_in_view`.
pub fn timeout_slot_rows() -> Vec<String> {
    let r = &RULE4;
    let mut rows: Vec<String> = [
        "# Stride-4 timeout slot vectors. This file is written by the code under test",
        "# (B0_UPDATE_KAT=1 regenerates it), so it proves nothing by itself: the expected values were",
        "# derived by hand, outside the code, from slot = 1 + (((gap + 450) / 900) mod 2) and",
        "# leaf = 1 + 4 * (round - r_f) + slot. A change here needs the same hand check.",
    ]
    .map(String::from)
    .to_vec();
    for gap in [0, 449, 450, 1349, 1350, 2249, 2250, 3150, u64::MAX] {
        rows.push(format!(
            "gap\tgap={gap}\tindex={}\tslot={}",
            r.gap_index(gap),
            r.slot(Kind::Timeout, gap)
        ));
    }
    let first = LeafRule { r_f: 0, ..RULE4 };
    for gap in [0, 450, 1350] {
        let leaf = first.leaf(&Intent {
            gap,
            ..base_intent(Kind::Timeout, 10)
        });
        rows.push(format!("leaf\tr_f=0\tround=10\tgap={gap}\tleaf={leaf:?}"));
    }
    // Pairs are (head round, round). The last four rows have a head far behind the round (the
    // lag grows inside the epoch) and sit on both sides of the window edge at block 898/899, so a
    // round reading and a block reading give different bytes there.
    for (head_round, round) in [
        (899, 900),
        (900, 900),
        (1799, 1800),
        (1800, 1800),
        (1799, 2700),
        (2699, 2700),
        (2700, 2700),
        (899, 1800),
        (2699, 3600),
        (3599, 3600),
        (4499, 4500),
        (900, 1800),
        (951, 1800),
        (952, 1800),
        (1100, 1800),
    ] {
        rows.push(timeout_verdict(r, head_round, round));
    }
    // Rounds 0 to 53 all map to block 0: a block reading and a round reading agree here, so this
    // row only pins the first-epoch clamp.
    rows.push(format!("clamp\t{}", timeout_verdict(r, 0, 0)));
    // The same views on chains with no lag, with a lag that steps up inside epoch 1, and with a
    // skip run over the start of epoch 1.
    for (label, chain) in [
        ("lag0", &LabChain::NO_LAG),
        ("lag-steps-up", &LabChain::STEPS_UP),
        ("skip-covers-start", &LabChain::COVERS_START),
    ] {
        for (head_round, round) in [(1100, 1100), (1799, 1800), (1810, 1810)] {
            rows.push(format!(
                "{label}\t{}",
                timeout_verdict_on(chain, r, head_round, round)
            ));
        }
    }
    rows
}

/// The stride-4 timeout slot: first-epoch clamp, derived index, signing view naming its head. Gaps
/// come from the real gap path, never from a value picked to fit.
pub fn gap_cases(r: &mut Report) {
    let rule = &RULE4;
    let (e, g) = (rule.epoch_len, rule.gap_len);
    let ts = |gap| rule.slot(Kind::Timeout, gap);
    let real = |epoch: u64| Some(gap_block_number(epoch * e, e, g));
    r.check(
        "timeout-slot/first-gaps-0-450-1350",
        real(0) == Some(0) && real(1) == Some(450) && real(2) == Some(1350),
        "switch blocks 0, 900, 1800 with no timeout",
    );
    r.check(
        "timeout-slot/gap0-and-gap450-distinct-slots",
        ts(0) == 1 && ts(450) == 2,
        "first-epoch clamp collision",
    );
    r.check(
        "timeout-slot/gap1350-back-to-first-slot",
        ts(1350) == 1 && ts(450) != ts(1350),
        "gap 1350",
    );
    r.check(
        "timeout-slot/real-gaps-alternate-every-epoch",
        (0..64).all(|n| {
            let (a, b) = (real(n), real(n + 1));
            a.is_some() && b.is_some() && {
                let (a, b) = (a.unwrap_or(0), b.unwrap_or(0));
                ts(a) != ts(b) && rule.gap_index(a) == n && rule.gap_index(b) == n + 1
            }
        }),
        "alternation",
    );
    r.check(
        "timeout-slot/gap-near-u64-max-never-wraps",
        ts(u64::MAX) == 1 + (u64::MAX / e + (u64::MAX % e + g) / e) % 2
            && rule.gap_index(u64::MAX - g) <= rule.gap_index(u64::MAX),
        "overflow",
    );
    let gb = |n: u64| gap_block_number(n, e, g);
    r.check(
        "timeout-slot/gap-from-switch-block-number-not-round",
        gb(1747) == 450
            && gb(1800) == 1350
            && send_timeout_gap_from_blocks(true, 1746, 900, e, g) == Some(450)
            && send_timeout_gap_from_blocks(false, 2000, 1747, e, g) == Some(450)
            && send_timeout_gap_from_blocks(true, 1799, 900, e, g) == Some(1350)
            && send_timeout_gap_from_blocks(false, 1799, 900, e, g) == Some(450)
            && send_timeout_gap_from_blocks(true, u64::MAX, 0, e, g).is_none(),
        "switch round 1800 at block 1747 signs gap 450, not 1350",
    );
    r.check(
        "timeout-slot/view-uses-switch-block-not-head-block",
        send_timeout_gap_in_view(LabChain::FLAT.head(1000, e), 1001, rule) == Some(0)
            && gb(lab_number(1000) + 1) == 450
            && send_timeout_gap_in_view(LabChain::FLAT.head(1800, e), 1799, rule).is_none(),
        "head at block 947 in epoch 1 signs its switch's gap 0; an earlier epoch is refused",
    );
    let (calm, steps) = (LabChain::NO_LAG, LabChain::STEPS_UP);
    let at = |c: &LabChain, head: u64, round: u64| {
        send_timeout_gap_in_view(c.head(head, e), round, rule)
    };
    r.check(
        "timeout-slot/lag-steps-up-inside-epoch",
        // same head round, same round: the lag moved the head block across the 1800 window
        at(&calm, 1799, 1800) == Some(1350)
            && at(&steps, 1799, 1800) == Some(450)
            && calm.number(1799) == 1799
            && steps.number(1799) == 1759
            // inside epoch 1 the switch block is the recorded block 900, not the head number
            // minus the rounds since the switch (1060 - 200 = 860, which is in window 0)
            && steps.head(1100, e).switch_number == 900
            && steps.number(1100) - (1100 - 900) == 860
            && at(&steps, 1100, 1100) == Some(450)
            && at(&calm, 1100, 1100) == Some(450)
            // the lag only grows: the block number never goes down as the round rises
            && (1..3000).all(|r| steps.number(r) >= steps.number(r - 1)),
        "lag grows inside the epoch",
    );
    let cover = LabChain::COVERS_START;
    r.check(
        "timeout-slot/skip-run-covers-epoch-start",
        // rounds 900 to 904 make no block: the epoch-1 switch is block 900 of round 905, not
        // block 899 of round 899, so the gap is 450, not 0
        cover.head(1100, e).switch_number == 900
            && cover.number(900) == 899
            && at(&cover, 1100, 1100) == Some(450)
            && (1..3000).all(|r| cover.first_number_from(r) >= cover.number(r))
            // before and at the first block's round (53 on the default chain) it is block 0
            && LabChain::FLAT.first_number_from(0) == 0
            && LabChain::FLAT.first_number_from(LAB_OFFSET) == 0
            && LabChain::FLAT.first_number_from(LAB_OFFSET + 1) == 1,
        "switch block is the first block at or after the epoch start",
    );
    r.check(
        "timeout-slot/mainnet-switch-110239947",
        gb(110_239_947) == 110_238_750
            && rule.gap_index(110_238_750) == 122_488
            && ts(110_238_750) == 1,
        "pinned mainnet pair",
    );
    let (s1, s2) = (110_240_100, 110_240_999);
    r.check(
        "timeout-slot/consecutive-epochs-share-gap-after-one-timeout",
        gb(s1) == gb(s2)
            && gb(s1) == 110_239_650
            && rule.gap_index(gb(s1)) == rule.gap_index(gb(s2))
            && ts(gb(s1)) == ts(gb(s2))
            && rule.gap_index(gb(s2 + 900)) == rule.gap_index(gb(s2)) + 1,
        "same gap, same index, same slot; the next clean epoch moves on by one",
    );
    r.check(
        "timeout-slot/index-moves-at-most-one-per-epoch",
        (0..2 * e).all(|s| {
            (1..=e).all(|d| {
                let (a, b) = (gb(s), gb(s + d));
                let (ia, ib) = (rule.gap_index(a), rule.gap_index(b));
                (ib == ia && a == b) || (ib == ia + 1 && ts(a) != ts(b))
            })
        }),
        "switches 1 to 900 blocks apart",
    );
    let i = base_intent(Kind::Timeout, 1797);
    r.check(
        "timeout-slot/index-derived-no-new-signed-field",
        Kind::ALL
            .iter()
            .all(|&k| base_intent(k, 1797).preimage().len() == 142 + k.tag().len())
            && rule.leaf(&Intent {
                epoch: i.epoch + 1,
                ..i
            }) == rule.leaf(&i)
            && rule.leaf(&Intent {
                gap: i.gap + e,
                ..i
            }) != rule.leaf(&i),
        "derived index",
    );
    // Two timeouts of one round that differ only in the gap, signed under a rule whose first
    // round is 0 so that the round counts (the gaps 0 and 450 of the first two epochs).
    let first = LeafRule { r_f: 0, ..RULE4 };
    let at = |gap| {
        first.leaf(&Intent {
            gap,
            ..base_intent(Kind::Timeout, 10)
        })
    };
    r.check(
        "timeout-slot/gap0-and-gap450-distinct-leaves",
        at(0) == Ok(42) && at(450) == Ok(43) && at(1350) == Ok(42),
        "leaves",
    );
    let (v1, v2, v0) = (
        timeout_verdict(rule, 2 * e - 1, 2 * e),
        timeout_verdict(rule, 2 * e, 2 * e),
        timeout_verdict(rule, e - 1, 2 * e),
    );
    r.check(
        "timeout-slot/signing-view-names-its-head",
        v1.contains("head=1799")
            && v2.contains("head=1800")
            && v0.starts_with("refuse")
            && v0.contains("head=899")
            && v1.starts_with("sign")
            && v1.replace("head=1799", "head=1800") == v2,
        "head named",
    );
}

/// Wire sizes in the lab framing (not the XDPoS RLP encoding). Inputs are measured lengths.
pub struct Wire {
    pub vote: usize,
    pub timeout: usize,
    pub qc73: usize,
    pub qc108: usize,
    pub tc73: usize,
    pub extra108: usize,
}

pub fn wire(pq_sig: usize) -> Wire {
    // Item = 65 ECDSA + 2-byte length + PQ signature (0 for the classical row).
    let item = 65 + if pq_sig == 0 { 0 } else { 2 + pq_sig };
    let block_info = 32 + 8 + 8; // hash, round, number
    let gap = 8;
    Wire {
        vote: block_info + gap + item,
        timeout: 8 + gap + item,
        qc73: block_info + gap + 2 + 73 * item,
        qc108: block_info + gap + 2 + 108 * item,
        tc73: 8 + gap + 2 + 73 * item,
        extra108: 1 + 8 + (block_info + gap + 2 + 108 * item) + item,
    }
}

/// One validator of the fixture: a candidate key and its classical key.
pub struct Validator<S: PqScheme> {
    pub pq: S,
    pub ec: Classical,
}

impl<S: PqScheme> Validator<S> {
    pub fn vk(&self) -> VerifyingKey {
        *self.ec.0.verifying_key()
    }
}

fn flip(mut v: Vec<u8>, at: usize) -> Vec<u8> {
    if let Some(b) = v.get_mut(at) {
        *b ^= 1;
    }
    v
}

/// Hybrid valid and invalid cases, identical ids and expected verdicts for both candidates.
pub fn hybrid_cases<S: PqScheme>(r: &mut Report, v: &[Validator<S>], dir: &Path) {
    let (a, b) = (&v[0], &v[1]);
    let mut sa = DurableSigner::open(&a.pq, &a.ec, RULE3, &dir.join("hybrid-a.log")).expect("open");
    let mut sb = DurableSigner::open(&b.pq, &b.ec, RULE3, &dir.join("hybrid-b.log")).expect("open");
    let acc =
        |i: &Intent, h: &Hybrid| verify_hybrid(&a.pq, &a.vk(), &RULE3, i, h) == Verdict::Accept;
    let rej = |i: &Intent, h: &Hybrid| !acc(i, h);
    let iv = base_intent(Kind::Vote, 1791);
    let it = base_intent(Kind::Timeout, 1791);
    let is = base_intent(Kind::Seal, 1792);
    let hv = sa.sign(&iv).expect("vote");
    let ht = sa.sign(&it).expect("timeout");
    let hs = sa.sign(&is).expect("seal");
    r.check("H01-valid-vote", acc(&iv, &hv), "valid vote rejected");
    r.check("H02-valid-timeout", acc(&it, &ht), "valid timeout rejected");
    r.check("H03-valid-seal", acc(&is, &hs), "valid seal rejected");
    let pq_len = hv.pq.len();
    for (id, at) in [
        ("H04a-pq-flip-first", 0),
        ("H04b-pq-flip-mid", pq_len / 2),
        ("H04c-pq-flip-last", pq_len - 1),
    ] {
        r.check(
            id,
            rej(
                &iv,
                &Hybrid {
                    pq: flip(hv.pq.clone(), at),
                    ..hv.clone()
                },
            ),
            "pq flip accepted",
        );
    }
    r.check(
        "H05-ecdsa-flip",
        rej(
            &iv,
            &Hybrid {
                ecdsa: flip(hv.ecdsa.clone(), 10),
                ..hv.clone()
            },
        ),
        "ecdsa flip",
    );
    r.check(
        "H06-pq-missing",
        rej(
            &iv,
            &Hybrid {
                pq: vec![],
                ..hv.clone()
            },
        ),
        "pq missing",
    );
    r.check(
        "H07-pq-short",
        rej(
            &iv,
            &Hybrid {
                pq: hv.pq[..pq_len - 1].to_vec(),
                ..hv.clone()
            },
        ),
        "pq short",
    );
    let mut long = hv.pq.clone();
    long.push(0);
    r.check(
        "H07b-pq-long",
        rej(
            &iv,
            &Hybrid {
                pq: long,
                ..hv.clone()
            },
        ),
        "pq long",
    );
    r.check(
        "H08-ecdsa-missing",
        rej(
            &iv,
            &Hybrid {
                ecdsa: vec![],
                ..hv.clone()
            },
        ),
        "ecdsa missing",
    );
    r.check(
        "H09-cross-kind-vote-as-seal",
        rej(
            &Intent {
                kind: Kind::Seal,
                ..iv
            },
            &hv,
        ),
        "cross kind",
    );
    r.check(
        "H09b-cross-kind-timeout-as-vote",
        rej(
            &Intent {
                kind: Kind::Vote,
                payload: [0; 32],
                ..it
            },
            &ht,
        ),
        "cross kind",
    );
    r.check(
        "H10-wrong-chain",
        rej(
            &Intent {
                chain_id: iv.chain_id + 1,
                ..iv
            },
            &hv,
        ),
        "chain",
    );
    r.check(
        "H11-wrong-genesis",
        rej(
            &Intent {
                genesis: [0x10; 32],
                ..iv
            },
            &hv,
        ),
        "genesis",
    );
    r.check(
        "H12-wrong-fork",
        rej(
            &Intent {
                fork_id: iv.fork_id ^ 1,
                ..iv
            },
            &hv,
        ),
        "fork",
    );
    r.check(
        "H13-wrong-round",
        rej(&Intent { round: 1792, ..iv }, &hv),
        "round",
    );
    r.check(
        "H13b-wrong-keyset",
        rej(
            &Intent {
                keyset_version: 2,
                ..iv
            },
            &hv,
        ),
        "keyset",
    );
    let hbv = sb.sign(&iv).expect("b vote");
    r.check(
        "H14-pq-half-of-other-validator",
        rej(
            &iv,
            &Hybrid {
                ecdsa: hv.ecdsa.clone(),
                pq: hbv.pq.clone(),
            },
        ),
        "other pq",
    );
    r.check(
        "H14b-ecdsa-half-of-other-validator",
        rej(
            &iv,
            &Hybrid {
                ecdsa: hbv.ecdsa.clone(),
                pq: hv.pq.clone(),
            },
        ),
        "other ec",
    );
    r.check(
        "H15-halves-from-two-intents",
        rej(
            &iv,
            &Hybrid {
                ecdsa: hv.ecdsa.clone(),
                pq: hs.pq.clone(),
            },
        ),
        "mixed",
    );
    // Trailer: a signature over the same digest with another kind code must not verify.
    let mut m = iv.msg36();
    m[35] = Kind::Seal.code();
    r.check(
        "H16-trailer-kind-check",
        !trailer_ok(&m, Kind::Vote) && trailer_ok(&iv.msg36(), Kind::Vote),
        "trailer",
    );
    // Attack simulation on test keys only: this signs a second message at a used leaf.
    let forged = a.pq.pq_sign(sa.slot(&iv).expect("slot"), &m, Kind::Vote);
    r.check(
        "H16b-sig-over-wrong-trailer",
        rej(
            &iv,
            &Hybrid {
                pq: forged,
                ..hv.clone()
            },
        ),
        "trailer sig",
    );
    // Typed message: all kinds and field variants distinct (cross-kind collision case).
    let rows = typed_message_rows();
    let distinct = rows
        .iter()
        .enumerate()
        .all(|(x, p)| rows.iter().skip(x + 1).all(|q| q.1 != p.1));
    r.check("H17-typed-message-no-collision", distinct, "collision");
    // Leaf check on top of the unmodified verify (stateful only).
    if S::STATEFUL {
        let leaf_other = RULE3.leaf(&Intent { round: 1793, ..iv }).expect("leaf");
        let wrong_leaf = a.pq.pq_sign(leaf_other, &iv.msg36(), Kind::Vote);
        let ok_primitive =
            a.pq.pq_verify(&iv.msg36(), Kind::Vote, &wrong_leaf)
                .is_some();
        r.check(
            "H18-valid-sig-wrong-leaf",
            ok_primitive
                && rej(
                    &iv,
                    &Hybrid {
                        pq: wrong_leaf,
                        ..hv.clone()
                    },
                ),
            "leaf",
        );
        let zero = a.pq.pq_sign(0, &iv.msg36(), Kind::Vote);
        r.check(
            "H19-leaf0-pop-never-consensus",
            rej(
                &iv,
                &Hybrid {
                    pq: zero,
                    ..hv.clone()
                },
            ),
            "leaf 0",
        );
    } else {
        r.na("H18-valid-sig-wrong-leaf");
        r.na("H19-leaf0-pop-never-consensus");
    }
}

/// Durable signer and recovery cases (in-process). The real process-abort case is in the tests.
/// `vs` holds the roster (108); the single-signer cases use `vs[0]`.
pub fn signer_cases<S: PqScheme>(r: &mut Report, vs: &[Validator<S>], dir: &Path) {
    let v = &vs[0];
    let path = dir.join("signer.log");
    let iv = base_intent(Kind::Vote, 1795);
    let other = Intent {
        payload: [0x44; 32],
        ..iv
    };
    let first = {
        let mut s = DurableSigner::open(&v.pq, &v.ec, RULE3, &path).expect("open");
        let h1 = s.sign(&iv).expect("sign");
        let h2 = s.sign(&iv).expect("re-sign");
        r.check(
            "D01-same-message-same-bytes",
            h1.pq == h2.pq && s.records() == 1,
            "resign",
        );
        r.check(
            "D02-other-message-same-slot-refused",
            s.sign(&other) == Err(Refusal::LeafUsedForOtherMessage),
            "reuse",
        );
        h1
    };
    let mut s = DurableSigner::open(&v.pq, &v.ec, RULE3, &path).expect("reopen");
    r.check(
        "D03-restart-returns-stored",
        s.sign(&iv).is_ok_and(|h| h.pq == first.pq),
        "restart",
    );
    r.check(
        "D03b-restart-refuses-other",
        s.sign(&other) == Err(Refusal::LeafUsedForOtherMessage),
        "restart reuse",
    );
    // Crash after the record, before the signature line.
    let it = base_intent(Kind::Timeout, 1795);
    s.reserve(&it).expect("reserve");
    drop(s);
    let mut s = DurableSigner::open(&v.pq, &v.ec, RULE3, &path).expect("reopen after crash");
    let other_t = Intent {
        gap: it.gap + 900,
        ..it
    };
    r.check(
        "D04-crash-before-sig-other-refused",
        s.sign(&other_t) == Err(Refusal::LeafUsedForOtherMessage),
        "crash reuse",
    );
    r.check(
        "D04b-crash-before-sig-burns-leaf",
        s.sign(&it) == Err(Refusal::Burned),
        "crash same",
    );
    let n = s.records();
    r.check(
        "D08-pre-fork-round-refused",
        s.sign(&base_intent(Kind::Vote, R_F - 1)) == Err(Refusal::Leaf(LeafError::BeforeOrigin))
            && s.records() == n,
        "pre fork",
    );
    if S::STATEFUL {
        let hi = v.pq.key_range().1;
        let at_leaf = |leaf: u32| {
            let d = u64::from(leaf - 1);
            let kind = [Kind::Vote, Kind::Timeout, Kind::Seal][usize::try_from(d % 3).unwrap_or(0)];
            base_intent(kind, R_F + d / 3)
        };
        let far = base_intent(Kind::Vote, R_F + u64::from(hi));
        r.check(
            "D07-outside-key-range-refused-no-state",
            s.sign(&far) == Err(Refusal::Leaf(LeafError::OutsideKeyRange)) && s.records() == n,
            "range",
        );
        let past = at_leaf(hi + 1);
        r.check(
            "D07b-last-leaf-plus-1-refused-no-state",
            s.slot(&past) == Err(Refusal::Leaf(LeafError::OutsideKeyRange))
                && s.sign(&past).is_err()
                && s.records() == n,
            "hi+1",
        );
        let last = at_leaf(hi);
        r.check(
            "D07c-last-leaf-in-range-signs",
            s.slot(&last) == Ok(hi)
                && s.sign(&last).is_ok_and(|h| {
                    verify_hybrid(&v.pq, &v.vk(), &RULE3, &last, &h) == Verdict::Accept
                })
                && s.records() == n + 1,
            "hi",
        );
    } else {
        r.na("D07-outside-key-range-refused-no-state");
        r.na("D07b-last-leaf-plus-1-refused-no-state");
        r.na("D07c-last-leaf-in-range-signs");
    }
    drop(s);
    let torn = dir.join("torn.log");
    std::fs::copy(&path, &torn).expect("copy");
    OpenOptions::new()
        .append(true)
        .open(&torn)
        .expect("open")
        .write_all(format!("R 99 {}", hex(&iv.msg36())).as_bytes())
        .expect("write");
    r.check(
        "D06-torn-last-line-fails-closed",
        DurableSigner::open(&v.pq, &v.ec, RULE3, &torn).err() == Some(Refusal::Corrupt),
        "torn",
    );
    // Open errors other than a missing file fail closed.
    let open = |p: &Path| DurableSigner::open(&v.pq, &v.ec, RULE3, p).err();
    let as_dir = dir.join("dir.log");
    std::fs::create_dir_all(&as_dir).expect("mkdir");
    r.check(
        "D10a-log-is-a-directory-fails-closed",
        open(&as_dir) == Some(Refusal::Corrupt),
        "eisdir",
    );
    let under_file = path.join("x.log");
    r.check(
        "D10b-log-under-a-file-fails-closed",
        open(&under_file) == Some(Refusal::Corrupt),
        "enotdir",
    );
    r.check(
        "D10c-missing-log-is-empty-history",
        DurableSigner::open(&v.pq, &v.ec, RULE3, &dir.join("absent.log"))
            .is_ok_and(|s| s.records() == 0),
        "notfound",
    );
    // Inconsistent records fail closed.
    let slot = RULE3.leaf(&iv).expect("slot");
    let (mr, mo, sg) = (hex(&iv.msg36()), hex(&other.msg36()), hex(&first.pq));
    let log_with = |name: &str, body: String| {
        let p = dir.join(name);
        std::fs::write(&p, body).expect("write log");
        p
    };
    let ok = log_with("ok.log", format!("R {slot} {mr}\nS {slot} {sg}\n"));
    r.check("D11-consistent-log-opens", open(&ok).is_none(), "control");
    let dup_r = log_with("dup-r.log", format!("R {slot} {mr}\nR {slot} {mo}\n"));
    r.check(
        "D11b-duplicate-record-fails-closed",
        open(&dup_r) == Some(Refusal::Corrupt),
        "dup R",
    );
    let dup_s = log_with(
        "dup-s.log",
        format!("R {slot} {mr}\nS {slot} {sg}\nS {slot} {sg}\n"),
    );
    r.check(
        "D12-duplicate-signature-fails-closed",
        open(&dup_s) == Some(Refusal::Corrupt),
        "dup S",
    );
    let wrong = log_with("wrong-s.log", format!("R {slot} {mo}\nS {slot} {sg}\n"));
    r.check(
        "D13-signature-not-for-record-fails-closed",
        open(&wrong) == Some(Refusal::Corrupt),
        "S mismatch",
    );
    restore_cases(r, vs, dir, &iv);
}

/// Power cut, torn write and restore cases. `backup` is a log with a signed vote `iv`.
fn restore_cases<S: PqScheme>(r: &mut Report, vs: &[Validator<S>], dir: &Path, iv: &Intent) {
    let v = &vs[0];
    let mem = |s: &CrashStore| DurableSigner::open_store(&v.pq, &v.ec, RULE3, s.clone());
    // A record survives a power cut once reserve returns: the record is synced before signing.
    let vote = base_intent(Kind::Vote, 1800);
    let other = Intent {
        payload: [0x55; 32],
        ..vote
    };
    let mut s = mem(&CrashStore::default()).expect("open mem");
    let reserved = s.reserve(&vote).is_ok();
    let cut = s.store().crash(usize::MAX);
    let lost = s.store().crash(0);
    r.check(
        "D14-record-durable-before-sign",
        reserved
            && mem(&lost).is_ok_and(|mut s| {
                s.records() == 1
                    && s.sign(&other) == Err(Refusal::LeafUsedForOtherMessage)
                    && s.sign(&vote) == Err(Refusal::Burned)
            }),
        "power cut after reserve",
    );
    let line = cut.durable.len();
    let mut s = mem(&cut).expect("open mem");
    let _ = s.reserve(&base_intent(Kind::Vote, 1801));
    r.check(
        "D15-torn-write-fails-closed",
        s.store().pending.is_empty()
            && (1..s.store().durable.len() - line).all(|k| {
                let mut torn = CrashStore {
                    durable: s.store().durable[..line].to_vec(),
                    pending: s.store().durable[line..].to_vec(),
                };
                torn = torn.crash(k);
                mem(&torn).err() == Some(Refusal::Corrupt)
            }),
        "torn record",
    );
    // Restore. Each seat restores its own backup log (votes at 1795 and 1800); chain floor H.
    let h = 1800;
    let backup_of = |w: &Validator<S>, rule: LeafRule| {
        let mut s = DurableSigner::open_store(&w.pq, &w.ec, rule, CrashStore::default())
            .expect("open backup");
        s.sign(iv).expect("vote 1795");
        s.sign(&base_intent(Kind::Vote, h)).expect("vote 1800");
        s.store().crash(0)
    };
    let backup = backup_of(v, RULE3);
    let restore = |f| DurableSigner::restore_store(&v.pq, &v.ec, RULE3, backup.clone(), f);
    r.check(
        "D09-restore-needs-chain-floor",
        restore(None).err() == Some(Refusal::NoChainFloor),
        "no floor",
    );
    // 40 distinct seats restored (stride-4 rule, as the timeout certificate), 68 online. The 68
    // online sign the timeout of H + 1; the restored seats are refused at every kind, so no
    // timeout certificate of the 108 forms.
    let t = base_intent(Kind::Timeout, h + 1);
    let mut entries = Vec::new();
    let mut refused = 0;
    for (w, x) in vs.iter().enumerate().take(108) {
        if w < 40 {
            let mut s = DurableSigner::restore_store(
                &x.pq,
                &x.ec,
                RULE4,
                backup_of(x, RULE4),
                Some(ChainFloor(h)),
            )
            .expect("restore");
            for kind in [Kind::Vote, Kind::Timeout, Kind::Seal] {
                match s.sign(&base_intent(kind, h + 1)) {
                    Err(Refusal::BelowRestoreFloor) => refused += 1,
                    Ok(sig) if kind == Kind::Timeout => entries.push((w, t, sig)),
                    _ => {}
                }
            }
        } else {
            let mut s = DurableSigner::open_store(&x.pq, &x.ec, RULE4, CrashStore::default())
                .expect("open");
            entries.push((w, t, s.sign(&t).expect("online timeout")));
        }
    }
    let all: Vec<usize> = (0..108).collect();
    let online: Vec<usize> = (40..108).collect();
    r.check(
        "D09b-mass-restore-safe-halt",
        refused == 3 * 40
            && entries.len() == 68
            && build_tc(vs, &all, t.round, t.gap, &entries) == Err("below quorum")
            && build_tc(vs, &online, t.round, t.gap, &entries) == Ok(68),
        "40 distinct restored refuse; 68 valid timeouts form no certificate of 108",
    );
    let mut s = restore(Some(ChainFloor(h))).expect("restore");
    // A byte-identical replay of a signed message below the floor is refused too.
    r.check(
        "D09c-restore-replay-below-floor-refused",
        s.sign(iv) == Err(Refusal::BelowRestoreFloor)
            && s.sign(&base_intent(Kind::Vote, h)) == Err(Refusal::BelowRestoreFloor)
            && s.sign(&base_intent(Kind::Timeout, h + 1)) == Err(Refusal::BelowRestoreFloor),
        "replay",
    );
    let next = base_intent(Kind::Vote, h + 2);
    r.check(
        "D09d-restore-signs-above-floor",
        s.sign(&next)
            .is_ok_and(|x| verify_hybrid(&v.pq, &v.vk(), &RULE3, &next, &x) == Verdict::Accept),
        "h + 2",
    );
    r.check(
        "D09e-restart-after-restore-keeps-floor",
        mem(&s.store().crash(0)).is_ok_and(|mut s| {
            s.sign(&base_intent(Kind::Timeout, h + 1)) == Err(Refusal::BelowRestoreFloor)
        }),
        "floor in log",
    );
    // The backup's own records raise the floor above a lagging chain floor: records (signature
    // lines lost) for a vote at 1795, a vote at 1900 and a seal at 1900 (the last slot of the
    // round), chain floor 1700. The highest record counts, not the lowest; 1902 is not refused
    // by the floor (for leanXMSS it is outside the lab key range, a different refusal).
    let rec = |i: Intent| format!("R {} {}\n", RULE3.leaf(&i).expect("leaf"), hex(&i.msg36()));
    let lagging = CrashStore {
        durable: [
            rec(base_intent(Kind::Vote, 1795)),
            rec(base_intent(Kind::Vote, 1900)),
            rec(base_intent(Kind::Seal, 1900)),
        ]
        .concat()
        .into_bytes(),
        pending: Vec::new(),
    };
    r.check(
        "D09g-backup-records-raise-the-floor",
        DurableSigner::restore_store(&v.pq, &v.ec, RULE3, lagging, Some(ChainFloor(1700)))
            .is_ok_and(|mut s| {
                s.sign(&base_intent(Kind::Vote, 1850)) == Err(Refusal::BelowRestoreFloor)
                    && s.sign(&base_intent(Kind::Timeout, 1900)) == Err(Refusal::BelowRestoreFloor)
                    && s.sign(&base_intent(Kind::Vote, 1901)) == Err(Refusal::BelowRestoreFloor)
                    && s.sign(&base_intent(Kind::Vote, 1902)) != Err(Refusal::BelowRestoreFloor)
            }),
        "floor = max(chain, records) + 1",
    );
    // The chain floor above the backup's records: one signed vote at 1795, chain floor 1800.
    let below = {
        let mut s = DurableSigner::open_store(&v.pq, &v.ec, RULE3, CrashStore::default())
            .expect("open backup");
        s.sign(iv).expect("vote 1795");
        s.store().crash(0)
    };
    r.check(
        "D09l-chain-floor-above-backup-records",
        DurableSigner::restore_store(&v.pq, &v.ec, RULE3, below, Some(ChainFloor(h))).is_ok_and(
            |mut s| {
                [Kind::Vote, Kind::Timeout, Kind::Seal]
                    .iter()
                    .all(|&k| s.sign(&base_intent(k, h + 1)) == Err(Refusal::BelowRestoreFloor))
                    && s.sign(&next).is_ok()
            },
        ),
        "floor = chain when the chain is higher",
    );
    // A backup holding only a floor line above the chain floor keeps it.
    let floor_only = CrashStore {
        durable: b"F 1900\n".to_vec(),
        pending: Vec::new(),
    };
    r.check(
        "D09m-backup-floor-line-above-chain-kept",
        DurableSigner::restore_store(&v.pq, &v.ec, RULE3, floor_only, Some(ChainFloor(1700)))
            .is_ok_and(|mut s| {
                s.sign(&base_intent(Kind::Vote, 1901)) == Err(Refusal::BelowRestoreFloor)
                    && s.sign(&base_intent(Kind::Vote, 1902)) != Err(Refusal::BelowRestoreFloor)
            }),
        "F 1900, chain 1700",
    );
    r.check(
        "D09h-floor-at-u64-max-refuses-every-round",
        [u64::MAX - 1, u64::MAX].iter().all(|&f| {
            DurableSigner::restore_store(
                &v.pq,
                &v.ec,
                RULE3,
                CrashStore::default(),
                Some(ChainFloor(f)),
            )
            .is_ok_and(|mut s| {
                [Kind::Vote, Kind::Timeout, Kind::Seal]
                    .iter()
                    .all(|&k| s.sign(&base_intent(k, u64::MAX)) == Err(Refusal::BelowRestoreFloor))
            })
        }),
        "no wrap",
    );
    // Fence. A second handle on a held log is refused, and so is a restore while the old signer
    // still holds it. A log changed under a handle without the lock is refused at the next write.
    let live = dir.join("fence.log");
    std::fs::write(&live, &backup.durable).expect("write live");
    let mut old = DurableSigner::open(&v.pq, &v.ec, RULE3, &live).expect("open old");
    r.check(
        "D09f-restore-refused-while-old-signer-holds-log",
        DurableSigner::open(&v.pq, &v.ec, RULE3, &live).err() == Some(Refusal::Fenced)
            && DurableSigner::restore(&v.pq, &v.ec, RULE3, &live, Some(ChainFloor(h))).err()
                == Some(Refusal::Fenced),
        "lock",
    );
    std::fs::write(&live, [backup.durable.as_slice(), b"F 1800\n"].concat()).expect("rewrite");
    r.check(
        "D09i-log-changed-under-handle-refused",
        old.sign(&base_intent(Kind::Vote, h + 3)) == Err(Refusal::Fenced),
        "content",
    );
    drop(old);
    r.check(
        "D09j-restore-after-old-signer-stops",
        DurableSigner::restore(&v.pq, &v.ec, RULE3, &live, Some(ChainFloor(h))).is_ok(),
        "unlocked",
    );
    // Two handles race to open one log: exactly one gets it, the other is fenced.
    let race = dir.join("race.log");
    let gate = std::sync::Barrier::new(2);
    let got: Vec<Result<FileStore, Refusal>> = std::thread::scope(|t| {
        let go = || {
            gate.wait();
            FileStore::open(&race)
        };
        let a = t.spawn(go);
        let b = t.spawn(go);
        [a, b].map(|h| h.join().expect("join")).into()
    });
    r.check(
        "D09k-two-handles-race-one-wins",
        got.iter().filter(|x| x.is_ok()).count() == 1
            && got
                .iter()
                .any(|x| x.as_ref().err() == Some(&Refusal::Fenced)),
        "race",
    );
    fail_cases(r, v);
}

/// Every store error refuses and leaves no signature; corrupt and repeated floor lines; the lock
/// answer.
fn fail_cases<S: PqScheme>(r: &mut Report, v: &Validator<S>) {
    use std::fs::TryLockError;
    r.check(
        "D18-lock-error-never-proceeds",
        lock_refusal(Err(TryLockError::WouldBlock)) == Err(Refusal::Fenced)
            && lock_refusal(Err(TryLockError::Error(std::io::Error::other("no lock"))))
                == Err(Refusal::Corrupt)
            && lock_refusal(Ok(())) == Ok(()),
        "WouldBlock fenced, other errors corrupt",
    );
    let open = |f: FailStore| DurableSigner::open_store(&v.pq, &v.ec, RULE3, f);
    let vote = base_intent(Kind::Vote, 1796);
    let refuses = |set: fn(&mut FailStore)| {
        open(FailStore::default()).is_ok_and(|mut s| {
            set(s.store_mut());
            s.sign(&vote) == Err(Refusal::Corrupt) && s.store().inner.durable.is_empty()
        })
    };
    r.check(
        "D16-append-sync-load-errors-refuse",
        refuses(|f| f.fail_append = true)
            && refuses(|f| f.fail_sync = true)
            && refuses(|f| f.fail_load = true)
            && open(FailStore {
                fail_load: true,
                ..FailStore::default()
            })
            .err()
                == Some(Refusal::Corrupt),
        "store errors",
    );
    // The record is written, the signature line fails: the leaf is burned, not signed again.
    let mut s = open(FailStore::default()).expect("open");
    let reserved = s.reserve(&vote).is_ok();
    s.store_mut().fail_append = true;
    let first = s.sign(&vote);
    s.store_mut().fail_append = false;
    r.check(
        "D16b-signature-line-error-burns-leaf",
        reserved && first == Err(Refusal::Corrupt) && s.sign(&vote) == Err(Refusal::Burned),
        "retry",
    );
    let with = |text: &str| FailStore {
        inner: CrashStore {
            durable: text.as_bytes().to_vec(),
            pending: Vec::new(),
        },
        ..FailStore::default()
    };
    r.check(
        "D17-corrupt-floor-line-fails-closed",
        open(with("F abc\n")).err() == Some(Refusal::Corrupt)
            && open(with("F -1\n")).err() == Some(Refusal::Corrupt),
        "F abc",
    );
    r.check(
        "D17b-highest-floor-line-wins",
        open(with("F 1900\nF 1800\n")).is_ok_and(|mut s| {
            s.sign(&base_intent(Kind::Vote, 1901)) == Err(Refusal::BelowRestoreFloor)
        }),
        "max of F lines",
    );
}

/// The open timeout-parity candidate (4 slots): Arjun's three required vectors.
pub fn parity_cases<S: PqScheme>(r: &mut Report, v: &Validator<S>, dir: &Path) {
    let mut s = DurableSigner::open(&v.pq, &v.ec, RULE4, &dir.join("parity.log")).expect("open");
    let t1 = base_intent(Kind::Timeout, 1797);
    let t2 = Intent {
        gap: t1.gap + 900,
        ..t1
    };
    let t3 = Intent {
        gap: t1.gap + 1800,
        ..t1
    };
    let h1 = s.sign(&t1).expect("t1");
    let ok =
        |i: &Intent, h: &Hybrid| verify_hybrid(&v.pq, &v.vk(), &RULE4, i, h) == Verdict::Accept;
    if S::STATEFUL {
        let wrong = RULE4
            .leaf_for_slot(t1.round, 3 - RULE4.slot(Kind::Timeout, t1.gap))
            .expect("leaf");
        let bad = v.pq.pq_sign(wrong, &t1.msg36(), Kind::Timeout);
        r.check(
            "N1-timeout-wrong-parity-leaf-rejected",
            !ok(
                &t1,
                &Hybrid {
                    pq: bad,
                    ..h1.clone()
                },
            ),
            "parity",
        );
    } else {
        r.na("N1-timeout-wrong-parity-leaf-rejected");
    }
    let h2 = s.sign(&t2);
    r.check(
        "N2-other-gap-other-leaf-accepted",
        ok(&t1, &h1) && h2.is_ok_and(|h| ok(&t2, &h)),
        "other gap",
    );
    r.check(
        "N3-third-timeout-refused",
        s.sign(&t3) == Err(Refusal::LeafUsedForOtherMessage),
        "third",
    );
}

/// The XDPoS quorum of a roster of `n`: `ceil(n * 0.667)` in integers (73 at 108, 41 at 60).
pub fn quorum(n: usize) -> usize {
    (n * 667).div_ceil(1000)
}

/// The reference `GapBlockNumber`: floor a block number to its 900-block window, minus `Gap`,
/// clamped to 0. Its input is a block number, never a round.
pub fn gap_block_number(number: u64, epoch_len: u64, gap_len: u64) -> u64 {
    (number - number % epoch_len).saturating_sub(gap_len)
}

/// Gap a timeout signs, from block numbers as the reference `sendTimeout` does: at a prospective
/// switch, the gap of the next block (`head_number + 1`); otherwise, the gap of the head's switch
/// block. Rounds do not enter: block numbers fall behind rounds at every timeout.
pub fn send_timeout_gap_from_blocks(
    prospective_switch: bool,
    head_number: u64,
    head_switch_number: u64,
    epoch_len: u64,
    gap_len: u64,
) -> Option<u64> {
    let number = if prospective_switch {
        head_number.checked_add(1)?
    } else {
        head_switch_number
    };
    Some(gap_block_number(number, epoch_len, gap_len))
}

/// Rounds before the first block of the lab chain: block numbers run this far behind rounds,
/// as after timeouts, so no lab gap can be read off a round by accident.
pub const LAB_OFFSET: u64 = 53;

/// A lab chain: which block number each round has. Rounds in a skip run (a timeout) make no
/// block, so the lag of block numbers behind rounds only grows, and it can grow inside an epoch.
#[derive(Clone, Copy, Debug)]
pub struct LabChain {
    /// Rounds before the first block.
    pub offset: u64,
    /// `(first round, count)`: runs of rounds without a block, in round order.
    pub skips: &'static [(u64, u64)],
}

impl LabChain {
    /// The default lab chain: a constant lag of [`LAB_OFFSET`].
    pub const FLAT: Self = Self {
        offset: LAB_OFFSET,
        skips: &[],
    };
    /// No lag at all: block numbers equal rounds.
    pub const NO_LAG: Self = Self {
        offset: 0,
        skips: &[],
    };
    /// No lag until round 1050, then 40 rounds without a block: the lag steps up to 40 inside
    /// epoch 1 (rounds 900 to 1799) and stays.
    pub const STEPS_UP: Self = Self {
        offset: 0,
        skips: &[(1050, 40)],
    };
    /// No lag until round 900, then rounds 900 to 904 make no block: the skip run covers the
    /// start of epoch 1, so its switch block is block 900, made in round 905.
    pub const COVERS_START: Self = Self {
        offset: 0,
        skips: &[(900, 5)],
    };

    /// Block number of the head block at `round` (the last block made at or before it).
    pub fn number(&self, round: u64) -> u64 {
        let skipped: u64 = self
            .skips
            .iter()
            .map(|&(first, count)| round.saturating_add(1).saturating_sub(first).min(count))
            .sum();
        round.saturating_sub(self.offset.saturating_add(skipped))
    }

    /// Block number of the first block made at or after `round`. Skip runs start after the
    /// first block, so this is the block after the last one made before `round`.
    pub fn first_number_from(&self, round: u64) -> u64 {
        if round <= self.offset {
            0
        } else {
            self.number(round - 1).saturating_add(1)
        }
    }

    /// The view of a signer whose head is the block of `round`: its epoch, its number, and the
    /// number of its epoch's switch block. The switch block is the first block made at or after
    /// the epoch's first round (XDPoS v2 `isEpochSwitchAtRound`: the parent's round is before
    /// the epoch start), so a skip run over the epoch start moves it later, never earlier. The
    /// engine records that number on the head; the lab derives it from the chain here.
    ///
    /// The epoch is that of `round`, which is the epoch of the head block's own round only when
    /// no skip run is as long as an epoch; a longer run is refused (panics).
    pub fn head(&self, round: u64, epoch_len: u64) -> HeadView {
        assert!(
            self.skips.iter().all(|&(_, count)| count < epoch_len),
            "a skip run must be shorter than an epoch"
        );
        HeadView {
            epoch: Epoch::of_round(round, epoch_len),
            number: self.number(round),
            switch_number: self.first_number_from(round / epoch_len * epoch_len),
        }
    }
}

/// Block number of the default lab chain's block in `round`.
pub fn lab_number(round: u64) -> u64 {
    LabChain::FLAT.number(round)
}

/// A signer's head: its epoch, its block number, and the number of its epoch's switch block.
/// It holds no round, so the gap can only come from the two numbers. Built by
/// [`LabChain::head`]; the fields are private.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeadView {
    epoch: Epoch,
    number: u64,
    switch_number: u64,
}

/// Gap a timeout in `round` signs, for a signer with this head. The reference
/// `isEpochSwitchAtRound` makes it a prospective switch when the head is before the round's
/// epoch start (the round only picks the epoch); the gap then comes from block numbers alone. A
/// round two or more epochs past the head, or before the head's epoch: `None`, the signer
/// refuses (F3).
pub fn send_timeout_gap_in_view(head: HeadView, round: u64, rule: &LeafRule) -> Option<u64> {
    let epoch_len = rule.epoch_len;
    let round_epoch = Epoch::of_round(round, epoch_len);
    if round_epoch < head.epoch || round_epoch > head.epoch.next()? {
        return None;
    }
    send_timeout_gap_from_blocks(
        round_epoch > head.epoch,
        head.number,
        head.switch_number,
        epoch_len,
        rule.gap_len,
    )
}

mod epoch {
    /// A switch epoch: a round divided by the epoch length. Only `of_round` builds one, from a
    /// round and an epoch length; `Epoch(n)` cannot be written outside this module.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    pub struct Epoch(u64);

    impl Epoch {
        pub fn of_round(round: u64, epoch_len: u64) -> Self {
            Self(round / epoch_len)
        }

        /// The epoch after this one; `None` past the last.
        pub fn next(self) -> Option<Self> {
            self.0.checked_add(1).map(Self)
        }
    }
}
pub use epoch::Epoch;

/// The committee that judges a certificate: the one of the given switch epoch.
pub fn committee_for(table: &[(Epoch, Vec<usize>)], epoch: Epoch) -> &[usize] {
    table
        .iter()
        .find(|t| t.0 == epoch)
        .map_or(&[], |t| t.1.as_slice())
}

/// Build a certificate (timeout or vote). Order-independent, in three passes: keep only entries
/// whose hybrid signature verifies for their own intent; then a signer with two different
/// verified messages for one round is ambiguous; then count distinct committee members whose
/// entry has the certificate's round and gap, against `quorum(committee.len())`.
pub fn build_tc<S: PqScheme>(
    v: &[Validator<S>],
    committee: &[usize],
    round: u64,
    gap: u64,
    entries: &[(usize, Intent, Hybrid)],
) -> Result<usize, &'static str> {
    let verified: Vec<(usize, Intent)> = entries
        .iter()
        .filter(|(w, i, h)| {
            v.get(*w)
                .is_some_and(|x| verify_hybrid(&x.pq, &x.vk(), &RULE4, i, h) == Verdict::Accept)
        })
        .map(|(w, i, _)| (*w, *i))
        .collect();
    for (x, (w, i)) in verified.iter().enumerate() {
        let clash = verified[x + 1..]
            .iter()
            .any(|(w2, i2)| w2 == w && i2.round == i.round && i2.msg36() != i.msg36());
        if clash {
            return Err("ambiguous");
        }
    }
    let mut signers: Vec<usize> = verified
        .iter()
        .filter(|(w, i)| committee.contains(w) && i.round == round && i.gap == gap)
        .map(|(w, _)| *w)
        .collect();
    signers.sort_unstable();
    signers.dedup();
    if signers.len() >= quorum(committee.len()) {
        Ok(signers.len())
    } else {
        Err("below quorum")
    }
}

/// Quorum vectors at the rosters named for the load gate: the formula, then a real certificate
/// with `q - 1` valid signers (refused) and `q` (accepted). `v` must hold at least 108.
pub fn quorum_cases<S: PqScheme>(r: &mut Report, v: &[Validator<S>]) {
    for (n, q) in [(108, 73), (89, 60), (73, 49), (72, 49), (60, 41), (41, 28)] {
        r.check(&format!("Q-N{n}-quorum-is-{q}"), quorum(n) == q, "formula");
    }
    let i = base_intent(Kind::Timeout, R_F + 5);
    let leaf = RULE4.leaf(&i).expect("leaf");
    let entries: Vec<(usize, Intent, Hybrid)> = v
        .iter()
        .take(108)
        .enumerate()
        .map(|(w, x)| {
            let h = Hybrid {
                ecdsa: x.ec.sign(&i).to_vec(),
                pq: x.pq.pq_sign(leaf, &i.msg36(), i.kind),
            };
            (w, i, h)
        })
        .collect();
    for n in [108usize, 89, 73, 72, 60, 41] {
        let q = quorum(n);
        let committee: Vec<usize> = (0..n).collect();
        let below = build_tc(v, &committee, i.round, i.gap, &entries[..q - 1]);
        let exact = build_tc(v, &committee, i.round, i.gap, &entries[..q]);
        r.check(
            &format!("Q-N{n}-q-minus-1-refused"),
            below == Err("below quorum"),
            "below",
        );
        r.check(&format!("Q-N{n}-q-accepted"), exact == Ok(q), "exact");
        // A signer's identical entry sent twice counts once: q - 1 distinct signers plus one
        // repeat of the first is still below quorum.
        let mut repeated = entries[..q - 1].to_vec();
        repeated.push(entries[0].clone());
        r.check(
            &format!("Q-N{n}-q-minus-1-plus-duplicate-refused"),
            build_tc(v, &committee, i.round, i.gap, &repeated) == Err("below quorum"),
            "duplicate",
        );
    }
}

/// Timeout fixture F1 to F7 in a lab model of the candidate rule (not the XDPoS engine).
/// Two committees: epoch 1 is validators 0 to 3, epoch 2 is 1 to 4 (`v` needs 5).
/// F8 (two independent clients) and F9 (competing switch blocks) are blocked.
pub fn timeout_fixture<S: PqScheme>(r: &mut Report, v: &[Validator<S>], dir: &Path) {
    let e = RULE4.epoch_len;
    let switch_round = 2 * e; // first round of epoch 2
    let (ep1, ep2) = (Epoch::of_round(e, e), Epoch::of_round(switch_round, e));
    let table = vec![(ep1, vec![0, 1, 2, 3]), (ep2, vec![1, 2, 3, 4])];
    let (e1, e2) = (committee_for(&table, ep1), committee_for(&table, ep2));
    let view = |head_round: u64| LabChain::FLAT.head(head_round, e);
    // Heads as lab-block rounds: the tip of epoch 0, the tip of epoch 1, the epoch-2 switch.
    let (h0, h1, h2) = (e - 1, switch_round - 1, switch_round);
    // One signer: its view is its head, the lab block of `head_round`.
    let sign_in_view =
        |tag: &str, head_round: u64, round: u64, w: usize| -> Option<(usize, Intent, Hybrid)> {
            let gap = send_timeout_gap_in_view(view(head_round), round, &RULE4)?;
            let i = Intent {
                gap,
                epoch: round / e,
                ..base_intent(Kind::Timeout, round)
            };
            let path = dir.join(format!("f-{tag}-{w}.log"));
            let mut s = DurableSigner::open(&v[w].pq, &v[w].ec, RULE4, &path).expect("open");
            Some((w, i, s.sign(&i).expect("sign")))
        };
    let run = |tag: &str, head: u64, round: u64, ws: &[usize]| -> Vec<(usize, Intent, Hybrid)> {
        ws.iter()
            .filter_map(|&w| sign_in_view(tag, head, round, w))
            .collect()
    };
    // F1: the switch block arrives mid-round. Signers 1 and 2 have not seen it (head in epoch
    // 1), signer 3 has (head in epoch 2). Both gap branches must give one message and one leaf,
    // and the certificate forms in both views' committees.
    let (gap_before, gap_after) = (
        send_timeout_gap_in_view(view(h1), switch_round, &RULE4),
        send_timeout_gap_in_view(view(h2), switch_round, &RULE4),
    );
    let mut f1 = run("f1", h1, switch_round, &[1, 2]);
    f1.extend(run("f1", h2, switch_round, &[3]));
    let gap = gap_before.unwrap_or(0);
    let same = f1.len() == 3
        && f1
            .iter()
            .all(|x| x.1.msg36() == f1[0].1.msg36() && RULE4.leaf(&x.1) == RULE4.leaf(&f1[0].1));
    r.check(
        "F1-switch-mid-round-two-views-same-bytes-tc-forms",
        gap_before.is_some()
            && gap_before == gap_after
            && same
            && build_tc(v, e1, switch_round, gap, &f1) == Ok(3)
            && build_tc(v, e2, switch_round, gap, &f1) == Ok(3),
        "F1",
    );
    // F2: no switch block in any view, leader down: every head is in epoch 1, so the applicable
    // committee is epoch 1's, and the round advances. The epoch-2 committee would not form it.
    let f2 = run("f2", h1, switch_round + 1, &[0, 1, 2]);
    let gap2 = send_timeout_gap_in_view(view(h1), switch_round + 1, &RULE4).unwrap_or(0);
    r.check(
        "F2-no-switch-previous-committee-advances",
        build_tc(v, committee_for(&table, ep1), switch_round + 1, gap2, &f2) == Ok(3)
            && build_tc(v, e2, switch_round + 1, gap2, &f2) == Err("below quorum"),
        "F2",
    );
    // F3: a head two epochs behind gets no gap, so the signer refuses; one behind still signs.
    r.check(
        "F3-node-two-epochs-behind-refuses",
        send_timeout_gap_in_view(view(h0), switch_round, &RULE4).is_none()
            && sign_in_view("f3", h0, switch_round, 0).is_none()
            && send_timeout_gap_in_view(view(h1), switch_round, &RULE4).is_some(),
        "F3",
    );
    // F4: a penalised signer's valid timeout never raises the count.
    let penalised: Vec<usize> = e1.iter().copied().filter(|w| *w != 0).collect();
    let f4 = run("f4", h1, switch_round + 2, &[0, 1, 2, 3]);
    let gap4 = send_timeout_gap_in_view(view(h1), switch_round + 2, &RULE4).unwrap_or(0);
    let with = build_tc(v, &penalised, switch_round + 2, gap4, &f4);
    let without = build_tc(v, &penalised, switch_round + 2, gap4, &f4[1..]);
    r.check(
        "F4-penalised-signer-dropped",
        with == Ok(3) && with == without,
        "F4",
    );
    // F5: F1 and F2 again after a clean restart: same bytes and verdicts from stored evidence.
    let mut f1b = run("f1", h1, switch_round, &[1, 2]);
    f1b.extend(run("f1", h2, switch_round, &[3]));
    let f2b = run("f2", h1, switch_round + 1, &[0, 1, 2]);
    let same_bytes = f1b.iter().zip(&f1).all(|(x, y)| x.2 == y.2)
        && f2b.iter().zip(&f2).all(|(x, y)| x.2 == y.2);
    let same_verdicts = build_tc(v, e1, switch_round, gap, &f1b)
        == build_tc(v, e1, switch_round, gap, &f1)
        && build_tc(v, e1, switch_round + 1, gap2, &f2b)
            == build_tc(v, e1, switch_round + 1, gap2, &f2);
    r.check(
        "F5-restart-same-verdict",
        same_bytes && same_verdicts && f1b.len() == 3,
        "F5",
    );
    // F6: one timeout under two contexts is not counted; one signer with two gaps is ambiguous.
    let wrong_ctx = build_tc(v, e1, switch_round, gap + e, &f1);
    let mut s1 =
        DurableSigner::open(&v[1].pq, &v[1].ec, RULE4, &dir.join("f-f6-1.log")).expect("open");
    let alt = Intent {
        gap: gap + e,
        ..f1[0].1
    };
    let mut dup = f1.clone();
    dup.push((1, alt, s1.sign(&alt).expect("other parity leaf")));
    r.check(
        "F6-two-contexts-rejected",
        wrong_ctx == Err("below quorum")
            && build_tc(v, e1, switch_round, gap, &dup) == Err("ambiguous"),
        "F6",
    );
    // F6b: an unsigned junk entry naming a signer changes nothing, wherever it sits.
    let junk = (
        1,
        alt,
        Hybrid {
            ecdsa: vec![0; 65],
            pq: vec![0; f1[0].2.pq.len()],
        },
    );
    let mut junk_first = vec![junk.clone()];
    junk_first.extend(f1.iter().cloned());
    let mut junk_last = f1.clone();
    junk_last.push(junk);
    r.check(
        "F6b-junk-entry-order-independent",
        build_tc(v, e1, switch_round, gap, &junk_first) == Ok(3)
            && build_tc(v, e1, switch_round, gap, &junk_last) == Ok(3),
        "F6b",
    );
    // F6c: one signer's timeouts for two different rounds are not ambiguous.
    let mut two_rounds = f1.clone();
    two_rounds.extend(f2.iter().filter(|x| x.0 == 1).cloned());
    r.check(
        "F6c-two-rounds-same-signer-not-ambiguous",
        two_rounds.len() == 4 && build_tc(v, e1, switch_round, gap, &two_rounds) == Ok(3),
        "F6c",
    );
    // F7: a QC formed in epoch 1 (signers 0, 1, 2) is judged by its own epoch's committee and
    // stays valid after the switch; the epoch-2 committee would refuse it.
    let vote = base_intent(Kind::Vote, switch_round - 1);
    let qc: Vec<(usize, Intent, Hybrid)> = [0usize, 1, 2]
        .iter()
        .map(|&w| {
            let path = dir.join(format!("f-f7-{w}.log"));
            let mut s = DurableSigner::open(&v[w].pq, &v[w].ec, RULE4, &path).expect("open");
            (w, vote, s.sign(&vote).expect("vote"))
        })
        .collect();
    let qc_epoch = Epoch::of_round(vote.round, e);
    r.check(
        "F7-pre-switch-qc-still-valid",
        build_tc(
            v,
            committee_for(&table, qc_epoch),
            vote.round,
            vote.gap,
            &qc,
        ) == Ok(3)
            && build_tc(v, e2, vote.round, vote.gap, &qc) == Err("below quorum"),
        "F7",
    );
    r.blocked(
        "F8-two-independent-clients",
        "closes only with a second, independently written implementation (not a copy of this file) that reads testdata/*.tsv and gives byte-equal msg36 rows and equal accept/refuse verdicts for every case, with both run transcripts; one implementation exists",
    );
    r.blocked(
        "F9-competing-switch-blocks",
        "closes only with a source read of the reference client's switch-block committee derivation (file and line, pinned tag) and a vector with two competing switch blocks at one epoch showing one signer set or a refusal, for both candidates; also the evidence T2/B4 needs; not read, no vector",
    );
}

/// Profile id of the round-only timeout form (candidate, 12 Dec 2026 review, Q-B). The legacy
/// form keeps the profile id of [`base_intent`].
pub const ROUND_ONLY_PROFILE: u32 = 2;

/// The round-only timeout: domain tag, kind, chain id, genesis, fork id, profile id and round.
/// Every field a signer reads from its head view (epoch, gap, key-set version and hash, payload)
/// is zero, so two head views in one round sign the same bytes.
pub fn round_only_timeout(i: &Intent) -> Intent {
    Intent {
        kind: Kind::Timeout,
        profile_id: ROUND_ONLY_PROFILE,
        epoch: 0,
        gap: 0,
        keyset_version: 0,
        keyset_hash: [0; 32],
        payload: [0; 32],
        ..*i
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeoutForm {
    Legacy,
    RoundOnly,
}

/// Which timeout form a round accepts: legacy below `boundary`, round-only from it on.
#[derive(Clone, Copy, Debug)]
pub struct TimeoutForms {
    pub boundary: u64,
    pub legacy_profile: u32,
}

impl TimeoutForms {
    pub fn allowed(&self, round: u64) -> TimeoutForm {
        if round < self.boundary {
            TimeoutForm::Legacy
        } else {
            TimeoutForm::RoundOnly
        }
    }

    /// The form of a timeout intent; `None` for another kind or a malformed round-only form.
    pub fn form_of(&self, i: &Intent) -> Option<TimeoutForm> {
        if i.kind != Kind::Timeout {
            return None;
        }
        if *i == round_only_timeout(i) {
            return Some(TimeoutForm::RoundOnly);
        }
        (i.profile_id == self.legacy_profile).then_some(TimeoutForm::Legacy)
    }

    pub fn admissible(&self, i: &Intent) -> bool {
        self.form_of(i) == Some(self.allowed(i.round))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    Accepted,
    Duplicate,
    WrongForm,
    Conflict,
}

/// One slot per (signer, round), shared by both forms. A message in the form the round does not
/// accept takes no slot; a second, different message in a taken slot is a conflict.
#[derive(Default)]
pub struct TimeoutSlots {
    seen: Vec<(usize, u64, Msg36)>,
}

impl TimeoutSlots {
    pub fn admit(&mut self, forms: &TimeoutForms, signer: usize, i: &Intent) -> Admit {
        if !forms.admissible(i) {
            return Admit::WrongForm;
        }
        let m = i.msg36();
        match self.seen.iter().find(|s| s.0 == signer && s.1 == i.round) {
            Some(s) if s.2 == m => Admit::Duplicate,
            Some(_) => Admit::Conflict,
            None => {
                self.seen.push((signer, i.round, m));
                Admit::Accepted
            }
        }
    }
}

/// A timeout certificate under the boundary rule, stride 3 (T2: the round alone picks the
/// committee). The verifier takes the committee of `Epoch::of_round(round)` from `table`; no head
/// view and no signed gap enters. An epoch with no committee, or a committee that lists one
/// address twice, refuses the certificate. Any entry for another round or in a form its round
/// does not accept refuses the whole certificate (no mixed-form certificate). Then entries whose
/// hybrid signature verifies take slots; a conflict is ambiguous; committee members (distinct
/// addresses, checked above) are counted against `quorum(committee.len())`.
pub fn build_tc_forms<S: PqScheme>(
    forms: &TimeoutForms,
    v: &[Validator<S>],
    table: &[(Epoch, Vec<usize>)],
    round: u64,
    entries: &[(usize, Intent, Hybrid)],
) -> Result<usize, &'static str> {
    let committee = committee_for(table, Epoch::of_round(round, RULE3.epoch_len));
    if committee.is_empty() {
        return Err("no-committee");
    }
    let mut members = Vec::with_capacity(committee.len());
    for w in committee {
        members.push(eth_address(&v.get(*w).ok_or("unknown-member")?.vk()));
    }
    members.sort_unstable();
    if members.windows(2).any(|p| p[0] == p[1]) {
        return Err("duplicate-member");
    }
    if entries.iter().any(|(_, i, _)| i.round != round) {
        return Err("wrong-round");
    }
    if entries.iter().any(|(_, i, _)| !forms.admissible(i)) {
        return Err("wrong-form");
    }
    let mut slots = TimeoutSlots::default();
    let mut signers = Vec::new();
    for (w, i, h) in entries {
        let verified = v
            .get(*w)
            .is_some_and(|x| verify_hybrid(&x.pq, &x.vk(), &RULE3, i, h) == Verdict::Accept);
        if !verified {
            continue;
        }
        match slots.admit(forms, *w, i) {
            Admit::Conflict => return Err("ambiguous"),
            Admit::Accepted if committee.contains(w) => signers.push(*w),
            _ => {}
        }
    }
    if signers.len() >= quorum(committee.len()) {
        Ok(signers.len())
    } else {
        Err("below quorum")
    }
}

/// The registration proof of possession: signed at leaf 0, bound to the XDC domain tag, the
/// chain id, genesis and fork id, and to the owner and the post-quantum public key.
pub fn pop_intent(chain_id: u64, owner: [u8; 20], pq_pk: &[u8]) -> Intent {
    let mut bound = owner.to_vec();
    bound.extend_from_slice(pq_pk);
    Intent {
        kind: Kind::Pop,
        round: 0,
        epoch: 0,
        gap: 0,
        keyset_version: 0,
        keyset_hash: [0; 32],
        payload: keccak(&bound),
        chain_id,
        ..base_intent(Kind::Vote, R_F)
    }
}

/// Verifies a proof of possession for `owner`: the owner must be the address of the classical
/// key that signed, the intent must bind that owner and this post-quantum key, both halves must
/// verify over the rebuilt bytes, and for a stateful scheme the carried leaf must be 0.
pub fn verify_pop<S: PqScheme>(
    s: &S,
    vk: &VerifyingKey,
    owner: [u8; 20],
    i: &Intent,
    h: &Hybrid,
) -> Verdict {
    if i.kind != Kind::Pop {
        return Verdict::Reject("not-pop");
    }
    if eth_address(vk) != owner {
        return Verdict::Reject("owner-not-signer");
    }
    if i.payload != pop_intent(i.chain_id, owner, &s.pk_bytes()).payload {
        return Verdict::Reject("binding");
    }
    if !Classical::verify(vk, i, &h.ecdsa) {
        return Verdict::Reject("ecdsa");
    }
    match s.pq_verify(&i.msg36(), i.kind, &h.pq) {
        None => Verdict::Reject("pq"),
        Some(carried) if S::STATEFUL && carried != Some(0) => Verdict::Reject("leaf-not-zero"),
        Some(_) => Verdict::Accept,
    }
}

/// Candidate (12 Dec 2026 review), Q-B and Q-C, none decided: the round-only timeout
/// form, the boundary and slot rules (T1), the committee from the round (T2), the head-change
/// resend, and the leaf-0 proof of possession. `v` needs 8.
pub fn round_only_cases<S: PqScheme>(r: &mut Report, v: &[Validator<S>], dir: &Path) {
    let e = EPOCH_LEN;
    let boundary = 2 * e;
    let forms = TimeoutForms {
        boundary,
        legacy_profile: base_intent(Kind::Timeout, boundary).profile_id,
    };
    let base = base_intent(Kind::Timeout, boundary);
    let ro = round_only_timeout(&base);

    let view_fields: [(&str, Intent); 5] = [
        (
            "epoch",
            Intent {
                epoch: base.epoch + 1,
                ..base
            },
        ),
        (
            "gap",
            Intent {
                gap: base.gap + GAP_LEN,
                ..base
            },
        ),
        (
            "keyset-version",
            Intent {
                keyset_version: base.keyset_version + 1,
                ..base
            },
        ),
        (
            "keyset-hash",
            Intent {
                keyset_hash: [0x23; 32],
                ..base
            },
        ),
        (
            "payload",
            Intent {
                payload: [0x44; 32],
                ..base
            },
        ),
    ];
    for (name, x) in view_fields {
        r.check(
            &format!("RO-zeroes-{name}"),
            x.msg36() != base.msg36() && round_only_timeout(&x).msg36() == ro.msg36(),
            "a head-view field changes the round-only bytes",
        );
    }
    let context_fields: [(&str, Intent); 4] = [
        (
            "chain-id",
            Intent {
                chain_id: base.chain_id + 1,
                ..base
            },
        ),
        (
            "genesis",
            Intent {
                genesis: [0x10; 32],
                ..base
            },
        ),
        (
            "fork-id",
            Intent {
                fork_id: base.fork_id + 1,
                ..base
            },
        ),
        (
            "round",
            Intent {
                round: base.round + 1,
                ..base
            },
        ),
    ];
    for (name, x) in context_fields {
        r.check(
            &format!("RO-keeps-{name}"),
            round_only_timeout(&x).msg36() != ro.msg36(),
            "a context field is not signed",
        );
    }
    r.check(
        "RO-trailer-is-timeout-and-profile-marks-form",
        trailer_ok(&ro.msg36(), Kind::Timeout)
            && ro.profile_id == ROUND_ONLY_PROFILE
            && ro.profile_id != forms.legacy_profile
            && forms.form_of(&ro) == Some(TimeoutForm::RoundOnly)
            && forms.form_of(&base) == Some(TimeoutForm::Legacy)
            && forms.form_of(&Intent { gap: 1, ..ro }).is_none(),
        "form marker",
    );

    // Head change inside one round: the same round seen from two forks with different block
    // lags, so the reference gap differs. Legacy: two messages for one leaf. Round-only: one.
    let (fa, fb) = (
        LabChain::FLAT.head(boundary, e),
        LabChain::NO_LAG.head(boundary, e),
    );
    let gap_a = send_timeout_gap_in_view(fa, boundary, &RULE3);
    let gap_b = send_timeout_gap_in_view(fb, boundary, &RULE3);
    let in_view = |gap: u64, keyset: u8| Intent {
        gap,
        keyset_hash: [keyset; 32],
        ..base
    };
    match (gap_a, gap_b) {
        (Some(ga), Some(gb)) if ga != gb => {
            let (la, lb) = (in_view(ga, 0x22), in_view(gb, 0x23));
            let path = dir.join(format!("ro-legacy-{}.log", S::NAME));
            let mut s = DurableSigner::open(&v[0].pq, &v[0].ec, RULE3, &path).expect("open");
            r.check(
                "RO-head-change-legacy-second-message-refused",
                s.sign(&la).is_ok() && s.sign(&lb) == Err(Refusal::LeafUsedForOtherMessage),
                "legacy form signs two messages at one leaf",
            );
            let path = dir.join(format!("ro-round-only-{}.log", S::NAME));
            let mut s = DurableSigner::open(&v[0].pq, &v[0].ec, RULE3, &path).expect("open");
            let first = s.sign(&round_only_timeout(&la));
            let resend = s.sign(&round_only_timeout(&lb));
            r.check(
                "RO-head-change-resend-byte-identical",
                first.is_ok() && first == resend,
                "round-only resend differs",
            );
            drop(s);
            let mut s = DurableSigner::open(&v[0].pq, &v[0].ec, RULE3, &path).expect("reopen");
            r.check(
                "RO-resend-after-restart-byte-identical",
                first.is_ok()
                    && s.sign(&round_only_timeout(&lb)) == first
                    && s.sign(&round_only_timeout(&Intent {
                        fork_id: base.fork_id + 1,
                        ..base
                    })) == Err(Refusal::LeafUsedForOtherMessage),
                "round-only resend after a restart differs, or a second message was signed",
            );
        }
        _ => r.check(
            "RO-head-change-views-differ",
            false,
            "the two views must give different gaps",
        ),
    }

    // T1: one boundary round, one slot per (signer, round) across both forms.
    let legacy_before = base_intent(Kind::Timeout, boundary - 1);
    let ro_before = round_only_timeout(&legacy_before);
    r.check(
        "T1-boundary-picks-form",
        forms.allowed(boundary - 1) == TimeoutForm::Legacy
            && forms.allowed(boundary) == TimeoutForm::RoundOnly,
        "boundary",
    );
    let mut slots = TimeoutSlots::default();
    r.check(
        "T1-before-boundary-legacy-only",
        slots.admit(&forms, 0, &ro_before) == Admit::WrongForm
            && slots.admit(&forms, 0, &legacy_before) == Admit::Accepted,
        "before the boundary",
    );
    r.check(
        "T1-at-boundary-round-only-only",
        slots.admit(&forms, 0, &base) == Admit::WrongForm
            && slots.admit(&forms, 0, &ro) == Admit::Accepted
            && slots.admit(&forms, 0, &ro) == Admit::Duplicate,
        "at the boundary",
    );
    r.check(
        "T1-second-message-in-slot-conflicts",
        slots.admit(
            &forms,
            0,
            &round_only_timeout(&Intent {
                fork_id: base.fork_id + 1,
                ..base
            }),
        ) == Admit::Conflict,
        "second message",
    );
    let path = dir.join(format!("ro-t1-{}.log", S::NAME));
    let mut s = DurableSigner::open(&v[1].pq, &v[1].ec, RULE3, &path).expect("open");
    r.check(
        "T1-signer-both-forms-share-one-leaf",
        s.sign(&ro).is_ok() && s.sign(&base) == Err(Refusal::LeafUsedForOtherMessage),
        "the two forms take two leaves",
    );

    // Certificates: committee 0 to 3 in epochs 1 and 2, quorum 3.
    let (ep1, ep2) = (
        Epoch::of_round(boundary - 1, e),
        Epoch::of_round(boundary, e),
    );
    let committee = vec![(ep1, vec![0usize, 1, 2, 3]), (ep2, vec![0usize, 1, 2, 3])];
    let entry = |w: usize, i: Intent| -> (usize, Intent, Hybrid) {
        let leaf = RULE3.leaf(&i).expect("leaf");
        let h = Hybrid {
            ecdsa: v[w].ec.sign(&i).to_vec(),
            pq: v[w].pq.pq_sign(leaf, &i.msg36(), i.kind),
        };
        (w, i, h)
    };
    let all_ro: Vec<_> = (0..3).map(|w| entry(w, ro)).collect();
    r.check(
        "T1-tc-round-only-at-boundary-accepted",
        build_tc_forms(&forms, v, &committee, boundary, &all_ro) == Ok(3),
        "round-only certificate",
    );
    let mut mixed = all_ro.clone();
    mixed.push(entry(3, base));
    r.check(
        "T1-tc-mixed-forms-refused",
        build_tc_forms(&forms, v, &committee, boundary, &mixed) == Err("wrong-form"),
        "mixed certificate",
    );
    let all_legacy_before: Vec<_> = (0..3).map(|w| entry(w, legacy_before)).collect();
    r.check(
        "T1-tc-legacy-before-boundary-accepted",
        build_tc_forms(&forms, v, &committee, boundary - 1, &all_legacy_before) == Ok(3),
        "legacy certificate",
    );
    let all_ro_before: Vec<_> = (0..3).map(|w| entry(w, ro_before)).collect();
    r.check(
        "T1-tc-round-only-before-boundary-refused",
        build_tc_forms(&forms, v, &committee, boundary - 1, &all_ro_before) == Err("wrong-form"),
        "early round-only certificate",
    );
    r.check(
        "T1-tc-wrong-round-refused",
        build_tc_forms(&forms, v, &committee, boundary + 1, &all_ro) == Err("wrong-round"),
        "certificate for another round",
    );
    let mut outsider = all_ro[..2].to_vec();
    outsider.push(entry(3, ro));
    r.check(
        "T1-tc-counts-committee-members-only",
        build_tc_forms(&forms, v, &[(ep2, vec![0usize, 1, 2])], boundary, &outsider)
            == Err("below quorum"),
        "a signer outside the committee was counted",
    );
    let vote_at = base_intent(Kind::Vote, boundary - 1);
    r.check(
        "T1-other-kinds-have-no-timeout-form",
        forms.form_of(&vote_at).is_none()
            && TimeoutSlots::default().admit(&forms, 0, &vote_at) == Admit::WrongForm,
        "a vote was admitted as a timeout",
    );
    let mut twice = all_ro[..2].to_vec();
    twice.push(entry(
        0,
        round_only_timeout(&Intent {
            fork_id: base.fork_id + 1,
            ..base
        }),
    ));
    r.check(
        "T1-tc-signer-two-messages-ambiguous",
        build_tc_forms(&forms, v, &committee, boundary, &twice) == Err("ambiguous"),
        "two messages from one signer",
    );

    // T2: the verifier takes the committee from the round's epoch, not from a head view or a
    // signed gap. Epoch 1 has members 0 to 3, epoch 2 members 4 to 7.
    let split = vec![(ep1, vec![0usize, 1, 2, 3]), (ep2, vec![4usize, 5, 6, 7])];
    let new_ro: Vec<_> = (4..7).map(|w| entry(w, ro)).collect();
    r.check(
        "T2-boundary-round-judged-by-new-epoch",
        build_tc_forms(&forms, v, &split, boundary, &new_ro) == Ok(3)
            && build_tc_forms(&forms, v, &split, boundary, &all_ro) == Err("below quorum"),
        "the first round of epoch 2 was judged by epoch 1",
    );
    let old_legacy: Vec<_> = (4..7).map(|w| entry(w, legacy_before)).collect();
    r.check(
        "T2-last-round-judged-by-old-epoch",
        build_tc_forms(&forms, v, &split, boundary - 1, &all_legacy_before) == Ok(3)
            && build_tc_forms(&forms, v, &split, boundary - 1, &old_legacy) == Err("below quorum"),
        "the last round of epoch 1 was judged by epoch 2",
    );
    r.check(
        "T2-epoch-without-committee-refused",
        build_tc_forms(&forms, v, &split[..1], boundary, &new_ro) == Err("no-committee"),
        "a round with no committee formed a certificate",
    );
    r.check(
        "T2-duplicate-address-refused",
        build_tc_forms(
            &forms,
            v,
            &[(ep2, vec![0usize, 0, 1, 2])],
            boundary,
            &all_ro,
        ) == Err("duplicate-member")
            && build_tc_forms(
                &forms,
                v,
                &[(ep2, vec![0usize, 1, 2, 9999])],
                boundary,
                &all_ro,
            ) == Err("unknown-member"),
        "a committee listing one address twice was used",
    );
    let mut repeated = all_ro[..2].to_vec();
    repeated.push(entry(0, ro));
    r.check(
        "T2-repeated-entry-counts-once",
        build_tc_forms(&forms, v, &committee, boundary, &repeated) == Err("below quorum"),
        "one signer was counted twice",
    );

    // Q-C: the leaf-0 proof of possession, one key per network. The owner is the address of
    // the classical key that signs it.
    let owner = eth_address(&v[2].vk());
    let pk = v[2].pq.pk_bytes();
    let (pop_a, pop_b) = (pop_intent(50, owner, &pk), pop_intent(51, owner, &pk));
    let path = dir.join(format!("pop-{}.log", S::NAME));
    let mut s = DurableSigner::open(&v[2].pq, &v[2].ec, RULE3, &path).expect("open");
    let first = s.sign(&pop_a);
    r.check(
        "POP-leaf-zero-verifies",
        first
            .as_ref()
            .is_ok_and(|h| verify_pop(&v[2].pq, &v[2].vk(), owner, &pop_a, h) == Verdict::Accept),
        "proof of possession",
    );
    r.check(
        "POP-resend-original-bytes",
        first.is_ok() && s.sign(&pop_a) == first,
        "resend differs",
    );
    r.check(
        "POP-second-chain-refused",
        s.sign(&pop_b) == Err(Refusal::LeafUsedForOtherMessage),
        "a second leaf-0 message was signed",
    );
    drop(s);
    let mut s = DurableSigner::open(&v[2].pq, &v[2].ec, RULE3, &path).expect("reopen");
    r.check(
        "POP-after-restart-same-bytes-other-refused",
        s.sign(&pop_a) == first && s.sign(&pop_b) == Err(Refusal::LeafUsedForOtherMessage),
        "restart",
    );
    if S::STATEFUL {
        let off_leaf = Hybrid {
            ecdsa: v[2].ec.sign(&pop_a).to_vec(),
            pq: v[2].pq.pq_sign(5, &pop_a.msg36(), Kind::Pop),
        };
        r.check(
            "POP-other-leaf-refused",
            verify_pop(&v[2].pq, &v[2].vk(), owner, &pop_a, &off_leaf)
                == Verdict::Reject("leaf-not-zero"),
            "a proof at a leaf other than 0 verified",
        );
    } else {
        r.na("POP-other-leaf-refused");
    }
    let vote = base_intent(Kind::Vote, R_F);
    let vote_h = entry(2, vote).2;
    r.check(
        "POP-verifier-refuses-other-kinds",
        verify_pop(&v[2].pq, &v[2].vk(), owner, &vote, &vote_h) == Verdict::Reject("not-pop"),
        "a vote verified as a proof of possession",
    );
    r.check(
        "POP-ecdsa-half-required",
        first.as_ref().is_ok_and(|h| {
            let bad = Hybrid {
                ecdsa: v[3].ec.sign(&pop_a).to_vec(),
                pq: h.pq.clone(),
            };
            verify_pop(&v[2].pq, &v[2].vk(), owner, &pop_a, &bad) == Verdict::Reject("ecdsa")
        }),
        "a proof with another owner's ECDSA half verified",
    );
    let other_owner = eth_address(&v[3].vk());
    let pop_other = pop_intent(50, other_owner, &pk);
    let signed_by_2 = Hybrid {
        ecdsa: v[2].ec.sign(&pop_other).to_vec(),
        pq: v[2].pq.pq_sign(0, &pop_other.msg36(), Kind::Pop),
    };
    r.check(
        "POP-owner-must-be-signer",
        verify_pop(&v[2].pq, &v[2].vk(), other_owner, &pop_other, &signed_by_2)
            == Verdict::Reject("owner-not-signer")
            && first.as_ref().is_ok_and(|h| {
                verify_pop(&v[2].pq, &v[2].vk(), [0xaa; 20], &pop_a, h)
                    == Verdict::Reject("owner-not-signer")
            }),
        "a proof naming an owner other than its classical signer verified",
    );
    let claims_other_key = pop_intent(50, owner, &v[3].pq.pk_bytes());
    let signed_with_own_key = Hybrid {
        ecdsa: v[2].ec.sign(&claims_other_key).to_vec(),
        pq: v[2].pq.pq_sign(0, &claims_other_key.msg36(), Kind::Pop),
    };
    r.check(
        "POP-binds-the-verified-key",
        verify_pop(
            &v[2].pq,
            &v[2].vk(),
            owner,
            &claims_other_key,
            &signed_with_own_key,
        ) == Verdict::Reject("binding"),
        "a proof naming another post-quantum key verified with this key",
    );
    r.check(
        "POP-address-kat",
        hex(&eth_address(
            SigningKey::from_bytes(
                &{
                    let mut k = [0u8; 32];
                    k[31] = 1;
                    k
                }
                .into(),
            )
            .expect("scalar")
            .verifying_key(),
        )) == "7e5f4552091a69125d5dfcb7b8c2659029395bdf",
        "the address of private key 1",
    );
    for other in [Kind::Vote, Kind::Timeout, Kind::Seal] {
        let as_other = Intent {
            kind: other,
            ..pop_a
        };
        let h = Hybrid {
            ecdsa: v[2].ec.sign(&as_other).to_vec(),
            pq: v[2].pq.pq_sign(0, &as_other.msg36(), other),
        };
        r.check(
            &format!("POP-other-domain-tag-refused-{}", other.code()),
            verify_pop(&v[2].pq, &v[2].vk(), owner, &pop_a, &h) != Verdict::Accept,
            "a signature under another domain tag verified as a proof of possession",
        );
    }
    r.check(
        "POP-has-no-consensus-leaf",
        RULE3.leaf(&pop_a) == Err(LeafError::UnassignedSlot)
            && RULE4.leaf(&pop_a) == Err(LeafError::UnassignedSlot),
        "the leaf rule gives a proof of possession a leaf",
    );
    let forged = dir.join(format!("pop-forged-{}.log", S::NAME));
    std::fs::write(
        &forged,
        format!(
            "R 0 {}\nS 0 {}\n",
            hex(&vote.msg36()),
            hex(&v[2].pq.pq_sign(0, &vote.msg36(), Kind::Vote))
        ),
    )
    .expect("write log");
    r.check(
        "POP-slot-zero-holds-only-pop",
        DurableSigner::open(&v[2].pq, &v[2].ec, RULE3, &forged).err() == Some(Refusal::Corrupt),
        "a consensus message at leaf 0 was loaded",
    );
    let bound_elsewhere: [(&str, Intent); 6] = [
        ("chain-id", pop_b),
        (
            "genesis",
            Intent {
                genesis: [0x10; 32],
                ..pop_a
            },
        ),
        ("owner", pop_intent(50, [0xab; 20], &pk)),
        ("key", pop_intent(50, owner, &v[3].pq.pk_bytes())),
        (
            "fork-id",
            Intent {
                fork_id: pop_a.fork_id + 1,
                ..pop_a
            },
        ),
        (
            "profile-id",
            Intent {
                profile_id: pop_a.profile_id + 1,
                ..pop_a
            },
        ),
    ];
    for (name, x) in bound_elsewhere {
        r.check(
            &format!("POP-bound-to-{name}"),
            first
                .as_ref()
                .is_ok_and(|h| verify_pop(&v[2].pq, &v[2].vk(), owner, &x, h) != Verdict::Accept),
            "a proof verified for another binding",
        );
    }
    r.check(
        "POP-is-not-consensus",
        first.as_ref().is_ok_and(|h| {
            verify_hybrid(&v[2].pq, &v[2].vk(), &RULE3, &pop_a, h) != Verdict::Accept
        }) && Kind::from_code(pop_a.msg36()[35]).is_none()
            && Kind::ALL
                .iter()
                .all(|&k| RULE3.leaf(&base_intent(k, R_F)).is_ok_and(|l| l >= 1)),
        "a proof of possession counts as a consensus message",
    );
    review_closure_cases(r, v, dir);
}

/// Cases that close the gaps found in the 12 Dec 2026 review of the candidate: one distinct
/// timeout message per signer and round across an epoch change and under leaf rule 4, duplicate
/// addresses, an all-legacy certificate at or after the boundary, a swapped half for each new
/// kind, proof of possession across kinds, and the key range in the log header. `v` needs 8.
pub fn review_closure_cases<S: PqScheme>(r: &mut Report, v: &[Validator<S>], dir: &Path) {
    let boundary = 2 * EPOCH_LEN;
    let forms = TimeoutForms {
        boundary,
        legacy_profile: base_intent(Kind::Timeout, boundary).profile_id,
    };
    let base = base_intent(Kind::Timeout, boundary);
    let ro = round_only_timeout(&base);
    let alt = Intent {
        fork_id: base.fork_id + 1,
        ..base
    };

    // Q-B (a): two views of one round that sit on both sides of an epoch change, epoch field set.
    let gap_a =
        send_timeout_gap_in_view(LabChain::FLAT.head(boundary, EPOCH_LEN), boundary, &RULE3);
    let gap_b =
        send_timeout_gap_in_view(LabChain::NO_LAG.head(boundary, EPOCH_LEN), boundary, &RULE3);
    let (ga, gb) = (gap_a.unwrap_or(0), gap_b.unwrap_or(0));
    let ep2 = Epoch::of_round(boundary, EPOCH_LEN);
    let la = Intent {
        epoch: boundary / EPOCH_LEN - 1,
        gap: ga,
        ..base
    };
    let lb = Intent {
        epoch: boundary / EPOCH_LEN,
        gap: gb,
        ..base
    };
    let path = dir.join(format!("gap-epoch-legacy-{}.log", S::NAME));
    let mut s = DurableSigner::open(&v[4].pq, &v[4].ec, RULE3, &path).expect("open");
    r.check(
        "Q-B-epoch-cross-legacy-second-message-refused",
        gap_a.is_some()
            && gap_b.is_some()
            && la.epoch != lb.epoch
            && la.msg36() != lb.msg36()
            && s.sign(&la).is_ok()
            && s.sign(&lb) == Err(Refusal::LeafUsedForOtherMessage),
        "a legacy timeout with another epoch field was signed at the same leaf",
    );
    let path = dir.join(format!("gap-epoch-ro-{}.log", S::NAME));
    let mut s = DurableSigner::open(&v[4].pq, &v[4].ec, RULE3, &path).expect("open");
    let first = s.sign(&round_only_timeout(&la));
    r.check(
        "Q-B-epoch-cross-round-only-resend-byte-identical",
        first.is_ok()
            && round_only_timeout(&la) == round_only_timeout(&lb)
            && s.sign(&round_only_timeout(&lb)) == first,
        "the round-only resend from the other side of the epoch change differs",
    );
    drop(s);
    let mut s = DurableSigner::open(&v[4].pq, &v[4].ec, RULE3, &path).expect("reopen");
    r.check(
        "Q-B-epoch-cross-round-only-resend-after-restart",
        first.is_ok()
            && s.sign(&round_only_timeout(&lb)) == first
            && s.sign(&round_only_timeout(&alt)) == Err(Refusal::LeafUsedForOtherMessage),
        "the round-only resend after a restart differs, or a second message was signed",
    );

    // Q-B (c): the same property under leaf rule 4. Round-only alone is one message; across the
    // two forms the rule-4 leaf depends on the gap, so the forms can take different leaves.
    let legacy_odd = Intent {
        gap: GAP_LEN,
        ..base
    };
    let path = dir.join(format!("gap-rule4-ro-{}.log", S::NAME));
    let mut s = DurableSigner::open(&v[5].pq, &v[5].ec, RULE4, &path).expect("open");
    let first = s.sign(&round_only_timeout(&la));
    r.check(
        "Q-B-rule4-round-only-resend-byte-identical",
        first.is_ok()
            && s.sign(&round_only_timeout(&lb)) == first
            && s.sign(&round_only_timeout(&alt)) == Err(Refusal::LeafUsedForOtherMessage),
        "under rule 4 the round-only resend differs, or a second round-only message was signed",
    );
    drop(s);
    let mut s = DurableSigner::open(&v[5].pq, &v[5].ec, RULE4, &path).expect("reopen");
    r.check(
        "Q-B-rule4-round-only-resend-after-restart",
        first.is_ok() && s.sign(&round_only_timeout(&lb)) == first,
        "under rule 4 the round-only resend after a restart differs",
    );
    r.check(
        "Q-B-rule4-forms-take-different-leaves",
        RULE4.leaf(&ro).is_ok()
            && RULE4.leaf(&legacy_odd).is_ok()
            && RULE4.leaf(&ro) != RULE4.leaf(&legacy_odd)
            && RULE3.leaf(&ro) == RULE3.leaf(&legacy_odd),
        "the rule-4 leaves of the two forms are equal (nothing to record)",
    );
    let path = dir.join(format!("gap-rule4-cross-{}.log", S::NAME));
    let mut s = DurableSigner::open(&v[5].pq, &v[5].ec, RULE4, &path).expect("open");
    let both = s.sign(&ro).is_ok() && s.sign(&legacy_odd).is_ok();
    if both {
        r.blocked(
            "Q-B-rule4-one-slot-per-signer-round-across-forms",
            "FAIL-EXPECTED: under rule 4 a legacy timeout with an odd gap index takes slot 2 and the round-only timeout (gap 0) slot 1, so one signer log holds two different timeouts for one round and both sign; only the boundary form check refuses one of them at a verifier; a fix changes the candidate leaf rule, not contained here",
        );
    } else {
        r.check("Q-B-rule4-one-slot-per-signer-round-across-forms", true, "");
    }

    // Certificates: duplicate address, all-legacy at and after the boundary.
    let committee = vec![(ep2, vec![0usize, 1, 2, 3])];
    let entry = |w: usize, i: Intent| -> (usize, Intent, Hybrid) {
        let leaf = RULE3.leaf(&i).expect("leaf");
        let h = Hybrid {
            ecdsa: v[w].ec.sign(&i).to_vec(),
            pq: v[w].pq.pq_sign(leaf, &i.msg36(), i.kind),
        };
        (w, i, h)
    };
    let mut dup = vec![entry(0, ro), entry(0, ro)];
    dup.extend((1..3).map(|w| entry(w, ro)));
    r.check(
        "T2-signer-offered-twice-counted-once",
        build_tc_forms(&forms, v, &committee, boundary, &dup) == Ok(3)
            && build_tc_forms(&forms, v, &committee, boundary, &dup[..3]) == Err("below quorum"),
        "one signer offered twice was counted twice, or its second copy broke the certificate",
    );
    let all_ro: Vec<_> = (0..3).map(|w| entry(w, ro)).collect();
    r.check(
        "T2-committee-lists-member-twice-refused-not-counted-twice",
        build_tc_forms(
            &forms,
            v,
            &[(ep2, vec![0usize, 1, 2, 3, 3])],
            boundary,
            &all_ro,
        ) == Err("duplicate-member"),
        "a committee listing one member twice was used",
    );
    let after = boundary + 1;
    let legacy_at: Vec<_> = (0..3).map(|w| entry(w, base)).collect();
    let legacy_after: Vec<_> = (0..3)
        .map(|w| entry(w, base_intent(Kind::Timeout, after)))
        .collect();
    let ro_after: Vec<_> = (0..3)
        .map(|w| entry(w, round_only_timeout(&base_intent(Kind::Timeout, after))))
        .collect();
    r.check(
        "T1-tc-all-legacy-at-boundary-refused",
        build_tc_forms(&forms, v, &committee, boundary, &legacy_at) == Err("wrong-form")
            && build_tc_forms(&forms, v, &committee, boundary, &all_ro) == Ok(3),
        "an all-legacy certificate at the boundary formed",
    );
    r.check(
        "T1-tc-all-legacy-after-boundary-refused",
        build_tc_forms(&forms, v, &committee, after, &legacy_after) == Err("wrong-form")
            && build_tc_forms(&forms, v, &committee, after, &ro_after) == Ok(3),
        "an all-legacy certificate after the boundary formed",
    );

    // Hybrid pair: a swapped half is refused, for the round-only timeout and the proof of
    // possession. Signer 2 is the key under test; signer 3 supplies the other halves.
    let leaf = RULE3.leaf(&ro).expect("leaf");
    let good = entry(2, ro).2;
    let swapped = [
        (
            "pq-half-other-key",
            Hybrid {
                ecdsa: good.ecdsa.clone(),
                pq: v[3].pq.pq_sign(leaf, &ro.msg36(), Kind::Timeout),
            },
            "pq",
        ),
        (
            "ecdsa-half-other-key",
            Hybrid {
                ecdsa: v[3].ec.sign(&ro).to_vec(),
                pq: good.pq.clone(),
            },
            "ecdsa",
        ),
        (
            "pq-half-other-message",
            Hybrid {
                ecdsa: good.ecdsa.clone(),
                pq: v[2]
                    .pq
                    .pq_sign(leaf, &round_only_timeout(&alt).msg36(), Kind::Timeout),
            },
            "pq",
        ),
    ];
    for (name, h, why) in &swapped {
        r.check(
            &format!("RO-{name}-refused"),
            verify_hybrid(&v[2].pq, &v[2].vk(), &RULE3, &ro, &good) == Verdict::Accept
                && verify_hybrid(&v[2].pq, &v[2].vk(), &RULE3, &ro, h) == Verdict::Reject(why),
            "a round-only timeout with a swapped half verified",
        );
    }
    let mut with_swap = all_ro[..2].to_vec();
    with_swap.push((2, ro, swapped[0].1.clone()));
    r.check(
        "RO-tc-swapped-half-not-counted",
        build_tc_forms(&forms, v, &committee, boundary, &with_swap) == Err("below quorum"),
        "an entry with a swapped half was counted",
    );
    let owner = eth_address(&v[2].vk());
    let pk = v[2].pq.pk_bytes();
    let pop = pop_intent(50, owner, &pk);
    let pop_good = Hybrid {
        ecdsa: v[2].ec.sign(&pop).to_vec(),
        pq: v[2].pq.pq_sign(0, &pop.msg36(), Kind::Pop),
    };
    let pop_swapped = [
        (
            "pq-half-other-key",
            Hybrid {
                ecdsa: pop_good.ecdsa.clone(),
                pq: v[3].pq.pq_sign(0, &pop.msg36(), Kind::Pop),
            },
            "pq",
        ),
        (
            "ecdsa-half-other-key",
            Hybrid {
                ecdsa: v[3].ec.sign(&pop).to_vec(),
                pq: pop_good.pq.clone(),
            },
            "ecdsa",
        ),
        (
            "pq-half-other-message",
            Hybrid {
                ecdsa: pop_good.ecdsa.clone(),
                pq: v[2]
                    .pq
                    .pq_sign(0, &pop_intent(51, owner, &pk).msg36(), Kind::Pop),
            },
            "pq",
        ),
    ];
    for (name, h, why) in &pop_swapped {
        r.check(
            &format!("POP-{name}-refused"),
            verify_pop(&v[2].pq, &v[2].vk(), owner, &pop, &pop_good) == Verdict::Accept
                && verify_pop(&v[2].pq, &v[2].vk(), owner, &pop, h) == Verdict::Reject(why),
            "a proof of possession with a swapped half verified",
        );
    }

    // Proof of possession: owner named in the message, and no cross-kind verification either way.
    let other_owner = eth_address(&v[3].vk());
    let names_other = pop_intent(50, other_owner, &pk);
    let signed = Hybrid {
        ecdsa: v[2].ec.sign(&names_other).to_vec(),
        pq: v[2].pq.pq_sign(0, &names_other.msg36(), Kind::Pop),
    };
    r.check(
        "POP-message-names-other-owner-refused",
        verify_pop(&v[2].pq, &v[2].vk(), owner, &pop, &pop_good) == Verdict::Accept
            && verify_pop(&v[2].pq, &v[2].vk(), owner, &names_other, &signed)
                == Verdict::Reject("binding")
            && verify_pop(&v[2].pq, &v[2].vk(), other_owner, &names_other, &signed)
                == Verdict::Reject("owner-not-signer"),
        "a valid proof whose message names another owner verified",
    );
    for k in Kind::ALL {
        let name = match k {
            Kind::Vote => "vote",
            Kind::Timeout => "timeout",
            _ => "seal",
        };
        let as_k = Intent { kind: k, ..pop };
        let consensus = base_intent(k, boundary - 1);
        let leaf = RULE3.leaf(&consensus).expect("leaf");
        let ch = Hybrid {
            ecdsa: v[2].ec.sign(&consensus).to_vec(),
            pq: v[2].pq.pq_sign(leaf, &consensus.msg36(), k),
        };
        r.check(
            &format!("POP-not-accepted-as-{name}"),
            verify_hybrid(&v[2].pq, &v[2].vk(), &RULE3, &consensus, &ch) == Verdict::Accept
                && verify_hybrid(&v[2].pq, &v[2].vk(), &RULE3, &as_k, &pop_good) != Verdict::Accept,
            "a proof of possession verified as a consensus message",
        );
        r.check(
            &format!("POP-{name}-not-accepted-as-proof"),
            verify_pop(&v[2].pq, &v[2].vk(), owner, &consensus, &ch) == Verdict::Reject("not-pop")
                && verify_pop(
                    &v[2].pq,
                    &v[2].vk(),
                    owner,
                    &Intent {
                        kind: Kind::Pop,
                        ..consensus
                    },
                    &ch,
                ) != Verdict::Accept,
            "a consensus message verified as a proof of possession",
        );
    }

    // Signer log: the kept leaf range is in the header (stateful) and a different range refuses.
    let path = dir.join(format!("gap-range-{}.log", S::NAME));
    let mut s = DurableSigner::open(&v[6].pq, &v[6].ec, RULE3, &path).expect("open");
    let signed = s.sign(&base_intent(Kind::Vote, R_F + 1)).is_ok();
    drop(s);
    let text = std::fs::read_to_string(&path).expect("log");
    let (lo, hi) = v[6].pq.key_range();
    let has_k = text.lines().any(|l| l.starts_with("K "));
    let header = format!("K {lo} {hi}\n");
    r.check(
        "LOG-range-header-recorded",
        signed
            && if S::STATEFUL {
                text.starts_with(&header) && text.matches("K ").count() == 1
            } else {
                !has_k
            },
        "the log header does not match the scheme (key range for stateful, none for stateless)",
    );
    let open = |t: &str| {
        let p = dir.join(format!("gap-range-edit-{}.log", S::NAME));
        std::fs::write(&p, t).expect("write");
        DurableSigner::open(&v[6].pq, &v[6].ec, RULE3, &p).err()
    };
    if S::STATEFUL {
        let moved = text.replacen(&header, &format!("K {lo} {}\n", hi + 1), 1);
        let dup = format!("{header}{text}");
        r.check(
            "LOG-range-mismatch-refused",
            open(&text).is_none()
                && open(&moved) == Some(Refusal::KeyRange)
                && open(&dup) == Some(Refusal::Corrupt)
                && open(&text.replacen(&header, "K 1\n", 1)) == Some(Refusal::Corrupt),
            "a log with another key range, a second header or a malformed header opened",
        );
        let bare = dir.join(format!("gap-range-bare-{}.log", S::NAME));
        std::fs::write(&bare, text.replacen(&header, "", 1)).expect("write");
        let restored =
            DurableSigner::restore(&v[6].pq, &v[6].ec, RULE3, &bare, Some(ChainFloor(R_F))).is_ok();
        let after = std::fs::read_to_string(&bare).expect("log");
        r.check(
            "LOG-range-header-written-on-restore",
            restored
                && after.matches(header.as_str()).count() == 1
                && open(&after).is_none()
                && open(&after.replacen(&header, &format!("K {lo} {}\n", hi + 1), 1))
                    == Some(Refusal::KeyRange),
            "a restored log without a key-range header stayed without one",
        );
    } else {
        r.na("LOG-range-mismatch-refused");
        r.na("LOG-range-header-written-on-restore");
        r.check(
            "LOG-range-header-refused-for-stateless",
            open(&text).is_none() && open(&format!("K 0 63\n{text}")) == Some(Refusal::Corrupt),
            "a stateless log with a key-range header opened",
        );
    }
}
