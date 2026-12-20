//! The durable leaf log and the stateful signer. A one-time leaf is spent once: a record of
//! (slot, round, message) is written and synced BEFORE the post-quantum signature is made, the
//! signature is written and synced BEFORE it is returned, and a record with no signature found at
//! open burns its leaf. The same message at a used slot returns the stored bytes; another message
//! is refused. Nothing here reads the chain, the safety record or a consensus type.
//!
//! Log format, one text line each, every line ends with `\n`:
//!
//! ```text
//! H <pair> <keccak256(public key) hex> <first leaf> <last leaf>   line 1, written once
//! R <slot> <round> <msg36 hex>                                    the record, before signing
//! S <slot> <signature hex>                                        the signature, before return
//! F <round>                                                       a restore floor
//! ```
//!
//! Limits, not hidden: the exclusive file lock fences a second process on this host only. Two
//! hosts with two copies of a key, or a log restored from a backup behind the signer's back, are
//! not detected by this file. The signer compares the log with the safety record, and the chain
//! floor of a restore is the guard when that record was restored with the log. Cross-host fencing
//! needs a custody design that is not here.

use crate::interchange::{contains_leaf, merge_ranges, Interchange, LeafRange};
use crate::keys::{PqSigningKey, SignError};
use crate::msg::{trailer_ok, Intent, Kind, LeafError, LeafRule, Msg36};
use crate::pair::PqPair;
use alloy_primitives::{hex, keccak256, B256};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    Leaf(LeafError),
    LeafUsedForOtherMessage,
    /// The log is unreadable, torn, inconsistent, or a store call failed (append, sync, load).
    Corrupt,
    /// A record with no signature was found at open, or its signature line failed to write: the
    /// leaf is burned and nothing is signed at it again.
    Burned,
    /// After a restore: the round is at or below the restore floor plus one.
    BelowRestoreFloor,
    /// A restore needs the highest certified round from the chain; without it the signer halts.
    NoChainFloor,
    /// Another handle holds the log, or the log changed under this handle.
    Fenced,
    /// The leaf range in the log header differs from this key's range.
    KeyRange,
    /// The log header names another public key or another pair than this key.
    WrongKey,
    /// The key refused to sign (its own range or randomness check). The leaf stays burned.
    Sign(SignError),
    /// The leaf falls inside a used_leaf_ranges entry imported via EIP-8559 interchange.
    LeafImported,
    /// This key's history was exported via EIP-8559 interchange; refuse signing until imported back.
    Exported,
    /// EIP-8559 interchange validation or chain identity mismatch.
    Interchange,
}

/// Where the log lives. `append` then `sync`: a line is durable only once `sync` returns.
/// [`LogStore::sync_dir`] makes the directory entry of a new file durable. The signer calls it
/// when the loaded log was empty, so a create that died before the first sync still publishes
/// the file.
pub trait LogStore {
    /// The whole log, or `None` when it does not exist or is empty. Any other error fails closed.
    fn load(&self) -> std::io::Result<Option<Vec<u8>>>;
    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()>;
    fn sync(&mut self) -> std::io::Result<()>;
    /// Sync the directory that holds the log. The default does nothing: a store that is not a
    /// file has no directory entry.
    fn sync_dir(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The log as a file under an exclusive lock for the life of the handle. A loaded log that is
/// empty (a new file, or a file left empty before its directory entry was synced) has that
/// directory synced by [`LogStore::sync_dir`] before the handle is returned.
pub struct FileStore {
    path: PathBuf,
    file: File,
}

impl FileStore {
    /// Opens or creates the log and takes its lock. A lock held elsewhere is `Fenced`; any other
    /// error (a missing directory, a path that is a directory, no lock support) is `Corrupt`.
    pub fn open(path: &Path) -> Result<Self, Refusal> {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .map_err(|_| Refusal::Corrupt)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => return Err(Refusal::Fenced),
            Err(std::fs::TryLockError::Error(_)) => return Err(Refusal::Corrupt),
        }
        Ok(Self {
            path: path.to_path_buf(),
            file,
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
        self.file.sync_all()
    }

    fn sync_dir(&mut self) -> std::io::Result<()> {
        let dir = self.path.parent().filter(|d| !d.as_os_str().is_empty());
        File::open(dir.unwrap_or(Path::new(".")))?.sync_all()
    }
}

/// The highest round of a verified vote or timeout certificate on the synced chain. Only a
/// restore takes it, never the restored log. The restore floor is the largest of it, the highest
/// round recorded in the backup and the backup's own floor lines.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainFloor(pub u64);

struct Record {
    slot: u32,
    round: u64,
    msg: Msg36,
    sig: Option<Vec<u8>>,
    /// No signature was written for it by a handle that is gone, or its write failed.
    burned: bool,
}

pub struct LeafLog<L: LogStore = FileStore> {
    pair: PqPair,
    rule: LeafRule,
    pk: Vec<u8>,
    range: (u32, u32),
    store: L,
    /// The log as this handle wrote or read it; a different log on disk means another writer.
    seen: Vec<u8>,
    recs: Vec<Record>,
    floor: Option<u64>,
    imported_ranges: Vec<LeafRange>,
    exported: bool,
}

/// The log bytes; a missing or empty log is an empty history, any other error fails closed.
fn load_all<L: LogStore>(store: &L) -> Result<Vec<u8>, Refusal> {
    match store.load() {
        Ok(Some(b)) => Ok(b),
        Ok(None) => Ok(Vec::new()),
        Err(_) => Err(Refusal::Corrupt),
    }
}

fn pair_tag(p: PqPair) -> &'static str {
    match p {
        PqPair::EcdsaLeanXmss => "ecdsa-leanxmss",
        PqPair::EcdsaLeanXmss160 => "ecdsa-leanxmss160",
        PqPair::EcdsaMlDsa65 => "ecdsa-mldsa65",
        PqPair::EcdsaFalcon512 => "ecdsa-falcon512",
        PqPair::EcdsaFalcon1024 => "ecdsa-falcon1024",
    }
}

fn header(pair: PqPair, pk: &[u8], range: (u32, u32)) -> String {
    format!(
        "H {} {} {} {}\n",
        pair_tag(pair),
        hex::encode(keccak256(pk)),
        range.0,
        range.1
    )
}

/// The fields of an `H` line: the pair tag, keccak256 of the public key in hex, the leaf range.
fn parse_header(line: &str) -> Result<(&str, &str, (u32, u32)), Refusal> {
    let mut p = line.split(' ');
    let (Some("H"), Some(pair), Some(digest), Some(lo), Some(hi), None) =
        (p.next(), p.next(), p.next(), p.next(), p.next(), p.next())
    else {
        return Err(Refusal::Corrupt);
    };
    let lo: u32 = lo.parse().map_err(|_| Refusal::Corrupt)?;
    let hi: u32 = hi.parse().map_err(|_| Refusal::Corrupt)?;
    Ok((pair, digest, (lo, hi)))
}

/// The first line of a whole log, which must end with a line break.
fn first_line(bytes: &[u8]) -> Result<&str, Refusal> {
    let text = std::str::from_utf8(bytes).map_err(|_| Refusal::Corrupt)?;
    match text.split_once('\n') {
        Some((line, _)) => Ok(line),
        None => Err(Refusal::Corrupt),
    }
}

/// keccak256 of the public key that the header of a whole log names: which key row the log is for.
pub fn log_key_digest(bytes: &[u8]) -> Result<[u8; 32], Refusal> {
    let (_, digest, _) = parse_header(first_line(bytes)?)?;
    let mut out = [0u8; 32];
    hex::decode_to_slice(digest, &mut out).map_err(|_| Refusal::Corrupt)?;
    Ok(out)
}

/// A log given as bytes: it reads, and refuses every write.
struct ReadOnly(Vec<u8>);

impl LogStore for ReadOnly {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        Ok((!self.0.is_empty()).then(|| self.0.clone()))
    }
    fn append(&mut self, _: &[u8]) -> std::io::Result<()> {
        Err(std::io::Error::other("a log under audit is read only"))
    }
    fn sync(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// What [`audit`] read from a whole log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Audit {
    /// The leaf range of the log header: the key's own range (a leanXMSS key covers leaf 0 too).
    pub key_range: (u32, u32),
    /// Leaves recorded; a leaf is never recorded twice.
    pub records: usize,
    /// Records whose signature verifies for the recorded message and, for leanXMSS, carries its leaf.
    pub signed: usize,
    /// Records with no signature: burned leaves, never signed again.
    pub burned: usize,
    /// Lowest and highest recorded leaf.
    pub leaves: Option<(u32, u32)>,
    /// Highest recorded round.
    pub last_round: Option<u64>,
    /// Highest restore floor.
    pub floor: Option<u64>,
}

/// Reads a whole leaf log with public data only (the pair, the public key, the leaf rule) and writes
/// nothing: it takes no lock, so it can check a live log or a copy. It refuses what the open of a signer
/// refuses (a torn tail, another pair or key, a leaf recorded twice or off the rule, a second signature
/// for a record, a signature that does not verify for its record), an empty log, and a recorded leaf
/// outside `leaves`, the range the key's genesis row allows (`None` for a pair without one).
pub fn audit(
    bytes: &[u8],
    pair: PqPair,
    pk: &[u8],
    rule: LeafRule,
    leaves: Option<(u32, u32)>,
) -> Result<Audit, Refusal> {
    let (_, _, key_range) = parse_header(first_line(bytes)?)?;
    let log = LeafLog::from_parts(ReadOnly(bytes.to_vec()), pk.to_vec(), key_range, pair, rule)?;
    let slots = || log.recs.iter().map(|r| r.slot);
    if let Some((lo, hi)) = leaves {
        if slots().any(|s| !(lo..=hi).contains(&s)) {
            return Err(Refusal::KeyRange);
        }
    }
    Ok(Audit {
        key_range,
        records: log.recs.len(),
        signed: log.recs.iter().filter(|r| r.sig.is_some()).count(),
        burned: log.recs.iter().filter(|r| r.sig.is_none()).count(),
        leaves: slots().min().zip(slots().max()),
        last_round: log.recs.iter().map(|r| r.round).max(),
        floor: log.floor,
    })
}

/// A log in memory, for [`restore_bytes`]: it keeps what is appended.
struct Bytes(Vec<u8>);

impl LogStore for Bytes {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        Ok((!self.0.is_empty()).then(|| self.0.clone()))
    }
    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.0.extend_from_slice(bytes);
        Ok(())
    }
    fn sync(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// [`LeafLog::restore`] for an operator with no key: the backup `bytes` of the log of public key
/// `pk`, with the restore floor appended. It returns the bytes of the restored log and their [`audit`].
/// It refuses what [`audit`] refuses, and a missing `floor` with [`Refusal::NoChainFloor`]; it writes
/// nothing, so the caller decides where the restored log goes. A signer that opens the result refuses
/// every round at or below the floor plus one.
pub fn restore_bytes(
    bytes: &[u8],
    pair: PqPair,
    pk: &[u8],
    rule: LeafRule,
    leaves: Option<(u32, u32)>,
    floor: Option<ChainFloor>,
) -> Result<(Vec<u8>, Audit), Refusal> {
    let ChainFloor(chain) = floor.ok_or(Refusal::NoChainFloor)?;
    let before = audit(bytes, pair, pk, rule, leaves)?;
    let mut s = LeafLog::from_parts(
        Bytes(bytes.to_vec()),
        pk.to_vec(),
        before.key_range,
        pair,
        rule,
    )?;
    s.write_floor(chain)?;
    let out = s.store.0;
    let after = audit(&out, pair, pk, rule, leaves)?;
    Ok((out, after))
}

impl LeafLog<FileStore> {
    /// Opens `path` for `key`. A new log gets its header (synced) before anything else.
    pub fn open<K: PqSigningKey>(
        path: &Path,
        key: &K,
        pair: PqPair,
        rule: LeafRule,
    ) -> Result<Self, Refusal> {
        Self::open_store(FileStore::open(path)?, key, pair, rule)
    }

    pub fn restore<K: PqSigningKey>(
        path: &Path,
        key: &K,
        pair: PqPair,
        rule: LeafRule,
        floor: Option<ChainFloor>,
    ) -> Result<Self, Refusal> {
        Self::restore_store(FileStore::open(path)?, key, pair, rule, floor)
    }
}

impl<L: LogStore> LeafLog<L> {
    pub fn open_store<K: PqSigningKey>(
        store: L,
        key: &K,
        pair: PqPair,
        rule: LeafRule,
    ) -> Result<Self, Refusal> {
        Self::from_parts(store, key.public_key(), key.key_range(), pair, rule)
    }

    /// The log of public key `pk` with leaf range `range`: the open of a signer and of [`audit`].
    fn from_parts(
        store: L,
        pk: Vec<u8>,
        range: (u32, u32),
        pair: PqPair,
        rule: LeafRule,
    ) -> Result<Self, Refusal> {
        let want = header(pair, &pk, range);
        let seen = load_all(&store)?;
        let mut log = Self {
            pair,
            rule,
            pk,
            range,
            store,
            seen,
            recs: Vec::new(),
            floor: None,
            imported_ranges: Vec::new(),
            exported: false,
        };
        // An empty log is a fresh history: a new file, or a file left empty when a create died
        // before its directory sync. The directory entry is synced here. A key the safety record
        // has already signed with is refused by the signer; this file does not read that record.
        if log.seen.is_empty() {
            log.append(&want)?;
            log.store.sync_dir().map_err(|_| Refusal::Corrupt)?;
            return Ok(log);
        }
        let text = std::str::from_utf8(&log.seen)
            .map_err(|_| Refusal::Corrupt)?
            .to_owned();
        if !text.ends_with('\n') {
            return Err(Refusal::Corrupt);
        }
        let mut lines = text.lines();
        log.read_header(lines.next().ok_or(Refusal::Corrupt)?)?;
        for line in lines {
            log.read_line(line)?;
        }
        for r in &mut log.recs {
            r.burned = r.sig.is_none();
        }
        Ok(log)
    }

    /// Restore from a backup already in `store`. With no chain floor the signer does not start.
    /// The floor is written and synced before any signing, so a restart keeps it.
    pub fn restore_store<K: PqSigningKey>(
        store: L,
        key: &K,
        pair: PqPair,
        rule: LeafRule,
        floor: Option<ChainFloor>,
    ) -> Result<Self, Refusal> {
        let ChainFloor(chain) = floor.ok_or(Refusal::NoChainFloor)?;
        let mut s = Self::open_store(store, key, pair, rule)?;
        s.write_floor(chain)?;
        Ok(s)
    }

    /// Write and sync the restore floor: the largest of the chain floor, the highest round recorded
    /// in the backup and the backup's own floor lines. The backup's own records count: a round it
    /// signed at is never signed again, even when the chain view lags behind it.
    fn write_floor(&mut self, chain: u64) -> Result<(), Refusal> {
        let recorded = self.recs.iter().map(|r| r.round).max();
        let h = self.floor.max(recorded).map_or(chain, |x| x.max(chain));
        self.append(&format!("F {h}\n"))?;
        self.floor = Some(h);
        Ok(())
    }

    fn read_header(&self, line: &str) -> Result<(), Refusal> {
        let (pair, digest, range) = parse_header(line)?;
        if pair != pair_tag(self.pair) || digest != hex::encode(keccak256(&self.pk)) {
            return Err(Refusal::WrongKey);
        }
        if range != self.range {
            return Err(Refusal::KeyRange);
        }
        Ok(())
    }

    fn read_line(&mut self, line: &str) -> Result<(), Refusal> {
        let f: Vec<&str> = line.split(' ').collect();
        match f.as_slice() {
            ["F", round] => {
                let h: u64 = round.parse().map_err(|_| Refusal::Corrupt)?;
                self.floor = self.floor.max(Some(h));
            }
            ["I", first, last] => {
                let lo: u32 = first.parse().map_err(|_| Refusal::Corrupt)?;
                let hi: u32 = last.parse().map_err(|_| Refusal::Corrupt)?;
                let r = LeafRange::new(lo, hi).map_err(|_| Refusal::Corrupt)?;
                self.imported_ranges.push(r);
                self.imported_ranges = merge_ranges(&self.imported_ranges);
                self.exported = false;
            }
            ["E"] => {
                self.exported = true;
            }
            ["R", slot, round, msg] => {
                let slot: u32 = slot.parse().map_err(|_| Refusal::Corrupt)?;
                let round: u64 = round.parse().map_err(|_| Refusal::Corrupt)?;
                let msg: Msg36 = hex::decode(msg)
                    .ok()
                    .and_then(|b| b.try_into().ok())
                    .ok_or(Refusal::Corrupt)?;
                // Leaf 0 belongs to proof of possession, which is not a consensus kind here.
                let kind = Kind::from_code(msg[35]).ok_or(Refusal::Corrupt)?;
                if !trailer_ok(&msg, kind) {
                    return Err(Refusal::Corrupt);
                }
                let mapped =
                    (0..self.rule.stride).any(|s| self.rule.leaf_for_slot(round, s) == Ok(slot));
                if slot == 0
                    || !mapped
                    || !(self.range.0..=self.range.1).contains(&slot)
                    || self.recs.iter().any(|r| r.slot == slot)
                {
                    return Err(Refusal::Corrupt);
                }
                self.recs.push(Record {
                    slot,
                    round,
                    msg,
                    sig: None,
                    burned: false,
                });
            }
            ["S", slot, sig] => {
                let slot: u32 = slot.parse().map_err(|_| Refusal::Corrupt)?;
                let sig = hex::decode(sig).map_err(|_| Refusal::Corrupt)?;
                let r = self
                    .recs
                    .iter_mut()
                    .find(|r| r.slot == slot)
                    .ok_or(Refusal::Corrupt)?;
                // One signature per record; it must verify for the recorded message and, for a
                // stateful pair, carry the recorded leaf.
                let kind = Kind::from_code(r.msg[35]).ok_or(Refusal::Corrupt)?;
                let want = self.pair.stateful().then_some(slot);
                if r.sig.is_some() || self.pair.verify(&self.pk, &r.msg, kind, &sig) != Some(want) {
                    return Err(Refusal::Corrupt);
                }
                r.sig = Some(sig);
            }
            _ => return Err(Refusal::Corrupt),
        }
        Ok(())
    }

    /// Appends one line and syncs it. A log that is not what this handle last saw means another
    /// writer: `Fenced`. ponytail: the whole log is reloaded and compared on every append, linear
    /// in the log size; a length-and-tail check is the upgrade if a long run makes it matter.
    fn append(&mut self, line: &str) -> Result<(), Refusal> {
        let now = load_all(&self.store)?;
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

    fn slot(&self, i: &Intent) -> Result<u32, Refusal> {
        let leaf = self.rule.leaf(i).map_err(Refusal::Leaf)?;
        if !(self.range.0..=self.range.1).contains(&leaf) {
            return Err(Refusal::Leaf(LeafError::OutsideKeyRange));
        }
        Ok(leaf)
    }

    /// Export EIP-8559 version 6 signing protection interchange from this leaf log (including
    /// recorded leaves, burned leaves, leaf 0 when `pop_leaf_zero` is true, leaves forbidden by
    /// the restore floor, and any previously imported ranges). Marks the key exported so this
    /// signer refuses to sign again until history is imported back.
    pub fn export_interchange(
        &mut self,
        chain_root: B256,
        pop_leaf_zero: bool,
    ) -> Result<Interchange, Refusal> {
        let mut ranges = self.imported_ranges.clone();
        if pop_leaf_zero {
            ranges.push(LeafRange::single(0));
        }
        for r in &self.recs {
            ranges.push(LeafRange::single(r.slot));
        }
        if let Some(floor) = self.floor {
            let max_forbidden_round = floor.saturating_add(1);
            let mut hi_leaf = self.range.0;
            for s in 0..self.rule.stride {
                if let Ok(leaf) = self.rule.leaf_for_slot(max_forbidden_round, s) {
                    hi_leaf = hi_leaf.max(leaf.min(self.range.1));
                }
            }
            if let Ok(r) = LeafRange::new(self.range.0, hi_leaf) {
                ranges.push(r);
            }
        }
        self.append("E\n")?;
        self.exported = true;
        Ok(Interchange::single_key(
            chain_root,
            self.pk.clone(),
            &ranges,
        ))
    }

    /// Monotonically import EIP-8559 `used_leaf_ranges` for this key after checking
    /// `expected_chain_root`. Never removes previously used leaves; clears the exported lock.
    pub fn import_interchange(
        &mut self,
        doc: &Interchange,
        expected_chain_root: B256,
    ) -> Result<usize, Refusal> {
        doc.verify_chain(expected_chain_root)
            .map_err(|_| Refusal::Interchange)?;
        let incoming = doc.ranges_for_pubkey(&self.pk);
        for r in &incoming {
            self.append(&format!("I {} {}\n", r.first, r.last))?;
            self.imported_ranges.push(*r);
        }
        self.imported_ranges = merge_ranges(&self.imported_ranges);
        self.exported = false;
        Ok(incoming.len())
    }

    /// Records the intent durably before any signature exists. Returns the slot (the leaf).
    pub fn reserve(&mut self, i: &Intent) -> Result<u32, Refusal> {
        if self.exported {
            return Err(Refusal::Exported);
        }
        // At or below the floor plus one is refused; a floor of u64::MAX refuses every round.
        if self
            .floor
            .is_some_and(|h| h.checked_add(1).is_none_or(|f| i.round <= f))
        {
            return Err(Refusal::BelowRestoreFloor);
        }
        let slot = self.slot(i)?;
        if contains_leaf(&self.imported_ranges, slot) {
            return Err(Refusal::LeafImported);
        }
        let m = i.msg36();
        match self.recs.iter().find(|r| r.slot == slot) {
            Some(r) if r.msg != m => return Err(Refusal::LeafUsedForOtherMessage),
            Some(r) if r.burned => return Err(Refusal::Burned),
            Some(_) => {}
            None => {
                self.append(&format!("R {slot} {} {}\n", i.round, hex::encode(m)))?;
                self.recs.push(Record {
                    slot,
                    round: i.round,
                    msg: m,
                    sig: None,
                    burned: false,
                });
            }
        }
        Ok(slot)
    }

    /// The post-quantum signature of `i`: the stored bytes when this message was signed before,
    /// else a new one, written and synced before it is returned. `key` must be the key the log
    /// header names.
    pub fn sign<K: PqSigningKey>(&mut self, key: &K, i: &Intent) -> Result<Vec<u8>, Refusal> {
        if key.public_key() != self.pk {
            return Err(Refusal::WrongKey);
        }
        if key.key_range() != self.range {
            return Err(Refusal::KeyRange);
        }
        let slot = self.reserve(i)?;
        let stored = self
            .recs
            .iter()
            .find(|r| r.slot == slot)
            .and_then(|r| r.sig.clone());
        if let Some(sig) = stored {
            return Ok(sig);
        }
        let burn = |s: &mut Self| {
            if let Some(r) = s.recs.iter_mut().find(|r| r.slot == slot) {
                r.burned = true;
            }
        };
        let sig = match key.sign(slot, &i.msg36(), i.kind) {
            Ok(sig) => sig,
            Err(e) => {
                burn(self);
                return Err(Refusal::Sign(e));
            }
        };
        if let Err(e) = self.append(&format!("S {slot} {}\n", hex::encode(&sig))) {
            // The signature never left; the leaf is burned like a crash at this point.
            burn(self);
            return Err(e);
        }
        if let Some(r) = self.recs.iter_mut().find(|r| r.slot == slot) {
            r.sig = Some(sig.clone());
        }
        Ok(sig)
    }

    pub fn records(&self) -> usize {
        self.recs.len()
    }

    /// The highest round recorded in the log, `None` for a log with no record.
    pub fn last_round(&self) -> Option<u64> {
        self.recs.iter().map(|r| r.round).max()
    }

    /// The highest restore floor of the log, `None` when it has none.
    pub fn floor(&self) -> Option<u64> {
        self.floor
    }

    pub fn store(&self) -> &L {
        &self.store
    }

    #[cfg(test)]
    pub(crate) fn store_mut(&mut self) -> &mut L {
        &mut self.store
    }
}
