//! The safety store of ADR-010 section 4 on a file: `<dir>/safety.rec` of two slots of 1024 bytes, outside the
//! chain files, held by an exclusive file lock. A write goes to the slot that does not hold the newest valid
//! frame and is synced before it returns, so a torn write damages only the slot being written and the other one
//! is the last acknowledged state. A frame is `store_seq u64 | intent_len u16 | intent | record_len u16 | record |
//! keccak256 of the preceding bytes`, all little endian. An existing file with no valid slot is corrupt, never empty.

use std::{
    fs::{File, OpenOptions},
    io::ErrorKind,
    os::unix::fs::FileExt,
    path::Path,
};

use alloy_primitives::keccak256;
use xone_db::safety::{Ack, Loaded, SafetyStore, StoreError};

const SLOT: usize = 1024;

/// Where the node keeps the safety record: `<datadir>/xone/safety`. The runbook, ADR-010 and
/// `ops/tools/xone-rollback-restore.sh` name this path, and `tests/safety_path.rs` fails when one differs.
pub fn dir(datadir: &Path) -> std::path::PathBuf {
    datadir.join("xone").join("safety")
}

/// The record of the newest valid frame of `<dir>/safety.rec`, read without the lock, so an admin
/// check can look while the producer holds it. A frame torn by a write in progress fails its hash and
/// the other slot is read. `None` when there is no file or no valid frame.
pub fn peek_record(dir: &Path) -> Option<Vec<u8>> {
    let b = std::fs::read(dir.join("safety.rec")).ok()?;
    [b.get(..SLOT)?, b.get(SLOT..2 * SLOT)?]
        .into_iter()
        .filter_map(parse)
        .max_by_key(|(seq, _)| *seq)
        .map(|(_, l)| l.record)
}

pub struct FileSafety {
    file: File,
    /// The newest valid frame: its sequence and slot.
    newest: Option<(u64, usize)>,
}

fn frame(seq: u64, intent: &[u8], record: &[u8]) -> Result<Vec<u8>, StoreError> {
    let (il, rl) = (
        u16::try_from(intent.len()).map_err(|_| StoreError::Io)?,
        u16::try_from(record.len()).map_err(|_| StoreError::Io)?,
    );
    let mut b = Vec::with_capacity(SLOT);
    b.extend_from_slice(&seq.to_le_bytes());
    b.extend_from_slice(&il.to_le_bytes());
    b.extend_from_slice(intent);
    b.extend_from_slice(&rl.to_le_bytes());
    b.extend_from_slice(record);
    let sum = keccak256(&b);
    b.extend_from_slice(sum.as_slice());
    if b.len() > SLOT {
        return Err(StoreError::Io);
    }
    b.resize(SLOT, 0);
    Ok(b)
}

fn parse(slot: &[u8]) -> Option<(u64, Loaded)> {
    let seq = u64::from_le_bytes(slot.get(..8)?.try_into().ok()?);
    let il = usize::from(u16::from_le_bytes(slot.get(8..10)?.try_into().ok()?));
    let intent = slot.get(10..10 + il)?;
    let at = 10 + il;
    let rl = usize::from(u16::from_le_bytes(slot.get(at..at + 2)?.try_into().ok()?));
    let record = slot.get(at + 2..at + 2 + rl)?;
    let end = at + 2 + rl;
    (keccak256(slot.get(..end)?).as_slice() == slot.get(end..end + 32)?).then(|| {
        (
            seq,
            Loaded {
                intent: intent.to_vec(),
                record: record.to_vec(),
            },
        )
    })
}

impl FileSafety {
    /// Opens (and on the first call creates) `<dir>/safety.rec` and takes its exclusive lock: a second process
    /// on the same directory is refused.
    pub fn open(dir: &Path) -> Result<Self, StoreError> {
        std::fs::create_dir_all(dir).map_err(|_| StoreError::Io)?;
        let path = dir.join("safety.rec");
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(&path)
            .map_err(|_| StoreError::Io)?;
        file.try_lock().map_err(|_| StoreError::Io)?;
        // new from its length, not its name: a stop between the create and the `set_len` leaves an
        // empty file that never held a record, and the next start sizes it
        if file.metadata().map_err(|_| StoreError::Io)?.len() == 0 {
            // the file and its directory entry are durable before the first record relies on them
            file.set_len(2 * SLOT as u64).map_err(|_| StoreError::Io)?;
            file.sync_all().map_err(|_| StoreError::Io)?;
            File::open(dir)
                .and_then(|d| d.sync_all())
                .map_err(|_| StoreError::Io)?;
        }
        Ok(Self { file, newest: None })
    }

    /// Like [`FileSafety::open`], but a missing `safety.rec` is `StoreError::Missing` when the producer
    /// has a history (`history`): only a first start, with no history, may create the file (ADR-010
    /// section 4, PLAN SK08). An empty file counts as missing then.
    pub fn open_checked(dir: &Path, history: bool) -> Result<Self, StoreError> {
        let empty = std::fs::metadata(dir.join("safety.rec")).map_or(true, |m| m.len() == 0);
        if history && empty {
            return Err(StoreError::Missing);
        }
        Self::open(dir)
    }

    fn slots(&self) -> Result<[Option<(u64, Loaded)>; 2], StoreError> {
        let mut buf = vec![0u8; 2 * SLOT];
        match self.file.read_exact_at(&mut buf, 0) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => return Err(StoreError::Corrupt),
            Err(_) => return Err(StoreError::Io),
        }
        Ok([parse(&buf[..SLOT]), parse(&buf[SLOT..])])
    }
}

impl SafetyStore for FileSafety {
    fn load(&mut self) -> Result<Option<Loaded>, StoreError> {
        let slots = self.slots()?;
        // what is returned is durable: a frame that was only in the page cache is synced first
        self.file.sync_all().map_err(|_| StoreError::Io)?;
        let best = slots
            .into_iter()
            .enumerate()
            .filter_map(|(i, s)| s.map(|(seq, l)| (seq, i, l)))
            .max_by_key(|(seq, _, _)| *seq);
        match best {
            Some((seq, i, l)) => {
                self.newest = Some((seq, i));
                Ok(Some(l))
            }
            None => {
                let mut all = vec![0u8; 2 * SLOT];
                self.file
                    .read_exact_at(&mut all, 0)
                    .map_err(|_| StoreError::Io)?;
                if all.iter().all(|b| *b == 0) {
                    Ok(None)
                } else {
                    Err(StoreError::Corrupt)
                }
            }
        }
    }

    fn persist_intent(&mut self, intent: &[u8], record: &[u8]) -> Result<Ack, StoreError> {
        let (seq, slot) = match self.newest {
            Some((s, i)) => (s + 1, 1 - i),
            None => (1, 0),
        };
        let f = frame(seq, intent, record)?;
        self.file
            .write_all_at(&f, (slot * SLOT) as u64)
            .map_err(|_| StoreError::Io)?;
        self.file.sync_all().map_err(|_| StoreError::Io)?;
        self.newest = Some((seq, slot));
        Ok(Ack { seq })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(n: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("xone-safety-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// A stop between the create and the `set_len` of the first start leaves an empty file: it is
    /// new, not corrupt. With a history it counts as missing; a short file that is
    /// not empty stays corrupt.
    #[test]
    fn an_empty_safety_file_is_new_and_a_short_one_corrupt() {
        let d = dir("empty");
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(d.join("safety.rec"), []).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            FileSafety::open_checked(&d, true).err(),
            Some(StoreError::Missing)
        );
        let mut s = FileSafety::open_checked(&d, false).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.load(), Ok(None));
        s.persist_intent(b"i1", b"r1")
            .unwrap_or_else(|e| panic!("{e}"));
        drop(s);
        let mut s = FileSafety::open(&d).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            s.load().map(|l| l.map(|l| l.record)),
            Ok(Some(b"r1".to_vec()))
        );
        drop(s);
        std::fs::write(d.join("safety.rec"), [0u8; 100]).unwrap_or_else(|e| panic!("{e}"));
        let mut s = FileSafety::open(&d).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.load(), Err(StoreError::Corrupt));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn writes_alternate_slots_survive_a_torn_write_and_refuse_a_second_holder() {
        let d = dir("a");
        let mut s = FileSafety::open(&d).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.load(), Ok(None));
        s.persist_intent(b"i1", b"r1")
            .unwrap_or_else(|e| panic!("{e}"));
        s.persist_intent(b"i2", b"r2")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            FileSafety::open(&d).is_err(),
            "one process holds the directory"
        );
        drop(s);
        // tear the newest slot (the second write went to slot 1): the other one is the last good state
        let f = OpenOptions::new()
            .write(true)
            .open(d.join("safety.rec"))
            .unwrap_or_else(|e| panic!("{e}"));
        f.write_all_at(&[0xff; 40], SLOT as u64 + 8)
            .unwrap_or_else(|e| panic!("{e}"));
        drop(f);
        let mut s = FileSafety::open(&d).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            s.load().unwrap_or_default().map(|l| l.record),
            Some(b"r1".to_vec())
        );
        // the next write goes to the damaged slot and wins
        s.persist_intent(b"i3", b"r3")
            .unwrap_or_else(|e| panic!("{e}"));
        drop(s);
        let mut s = FileSafety::open(&d).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            s.load().unwrap_or_default().map(|l| l.record),
            Some(b"r3".to_vec())
        );
        drop(s);
        // no valid slot in an existing file is corrupt, not empty
        std::fs::write(d.join("safety.rec"), vec![7u8; 2 * SLOT]).unwrap_or_else(|e| panic!("{e}"));
        let mut s = FileSafety::open(&d).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(s.load(), Err(StoreError::Corrupt));
    }
    /// A store with records `r1` (slot 0) and `r2` (slot 1) written, closed, and its file bytes.
    fn two_records(n: &str) -> (std::path::PathBuf, Vec<u8>) {
        let d = dir(n);
        let mut s = FileSafety::open(&d).unwrap_or_else(|e| panic!("{e}"));
        for (i, r) in [(&b"i1"[..], &b"r1"[..]), (&b"i2"[..], &b"r2"[..])] {
            s.persist_intent(i, r).unwrap_or_else(|e| panic!("{e}"));
        }
        drop(s);
        let bytes = std::fs::read(d.join("safety.rec")).unwrap_or_else(|e| panic!("{e}"));
        (d, bytes)
    }

    fn loaded(d: &Path) -> Result<Option<Vec<u8>>, StoreError> {
        let mut s = FileSafety::open(d)?;
        Ok(s.load()?.map(|l| l.record))
    }

    /// SK02, SK03 (plan `tests/signer/PLAN.md`): a crash after any prefix of the third frame, and
    /// after any single damaged byte of it, leaves the last acknowledged record or the new one,
    /// never an older one and never an empty store.
    #[test]
    fn a_crash_at_any_byte_of_a_write_never_lowers_or_loses_the_record() {
        let (d, base) = two_records("torn");
        let new = frame(3, b"i3", b"r3").unwrap_or_else(|e| panic!("{e}"));
        let used = 8 + 2 + 2 + 2 + 2 + 32; // seq, two lengths, i3, r3, checksum
        for k in 0..=SLOT {
            // the write targets slot 0 (slot 1 holds the newest, seq 2)
            let mut img = base.clone();
            img[..k].copy_from_slice(&new[..k]);
            std::fs::write(d.join("safety.rec"), &img).unwrap_or_else(|e| panic!("{e}"));
            let got = loaded(&d).unwrap_or_else(|e| panic!("prefix {k}: {e}"));
            let want_new = k >= used;
            assert_eq!(
                got,
                Some(if want_new {
                    b"r3".to_vec()
                } else {
                    b"r2".to_vec()
                }),
                "prefix {k}"
            );
        }
        for at in 0..used {
            // one damaged byte inside the newest frame (slot 1): the other slot answers
            let mut img = base.clone();
            img[SLOT + at] ^= 0x55;
            std::fs::write(d.join("safety.rec"), &img).unwrap_or_else(|e| panic!("{e}"));
            let got = loaded(&d).unwrap_or_else(|e| panic!("byte {at}: {e}"));
            assert_eq!(got, Some(b"r1".to_vec()), "damaged byte {at}");
        }
    }

    /// SK04: both slots damaged is corrupt and refuses; the record is never reset to empty.
    #[test]
    fn both_slots_damaged_is_corrupt_and_stays_corrupt() {
        let (d, base) = two_records("both");
        let mut img = base;
        img[12] ^= 1;
        img[SLOT + 12] ^= 1;
        std::fs::write(d.join("safety.rec"), &img).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(loaded(&d), Err(StoreError::Corrupt));
        // a refused load wrote nothing: the same bytes load the same way again
        assert_eq!(std::fs::read(d.join("safety.rec")).ok(), Some(img));
        assert_eq!(loaded(&d), Err(StoreError::Corrupt));
        // a short file is corrupt too
        std::fs::write(d.join("safety.rec"), vec![1u8; SLOT]).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(loaded(&d), Err(StoreError::Corrupt));
    }

    /// SK07: the write reached the disk and the process died before it saw the ack. The restart
    /// loads the new record; the same intent written again is a later sequence, not a lower one.
    #[test]
    fn a_synced_write_with_a_lost_ack_loads_as_the_new_record() {
        let (d, _) = two_records("ack");
        let mut s = FileSafety::open(&d).unwrap_or_else(|e| panic!("{e}"));
        let _ = s.load();
        s.persist_intent(b"i3", b"r3")
            .unwrap_or_else(|e| panic!("{e}")); // ack dropped by the caller
        drop(s);
        let mut s = FileSafety::open(&d).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            s.load().map(|l| l.map(|l| l.intent)),
            Ok(Some(b"i3".to_vec()))
        );
        let ack = s
            .persist_intent(b"i3", b"r3")
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(ack.seq, 4);
    }
}
