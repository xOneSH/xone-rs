//! On-disk journal of the CL-driven header backfill (part of persisting and bounding it).
//!
//! [`super::engine_sync`] walks headers backward from the consensus client's head. Without
//! this journal a restart lost every fetched header. The journal is one append-only file in
//! the datadir: a target record when a walk starts or the forkchoice head moves, then the
//! headers in the order the peers returned them. On start the service loads the file and
//! resumes the walk at the last target. The file is removed when the target is stored.
//! Only the Ethereum-rules engine sync service uses it; an XDC node never writes it.
//!
//! Record format: one tag byte, then `TARGET` and 32 hash bytes, or `HEADER`, a little-endian
//! `u32` length and the RLP header. A torn or corrupt tail (a crash during a write) ends the
//! load at the last whole record; later appends start a new walk with a target record.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
};

use alloy_primitives::B256;
use alloy_rlp::{Decodable, Encodable};
use xone_primitives::Header;

pub(crate) const FILE: &str = "engine-backfill.journal";
/// Fixed-size sidecar of the journal: hash, parent, and the header record offset, so a walk
/// longer than the in-RAM cap can resolve a parent without keeping every link in memory.
pub(crate) const IDX_FILE: &str = "engine-backfill.idx";
pub(crate) const IDX_SORT: &str = "engine-backfill.idx.sort";
const TARGET: u8 = 1;
const HEADER: u8 = 2;
const IDX_REC: usize = 72;
/// Longest header record [`Journal::load`] accepts.
const MAX_HEADER: usize = 1 << 16;

/// One journaled header, kept in RAM without its body of fields: its hash, its parent and the
/// offset of its record, from which [`Journal::read_at`] reads it back (the walk's memory
/// stays a small index instead of every header).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Entry {
    pub hash: B256,
    pub parent: B256,
    pub offset: u64,
}

/// The walk a previous process left in the journal.
#[derive(Debug)]
pub(crate) struct Resumed {
    pub target: B256,
    pub headers: Vec<Entry>,
}

pub(crate) struct Journal {
    path: PathBuf,
    file: Option<File>,
    /// Records appended since the last sort file was written; [`Self::index_get`] scans this tail.
    dirty: u64,
}

impl Journal {
    pub fn new(dir: &Path) -> Self {
        Self {
            path: dir.join(FILE),
            file: None,
            dirty: 0,
        }
    }

    fn idx_path(&self) -> PathBuf {
        self.path.with_file_name(IDX_FILE)
    }

    fn sort_path(&self) -> PathBuf {
        self.path.with_file_name(IDX_SORT)
    }

    /// How many hash-to-parent records the sidecar holds.
    pub fn index_len(&self) -> usize {
        fs::metadata(self.idx_path())
            .ok()
            .map(|m| (m.len() as usize) / IDX_REC)
            .unwrap_or(0)
    }

    /// The last target and every whole header record, or `None` without a journal or target.
    /// The file is read record by record: a deep walk's journal is gigabytes (2.6 GB for the
    /// 4.1 M headers of a Hoodi walk), which a whole-file read held in memory at every start.
    pub fn load(&self) -> Option<Resumed> {
        let mut r = io::BufReader::with_capacity(1 << 20, File::open(&self.path).ok()?);
        let mut target = None;
        let mut headers = Vec::new();
        let mut offset = 0u64;
        let mut rlp = Vec::new();
        loop {
            let mut tag = [0u8; 1];
            if r.read_exact(&mut tag).is_err() {
                break;
            }
            match tag[0] {
                TARGET => {
                    let mut hash = [0u8; 32];
                    if r.read_exact(&mut hash).is_err() {
                        break;
                    }
                    target = Some(B256::from(hash));
                    offset = offset.saturating_add(33);
                }
                HEADER => {
                    let mut len = [0u8; 4];
                    if r.read_exact(&mut len).is_err() {
                        break;
                    }
                    let Ok(n) = usize::try_from(u32::from_le_bytes(len)) else {
                        break;
                    };
                    // a header is well under 1 KiB; a larger length is a torn or corrupt tail
                    if n > MAX_HEADER {
                        break;
                    }
                    rlp.resize(n, 0);
                    if r.read_exact(&mut rlp).is_err() {
                        break;
                    }
                    let Ok(h) = Header::decode(&mut rlp.as_slice()) else {
                        break;
                    };
                    headers.push(Entry {
                        hash: h.hash(),
                        parent: h.parent_hash,
                        offset,
                    });
                    let size = u64::try_from(n).unwrap_or(u64::MAX).saturating_add(5);
                    offset = offset.saturating_add(size);
                }
                _ => break,
            }
        }
        let resumed = target.map(|target| Resumed { target, headers });
        if let Some(r) = &resumed {
            let mut j = Journal {
                path: self.path.clone(),
                file: None,
                dirty: 0,
            };
            if let Err(e) = j.write_index(&r.headers) {
                eprintln!("engine-sync: could not rebuild the walk index: {e}");
            } else if let Err(e) = j.rebuild_sort() {
                eprintln!("engine-sync: could not sort the walk index: {e}");
            }
        }
        resumed
    }

    /// Start a new walk toward `target`: the old journal is replaced.
    pub fn start(&mut self, target: B256) -> io::Result<()> {
        self.file = Some(File::create(&self.path)?);
        self.dirty = 0;
        let _ = fs::remove_file(self.idx_path());
        let _ = fs::remove_file(self.sort_path());
        self.retarget(target)
    }

    /// Record a newer forkchoice head; the cached headers stay valid.
    pub fn retarget(&mut self, target: B256) -> io::Result<()> {
        let mut buf = Vec::with_capacity(33);
        buf.push(TARGET);
        buf.extend_from_slice(target.as_slice());
        self.write(&buf)
    }

    /// Append fetched headers, sync them to disk, and return their index entries.
    pub fn append(&mut self, headers: &[Header]) -> io::Result<Vec<Entry>> {
        let base = self.len()?;
        let mut buf = Vec::new();
        let mut out = Vec::with_capacity(headers.len());
        for h in headers {
            out.push(Entry {
                hash: h.hash(),
                parent: h.parent_hash,
                offset: base.saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX)),
            });
            let mut rlp = Vec::new();
            h.encode(&mut rlp);
            let len = u32::try_from(rlp.len())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "header too large"))?;
            buf.push(HEADER);
            buf.extend_from_slice(&len.to_le_bytes());
            buf.extend_from_slice(&rlp);
        }
        self.write(&buf)?;
        self.append_index(&out)?;
        Ok(out)
    }

    fn append_index(&mut self, entries: &[Entry]) -> io::Result<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let mut buf = Vec::with_capacity(entries.len() * IDX_REC);
        for e in entries {
            buf.extend_from_slice(e.hash.as_slice());
            buf.extend_from_slice(e.parent.as_slice());
            buf.extend_from_slice(&e.offset.to_le_bytes());
        }
        let mut f = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.idx_path())?;
        f.write_all(&buf)?;
        f.sync_data()?;
        self.dirty = self.dirty.saturating_add(entries.len() as u64);
        if self.dirty >= 4096 {
            self.rebuild_sort()?;
        }
        Ok(())
    }

    fn write_index(&mut self, entries: &[Entry]) -> io::Result<()> {
        let _ = fs::remove_file(self.idx_path());
        let _ = fs::remove_file(self.sort_path());
        self.dirty = 0;
        self.append_index(entries)
    }

    /// Sorted sidecar used for O(log n) parent lookups. Safe to call often: a current sort is a no-op.
    pub fn rebuild_sort(&mut self) -> io::Result<()> {
        let raw = match fs::read(self.idx_path()) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let _ = fs::remove_file(self.sort_path());
                self.dirty = 0;
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        let n = raw.len() / IDX_REC;
        let mut recs: Vec<&[u8; IDX_REC]> = raw.as_chunks::<IDX_REC>().0.iter().collect();
        recs.sort_by(|a, b| a[..32].cmp(&b[..32]));
        let mut out = Vec::with_capacity(n * IDX_REC);
        for r in recs {
            out.extend_from_slice(r);
        }
        fs::write(self.sort_path(), out)?;
        self.dirty = 0;
        Ok(())
    }

    /// Parent hash and journal offset of `hash`, from the sidecar. Missing when the hash was never journaled.
    pub fn index_get(&self, hash: B256) -> Option<(B256, u64)> {
        if let Some(found) = search_sorted(self.sort_path(), hash) {
            return Some(found);
        }
        scan_tail(self.idx_path(), hash)
    }

    /// The header whose record starts at `offset`.
    pub fn read_at(&self, offset: u64) -> io::Result<Header> {
        let bad = |m: &str| io::Error::new(io::ErrorKind::InvalidData, m.to_string());
        let f = File::open(&self.path)?;
        let mut head = [0u8; 5];
        f.read_exact_at(&mut head, offset)?;
        let [tag, l0, l1, l2, l3] = head;
        if tag != HEADER {
            return Err(bad("not a header record"));
        }
        let len = usize::try_from(u32::from_le_bytes([l0, l1, l2, l3]))
            .ok()
            .filter(|n| *n <= MAX_HEADER)
            .ok_or_else(|| bad("record too large"))?;
        let mut rlp = vec![0u8; len];
        f.read_exact_at(&mut rlp, offset.saturating_add(5))?;
        Header::decode(&mut rlp.as_slice()).map_err(|e| bad(&e.to_string()))
    }

    fn len(&self) -> io::Result<u64> {
        match fs::metadata(&self.path) {
            Ok(m) => Ok(m.len()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
            Err(e) => Err(e),
        }
    }

    /// The target is stored: drop the journal.
    pub fn clear(&mut self) -> io::Result<()> {
        self.file = None;
        self.dirty = 0;
        let _ = fs::remove_file(self.idx_path());
        let _ = fs::remove_file(self.sort_path());
        match fs::remove_file(&self.path) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }

    fn write(&mut self, buf: &[u8]) -> io::Result<()> {
        let file = match &mut self.file {
            Some(f) => f,
            slot => slot.insert(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&self.path)?,
            ),
        };
        file.write_all(buf)?;
        file.sync_data()
    }
}

fn parse_idx_rec(rec: &[u8]) -> Option<(B256, B256, u64)> {
    if rec.len() < IDX_REC {
        return None;
    }
    let hash = B256::from_slice(&rec[..32]);
    let parent = B256::from_slice(&rec[32..64]);
    let mut off = [0u8; 8];
    off.copy_from_slice(&rec[64..72]);
    Some((hash, parent, u64::from_le_bytes(off)))
}

/// Binary search of the sorted sidecar with one 72-byte positional read per probe. A whole-file
/// read per lookup cost 340 MB on a 4.7 M-header walk; the walk looks up one parent per header,
/// so a Hoodi node read 487 TB and the engine-sync loop took ~14 min per step.
fn search_sorted(path: PathBuf, want: B256) -> Option<(B256, u64)> {
    let f = File::open(path).ok()?;
    let len = usize::try_from(f.metadata().ok()?.len()).ok()?;
    let n = len / IDX_REC;
    if n == 0 || len % IDX_REC != 0 {
        return None;
    }
    let key = want.as_slice();
    let mut rec = [0u8; IDX_REC];
    let mut lo = 0usize;
    let mut hi = n;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        f.read_exact_at(&mut rec, u64::try_from(mid * IDX_REC).ok()?)
            .ok()?;
        match rec[..32].cmp(key) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => {
                let (_, parent, offset) = parse_idx_rec(&rec)?;
                return Some((parent, offset));
            }
        }
    }
    None
}

/// Records that may be in the append-only sidecar but not yet in the sort file. The writer
/// rebuilds the sort at this many new records, so a reader that does not share its `dirty`
/// counter only has to scan this window.
const DIRTY_WINDOW: usize = 8192;

/// Reads only the last [`DIRTY_WINDOW`] records, not the whole sidecar.
fn scan_tail(path: PathBuf, want: B256) -> Option<(B256, u64)> {
    let f = File::open(path).ok()?;
    let len = usize::try_from(f.metadata().ok()?.len()).ok()?;
    let whole = len / IDX_REC * IDX_REC;
    let start = whole.saturating_sub(DIRTY_WINDOW * IDX_REC);
    let mut raw = vec![0u8; whole - start];
    f.read_exact_at(&mut raw, u64::try_from(start).ok()?).ok()?;
    let key = want.as_slice();
    for rec in raw.as_chunks::<IDX_REC>().0.iter().rev() {
        if rec[..32] == *key {
            let (_, parent, offset) = parse_idx_rec(rec)?;
            return Some((parent, offset));
        }
    }
    None
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-ejournal-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn hdr(number: u64, parent: B256) -> Header {
        Header {
            number,
            parent_hash: parent,
            gas_limit: 30_000_000,
            ..Header::default()
        }
    }

    /// a record length above `MAX_HEADER` is refused before its buffer is allocated.
    #[test]
    fn audit_gap1308_an_oversized_record_length_is_refused() {
        let d = dir("oversized");
        let j = Journal::new(&d);
        let mut rec = vec![HEADER];
        rec.extend_from_slice(&u32::MAX.to_le_bytes());
        fs::write(d.join(FILE), &rec).unwrap();
        let e = j.read_at(0).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_walk_survives_a_restart_and_a_torn_tail() {
        let d = dir("resume");
        let a = hdr(1, B256::repeat_byte(9));
        let b = hdr(2, a.hash());
        let c = hdr(3, b.hash());
        let mut j = Journal::new(&d);
        assert!(j.load().is_none());
        j.start(c.hash()).unwrap();
        let first = j.append(&[c.clone(), b.clone()]).unwrap();
        assert_eq!(j.read_at(first[1].offset).unwrap().hash(), b.hash());
        j.retarget(B256::repeat_byte(7)).unwrap();
        j.append(std::slice::from_ref(&a)).unwrap();
        drop(j);
        // a crash in the middle of the next record
        let mut f = OpenOptions::new().append(true).open(d.join(FILE)).unwrap();
        f.write_all(&[HEADER, 200, 0, 0, 0, 1, 2]).unwrap();
        drop(f);
        let r = Journal::new(&d).load().unwrap();
        assert_eq!(r.target, B256::repeat_byte(7));
        assert_eq!(
            r.headers.iter().map(|e| e.hash).collect::<Vec<_>>(),
            vec![c.hash(), b.hash(), a.hash()]
        );
        // each entry reads its header back from the file
        let j = Journal::new(&d);
        for (e, h) in r.headers.iter().zip([&c, &b, &a]) {
            assert_eq!(e.parent, h.parent_hash);
            assert_eq!(j.read_at(e.offset).unwrap().hash(), h.hash());
        }
        assert!(j.read_at(0).is_err(), "offset 0 is the target record");
        // a new walk replaces the old one; clear removes the file
        let mut j = Journal::new(&d);
        j.start(a.hash()).unwrap();
        let r = j.load().unwrap();
        assert_eq!((r.target, r.headers.len()), (a.hash(), 0));
        j.clear().unwrap();
        assert!(!d.join(FILE).exists());
        assert!(!d.join(IDX_FILE).exists());
        j.clear().unwrap();
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn index_lookups_find_every_record_in_the_sort_and_the_unsorted_tail() {
        let d = dir("many");
        let mut j = Journal::new(&d);
        let mut parent = B256::repeat_byte(1);
        let mut chain = Vec::new();
        for n in 1..=10_000u64 {
            let h = hdr(n, parent);
            parent = h.hash();
            chain.push(h);
        }
        j.start(parent).unwrap();
        // 10,000 records: the sort is rebuilt at 4,096 and 8,192, the last 1,808 are only in
        // the unsorted tail
        for batch in chain.chunks(500) {
            j.append(batch).unwrap();
        }
        assert_eq!(j.index_len(), 10_000);
        for i in [0usize, 1, 4_095, 4_096, 5_000, 8_191, 8_192, 9_999] {
            let (p, off) = j.index_get(chain[i].hash()).expect("indexed");
            assert_eq!(p, chain[i].parent_hash, "record {i}");
            assert_eq!(
                j.read_at(off).unwrap().hash(),
                chain[i].hash(),
                "record {i}"
            );
        }
        assert!(j.index_get(B256::repeat_byte(9)).is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_sidecar_index_resolves_a_parent_after_the_journal_is_reopened() {
        let d = dir("idx");
        let a = hdr(1, B256::repeat_byte(1));
        let b = hdr(2, a.hash());
        let c = hdr(3, b.hash());
        let mut j = Journal::new(&d);
        j.start(c.hash()).unwrap();
        j.append(&[c.clone(), b.clone(), a.clone()]).unwrap();
        j.rebuild_sort().unwrap();
        assert_eq!(j.index_len(), 3);
        let (parent, off) = j.index_get(b.hash()).expect("b in index");
        assert_eq!(parent, a.hash());
        assert_eq!(j.read_at(off).unwrap().hash(), b.hash());
        drop(j);
        let j = Journal::new(&d);
        // load rebuilds the sidecar from the journal file
        let r = j.load().unwrap();
        assert_eq!(r.headers.len(), 3);
        let (parent, _) = j.index_get(c.hash()).expect("c after reopen");
        assert_eq!(parent, b.hash());
        assert!(j.index_get(B256::repeat_byte(9)).is_none());
        let _ = fs::remove_dir_all(&d);
    }
}
