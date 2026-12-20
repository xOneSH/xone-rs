//! Static-file segments (ADR-005 sections 5, 6.1, 6.4 and 7): one append-only chunk file per
//! segment and 100,000 blocks, CRC-32C frames, the visible-length publication model and the
//! start-up scanner that feeds [`crate::reconcile`] with real tails.
//!
//! All file access goes through [`SegDir`] and [`SegFile`], so the same writer runs on the real
//! file system ([`OsDir`]) and on the in-memory crash model of `crate::fault` (feature
//! `fault-injection`, tests only). A file here carries no authority: bytes beyond the committed
//! length of the manifest are staged, never read.
use std::{
    collections::{HashMap, HashSet},
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::FileExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use alloy_primitives::{keccak256, Keccak256, B256};

use crate::{
    manifest::{Manifest, Segment, SegmentEntry, FORMAT_VERSION},
    recover::{ManifestState, SegmentTail},
    Cause,
};

pub mod freeze;

pub const BLOCKS_PER_FILE: u64 = 100_000;
/// Default byte ceiling for a segment chunk file. `0` on a `Segs` means no ceiling:
/// rotation stays on the block grid only. A single frame larger than the ceiling still gets its
/// own file (the file may exceed the ceiling by that frame).
pub const DEFAULT_CHUNK_BYTES: u64 = 2 << 30;
pub const HEADER_LEN: u64 = 20;
const FRAME_HEAD: usize = 12;
const FRAME_TAIL: usize = 4;
/// A length field above this is damage, not a block: it is never allocated.
const MAX_PAYLOAD: usize = 256 << 20;
/// The largest frame `stage` can write.
const MAX_FRAME: u64 = (FRAME_HEAD + MAX_PAYLOAD + FRAME_TAIL) as u64;
/// Recovery and quarantine read files through one buffer of this size, whatever the length of
/// the tail they examine.
pub const RECOVERY_BUF: usize = 64 << 10;
const ENOSPC: i32 = 28;

const fn crc_table() -> [u32; 256] {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            c = if c & 1 == 1 {
                (c >> 1) ^ 0x82F6_3B78
            } else {
                c >> 1
            };
            k += 1;
        }
        t[i] = c;
        i += 1;
    }
    t
}
static CRC: [u32; 256] = crc_table();

/// CRC-32C (Castagnoli), the checksum of frames, file headers (ADR-005 section 6.2).
pub fn crc32c(data: &[u8]) -> u32 {
    !crc32c_update(!0u32, data)
}

/// Raw (un-inverted) CRC-32C state after `data`: start from `!0`, invert the result.
fn crc32c_update(state: u32, data: &[u8]) -> u32 {
    data.iter().fold(state, |c, b| {
        CRC[((c ^ u32::from(*b)) & 0xff) as usize] ^ (c >> 8)
    })
}

/// What an injection point does when it fires (see [`SegDir::probe`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// The process dies here.
    Crash,
    /// An I/O error: the store fails stop.
    Io,
    /// The MDBX commit is applied, then the call reports an error (outcome unknown).
    IoCommitted,
    /// The MDBX transaction in flight finds the map full: the recoverable `NoSpace` of a write.
    Full,
}

pub trait SegFile {
    fn write_at(&mut self, off: u64, data: &[u8]) -> io::Result<()>;
    /// Fills `buf` exactly or fails with `UnexpectedEof`.
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()>;
    fn size(&self) -> io::Result<u64>;
    fn set_len(&mut self, len: u64) -> io::Result<()>;
    fn sync_all(&mut self) -> io::Result<()>;
    /// An immutable mapping of a closed file, when the backend can provide one.
    fn map(&self) -> io::Result<Option<Mapped>> {
        Ok(None)
    }
}

/// A generation-safe view of a sealed chunk: the bytes stay valid until the last
/// handle is dropped, even if the path is later unlinked or reused.
#[derive(Clone)]
pub struct Mapped {
    inner: std::sync::Arc<dyn AsRef<[u8]> + Send + Sync>,
    gen: u64,
}

impl Mapped {
    pub fn bytes(&self) -> &[u8] {
        (*self.inner).as_ref()
    }

    pub fn gen(&self) -> u64 {
        self.gen
    }
}

struct SliceFile<'a>(&'a [u8]);

impl SegFile for SliceFile<'_> {
    fn write_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mapped slice is read-only",
        ))
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        let s = usize::try_from(off).map_err(|_| io::ErrorKind::UnexpectedEof)?;
        let e = s
            .checked_add(buf.len())
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        let src = self.0.get(s..e).ok_or(io::ErrorKind::UnexpectedEof)?;
        buf.copy_from_slice(src);
        Ok(())
    }
    fn size(&self) -> io::Result<u64> {
        Ok(u64::try_from(self.0.len()).unwrap_or(u64::MAX))
    }
    fn set_len(&mut self, _: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mapped slice is read-only",
        ))
    }
    fn sync_all(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A datadir as the segment writer and the journal see it. Names are relative paths such as
/// `static/headers/0000000000.seg`; `dir` arguments are directory paths such as `static/headers`.
pub trait SegDir {
    type File: SegFile;
    /// A new empty file, or an existing one cut to zero. Missing parent directories are made.
    fn create(&self, name: &str) -> io::Result<Self::File>;
    fn open(&self, name: &str) -> io::Result<Option<Self::File>>;
    /// File names (not paths) in `dir`, sorted. A missing directory is empty.
    fn list(&self, dir: &str) -> io::Result<Vec<String>>;
    fn rename(&self, from: &str, to: &str) -> io::Result<()>;
    /// Removing a missing file is not an error.
    fn remove(&self, name: &str) -> io::Result<()>;
    /// `fsync` of the directory itself: makes creates, renames and removes inside it durable.
    fn sync(&self, dir: &str) -> io::Result<()>;
    /// Identifies this boot; the `FSYNC_FAILED` marker holds it (ADR-005 section 7, P2).
    fn boot_id(&self) -> String;
    /// The store calls this at each named kill point of ADR-005. A real directory never fires;
    /// the in-memory disk of `fault` (tests only) can.
    fn probe(&self, _point: &'static str) -> Option<Probe> {
        None
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SegError {
    #[error("segment i/o: {0}")]
    Io(#[from] io::Error),
    /// ADR-005 S3: the file is not where the manifest says it ends. Fail-stop.
    #[error("segment file holds {file} bytes, the manifest says {committed}")]
    LenMismatch { file: u64, committed: u64 },
    #[error("frame of block {0} is damaged")]
    Corrupt(u64),
    #[error("block {0} lies beyond the published length")]
    Beyond(u64),
    /// An XSEG header version this binary does not read.
    #[error("unsupported XSEG version {0}")]
    Format(u16),
    /// A payload above `MAX_PAYLOAD`: every reader would refuse its frame as damage. Nothing is written.
    #[error("payload of block {block} is {len} bytes, above the {MAX_PAYLOAD} byte frame limit")]
    TooLarge { block: u64, len: usize },
}

impl SegError {
    /// The [`Cause`] a failure of this kind puts the store in.
    pub fn cause(&self) -> Cause {
        match self {
            SegError::Io(e) if is_enospc(e) => Cause::NoSpace,
            _ => Cause::Io,
        }
    }
}

pub fn is_enospc(e: &io::Error) -> bool {
    e.raw_os_error() == Some(ENOSPC) || e.kind() == io::ErrorKind::StorageFull
}

pub fn seg_dir(s: Segment) -> &'static str {
    match s {
        Segment::Headers => "static/headers",
        Segment::Bodies => "static/bodies",
        Segment::Receipts => "static/receipts",
    }
}

pub fn chunk_path(s: Segment, chunk_first: u64) -> String {
    format!("{}/{chunk_first:010}.seg", seg_dir(s))
}

/// Side file of a chunk rewrite ([`Segs::stage_prepend`]).
fn rewrite_path(s: Segment, chunk_first: u64) -> String {
    format!("{}.rw", chunk_path(s, chunk_first))
}

fn idx(s: Segment) -> usize {
    s as usize - 1
}

/// `chunk_first` of the file that holds `block`.
pub fn chunk_of(block: u64, per_file: u64) -> u64 {
    block / per_file * per_file
}

/// First block of the file that holds `block`: the block-grid start, or a later byte-ceiling
/// cut at or below `block`.
pub fn chunk_start(block: u64, per_file: u64, cuts: &[u64]) -> u64 {
    let aligned = chunk_of(block, per_file);
    cuts.iter()
        .copied()
        .filter(|&c| c <= block)
        .max()
        .map_or(aligned, |c| c.max(aligned))
}

const CHUNK_INDEX: &str = "static/chunk-index.v1";
const CHUNK_INDEX_TMP: &str = "static/chunk-index.v1.tmp";
const CHUNK_INDEX_MAGIC: &[u8; 8] = b"xONECK01";

/// One block's record in one segment (ADR-005 section 6.1).
pub fn frame(block: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + 16);
    v.extend_from_slice(
        &u32::try_from(payload.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    v.extend_from_slice(&block.to_le_bytes());
    v.extend_from_slice(payload);
    v.extend_from_slice(&crc32c(&v).to_le_bytes());
    v
}

/// One complete CRC-valid frame at the start of `b`, if any: `(block, payload, bytes consumed)`.
/// A short, oversize, or CRC-mismatched prefix is `None` and never panics.
pub fn next_frame(b: &[u8]) -> Option<(u64, &[u8], usize)> {
    if b.len() < FRAME_HEAD {
        return None;
    }
    let len = le_u32(&b[..4]) as usize;
    let end = FRAME_HEAD.checked_add(len)?.checked_add(FRAME_TAIL)?;
    if len > MAX_PAYLOAD || b.len() < end || le_u32(&b[end - 4..end]) != crc32c(&b[..end - 4]) {
        return None;
    }
    Some((le_u64(&b[4..12]), &b[FRAME_HEAD..FRAME_HEAD + len], end))
}

/// one segment file read end to end (`xone db segments ls` and `verify`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FileCheck {
    pub size: u64,
    /// The first block the file header names; `None` when the header is bad.
    pub chunk_first: Option<u64>,
    pub frames: u64,
    pub first: Option<u64>,
    pub last: Option<u64>,
    /// Bytes after the last whole frame: a torn or uncommitted tail (fine only in the active file).
    pub tail: u64,
    /// The first bad frame: its byte offset and why. Reading stops there.
    pub bad: Option<(u64, String)>,
}

/// Reads the file at `path` frame by frame through one bounded buffer. With `crc`, every frame's
/// CRC-32C is checked and `each(block, payload)` may reject the frame (a header whose hash is not
/// the canonical one); without, only the frame heads are read (a listing).
pub fn check_file(
    path: &Path,
    crc: bool,
    mut each: impl FnMut(u64, &[u8]) -> Option<String>,
) -> io::Result<FileCheck> {
    use std::io::Read;
    let f = File::open(path)?;
    let size = f.metadata()?.len();
    let mut r = io::BufReader::with_capacity(RECOVERY_BUF, f);
    let mut c = FileCheck {
        size,
        ..FileCheck::default()
    };
    let mut hdr = [0u8; HEADER_LEN as usize];
    if size < HEADER_LEN {
        c.bad = Some((0, "short file header".into()));
        return Ok(c);
    }
    r.read_exact(&mut hdr)?;
    let Some((_, first)) = xseg_header(&hdr) else {
        c.bad = Some((0, "bad XSEG header (magic, version or CRC)".into()));
        return Ok(c);
    };
    c.chunk_first = Some(first);
    let (mut off, mut buf) = (HEADER_LEN, Vec::new());
    while off < size {
        let rest = size - off;
        let mut head = [0u8; FRAME_HEAD];
        if rest < (FRAME_HEAD + FRAME_TAIL) as u64 {
            c.tail = rest;
            break;
        }
        r.read_exact(&mut head)?;
        let len = le_u32(&head[..4]) as usize;
        let block = le_u64(&head[4..12]);
        if head.iter().all(|b| *b == 0) {
            c.tail = rest;
            break;
        }
        if len > MAX_PAYLOAD {
            c.bad = Some((off, format!("frame length {len} over the limit")));
            break;
        }
        let need = (FRAME_HEAD + len + FRAME_TAIL) as u64;
        if need > rest {
            c.tail = rest;
            break;
        }
        if let Some(l) = c.last.filter(|l| block <= *l) {
            c.bad = Some((off, format!("block {block} after block {l}: out of order")));
            break;
        }
        if crc {
            buf.clear();
            buf.extend_from_slice(&head);
            buf.resize(FRAME_HEAD + len + FRAME_TAIL, 0);
            r.read_exact(&mut buf[FRAME_HEAD..])?;
            let n = buf.len();
            if le_u32(&buf[n - 4..]) != crc32c(&buf[..n - 4]) {
                c.bad = Some((off, format!("CRC mismatch in the frame of block {block}")));
                break;
            }
            if let Some(why) = each(block, &buf[FRAME_HEAD..n - 4]) {
                c.bad = Some((off, why));
                break;
            }
        } else {
            r.seek_relative(i64::try_from(len + FRAME_TAIL).unwrap_or(i64::MAX))?;
        }
        c.first.get_or_insert(block);
        c.last = Some(block);
        c.frames += 1;
        off += need;
    }
    Ok(c)
}

/// An XSEG file header at the start of `b`, if the magic, version and CRC match.
pub fn xseg_header(b: &[u8]) -> Option<(Segment, u64)> {
    let n = HEADER_LEN as usize;
    if b.len() < n || &b[..4] != b"XSEG" {
        return None;
    }
    let ver = u16::from_le_bytes(b[4..6].try_into().ok()?);
    if ver != FORMAT_VERSION {
        return None;
    }
    if le_u32(&b[n - 4..n]) != crc32c(&b[..n - 4]) {
        return None;
    }
    // the byte is `Segment::id` (1-based), not an index into `ALL`
    let seg = Segment::ALL.into_iter().find(|s| s.id() == b[6])?;
    Some((seg, le_u64(&b[8..16])))
}

fn header_bytes(s: Segment, chunk_first: u64) -> Vec<u8> {
    let mut v = b"XSEG".to_vec();
    v.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    v.push(s as u8);
    v.push(0);
    v.extend_from_slice(&chunk_first.to_le_bytes());
    v.extend_from_slice(&crc32c(&v).to_le_bytes());
    v
}

fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes(b.try_into().unwrap_or([0; 4]))
}

fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes(b.try_into().unwrap_or([0; 8]))
}

/// How many complete, CRC-valid frames `b` starts with. The reference decoder for
/// [`count_frames_in`].
#[cfg(test)]
fn count_frames(mut b: &[u8]) -> u64 {
    let mut n = 0;
    while b.len() >= FRAME_HEAD {
        let len = le_u32(&b[..4]) as usize;
        let end = FRAME_HEAD + len + FRAME_TAIL;
        if len > MAX_PAYLOAD || b.len() < end || le_u32(&b[end - 4..end]) != crc32c(&b[..end - 4]) {
            break;
        }
        n += 1;
        b = &b[end..];
    }
    n
}

/// Streams `len` bytes of `f` from `off` through a [`RECOVERY_BUF`] buffer.
fn stream(
    f: &impl SegFile,
    off: u64,
    len: u64,
    buf: &mut [u8],
    mut each: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut done = 0u64;
    while done < len {
        let n = usize::try_from(len - done).map_or(buf.len(), |r| r.min(buf.len()));
        let at = off.checked_add(done).ok_or(io::ErrorKind::InvalidData)?;
        f.read_at(at, &mut buf[..n])?;
        each(&buf[..n])?;
        done += n as u64;
    }
    Ok(())
}

/// keccak256 of `len` bytes of `f` from `off`, read with a bounded buffer.
fn digest_range(f: &impl SegFile, off: u64, len: u64, buf: &mut [u8]) -> io::Result<B256> {
    let mut h = Keccak256::new();
    stream(f, off, len, buf, |b| {
        h.update(b);
        Ok(())
    })?;
    Ok(h.finalize())
}

/// [`count_frames`] over the bytes of `f` from `from` to `end`, with a bounded buffer: each frame
/// length is checked against [`MAX_PAYLOAD`] and the remaining length before any payload is read.
fn count_frames_in(f: &impl SegFile, from: u64, end: u64, buf: &mut [u8]) -> u64 {
    let mut n = 0;
    let mut at = from;
    loop {
        let left = end.saturating_sub(at);
        if left < FRAME_HEAD as u64 {
            break;
        }
        let mut head = [0u8; FRAME_HEAD];
        if f.read_at(at, &mut head).is_err() {
            break;
        }
        let len = le_u32(&head[..4]) as usize;
        let size = (FRAME_HEAD + len + FRAME_TAIL) as u64;
        if len > MAX_PAYLOAD || left < size {
            break;
        }
        let mut crc = crc32c_update(!0u32, &head);
        let body = at + FRAME_HEAD as u64;
        if stream(f, body, len as u64, buf, |b| {
            crc = crc32c_update(crc, b);
            Ok(())
        })
        .is_err()
        {
            break;
        }
        let mut tail = [0u8; FRAME_TAIL];
        if f.read_at(body + len as u64, &mut tail).is_err() || le_u32(&tail) != !crc {
            break;
        }
        n += 1;
        at += size;
    }
    n
}

/// Where a staged frame landed.
#[derive(Clone, Copy, Debug)]
pub struct Staged {
    pub start: u64,
    pub end: u64,
    /// keccak256 of the whole frame: the manifest's `tail_digest`.
    pub digest: B256,
    /// A new chunk file was created (kill point K09).
    pub created: bool,
}

/// What the scanner found.
pub struct Scanned {
    pub tails: Vec<SegmentTail>,
    /// A segment file header with another format version (refused as `FormatVersion`).
    pub header_version: Option<u16>,
}

/// Open read handles of closed chunks, most recently used first. A closed chunk
/// below the published one never changes, so a handle stays valid until the chunk is cut,
/// rewritten or removed: those calls drop it (`&mut self`, so never during a read).
struct Readers<F> {
    budget: usize,
    lru: Vec<((usize, u64), Arc<F>)>,
}

/// Default number of read handles kept open (one per closed chunk read lately).
pub const DEFAULT_READERS: usize = 16;

pub struct Segs<D: SegDir> {
    pub dir: D,
    /// Tells the `Segs` of one store open from another: a [`freeze::FreezeJob`] names the one it came from.
    id: u64,
    per_file: u64,
    /// Byte ceiling for a chunk file; 0 means the block grid only.
    max_bytes: u64,
    /// Extra chunk starts created when a file hit the byte ceiling, per segment.
    cuts: [Vec<u64>; 3],
    writers: HashMap<(usize, u64), D::File>,
    readers: Mutex<Readers<D::File>>,
    /// Published end of the active chunk of each segment: (chunk first block, length).
    visible: [Option<(u64, u64)>; 3],
    /// Closed chunks whose authoritative file is the v2 (zstd) sidecar.
    frozen: HashSet<(usize, u64)>,
    /// Generation of each chunk: bumped when the file is truncated or unlinked.
    gens: HashMap<(usize, u64), u64>,
    /// Mapped closed chunks, keyed by `(segment, chunk, generation)`.
    maps: Mutex<HashMap<(usize, u64, u64), Mapped>>,
}

impl<D: SegDir> Segs<D> {
    pub fn new(dir: D, per_file: u64) -> Self {
        Self::new_with(dir, per_file, DEFAULT_CHUNK_BYTES)
    }

    /// [`Self::new`] with an explicit byte ceiling (`0` = no ceiling).
    pub fn new_with(dir: D, per_file: u64, max_bytes: u64) -> Self {
        let cuts = load_cuts(&dir).unwrap_or_else(|| [Vec::new(), Vec::new(), Vec::new()]);
        static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        Self {
            dir,
            id: NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            per_file,
            max_bytes,
            cuts,
            writers: HashMap::new(),
            readers: Mutex::new(Readers {
                budget: DEFAULT_READERS,
                lru: Vec::new(),
            }),
            visible: [None; 3],
            frozen: HashSet::new(),
            gens: HashMap::new(),
            maps: Mutex::new(HashMap::new()),
        }
    }

    /// Chunk file that holds `block` of `s`.
    pub fn chunk(&self, s: Segment, block: u64) -> u64 {
        chunk_start(block, self.per_file, &self.cuts[idx(s)])
    }

    pub fn next_chunk(&self, s: Segment, start: u64) -> u64 {
        let grid = chunk_of(start, self.per_file).saturating_add(self.per_file);
        self.cuts[idx(s)]
            .iter()
            .copied()
            .filter(|&c| c > start)
            .min()
            .map_or(grid, |c| c.min(grid))
    }

    fn persist_cuts(&self) -> Result<(), SegError> {
        save_cuts(&self.dir, &self.cuts)
    }

    fn add_cut(&mut self, s: Segment, block: u64) -> Result<(), SegError> {
        let c = &mut self.cuts[idx(s)];
        if !c.contains(&block) {
            c.push(block);
            c.sort_unstable();
            self.persist_cuts()?;
        }
        Ok(())
    }

    fn prune_cuts(&mut self, m: &Manifest) -> Result<(), SegError> {
        let mut changed = false;
        for e in &m.entries {
            let i = idx(e.segment);
            let n = self.cuts[i].len();
            self.cuts[i].retain(|&c| c <= e.last_block);
            changed |= self.cuts[i].len() != n;
        }
        if changed {
            self.persist_cuts()?;
        }
        Ok(())
    }

    fn lock_readers(&self) -> std::sync::MutexGuard<'_, Readers<D::File>> {
        self.readers.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Keeps at most `n` read handles of closed chunks open; 0 opens the file on every read.
    pub fn set_reader_budget(&mut self, n: usize) {
        let mut r = self.lock_readers();
        r.budget = n;
        r.lru.truncate(n);
    }

    /// The budget of read handles ([`Self::set_reader_budget`]).
    pub fn reader_budget(&self) -> usize {
        self.lock_readers().budget
    }

    /// Read handles open now (never above the budget).
    pub fn open_readers(&self) -> usize {
        self.lock_readers().lru.len()
    }

    fn drop_readers(&mut self, s: Segment, chunk: u64) {
        let key = (idx(s), chunk);
        self.lock_readers().lru.retain(|(k, _)| *k != key);
        let g = self.gens.entry(key).or_insert(0);
        *g = g.saturating_add(1);
        let gen = *g;
        self.maps
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .retain(|k, _| !(k.0 == key.0 && k.1 == key.1 && k.2 < gen));
    }

    /// The handle of `chunk`: from the cache when the chunk is closed, else a fresh open.
    fn reader(
        &self,
        s: Segment,
        chunk: u64,
        closed: bool,
        block: u64,
    ) -> Result<Arc<D::File>, SegError> {
        let key = (idx(s), chunk);
        if closed {
            let mut r = self.lock_readers();
            if let Some(i) = r.lru.iter().position(|(k, _)| *k == key) {
                let hit = r.lru.remove(i);
                let f = hit.1.clone();
                r.lru.insert(0, hit);
                return Ok(f);
            }
        }
        let f = Arc::new(
            self.dir
                .open(&self.file_path(s, chunk))?
                .ok_or(SegError::Corrupt(block))?,
        );
        if closed {
            let mut r = self.lock_readers();
            if r.budget > 0 {
                let b = r.budget;
                r.lru.insert(0, (key, f.clone()));
                r.lru.truncate(b);
            }
        }
        Ok(f)
    }

    /// Re-reads the byte-ceiling cuts from `static/chunk-index.v1`. A reader [`Segs`] loads them
    /// once: a cut its store adds later (a chunk that reached the byte ceiling) moves the blocks
    /// from the cut onward to a new file, which the reader would not look in.
    /// Returns whether the cuts changed.
    pub fn reload_cuts(&mut self) -> bool {
        match load_cuts(&self.dir) {
            Some(c) if c != self.cuts => {
                self.cuts = c;
                true
            }
            _ => false,
        }
    }

    pub fn per_file(&self) -> u64 {
        self.per_file
    }

    pub fn max_bytes(&self) -> u64 {
        self.max_bytes
    }

    /// Publication: readers see up to `m`'s lengths and nothing beyond (ADR-005 section 5, S7).
    pub fn publish(&mut self, m: &Manifest) {
        for e in &m.entries {
            self.visible[idx(e.segment)] = Some((self.chunk(e.segment, e.last_block), e.len));
        }
        let _ = self.prune_cuts(m);
    }

    /// Appends the frame of `block`. Creates the chunk file, with its header, when `block` opens a chunk.
    pub fn stage(&mut self, s: Segment, block: u64, payload: &[u8]) -> Result<Staged, SegError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(SegError::TooLarge {
                block,
                len: payload.len(),
            });
        }
        let i = idx(s);
        let mut chunk = self.chunk(s, block);
        let mut key = (i, chunk);
        self.drop_readers(s, chunk);
        // Only the active chunk of a segment is ever appended to: retire the handles of earlier
        // chunks so a long sync holds at most one writer per segment. Their bytes stay in the page
        // cache; a deferred group commit syncs them through `sync_chunk`, which reopens by path.
        self.writers.retain(|&(si, c), _| si != i || c == chunk);
        let path = chunk_path(s, chunk);
        let mut created = false;
        let mut start = match self.visible[i] {
            Some((c, len)) if c == chunk => {
                if !self.writers.contains_key(&key) {
                    let f = self.dir.open(&path)?.ok_or(SegError::LenMismatch {
                        file: 0,
                        committed: len,
                    })?;
                    self.writers.insert(key, f);
                }
                let file = self.writers.get_mut(&key).ok_or(SegError::Corrupt(block))?;
                let file_len = file.size()?;
                if file_len != len {
                    return Err(SegError::LenMismatch {
                        file: file_len,
                        committed: len,
                    });
                }
                len
            }
            _ => {
                let mut f = self.dir.create(&path)?;
                f.write_at(0, &header_bytes(s, chunk))?;
                self.writers.insert(key, f);
                created = true;
                HEADER_LEN
            }
        };
        let fr = frame(block, payload);
        let end = start.saturating_add(fr.len() as u64);
        if self.max_bytes > 0 && start > HEADER_LEN && end > self.max_bytes {
            // the current file is full: this block opens a new chunk named by its number
            self.add_cut(s, block)?;
            chunk = block;
            key = (i, chunk);
            self.drop_readers(s, chunk);
            self.writers.retain(|&(si, c), _| si != i || c == chunk);
            let path = chunk_path(s, chunk);
            let mut f = self.dir.create(&path)?;
            f.write_at(0, &header_bytes(s, chunk))?;
            self.writers.insert(key, f);
            created = true;
            start = HEADER_LEN;
        }
        let file = self.writers.get_mut(&key).ok_or(SegError::Corrupt(block))?;
        file.write_at(start, &fr)?;
        Ok(Staged {
            start,
            end: start + fr.len() as u64,
            digest: keccak256(&fr),
            created,
        })
    }

    /// Writes the whole chunk file `chunk` of `s` (header, then `frames`) and syncs it. For a datadir
    /// that starts from a snapshot: the chunk holds no committed byte until a manifest names it.
    pub fn write_chunk(&mut self, s: Segment, chunk: u64, frames: &[u8]) -> Result<(), SegError> {
        self.drop_readers(s, chunk);
        let mut f = self.dir.create(&chunk_path(s, chunk))?;
        f.write_at(0, &header_bytes(s, chunk))?;
        f.write_at(HEADER_LEN, frames)?;
        f.sync_all()?;
        Ok(())
    }

    /// Writes `frames` followed by the frames of the live chunk, up to `end` (the committed length of a
    /// head chunk) or the file end, to a side file and syncs it. The live chunk is not touched:
    /// [`Self::finish_rewrite`] puts the side file in its place once a manifest that describes the
    /// new layout is committed. The live frames are copied in pieces, so
    /// memory stays at one piece whatever the chunk size.
    pub fn stage_prepend(
        &mut self,
        s: Segment,
        chunk: u64,
        frames: &[u8],
        end: Option<u64>,
    ) -> Result<(), SegError> {
        const PIECE: u64 = 1 << 20;
        let mut f = self.dir.create(&rewrite_path(s, chunk))?;
        f.write_at(0, &header_bytes(s, chunk))?;
        f.write_at(HEADER_LEN, frames)?;
        if let Some(old) = self.dir.open(&chunk_path(s, chunk))? {
            let size = old.size()?;
            let len = end.map_or(size, |e| e.min(size));
            let shift = frames.len() as u64;
            let mut buf = Vec::new();
            let mut off = HEADER_LEN;
            while off < len {
                let n = (len - off).min(PIECE);
                buf.resize(usize::try_from(n).unwrap_or(0), 0);
                old.read_at(off, &mut buf)?;
                f.write_at(off + shift, &buf)?;
                off += n;
            }
        }
        f.sync_all()?;
        Ok(())
    }

    /// Renames the side file of [`Self::stage_prepend`] over the chunk. The directory sync is the caller's.
    pub fn finish_rewrite(&mut self, s: Segment, chunk: u64) -> Result<(), SegError> {
        self.writers.remove(&(idx(s), chunk));
        self.drop_readers(s, chunk);
        self.dir
            .rename(&rewrite_path(s, chunk), &chunk_path(s, chunk))?;
        Ok(())
    }

    /// At open: finishes a staged rewrite whose manifest was committed (the manifest's first block is at
    /// or below the side file's first frame) and removes one whose manifest was not.
    pub fn recover_rewrites(&mut self, m: &Manifest) -> Result<(), SegError> {
        let mut changed = false;
        for e in &m.entries {
            let s = e.segment;
            for name in self.dir.list(seg_dir(s))? {
                let Some(c) = name
                    .strip_suffix(".seg.rw")
                    .and_then(|n| n.parse::<u64>().ok())
                else {
                    continue;
                };
                let path = rewrite_path(s, c);
                let first = self.dir.open(&path)?.and_then(|f| {
                    let mut b = [0u8; FRAME_HEAD];
                    f.read_at(HEADER_LEN, &mut b).ok()?;
                    Some(le_u64(&b[4..]))
                });
                if first.is_some_and(|b| e.first_block <= b) {
                    self.finish_rewrite(s, c)?;
                } else {
                    self.dir.remove(&path)?;
                }
                changed = true;
            }
        }
        if changed {
            self.sync_dirs()?;
        }
        Ok(())
    }

    /// `fsync` of the file `block` was staged in.
    pub fn sync_file(&mut self, s: Segment, block: u64) -> Result<(), SegError> {
        let key = (idx(s), self.chunk(s, block));
        if let Some(f) = self.writers.get_mut(&key) {
            f.sync_all()?;
        }
        Ok(())
    }

    /// `fsync` of the three segment directories.
    pub fn sync_dirs(&self) -> Result<(), SegError> {
        for s in Segment::ALL {
            self.dir.sync(seg_dir(s))?;
        }
        Ok(())
    }

    /// The payload of `block`, whose frame starts at `start`. Never reads beyond the published length.
    ///
    /// Every boundary is checked before the payload buffer is allocated: the frame must lie
    /// after the file header, within the published length of an active chunk and within the actual
    /// file length, without arithmetic overflow. A frame that runs past the end of the file is
    /// damage (`Corrupt`), not a large allocation followed by a failed read. The CRC is computed
    /// over the header and payload as they are, without copying the payload.
    fn mapped(&self, s: Segment, chunk: u64, block: u64) -> Result<Option<Mapped>, SegError> {
        let gen = self.gens.get(&(idx(s), chunk)).copied().unwrap_or(0);
        let key = (idx(s), chunk, gen);
        {
            let g = self.maps.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(m) = g.get(&key) {
                return Ok(Some(m.clone()));
            }
        }
        let f = self.reader(s, chunk, true, block)?;
        let Some(mut m) = f.map()? else {
            return Ok(None);
        };
        m.gen = gen;
        let mut g = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        Ok(Some(g.entry(key).or_insert(m).clone()))
    }

    fn frame_bounds(
        &self,
        s: Segment,
        chunk: u64,
        block: u64,
    ) -> Result<(Option<u64>, bool), SegError> {
        let published = match self.visible[idx(s)] {
            Some((c, len)) if c == chunk => Some(len),
            Some((c, _)) if c < chunk => return Err(SegError::Beyond(block)),
            _ => None,
        };
        let closed = matches!(self.visible[idx(s)], Some((c, _)) if c > chunk);
        Ok((published, closed))
    }

    fn read_from(
        &self,
        f: &impl SegFile,
        published: Option<u64>,
        block: u64,
        start: u64,
    ) -> Result<Vec<u8>, SegError> {
        let file_len = f.size()?;
        let file_head = freeze::read_head(f)?;
        if start < file_head.len {
            return Err(SegError::Corrupt(block));
        }
        let head_end = start
            .checked_add(FRAME_HEAD as u64)
            .ok_or(SegError::Corrupt(block))?;
        if published.is_some_and(|limit| head_end > limit) {
            return Err(SegError::Beyond(block));
        }
        if head_end > file_len {
            return Err(SegError::Corrupt(block));
        }
        let mut head = [0u8; FRAME_HEAD];
        f.read_at(start, &mut head)?;
        let len = le_u32(&head[..4]) as usize;
        if len > MAX_PAYLOAD || le_u64(&head[4..]) != block {
            return Err(SegError::Corrupt(block));
        }
        let frame_end = head_end
            .checked_add((len + FRAME_TAIL) as u64)
            .ok_or(SegError::Corrupt(block))?;
        if published.is_some_and(|limit| frame_end > limit) {
            return Err(SegError::Beyond(block));
        }
        if frame_end > file_len {
            // truncated: the declared length or its CRC runs past the end of the file
            return Err(SegError::Corrupt(block));
        }
        let mut payload = vec![0u8; len];
        f.read_at(head_end, &mut payload)?;
        let mut tail = [0u8; FRAME_TAIL];
        f.read_at(head_end + len as u64, &mut tail)?;
        let crc = !crc32c_update(crc32c_update(!0u32, &head), &payload);
        if le_u32(&tail) != crc {
            return Err(SegError::Corrupt(block));
        }
        if file_head.is_zstd() {
            freeze::unwrap_zstd(&payload, &file_head.dict)
        } else {
            Ok(payload)
        }
    }

    pub fn read(&self, s: Segment, block: u64, start: u64) -> Result<Vec<u8>, SegError> {
        let chunk = self.chunk(s, block);
        let (published, closed) = self.frame_bounds(s, chunk, block)?;
        if closed {
            if let Some(m) = self.mapped(s, chunk, block)? {
                if m.gen == self.gens.get(&(idx(s), chunk)).copied().unwrap_or(0) {
                    return self.read_from(&SliceFile(m.bytes()), published, block, start);
                }
            }
        }
        let f = self.reader(s, chunk, closed, block)?;
        self.read_from(&*f, published, block, start)
    }

    /// Cuts the chunk file `chunk` to `len`. Not durable until [`Self::sync_chunk`] and a directory sync.
    pub fn truncate(&mut self, s: Segment, chunk: u64, len: u64) -> Result<(), SegError> {
        self.writers.remove(&(idx(s), chunk));
        self.drop_readers(s, chunk);
        if let Some(mut f) = self.dir.open(&chunk_path(s, chunk))? {
            f.set_len(len)?;
        }
        Ok(())
    }

    /// `fsync` of the chunk file `chunk`.
    pub fn sync_chunk(&mut self, s: Segment, chunk: u64) -> Result<(), SegError> {
        if let Some(mut f) = self.dir.open(&chunk_path(s, chunk))? {
            f.sync_all()?;
        }
        Ok(())
    }

    /// Chunk files of `s`, by first block.
    pub fn chunks(&self, s: Segment) -> Result<Vec<u64>, SegError> {
        let mut v: Vec<u64> = self
            .dir
            .list(seg_dir(s))?
            .iter()
            .filter_map(|n| {
                n.strip_suffix(".seg.v2")
                    .or_else(|| n.strip_suffix(".seg"))?
                    .parse()
                    .ok()
            })
            .collect();
        v.sort_unstable();
        v.dedup();
        Ok(v)
    }

    /// Unlinks one chunk file. The directory sync is the caller's.
    pub fn remove_chunk(&mut self, s: Segment, chunk: u64) -> Result<(), SegError> {
        self.writers.remove(&(idx(s), chunk));
        self.drop_readers(s, chunk);
        self.dir.remove(&chunk_path(s, chunk))?;
        self.dir.remove(&freeze::v2_path(s, chunk))?;
        self.dir.remove(&freeze::v2_tmp_path(s, chunk))?;
        self.frozen.remove(&(idx(s), chunk));
        Ok(())
    }

    /// Copies the bytes of `chunk` from `from` to its end into `quarantine/`, synced (ADR-005 D14).
    pub fn quarantine(&self, s: Segment, chunk: u64, from: u64, tag: &str) -> Result<(), SegError> {
        let Some(f) = self.dir.open(&chunk_path(s, chunk))? else {
            return Ok(());
        };
        let len = f.size()?.saturating_sub(from);
        let name = format!("quarantine/{}-{chunk:010}-{tag}.bin", s as u8);
        let mut q = self.dir.create(&name)?;
        let mut buf = vec![0u8; RECOVERY_BUF];
        let mut at = 0u64;
        // Any read or write error (short read, ENOSPC) returns before the copy is synced; the
        // caller truncates the source only after this returns Ok.
        stream(&f, from, len, &mut buf, |b| {
            q.write_at(at, b)?;
            at += b.len() as u64;
            Ok(())
        })?;
        if q.size()? != len {
            return Err(
                io::Error::new(io::ErrorKind::WriteZero, "quarantine copy is short").into(),
            );
        }
        q.sync_all()?;
        self.dir.sync("quarantine")?;
        Ok(())
    }

    /// P4 (ADR-005 section 7): per segment, the active file's length, whether the committed
    /// tail frame verifies, and the complete CRC-valid frames after it. `start_of(seg, block)` is
    /// the frame start offset the index holds.
    pub fn scan(
        &self,
        manifest: &ManifestState,
        start_of: impl Fn(Segment, u64) -> Option<u64>,
    ) -> Result<Scanned, SegError> {
        let mut header_version = None;
        let mut tails = Vec::new();
        let mut buf = vec![0u8; RECOVERY_BUF];
        for s in Segment::ALL {
            let none = |present| SegmentTail {
                segment: s,
                present,
                file_len: 0,
                committed_tail_ok: false,
                ahead_frames: 0,
            };
            let ManifestState::Ok(m) = manifest else {
                tails.push(none(!self.chunks(s)?.is_empty()));
                continue;
            };
            let e = &m.entries[idx(s)];
            let chunk = self.chunk(s, e.last_block);
            let Some(f) = self.dir.open(&chunk_path(s, chunk))? else {
                tails.push(none(false));
                continue;
            };
            let file_len = f.size()?;
            let parsed = freeze::read_head(&f);
            let mut head_ok = parsed.is_ok();
            if let Err(SegError::Format(v)) = parsed.as_ref() {
                header_version = Some(*v);
                head_ok = false;
            }
            let hdr_len = parsed.as_ref().map(|h| h.len).unwrap_or(HEADER_LEN);
            let ok = head_ok
                && file_len >= e.len
                && start_of(s, e.last_block).is_some_and(|start| {
                    // The committed tail is one frame: a longer span cannot match its digest.
                    start >= hdr_len
                        && start < e.len
                        && e.len - start <= MAX_FRAME
                        && digest_range(&f, start, e.len - start, &mut buf)
                            .is_ok_and(|d| d == e.tail_digest)
                });
            let mut ahead = 0;
            if ok && file_len > e.len {
                ahead = count_frames_in(&f, e.len, file_len, &mut buf);
            }
            tails.push(SegmentTail {
                segment: s,
                present: true,
                file_len,
                committed_tail_ok: ok,
                ahead_frames: ahead,
            });
        }
        Ok(Scanned {
            tails,
            header_version,
        })
    }

    /// Chunk files no committed byte can live in: after the head's chunk, or wholly below the first
    /// retained block (ADR-005 sections 7 and 10).
    pub fn orphans(&self, m: &Manifest) -> Result<Vec<(Segment, u64)>, SegError> {
        let mut v = Vec::new();
        for e in &m.entries {
            let head_chunk = self.chunk(e.segment, e.last_block);
            for c in self.chunks(e.segment)? {
                if c > head_chunk || self.next_chunk(e.segment, c) <= e.first_block {
                    v.push((e.segment, c));
                }
            }
        }
        Ok(v)
    }
}

fn load_cuts<D: SegDir>(dir: &D) -> Option<[Vec<u64>; 3]> {
    let f = dir.open(CHUNK_INDEX).ok().flatten()?;
    let n = usize::try_from(f.size().ok()?).ok()?;
    if n < 8 + 8 + 4 {
        return None;
    }
    let mut b = vec![0u8; n];
    f.read_at(0, &mut b).ok()?;
    if b.len() < 20 || &b[..8] != CHUNK_INDEX_MAGIC {
        return None;
    }
    let count = u32::from_le_bytes(b[16..20].try_into().ok()?) as usize;
    let mut cuts = [Vec::new(), Vec::new(), Vec::new()];
    let mut off = 20;
    for _ in 0..count {
        if off + 9 > b.len() {
            return None;
        }
        let i = b[off] as usize;
        off += 1;
        let start = u64::from_be_bytes(b[off..off + 8].try_into().ok()?);
        off += 8;
        if i < 3 {
            cuts[i].push(start);
        }
    }
    for c in &mut cuts {
        c.sort_unstable();
        c.dedup();
    }
    Some(cuts)
}

fn save_cuts<D: SegDir>(dir: &D, cuts: &[Vec<u64>; 3]) -> Result<(), SegError> {
    let mut b = Vec::from(*CHUNK_INDEX_MAGIC);
    b.extend_from_slice(&0u64.to_le_bytes());
    let count = cuts.iter().map(|c| c.len()).sum::<usize>();
    b.extend_from_slice(&(count as u32).to_le_bytes());
    for (i, c) in cuts.iter().enumerate() {
        for start in c {
            b.push(i as u8);
            b.extend_from_slice(&start.to_be_bytes());
        }
    }
    let mut f = dir.create(CHUNK_INDEX_TMP)?;
    f.write_at(0, &b)?;
    f.sync_all()?;
    dir.rename(CHUNK_INDEX_TMP, CHUNK_INDEX)?;
    dir.sync("static")?;
    Ok(())
}

/// The entry of `m` for `s`.
pub fn entry(m: &Manifest, s: Segment) -> &SegmentEntry {
    &m.entries[idx(s)]
}

// ---- legacy journal (ADR-005 section 6.4): never written now; start-up deletes a leftover from an old datadir

pub const JOURNAL: &str = "journal/intent";
pub const JOURNAL_TMP: &str = "journal/intent.tmp";

// ---- the file system

pub struct OsFile(File);

impl SegFile for OsFile {
    fn write_at(&mut self, off: u64, data: &[u8]) -> io::Result<()> {
        self.0.write_all_at(data, off)
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.0.read_exact_at(buf, off)
    }
    fn size(&self) -> io::Result<u64> {
        Ok(self.0.metadata()?.len())
    }
    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.0.set_len(len)
    }
    fn sync_all(&mut self) -> io::Result<()> {
        self.0.sync_all()
    }

    fn map(&self) -> io::Result<Option<Mapped>> {
        struct MmapBytes(memmap2::Mmap);
        impl AsRef<[u8]> for MmapBytes {
            fn as_ref(&self) -> &[u8] {
                &self.0
            }
        }
        #[allow(unsafe_code)]
        // SAFETY: the file is a sealed closed chunk; we bump the generation and drop the
        // mapping before truncating or replacing it.
        let m = unsafe { memmap2::Mmap::map(&self.0)? };
        Ok(Some(Mapped {
            inner: Arc::new(MmapBytes(m)),
            gen: 0,
        }))
    }
}

/// A datadir on disk. Holds the exclusive lock of `datadir/LOCK` while it lives (ADR-005 N5, P1); a
/// clone shares the lock (a reader of the same datadir).
#[derive(Clone)]
pub struct OsDir {
    root: PathBuf,
    /// Where the `static/` names live: `root/static`, or the path recorded in
    /// [`STATIC_PATH_FILE`] (`--datadir.ancient`).
    static_root: PathBuf,
    _lock: Arc<File>,
    _static_lock: Arc<File>,
}

/// The file in the datadir naming a segment tree kept outside it (one absolute path, one line).
pub const STATIC_PATH_FILE: &str = "segments.path";
/// The datadir's copy of its segment tree's identity.
pub const ID_FILE: &str = "segments.id";
/// The identity file inside a segment tree; it must equal the datadir's [`ID_FILE`].
pub const TREE_ID_FILE: &str = "SEGMENTS_ID";

fn take_lock(path: &Path, what: &str) -> io::Result<File> {
    let lock = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(path)?;
    lock.try_lock().map_err(|e| match e {
        fs::TryLockError::WouldBlock => io::Error::new(
            io::ErrorKind::WouldBlock,
            format!("the {what} is in use by another process (locked)"),
        ),
        fs::TryLockError::Error(e) => e,
    })?;
    Ok(lock)
}

fn read_id(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(s) => Ok(Some(s.trim().to_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Writes `body` to `path` through a synced temporary file and a rename, then syncs the directory.
fn write_synced(path: &Path, body: &str) -> io::Result<()> {
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let tmp = path.with_extension("tmp");
    let mut f = File::create(&tmp)?;
    io::Write::write_all(&mut f, body.as_bytes())?;
    f.sync_all()?;
    fs::rename(&tmp, path)?;
    File::open(dir)?.sync_all()
}

/// The segment tree `root` uses now: the recorded path, else `root/static`.
pub fn static_root_of(root: &Path) -> io::Result<PathBuf> {
    Ok(match read_id(&root.join(STATIC_PATH_FILE))? {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => root.join("static"),
    })
}

fn new_id(root: &Path) -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let seed = format!("{}|{nanos}|{}", root.display(), std::process::id());
    format!("{:x}", keccak256(seed.as_bytes()))
}

fn mismatch(tree: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        format!(
            "segment tree {}: {why}; pass --datadir.ancient with the path of this datadir's tree",
            tree.display()
        ),
    )
}

fn has_segment_files(tree: &Path) -> io::Result<bool> {
    for s in ["headers", "bodies", "receipts"] {
        match fs::read_dir(tree.join(s)) {
            Ok(mut rd) => {
                if rd.next().is_some() {
                    return Ok(true);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

/// Checks that `tree` is the segment tree of datadir `root` (ADR-005 identity). A new
/// pair (neither id written) is stamped; any other disagreement fails without writing anything.
fn check_identity(root: &Path, tree: &Path) -> io::Result<()> {
    match (
        read_id(&root.join(ID_FILE))?,
        read_id(&tree.join(TREE_ID_FILE))?,
    ) {
        (Some(a), Some(b)) if a == b => Ok(()),
        // a stop between the two writes of a new pair below leaves the tree stamped and
        // the datadir not. A tree with no segment file holds nothing to protect: finish the pair.
        (None, Some(b)) if !has_segment_files(tree)? => write_synced(&root.join(ID_FILE), &b),
        (Some(_), Some(_)) | (None, Some(_)) => {
            Err(mismatch(tree, "it belongs to another datadir"))
        }
        (Some(_), None) => Err(mismatch(tree, "missing, empty or not a segment tree")),
        (None, None) => {
            let id = new_id(root);
            fs::create_dir_all(tree)?;
            write_synced(&tree.join(TREE_ID_FILE), &id)?;
            write_synced(&root.join(ID_FILE), &id)
        }
    }
}

/// Points datadir `root` at the segment tree `path` (`--datadir.ancient`), before
/// [`OsDir::open`]. The tree must carry this datadir's identity; an empty or missing `path` is
/// accepted only while the datadir holds no segment files yet (a new node). A wrong path fails
/// with an [`io::ErrorKind::InvalidData`] error and changes nothing.
pub fn set_static_root(root: &Path, path: &Path) -> io::Result<()> {
    fs::create_dir_all(root)?;
    let _lock = take_lock(&root.join("LOCK"), "datadir")?;
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let current = static_root_of(root)?;
    if current == path {
        return Ok(());
    }
    let root_id = read_id(&root.join(ID_FILE))?;
    let tree_id = read_id(&path.join(TREE_ID_FILE))?;
    match (root_id, tree_id) {
        (Some(a), Some(b)) if a == b => {}
        (_, Some(_)) => return Err(mismatch(&path, "it belongs to another datadir")),
        (Some(_), None) | (None, None) => {
            if has_segment_files(&current)? {
                return Err(mismatch(
                    &path,
                    "missing, empty or not a segment tree (move the existing tree there first)",
                ));
            }
            if has_segment_files(&path)? {
                return Err(mismatch(&path, "holds segment files without an identity"));
            }
            let id = match read_id(&root.join(ID_FILE))? {
                Some(id) => id,
                None => new_id(root),
            };
            fs::create_dir_all(&path)?;
            write_synced(&path.join(TREE_ID_FILE), &id)?;
            write_synced(&root.join(ID_FILE), &id)?;
        }
    }
    let shown = path.to_str().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "the segment path is not UTF-8")
    })?;
    write_synced(&root.join(STATIC_PATH_FILE), &format!("{shown}\n"))
}

impl OsDir {
    /// Creates the directory layout and takes the lock. Fails if another process holds it. The
    /// `static/` names live in the tree [`static_root_of`] names, which must carry this datadir's
    /// identity.
    pub fn open(root: &Path) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        let lock = take_lock(&root.join("LOCK"), "datadir")?;
        let static_root = static_root_of(root)?;
        check_identity(root, &static_root)?;
        let static_lock = take_lock(&static_root.join("LOCK"), "segment tree")?;
        let d = Self {
            root: root.to_owned(),
            static_root,
            _lock: Arc::new(lock),
            _static_lock: Arc::new(static_lock),
        };
        for p in [
            "static/headers",
            "static/bodies",
            "static/receipts",
            "journal",
            "quarantine",
        ] {
            fs::create_dir_all(d.path(p))?;
        }
        for p in [
            "static/headers",
            "static/bodies",
            "static/receipts",
            "static",
            "journal",
            "quarantine",
            ".",
        ] {
            d.sync(p)?;
        }
        Ok(d)
    }

    /// The file a datadir-relative name resolves to: `static/...` under the segment tree.
    fn path(&self, name: &str) -> PathBuf {
        if name == "static" {
            return self.static_root.clone();
        }
        match name.strip_prefix("static/") {
            Some(rest) => self.static_root.join(rest),
            None => self.root.join(name),
        }
    }

    /// The segment tree in use (`root/static` unless `--datadir.ancient` moved it).
    pub fn static_root(&self) -> &Path {
        &self.static_root
    }

    pub fn root(&self) -> &Path {
        &self.root
    }
}

impl SegDir for OsDir {
    type File = OsFile;
    fn create(&self, name: &str) -> io::Result<OsFile> {
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(self.path(name))
            .map(OsFile)
    }
    fn open(&self, name: &str) -> io::Result<Option<OsFile>> {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .open(self.path(name))
        {
            Ok(f) => Ok(Some(OsFile(f))),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        }
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        let rd = match fs::read_dir(self.path(dir)) {
            Ok(r) => r,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        let mut v = Vec::new();
        for e in rd {
            v.push(e?.file_name().to_string_lossy().into_owned());
        }
        v.sort();
        Ok(v)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        fs::rename(self.path(from), self.path(to))
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        match fs::remove_file(self.path(name)) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        }
    }
    fn sync(&self, dir: &str) -> io::Result<()> {
        File::open(self.path(dir))?.sync_all()
    }
    fn boot_id(&self) -> String {
        fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_or_else(|_| "unknown".into(), |s| s.trim().to_owned())
    }
}

#[cfg(test)]
mod read_bounds_tests {
    use super::*;

    fn segs(tag: &str) -> (PathBuf, Segs<OsDir>) {
        let p = std::env::temp_dir().join(format!("xone-segread-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        let d = OsDir::open(&p).unwrap();
        (p, Segs::new(d, 10))
    }

    #[test]
    fn valid_frames_at_the_file_boundary_read_unchanged() {
        let (p, mut sg) = segs("ok");
        let (a, b) = (frame(0, b"first"), frame(1, b"second, the last frame"));
        let mut frames = a.clone();
        frames.extend_from_slice(&b);
        sg.write_chunk(Segment::Headers, 0, &frames).unwrap();
        assert_eq!(sg.read(Segment::Headers, 0, HEADER_LEN).unwrap(), b"first");
        let second = HEADER_LEN + a.len() as u64;
        assert_eq!(
            sg.read(Segment::Headers, 1, second).unwrap(),
            b"second, the last frame"
        );
        let _ = fs::remove_dir_all(&p);
    }

    /// a staged rewrite never touches the live chunk; at open it is finished when the
    /// manifest names its first block and dropped when it does not.
    #[test]
    fn a_staged_rewrite_is_finished_or_dropped_by_the_manifest() {
        let (p, mut sg) = segs("rewrite");
        let old = frame(5, b"committed");
        sg.write_chunk(Segment::Headers, 0, &old).unwrap();
        let mut new = frame(4, b"backfilled");
        new.extend_from_slice(&old);
        let entry = |first_block| SegmentEntry {
            segment: Segment::Headers,
            first_block,
            last_block: 5,
            len: 0,
            tail_digest: B256::ZERO,
        };
        let manifest = |first_block| Manifest {
            generation: 1,
            head_number: 5,
            head_hash: B256::ZERO,
            entries: [entry(first_block); 3],
        };
        // killed before the commit: the old manifest (first block 5) drops the side file
        sg.stage_prepend(Segment::Headers, 0, &new, Some(HEADER_LEN))
            .unwrap();
        assert_eq!(
            sg.read(Segment::Headers, 5, HEADER_LEN).unwrap(),
            b"committed"
        );
        sg.recover_rewrites(&manifest(5)).unwrap();
        assert!(sg
            .dir
            .open(&rewrite_path(Segment::Headers, 0))
            .unwrap()
            .is_none());
        assert_eq!(
            sg.read(Segment::Headers, 5, HEADER_LEN).unwrap(),
            b"committed"
        );
        // killed after the commit: the new manifest (first block 4) finishes it
        sg.stage_prepend(Segment::Headers, 0, &new, Some(HEADER_LEN))
            .unwrap();
        sg.recover_rewrites(&manifest(4)).unwrap();
        assert!(sg
            .dir
            .open(&rewrite_path(Segment::Headers, 0))
            .unwrap()
            .is_none());
        assert_eq!(
            sg.read(Segment::Headers, 4, HEADER_LEN).unwrap(),
            b"backfilled"
        );
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn a_huge_declared_length_in_a_short_file_is_corrupt_without_allocating() {
        let (p, mut sg) = segs("huge");
        // a frame head that declares MAX_PAYLOAD bytes, in a file of a few bytes
        let mut fr = Vec::new();
        fr.extend_from_slice(&(MAX_PAYLOAD as u32).to_le_bytes());
        fr.extend_from_slice(&0u64.to_le_bytes());
        fr.extend_from_slice(b"tiny");
        sg.write_chunk(Segment::Bodies, 0, &fr).unwrap();
        assert!(matches!(
            sg.read(Segment::Bodies, 0, HEADER_LEN),
            Err(SegError::Corrupt(0))
        ));
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn overflow_truncated_crc_and_bad_offsets_are_corrupt() {
        let (p, mut sg) = segs("trunc");
        let mut fr = frame(0, b"payload");
        // cut two bytes of the CRC
        fr.truncate(fr.len() - 2);
        sg.write_chunk(Segment::Receipts, 0, &fr).unwrap();
        assert!(matches!(
            sg.read(Segment::Receipts, 0, HEADER_LEN),
            Err(SegError::Corrupt(0))
        ));
        // an offset whose frame end overflows u64, and one inside the file header
        assert!(matches!(
            sg.read(Segment::Receipts, 0, u64::MAX - 4),
            Err(SegError::Corrupt(0))
        ));
        assert!(matches!(
            sg.read(Segment::Receipts, 0, 0),
            Err(SegError::Corrupt(0))
        ));
        // a damaged CRC of the right length
        let mut bad = frame(0, b"payload");
        let n = bad.len();
        bad[n - 1] ^= 0xff;
        sg.write_chunk(Segment::Receipts, 0, &bad).unwrap();
        assert!(matches!(
            sg.read(Segment::Receipts, 0, HEADER_LEN),
            Err(SegError::Corrupt(0))
        ));
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn next_frame_rejects_a_cut_or_bad_crc() {
        let fr = frame(7, b"payload");
        let (n, payload, used) = next_frame(&fr).expect("valid frame");
        assert_eq!((n, payload, used), (7, b"payload".as_ref(), fr.len()));
        assert!(next_frame(&fr[..fr.len() - 1]).is_none());
        let mut bad = fr.clone();
        *bad.last_mut().unwrap() ^= 0xff;
        assert!(next_frame(&bad).is_none());
        let mut two = fr.clone();
        two.extend_from_slice(&frame(8, b"yy"));
        let (_, _, a) = next_frame(&two).unwrap();
        let (n2, p2, b) = next_frame(&two[a..]).unwrap();
        assert_eq!((n2, p2), (8, b"yy".as_ref()));
        assert_eq!(a + b, two.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("xone-segroot-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    /// reads of closed chunks reuse their handles, never hold more than the budget, and a
    /// removed chunk is never answered from an old handle.
    #[test]
    fn closed_chunk_readers_are_reused_bounded_and_dropped_on_prune() {
        let base = tmp("readers");
        let mut sg = Segs::new(OsDir::open(&base).unwrap(), 2);
        let mut at = Vec::new();
        for b in 0..8u64 {
            let st = sg
                .stage(Segment::Bodies, b, format!("body{b}").as_bytes())
                .unwrap();
            at.push(st.start);
            let entry = |segment, len| SegmentEntry {
                segment,
                first_block: 0,
                last_block: b,
                len,
                tail_digest: B256::ZERO,
            };
            sg.publish(&Manifest {
                generation: b + 1,
                head_number: b,
                head_hash: B256::ZERO,
                entries: [
                    entry(Segment::Headers, HEADER_LEN),
                    entry(Segment::Bodies, st.end),
                    entry(Segment::Receipts, HEADER_LEN),
                ],
            });
        }
        sg.set_reader_budget(2);
        let read = |sg: &Segs<OsDir>, b: u64| sg.read(Segment::Bodies, b, at[b as usize]);
        assert_eq!(read(&sg, 0).unwrap(), b"body0");
        let first = sg.lock_readers().lru[0].1.clone();
        assert_eq!(read(&sg, 1).unwrap(), b"body1");
        assert_eq!(sg.open_readers(), 1, "same chunk, same handle");
        assert!(Arc::ptr_eq(&first, &sg.lock_readers().lru[0].1));
        for b in [2, 4, 0, 6] {
            assert_eq!(read(&sg, b).unwrap(), format!("body{b}").as_bytes());
            assert!(sg.open_readers() <= 2);
        }
        // the active chunk (blocks 6 and 7) is read without a cached handle
        sg.set_reader_budget(0);
        assert_eq!(read(&sg, 7).unwrap(), b"body7");
        assert_eq!(sg.open_readers(), 0);
        sg.set_reader_budget(2);
        // pruning chunk 0 drops its handle: the read fails, it does not use the old file
        assert_eq!(read(&sg, 0).unwrap(), b"body0");
        sg.remove_chunk(Segment::Bodies, 0).unwrap();
        assert!(matches!(read(&sg, 0), Err(SegError::Corrupt(0))));
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn separate_tree_is_used_and_checked() {
        let base = tmp("sep");
        let (root, tree) = (base.join("dd"), base.join("cold"));
        set_static_root(&root, &tree).unwrap();
        {
            let d = OsDir::open(&root).unwrap();
            assert_eq!(d.static_root(), tree.as_path());
            let mut f = d.create("static/headers/0").unwrap();
            f.write_at(0, b"h").unwrap();
        }
        assert!(tree.join("headers/0").exists());
        assert!(!root.join("static/headers/0").exists());
        // Reopening finds the recorded path without the flag.
        OsDir::open(&root).unwrap();
        // The same path again is a no-op.
        set_static_root(&root, &tree).unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    /// the operator moves the tree to a new place and passes the new path: it is accepted
    /// (the identity matches), the files are found there, and the old path is not used again.
    #[test]
    fn a_moved_tree_is_accepted_with_its_new_path() {
        let base = tmp("moved");
        let (root, tree, moved) = (base.join("dd"), base.join("cold"), base.join("cold-new"));
        set_static_root(&root, &tree).unwrap();
        {
            let d = OsDir::open(&root).unwrap();
            let mut f = d.create("static/bodies/0").unwrap();
            f.write_at(0, b"b").unwrap();
        }
        fs::rename(&tree, &moved).unwrap();
        // the old path no longer opens: no start with no history
        assert!(OsDir::open(&root).is_err());
        set_static_root(&root, &moved).unwrap();
        let d = OsDir::open(&root).unwrap();
        assert_eq!(d.static_root(), moved.as_path());
        assert!(moved.join("bodies/0").exists());
        assert!(!tree.exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn wrong_or_missing_tree_fails_and_changes_nothing() {
        let base = tmp("wrong");
        let (root, tree) = (base.join("dd"), base.join("cold"));
        set_static_root(&root, &tree).unwrap();
        OsDir::open(&root)
            .unwrap()
            .create("static/bodies/0")
            .unwrap();
        let recorded = fs::read_to_string(root.join(STATIC_PATH_FILE)).unwrap();
        // An empty path while the datadir has segment files.
        let e = set_static_root(&root, &base.join("empty")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        // Another datadir's tree.
        let (other, other_tree) = (base.join("dd2"), base.join("cold2"));
        set_static_root(&other, &other_tree).unwrap();
        OsDir::open(&other).unwrap();
        let e = set_static_root(&root, &other_tree).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            fs::read_to_string(root.join(STATIC_PATH_FILE)).unwrap(),
            recorded
        );
        // The recorded tree gone: open fails rather than starting with no history.
        fs::remove_dir_all(&tree).unwrap();
        let e = OsDir::open(&root).err().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn existing_tree_moves_out_of_the_datadir() {
        let base = tmp("move");
        let root = base.join("dd");
        OsDir::open(&root)
            .unwrap()
            .create("static/receipts/0")
            .unwrap();
        assert!(root.join(ID_FILE).exists());
        let cold = base.join("cold");
        fs::rename(root.join("static"), &cold).unwrap();
        set_static_root(&root, &cold).unwrap();
        let d = OsDir::open(&root).unwrap();
        assert!(d.open("static/receipts/0").unwrap().is_some());
        let _ = fs::remove_dir_all(&base);
    }

    /// A file that reports `len` bytes, all zero, and records the largest read.
    struct Huge {
        len: u64,
        max_read: std::cell::Cell<usize>,
    }

    impl SegFile for Huge {
        fn write_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
            Ok(())
        }
        fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
            self.max_read.set(self.max_read.get().max(buf.len()));
            if off + buf.len() as u64 > self.len {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            buf.fill(0);
            Ok(())
        }
        fn size(&self) -> io::Result<u64> {
            Ok(self.len)
        }
        fn set_len(&mut self, _: u64) -> io::Result<()> {
            Ok(())
        }
        fn sync_all(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn streamed_scan_matches_the_slice_decoder() {
        struct Mem(Vec<u8>);
        impl SegFile for Mem {
            fn write_at(&mut self, _: u64, _: &[u8]) -> io::Result<()> {
                Ok(())
            }
            fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
                let o = off as usize;
                let src = self
                    .0
                    .get(o..o + buf.len())
                    .ok_or(io::ErrorKind::UnexpectedEof)?;
                buf.copy_from_slice(src);
                Ok(())
            }
            fn size(&self) -> io::Result<u64> {
                Ok(self.0.len() as u64)
            }
            fn set_len(&mut self, _: u64) -> io::Result<()> {
                Ok(())
            }
            fn sync_all(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut b = frame(1, &[7u8; 100_000]);
        b.extend(frame(2, b"bbb"));
        b.extend_from_slice(&frame(3, b"c")[..5]);
        let mut buf = vec![0u8; 1000];
        for v in [b.clone(), {
            let mut c = b.clone();
            c[6] ^= 1;
            c
        }] {
            let f = Mem(v.clone());
            assert_eq!(
                count_frames_in(&f, 0, v.len() as u64, &mut buf),
                count_frames(&v)
            );
        }
        let f = Mem(b.clone());
        assert_eq!(
            digest_range(&f, 0, 1234, &mut buf).unwrap(),
            keccak256(&b[..1234])
        );
    }

    #[test]
    fn huge_suffix_reads_with_a_bounded_buffer() {
        let f = Huge {
            len: 1 << 40,
            max_read: 0.into(),
        };
        // A zero header names an empty payload; its CRC does not match zero, so nothing counts.
        let mut buf = vec![0u8; RECOVERY_BUF];
        assert_eq!(count_frames_in(&f, HEADER_LEN, f.len, &mut buf), 0);
        assert!(f.max_read.get() <= RECOVERY_BUF);
        assert!(digest_range(&f, 0, 1 << 22, &mut buf).is_ok());
        assert!(f.max_read.get() <= RECOVERY_BUF);
    }

    #[test]
    fn crossing_chunks_keeps_one_writer_per_segment() {
        let root = std::env::temp_dir().join(format!("xone-segs-writers-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let mut segs = Segs::new(OsDir::open(&root).unwrap(), 2);
        for n in 0..10u64 {
            let entries = Segment::ALL.map(|s| {
                let st = segs.stage(s, n, b"x").unwrap();
                SegmentEntry {
                    segment: s,
                    first_block: 0,
                    last_block: n,
                    len: st.end,
                    tail_digest: st.digest,
                }
            });
            segs.publish(&Manifest {
                generation: n,
                head_number: n,
                head_hash: B256::ZERO,
                entries,
            });
            assert!(segs.writers.len() <= Segment::ALL.len(), "block {n}");
        }
        assert_eq!(segs.chunks(Segment::Headers).unwrap().len(), 5);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn crc32c_check_value() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(&[0u8; 32]), 0x8A91_36AA);
    }

    #[test]
    fn frames_count_until_the_first_damage() {
        let mut b = frame(1, b"aa");
        b.extend(frame(2, b"bbb"));
        assert_eq!(count_frames(&b), 2);
        b.extend_from_slice(&frame(3, b"c")[..5]);
        assert_eq!(count_frames(&b), 2);
        let mut c = b.clone();
        c[6] ^= 1;
        assert_eq!(count_frames(&c), 0);
    }
}

#[cfg(test)]
mod interrupted_creation {
    use super::*;

    /// a stop after the tree was stamped but before the datadir was leaves a pair the next
    /// start completes; a tree that holds data and another identity is still refused.
    #[test]
    fn a_stamped_empty_tree_is_adopted_and_a_used_one_refused() {
        let d = std::env::temp_dir().join(format!("xone-seg772-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        let (root, tree) = (d.join("dd"), d.join("dd/static"));
        fs::create_dir_all(&tree).unwrap_or_else(|e| panic!("{e}"));
        write_synced(&tree.join(TREE_ID_FILE), "abc").unwrap_or_else(|e| panic!("{e}"));
        check_identity(&root, &tree).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            read_id(&root.join(ID_FILE)).ok().flatten().as_deref(),
            Some("abc")
        );
        check_identity(&root, &tree).unwrap_or_else(|e| panic!("{e}"));
        // another datadir meets a tree with data and a foreign id: refused, nothing written
        let other = d.join("other");
        fs::create_dir_all(tree.join("headers")).unwrap_or_else(|e| panic!("{e}"));
        fs::write(tree.join("headers/0.seg"), b"x").unwrap_or_else(|e| panic!("{e}"));
        assert!(check_identity(&other, &tree).is_err());
        assert!(!other.join(ID_FILE).exists());
        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod chunk_bytes_tests {
    use super::*;

    fn tmp(tag: &str) -> (PathBuf, OsDir) {
        let p = std::env::temp_dir().join(format!("xone-segbytes-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        let d = OsDir::open(&p).unwrap();
        (p, d)
    }

    fn publish_headers(sg: &mut Segs<OsDir>, last: u64, len: u64, digest: B256) {
        let entry = |segment, last, len, digest| SegmentEntry {
            segment,
            first_block: 0,
            last_block: last,
            len,
            tail_digest: digest,
        };
        sg.publish(&Manifest {
            generation: last + 1,
            head_number: last,
            head_hash: B256::ZERO,
            entries: [
                entry(Segment::Headers, last, len, digest),
                entry(Segment::Bodies, last, HEADER_LEN, B256::ZERO),
                entry(Segment::Receipts, last, HEADER_LEN, B256::ZERO),
            ],
        });
    }

    #[test]
    fn a_byte_ceiling_opens_a_new_chunk_and_reloads() {
        let (p, d) = tmp("cut");
        // 20 byte header + two ~40-byte frames already exceed a 80-byte ceiling
        let mut sg = Segs::new_with(d, 100, 80);
        let a = sg.stage(Segment::Headers, 0, b"aaaa").unwrap();
        assert_eq!(a.start, HEADER_LEN);
        publish_headers(&mut sg, 0, a.end, a.digest);
        let b = sg.stage(Segment::Headers, 1, &(b"b".repeat(64))).unwrap();
        // second frame should not fit: new chunk named 1
        assert_eq!(sg.chunk(Segment::Headers, 1), 1);
        assert!(b.created);
        assert_eq!(b.start, HEADER_LEN);
        assert_eq!(sg.read(Segment::Headers, 0, a.start).unwrap(), b"aaaa");
        // publish so reads of the new chunk are bounded by its length
        // without a manifest, read still works for unpublished/closed logic; after stage of
        // block 1, visible is still the first chunk until publish. Read of block 1 uses
        // chunk 1, visible is (0, ...) so c < chunk may be Beyond or a closed-chunk read.
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn a_single_oversized_frame_still_lands_in_its_file() {
        let (p, d) = tmp("big");
        let mut sg = Segs::new_with(d, 100, 40);
        let a = sg.stage(Segment::Headers, 0, &[7u8; 200]).unwrap();
        assert_eq!(a.start, HEADER_LEN);
        assert_eq!(sg.chunk(Segment::Headers, 0), 0);
        let got = sg.read(Segment::Headers, 0, a.start).unwrap();
        assert_eq!(got, vec![7u8; 200]);
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn a_payload_above_the_frame_limit_is_refused_at_stage() {
        let (p, d) = tmp("limit");
        let mut sg = Segs::new_with(d, 100, 0);
        let err = sg
            .stage(Segment::Headers, 0, &vec![1u8; MAX_PAYLOAD + 1])
            .unwrap_err();
        assert!(matches!(err, SegError::TooLarge { block: 0, .. }));
        // nothing was written: no chunk file exists
        assert!(!p.join(chunk_path(Segment::Headers, 0)).exists());
        // a payload of exactly MAX_PAYLOAD is accepted and reads back
        let a = sg
            .stage(Segment::Headers, 0, &vec![2u8; MAX_PAYLOAD])
            .unwrap();
        publish_headers(&mut sg, 0, a.end, a.digest);
        assert_eq!(
            sg.read(Segment::Headers, 0, a.start).unwrap(),
            vec![2u8; MAX_PAYLOAD]
        );
        let _ = fs::remove_dir_all(&p);
    }

    /// A reader made before its store cut a chunk at the byte ceiling maps the blocks from
    /// the cut to the old file and reads them as absent; `reload_cuts` finds the new file.
    #[test]
    fn a_reader_made_before_a_cut_finds_it_after_reload_cuts() {
        let (p, d) = tmp("reader-cut");
        let mut sg = Segs::new_with(d, 100, 80);
        let a = sg.stage(Segment::Headers, 0, b"aaaa").unwrap();
        publish_headers(&mut sg, 0, a.end, a.digest);
        let mut reader = Segs::new_with(sg.dir.clone(), 100, 80); // as MdbxStore::reader
        let b = sg.stage(Segment::Headers, 1, &(b"b".repeat(64))).unwrap();
        assert_eq!(sg.chunk(Segment::Headers, 1), 1);
        publish_headers(&mut sg, 1, b.end, b.digest);
        assert_eq!(
            reader.chunk(Segment::Headers, 1),
            0,
            "stale cuts: the old file"
        );
        assert_ne!(
            reader.read(Segment::Headers, 1, b.start).ok(),
            Some(b"b".repeat(64))
        );
        assert!(reader.reload_cuts());
        assert!(!reader.reload_cuts(), "unchanged cuts report no change");
        assert_eq!(reader.chunk(Segment::Headers, 1), 1);
        assert_eq!(
            reader.read(Segment::Headers, 1, b.start).unwrap(),
            b"b".repeat(64)
        );
        assert_eq!(reader.read(Segment::Headers, 0, a.start).unwrap(), b"aaaa");
        let _ = fs::remove_dir_all(&p);
    }

    #[test]
    fn cuts_are_persisted_across_open() {
        let (p, d) = tmp("persist");
        {
            let mut sg = Segs::new_with(d, 100, 80);
            let a = sg.stage(Segment::Headers, 0, b"aaaa").unwrap();
            publish_headers(&mut sg, 0, a.end, a.digest);
            let _ = sg.stage(Segment::Headers, 1, &(b"b".repeat(64))).unwrap();
            assert_eq!(sg.chunk(Segment::Headers, 1), 1);
        }
        let d = OsDir::open(&p).unwrap();
        let sg = Segs::new_with(d, 100, 80);
        assert_eq!(sg.chunk(Segment::Headers, 1), 1);
        assert_eq!(chunk_start(1, 100, &[1]), 1);
        assert_eq!(chunk_start(0, 100, &[1]), 0);
        let _ = fs::remove_dir_all(&p);
    }

    /// a whole file reads clean; a flipped payload byte is a CRC mismatch at that frame;
    /// a torn last frame is a tail, not a bad frame; the hook can reject a frame.
    #[test]
    fn check_file_finds_bit_rot_and_torn_tails() {
        let dir = std::env::temp_dir().join(format!("xone-segcheck-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let p = dir.join("0000000100.seg");
        let mut b = header_bytes(Segment::Headers, 100);
        let mut offs = vec![];
        for n in 100..105u64 {
            offs.push(b.len());
            b.extend_from_slice(&frame(n, &[u8::try_from(n).unwrap(); 40]));
        }
        fs::write(&p, &b).unwrap();
        let ok = check_file(&p, true, |_, _| None).unwrap();
        assert_eq!(
            (ok.chunk_first, ok.frames, ok.first, ok.last),
            (Some(100), 5, Some(100), Some(104))
        );
        assert_eq!((ok.tail, ok.bad.clone()), (0, None));
        assert_eq!(
            check_file(&p, false, |_, _| Some("unused".into())).unwrap(),
            ok
        );

        let mut rot = b.clone();
        rot[offs[2] + FRAME_HEAD + 3] ^= 1;
        fs::write(&p, &rot).unwrap();
        let bad = check_file(&p, true, |_, _| None).unwrap();
        assert_eq!(bad.frames, 2);
        assert_eq!(
            bad.bad,
            Some((
                offs[2] as u64,
                "CRC mismatch in the frame of block 102".into()
            ))
        );

        fs::write(&p, &b[..b.len() - 7]).unwrap();
        let torn = check_file(&p, true, |_, _| None).unwrap();
        assert_eq!((torn.frames, torn.bad.is_none()), (4, true));
        assert_eq!(torn.tail, (b.len() - 7 - offs[4]) as u64);

        fs::write(&p, &b).unwrap();
        let hook = check_file(&p, true, |n, _| (n == 103).then(|| "hash".into())).unwrap();
        assert_eq!(hook.bad, Some((offs[3] as u64, "hash".into())));
        for seg in Segment::ALL {
            assert_eq!(xseg_header(&header_bytes(seg, 7)), Some((seg, 7)));
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
