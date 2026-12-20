//! Frozen (zstd) XSEG v2 chunks (ADR-005 section 6.5).
use std::{
    io,
    sync::atomic::{AtomicBool, Ordering},
};

use alloy_primitives::{keccak256, B256};

use super::{
    chunk_path, crc32c, crc32c_update, frame, idx, le_u32, le_u64, seg_dir, Probe, SegDir,
    SegError, SegFile, Segment, Segs, FRAME_HEAD, FRAME_TAIL, HEADER_LEN, MAX_PAYLOAD,
};

/// XSEG version 1: raw frames, 20-byte header.
pub const XSEG_V1: u16 = 1;
/// XSEG version 2: per-frame zstd, dictionary in the header.
pub const XSEG_V2: u16 = 2;
const FLAG_ZSTD: u8 = 1;
const V2_PREFIX: usize = 20; // magic, version, seg, flags, first, dict_len
const DICT_MAX: usize = 32 << 10;

/// Parsed file header.
#[derive(Clone, Debug)]
pub struct FileHead {
    pub version: u16,
    pub segment: Segment,
    pub first: u64,
    pub dict: Vec<u8>,
    pub len: u64,
}

impl FileHead {
    pub fn is_zstd(&self) -> bool {
        self.version == XSEG_V2
    }
}

pub fn v2_path(s: Segment, chunk: u64) -> String {
    format!("{}.v2", chunk_path(s, chunk))
}

pub fn v2_tmp_path(s: Segment, chunk: u64) -> String {
    format!("{}.v2.tmp", chunk_path(s, chunk))
}

/// Reads the XSEG header at offset 0. v1 is 20 bytes; v2 is 24 + dict + 4.
pub fn read_head(f: &impl SegFile) -> Result<FileHead, SegError> {
    let size = f.size()?;
    if size < HEADER_LEN {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "short XSEG header").into());
    }
    let mut pfx = [0u8; V2_PREFIX];
    let n = HEADER_LEN.min(size) as usize;
    f.read_at(0, &mut pfx[..n.min(V2_PREFIX)])?;
    if &pfx[..4] != b"XSEG" {
        return Err(SegError::Corrupt(0));
    }
    let version = u16::from_le_bytes([pfx[4], pfx[5]]);
    let seg = match pfx[6] {
        1 => Segment::Headers,
        2 => Segment::Bodies,
        3 => Segment::Receipts,
        _ => return Err(SegError::Corrupt(0)),
    };
    let first = le_u64(&pfx[8..16]);
    if version == XSEG_V1 || version == 0 {
        // 20-byte v1 header (version 1, and the current writer uses FORMAT_VERSION = 1)
        let mut h = [0u8; HEADER_LEN as usize];
        f.read_at(0, &mut h)?;
        if le_u32(&h[16..20]) != crc32c(&h[..16]) {
            return Err(SegError::Corrupt(0));
        }
        return Ok(FileHead {
            version: XSEG_V1,
            segment: seg,
            first,
            dict: Vec::new(),
            len: HEADER_LEN,
        });
    }
    if version != XSEG_V2 {
        return Err(SegError::Format(version));
    }
    if size < V2_PREFIX as u64 + 4 {
        return Err(SegError::Corrupt(0));
    }
    let dict_len = le_u32(&pfx[16..20]) as u64;
    if dict_len > DICT_MAX as u64 {
        return Err(SegError::Corrupt(0));
    }
    let total = V2_PREFIX as u64 + dict_len + 4;
    if size < total {
        return Err(SegError::Corrupt(0));
    }
    let mut rest = vec![0u8; (dict_len + 4) as usize];
    f.read_at(V2_PREFIX as u64, &mut rest)?;
    let mut hdr = pfx.to_vec();
    hdr.extend_from_slice(&rest[..dict_len as usize]);
    if le_u32(&rest[dict_len as usize..]) != crc32c(&hdr) {
        return Err(SegError::Corrupt(0));
    }
    Ok(FileHead {
        version: XSEG_V2,
        segment: seg,
        first,
        dict: rest[..dict_len as usize].to_vec(),
        len: total,
    })
}

fn v2_header_bytes(s: Segment, first: u64, dict: &[u8]) -> Vec<u8> {
    let mut v = b"XSEG".to_vec();
    v.extend_from_slice(&XSEG_V2.to_le_bytes());
    v.push(s as u8);
    v.push(FLAG_ZSTD);
    v.extend_from_slice(&first.to_le_bytes());
    v.extend_from_slice(&(dict.len() as u32).to_le_bytes());
    v.extend_from_slice(dict);
    v.extend_from_slice(&crc32c(&v).to_le_bytes());
    v
}

fn wrap_zstd(raw: &[u8], dict: &[u8]) -> Result<Vec<u8>, SegError> {
    let packed = if dict.is_empty() {
        zstd::bulk::compress(raw, 3)
    } else {
        let mut c = zstd::bulk::Compressor::with_dictionary(3, dict).map_err(io::Error::other)?;
        c.compress(raw)
    }
    .map_err(io::Error::other)?;
    let mut out = Vec::with_capacity(4 + packed.len());
    out.extend_from_slice(&(raw.len() as u32).to_le_bytes());
    out.extend_from_slice(&packed);
    Ok(out)
}

pub fn unwrap_zstd(payload: &[u8], dict: &[u8]) -> Result<Vec<u8>, SegError> {
    if payload.len() < 4 {
        return Err(SegError::Corrupt(0));
    }
    let raw_len = le_u32(&payload[..4]) as usize;
    if raw_len > MAX_PAYLOAD {
        return Err(SegError::Corrupt(0));
    }
    let src = &payload[4..];
    let out = if dict.is_empty() {
        zstd::bulk::decompress(src, raw_len)
    } else {
        let mut d = zstd::bulk::Decompressor::with_dictionary(dict).map_err(io::Error::other)?;
        d.decompress(src, raw_len)
    }
    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    if out.len() != raw_len {
        return Err(SegError::Corrupt(0));
    }
    Ok(out)
}

/// One frame of a raw (v1) chunk.
pub struct RawFrame {
    pub block: u64,
    pub start: u64,
    pub payload: Vec<u8>,
}

pub fn iter_raw_frames(f: &impl SegFile, from: u64, to: u64) -> Result<Vec<RawFrame>, SegError> {
    let mut at = from;
    let mut out = Vec::new();
    while at + FRAME_HEAD as u64 + FRAME_TAIL as u64 <= to {
        let mut head = [0u8; FRAME_HEAD];
        f.read_at(at, &mut head)?;
        let len = le_u32(&head[..4]) as usize;
        let block = le_u64(&head[4..]);
        if len > MAX_PAYLOAD {
            return Err(SegError::Corrupt(block));
        }
        let end = at + FRAME_HEAD as u64 + len as u64 + FRAME_TAIL as u64;
        if end > to {
            return Err(SegError::Corrupt(block));
        }
        let mut payload = vec![0u8; len];
        f.read_at(at + FRAME_HEAD as u64, &mut payload)?;
        let mut tail = [0u8; FRAME_TAIL];
        f.read_at(end - FRAME_TAIL as u64, &mut tail)?;
        let crc = !crc32c_update(crc32c_update(!0u32, &head), &payload);
        if le_u32(&tail) != crc {
            return Err(SegError::Corrupt(block));
        }
        out.push(RawFrame {
            block,
            start: at,
            payload,
        });
        at = end;
    }
    Ok(out)
}

/// Result of freezing one chunk: new SegIdx starts, new length, tail digest, v2 path.
pub struct Frozen {
    pub segment: Segment,
    pub chunk: u64,
    pub starts: Vec<(u64, u64)>,
    pub len: u64,
    pub tail_digest: B256,
}

impl<D: SegDir> Segs<D> {
    /// Path of the authoritative file for `chunk` of `s`.
    pub fn file_path(&self, s: Segment, chunk: u64) -> String {
        if self.frozen.contains(&(idx(s), chunk)) {
            v2_path(s, chunk)
        } else {
            chunk_path(s, chunk)
        }
    }

    /// Mark a chunk frozen in memory (after the Meta commit that records it).
    pub fn set_frozen(&mut self, s: Segment, chunk: u64) {
        self.frozen.insert((idx(s), chunk));
        self.drop_readers(s, chunk);
        self.writers.remove(&(idx(s), chunk));
    }

    pub fn load_frozen(&mut self, rows: &[(Segment, u64)]) {
        self.frozen = rows.iter().map(|(s, c)| (idx(*s), *c)).collect();
    }

    pub fn frozen_rows(&self) -> Vec<(Segment, u64)> {
        let mut v: Vec<_> = self
            .frozen
            .iter()
            .filter_map(|&(i, c)| Segment::ALL.get(i).copied().map(|s| (s, c)))
            .collect();
        v.sort_by_key(|r| (r.0 as u8, r.1));
        v
    }

    /// Crash leftovers of a freeze (ADR-005 6.5, K-freeze-1..4): the v1 file of a chunk whose freeze
    /// committed, the v2 sidecar or tmp of a chunk whose freeze did not (v1 is still authoritative),
    /// and any tmp file, also one with no v1 or v2 beside it (a build whose chunk a prune removed).
    /// Returns how many files it unlinked. The directory sync is the caller's.
    pub fn drop_freeze_leftovers(&mut self) -> Result<usize, SegError> {
        let mut n = 0;
        for s in Segment::ALL {
            for c in self.chunks(s)? {
                let stale = if self.frozen.contains(&(idx(s), c)) {
                    // never unlink v1 unless its v2 replacement is on disk
                    if self.dir.open(&v2_path(s, c))?.is_none() {
                        continue;
                    }
                    vec![chunk_path(s, c)]
                } else if self.dir.open(&chunk_path(s, c))?.is_some() {
                    vec![v2_path(s, c), v2_tmp_path(s, c)]
                } else {
                    continue;
                };
                for name in stale {
                    if self.dir.open(&name)?.is_some() {
                        self.dir.remove(&name)?;
                        n += 1;
                    }
                }
            }
            // a tmp file is never read, and no build runs before recovery: one left by a build whose chunk
            // a prune removed meanwhile has no v1 or v2 file beside it, so `chunks` does not list it
            for name in self.dir.list(seg_dir(s))? {
                if name.ends_with(".seg.v2.tmp") {
                    self.dir.remove(&format!("{}/{name}", seg_dir(s)))?;
                    n += 1;
                }
            }
        }
        Ok(n)
    }

    /// Picks closed chunk `chunk` of `s` to freeze: not frozen, not the active chunk, its v1 file present.
    /// Nothing is written; [`build_frozen`] does the work, which needs no `&mut` access, so a store can run it
    /// off its lock and publish the result only while [`Self::freeze_job_current`] holds.
    pub fn freeze_job(&self, s: Segment, chunk: u64) -> Result<FreezeJob, SegError> {
        if self.frozen.contains(&(idx(s), chunk)) {
            return Err(
                io::Error::new(io::ErrorKind::AlreadyExists, "chunk already frozen").into(),
            );
        }
        // never freeze the published (active) chunk
        if matches!(self.visible[idx(s)], Some((c, _)) if c == chunk) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot freeze the active chunk",
            )
            .into());
        }
        let src_name = chunk_path(s, chunk);
        let Some(f) = self.dir.open(&src_name)? else {
            return Err(io::Error::new(io::ErrorKind::NotFound, src_name).into());
        };
        Ok(FreezeJob {
            segment: s,
            chunk,
            segs: self.id,
            gen: self.gen_of(s, chunk),
            len: f.size()?,
        })
    }

    /// True while `job` still describes its chunk: same store open, not frozen, not the active chunk, not
    /// truncated, rewritten or removed since it was picked (generation unchanged), and a v1 file of the same length.
    pub fn freeze_job_current(&self, job: &FreezeJob) -> Result<bool, SegError> {
        let (s, chunk) = (job.segment, job.chunk);
        if job.segs != self.id
            || self.frozen.contains(&(idx(s), chunk))
            || self.gen_of(s, chunk) != job.gen
            || matches!(self.visible[idx(s)], Some((c, _)) if c == chunk)
        {
            return Ok(false);
        }
        let len = match self.dir.open(&chunk_path(s, chunk))? {
            Some(f) => Some(f.size()?),
            None => None,
        };
        Ok(len == Some(job.len))
    }

    /// Removes the v2 file and tmp of a job that is not published. A frozen chunk keeps its v2 file: it is the
    /// authoritative one. Syncs the segment directory.
    pub fn drop_freeze_sidecar(&mut self, job: &FreezeJob) -> Result<(), SegError> {
        let (s, chunk) = (job.segment, job.chunk);
        if self.frozen.contains(&(idx(s), chunk)) {
            return Ok(());
        }
        self.dir.remove(&v2_tmp_path(s, chunk))?;
        self.dir.remove(&v2_path(s, chunk))?;
        self.dir.sync(seg_dir(s))?;
        Ok(())
    }

    fn gen_of(&self, s: Segment, chunk: u64) -> u64 {
        self.gens.get(&(idx(s), chunk)).copied().unwrap_or(0)
    }

    /// Write a verified v2 sidecar for a closed v1 chunk. The v1 file stays until
    /// [`Self::set_frozen`] and the caller unlinks it (ADR-005 6.5).
    pub fn freeze_chunk(&mut self, s: Segment, chunk: u64) -> Result<Frozen, SegError> {
        let job = self.freeze_job(s, chunk)?;
        self.drop_readers(s, chunk);
        build_frozen(&self.dir, &job, &AtomicBool::new(false))
    }
}

/// A closed chunk picked by [`Segs::freeze_job`]: what [`build_frozen`] freezes, and what
/// [`Segs::freeze_job_current`] checks before the result is published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreezeJob {
    pub segment: Segment,
    pub chunk: u64,
    /// The `Segs` it was picked from, and the chunk's generation and v1 length then.
    segs: u64,
    gen: u64,
    len: u64,
}

/// Writes and verifies the v2 sidecar of `job` (tmp file, fsync, re-read of every frame, rename, directory
/// sync). It reads only the closed v1 chunk and writes only the v2 names of that chunk, so it needs no store
/// lock: the v1 file stays authoritative until the caller publishes the result. Once `stop` is set it
/// removes its tmp file and returns `Interrupted` at the next frame (a node that shuts down does not wait
/// for a whole chunk).
pub fn build_frozen<D: SegDir>(
    dir: &D,
    job: &FreezeJob,
    stop: &AtomicBool,
) -> Result<Frozen, SegError> {
    let (s, chunk) = (job.segment, job.chunk);
    let src_name = chunk_path(s, chunk);
    let Some(f) = dir.open(&src_name)? else {
        return Err(io::Error::new(io::ErrorKind::NotFound, src_name).into());
    };
    let head = read_head(&f)?;
    if head.is_zstd() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "already v2").into());
    }
    // the bytes the job saw: a frame appended since is not part of it (publish refuses a changed length)
    let frames = iter_raw_frames(&f, head.len, f.size()?.min(job.len))?;
    if frames.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty chunk").into());
    }
    let samples: Vec<&[u8]> = frames
        .iter()
        .map(|fr| fr.payload.as_slice())
        .take(64)
        .collect();
    let dict = zstd::dict::from_samples(&samples, 4 << 10).unwrap_or_default();
    let dict = if dict.len() > DICT_MAX {
        Vec::new()
    } else {
        dict
    };

    let tmp = v2_tmp_path(s, chunk);
    let dest = v2_path(s, chunk);
    let hdr = v2_header_bytes(s, chunk, &dict);
    let mut w = dir.create(&tmp)?;
    w.write_at(0, &hdr)?;
    let mut at = hdr.len() as u64;
    let mut starts = Vec::with_capacity(frames.len());
    let mut last_digest = B256::ZERO;
    let stopped = || -> SegError {
        let _ = dir.remove(&tmp);
        io::Error::new(io::ErrorKind::Interrupted, "freeze stopped").into()
    };
    for fr in &frames {
        if stop.load(Ordering::Relaxed) {
            return Err(stopped());
        }
        let wrapped = wrap_zstd(&fr.payload, &dict)?;
        let bytes = frame(fr.block, &wrapped);
        w.write_at(at, &bytes)?;
        last_digest = keccak256(&bytes);
        starts.push((fr.block, at));
        at += bytes.len() as u64;
    }
    w.sync_all()?;
    if let Some(Probe::Crash) = dir.probe("K-freeze-1") {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "K-freeze-1").into());
    }
    // verify every frame of the tmp file
    drop(w);
    let vf = dir
        .open(&tmp)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, tmp.clone()))?;
    let vh = read_head(&vf)?;
    let got = iter_raw_frames(&vf, vh.len, vf.size()?)?;
    if got.len() != frames.len() {
        let _ = dir.remove(&tmp);
        return Err(SegError::Corrupt(chunk));
    }
    for (a, b) in frames.iter().zip(got.iter()) {
        if stop.load(Ordering::Relaxed) {
            return Err(stopped());
        }
        let raw = unwrap_zstd(&b.payload, &vh.dict)?;
        if a.block != b.block || raw != a.payload {
            let _ = dir.remove(&tmp);
            return Err(SegError::Corrupt(a.block));
        }
    }
    drop(vf);
    dir.rename(&tmp, &dest)?;
    dir.sync(seg_dir(s))?;
    if let Some(Probe::Crash) = dir.probe("K-freeze-2") {
        return Err(io::Error::new(io::ErrorKind::Interrupted, "K-freeze-2").into());
    }
    Ok(Frozen {
        segment: s,
        chunk,
        starts,
        len: at,
        tail_digest: last_digest,
    })
}

/// Encode frozen (segment, chunk) rows for the Meta table.
pub fn encode_frozen(rows: &[(Segment, u64)]) -> Vec<u8> {
    let mut v = b"FZN1".to_vec();
    v.extend_from_slice(&(rows.len() as u32).to_le_bytes());
    for (s, c) in rows {
        v.push(*s as u8);
        v.extend_from_slice(&c.to_le_bytes());
    }
    v
}

pub fn decode_frozen(b: &[u8]) -> Option<Vec<(Segment, u64)>> {
    if b.len() < 8 || &b[..4] != b"FZN1" {
        return None;
    }
    let n = le_u32(&b[4..8]) as usize;
    if b.len() != 8 + n * 9 {
        return None;
    }
    let mut out = Vec::with_capacity(n);
    let mut p = 8;
    for _ in 0..n {
        let s = match b[p] {
            1 => Segment::Headers,
            2 => Segment::Bodies,
            3 => Segment::Receipts,
            _ => return None,
        };
        let c = le_u64(&b[p + 1..p + 9]);
        out.push((s, c));
        p += 9;
    }
    Some(out)
}

#[cfg(test)]
mod off_lock_tests {
    use std::{fs, io::Write};

    use super::super::OsDir;
    use super::*;

    fn segs(tag: &str) -> (tempfile::TempDir, Segs<OsDir>) {
        let t = tempfile::Builder::new().prefix(tag).tempdir().unwrap();
        let d = OsDir::open(t.path()).unwrap();
        (t, Segs::new(d, 10))
    }

    fn two_frames(tag: &[u8]) -> Vec<u8> {
        let mut f = frame(0, tag);
        f.extend_from_slice(&frame(1, tag));
        f
    }

    fn has(sg: &Segs<OsDir>, name: &str) -> bool {
        sg.dir.open(name).unwrap().is_some()
    }

    /// A v2 file built with only a directory handle (no `&mut Segs`) leaves the v1 file authoritative, and
    /// its job stays current until the chunk is rewritten, removed or frozen, or another store open looks.
    #[test]
    fn a_job_built_off_the_lock_is_current_until_its_chunk_changes() {
        let (_tmp, mut sg) = segs("current");
        let s = Segment::Headers;
        sg.write_chunk(s, 0, &two_frames(b"first")).unwrap();
        let job = sg.freeze_job(s, 0).unwrap();
        let dir = sg.dir.clone();
        let built = build_frozen(&dir, &job, &AtomicBool::new(false)).unwrap();
        assert_eq!(built.starts.len(), 2);
        assert!(sg.freeze_job_current(&job).unwrap(), "nothing changed");
        assert!(has(&sg, &v2_path(s, 0)) && has(&sg, &chunk_path(s, 0)));
        assert_eq!(
            sg.file_path(s, 0),
            chunk_path(s, 0),
            "v1 stays authoritative"
        );

        // rewritten with the same length while the build ran
        sg.write_chunk(s, 0, &two_frames(b"FIRST")).unwrap();
        assert!(!sg.freeze_job_current(&job).unwrap());
        sg.drop_freeze_sidecar(&job).unwrap();
        assert!(!has(&sg, &v2_path(s, 0)) && has(&sg, &chunk_path(s, 0)));

        // another store open never takes a job of this one
        let job = sg.freeze_job(s, 0).unwrap();
        build_frozen(&dir, &job, &AtomicBool::new(false)).unwrap();
        let other = Segs::new(sg.dir.clone(), 10);
        assert!(!other.freeze_job_current(&job).unwrap());

        // a frozen chunk keeps its v2 file
        sg.set_frozen(s, 0);
        assert!(!sg.freeze_job_current(&job).unwrap());
        sg.drop_freeze_sidecar(&job).unwrap();
        assert!(has(&sg, &v2_path(s, 0)));
        assert!(
            sg.freeze_job(s, 0).is_err(),
            "a frozen chunk is not picked again"
        );

        // a removed chunk
        let b = Segment::Bodies;
        sg.write_chunk(b, 0, &two_frames(b"body")).unwrap();
        let job = sg.freeze_job(b, 0).unwrap();
        sg.remove_chunk(b, 0).unwrap();
        assert!(!sg.freeze_job_current(&job).unwrap());
        assert!(build_frozen(&dir, &job, &AtomicBool::new(false)).is_err());
        sg.drop_freeze_sidecar(&job).unwrap();
        assert!(!has(&sg, &v2_path(b, 0)) && !has(&sg, &v2_tmp_path(b, 0)));

        // a stopped build writes nothing that stays
        let r = Segment::Receipts;
        sg.write_chunk(r, 0, &two_frames(b"receipt")).unwrap();
        let job = sg.freeze_job(r, 0).unwrap();
        let Err(err) = build_frozen(&dir, &job, &AtomicBool::new(true)) else {
            panic!("a stopped build returned a file");
        };
        assert!(matches!(err, SegError::Io(e) if e.kind() == io::ErrorKind::Interrupted));
        assert!(!has(&sg, &v2_path(r, 0)) && !has(&sg, &v2_tmp_path(r, 0)));
        assert!(sg.freeze_job_current(&job).unwrap(), "v1 untouched");
    }

    /// A v1 file that grew or shrank under the same generation (a write the store does not know of) is not the
    /// chunk the job saw: the job is not current, and the build reads only the bytes the job recorded.
    #[test]
    fn a_job_is_not_current_once_the_length_of_its_chunk_changes() {
        let (tmp, mut sg) = segs("length");
        let s = Segment::Headers;
        sg.write_chunk(s, 0, &two_frames(b"first")).unwrap();
        let job = sg.freeze_job(s, 0).unwrap();
        let path = tmp.path().join(chunk_path(s, 0));
        let before = fs::read(&path).unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(&frame(2, b"third"))
            .unwrap();
        assert!(
            !sg.freeze_job_current(&job).unwrap(),
            "a longer file is not the chunk of the job"
        );
        let built = build_frozen(&sg.dir.clone(), &job, &AtomicBool::new(false)).unwrap();
        assert_eq!(
            built.starts.len(),
            2,
            "the frame appended later is not read"
        );
        fs::write(&path, &before[..before.len() - 1]).unwrap();
        assert!(
            !sg.freeze_job_current(&job).unwrap(),
            "a shorter file is not the chunk of the job"
        );
        fs::write(&path, &before).unwrap();
        assert!(
            sg.freeze_job_current(&job).unwrap(),
            "the same length again"
        );
    }

    /// Two opens of one directory that agree on the generation of a chunk (none rewrote it) and on its length
    /// still do not share jobs: a job is of the open that picked it.
    #[test]
    fn a_job_is_current_only_for_the_store_open_that_picked_it() {
        let (_tmp, mut first) = segs("open");
        let s = Segment::Headers;
        first.write_chunk(s, 0, &two_frames(b"first")).unwrap();
        let (a, b) = (
            Segs::new(first.dir.clone(), 10),
            Segs::new(first.dir.clone(), 10),
        );
        let job = a.freeze_job(s, 0).unwrap();
        let other = b.freeze_job(s, 0).unwrap();
        assert_eq!(
            (job.gen, job.len),
            (other.gen, other.len),
            "both opens see one chunk: the same generation and length"
        );
        assert_ne!(job.segs, other.segs);
        assert!(a.freeze_job_current(&job).unwrap());
        assert!(!b.freeze_job_current(&job).unwrap());
    }

    /// A directory that kills the build at the first kill point after the frames are written (K-freeze-1).
    #[derive(Clone)]
    struct KillAfterFrames(OsDir);

    impl SegDir for KillAfterFrames {
        type File = <OsDir as SegDir>::File;
        fn create(&self, name: &str) -> io::Result<Self::File> {
            self.0.create(name)
        }
        fn open(&self, name: &str) -> io::Result<Option<Self::File>> {
            self.0.open(name)
        }
        fn list(&self, dir: &str) -> io::Result<Vec<String>> {
            self.0.list(dir)
        }
        fn rename(&self, from: &str, to: &str) -> io::Result<()> {
            self.0.rename(from, to)
        }
        fn remove(&self, name: &str) -> io::Result<()> {
            self.0.remove(name)
        }
        fn sync(&self, dir: &str) -> io::Result<()> {
            self.0.sync(dir)
        }
        fn boot_id(&self) -> String {
            self.0.boot_id()
        }
        fn probe(&self, point: &'static str) -> Option<Probe> {
            (point == "K-freeze-1").then_some(Probe::Crash)
        }
    }

    /// A stop that is set before the build starts ends it at the first frame: it writes no frame, reaches no
    /// kill point after the frames, and leaves no tmp file. Without the check in the write loop the build
    /// would write every frame first (the check of the verify loop alone stops it later).
    #[test]
    fn a_stopped_build_stops_in_the_write_loop() {
        let (_tmp, mut sg) = segs("stop");
        let s = Segment::Headers;
        sg.write_chunk(s, 0, &two_frames(b"first")).unwrap();
        let job = sg.freeze_job(s, 0).unwrap();
        let dir = KillAfterFrames(sg.dir.clone());
        let Err(e) = build_frozen(&dir, &job, &AtomicBool::new(false)) else {
            panic!("the kill point did not fire");
        };
        assert_eq!(
            e.to_string(),
            "segment i/o: K-freeze-1",
            "the dir kills a running build"
        );
        assert!(has(&sg, &v2_tmp_path(s, 0)), "a kill leaves its tmp file");
        let Err(e) = build_frozen(&dir, &job, &AtomicBool::new(true)) else {
            panic!("a stopped build returned a file");
        };
        assert_eq!(e.to_string(), "segment i/o: freeze stopped");
        assert!(!has(&sg, &v2_tmp_path(s, 0)) && !has(&sg, &v2_path(s, 0)));
    }

    /// A tmp file with no v1 or v2 file beside it (a build that created it after a prune removed its chunk)
    /// is removed at start and counted; a tmp beside a v1 file, and the files of other chunks, are as before.
    #[test]
    fn a_lone_tmp_file_is_removed_at_start() {
        let (_tmp, mut sg) = segs("lone");
        let (h, b) = (Segment::Headers, Segment::Bodies);
        sg.write_chunk(h, 0, &two_frames(b"first")).unwrap();
        for name in [v2_tmp_path(h, 0), v2_tmp_path(b, 7)] {
            let mut f = sg.dir.create(&name).unwrap();
            f.write_at(0, b"XSEG").unwrap();
            f.sync_all().unwrap();
        }
        assert!(
            sg.chunks(b).unwrap().is_empty(),
            "chunks does not list a tmp file"
        );
        assert_eq!(sg.drop_freeze_leftovers().unwrap(), 2);
        assert!(!has(&sg, &v2_tmp_path(h, 0)) && !has(&sg, &v2_tmp_path(b, 7)));
        assert!(has(&sg, &chunk_path(h, 0)), "v1 stays");
        assert_eq!(sg.drop_freeze_leftovers().unwrap(), 0);
    }
}
