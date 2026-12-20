#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! `MdbxStore::backfill_history` below a snap install: the chunk that holds the first block is
//! rewritten through a side file, its committed length follows, the
//! SegIdx shift follows the real chunk files, and a class is written only when its
//! floor moves.

use alloy_trie::EMPTY_ROOT_HASH;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use xone_consensus::verify::Body;
use xone_db::{
    mdbx::T,
    segments::{Mapped, OsDir, OsFile, SegDir, SegFile},
    Segment,
};
use xone_primitives::Header;
use xone_sync::{
    mdbx::{Config, MdbxStore},
    store::{Block, Install, Record, StateRows, Store},
};

fn open(dir: &Path, max_chunk_bytes: u64) -> MdbxStore<OsDir> {
    let cfg = Config {
        retention: 128,
        per_file: 1_000,
        max_chunk_bytes,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: false,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    };
    MdbxStore::open(&dir.join("chain.mdbx"), OsDir::open(dir).unwrap(), cfg).unwrap()
}

fn fresh(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("xone-backfill-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Linked headers `from..=to` on top of `parent`; every state root is the empty one.
fn headers(from: u64, to: u64, mut parent: alloy_primitives::B256) -> Vec<Header> {
    (from..=to)
        .map(|n| {
            let h = Header {
                number: n,
                parent_hash: parent,
                state_root: EMPTY_ROOT_HASH,
                gas_limit: 8_000_000,
                ..Default::default()
            };
            parent = h.hash();
            h
        })
        .collect()
}

fn record(h: &Header) -> Record {
    Record {
        block: Block::new(h.clone(), Body::default()),
        receipts: vec![],
        diff: Default::default(),
        aux: Default::default(),
    }
}

/// Headers 1500..=1510 and records 1505..=1510 (chunk 1000 holds the head).
fn installed(dir: &Path, max_chunk_bytes: u64) -> (MdbxStore<OsDir>, Vec<Header>) {
    let mut s = open(dir, max_chunk_bytes);
    let hs = headers(1500, 1510, Default::default());
    s.install_snapshot(Install {
        anchor: Default::default(),
        headers: hs.clone(),
        records: hs[5..].iter().map(record).collect(),
        state: StateRows {
            accounts: vec![],
            storage: vec![],
        },
        preimages: vec![],
        retention: 64,
        rows_in_tables: false,
    })
    .unwrap();
    (s, hs)
}

fn backfill(s: &mut MdbxStore<OsDir>, from: u64, to: u64) {
    // the backfill does not check links; the store only needs consecutive numbers
    let hs = headers(from, to, Default::default());
    let bodies: Vec<(u64, Body)> = (from..=to).map(|n| (n, Body::default())).collect();
    let receipts: Vec<(u64, Vec<alloy_primitives::Bytes>)> =
        (from..=to).map(|n| (n, vec![])).collect();
    s.backfill_history(&hs, &bodies, &receipts).unwrap();
}

fn seg_key(s: Segment, n: u64) -> Vec<u8> {
    let mut k = vec![s.id()];
    k.extend_from_slice(&n.to_be_bytes());
    k
}

#[test]
fn backfill_into_the_head_chunk_keeps_the_store_committing_and_reopening() {
    let dir = fresh("head");
    let (mut s, hs) = installed(&dir, 0);
    backfill(&mut s, 1372, 1499);
    for n in [1372, 1400, 1499, 1500, 1510] {
        assert_eq!(
            s.canonical_header(n).unwrap().map(|h| h.number),
            Some(n),
            "header {n} after the backfill"
        );
    }
    let m = s.manifest().unwrap().clone();
    assert_eq!(m.entries[0].first_block, 1372);
    // the body and receipt floors are 1505: a batch below the header floor does not move them,
    // so no body or receipt row is written below them
    assert_eq!(
        (m.entries[1].first_block, m.entries[2].first_block),
        (1505, 1505)
    );
    // the side file was put in place
    let left: Vec<_> = s
        .segs()
        .dir
        .list("static/headers")
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".rw"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
    // a second batch rewrites the same chunk again
    backfill(&mut s, 1244, 1371);
    assert_eq!(
        s.canonical_header(1300).unwrap().map(|h| h.number),
        Some(1300)
    );
    // the next block commits
    let next = headers(1511, 1511, hs[10].hash());
    s.commit_block(&record(&next[0]), None).unwrap();
    assert_backfill_indices_respect_record_floor(&s, 1244, [1505, 1505], 1511);
    drop(s);
    let s = open(&dir, 0);
    let scan = s.scan();
    // the manifest-only read (retention floors) is the one the full scan sees
    let (xone_db::ManifestState::Ok(m), xone_db::ManifestState::Ok(full)) =
        (s.manifest_state(), &scan.manifest)
    else {
        panic!("manifest unreadable");
    };
    assert_eq!(m.encode(), full.encode());
    assert!(
        scan.tails.iter().all(|t| t.committed_tail_ok),
        "{:?}",
        scan.tails
    );
    for n in [1244, 1400, 1510, 1511] {
        assert_eq!(s.canonical_header(n).unwrap().map(|h| h.number), Some(n));
    }
    assert_backfill_indices_respect_record_floor(&s, 1244, [1505, 1505], 1511);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn backfill_respects_distinct_body_and_receipt_floors() {
    for (tag, body_floor, receipt_floor, expected) in [
        ("bodies-first", 1505, 1507, [1500, 1507]),
        ("receipts-first", 1507, 1505, [1507, 1500]),
    ] {
        let dir = fresh(tag);
        let (mut store, _) = installed(&dir, 0);
        store.prune_parts(1505, body_floor, receipt_floor).unwrap();
        let entries = &store.manifest().unwrap().entries;
        assert_eq!(
            [
                entries[0].first_block,
                entries[1].first_block,
                entries[2].first_block
            ],
            [1505, body_floor, receipt_floor]
        );

        backfill(&mut store, 1500, 1504);
        drop(store);
        let store = open(&dir, 0);
        let entries = &store.manifest().unwrap().entries;
        assert_eq!(
            [
                entries[0].first_block,
                entries[1].first_block,
                entries[2].first_block
            ],
            [1500, expected[0], expected[1]]
        );
        assert_backfill_indices_respect_record_floor(&store, 1500, expected, 1510);
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn assert_backfill_indices_respect_record_floor(
    store: &MdbxStore<OsDir>,
    header_floor: u64,
    record_floors: [u64; 2],
    head: u64,
) {
    for (segment, record_floor) in [Segment::Bodies, Segment::Receipts]
        .into_iter()
        .zip(record_floors)
    {
        for height in header_floor..=head {
            assert_eq!(
                store
                    .raw_get(T::SegIdx, &seg_key(segment, height))
                    .unwrap()
                    .is_some(),
                height >= record_floor,
                "{segment:?} index at height {height}"
            );
        }
    }
}

/// Bytes past the committed length of the head chunk (a torn, uncommitted append) are not copied
/// into the rewritten chunk: the chunk ends at the committed length plus the prepended frames, so
/// the manifest length and the file size agree (the `end` of `stage_prepend`).
#[test]
fn a_backfill_copies_the_head_chunk_only_to_its_committed_length() {
    let dir = fresh("tail");
    let (mut s, _) = installed(&dir, 0);
    let path = dir.join(HEAD_CHUNK);
    let before = std::fs::read(&path).unwrap();
    let committed = s.manifest().unwrap().entries[0].len;
    assert_eq!(committed, u64::try_from(before.len()).unwrap());
    let mut junk = before.clone();
    junk.extend_from_slice(&[0xAB; 100]);
    std::fs::write(&path, junk).unwrap();
    backfill(&mut s, 1372, 1499);
    let m = s.manifest().unwrap().clone();
    let after = std::fs::read(&path).unwrap();
    assert_eq!(
        u64::try_from(after.len()).unwrap(),
        m.entries[0].len,
        "file size vs manifest"
    );
    assert!(!after.windows(100).any(|w| w == [0xAB; 100]), "junk copied");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_segidx_shift_stops_at_a_byte_ceiling_cut() {
    let dir = fresh("cut");
    // the 11 installed headers already pass 4 KiB: the next header opens a cut chunk at 1511
    let (mut s, hs) = installed(&dir, 4096);
    let next = headers(1511, 1512, hs[10].hash());
    for h in &next {
        s.commit_block(&record(h), None).unwrap();
    }
    let index = |store: &MdbxStore<OsDir>, height| {
        store
            .raw_get(T::SegIdx, &seg_key(Segment::Headers, height))
            .unwrap()
            .unwrap()
    };
    let rewritten_index = index(&s, 1510);
    let cut_indices = [index(&s, 1511), index(&s, 1512)];
    backfill(&mut s, 1372, 1499);
    drop(s);
    let s = open(&dir, 4096);
    assert_ne!(index(&s, 1510), rewritten_index);
    assert_eq!([index(&s, 1511), index(&s, 1512)], cut_indices);

    for header in headers(1372, 1499, Default::default())
        .iter()
        .chain(&hs)
        .chain(&next)
    {
        assert_eq!(
            s.canonical_header(header.number).unwrap().map(|h| h.hash()),
            Some(header.hash()),
            "header {} after reopening",
            header.number
        );
    }
    drop(s);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The header chunk shared by the installed first block (1500) and a backfill of 1372..=1499.
const HEAD_CHUNK: &str = "static/headers/0000001000.seg";

fn file_bytes<D: SegDir>(dir: &D, name: &str) -> Vec<u8> {
    let f = dir.open(name).unwrap().expect(name);
    let mut b = vec![0u8; usize::try_from(f.size().unwrap()).unwrap()];
    f.read_at(0, &mut b).unwrap();
    b
}

fn rw_names<D: SegDir>(dir: &D) -> Vec<String> {
    dir.list("static/headers")
        .unwrap()
        .into_iter()
        .filter(|n| n.ends_with(".rw"))
        .collect()
}

/// A real directory that can record the live chunk at a headers-dir sync, refuse the
/// post-commit rename, or kill a write of the side file. A fixed boot id lets the next
/// open (with [`OsDir`]) pass the same-boot fail-stop marker a failed backfill writes.
struct Probe {
    inner: OsDir,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    record_sync: Arc<AtomicBool>,
    fail_headers_sync: Arc<AtomicBool>,
    refuse_finish: Arc<AtomicBool>,
    fail_rw_body: Arc<AtomicBool>,
}

struct ProbeFile {
    inner: OsFile,
    fail_body: bool,
}

impl SegFile for ProbeFile {
    fn write_at(&mut self, off: u64, data: &[u8]) -> io::Result<()> {
        if self.fail_body && off > 0 {
            return Err(io::Error::other("killed mid-write"));
        }
        self.inner.write_at(off, data)
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.inner.read_at(off, buf)
    }
    fn size(&self) -> io::Result<u64> {
        self.inner.size()
    }
    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.inner.set_len(len)
    }
    fn sync_all(&mut self) -> io::Result<()> {
        self.inner.sync_all()
    }
    fn map(&self) -> io::Result<Option<Mapped>> {
        self.inner.map()
    }
}

impl SegDir for Probe {
    type File = ProbeFile;
    fn create(&self, name: &str) -> io::Result<Self::File> {
        Ok(ProbeFile {
            inner: self.inner.create(name)?,
            fail_body: self.fail_rw_body.load(Ordering::SeqCst) && name.ends_with(".seg.rw"),
        })
    }
    fn open(&self, name: &str) -> io::Result<Option<Self::File>> {
        Ok(self.inner.open(name)?.map(|inner| ProbeFile {
            inner,
            fail_body: false,
        }))
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.inner.list(dir)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        if self.refuse_finish.load(Ordering::SeqCst) && from.ends_with(".seg.rw") {
            return Err(io::Error::other("rename refused"));
        }
        self.inner.rename(from, to)
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.inner.remove(name)
    }
    fn sync(&self, dir: &str) -> io::Result<()> {
        if dir == "static/headers" && self.record_sync.load(Ordering::SeqCst) {
            self.seen
                .lock()
                .unwrap()
                .push(file_bytes(&self.inner, HEAD_CHUNK));
        }
        if dir == "static/headers" && self.fail_headers_sync.swap(false, Ordering::SeqCst) {
            return Err(io::Error::other("headers dir sync refused"));
        }
        self.inner.sync(dir)
    }
    fn boot_id(&self) -> String {
        "test-boot".into()
    }
}

struct Harness {
    dir: PathBuf,
    store: MdbxStore<Probe>,
    seen: Arc<Mutex<Vec<Vec<u8>>>>,
    record_sync: Arc<AtomicBool>,
    fail_headers_sync: Arc<AtomicBool>,
    refuse_finish: Arc<AtomicBool>,
    fail_rw_body: Arc<AtomicBool>,
}

fn harness(tag: &str) -> Harness {
    let dir = fresh(tag);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record_sync = Arc::new(AtomicBool::new(false));
    let fail_headers_sync = Arc::new(AtomicBool::new(false));
    let refuse_finish = Arc::new(AtomicBool::new(false));
    let fail_rw_body = Arc::new(AtomicBool::new(false));
    let mut store = open_probe(
        &dir,
        &seen,
        &record_sync,
        &fail_headers_sync,
        &refuse_finish,
        &fail_rw_body,
    );
    let _ = installed_into(&mut store);
    Harness {
        dir,
        store,
        seen,
        record_sync,
        fail_headers_sync,
        refuse_finish,
        fail_rw_body,
    }
}

fn open_probe(
    dir: &Path,
    seen: &Arc<Mutex<Vec<Vec<u8>>>>,
    record_sync: &Arc<AtomicBool>,
    fail_headers_sync: &Arc<AtomicBool>,
    refuse_finish: &Arc<AtomicBool>,
    fail_rw_body: &Arc<AtomicBool>,
) -> MdbxStore<Probe> {
    let p = Probe {
        inner: OsDir::open(dir).unwrap(),
        seen: seen.clone(),
        record_sync: record_sync.clone(),
        fail_headers_sync: fail_headers_sync.clone(),
        refuse_finish: refuse_finish.clone(),
        fail_rw_body: fail_rw_body.clone(),
    };
    let cfg = Config {
        retention: 128,
        per_file: 1_000,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: false,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    };
    MdbxStore::open(&dir.join("chain.mdbx"), p, cfg).unwrap()
}

fn installed_into<D: SegDir>(s: &mut MdbxStore<D>) -> Vec<Header> {
    let hs = headers(1500, 1510, Default::default());
    s.install_snapshot(Install {
        anchor: Default::default(),
        headers: hs.clone(),
        records: hs[5..].iter().map(record).collect(),
        state: StateRows {
            accounts: vec![],
            storage: vec![],
        },
        preimages: vec![],
        retention: 64,
        rows_in_tables: false,
    })
    .unwrap();
    hs
}

fn try_backfill<D: SegDir>(
    s: &mut MdbxStore<D>,
    from: u64,
    to: u64,
) -> Result<(), xone_sync::store::StoreError> {
    let hs = headers(from, to, Default::default());
    let bodies: Vec<(u64, Body)> = (from..=to).map(|n| (n, Body::default())).collect();
    let receipts: Vec<(u64, Vec<alloy_primitives::Bytes>)> =
        (from..=to).map(|n| (n, vec![])).collect();
    s.backfill_history(&hs, &bodies, &receipts)
}

fn reopen(dir: &Path) -> MdbxStore<OsDir> {
    open(dir, 0)
}

/// The chunk that holds committed frames is not cut or rewritten before the commit names the
/// new layout: at the directory sync that precedes the commit it still has the bytes it had.
/// A kill mid-write of the side file also leaves those bytes in place, and the next open
/// drops the torn side file.
#[test]
fn a_backfill_leaves_the_committed_chunk_alone_until_it_commits() {
    let mut h = harness("whole");
    let before = file_bytes(&h.store.segs().dir.inner, HEAD_CHUNK);
    h.record_sync.store(true, Ordering::SeqCst);
    try_backfill(&mut h.store, 1372, 1499).unwrap();
    let seen = h.seen.lock().unwrap().clone();
    assert!(!seen.is_empty(), "the backfill syncs the headers directory");
    assert_eq!(
        seen[0], before,
        "the chunk the manifest names was changed before the commit"
    );
    for n in [1372, 1500, 1510] {
        assert_eq!(
            h.store.canonical_header(n).unwrap().map(|hdr| hdr.number),
            Some(n),
            "header {n}"
        );
    }
    drop(h.store);
    let _ = std::fs::remove_dir_all(&h.dir);

    let mut h = harness("mid-write");
    let before = file_bytes(&h.store.segs().dir.inner, HEAD_CHUNK);
    h.fail_rw_body.store(true, Ordering::SeqCst);
    assert!(
        try_backfill(&mut h.store, 1372, 1499).is_err(),
        "the side-file write was killed"
    );
    assert_eq!(
        file_bytes(&h.store.segs().dir.inner, HEAD_CHUNK),
        before,
        "a mid-write kill changed the committed chunk"
    );
    drop(h.store);
    let s = reopen(&h.dir);
    assert_eq!(file_bytes(&s.segs().dir, HEAD_CHUNK), before);
    assert!(rw_names(&s.segs().dir).is_empty());
    assert_eq!(
        s.canonical_header(1500).unwrap().map(|hdr| hdr.number),
        Some(1500)
    );
    assert_eq!(
        s.canonical_header(1372).unwrap().map(|hdr| hdr.number),
        None
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&h.dir);
}

/// A stop after the side file is written and synced, but before the MDBX commit, leaves the
/// old chunk in place. The next open drops the side file.
#[test]
fn a_crash_before_the_commit_leaves_the_old_chunk() {
    let mut h = harness("before");
    let before = file_bytes(&h.store.segs().dir.inner, HEAD_CHUNK);
    h.record_sync.store(true, Ordering::SeqCst);
    h.fail_headers_sync.store(true, Ordering::SeqCst);
    assert!(
        try_backfill(&mut h.store, 1372, 1499).is_err(),
        "the pre-commit directory sync was refused"
    );
    let seen = h.seen.lock().unwrap().clone();
    assert!(
        !seen.is_empty(),
        "the rejected sync still observed the chunk"
    );
    assert_eq!(seen[0], before);
    assert_eq!(file_bytes(&h.store.segs().dir.inner, HEAD_CHUNK), before);
    drop(h.store);
    let s = reopen(&h.dir);
    assert_eq!(file_bytes(&s.segs().dir, HEAD_CHUNK), before);
    assert!(rw_names(&s.segs().dir).is_empty());
    assert_eq!(
        s.canonical_header(1510).unwrap().map(|hdr| hdr.number),
        Some(1510)
    );
    assert_eq!(
        s.canonical_header(1372).unwrap().map(|hdr| hdr.number),
        None
    );
    drop(s);
    let _ = std::fs::remove_dir_all(&h.dir);
}

/// A stop after the commit and before the side file is renamed over the chunk is finished
/// by the next open: every block, old and backfilled, reads back.
#[test]
fn a_crash_after_the_commit_is_finished_by_the_next_open() {
    let mut h = harness("after");
    let before = file_bytes(&h.store.segs().dir.inner, HEAD_CHUNK);
    h.refuse_finish.store(true, Ordering::SeqCst);
    assert!(
        try_backfill(&mut h.store, 1372, 1499).is_err(),
        "the replacement could not be put in place"
    );
    assert_eq!(
        file_bytes(&h.store.segs().dir.inner, HEAD_CHUNK),
        before,
        "the committed chunk was replaced before the rename ran"
    );
    assert!(
        !rw_names(&h.store.segs().dir.inner).is_empty(),
        "the side file should still be present"
    );
    drop(h.store);
    let s = reopen(&h.dir);
    assert!(rw_names(&s.segs().dir).is_empty());
    for n in [1372, 1500, 1510] {
        assert_eq!(
            s.canonical_header(n).unwrap().map(|hdr| hdr.number),
            Some(n),
            "header {n}"
        );
    }
    drop(s);
    let _ = std::fs::remove_dir_all(&h.dir);
}

/// An [`OsDir`] that records the largest single read.
struct Counted(OsDir, Arc<AtomicUsize>);
struct CountedFile(OsFile, Arc<AtomicUsize>);

impl SegFile for CountedFile {
    fn write_at(&mut self, off: u64, data: &[u8]) -> io::Result<()> {
        self.0.write_at(off, data)
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.1.fetch_max(buf.len(), Ordering::Relaxed);
        self.0.read_at(off, buf)
    }
    fn size(&self) -> io::Result<u64> {
        self.0.size()
    }
    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.0.set_len(len)
    }
    fn sync_all(&mut self) -> io::Result<()> {
        self.0.sync_all()
    }
}

impl SegDir for Counted {
    type File = CountedFile;
    fn create(&self, name: &str) -> io::Result<CountedFile> {
        Ok(CountedFile(self.0.create(name)?, self.1.clone()))
    }
    fn open(&self, name: &str) -> io::Result<Option<CountedFile>> {
        Ok(self.0.open(name)?.map(|f| CountedFile(f, self.1.clone())))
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
}

#[test]
fn the_chunk_rewrite_never_reads_the_whole_chunk_into_memory() {
    for (count, payload_bytes) in [(5, 256 << 10), (8, 512 << 10), (11, 384 << 10)] {
        check_chunk_rewrite_read_bound(count, payload_bytes, 1372);
    }
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(6))]
    /// As a property: for any head chunk of at least 1.25 MiB and any backfill depth, no
    /// single read of the rewrite is larger than one piece (1 MiB), whatever the chunk size.
    #[test]
    fn prop_the_chunk_rewrite_reads_one_piece_at_most(
        count in 5u64..=12,
        payload_kib in 256usize..=600,
        low in 1100u64..=1490,
    ) {
        check_chunk_rewrite_read_bound(count, payload_kib << 10, low);
    }
}

fn check_chunk_rewrite_read_bound(count: u64, payload_bytes: usize, low: u64) {
    let dir = fresh(&format!("piece-{low}-{count}-{payload_bytes}"));
    let peak = Arc::new(AtomicUsize::new(0));
    let cfg = Config {
        retention: 128,
        per_file: 1_000,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: false,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    };
    let mut s = MdbxStore::open(
        &dir.join("chain.mdbx"),
        Counted(OsDir::open(&dir).unwrap(), peak.clone()),
        cfg,
    )
    .unwrap();
    let head = 1500 + count - 1;
    let mut parent = Default::default();
    let hs: Vec<Header> = (1500..=head)
        .map(|n| {
            let h = Header {
                number: n,
                parent_hash: parent,
                state_root: EMPTY_ROOT_HASH,
                gas_limit: 8_000_000,
                extra_data: vec![7u8; payload_bytes].into(),
                ..Default::default()
            };
            parent = h.hash();
            h
        })
        .collect();
    s.install_snapshot(Install {
        anchor: Default::default(),
        headers: hs.clone(),
        records: vec![record(hs.last().unwrap())],
        state: StateRows {
            accounts: vec![],
            storage: vec![],
        },
        preimages: vec![],
        retention: 64,
        rows_in_tables: false,
    })
    .unwrap();
    peak.store(0, Ordering::Relaxed);
    let low_blocks = headers(low, 1499, Default::default());
    s.backfill_history(&low_blocks, &[], &[]).unwrap();
    let most = peak.load(Ordering::Relaxed);
    assert!(
        most <= 1 << 20,
        "{count} headers with {payload_bytes}-byte payloads read {most} bytes at once"
    );
    for n in [low, 1499, 1500, head] {
        assert_eq!(s.canonical_header(n).unwrap().map(|h| h.number), Some(n));
    }
    let _ = std::fs::remove_dir_all(&dir);
}
