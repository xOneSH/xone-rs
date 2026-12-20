#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! P5, a crash inside `MdbxStore::install_snapshot`: every mutating call of the segment
//! directory (create, write, set_len, sync, rename, remove) is in turn the one that fails, and
//! every call after it fails too, as after a kill. A restart must find an empty store that takes
//! the install again and reads every block back, or the complete install; never a half one.

use alloy_trie::EMPTY_ROOT_HASH;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use xone_consensus::verify::Body;
use xone_db::{
    segments::{Mapped, OsDir, OsFile, SegDir, SegFile},
    Segment,
};
use xone_primitives::Header;
use xone_sync::{
    mdbx::{Config, MdbxStore},
    store::{Block, Install, Record, StateRows, Store},
};

/// Counts mutating calls; the `limit`-th and every later one fails.
#[derive(Clone)]
struct Gate {
    n: Arc<AtomicUsize>,
    limit: usize,
}
impl Gate {
    fn pass(&self) -> io::Result<()> {
        if self.n.fetch_add(1, Ordering::SeqCst) >= self.limit {
            return Err(io::Error::other("killed"));
        }
        Ok(())
    }
}

struct CrashFile(OsFile, Gate);
impl SegFile for CrashFile {
    fn write_at(&mut self, off: u64, data: &[u8]) -> io::Result<()> {
        self.1.pass()?;
        self.0.write_at(off, data)
    }
    fn read_at(&self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.0.read_at(off, buf)
    }
    fn size(&self) -> io::Result<u64> {
        self.0.size()
    }
    fn set_len(&mut self, len: u64) -> io::Result<()> {
        self.1.pass()?;
        self.0.set_len(len)
    }
    fn sync_all(&mut self) -> io::Result<()> {
        self.1.pass()?;
        self.0.sync_all()
    }
    fn map(&self) -> io::Result<Option<Mapped>> {
        self.0.map()
    }
}

struct CrashDir(OsDir, Gate);
impl SegDir for CrashDir {
    type File = CrashFile;
    fn create(&self, name: &str) -> io::Result<Self::File> {
        self.1.pass()?;
        Ok(CrashFile(self.0.create(name)?, self.1.clone()))
    }
    fn open(&self, name: &str) -> io::Result<Option<Self::File>> {
        Ok(self.0.open(name)?.map(|f| CrashFile(f, self.1.clone())))
    }
    fn list(&self, dir: &str) -> io::Result<Vec<String>> {
        self.0.list(dir)
    }
    fn rename(&self, from: &str, to: &str) -> io::Result<()> {
        self.1.pass()?;
        self.0.rename(from, to)
    }
    fn remove(&self, name: &str) -> io::Result<()> {
        self.1.pass()?;
        self.0.remove(name)
    }
    fn sync(&self, dir: &str) -> io::Result<()> {
        self.1.pass()?;
        self.0.sync(dir)
    }
    fn boot_id(&self) -> String {
        "test-boot".into()
    }
}

fn cfg() -> Config {
    Config {
        retention: 128,
        per_file: 4,
        max_chunk_bytes: 0,
        preimages: Default::default(),
        readahead: Default::default(),
        group_commit: None,
        disk_state: false,
        cache_mb: 0,
        trie_cache_mb: 0,
        geometry: Default::default(),
    }
}

fn install() -> Install {
    let mut parent = Default::default();
    let hs: Vec<Header> = (10..=21)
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
        .collect();
    Install {
        anchor: Default::default(),
        records: hs[4..]
            .iter()
            .map(|h| Record {
                block: Block::new(h.clone(), Body::default()),
                receipts: vec![],
                diff: Default::default(),
                aux: Default::default(),
            })
            .collect(),
        headers: hs,
        state: StateRows {
            accounts: vec![],
            storage: vec![],
        },
        preimages: vec![],
        retention: 64,
        rows_in_tables: false,
    }
}

fn reads_back<D: SegDir>(s: &MdbxStore<D>) {
    for n in 10..=21 {
        assert_eq!(s.canonical_header(n).unwrap().map(|h| h.number), Some(n));
    }
    let m = s.manifest().unwrap();
    assert_eq!(
        (
            m.head_number,
            m.entries[0].first_block,
            m.entries[1].first_block
        ),
        (21, 10, 14)
    );
    assert!(m
        .entries
        .iter()
        .all(|e| e.segment != Segment::Headers || e.len > 0));
}

#[test]
fn a_crash_at_any_write_of_an_install_leaves_an_empty_or_complete_store() {
    let mut finished = false;
    for limit in 0.. {
        let dir =
            std::env::temp_dir().join(format!("xone-snapcrash-{}-{limit}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let gate = Gate {
            n: Arc::new(AtomicUsize::new(0)),
            limit,
        };
        let crashed = {
            let d = CrashDir(OsDir::open(&dir).unwrap(), gate.clone());
            let mut s = MdbxStore::open(&dir.join("chain.mdbx"), d, cfg()).unwrap();
            s.install_snapshot(install()).is_err()
        };
        let open =
            |p: &Path| MdbxStore::open(&p.join("chain.mdbx"), OsDir::open(p).unwrap(), cfg());
        let mut s = open(&dir).unwrap_or_else(|e| panic!("limit {limit}: reopen failed: {e}"));
        if s.manifest().is_some() {
            reads_back(&s);
        } else {
            assert!(crashed, "limit {limit}: no manifest after a clean install");
            assert!(s.canonical_header(21).unwrap().is_none(), "limit {limit}");
            s.install_snapshot(install())
                .unwrap_or_else(|e| panic!("limit {limit}: re-install refused: {e}"));
            reads_back(&s);
        }
        drop(s);
        reads_back(&open(&dir).unwrap());
        let _ = std::fs::remove_dir_all(&dir);
        if !crashed {
            finished = true;
            break;
        }
    }
    assert!(finished);
}
