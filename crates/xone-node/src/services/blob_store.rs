//! #1500: the pool's encodings, with the sidecars of blob transactions on disk.
//!
//! Without a directory every encoding is held in memory. With one (Ethereum rules,
//! `<datadir>/xone/blobpool`), each type-3 network wrapper is written to `<hash>.blob` and only
//! its hash and length stay in memory (geth `core/txpool/blobpool` keeps blobs in a billy store,
//! reth `blobstore/disk.rs`). A read loads the file. The files outlive a restart: the pool service
//! adds them back at start ([`super::pool::PoolShared::load_blob_store`]).

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use alloy_primitives::{Bytes, B256};

#[derive(Default)]
pub(super) struct Raws {
    mem: HashMap<B256, Bytes>,
    disk: Option<Disk>,
}

struct Disk {
    dir: PathBuf,
    /// Hash to file length of the wrappers on disk.
    held: HashMap<B256, u64>,
}

fn file(dir: &Path, h: &B256) -> PathBuf {
    dir.join(format!("{h:x}.blob"))
}

/// A type-3 or type-6 network wrapper (it carries blobs, commitments and proofs).
fn is_wrapper(raw: &[u8]) -> bool {
    raw.first()
        .copied()
        .is_some_and(xone_executor::tx::is_blob_type)
        && xone_executor::tx::blob_sidecar(raw).is_some()
}

impl Raws {
    /// Keep the blob wrappers in `dir` from now on. Returns the wrappers a previous run left there,
    /// read and removed, for the caller to admit again.
    pub(super) fn open_disk(&mut self, dir: &Path) -> std::io::Result<Vec<Bytes>> {
        std::fs::create_dir_all(dir)?;
        let mut left = Vec::new();
        for e in std::fs::read_dir(dir)? {
            let p = e?.path();
            let ext = p.extension().and_then(|x| x.to_str());
            if ext == Some("blob") {
                if let Ok(raw) = std::fs::read(&p) {
                    if is_wrapper(&raw) {
                        left.push(Bytes::from(raw));
                    }
                }
            }
            if ext == Some("blob") || ext == Some("tmp") {
                let _ = std::fs::remove_file(&p);
            }
        }
        self.disk = Some(Disk {
            dir: dir.to_path_buf(),
            held: HashMap::new(),
        });
        Ok(left)
    }

    pub(super) fn insert(&mut self, h: B256, raw: Bytes) {
        if let Some(d) = self.disk.as_mut().filter(|_| is_wrapper(&raw)) {
            let tmp = d.dir.join(format!("{h:x}.tmp"));
            let ok = std::fs::write(&tmp, &raw)
                .and_then(|()| std::fs::rename(&tmp, file(&d.dir, &h)))
                .is_ok();
            if ok {
                d.held.insert(h, raw.len() as u64);
                self.mem.remove(&h);
                return;
            }
            // a failed write keeps the wrapper in memory
            let _ = std::fs::remove_file(&tmp);
        }
        self.mem.insert(h, raw);
    }

    pub(super) fn get(&self, h: &B256) -> Option<Bytes> {
        if let Some(r) = self.mem.get(h) {
            return Some(r.clone());
        }
        let d = self.disk.as_ref()?;
        d.held.contains_key(h).then_some(())?;
        std::fs::read(file(&d.dir, h)).ok().map(Bytes::from)
    }

    pub(super) fn contains_key(&self, h: &B256) -> bool {
        self.mem.contains_key(h) || self.disk.as_ref().is_some_and(|d| d.held.contains_key(h))
    }

    pub(super) fn len(&self) -> usize {
        self.mem.len() + self.disk.as_ref().map_or(0, |d| d.held.len())
    }

    /// Keep the entries `keep` accepts; the files of the others are deleted.
    pub(super) fn retain(&mut self, mut keep: impl FnMut(&B256) -> bool) {
        self.mem.retain(|h, _| keep(h));
        if let Some(d) = self.disk.as_mut() {
            let dir = &d.dir;
            d.held.retain(|h, _| {
                let k = keep(h);
                if !k {
                    let _ = std::fs::remove_file(file(dir, h));
                }
                k
            });
        }
    }

    /// Wrapper bytes on disk, and their count.
    pub(super) fn disk_usage(&self) -> (u64, usize) {
        self.disk
            .as_ref()
            .map_or((0, 0), |d| (d.held.values().sum(), d.held.len()))
    }

    /// Whether `h` is held on disk (the pool backup leaves those out).
    pub(super) fn on_disk(&self, h: &B256) -> bool {
        self.disk.as_ref().is_some_and(|d| d.held.contains_key(h))
    }
}
