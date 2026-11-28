//! `xone verify stateless --data-dir`: a bounded cache of contract code (#2613).
//!
//! `--state proofs` asks the endpoint for the code of every contract a block touches, and most
//! blocks touch the same few. The cache keeps each code under `<data-dir>/codes/<code hash>`.
//! It is keyed by the keccak256 of the code and every read is checked against that hash, so a
//! damaged or planted file is dropped and fetched again, never trusted. The total size is capped
//! (`--code-cache-mb`, default 256, 0 turns it off); past the cap the files read longest ago go
//! first. A file is written to a temporary name and renamed, so a stop never leaves a half file.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
    time::SystemTime,
};

use alloy_primitives::{keccak256, B256};

struct Cache {
    dir: PathBuf,
    max: u64,
    /// Bytes on disk, as of the last scan plus what was written since.
    used: Mutex<u64>,
}

static CACHE: OnceLock<Cache> = OnceLock::new();

/// After an eviction the cache is at most this share of its cap, so the next write does not
/// evict again.
const KEEP_PERCENT: u64 = 90;

fn name(h: &B256) -> String {
    format!("{h:x}.code")
}

/// Files of the cache with size and last-use time; anything that is not `<64 hex>.code` is left alone.
fn scan(dir: &Path) -> Vec<(PathBuf, u64, SystemTime)> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .and_then(|n| n.strip_suffix(".code"))
                .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            Some((e.path(), m.len(), m.modified().ok()?))
        })
        .collect()
}

/// Removes the least recently used files until `keep` bytes are left; returns the bytes left.
fn evict(dir: &Path, keep: u64) -> u64 {
    let mut files = scan(dir);
    let mut total: u64 = files.iter().map(|f| f.1).sum();
    files.sort_by_key(|f| f.2);
    for (p, len, _) in files {
        if total <= keep {
            break;
        }
        if fs::remove_file(&p).is_ok() {
            total = total.saturating_sub(len);
        }
    }
    total
}

/// Turns the cache on for this process: `<dir>/codes`, at most `max_bytes`. A cap of 0 leaves it off.
pub(super) fn init(dir: &Path, max_bytes: u64) -> Result<(), String> {
    if max_bytes == 0 {
        return Ok(());
    }
    let dir = dir.join("codes");
    fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let used = evict(&dir, max_bytes / 100 * KEEP_PERCENT);
    let _ = CACHE.set(Cache {
        dir,
        max: max_bytes,
        used: Mutex::new(used),
    });
    Ok(())
}

/// The code with this hash, if it is cached and still hashes to it.
pub(super) fn get(h: &B256) -> Option<Vec<u8>> {
    let c = CACHE.get()?;
    let p = c.dir.join(name(h));
    let code = fs::read(&p).ok()?;
    if keccak256(&code) != *h {
        // damaged or planted: drop it
        if fs::remove_file(&p).is_ok() {
            let mut u = c
                .used
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *u = u.saturating_sub(u64::try_from(code.len()).unwrap_or(u64::MAX));
        }
        return None;
    }
    // mark it as used now, for the eviction order
    if let Ok(f) = fs::File::options().write(true).open(&p) {
        let _ = f.set_modified(SystemTime::now());
    }
    Some(code)
}

/// Stores `code` under `h`. The caller has checked that it hashes to `h`. Failures are ignored: the
/// cache is an optimisation.
pub(super) fn put(h: &B256, code: &[u8]) {
    let Some(c) = CACHE.get() else { return };
    let len = u64::try_from(code.len()).unwrap_or(u64::MAX);
    if len > c.max / 4 {
        return; // one code never takes a quarter of the cap
    }
    let p = c.dir.join(name(h));
    if p.exists() {
        return;
    }
    let tmp = c.dir.join(format!("{h:x}.tmp{}", std::process::id()));
    if fs::write(&tmp, code).is_err() || fs::rename(&tmp, &p).is_err() {
        let _ = fs::remove_file(&tmp);
        return;
    }
    let mut u = c
        .used
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *u = u.saturating_add(len);
    if *u > c.max {
        *u = evict(&c.dir, c.max / 100 * KEEP_PERCENT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cache_in(dir: &Path, max: u64) -> Cache {
        let dir = dir.join("codes");
        fs::create_dir_all(&dir).unwrap();
        Cache {
            dir,
            max,
            used: Mutex::new(0),
        }
    }

    #[test]
    fn evict_drops_the_oldest_first_and_leaves_other_files() {
        let t = tempfile::tempdir().unwrap();
        let c = cache_in(t.path(), 1000);
        let mut hashes = Vec::new();
        for i in 0u8..4 {
            let code = vec![i; 100];
            let h = keccak256(&code);
            let p = c.dir.join(name(&h));
            fs::write(&p, &code).unwrap();
            let f = fs::File::options().write(true).open(&p).unwrap();
            f.set_modified(
                SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1000 + u64::from(i)),
            )
            .unwrap();
            hashes.push(h);
        }
        fs::write(c.dir.join("notes.txt"), b"keep me").unwrap();
        let left = evict(&c.dir, 250);
        assert_eq!(left, 200);
        assert!(!c.dir.join(name(&hashes[0])).exists());
        assert!(!c.dir.join(name(&hashes[1])).exists());
        assert!(c.dir.join(name(&hashes[2])).exists());
        assert!(c.dir.join(name(&hashes[3])).exists());
        assert!(c.dir.join("notes.txt").exists());
    }

    #[test]
    fn scan_ignores_names_that_are_not_a_hash() {
        let t = tempfile::tempdir().unwrap();
        let c = cache_in(t.path(), 1000);
        fs::write(c.dir.join("abc.code"), b"x").unwrap();
        fs::write(c.dir.join(format!("{}.tmp1", "a".repeat(64))), b"x").unwrap();
        assert!(scan(&c.dir).is_empty());
    }
}
