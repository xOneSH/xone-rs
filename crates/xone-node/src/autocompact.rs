//! Opt-in automatic compaction after a safe checkpoint (#1202).
//! A live node never replaces an open database; due work runs at the next start,
//! or in the foreground with `xone db compact`.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Default minimum interval between automatic compactions (24 hours).
pub const DEFAULT_INTERVAL_SECS: u64 = 24 * 60 * 60;

pub fn stamp_path(store: &Path) -> PathBuf {
    store.join("last-compact")
}

pub fn last_compact_secs(store: &Path) -> Option<u64> {
    let t = std::fs::read_to_string(stamp_path(store)).ok()?;
    t.trim().parse().ok()
}

pub fn record_compact(store: &Path) -> Result<(), String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    std::fs::create_dir_all(store).map_err(|e| format!("{}: {e}", store.display()))?;
    std::fs::write(stamp_path(store), format!("{now}\n"))
        .map_err(|e| format!("{}: {e}", stamp_path(store).display()))
}

pub fn is_due(store: &Path, interval_secs: u64) -> bool {
    match last_compact_secs(store) {
        None => store.join("chain.mdbx").exists(),
        Some(t) => {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(t);
            now.saturating_sub(t) >= interval_secs.max(1)
        }
    }
}

/// Mark that prune or finalization happened so a later start can compact if due.
pub fn note_work(store: &Path) -> Result<(), String> {
    let p = store.join("compact-work");
    std::fs::create_dir_all(store).map_err(|e| format!("{}: {e}", store.display()))?;
    std::fs::write(&p, b"1").map_err(|e| format!("{}: {e}", p.display()))
}

pub fn take_work(store: &Path) -> bool {
    let p = store.join("compact-work");
    if !p.exists() {
        return false;
    }
    let _ = std::fs::remove_file(&p);
    true
}

/// Present from just before the first swap rename until after the second (#1569): the compacted
/// copy is complete while it exists.
const SWAP_MARKER: &str = "compact-swap";

fn sync_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Finishes or undoes a swap that a stop interrupted (#1569). With no `chain.mdbx`: a complete
/// compacted copy (marker present) is put in place, else the previous database is put back. A
/// stale marker next to a `chain.mdbx` is removed. Nothing is deleted.
pub fn repair(store: &Path) -> Result<Option<String>, String> {
    let src = store.join("chain.mdbx");
    let dst = store.join("chain.mdbx.compact");
    let bak = store.join("chain.mdbx.old");
    let marker = store.join(SWAP_MARKER);
    let rename = |a: &Path, b: &Path| {
        std::fs::rename(a, b).map_err(|e| format!("{} -> {}: {e}", a.display(), b.display()))
    };
    let msg = if src.exists() {
        if !marker.exists() {
            return Ok(None);
        }
        "compaction swap had finished; marker removed".to_owned()
    } else if marker.exists() && dst.exists() {
        rename(&dst, &src)?;
        "finished an interrupted compaction swap".to_owned()
    } else if bak.exists() {
        rename(&bak, &src)?;
        "restored the previous database after an interrupted compaction".to_owned()
    } else {
        return Ok(None);
    };
    sync_dir(store);
    let _ = std::fs::remove_file(&marker);
    sync_dir(store);
    Ok(Some(msg))
}

/// Compact `store/chain.mdbx` into a replacement directory and swap it in.
/// The caller must already hold the datadir lock and no other compact may run.
pub fn run(store: &Path, keep_old: bool) -> Result<String, String> {
    use xone_db::mdbx;
    // an interrupted swap is repaired first, so `.old` is never removed while it is the only copy
    if let Some(m) = repair(store)? {
        eprintln!("db: {m}");
    }
    let src = store.join("chain.mdbx");
    if !src.exists() {
        return Err(format!("{}: no chain database", src.display()));
    }
    let dst = store.join("chain.mdbx.compact");
    if dst.exists() {
        std::fs::remove_dir_all(&dst).map_err(|e| format!("{}: {e}", dst.display()))?;
    }
    let n = mdbx::compact(&src, &dst).map_err(|e| e.to_string())?;
    let bak = store.join("chain.mdbx.old");
    if bak.exists() {
        std::fs::remove_dir_all(&bak).map_err(|e| format!("{}: {e}", bak.display()))?;
    }
    let marker = store.join(SWAP_MARKER);
    {
        let f = std::fs::File::create(&marker).map_err(|e| format!("{}: {e}", marker.display()))?;
        f.sync_all()
            .map_err(|e| format!("{}: {e}", marker.display()))?;
    }
    sync_dir(store);
    std::fs::rename(&src, &bak).map_err(|e| format!("rename old database: {e}"))?;
    sync_dir(store);
    std::fs::rename(&dst, &src).map_err(|e| format!("install compacted database: {e}"))?;
    sync_dir(store);
    let _ = std::fs::remove_file(&marker);
    sync_dir(store);
    // a stamp that cannot be written only makes the next run due sooner
    if let Err(e) = record_compact(store) {
        eprintln!("db: compaction stamp not written: {e}");
    }
    if keep_old {
        Ok(format!(
            "compacted {n} row(s); previous database left at {}",
            bak.display()
        ))
    } else {
        std::fs::remove_dir_all(&bak).map_err(|e| format!("remove previous database: {e}"))?;
        Ok(format!("compacted {n} row(s)"))
    }
}

/// At node start: if autocompact is on, work was noted, and the interval has passed,
/// compact before the live environment is opened.
pub fn maybe_at_start(
    store: &Path,
    enabled: bool,
    interval_secs: u64,
) -> Result<Option<String>, String> {
    // repair runs on every start, autocompact on or off (#1569)
    let repaired = repair(store)?;
    if !enabled {
        return Ok(repaired);
    }
    let work = store.join("compact-work").exists();
    if !is_due(store, interval_secs) {
        return Ok(None);
    }
    if !work && last_compact_secs(store).is_some() {
        // already compacted within the interval unless this is the first run with a database
        // is_due already encodes that; reach here only when due.
    }
    let _ = take_work(store);
    // lock is taken by the later Core open; compact at start is only safe if
    // nothing else holds the datadir. Try the exclusive lock first.
    let _lock = xone_db::segments::OsDir::open(store)
        .map_err(|e| format!("automatic compaction skipped: datadir lock: {e}"))?;
    run(store, false).map(Some)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("xone-autocompact-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// #1569: each interrupted swap state is repaired without deleting a database.
    #[test]
    fn an_interrupted_swap_is_repaired() {
        let mk = |d: &Path, name: &str, tag: &str| {
            std::fs::create_dir_all(d.join(name)).unwrap();
            std::fs::write(d.join(name).join("data"), tag).unwrap();
        };
        let tag = |d: &Path| std::fs::read_to_string(d.join("chain.mdbx").join("data")).unwrap();
        // stop between the renames: the compacted copy is complete
        let d = scratch("swap-mid");
        mk(&d, "chain.mdbx.old", "old");
        mk(&d, "chain.mdbx.compact", "new");
        std::fs::write(d.join(SWAP_MARKER), b"").unwrap();
        assert!(repair(&d).unwrap().is_some());
        assert_eq!(tag(&d), "new");
        assert!(d.join("chain.mdbx.old").exists());
        assert!(!d.join(SWAP_MARKER).exists());
        // no marker: the compacted copy may be partial; the previous database goes back
        let d2 = scratch("swap-nomarker");
        mk(&d2, "chain.mdbx.old", "old");
        mk(&d2, "chain.mdbx.compact", "partial");
        assert!(repair(&d2).unwrap().is_some());
        assert_eq!(tag(&d2), "old");
        // a finished swap with a stale marker
        let d3 = scratch("swap-done");
        mk(&d3, "chain.mdbx", "new");
        std::fs::write(d3.join(SWAP_MARKER), b"").unwrap();
        assert!(repair(&d3).unwrap().is_some());
        assert_eq!(tag(&d3), "new");
        // nothing to repair
        assert!(repair(&d3).unwrap().is_none());
        // maybe_at_start repairs even with autocompact off
        let d4 = scratch("swap-off");
        mk(&d4, "chain.mdbx.old", "old");
        assert!(maybe_at_start(&d4, false, 10).unwrap().is_some());
        assert_eq!(tag(&d4), "old");
        for x in [d, d2, d3, d4] {
            let _ = std::fs::remove_dir_all(&x);
        }
    }

    #[test]
    fn due_when_never_compacted_and_after_the_interval() {
        let d = scratch("due");
        // no database: not due
        assert!(!is_due(&d, 10));
        std::fs::create_dir_all(d.join("chain.mdbx")).unwrap();
        assert!(is_due(&d, 10));
        record_compact(&d).unwrap();
        assert!(!is_due(&d, 10_000));
        // a stamp in the past is due
        std::fs::write(stamp_path(&d), "1\n").unwrap();
        assert!(is_due(&d, 10));
        note_work(&d).unwrap();
        assert!(take_work(&d));
        assert!(!take_work(&d));
        let _ = std::fs::remove_dir_all(&d);
    }
}
