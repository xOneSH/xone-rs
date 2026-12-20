//! Opt-in automatic compaction after a safe checkpoint.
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

pub fn has_work(store: &Path) -> bool {
    store.join("compact-work").exists()
}

/// Cleared only after a compaction has succeeded, so a failed rewrite keeps the work due.
pub fn clear_work(store: &Path) {
    let _ = std::fs::remove_file(store.join("compact-work"));
}

/// Present from just before the first swap rename until after the second: the compacted
/// copy is complete while it exists.
const SWAP_MARKER: &str = "compact-swap";

fn sync_dir(dir: &Path) {
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
}

/// Finishes or undoes a swap that a stop interrupted. With no `chain.mdbx`: a complete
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
    // before anything is created or removed: a schema this build does not read is left as it is
    mdbx::refuse_newer_schema(&src)?;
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

/// What [`after_import`] did.
#[derive(Debug, PartialEq, Eq)]
pub enum AfterImport {
    /// `chain.mdbx` was rewritten and swapped in: its size in bytes before and after, and the
    /// message of [`run`].
    Compacted {
        before: u64,
        after: u64,
        message: String,
    },
    /// Nothing was changed, and why.
    Skipped(String),
}

/// Free pages below which a compaction after an import is not worth the rewrite (64 MiB).
pub const MIN_RECLAIM_BYTES: u64 = 64 << 20;

fn db_file_len(db: &Path) -> u64 {
    std::fs::metadata(db.join("mdbx.dat")).map_or(0, |m| m.len())
}

/// Compacts `store/chain.mdbx` once a one-shot import has finished and its `Core` is dropped (so
/// the last blocks are steady and the datadir lock is free). `free_bytes` is the free space of the
/// volume. It swaps the database exactly as `xone db compact` does ([`run`]: marker, two renames,
/// [`repair`] at the next start), so a stop at any point leaves the previous or the compacted
/// database whole. A bulk import commits one block at a time, and the pages each commit rewrites
/// stay as free pages until compaction; the datadir is then mostly free pages.
///
/// Skipped, with nothing changed, when fewer than `min_reclaim` bytes are free pages, or when the
/// volume cannot hold the copy (the live rows, an eighth more, and one growth step) beside the
/// old database. The old database is removed only after the compacted one is in place.
pub fn after_import(
    store: &Path,
    free_bytes: u64,
    min_reclaim: u64,
) -> Result<AfterImport, String> {
    use xone_db::mdbx;
    if let Some(m) = repair(store)? {
        eprintln!("db: {m}");
    }
    let db = store.join("chain.mdbx");
    if !db.exists() {
        return Ok(AfterImport::Skipped("no chain database".into()));
    }
    // exclusive: a running node holds this lock
    let _lock = match xone_db::segments::OsDir::open(store) {
        Ok(l) => l,
        Err(e) => return Ok(AfterImport::Skipped(format!("datadir lock: {e}"))),
    };
    let (live, reclaim) = {
        let env = mdbx::Env::open_read_only(&db).map_err(|e| e.to_string())?;
        let (_, used) = env.size().map_err(|e| e.to_string())?;
        let free = env.freelist_bytes().map_err(|e| e.to_string())?;
        (used.saturating_sub(free), free)
    };
    if reclaim < min_reclaim {
        return Ok(AfterImport::Skipped(format!(
            "{reclaim} bytes of free pages, below {min_reclaim}"
        )));
    }
    let need = live
        .saturating_add(live / 8)
        .saturating_add(mdbx::DEFAULT_GROWTH_STEP as u64);
    if free_bytes < need {
        return Ok(AfterImport::Skipped(format!(
            "{free_bytes} bytes free, the copy needs about {need}"
        )));
    }
    let before = db_file_len(&db);
    let message = run(store, false)?;
    Ok(AfterImport::Compacted {
        before,
        after: db_file_len(&db),
        message,
    })
}

/// At node start: if autocompact is on, work was noted, and the interval has passed,
/// compact before the live environment is opened.
pub fn maybe_at_start(
    store: &Path,
    enabled: bool,
    interval_secs: u64,
) -> Result<Option<String>, String> {
    // repair runs on every start, autocompact on or off
    let repaired = repair(store)?;
    if !enabled {
        return Ok(repaired);
    }
    // pending work and an elapsed interval are both required: the interval alone never rewrites
    if !has_work(store) || !is_due(store, interval_secs) {
        return Ok(repaired);
    }
    // compact at start is only safe if nothing else holds the datadir: take the exclusive lock
    let _lock = xone_db::segments::OsDir::open(store)
        .map_err(|e| format!("automatic compaction skipped: datadir lock: {e}"))?;
    // the same check again under the lock: another start may have compacted meanwhile
    if !has_work(store) || !is_due(store, interval_secs) {
        return Ok(repaired);
    }
    // a schema this build does not read is refused before anything is rewritten
    let src = store.join("chain.mdbx");
    if src.exists() {
        xone_db::mdbx::refuse_newer_schema(&src)?;
    }
    let msg = run(store, false)?;
    clear_work(store);
    Ok(Some(msg))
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

    /// each interrupted swap state is repaired without deleting a database.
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
        assert!(has_work(&d));
        clear_work(&d);
        assert!(!has_work(&d));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Automatic compaction needs pending work as well as an elapsed interval, and the work
    /// note is cleared only once the rewrite has succeeded.
    #[test]
    fn autocompact_needs_work_and_keeps_the_note_on_failure() {
        use xone_db::mdbx::{Env, T};
        let store = scratch("at-start");
        let db = store.join("chain.mdbx");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&db, &names).unwrap();
            let w = env.write().unwrap();
            w.put(T::SegIdx, &1u32.to_be_bytes(), b"row").unwrap();
            w.commit().unwrap();
        }
        // due by interval (no stamp), but no work noted: untouched, no stamp written
        assert_eq!(maybe_at_start(&store, true, 1).unwrap(), None);
        assert!(!stamp_path(&store).exists());
        assert!(!has_work(&store));
        // a failed rewrite keeps the note: a leftover file blocks the replacement directory
        note_work(&store).unwrap();
        let blocker = store.join("chain.mdbx.compact");
        std::fs::write(&blocker, b"x").unwrap();
        assert!(maybe_at_start(&store, true, 1).is_err());
        assert!(has_work(&store));
        std::fs::remove_file(&blocker).unwrap();
        // work noted, due: compacted, and only then the note is cleared
        let m = maybe_at_start(&store, true, 1).unwrap();
        assert!(m.is_some());
        assert!(!has_work(&store));
        assert!(stamp_path(&store).exists());
        // not due any more: a new note waits for the interval
        note_work(&store).unwrap();
        assert_eq!(maybe_at_start(&store, true, 10_000).unwrap(), None);
        assert!(has_work(&store));
        let _ = std::fs::remove_dir_all(&store);
    }

    /// A database with free pages is compacted after an import; one that cannot hold the copy,
    /// or has too little to reclaim, is left as it was.
    #[test]
    fn after_import_compacts_only_when_it_pays_and_fits() {
        use xone_db::mdbx::{Env, T};
        let store = scratch("after-import");
        let db = store.join("chain.mdbx");
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let val = vec![7u8; 4096];
        {
            let env = Env::open(&db, &names).unwrap();
            // fill past one 64 MiB growth step (a copy is never allocated below one step),
            // commit, then delete most of it: the freed pages stay in the file
            for chunk in 0..24u32 {
                let w = env.write().unwrap();
                for i in 0..1024u32 {
                    w.put(T::SegIdx, &(chunk * 1024 + i).to_be_bytes(), &val)
                        .unwrap();
                }
                w.commit().unwrap();
            }
            let w = env.write().unwrap();
            w.del_range(T::SegIdx, &[], Some(&(24000u32).to_be_bytes()))
                .unwrap();
            w.commit().unwrap();
        }
        // bytes allocated on disk: the file is sparse and its apparent size is a 64 MiB step
        let len = |d: &Path| {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(d.join("mdbx.dat")).unwrap().blocks() * 512
        };
        let before = len(&db);
        // too little free space for the copy: untouched
        let r = after_import(&store, 0, 0).unwrap();
        assert!(matches!(r, AfterImport::Skipped(_)), "{r:?}");
        assert_eq!(len(&db), before);
        // too little to reclaim: untouched
        let r = after_import(&store, u64::MAX, u64::MAX).unwrap();
        assert!(matches!(r, AfterImport::Skipped(_)), "{r:?}");
        assert_eq!(len(&db), before);
        // compacted: the rows are all there, the file is smaller, nothing is left beside it
        let r = after_import(&store, u64::MAX, 0).unwrap();
        let AfterImport::Compacted { after, .. } = r else {
            panic!("{r:?}")
        };
        assert!(after < before, "{after} >= {before}");
        assert!(!store.join("chain.mdbx.old").exists());
        assert!(!store.join("chain.mdbx.compact").exists());
        assert!(!store.join(SWAP_MARKER).exists());
        let env = Env::open(&db, &names).unwrap();
        let rd = env.read().unwrap();
        assert_eq!(
            rd.get(T::SegIdx, &24000u32.to_be_bytes()).unwrap(),
            Some(val.clone())
        );
        assert_eq!(rd.get(T::SegIdx, &23999u32.to_be_bytes()).unwrap(), None);
        drop(rd);
        drop(env);
        // an interrupted swap is finished or undone first, never skipped over
        let s2 = scratch("after-import-repair");
        std::fs::create_dir_all(s2.join("chain.mdbx.old")).unwrap();
        std::fs::write(s2.join("chain.mdbx.old").join("data"), "old").unwrap();
        let _ = after_import(&s2, u64::MAX, 0);
        assert!(s2.join("chain.mdbx").join("data").exists());
        assert!(!s2.join("chain.mdbx.old").exists());
        for x in [store, s2] {
            let _ = std::fs::remove_dir_all(&x);
        }
    }

    /// `run` (and so `xone db compact`) and autocompact at start refuse a schema
    /// newer than this build reads, before anything is created, swapped or deleted.
    #[test]
    fn a_newer_schema_is_not_compacted() {
        use xone_db::mdbx::{Env, KNOWN_SCHEMA, T};
        let store = scratch("newer-schema");
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&store.join("chain.mdbx"), &names).unwrap();
            let tx = env.write().unwrap();
            tx.put(T::Meta, b"gen", &[1]).unwrap();
            tx.put(T::Meta, b"schema", &(KNOWN_SCHEMA + 1).to_le_bytes())
                .unwrap();
            tx.commit().unwrap();
        }
        let files = |d: &Path| {
            let mut v: Vec<_> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            v.sort();
            v
        };
        let before = files(&store);
        let e = run(&store, false).unwrap_err();
        assert!(e.contains(&format!("schema {}", KNOWN_SCHEMA + 1)), "{e}");
        assert_eq!(
            files(&store),
            before,
            "nothing was created, swapped or removed"
        );
        // at start (it takes the datadir lock first, which may add a lock file); the compact-work
        // note is not consumed, because the refusal comes before take_work
        note_work(&store).unwrap();
        let e = maybe_at_start(&store, true, 1).unwrap_err();
        assert!(e.contains("newer than"), "{e}");
        assert!(
            store.join("compact-work").exists(),
            "the work note is left in place"
        );
        for gone in [
            "chain.mdbx.old",
            "chain.mdbx.compact",
            SWAP_MARKER,
            "last-compact",
        ] {
            assert!(!store.join(gone).exists(), "{gone}");
        }
        assert!(store.join("chain.mdbx").exists());
        let _ = std::fs::remove_dir_all(&store);
    }
}
