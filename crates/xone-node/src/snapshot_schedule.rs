//! `--snapshot.interval`, `--snapshot.dir`, `--snapshot.keep`: the node writes an anchored
//! snapshot every N blocks and keeps the newest K, as Erigon and Nethermind snapshot schedules do.
//!
//! A background thread checks every [`TICK`] for the latest block with a proof (the committed epoch
//! switch on V2). When it is at least `interval` blocks past the last snapshot, the thread exports
//! it with [`crate::snapshot::export_running`], which holds no chain lock during the export, to
//! `xone-<chain>-<block>.snap` through a `.part` file, writes a `.json` manifest next to it, and
//! then deletes the oldest snapshots beyond `keep`. Only one export runs at a time. A failed export
//! leaves no file, is logged and counted, and is tried again at the next tick.

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::services::core::Core;

/// How often the thread looks for a new proof block.
pub const TICK: Duration = Duration::from_secs(30);
/// An export running longer than this gets a WARN.
pub const SLOW: Duration = Duration::from_secs(30 * 60);
/// The shortest time a scheduled snapshot stays usable (as `xone snapshot export`'s default).
const MIN_AGE: u64 = 86_400;
/// The longest: the importer's `--max-age-cap` default, above which it refuses a file anyway.
const MAX_AGE: u64 = 7 * 86_400;
/// The block period of a chain other than XDC mainnet or Apothem (Ethereum slots, the slowest).
const BLOCK_SECS: u64 = 12;
/// The block period of XDC mainnet (50) and Apothem (51).
const XDC_BLOCK_SECS: u64 = 2;

static LAST_BLOCK: AtomicU64 = AtomicU64::new(0);
static LAST_MILLIS: AtomicU64 = AtomicU64::new(0);
static FAILED: AtomicU64 = AtomicU64::new(0);
static ON: AtomicU64 = AtomicU64::new(0);

/// The metric values: (last block, last duration in ms, failures); None when the schedule is off.
pub fn stats() -> Option<(u64, u64, u64)> {
    (ON.load(Relaxed) == 1).then(|| {
        (
            LAST_BLOCK.load(Relaxed),
            LAST_MILLIS.load(Relaxed),
            FAILED.load(Relaxed),
        )
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    pub interval: u64,
    pub dir: PathBuf,
    pub keep: usize,
    pub chain_id: u64,
}

/// One written snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    pub block: u64,
    pub path: PathBuf,
    pub bytes: u64,
    pub sha256: String,
    pub deleted: Vec<PathBuf>,
}

impl Schedule {
    fn name(&self, block: u64) -> String {
        format!("xone-{}-{block}.snap", self.chain_id)
    }

    /// The block of a file name of this schedule.
    fn block_of(&self, name: &str) -> Option<u64> {
        name.strip_prefix(&format!("xone-{}-", self.chain_id))?
            .strip_suffix(".snap")?
            .parse()
            .ok()
    }

    /// This schedule's snapshots in `dir`, oldest first.
    pub fn existing(&self) -> Vec<(u64, PathBuf)> {
        let mut out: Vec<(u64, PathBuf)> = fs::read_dir(&self.dir)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().into_string().ok()?;
                Some((self.block_of(&name)?, e.path()))
            })
            .collect();
        out.sort();
        out
    }

    /// Delete the oldest snapshots (and their manifests) so that `keep` remain. Other files are
    /// never touched.
    pub fn retain(&self) -> Vec<PathBuf> {
        let have = self.existing();
        let extra = have.len().saturating_sub(self.keep);
        let mut gone = Vec::new();
        for (_, p) in have.into_iter().take(extra) {
            if fs::remove_file(&p).is_ok() {
                let _ = fs::remove_file(manifest_path(&p));
                gone.push(p);
            }
        }
        gone
    }

    /// Delete this schedule's own part files (`xone-<chain>-<block>.snap.part` and its manifest's
    /// `.snap.json.part`), and a `.snap.json` with no `.snap` (a crash between the two renames of
    /// an export, or between the two deletes of [`Self::retain`]). Other files stay. Like the
    /// orphan chunks of ADR-005 section 7, they carry nothing and the directory is fsynced after.
    pub fn remove_parts(&self) -> Vec<PathBuf> {
        let pre = format!("xone-{}-", self.chain_id);
        let mut gone = Vec::new();
        for e in fs::read_dir(&self.dir).into_iter().flatten().flatten() {
            let Ok(name) = e.file_name().into_string() else {
                continue;
            };
            let ours = name
                .strip_prefix(&pre)
                .and_then(|r| {
                    r.strip_suffix(".snap.part")
                        .or_else(|| r.strip_suffix(".snap.json.part"))
                        .or_else(|| {
                            r.strip_suffix(".snap.json")
                                .filter(|_| !e.path().with_extension("").exists())
                        })
                })
                .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
            if ours && fs::remove_file(e.path()).is_ok() {
                gone.push(e.path());
            }
        }
        if !gone.is_empty() {
            let _ = File::open(&self.dir).and_then(|d| d.sync_all());
        }
        gone
    }

    /// How long the manifest says a snapshot stays usable. The newest `keep` files and the one
    /// being written span `(keep + 1) x interval` blocks, and every kept file must still import,
    /// so the limit is that span in seconds, clamped to [1 day, 7 days]: a freshness bound stays.
    pub fn max_age(&self) -> u64 {
        let files = u64::try_from(self.keep)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        files
            .saturating_mul(self.interval)
            .saturating_mul(if matches!(self.chain_id, 50 | 51) {
                XDC_BLOCK_SECS
            } else {
                BLOCK_SECS
            })
            .clamp(MIN_AGE, MAX_AGE)
    }

    /// Whether a snapshot is due at proof block `at`, after the last one at `last`.
    pub fn due(&self, last: Option<u64>, at: u64) -> bool {
        at > 0 && last.is_none_or(|l| at >= l.saturating_add(self.interval))
    }
}

fn manifest_path(snap: &Path) -> PathBuf {
    snap.with_extension("snap.json")
}

/// A writer that hashes and counts what passes through it.
struct Hashing<W: Write> {
    inner: W,
    sha: Sha256,
    bytes: u64,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.sha.update(&buf[..n]);
        self.bytes = self
            .bytes
            .saturating_add(u64::try_from(n).unwrap_or(u64::MAX));
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// One tick: export the proof block when it is due. `Ok(None)`: nothing due.
pub fn tick(core: &Core, s: &Schedule, now: u64) -> Result<Option<Written>, String> {
    let last = s.existing().last().map(|(n, _)| *n);
    let at = crate::snapshot::proof_block(core)?;
    if !s.due(last, at) {
        return Ok(None);
    }
    fs::create_dir_all(&s.dir).map_err(|e| format!("{}: {e}", s.dir.display()))?;
    let path = s.dir.join(s.name(at));
    let part = path.with_extension("snap.part");
    let manifest = manifest_path(&path);
    let mpart = manifest.with_extension("json.part");
    let t0 = Instant::now();
    let made = (|| {
        let f = File::create(&part).map_err(|e| format!("{}: {e}", part.display()))?;
        let mut w = Hashing {
            inner: BufWriter::new(f),
            sha: Sha256::new(),
            bytes: 0,
        };
        let done = crate::snapshot::export_running(core, at, &mut w, now, s.max_age())?;
        w.flush().map_err(|e| e.to_string())?;
        let sha = alloy_primitives::hex::encode(w.sha.finalize());
        let bytes = w.bytes;
        let f = w.inner.into_inner().map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        let m = serde_json::json!({
            "block": done.at,
            "hash": format!("{:#x}", done.hash),
            "stateRoot": format!("{:#x}", done.state_root),
            "bytes": bytes,
            "sha256": sha,
            "chainId": s.chain_id,
            "createdAt": now,
        });
        publish(&s.dir, &part, &mpart, &path, &manifest, &format!("{m:#}\n"))?;
        Ok((bytes, sha))
    })();
    let (bytes, sha256) = match made {
        Ok(v) => v,
        Err(e) => {
            for f in [&part, &mpart, &path, &manifest] {
                let _ = fs::remove_file(f);
            }
            FAILED.fetch_add(1, Relaxed);
            return Err(e);
        }
    };
    let took = t0.elapsed();
    LAST_BLOCK.store(at, Relaxed);
    LAST_MILLIS.store(u64::try_from(took.as_millis()).unwrap_or(u64::MAX), Relaxed);
    if took > SLOW {
        tracing::warn!(target: "xone::snapshot", block = at, secs = took.as_secs(), "snapshot export was slow; the database may have grown while it ran");
    }
    let deleted = s.retain();
    Ok(Some(Written {
        block: at,
        path,
        bytes,
        sha256,
        deleted,
    }))
}

/// Publishes a synced `part` as `path` with its manifest `json`: the manifest first and the
/// snapshot last, each through a synced part file, so a `.snap` on disk always has its manifest.
/// An error before the second rename leaves the files for the caller to remove. After it the
/// snapshot is published: a failed directory fsync is logged and the files stay (not retried,
/// ADR-005 section 9; a power cut can at worst lose the new entries, and an orphan manifest is
/// removed at start).
fn publish(
    dir: &Path,
    part: &Path,
    mpart: &Path,
    path: &Path,
    manifest: &Path,
    json: &str,
) -> Result<(), String> {
    let mut mf = File::create(mpart).map_err(|e| format!("{}: {e}", mpart.display()))?;
    mf.write_all(json.as_bytes())
        .and_then(|()| mf.sync_all())
        .map_err(|e| format!("{}: {e}", mpart.display()))?;
    fs::rename(mpart, manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    fs::rename(part, path).map_err(|e| format!("{}: {e}", path.display()))?;
    #[cfg(test)]
    let synced = if tests::FAIL_SYNC.with(|f| f.get()) {
        Err(std::io::ErrorKind::Other.into())
    } else {
        File::open(dir).and_then(|d| d.sync_all())
    };
    #[cfg(not(test))]
    let synced = File::open(dir).and_then(|d| d.sync_all());
    if let Err(e) = synced {
        tracing::warn!(target: "xone::snapshot", dir = %dir.display(), error = %e, "snapshot published, but the directory sync failed; a power cut may lose it");
    }
    Ok(())
}

/// Start the schedule thread.
pub fn spawn(core: Arc<Core>, s: Schedule) -> Result<(), String> {
    ON.store(1, Relaxed);
    for p in s.remove_parts() {
        tracing::info!(target: "xone::snapshot", path = %p.display(), "removed the part file of an interrupted snapshot");
    }
    if let Some((n, _)) = s.existing().last() {
        LAST_BLOCK.store(*n, Relaxed);
    }
    std::thread::Builder::new()
        .name("xone-snapshot".into())
        .spawn(move || loop {
            match tick(&core, &s, crate::services::core::now()) {
                Ok(Some(w)) => tracing::info!(
                    target: "xone::snapshot",
                    block = w.block,
                    bytes = w.bytes,
                    deleted = w.deleted.len(),
                    "snapshot written"
                ),
                Ok(None) => {}
                Err(e) => tracing::warn!(target: "xone::snapshot", error = %e, "scheduled snapshot failed"),
            }
            std::thread::sleep(TICK);
        })
        .map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The manifest limit follows the schedule, so every kept file still imports, and
    /// stays within [1 day, 7 days].
    #[test]
    fn the_manifest_age_follows_the_schedule_and_is_bounded() {
        let on = |chain_id, interval, keep| {
            Schedule {
                interval,
                dir: PathBuf::new(),
                keep,
                chain_id,
            }
            .max_age()
        };
        let at = |interval, keep| on(51, interval, keep);
        assert_eq!(at(900, 2), MIN_AGE); // a small schedule keeps the old 1 day
        assert_eq!(at(0, 2), MIN_AGE);
        assert_eq!(at(1_000_000, 100), MAX_AGE); // a huge one stops at the importer's cap
                                                 // XDC, 2 s blocks: 43,200 blocks x 3 files x 2 s = 3 days
        assert_eq!(at(43_200, 2), 3 * 86_400);
        // another chain, 12 s slots: 7,200 blocks x 3 files x 12 s = 3 days
        assert_eq!(on(1, 7_200, 2), 3 * 86_400);
        // the oldest kept file is `keep x interval` blocks older than the newest
        assert!(at(43_200, 2) >= 2 * 43_200 * 2);
    }

    thread_local! {
        /// Makes the directory fsync in `publish` fail on this thread (crash-point hook).
        pub(super) static FAIL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    /// A failed directory sync after both renames keeps the published snapshot
    /// and manifest (before, `tick` deleted both).
    #[test]
    fn a_failed_dir_sync_after_publication_keeps_the_snapshot() {
        let d = std::env::temp_dir().join(format!("xone-snappub-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let path = d.join("xone-51-900.snap");
        let part = path.with_extension("snap.part");
        let manifest = manifest_path(&path);
        let mpart = manifest.with_extension("json.part");
        fs::write(&part, b"snap").unwrap();
        FAIL_SYNC.with(|f| f.set(true));
        let r = publish(&d, &part, &mpart, &path, &manifest, "{}\n");
        FAIL_SYNC.with(|f| f.set(false));
        assert_eq!(r, Ok(()));
        assert_eq!(fs::read(&path).unwrap(), b"snap");
        assert_eq!(fs::read(&manifest).unwrap(), b"{}\n");
        assert!(!part.exists() && !mpart.exists());
        let _ = fs::remove_dir_all(&d);
    }

    fn sched(dir: &Path, keep: usize) -> Schedule {
        Schedule {
            interval: 100,
            dir: dir.to_path_buf(),
            keep,
            chain_id: 51,
        }
    }

    #[test]
    fn due_after_the_interval_only() {
        let s = sched(Path::new("/x"), 2);
        assert!(s.due(None, 5));
        assert!(!s.due(None, 0));
        assert!(!s.due(Some(900), 999));
        assert!(s.due(Some(900), 1000));
    }

    /// An interrupted export's part files and orphan manifest go at start; other files stay.
    #[test]
    fn start_removes_only_this_schedules_part_files() {
        let d = std::env::temp_dir().join(format!("xone-snapparts-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        // and a manifest whose snapshot is missing (a crash between the two renames)
        let mine = [
            "xone-51-2700.snap.json",
            "xone-51-900.snap.json.part",
            "xone-51-900.snap.part",
        ];
        let other = [
            "xone-50-100.snap.part",
            "xone-50-100.snap.json",
            "xone-51-x.snap.part",
            "xone-51-1800.snap",
            "xone-51-1800.snap.json",
            "notes.txt",
        ];
        for f in mine.iter().chain(&other) {
            fs::write(d.join(f), b"p").unwrap();
        }
        let mut gone = sched(&d, 2).remove_parts();
        gone.sort();
        assert_eq!(gone, mine.map(|f| d.join(f)));
        for f in other {
            assert!(d.join(f).exists(), "{f}");
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn retention_deletes_only_the_oldest_of_this_chain() {
        let d = std::env::temp_dir().join(format!("xone-snapsched-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        for n in [900u64, 1800, 2700] {
            fs::write(d.join(format!("xone-51-{n}.snap")), b"s").unwrap();
            fs::write(d.join(format!("xone-51-{n}.snap.json")), b"{}").unwrap();
        }
        // other files stay: another chain, a part file, an unrelated file
        for other in ["xone-50-100.snap", "xone-51-3600.snap.part", "notes.txt"] {
            fs::write(d.join(other), b"o").unwrap();
        }
        let s = sched(&d, 2);
        assert_eq!(
            s.existing().iter().map(|(n, _)| *n).collect::<Vec<_>>(),
            [900, 1800, 2700]
        );
        let gone = s.retain();
        assert_eq!(gone, [d.join("xone-51-900.snap")]);
        assert!(!d.join("xone-51-900.snap.json").exists());
        for keep in [
            "xone-51-1800.snap",
            "xone-51-2700.snap",
            "xone-51-2700.snap.json",
            "xone-50-100.snap",
            "xone-51-3600.snap.part",
            "notes.txt",
        ] {
            assert!(d.join(keep).exists(), "{keep}");
        }
        assert!(s.retain().is_empty());
        let _ = fs::remove_dir_all(&d);
    }
}
