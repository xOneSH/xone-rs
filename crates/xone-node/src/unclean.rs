//! Unclean-shutdown record (#2695), as geth's `rawdb.PushUncleanShutdownMarker` /
//! `PopUncleanShutdownMarker` and its "Unclean shutdown detected" warning: each start pushes its
//! boot time to `<datadir>/unclean-shutdowns.json` (the last 10 kept) and a clean stop pops it.
//! Entries left from earlier runs are crashes, OOM kills or `kill -9`; they are logged at start
//! and exported as `xone_unclean_shutdowns_total`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use crate::lifecycle::{Service, ServiceError};

/// Entries kept in the file.
pub const KEEP: usize = 10;
/// The file under the datadir.
pub const FILE: &str = "unclean-shutdowns.json";

/// Unclean shutdowns found at this start (the earlier entries still in the file).
static DETECTED: AtomicU64 = AtomicU64::new(0);

/// `xone_unclean_shutdowns_total`.
pub fn detected() -> u64 {
    DETECTED.load(Relaxed)
}

fn read(path: &Path) -> Vec<u64> {
    std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<u64>>(&b).ok())
        .unwrap_or_default()
}

fn write(path: &Path, v: &[u64]) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(v).map_err(std::io::Error::other)?)?;
    std::fs::rename(tmp, path)
}

/// Push `now`: returns the earlier boot times (each an unclean shutdown).
pub fn push(path: &Path, now: u64) -> std::io::Result<Vec<u64>> {
    let earlier = read(path);
    let mut v = earlier.clone();
    v.push(now);
    let skip = v.len().saturating_sub(KEEP);
    write(path, &v[skip..])?;
    Ok(earlier)
}

/// Pop this run's entry on a clean stop.
pub fn pop(path: &Path, booted: u64) -> std::io::Result<()> {
    let mut v = read(path);
    if let Some(i) = v.iter().rposition(|&t| t == booted) {
        v.remove(i);
    }
    write(path, &v)
}

/// Added first, so it starts first and stops last: its entry is popped only after every other
/// service has stopped.
pub struct UncleanShutdownService {
    path: PathBuf,
    booted: Option<u64>,
}

impl UncleanShutdownService {
    pub fn new(datadir: &Path) -> Self {
        Self {
            path: datadir.join(FILE),
            booted: None,
        }
    }
}

impl Service for UncleanShutdownService {
    fn name(&self) -> &str {
        "unclean-shutdown"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let now = crate::services::core::now();
        match push(&self.path, now) {
            Ok(earlier) => {
                for t in &earlier {
                    eprintln!(
                        "warn: unclean shutdown detected booted={t} age={}s (the run that started then did not stop cleanly: crash, OOM kill or kill -9)",
                        now.saturating_sub(*t)
                    );
                }
                DETECTED.store(earlier.len() as u64, Relaxed);
                self.booted = Some(now);
            }
            // a read-only or full datadir must not stop the node; the record is advisory
            Err(e) => eprintln!("warn: unclean-shutdown record {}: {e}", self.path.display()),
        }
        Ok(())
    }

    fn stop(&mut self) {
        if let Some(b) = self.booted.take() {
            if let Err(e) = pop(&self.path, b) {
                eprintln!("warn: unclean-shutdown record {}: {e}", self.path.display());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-unclean-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_dropped_run_counts_once_and_a_clean_stop_counts_nothing() {
        let d = tmp("a_dropped");
        let p = d.as_path().join(FILE);
        // run 1 starts and is killed (never popped)
        assert!(push(&p, 100).unwrap().is_empty());
        // run 2 sees it, then stops cleanly
        assert_eq!(push(&p, 200).unwrap(), vec![100]);
        pop(&p, 200).unwrap();
        // run 3 still sees only the one crash
        assert_eq!(push(&p, 300).unwrap(), vec![100]);
        pop(&p, 300).unwrap();
        assert_eq!(read(&p), vec![100]);
    }

    #[test]
    fn the_service_pushes_on_start_and_pops_on_stop() {
        let d = tmp("service");
        let mut s = UncleanShutdownService::new(d.as_path());
        s.start().unwrap();
        assert_eq!(read(&d.as_path().join(FILE)).len(), 1);
        s.stop();
        assert!(read(&d.as_path().join(FILE)).is_empty());
        // a crash: start without stop, then a new service counts it
        let mut a = UncleanShutdownService::new(d.as_path());
        a.start().unwrap();
        drop(a);
        let mut b = UncleanShutdownService::new(d.as_path());
        b.start().unwrap();
        assert_eq!(detected(), 1);
        b.stop();
    }

    #[test]
    fn only_the_last_ten_are_kept() {
        let d = tmp("ten");
        let p = d.as_path().join(FILE);
        for t in 0..15 {
            push(&p, t).unwrap();
        }
        assert_eq!(read(&p), (5..15).collect::<Vec<_>>());
    }
}
