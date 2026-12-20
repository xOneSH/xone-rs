//! `--snap.fallback-full-after <n>`: a snap sync that keeps finding no usable snap/1 pivot
//! switches to full sync by itself, on an opt-in count.
//!
//! On a network whose public peers serve eth only (XDC mainnet: a node can see dozens of eth/100
//! peers and no snap/1 server), a snap sync waits for a snap/1 peer without end, or ends its pivot
//! wait with exit 9 ([`super::snapsync::NO_PEER_EXIT_CODE`]) and a service manager restarts it into
//! the same wait. With the flag at `n > 0`, each wait that ends without a usable snap/1 pivot (a
//! peer wait with no snap/1 server, or a pivot wait that gave up) is counted in a small file in the
//! datadir, across restarts; at `n` the start goes on in full sync instead.
//!
//! The switch happens only while no state was downloaded: once a pivot was taken on this datadir,
//! the file says so, and the count no longer switches (the download resumes from its rows; full sync
//! needs a new datadir then). A finished snap sync removes the file.

use std::path::{Path, PathBuf};

/// The file in the datadir (beside `xone/`, which [`super::snapsync::is_fresh`] reads).
pub const FILE: &str = "snap-fallback.state";

/// What the file records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mark {
    /// This many waits in a row ended without a usable snap/1 pivot (0: no file).
    Waits(u32),
    /// A pivot was taken on this datadir: state rows may be in it, so it never switches.
    Started,
}

/// What a wait that ended without a usable pivot leads to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Next {
    /// The flag is off, or a pivot was taken already: behave as without the flag.
    Off,
    /// Counted; keep waiting (or exit 9). `(count, after)`.
    Wait(u32, u32),
    /// The count reached the flag: go on in full sync. `(count, after)`.
    FallBack(u32, u32),
}

/// The decision after one more wait without a usable snap/1 pivot, and the mark to record.
/// `after` is the flag (0 is off).
pub fn after_failed_wait(mark: Mark, after: u32) -> (Mark, Next) {
    match mark {
        _ if after == 0 => (mark, Next::Off),
        Mark::Started => (Mark::Started, Next::Off),
        Mark::Waits(n) => {
            let n = n.saturating_add(1);
            let next = if n >= after {
                Next::FallBack(n, after)
            } else {
                Next::Wait(n, after)
            };
            (Mark::Waits(n), next)
        }
    }
}

/// Whether a start goes to full sync at once: the count reached the flag on an earlier run (a
/// restart after the switch, before full sync wrote a block).
pub fn due(mark: Mark, after: u32) -> bool {
    matches!(mark, Mark::Waits(n) if after > 0 && n >= after)
}

fn path(datadir: &Path) -> PathBuf {
    datadir.join(FILE)
}

/// Reads the mark; a missing or unreadable file is `Waits(0)`.
pub fn read(datadir: &Path) -> Mark {
    parse(&std::fs::read_to_string(path(datadir)).unwrap_or_default())
}

fn parse(s: &str) -> Mark {
    let s = s.trim();
    if s == "started" {
        return Mark::Started;
    }
    Mark::Waits(
        s.strip_prefix("waits ")
            .and_then(|n| n.trim().parse().ok())
            .unwrap_or(0),
    )
}

fn render(m: Mark) -> String {
    match m {
        Mark::Started => "started\n".to_owned(),
        Mark::Waits(n) => format!("waits {n}\n"),
    }
}

/// Writes the mark.
pub fn write(datadir: &Path, m: Mark) -> Result<(), String> {
    std::fs::create_dir_all(datadir).map_err(|e| e.to_string())?;
    std::fs::write(path(datadir), render(m))
        .map_err(|e| format!("{}: {e}", path(datadir).display()))
}

/// Counts one more wait without a usable snap/1 pivot on `datadir` and returns the decision.
/// With the flag off nothing is written.
pub fn record(datadir: &Path, after: u32) -> Result<Next, String> {
    let (m, next) = after_failed_wait(read(datadir), after);
    if next != Next::Off {
        write(datadir, m)?;
    }
    Ok(next)
}

/// Marks that a pivot was taken (rows may follow), whatever the flag: a flag turned on later must
/// not switch a datadir that holds snap rows.
pub fn started(datadir: &Path) {
    if read(datadir) == Mark::Started {
        return;
    }
    if let Err(e) = write(datadir, Mark::Started) {
        eprintln!("snap: {e} (--snap.fallback-full-after marker)");
    }
}

/// Removes the file after a finished snap sync.
pub fn clear(datadir: &Path) {
    let p = path(datadir);
    if p.exists() {
        if let Err(e) = std::fs::remove_file(&p) {
            eprintln!("snap: {}: {e}", p.display());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_by_default_and_counts_to_the_flag() {
        // the flag off: nothing counts, whatever the file says
        for m in [Mark::Waits(0), Mark::Waits(7), Mark::Started] {
            assert_eq!(after_failed_wait(m, 0), (m, Next::Off));
            assert!(!due(m, 0));
        }
        // three waits, then full sync
        let mut m = Mark::Waits(0);
        let mut seen = vec![];
        for _ in 0..4 {
            let (n, next) = after_failed_wait(m, 3);
            m = n;
            seen.push(next);
        }
        assert_eq!(
            seen,
            [
                Next::Wait(1, 3),
                Next::Wait(2, 3),
                Next::FallBack(3, 3),
                Next::FallBack(4, 3)
            ]
        );
        assert!(due(Mark::Waits(3), 3) && due(Mark::Waits(9), 3));
        assert!(!due(Mark::Waits(2), 3));
        // one wait is enough with 1
        assert_eq!(after_failed_wait(Mark::Waits(0), 1).1, Next::FallBack(1, 1));
        // the count saturates instead of wrapping
        assert_eq!(
            after_failed_wait(Mark::Waits(u32::MAX), 2),
            (Mark::Waits(u32::MAX), Next::FallBack(u32::MAX, 2))
        );
    }

    #[test]
    fn a_datadir_with_a_pivot_never_switches() {
        assert_eq!(
            after_failed_wait(Mark::Started, 1),
            (Mark::Started, Next::Off)
        );
        assert!(!due(Mark::Started, 1));
    }

    #[test]
    fn the_file_round_trips_and_garbage_reads_as_zero() {
        for m in [Mark::Waits(0), Mark::Waits(5), Mark::Started] {
            assert_eq!(parse(&render(m)), m);
        }
        for s in ["", "waits", "waits x", "nonsense", "waits -1"] {
            assert_eq!(parse(s), Mark::Waits(0), "{s:?}");
        }
    }

    #[test]
    fn record_started_and_clear_on_disk() {
        let dir = std::env::temp_dir().join(format!(
            "xone-snapfallback-{}-{}",
            std::process::id(),
            line!()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        // off: no file
        assert_eq!(record(&dir, 0).unwrap(), Next::Off);
        assert!(!dir.join(FILE).exists());
        assert_eq!(record(&dir, 2).unwrap(), Next::Wait(1, 2));
        assert_eq!(read(&dir), Mark::Waits(1));
        // the count survives a restart (a new read of the file)
        assert_eq!(record(&dir, 2).unwrap(), Next::FallBack(2, 2));
        assert!(due(read(&dir), 2));
        clear(&dir);
        assert_eq!(read(&dir), Mark::Waits(0));
        started(&dir);
        assert_eq!(record(&dir, 1).unwrap(), Next::Off);
        assert_eq!(read(&dir), Mark::Started);
        clear(&dir);
        assert!(!dir.join(FILE).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
