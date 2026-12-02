//! The refusals of an isolated stage run (first part). A diagnostic runner that executes one
//! production stage over `from..=to` in a disposable datadir must decide, before it opens anything
//! for writing, whether the run is allowed. This module is that decision as a pure function; the
//! runner, the manifest and the replay command are not here.
//!
//! Refused: the datadir is the original (the run must work on a copy), a node holds it, it carries
//! a signer safety record, the range is empty, the previous stage has not reached `to`, or the
//! stage's own checkpoint is not `from - 1` (the range would skip or repeat blocks). Every refusal
//! happens before any mutation.

use crate::store::Stage;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StageRun {
    pub stage: Stage,
    pub from: u64,
    pub to: u64,
}

/// What the caller learned about the datadir without writing to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Facts {
    /// The datadir is the same path as the one the copy came from (or no copy was declared).
    pub is_original: bool,
    /// Another process holds the datadir lock.
    pub lock_held: bool,
    /// `xone/safety/` holds a file (the base record or an `identities/<addr>` record): a signer datadir.
    pub signer_record: bool,
    /// Checkpoint of every stage, `None` when the stage never ran.
    pub checkpoints: [Option<u64>; 5],
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    #[error("the datadir is the original; copy it first")]
    Original,
    #[error("a running node holds the datadir")]
    Live,
    #[error("the datadir carries a signer safety record")]
    Signer,
    #[error("empty range {from}..={to}")]
    EmptyRange { from: u64, to: u64 },
    #[error("{need:?} checkpoint is {have:?}, below the end of the range {to}")]
    PrerequisiteBehind {
        need: Stage,
        have: Option<u64>,
        to: u64,
    },
    #[error("{stage:?} checkpoint is {have:?}; the range must start at {want}")]
    CheckpointMismatch {
        stage: Stage,
        have: Option<u64>,
        want: u64,
    },
}

fn slot(s: Stage) -> usize {
    Stage::ALL.iter().position(|x| *x == s).unwrap_or(0)
}

pub fn check(run: StageRun, f: &Facts) -> Result<(), Refusal> {
    if f.is_original {
        return Err(Refusal::Original);
    }
    if f.lock_held {
        return Err(Refusal::Live);
    }
    if f.signer_record {
        return Err(Refusal::Signer);
    }
    if run.from > run.to {
        return Err(Refusal::EmptyRange {
            from: run.from,
            to: run.to,
        });
    }
    let i = slot(run.stage);
    if i > 0 {
        let need = Stage::ALL[i - 1];
        let have = f.checkpoints[i - 1];
        if have.is_none_or(|h| h < run.to) {
            return Err(Refusal::PrerequisiteBehind {
                need,
                have,
                to: run.to,
            });
        }
    }
    // A stage starts at its checkpoint plus one; a never-run stage starts at block 0.
    let want = run.from.checked_sub(1);
    let have = f.checkpoints[i];
    let ok = match (have, want) {
        (None, None) => true,
        (Some(h), Some(w)) => h == w,
        _ => false,
    };
    if !ok {
        return Err(Refusal::CheckpointMismatch {
            stage: run.stage,
            have,
            want: run.from,
        });
    }
    Ok(())
}

/// Lock file and signer-safety facts of `dir` (the datadir root). `checkpoints` come from the store.
pub fn inspect(dir: &std::path::Path, is_original: bool, checkpoints: [Option<u64>; 5]) -> Facts {
    // The node keeps it at `<datadir>/xone/safety` (`xone_node::services::safety_file::dir`), with
    // per-identity records of a run-time key swap under `identities/<addr>/`.
    fn holds_file(d: &std::path::Path) -> bool {
        std::fs::read_dir(d).is_ok_and(|it| {
            it.filter_map(|e| e.ok()).any(|e| match e.file_type() {
                Ok(t) if t.is_dir() => holds_file(&e.path()),
                Ok(_) => true,
                Err(_) => true,
            })
        })
    }
    let signer_record = holds_file(&dir.join("xone").join("safety"));
    let lock_held = match std::fs::OpenOptions::new()
        .create(false)
        .write(true)
        .open(dir.join("LOCK"))
    {
        Ok(f) => f.try_lock().is_err(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    };
    Facts {
        is_original,
        lock_held,
        signer_record,
        checkpoints,
    }
}

/// Recursively copy `src` to `dst`. `dst` must not exist.
pub fn copy_datadir(src: &std::path::Path, dst: &std::path::Path) -> std::io::Result<()> {
    if dst.exists() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "copy destination already exists",
        ));
    }
    fn walk(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
        std::fs::create_dir_all(to)?;
        for e in std::fs::read_dir(from)? {
            let e = e?;
            let t = to.join(e.file_name());
            let f = e.path();
            if e.file_type()?.is_dir() {
                walk(&f, &t)?;
            } else {
                std::fs::copy(&f, &t)?;
            }
        }
        Ok(())
    }
    walk(src, dst)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn facts(cp: [Option<u64>; 5]) -> Facts {
        Facts {
            is_original: false,
            lock_held: false,
            signer_record: false,
            checkpoints: cp,
        }
    }
    const RUN: StageRun = StageRun {
        stage: Stage::Senders,
        from: 101,
        to: 200,
    };

    #[test]
    fn a_compatible_run_is_allowed() {
        assert_eq!(
            check(RUN, &facts([Some(500), Some(300), Some(100), None, None])),
            Ok(())
        );
        let first = StageRun {
            stage: Stage::Headers,
            from: 0,
            to: 9,
        };
        assert_eq!(check(first, &facts([None; 5])), Ok(()));
    }

    #[test]
    fn the_datadir_refusals_come_first_and_name_the_cause() {
        let ok = facts([Some(500), Some(300), Some(100), None, None]);
        assert_eq!(
            check(
                RUN,
                &Facts {
                    is_original: true,
                    ..ok.clone()
                }
            ),
            Err(Refusal::Original)
        );
        assert_eq!(
            check(
                RUN,
                &Facts {
                    lock_held: true,
                    ..ok.clone()
                }
            ),
            Err(Refusal::Live)
        );
        assert_eq!(
            check(
                RUN,
                &Facts {
                    signer_record: true,
                    ..ok
                }
            ),
            Err(Refusal::Signer)
        );
    }

    #[test]
    fn inspect_finds_the_safety_record_where_the_node_keeps_it() {
        let d = std::env::temp_dir().join(format!("xone-isolate-safety-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let safety = d.join("xone").join("safety");
        std::fs::create_dir_all(&safety).unwrap();
        assert!(!inspect(&d, false, [None; 5]).signer_record);
        std::fs::create_dir_all(safety.join("identities").join("0xab")).unwrap();
        std::fs::write(
            safety.join("identities").join("0xab").join("safety.rec"),
            b"r",
        )
        .unwrap();
        assert!(inspect(&d, false, [None; 5]).signer_record);
        std::fs::remove_dir_all(safety.join("identities")).unwrap();
        std::fs::write(safety.join("safety.rec"), b"r").unwrap();
        let f = inspect(&d, false, [None; 5]);
        assert_eq!(check(RUN, &f), Err(Refusal::Signer));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn missing_prerequisites_and_incompatible_checkpoints_fail_before_mutation() {
        let behind = facts([Some(500), Some(150), Some(100), None, None]);
        assert_eq!(
            check(RUN, &behind),
            Err(Refusal::PrerequisiteBehind {
                need: Stage::Bodies,
                have: Some(150),
                to: 200
            })
        );
        let never = facts([Some(500), None, Some(100), None, None]);
        assert!(matches!(
            check(RUN, &never),
            Err(Refusal::PrerequisiteBehind { have: None, .. })
        ));
        let wrong = facts([Some(500), Some(300), Some(90), None, None]);
        assert_eq!(
            check(RUN, &wrong),
            Err(Refusal::CheckpointMismatch {
                stage: Stage::Senders,
                have: Some(90),
                want: 101
            })
        );
        let reversed = StageRun {
            from: 5,
            to: 4,
            ..RUN
        };
        assert_eq!(
            check(reversed, &wrong),
            Err(Refusal::EmptyRange { from: 5, to: 4 })
        );
        // a stage that never ran can only start at block 0
        let fresh = StageRun {
            stage: Stage::Headers,
            from: 7,
            to: 9,
        };
        assert!(matches!(
            check(fresh, &facts([None; 5])),
            Err(Refusal::CheckpointMismatch { .. })
        ));
    }
}
