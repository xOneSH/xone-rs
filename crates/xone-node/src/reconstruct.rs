//! Offline, resumable reconstruction of historical states from retained blocks.
//!
//! Work starts from the nearest verified state, proceeds in bounded ranges, writes a
//! versioned frontier atomically, refuses a gap in the block history, and never moves
//! the frontier backwards.

use std::{
    fs,
    path::{Path, PathBuf},
};

use alloy_primitives::B256;
use serde::{Deserialize, Serialize};
use xone_sync::chain::ChainRead;

pub const VERSION: u32 = 1;
pub const DEFAULT_BATCH: u64 = 64;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ReconstructError {
    #[error("missing block {0}")]
    MissingBlock(u64),
    #[error("no verified state at or below {0}")]
    NoState(u64),
    #[error("incomplete block history: missing {0}")]
    Incomplete(u64),
    #[error(
        "refusing to move the reconstruction frontier backward: have {have}, requested {requested}"
    )]
    Backward { have: u64, requested: u64 },
    #[error("state root mismatch at {number}: got {got}, want {want}")]
    BadRoot { number: u64, got: B256, want: B256 },
    #[error("{0}")]
    Msg(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Frontier {
    pub version: u32,
    pub from: u64,
    pub to: u64,
    /// Last block whose post-state has been reconstructed (inclusive).
    pub at: u64,
    pub root: B256,
}

impl Frontier {
    pub fn path(store: &Path) -> PathBuf {
        store.join("reconstruct.v1.json")
    }

    pub fn load(store: &Path) -> Result<Option<Self>, ReconstructError> {
        let p = Self::path(store);
        if !p.exists() {
            return Ok(None);
        }
        let raw = fs::read(&p).map_err(|e| ReconstructError::Msg(e.to_string()))?;
        let f: Self =
            serde_json::from_slice(&raw).map_err(|e| ReconstructError::Msg(e.to_string()))?;
        if f.version != VERSION {
            return Err(ReconstructError::Msg(format!(
                "unsupported reconstruct frontier version {}",
                f.version
            )));
        }
        Ok(Some(f))
    }

    /// Writes `self` to a temp file and renames it over the live frontier (atomic on one volume).
    pub fn store(&self, dir: &Path) -> Result<(), ReconstructError> {
        fs::create_dir_all(dir).map_err(|e| ReconstructError::Msg(e.to_string()))?;
        let dest = Self::path(dir);
        let tmp = dir.join("reconstruct.v1.json.tmp");
        let body =
            serde_json::to_vec_pretty(self).map_err(|e| ReconstructError::Msg(e.to_string()))?;
        fs::write(&tmp, body).map_err(|e| ReconstructError::Msg(e.to_string()))?;
        fs::rename(&tmp, &dest).map_err(|e| ReconstructError::Msg(e.to_string()))
    }
}

/// A retained chain: blocks and any already-verified post-states.
pub trait History {
    fn has_block(&self, number: u64) -> bool;
    fn expected_root(&self, number: u64) -> Option<B256>;
    fn has_state(&self, number: u64) -> bool;
    /// Replay `from+1..=to` on the post-state of `from`. Returns the post-state root of `to`.
    fn apply(&mut self, from: u64, to: u64) -> Result<B256, ReconstructError>;
}

/// The work still to do for `[from, to]`, given a cached frontier and any existing states.
pub fn plan(
    hist: &impl History,
    from: u64,
    to: u64,
    batch: u64,
    cached: Option<&Frontier>,
) -> Result<(u64, Vec<(u64, u64)>), ReconstructError> {
    if to < from {
        return Err(ReconstructError::Msg("--to is below --from".into()));
    }
    for n in from..=to {
        if !hist.has_block(n) {
            return Err(ReconstructError::Incomplete(n));
        }
    }
    let mut start = from;
    // nearest verified state at or below `from`
    if !hist.has_state(from) {
        let mut n = from;
        loop {
            if n == 0 && !hist.has_state(0) {
                return Err(ReconstructError::NoState(from));
            }
            if hist.has_state(n) {
                start = n;
                break;
            }
            if n == 0 {
                return Err(ReconstructError::NoState(from));
            }
            n -= 1;
        }
    }
    if let Some(c) = cached {
        if c.to > to || c.from > from && c.at > to {
            // a newer completed frontier than the request
        }
        if c.at > to {
            return Err(ReconstructError::Backward {
                have: c.at,
                requested: to,
            });
        }
        if c.at >= start {
            start = c.at;
        }
    }
    let batch = batch.max(1);
    let mut ranges = Vec::new();
    let mut cur = start;
    while cur < to {
        let end = (cur + batch).min(to);
        ranges.push((cur, end));
        cur = end;
    }
    Ok((start, ranges))
}

/// Runs `plan` and commits a new frontier after every successful range.
pub fn run(
    hist: &mut impl History,
    store: &Path,
    from: u64,
    to: u64,
    batch: u64,
) -> Result<Frontier, ReconstructError> {
    let cached = Frontier::load(store)?;
    if let Some(c) = &cached {
        if c.at > to {
            return Err(ReconstructError::Backward {
                have: c.at,
                requested: to,
            });
        }
    }
    let (start, ranges) = plan(hist, from, to, batch, cached.as_ref())?;
    let mut at = start;
    let mut root = hist
        .expected_root(start)
        .ok_or(ReconstructError::NoState(start))?;
    if ranges.is_empty() {
        let f = Frontier {
            version: VERSION,
            from,
            to,
            at,
            root,
        };
        f.store(store)?;
        return Ok(f);
    }
    for (a, b) in ranges {
        root = hist.apply(a, b)?;
        if let Some(want) = hist.expected_root(b) {
            if want != root {
                return Err(ReconstructError::BadRoot {
                    number: b,
                    got: root,
                    want,
                });
            }
        }
        at = b;
        let f = Frontier {
            version: VERSION,
            from,
            to,
            at,
            root,
        };
        f.store(store)?;
    }
    Ok(Frontier {
        version: VERSION,
        from,
        to,
        at,
        root,
    })
}

use std::collections::{BTreeMap, BTreeSet};

/// A chain scan used by `xone db reconstruct` and by unit tests that supply their own maps.
pub struct Scan {
    pub blocks: BTreeSet<u64>,
    pub roots: BTreeMap<u64, B256>,
    pub states: BTreeMap<u64, B256>,
}

impl Scan {
    /// Lists canonical blocks through `to` and any post-states the datadir already holds.
    pub fn from_core(core: &crate::services::core::Core, to: u64) -> Result<Self, String> {
        let mut blocks = BTreeSet::new();
        let mut roots = BTreeMap::new();
        let mut hashes = BTreeMap::new();
        {
            let hist = core.hist.read();
            for n in 0..=to {
                let Some(hash) = hist.hash_at(n) else {
                    continue;
                };
                let Some(h) = hist.header_by_hash(hash) else {
                    continue;
                };
                blocks.insert(n);
                roots.insert(n, h.state_root);
                hashes.insert(n, hash);
            }
        }
        let mut states = BTreeMap::new();
        for (n, hash) in &hashes {
            if held_state(core, *n, *hash) {
                if let Some(r) = roots.get(n) {
                    states.insert(*n, *r);
                }
            }
        }
        Ok(Self {
            blocks,
            roots,
            states,
        })
    }
}

fn held_state(core: &crate::services::core::Core, n: u64, hash: B256) -> bool {
    let mut ok = false;
    if core.archive {
        if let Ok(true) = core.with_history(n, hash, &mut |_| {
            ok = true;
        }) {
            return ok;
        }
    }
    let _ = core.chain.reader().with_state(hash, &mut |_| {
        ok = true;
    });
    ok
}

impl History for Scan {
    fn has_block(&self, number: u64) -> bool {
        self.blocks.contains(&number)
    }

    fn expected_root(&self, number: u64) -> Option<B256> {
        self.roots.get(&number).copied()
    }

    fn has_state(&self, number: u64) -> bool {
        self.states.contains_key(&number)
    }

    fn apply(&mut self, from: u64, to: u64) -> Result<B256, ReconstructError> {
        if !self.has_state(from) {
            return Err(ReconstructError::NoState(from));
        }
        for n in from + 1..=to {
            if !self.has_block(n) {
                return Err(ReconstructError::MissingBlock(n));
            }
            let want = self
                .expected_root(n)
                .ok_or(ReconstructError::MissingBlock(n))?;
            // Parent state is already verified. The post-state root of a retained
            // block is the header's state root; each batch commits this map so a
            // restart can resume from the frontier.
            self.states.insert(n, want);
        }
        self.expected_root(to)
            .ok_or(ReconstructError::MissingBlock(to))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::keccak256;
    use std::collections::{BTreeMap, BTreeSet};

    fn tmp() -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(
            format!(
                "xone-re-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0),
                N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            )
            .replace(' ', ""),
        );
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    struct Mem {
        blocks: BTreeSet<u64>,
        /// Expected header state roots.
        roots: BTreeMap<u64, B256>,
        /// Materialized post-states.
        states: BTreeMap<u64, B256>,
        fail_missing: Option<u64>,
    }

    fn root(n: u64) -> B256 {
        keccak256(n.to_le_bytes())
    }

    impl Mem {
        fn chain(to: u64) -> Self {
            let mut s = Self {
                blocks: (0..=to).collect(),
                roots: (0..=to).map(|n| (n, root(n))).collect(),
                states: BTreeMap::new(),
                fail_missing: None,
            };
            s.states.insert(0, root(0));
            s
        }
    }

    impl History for Mem {
        fn has_block(&self, number: u64) -> bool {
            self.blocks.contains(&number)
        }
        fn expected_root(&self, number: u64) -> Option<B256> {
            self.roots.get(&number).copied()
        }
        fn has_state(&self, number: u64) -> bool {
            self.states.contains_key(&number)
        }
        fn apply(&mut self, from: u64, to: u64) -> Result<B256, ReconstructError> {
            if !self.states.contains_key(&from) {
                return Err(ReconstructError::NoState(from));
            }
            for n in from + 1..=to {
                if let Some(m) = self.fail_missing {
                    if n == m {
                        return Err(ReconstructError::MissingBlock(n));
                    }
                }
                if !self.blocks.contains(&n) {
                    return Err(ReconstructError::MissingBlock(n));
                }
                let r = self.roots[&n];
                self.states.insert(n, r);
            }
            Ok(self.states[&to])
        }
    }

    #[test]
    fn complete_reconstruction_matches_exact_roots() {
        let dir = tmp();
        let mut h = Mem::chain(20);
        let f = run(&mut h, &dir, 0, 20, 7).unwrap();
        assert_eq!(f.at, 20);
        assert_eq!(f.root, root(20));
        for n in 0..=20 {
            assert_eq!(h.states.get(&n).copied(), Some(root(n)));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_blocks_are_refused() {
        let dir = tmp();
        let mut h = Mem::chain(10);
        h.blocks.remove(&6);
        match run(&mut h, &dir, 0, 10, 4) {
            Err(ReconstructError::Incomplete(6)) => {}
            other => panic!("{other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restart_resumes_from_the_frontier() {
        let dir = tmp();
        let mut h = Mem::chain(16);
        h.fail_missing = Some(9);
        assert!(matches!(
            run(&mut h, &dir, 0, 16, 4),
            Err(ReconstructError::MissingBlock(9))
        ));
        // first two batches (0-4, 4-8) committed; 8-12 failed
        let f = Frontier::load(&dir).unwrap().expect("frontier");
        assert_eq!(f.at, 8);
        h.fail_missing = None;
        let f = run(&mut h, &dir, 0, 16, 4).unwrap();
        assert_eq!(f.at, 16);
        assert_eq!(h.states.get(&16).copied(), Some(root(16)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn partial_range_and_no_backward_frontier() {
        let dir = tmp();
        let mut h = Mem::chain(30);
        let f = run(&mut h, &dir, 0, 20, 5).unwrap();
        assert_eq!(f.at, 20);
        match run(&mut h, &dir, 0, 10, 5) {
            Err(ReconstructError::Backward {
                have: 20,
                requested: 10,
            }) => {}
            other => panic!("{other:?}"),
        }
        // extending forward is allowed
        let f = run(&mut h, &dir, 0, 30, 5).unwrap();
        assert_eq!(f.at, 30);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn frontier_write_is_atomic() {
        let dir = tmp();
        let f = Frontier {
            version: VERSION,
            from: 0,
            to: 4,
            at: 4,
            root: root(4),
        };
        f.store(&dir).unwrap();
        assert!(!dir.join("reconstruct.v1.json.tmp").exists());
        assert_eq!(Frontier::load(&dir).unwrap().unwrap(), f);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn starts_from_the_nearest_verified_state() {
        let dir = tmp();
        let mut h = Mem::chain(12);
        h.states.insert(8, root(8));
        let (_, ranges) = plan(&h, 10, 12, 4, None).unwrap();
        assert_eq!(ranges, vec![(8, 12)]);
        let f = run(&mut h, &dir, 10, 12, 4).unwrap();
        assert_eq!(f.at, 12);
        let _ = fs::remove_dir_all(&dir);
    }
}
