//! `xone db re-execute`: run a stored block range again, in parallel chunks, each from the
//! state of its first block's parent, and compare gas used and every receipt with
//! the stored ones. Nothing is written to the store.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

use alloy_primitives::{Address, B256, U256};
use xone_state::{OverlayRead, StateDiff, StateRead};

use crate::services::core::{Core, Dyn};

/// Ancestors a chunk start may replay to find a held state (the node holds the head window only).
const REEXEC: u64 = 1 << 40;

/// A chunk's later blocks run on an overlay that has no trie to root; the state root is not
/// compared (the stored receipts and gas are).
pub(crate) struct NoRoot<V>(pub(crate) V);

impl<V: StateRead> StateRead for NoRoot<V> {
    fn account(&self, a: Address) -> Option<xone_state::Account> {
        self.0.account(a)
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        self.0.storage(a, k)
    }
    fn root_with(&self, _: &StateDiff) -> Result<B256, xone_state::Missing> {
        Ok(B256::ZERO)
    }
}

/// One block whose re-execution differs from the stored data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bad {
    pub number: u64,
    pub hash: String,
    pub why: String,
}

impl Bad {
    pub fn json(&self) -> String {
        serde_json::json!({"number": self.number, "hash": self.hash, "mismatch": self.why})
            .to_string()
    }
}

fn header_of(core: &Core, n: u64) -> Option<(xone_primitives::Header, alloy_primitives::B256)> {
    let h = core.hist.read();
    let hash = h.hash_at(n)?;
    Some((h.header_by_hash(hash)?.into_owned(), hash))
}

fn run_chunk(core: &Core, a: u64, b: u64, stop: &AtomicBool, keep_going: bool) -> Vec<Bad> {
    let mut bad = Vec::new();
    let Some((first, _)) = header_of(core, a) else {
        return vec![Bad {
            number: a,
            hash: String::new(),
            why: "header not stored".into(),
        }];
    };
    let cancel = AtomicBool::new(false);
    let r = crate::services::reexec::with_parent(
        core,
        &first,
        REEXEC,
        &cancel,
        |base, parent, hist| {
            let mut diffs = Vec::new();
            let mut parent = parent.clone();
            for n in a..=b {
                if stop.load(Relaxed) {
                    break;
                }
                let Some((h, hash)) = header_of(core, n) else {
                    bad.push(Bad {
                        number: n,
                        hash: String::new(),
                        why: "header not stored".into(),
                    });
                    break;
                };
                let mut fail = |why: String| {
                    bad.push(Bad {
                        number: n,
                        hash: format!("{hash:#x}"),
                        why,
                    });
                };
                let (Some(body), Some(stored)) = (core.body(n, hash), core.receipts(n, hash))
                else {
                    fail("body or receipts not stored".into());
                    break;
                };
                // ponytail: the overlay clones the chunk's earlier diffs per block; merge them if chunks grow large
                let ov = NoRoot(OverlayRead {
                    base: Dyn(base.0),
                    diffs: diffs.clone(),
                });
                // the fee recipient is the seal's signer on XDPoS (V1 headers carry a zero coinbase)
                let author = xone_evm::fees::block_author(&core.spec, &h).unwrap_or(h.coinbase);
                let out = match xone_executor::execute_unsealed(
                    &core.spec, &ov, &h, author, &body, &parent, hist,
                ) {
                    Ok(o) => o,
                    Err(e) => {
                        fail(format!("execution failed: {e}"));
                        break;
                    }
                };
                let why = if out.gas_used != h.gas_used {
                    Some(format!("gas used {} stored {}", out.gas_used, h.gas_used))
                } else if out.receipt_encodings.len() != stored.len() {
                    Some(format!(
                        "{} receipts, {} stored",
                        out.receipt_encodings.len(),
                        stored.len()
                    ))
                } else {
                    (0..stored.len())
                        .find(|&i| out.receipt_encodings[i] != stored[i])
                        .map(|i| format!("receipt {i} differs from the stored one"))
                };
                if let Some(w) = why {
                    fail(w);
                    if !keep_going {
                        break;
                    }
                }
                diffs.push(out.diff);
                parent = h;
            }
        },
    );
    if let Err(e) = r {
        bad.push(Bad {
            number: a,
            hash: String::new(),
            why: e.message,
        });
    }
    if !bad.is_empty() && !keep_going {
        stop.store(true, Relaxed);
    }
    bad
}

/// Re-executes `from..=to` with `tasks` workers taking `chunk` blocks each from a shared counter.
/// Returns the bad blocks by number. `from` must be at least 1 (the genesis block has no parent).
pub fn run(
    core: &Core,
    from: u64,
    to: u64,
    tasks: usize,
    chunk: u64,
    keep_going: bool,
) -> Vec<Bad> {
    let chunk = chunk.max(1);
    let next = AtomicU64::new(from);
    let stop = AtomicBool::new(false);
    let all = Mutex::new(Vec::new());
    std::thread::scope(|s| {
        for _ in 0..tasks.max(1) {
            s.spawn(|| loop {
                let a = next.fetch_add(chunk, Relaxed);
                if a > to || stop.load(Relaxed) {
                    break;
                }
                let b = a.saturating_add(chunk - 1).min(to);
                let bad = run_chunk(core, a, b, &stop, keep_going);
                all.lock().unwrap().extend(bad);
            });
        }
    });
    let mut v = all.into_inner().unwrap();
    v.sort_by_key(|b| b.number);
    v
}
