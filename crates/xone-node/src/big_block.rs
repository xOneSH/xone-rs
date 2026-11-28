//! #2582 `xone bench big-block`: heavy payloads built from real history (reth `bin/reth-bb`).
//!
//! Each payload is the transactions of `merge` consecutive stored blocks. Its blocks run as
//! segments, each with its own header (number, time, coinbase, base fee), on top of the earlier
//! segments' state, so every transaction gives its stored receipt. The payload then takes one state
//! root over the merged diff of all its segments, the way one big block would; that root must equal
//! the stored root of the payload's last block. Payloads follow each other from the state of the
//! first block's parent. Nothing is written to the store: the node binary and its checks are as
//! they were, and the command needs no copy of the datadir.

use std::time::{Duration, Instant};

use alloy_primitives::{Address, B256, U256};
use xone_state::{StateDiff, StateRead};

use crate::services::core::{Core, Dyn};

/// Ancestors the first parent may replay to find a held state.
const REEXEC: u64 = 1 << 40;

/// Apply `d` (newer) onto `m`.
pub fn merge_into(m: &mut StateDiff, d: &StateDiff) {
    let wipe = |m: &mut StateDiff, a: Address| {
        let keys: Vec<_> = m
            .storage
            .range((a, B256::ZERO)..=(a, B256::repeat_byte(0xff)))
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            m.storage.remove(&k);
        }
        m.wiped.insert(a);
    };
    for a in &d.wiped {
        wipe(m, *a);
    }
    for (a, acc) in &d.accounts {
        if acc.is_none() {
            wipe(m, *a);
        }
        m.accounts.insert(*a, acc.clone());
    }
    for (k, v) in &d.storage {
        m.storage.insert(*k, *v);
    }
}

/// The canonical form of a merged diff: an account listed as deleted is not listed as wiped.
fn finish(mut m: StateDiff) -> StateDiff {
    let gone: Vec<Address> = m
        .accounts
        .iter()
        .filter(|(_, a)| a.is_none())
        .map(|(a, _)| *a)
        .collect();
    for a in gone {
        m.wiped.remove(&a);
    }
    m
}

/// The base state with one merged diff on top; a segment's own root is not computed.
pub(crate) struct Over<'a, B: StateRead + ?Sized> {
    pub(crate) base: &'a B,
    pub(crate) diff: &'a StateDiff,
}

impl<B: StateRead + ?Sized> StateRead for Over<'_, B> {
    fn account(&self, a: Address) -> Option<xone_state::Account> {
        match self.diff.accounts.get(&a) {
            Some(x) => x.clone(),
            None => self.base.account(a),
        }
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        if matches!(self.diff.accounts.get(&a), Some(None)) {
            return U256::ZERO;
        }
        if let Some(v) = self.diff.storage.get(&(a, k)) {
            return *v;
        }
        if self.diff.wiped.contains(&a) {
            return U256::ZERO;
        }
        self.base.storage(a, k)
    }
    fn root_with(&self, _: &StateDiff) -> Result<B256, xone_state::Missing> {
        Ok(B256::ZERO)
    }
}

/// One payload.
#[derive(Debug, Clone)]
pub struct Payload {
    pub first: u64,
    pub last: u64,
    pub txs: usize,
    pub gas: u64,
    pub exec: Duration,
    pub root: Duration,
    /// The merged root, `None` when the base state cannot compute one.
    pub state_root: Option<B256>,
    /// The stored root of the last block.
    pub expected: B256,
    /// Blocks whose gas used or receipts differ from the stored ones.
    pub receipt_mismatches: Vec<u64>,
}

impl Payload {
    pub fn root_matches(&self) -> bool {
        self.state_root == Some(self.expected)
    }
}

#[derive(Debug, Clone)]
pub struct Report {
    pub merge: u64,
    pub payloads: Vec<Payload>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.payloads
            .iter()
            .all(|p| p.root_matches() && p.receipt_mismatches.is_empty())
    }
}

impl std::fmt::Display for Report {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for p in &self.payloads {
            let s = (p.exec + p.root).as_secs_f64().max(1e-9);
            writeln!(
                f,
                "payload {}..{}: {} txs, {} gas; execute {:.2} ms, state root {:.2} ms; {:.2} Mgas/s, {:.0} tx/s; root {}{}",
                p.first,
                p.last,
                p.txs,
                p.gas,
                p.exec.as_secs_f64() * 1e3,
                p.root.as_secs_f64() * 1e3,
                p.gas as f64 / s / 1e6,
                p.txs as f64 / s,
                match p.state_root {
                    Some(r) if r == p.expected => "matches".to_string(),
                    Some(r) => format!("{r} differs from {}", p.expected),
                    None => "not computed (no trie for the base state)".into(),
                },
                if p.receipt_mismatches.is_empty() {
                    String::new()
                } else {
                    format!("; receipts differ at {:?}", p.receipt_mismatches)
                }
            )?;
        }
        let (gas, txs, t) = self.payloads.iter().fold((0u64, 0usize, 0f64), |a, p| {
            (
                a.0 + p.gas,
                a.1 + p.txs,
                a.2 + (p.exec + p.root).as_secs_f64(),
            )
        });
        write!(
            f,
            "bench big-block: {} payloads of {} blocks: {:.2} Mgas/s, {:.0} tx/s, {}",
            self.payloads.len(),
            self.merge,
            gas as f64 / t.max(1e-9) / 1e6,
            txs as f64 / t.max(1e-9),
            if self.ok() {
                "all roots and receipts match"
            } else {
                "MISMATCH"
            }
        )
    }
}

fn header_of(core: &Core, n: u64) -> Result<(xone_primitives::Header, B256), String> {
    let h = core.hist.read();
    let hash = h.hash_at(n).ok_or(format!("block {n}: not stored"))?;
    let hd = h
        .header_by_hash(hash)
        .ok_or(format!("block {n}: header not stored"))?;
    Ok((hd.into_owned(), hash))
}

/// Runs `count` payloads of `merge` blocks each from block `from` (at least 1).
pub fn run(core: &Core, from: u64, merge: u64, count: u64) -> Result<Report, String> {
    if from == 0 || merge == 0 || count == 0 {
        return Err("--from, --merge and --count must be at least 1".into());
    }
    let last = from + merge * count - 1;
    if last > core.head().0 {
        return Err(format!("block {last} is above the head {}", core.head().0));
    }
    let (first, _) = header_of(core, from)?;
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let mut out: Result<Report, String> = Ok(Report {
        merge,
        payloads: Vec::new(),
    });
    crate::services::reexec::with_parent(core, &first, REEXEC, &cancel, |base, parent, hist| {
        let mut all = StateDiff::default();
        let mut parent = parent.clone();
        for c in 0..count {
            let a = from + c * merge;
            let b = a + merge - 1;
            let mut p = Payload {
                first: a,
                last: b,
                txs: 0,
                gas: 0,
                exec: Duration::ZERO,
                root: Duration::ZERO,
                state_root: None,
                expected: B256::ZERO,
                receipt_mismatches: Vec::new(),
            };
            for n in a..=b {
                let step = (|| -> Result<(), String> {
                    let (h, hash) = header_of(core, n)?;
                    let (Some(body), Some(stored)) = (core.body(n, hash), core.receipts(n, hash))
                    else {
                        return Err(format!("block {n}: body or receipts not stored"));
                    };
                    let ov = Over {
                        base: &Dyn(base.0),
                        diff: &all,
                    };
                    // the fee recipient is the seal's signer on XDPoS, the coinbase on Ethereum
                    let author = xone_evm::fees::block_author(&core.spec, &h).unwrap_or(h.coinbase);
                    let t = Instant::now();
                    let o = xone_executor::execute_unsealed(
                        &core.spec, &ov, &h, author, &body, &parent, hist,
                    )
                    .map_err(|e| format!("block {n}: execution failed: {e}"))?;
                    p.exec += t.elapsed();
                    if o.gas_used != h.gas_used || o.receipt_encodings != stored {
                        p.receipt_mismatches.push(n);
                    }
                    p.txs += body.transactions.len();
                    p.gas += o.gas_used;
                    merge_into(&mut all, &o.diff);
                    p.expected = h.state_root;
                    parent = h;
                    Ok(())
                })();
                if let Err(e) = step {
                    out = Err(e);
                    return;
                }
            }
            let t = Instant::now();
            let merged = finish(all.clone());
            p.state_root = base.root_with(&merged).ok();
            p.root = t.elapsed();
            if let Ok(r) = out.as_mut() {
                r.payloads.push(p);
            }
        }
    })
    .map_err(|e| e.message)?;
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use xone_state::Account;

    #[test]
    fn a_merged_diff_reads_as_the_diffs_one_after_another() {
        let (x, y) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let k = |i: u8| B256::repeat_byte(i);
        let mut a = StateDiff::default();
        a.accounts.insert(x, Some(Account::default()));
        a.storage.insert((x, k(1)), U256::from(1));
        a.storage.insert((y, k(1)), U256::from(5));
        let mut b = StateDiff::default();
        b.accounts.insert(x, None);
        let mut c = StateDiff::default();
        c.accounts.insert(x, Some(Account::default()));
        c.storage.insert((x, k(2)), U256::from(2));
        c.storage.insert((y, k(1)), U256::ZERO);
        let mut m = StateDiff::default();
        for d in [&a, &b, &c] {
            merge_into(&mut m, d);
        }
        // x was deleted and recreated: its old slot is gone, its storage is wiped first
        assert_eq!(m.storage.get(&(x, k(1))), None);
        assert_eq!(m.storage.get(&(x, k(2))), Some(&U256::from(2)));
        assert!(m.wiped.contains(&x));
        assert_eq!(m.storage.get(&(y, k(1))), Some(&U256::ZERO));
        let mut gone = StateDiff::default();
        merge_into(&mut gone, &b);
        assert!(finish(gone).wiped.is_empty());
    }
}
