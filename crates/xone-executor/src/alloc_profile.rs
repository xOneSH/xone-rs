//! Allocation samples for a `dhat-heap` build.
//!
//! The `xone` binary installs `dhat::Alloc` and calls [`arm`] only after a
//! `dhat::Profiler` is running. [`dhat::HeapStats::get`] panics otherwise, so
//! every sample checks [`arm`] first. A build without the feature does not
//! compile this module. The serial transaction loop and `execute_unsealed`
//! call sites are the only places that record.

use std::cell::RefCell;
use std::sync::atomic::{AtomicBool, Ordering};

static ARMED: AtomicBool = AtomicBool::new(false);

thread_local! {
    static CASE: RefCell<String> = const { RefCell::new(String::new()) };
    static BLOCKS: RefCell<Vec<BlockRow>> = const { RefCell::new(Vec::new()) };
    static OPEN_TXS: RefCell<Vec<TxRow>> = const { RefCell::new(Vec::new()) };
}

/// One profiled block: the `execute_unsealed` call, including its transactions.
#[derive(Clone)]
pub struct BlockRow {
    pub case_name: String,
    pub number: u64,
    pub ntx: usize,
    pub allocs: u64,
    pub bytes: u64,
    pub live_after: usize,
    pub peak_after: usize,
    pub txs: Vec<TxRow>,
}

/// One iteration of the serial transaction loop.
#[derive(Clone, Copy)]
pub struct TxRow {
    pub index: usize,
    pub allocs: u64,
    pub bytes: u64,
}

struct Snap {
    total_blocks: u64,
    total_bytes: u64,
}

fn snap() -> Option<Snap> {
    if !ARMED.load(Ordering::Relaxed) {
        return None;
    }
    let s = dhat::HeapStats::get();
    Some(Snap {
        total_blocks: s.total_blocks,
        total_bytes: s.total_bytes,
    })
}

/// Start recording. The caller has already built a heap [`dhat::Profiler`].
pub fn arm() {
    ARMED.store(true, Ordering::Relaxed);
    BLOCKS.with(|v| v.borrow_mut().clear());
    OPEN_TXS.with(|v| {
        let mut v = v.borrow_mut();
        v.clear();
        v.reserve(64);
    });
    CASE.with(|c| c.borrow_mut().clear());
}

/// The blocktest case name stamped on the next blocks.
pub fn set_case(name: &str) {
    CASE.with(|c| {
        let mut c = c.borrow_mut();
        c.clear();
        c.push_str(name);
    });
}

/// Counts for the whole profiled pass. `None` when [`arm`] was not called.
/// Peak is dhat's process high-water of live bytes since the profiler started.
pub fn heap_now() -> Option<(u64, u64, usize, usize)> {
    if !ARMED.load(Ordering::Relaxed) {
        return None;
    }
    let s = dhat::HeapStats::get();
    Some((s.total_blocks, s.total_bytes, s.max_bytes, s.curr_bytes))
}

/// Records one serial-loop iteration. Drop writes the delta.
pub struct TxGuard {
    index: usize,
    start: Option<Snap>,
}

impl TxGuard {
    pub fn new(index: usize) -> Self {
        Self {
            index,
            start: snap(),
        }
    }
}

impl Drop for TxGuard {
    fn drop(&mut self) {
        let Some(start) = self.start.take() else {
            return;
        };
        let Some(end) = snap() else {
            return;
        };
        let row = TxRow {
            index: self.index,
            allocs: end.total_blocks.saturating_sub(start.total_blocks),
            bytes: end.total_bytes.saturating_sub(start.total_bytes),
        };
        OPEN_TXS.with(|v| v.borrow_mut().push(row));
    }
}

/// Records one `execute_unsealed`. [`BlockGuard::finish`] writes the delta;
/// [`Drop`] writes it if `finish` was not called.
pub struct BlockGuard {
    number: u64,
    ntx: usize,
    start: Option<Snap>,
    tx_at: usize,
}

impl BlockGuard {
    pub fn new(number: u64, ntx: usize) -> Self {
        if ARMED.load(Ordering::Relaxed) {
            OPEN_TXS.with(|v| {
                let mut v = v.borrow_mut();
                let len = v.len();
                let need = len.saturating_add(ntx).saturating_add(4);
                if v.capacity() < need {
                    v.reserve(need - len);
                }
            });
        }
        let tx_at = OPEN_TXS.with(|v| v.borrow().len());
        Self {
            number,
            ntx,
            start: snap(),
            tx_at,
        }
    }

    pub fn finish(mut self) {
        self.record();
    }

    fn record(&mut self) {
        let Some(start) = self.start.take() else {
            return;
        };
        let Some(end) = snap() else {
            return;
        };
        let (live_after, peak_after) = if ARMED.load(Ordering::Relaxed) {
            let s = dhat::HeapStats::get();
            (s.curr_bytes, s.max_bytes)
        } else {
            (0, 0)
        };
        let txs = OPEN_TXS.with(|v| {
            let mut v = v.borrow_mut();
            let at = self.tx_at.min(v.len());
            v.split_off(at)
        });
        let case_name = CASE.with(|c| c.borrow().clone());
        BLOCKS.with(|v| {
            v.borrow_mut().push(BlockRow {
                case_name,
                number: self.number,
                ntx: self.ntx,
                allocs: end.total_blocks.saturating_sub(start.total_blocks),
                bytes: end.total_bytes.saturating_sub(start.total_bytes),
                live_after,
                peak_after,
                txs,
            });
        });
    }
}

impl Drop for BlockGuard {
    fn drop(&mut self) {
        self.record();
    }
}

/// Tab-separated rows of the profiled pass. `blocks 0` when nothing ran armed.
pub fn report() -> String {
    BLOCKS.with(|v| {
        let rows = v.borrow();
        let mut out = format!(
            "dhat-alloc backend {}\n\
             block rows are execute_unsealed only; overhead is that call minus the serial transaction iterations\n",
            crate::exec_backend()
        );
        out.push_str(
            "case\tblock\ttxs\tallocs\tbytes\tlive_bytes\tpeak_bytes\toverhead_allocs\toverhead_bytes\n",
        );
        if rows.is_empty() {
            out.push_str("blocks 0\n");
            return out;
        }
        for b in rows.iter() {
            let mut tx_allocs = 0u64;
            let mut tx_bytes = 0u64;
            for t in &b.txs {
                tx_allocs = tx_allocs.saturating_add(t.allocs);
                tx_bytes = tx_bytes.saturating_add(t.bytes);
            }
            let name = b.case_name.replace(['\t', '\n'], " ");
            out.push_str(&format!(
                "{name}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
                b.number,
                b.ntx,
                b.allocs,
                b.bytes,
                b.live_after,
                b.peak_after,
                b.allocs.saturating_sub(tx_allocs),
                b.bytes.saturating_sub(tx_bytes),
            ));
            for t in &b.txs {
                out.push_str(&format!(
                    "\ttx {}\t\t{}\t{}\n",
                    t.index, t.allocs, t.bytes
                ));
            }
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unarmed_guard_records_nothing() {
        let g = BlockGuard::new(1, 0);
        g.finish();
        let t = TxGuard::new(0);
        drop(t);
        let text = report();
        assert!(text.contains("blocks 0"), "{text}");
    }
}
