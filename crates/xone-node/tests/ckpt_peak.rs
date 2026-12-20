#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Peak heap of a state checkpoint save and load, as a multiple of the live state it holds.
//! A counting allocator records the high-water mark above the bytes already live.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

use alloy_primitives::{keccak256, B256, U256};
use xone_node::services::{ckpt_bin, store::Ckpt};
use xone_primitives::WideBalance;
use xone_state::{Account, FlatRead, FlatWrite, MemFlat};

struct Counting;
static LIVE: AtomicIsize = AtomicIsize::new(0);
static ALLOCS: AtomicIsize = AtomicIsize::new(0);
static PEAK: AtomicIsize = AtomicIsize::new(0);

fn grow(n: isize) {
    let now = LIVE.fetch_add(n, Ordering::Relaxed) + n;
    PEAK.fetch_max(now, Ordering::Relaxed);
}

// SAFETY: every call is forwarded to `System`; the counters only observe sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        grow(l.size() as isize);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        grow(n as isize - l.size() as isize);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// The heap `f` adds at its peak above what was live when it started.
fn peak_of<T>(f: impl FnOnce() -> T) -> (isize, T) {
    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let out = f();
    (PEAK.load(Ordering::Relaxed) - base, out)
}

#[test]
fn checkpoint_load_frees_the_rows_while_it_builds_the_state() {
    const ACCOUNTS: u64 = 50_000;
    let (state, flat) = peak_of(|| {
        let mut f = MemFlat::default();
        for i in 0..ACCOUNTS {
            let h = keccak256(i.to_be_bytes());
            f.set_hashed_account(
                h,
                Some(Account {
                    nonce: i,
                    balance: WideBalance::from(U256::from(i)),
                    code_hash: B256::repeat_byte(1),
                    ..Default::default()
                }),
            );
            for k in 0..2u64 {
                f.set_hashed_slot(h, keccak256(k.to_be_bytes()), U256::from(k + 1));
            }
        }
        f
    });

    let (save, file) = peak_of(|| {
        let c = Ckpt::of_flat(1, B256::ZERO, &flat);
        let mut out = Vec::new();
        ckpt_bin::write_file(&c, &mut out).unwrap();
        out
    });
    drop(flat);

    let allocations_before_load = ALLOCS.load(Ordering::Relaxed);
    let (load, back) = peak_of(|| ckpt_bin::read_file(file.as_slice()).unwrap().flat());
    let load_allocations = ALLOCS.load(Ordering::Relaxed) - allocations_before_load;
    assert_eq!(back.hashed_accounts().count() as u64, ACCOUNTS);

    eprintln!(
        "{ACCOUNTS} accounts, {load_allocations} load allocations or reallocations; live state {state} B; save peak {save} B ({:.2}x); load peak {load} B ({:.2}x)",
        save as f64 / state as f64,
        load as f64 / state as f64
    );
    assert!(
        2 * save < state,
        "save peak {save} B over half the live state {state} B"
    );
    // the load built the state next to all the rows: 1.16x before the rows were freed as they went
    assert!(
        10 * load < 11 * state,
        "load peak {load} B over 1.1x the state {state} B"
    );
}
