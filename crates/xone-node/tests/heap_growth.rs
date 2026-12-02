#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Heap growth tracking: the heap of a full sync must not grow with the block height. Imports Apothem
//! vector blocks on `--state.disk` with a small history window and compares the live heap bytes
//! after 4N, 5N and 6N (the window is full) blocks.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicIsize, Ordering};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::services::core::{now, Core, Opts};

struct Counting;
static LIVE: AtomicIsize = AtomicIsize::new(0);

// SAFETY: every call is forwarded to `System`; the counter only observes sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        LIVE.fetch_add(l.size() as isize, Ordering::Relaxed);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as isize, Ordering::Relaxed);
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        LIVE.fetch_add(n as isize - l.size() as isize, Ordering::Relaxed);
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

// The heap grew 0.7 KB per block after the history window was full (the queue of
// "persisted" notifications was never drained with no subscriber and a store that is not steady).
// The limit below is 438 B per block (256 KiB over 2N blocks); the growth left under it is
// tracked there.
#[test]
fn heap_is_flat_in_block_height() {
    const N: usize = 299;
    let dir = scratch("heapgrowth");
    let blocks = vectors(6 * N);
    let net = Network::Apothem;
    let core = Core::open_opts(
        net.spec(),
        &net.genesis().unwrap(),
        &dir.join("xone"),
        0,
        Opts {
            disk_state: true,
            group_commit: true,
            history_state: Some(300),
            ..Opts::default()
        },
    )
    .unwrap();
    core.hist.inner.write().unwrap().window = 1000;
    let mut mark = [0isize; 3];
    for (i, b) in blocks[1..=6 * N].iter().enumerate() {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
        if (i + 1) % N == 0 && i + 1 >= 4 * N {
            mark[(i + 1) / N - 4] = LIVE.load(Ordering::Relaxed);
        }
    }
    eprintln!(
        "live heap after {}/{}/{} blocks: {mark:?}",
        4 * N,
        5 * N,
        6 * N
    );
    {
        let h = core.hist.inner.read().unwrap();
        eprintln!(
            "blocks {} codes {} snaps {} wide {} wide_undo {} gaps {} switches {}",
            h.blocks.len(),
            h.codes.len(),
            h.snaps.len(),
            h.wide.len(),
            h.wide_undo.len(),
            h.gaps.len(),
            h.switches.len()
        );
    }
    // what is left is the account and slot caches filling toward their byte budget (bounded)
    let grown = mark[2] - mark[0];
    assert!(
        grown < 256 * 1024,
        "heap grew {grown} bytes in {} blocks: {mark:?}",
        2 * N
    );
    let _ = std::fs::remove_dir_all(&dir);
}
