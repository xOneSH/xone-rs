#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! Memory measure: a counting allocator around `decode_cells`. A `Cells` reply
//! of the wrong item count is refused before anything is decoded. Undoing the fix (decode the whole
//! reply, then compare the count) gives the same `Err`, but allocates about 24 bytes per wire byte,
//! so only an allocation count sees it. The crate forbids `unsafe`, so the allocator lives here.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use xone_net::eth::Raw;
use xone_node::services::chain::decode_cells;

thread_local! { static ASKED: Cell<usize> = const { Cell::new(0) }; }

struct Counting;

// SAFETY: every call is forwarded to `System`; the counter only observes sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let _ = ASKED.try_with(|a| a.set(a.get() + l.size()));
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let _ = ASKED.try_with(|a| a.set(a.get() + n.saturating_sub(l.size())));
        unsafe { System.realloc(p, l, n) }
    }
}

#[global_allocator]
static A: Counting = Counting;

/// The bytes `f` asked for on this thread (other tests' threads do not count).
fn asked<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let start = ASKED.with(Cell::get);
    let out = f();
    (out, ASKED.with(Cell::get) - start)
}

#[test]
fn a_refused_cells_reply_allocates_almost_nothing() {
    for items in [1_000usize, 100_000, 1_000_000] {
        let mut flood = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: items,
        }
        .encode(&mut flood);
        flood.resize(flood.len() + items, 0xc0);
        let raw = Raw(flood.into());
        let (out, used) = asked(|| decode_cells(&raw, 1));
        assert_eq!(out, Err("cells reply length mismatch"));
        assert!(
            used < 4096,
            "{items} items: a refusal allocated {used} bytes"
        );
        // control: the counter does see a real decode of the same reply
        let (_, full) = asked(|| decode_cells(&raw, items));
        assert!(full > items, "the counter saw only {full} bytes");
    }
}
