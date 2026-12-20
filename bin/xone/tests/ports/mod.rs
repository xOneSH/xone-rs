//! Loopback ports for a child node's listeners.
//!
//! A port the kernel picks for `127.0.0.1:0` comes from its ephemeral range (32768-60999 on
//! Linux), and so does the port of every concurrent node started with `--port 0` and of every
//! outgoing connection. A probed-then-released ephemeral port can therefore be taken by a
//! parallel test before the child binds it; the child then stops with XONE-E007 and the test
//! waits out its deadline. These ports come from below every platform's ephemeral range
//! (Linux 32768, macOS and Windows 49152) and each is handed out once per test process.

use std::{
    net::TcpListener,
    sync::atomic::{AtomicU32, Ordering},
};

/// First and one past the last port handed out.
const LOW: u32 = 20_000;
const HIGH: u32 = 32_768;

/// A loopback TCP port that was free when probed, below the ephemeral range, never handed out
/// twice by this process.
pub fn free_port() -> u16 {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    // start each test process somewhere else in the range: test binaries of different crates
    // can run at the same time
    let start = std::process::id().wrapping_mul(7919) % (HIGH - LOW);
    for _ in 0..(HIGH - LOW) {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = LOW + (start + n) % (HIGH - LOW);
        let Ok(port) = u16::try_from(port) else {
            continue;
        };
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
    panic!("no free loopback port in {LOW}..{HIGH}");
}
