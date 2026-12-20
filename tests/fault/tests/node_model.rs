#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "test code: a panic is the failure signal"
)]
//! P5: the node-service crash and time model for the invariant rows the store property
//! (`prop_crash.rs`) cannot reach.
//!
//! Row 10 (fence): seeded sequences of {time passes, sign, unexplained sighting, restart with or
//! without a planned handover} on the safety unit over the in-memory safety store, with a simulated
//! clock (`Instant` plus whole seconds, credited as gossip heard at each tick). One write of the store
//! is armed to die before the write, after it, or at its sync, and the unit restarts. A signature is
//! never made before the window of the last start (the quiet window, or the first wait of a handover)
//! or of the last unexplained sighting (the full quiet window) has passed on that clock; at the end of
//! a sequence the fence opens after the window.
//!
//! Row 16 (generated key): `write_key_with` crashes after each of its steps (also the torn
//! write of the key) and the node restarts with `load_or_create_key`. A restart after a crash finds a
//! key that is the first key (when the crash left the key file) or a new key (when it did not), and a
//! second restart finds the same one. With a key on disk, a start that crashes at any step of writing
//! another key leaves the first key.
//!
//! `XONE_P5_NODE_SEQS` sets the number of sequences of row 10 (default 400).
//! Revert checks: `revert_mdbx.rs`, rows named `P5 node model`.

use std::{
    cell::RefCell,
    path::Path,
    rc::Rc,
    time::{Duration, Instant},
};

use alloy_primitives::{Address, Bytes, B256};
use xone_consensus::{
    unit::{Authorized, Backend, SafetyUnit, Sealer, UnitError},
    v2::safety::{Intent, Kind},
};
use xone_db::safety::{Ack, Fault, Loaded, MemStore, SafetyStore, StoreError};
use xone_fault::Scratch;
use xone_node::{
    p2p::{generate_key, write_key_with, KEY_CRASH},
    services::net::load_or_create_key,
};
use xone_primitives::{AlgorithmId, Signature};

const QUIET: u32 = 12;

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

#[derive(Clone)]
struct Shared(Rc<RefCell<MemStore>>);

impl SafetyStore for Shared {
    fn load(&mut self) -> Result<Option<Loaded>, StoreError> {
        self.0.borrow_mut().load()
    }
    fn persist_intent(&mut self, i: &[u8], r: &[u8]) -> Result<Ack, StoreError> {
        self.0.borrow_mut().persist_intent(i, r)
    }
}

/// A key that signs nothing real: the row is about when the unit calls it.
struct Key;
impl Backend for Key {
    fn address(&self) -> Address {
        Address::repeat_byte(0x42)
    }
    fn sign(&self, _: &Authorized<'_>) -> Result<Signature, UnitError> {
        Ok(Signature {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: Bytes::from_static(&[1; 65]),
        })
    }
}

/// The window of the last event that closed the fence, on the simulated clock.
struct Window {
    since: Duration,
    secs: u32,
}

fn start(store: &Shared, rng: &mut Rng, now: Duration) -> (SafetyUnit<Shared, Key>, Window) {
    let mut u = SafetyUnit::open_or_init(store.clone(), Key, QUIET).unwrap();
    let mut secs = QUIET;
    if rng.below(3) == 0 {
        // a planned handover (`--miner.handover`): the first wait is below the quiet window
        secs = 1 + u32::try_from(rng.below(u64::from(QUIET) - 1)).unwrap();
        u.fence_mut().set_handover(secs);
    }
    (u, Window { since: now, secs })
}

fn run_fence_sequence(seed: u64) {
    let mut rng = Rng(seed);
    let store = Shared(Rc::default());
    let base = Instant::now();
    let mut now = Duration::ZERO;
    let (mut unit, mut win) = start(&store, &mut rng, now);
    let mut round = 1u64;
    let ops = 20 + rng.below(40);
    for _ in 0..ops {
        match rng.below(5) {
            0 | 1 => {
                now += Duration::from_secs(1 + rng.below(4));
                unit.fence_mut().credit(base + now, 3, Some(base + now));
            }
            2 | 3 => {
                round += 1;
                let armed = rng.below(3) == 0;
                if armed {
                    let f = [
                        Fault::BeforeWrite,
                        Fault::AfterWrite,
                        Fault::FailSync,
                        Fault::AfterSync,
                    ][usize::try_from(rng.below(4)).unwrap()];
                    store.0.borrow_mut().arm(f);
                }
                let r = unit.sign(Intent::new(Kind::Propose, round, B256::with_last_byte(1)));
                match r {
                    Ok(_) => assert!(
                        now >= win.since + Duration::from_secs(u64::from(win.secs)),
                        "seed {seed}: signed at {now:?}, {} s after the start at {:?}: the fence is still closed",
                        now.saturating_sub(win.since).as_secs(),
                        win.since
                    ),
                    Err(UnitError::FenceClosed) => {}
                    Err(_) => {
                        // the write died: the process is gone; restart on what the disk kept
                        store.0.borrow_mut().power_cycle(rng.below(2) == 0);
                        (unit, win) = start(&store, &mut rng, now);
                    }
                }
                store.0.borrow_mut().power_cycle(true);
            }
            _ => {
                round += 1;
                if rng.below(2) == 0 {
                    store.0.borrow_mut().arm(Fault::AfterWrite);
                }
                match unit.sight(Kind::Vote, round, B256::with_last_byte(2)) {
                    Ok(true) => {
                        win = Window {
                            since: now,
                            secs: QUIET,
                        }
                    }
                    Ok(false) => {}
                    Err(_) => {
                        store.0.borrow_mut().power_cycle(rng.below(2) == 0);
                        (unit, win) = start(&store, &mut rng, now);
                    }
                }
                store.0.borrow_mut().power_cycle(true);
            }
        }
    }
    // after the window the fence opens: no start leaves the signer closed for good
    let (mut unit, win) = start(&store, &mut rng, now);
    let t0 = now;
    for _ in 0..=(QUIET + 6) {
        now += Duration::from_secs(1);
        unit.fence_mut().credit(base + now, 3, Some(base + now));
    }
    round += 1;
    let r = unit.sign(Intent::new(Kind::Propose, round, B256::with_last_byte(3)));
    assert!(r.is_ok(), "seed {seed}: the fence did not open: {r:?}");
    assert!(now >= t0 + Duration::from_secs(u64::from(win.secs)));
}

#[test]
fn no_signature_before_the_quiet_window_after_any_crash_or_handover() {
    let n = std::env::var("XONE_P5_NODE_SEQS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(400u64);
    let first = std::env::var("XONE_P5_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0u64);
    for seed in first..first + n {
        run_fence_sequence(seed);
    }
}

fn file_key(d: &Path) -> Option<Vec<u8>> {
    std::fs::read(d.join("nodekey")).ok()
}

fn first_key_step_of_the_file() -> u8 {
    5
}

#[test]
fn a_crash_at_any_write_of_the_node_key_never_gives_a_second_key() {
    for step in 0..=7u8 {
        // a first start that dies at `step` of writing its key
        let s = Scratch::new("nodekey-a");
        let d = s.path();
        std::fs::create_dir_all(d).unwrap();
        let k1 = generate_key().unwrap();
        let died = write_key_with(&d.join("nodekey"), &k1, &mut |n| n == step);
        assert_eq!(died.err().as_deref(), Some(KEY_CRASH));
        let on_disk = file_key(d);
        assert_eq!(
            on_disk.is_some(),
            step >= first_key_step_of_the_file(),
            "step {step}: the key file is there once the link is made, never half written"
        );
        // restart, then restart again
        let r1 = load_or_create_key(d).unwrap();
        let r2 = load_or_create_key(d).unwrap();
        assert_eq!(
            r1.to_secret_bytes(),
            r2.to_secret_bytes(),
            "step {step}: a second restart"
        );
        if step >= first_key_step_of_the_file() {
            assert_eq!(
                r1.to_secret_bytes(),
                k1.to_secret_bytes(),
                "step {step}: the first key"
            );
        }
        if let Some(b) = on_disk {
            assert_eq!(file_key(d).unwrap(), b, "step {step}: the key file changed");
        }
        // a start with a key on disk that dies at `step` of writing another one
        let k2 = generate_key().unwrap();
        let _ = write_key_with(&d.join("nodekey"), &k2, &mut |n| n == step);
        let r3 = load_or_create_key(d).unwrap();
        assert_eq!(
            r3.to_secret_bytes(),
            r1.to_secret_bytes(),
            "step {step}: a second key overwrote the first"
        );
    }
}
