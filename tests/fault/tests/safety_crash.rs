#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)]
//! P5, the safety file (`safety.rec`, `FileSafety`, ADR-010 section 4): a seeded generator runs
//! {persist, write torn after k bytes, write whose first bytes are lost, write synced with a lost ack,
//! restart} on a real directory. After every restart the load gives the last acknowledged record, or
//! the in-flight one when its frame is complete; never an older record, never an empty store once a
//! record was acknowledged. The next ack is one above the sequence the load saw, and a write never
//! touches the slot that holds the newest frame. Bug rows: SK02, SK03, SK07 (a torn frame, a lost
//! ack), a write into the slot of the newest frame.
//!
//! `XONE_P5_SAFETY_SEQS` sets the number of sequences (default 500), `XONE_P5_SEED` the first seed.

use std::fs;

use xone_db::safety::{SafetyStore, StoreError};
use xone_fault::Scratch;
use xone_node::services::safety_file::FileSafety;

const SLOT: usize = 1024;

fn env(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(d)
}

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

/// bytes of a frame: seq, two lengths, intent, record, checksum
fn used(intent: &[u8], record: &[u8]) -> usize {
    8 + 2 + intent.len() + 2 + record.len() + 32
}

type Pair = (u64, Vec<u8>, Vec<u8>);

fn sequence(seed: u64) {
    let mut r = Rng(seed);
    let s = Scratch::new("safety");
    let dir = s.path();
    let file = dir.join("safety.rec");
    // the last acknowledged (or complete in-flight) pair with its sequence
    let mut model: Option<Pair> = None;
    let mut store = FileSafety::open(dir).unwrap();
    for step in 0..(4 + r.below(12)) {
        let what = format!("seed {seed} step {step}");
        let len = 1 + r.below(300) as usize;
        let intent = vec![step as u8; len / 2 + 1];
        let record = vec![(step as u8).wrapping_add(1); len];
        let next_seq = model.as_ref().map_or(0, |m| m.0) + 1;
        let before = fs::read(&file).unwrap();
        let kind = r.below(5);
        store.persist_intent(&intent, &record).unwrap();
        if kind < 2 {
            model = Some((next_seq, intent, record));
        } else {
            // crash while the frame is written: part of it reaches the file
            let full = fs::read(&file).unwrap();
            let at = before.iter().zip(&full).position(|(a, b)| a != b).unwrap() / SLOT * SLOT;
            let u = used(&intent, &record);
            let mut img = before.clone();
            // complete is decided from the bytes: a torn frame whose missing bytes
            // equal the slot's old bytes is whole, and the store rightly loads it
            match kind {
                // torn: the first k bytes only
                2 => {
                    let k = r.below(u as u64 + 1) as usize;
                    img[at..at + k].copy_from_slice(&full[at..at + k]);
                }
                // reordered: the tail landed, the head did not
                3 => {
                    let k = 1 + r.below(u as u64) as usize;
                    img[at + k..at + SLOT].copy_from_slice(&full[at + k..at + SLOT]);
                }
                // synced, the ack lost
                _ => img = full.clone(),
            }
            let complete = img[at..at + u] == full[at..at + u];
            drop(store);
            fs::write(&file, &img).unwrap();
            store = FileSafety::open(dir).unwrap();
            if complete {
                model = Some((next_seq, intent, record));
            }
        }
        if r.below(2) == 0 {
            drop(store);
            store = FileSafety::open(dir).unwrap();
        }
        match (store.load(), &model) {
            (Ok(None), None) => {}
            // a first write torn before any acknowledgement: a file with no valid slot is corrupt,
            // never taken as empty (nothing was signed on it)
            (Err(StoreError::Corrupt), None) => {
                assert!(fs::read(&file).unwrap().iter().any(|b| *b != 0), "{what}");
            }
            (Ok(Some(l)), Some((_, i, rec))) => {
                assert_eq!((&l.intent, &l.record), (i, rec), "{what}: not the model");
            }
            (got, want) => panic!("{what}: load {got:?}, model {:?}", want.is_some()),
        }
        // the next write goes to the other slot and gets the next sequence
        let img = fs::read(&file).unwrap();
        let seq = model.as_ref().map_or(0, |m| m.0);
        let ack = store.persist_intent(b"x", b"y").unwrap();
        assert_eq!(ack.seq, seq + 1, "{what}: next sequence");
        let after = fs::read(&file).unwrap();
        if seq > 0 {
            let newest = usize::from(img[SLOT..SLOT + 8] == seq.to_le_bytes());
            let kept = newest * SLOT..(newest + 1) * SLOT;
            assert_eq!(
                img[kept.clone()],
                after[kept],
                "{what}: newest slot touched"
            );
        }
        model = Some((seq + 1, b"x".to_vec(), b"y".to_vec()));
    }
}

#[test]
fn random_safety_writes_killed_anywhere_restart_to_the_last_acknowledged_record() {
    let (n, first) = (env("XONE_P5_SAFETY_SEQS", 500), env("XONE_P5_SEED", 1));
    for i in 0..n {
        sequence(first + i);
    }
}
