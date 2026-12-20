#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)]
//! P5, the state-checkpoint file (`state/ckpt-<n>.bin`, `store::save_ckpt`): a seeded generator
//! runs {save, save killed after k bytes, save killed after the last byte, power loss that tears the
//! new file, drop below n} on a real directory. After every step a restart (`find_ckpt`) must give the
//! newest checkpoint of the model, byte for byte, or no checkpoint when the model is empty (never an
//! error for a leftover `ckpt.tmp`); the directory holds `ckpt-<n>.bin` for committed numbers only
//! (plus `ckpt.tmp`); the checkpoint at or below `upto` is the model's. Bug rows: a torn file
//! taken as a checkpoint, the streamed write, stranded checkpoints.
//!
//! `XONE_P5_CKPT_SEQS` sets the number of sequences (default 500), `XONE_P5_SEED` the first seed.

use std::{collections::BTreeMap, fs, io::Write};

use alloy_primitives::{B256, U256};
use xone_fault::Scratch;
use xone_node::services::{
    ckpt_bin,
    store::{drop_ckpts_below, find_ckpt, save_ckpt, save_ckpt_with, Ckpt},
};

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

fn ckpt(number: u64, salt: u64) -> Ckpt {
    Ckpt {
        number,
        hash: B256::repeat_byte(number as u8),
        accounts: vec![],
        storage: vec![],
        haccounts: (0..8 + salt % 8)
            .map(|i| {
                (
                    B256::repeat_byte(i as u8),
                    i,
                    vec![7u8; 40].into(),
                    B256::ZERO,
                )
            })
            .collect(),
        hstorage: vec![],
        codes: BTreeMap::new(),
        signers: vec![],
        recents: BTreeMap::new(),
        signs: BTreeMap::new(),
        gaps: vec![],
        signs_from: salt,
        td: U256::from(salt),
    }
}

fn name(n: u64) -> String {
    format!("ckpt-{n:08}.bin")
}

fn sequence(seed: u64) {
    let mut r = Rng(seed);
    let s = Scratch::new("ckpt");
    let dir = s.path();
    let state = dir.join("state");
    // committed checkpoints: number -> file bytes
    let mut model: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    // a torn file left by a power loss: it blocks a start only when nothing older is usable
    let mut torn: Vec<u64> = vec![];
    for step in 0..(3 + r.below(10)) {
        let n = (1 + r.below(6)) * 100;
        let c = ckpt(n, r.next());
        let bytes = ckpt_bin::encode_file(&c);
        let what = format!("seed {seed} step {step} block {n}");
        match r.below(5) {
            0 | 1 => {
                save_ckpt(dir, &c).unwrap_or_else(|e| panic!("{what}: {e}"));
                model.insert(n, bytes);
                torn.retain(|t| *t != n);
            }
            2 => {
                // killed after k bytes of the file write: nothing is committed
                let k = r.below(bytes.len() as u64) as usize;
                let res = save_ckpt_with(dir, &c, |c, w| {
                    let b = ckpt_bin::encode_file(c);
                    w.write_all(&b[..k])?;
                    Err(std::io::Error::other("killed"))
                });
                assert!(res.is_err(), "{what}: a killed save reported success");
            }
            3 => {
                // killed after the last byte, before the rename
                let res = save_ckpt_with(dir, &c, |c, w| {
                    w.write_all(&ckpt_bin::encode_file(c))?;
                    Err(std::io::Error::other("killed"))
                });
                assert!(res.is_err(), "{what}: a killed save reported success");
            }
            _ => {
                // power loss that keeps the rename but tears the new file
                save_ckpt(dir, &c).unwrap_or_else(|e| panic!("{what}: {e}"));
                let k = r.below(bytes.len() as u64) as usize;
                fs::write(state.join(name(n)), &bytes[..k]).unwrap();
                model.remove(&n);
                torn.push(n);
            }
        }
        if r.below(4) == 0 {
            let k = r.below(7) * 100;
            drop_ckpts_below(dir, k);
            model.retain(|n, _| *n >= k);
            torn.retain(|n| *n >= k);
        }
        // restart
        let upto = if r.below(3) == 0 {
            r.below(700)
        } else {
            u64::MAX
        };
        let want = model.range(..=upto).next_back();
        let newest_torn = torn.iter().filter(|t| **t <= upto).max();
        match find_ckpt(dir, upto, |_| true) {
            Ok(Some(c)) => {
                let (n, b) =
                    want.unwrap_or_else(|| panic!("{what}: took {} with an empty model", c.number));
                assert_eq!(c.number, *n, "{what}: not the newest committed checkpoint");
                assert_eq!(&ckpt_bin::encode_file(&c), b, "{what}: content differs");
            }
            Ok(None) => assert!(
                want.is_none() && newest_torn.is_none(),
                "{what}: no checkpoint but the model holds {want:?} / torn {newest_torn:?}"
            ),
            // nothing older is usable and a torn file is on disk: the start names it
            Err(e) => assert!(
                want.is_none() && newest_torn.is_some(),
                "{what}: refused with a usable checkpoint or no torn file: {e}"
            ),
        }
        // a usable older checkpoint is always taken past a torn newer one
        if let (Some((n, _)), Some(t)) = (want, newest_torn) {
            if t > n {
                assert!(find_ckpt(dir, upto, |_| true).is_ok(), "{what}");
            }
        }
        // no orphan: only committed or power-torn numbers, and the one temporary
        let mut found: Vec<String> = fs::read_dir(&state)
            .map(|rd| {
                rd.map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                    .filter(|f| f != "ckpt.tmp")
                    .collect()
            })
            .unwrap_or_default();
        found.sort();
        let mut expect: Vec<String> = model.keys().chain(torn.iter()).map(|n| name(*n)).collect();
        expect.sort();
        expect.dedup();
        assert_eq!(found, expect, "{what}: orphan or missing checkpoint file");
    }
}

#[test]
fn random_checkpoint_writes_killed_anywhere_restart_to_a_committed_checkpoint() {
    let (n, first) = (env("XONE_P5_CKPT_SEQS", 500), env("XONE_P5_SEED", 1));
    for i in 0..n {
        sequence(first + i);
    }
}
