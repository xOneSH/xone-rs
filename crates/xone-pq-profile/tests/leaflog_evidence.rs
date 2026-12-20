//! Signer-state evidence that the unit cases in `src/leaflog/tests.rs` and the abort
//! test do not already hold: a restore over a log of another range, the leaf of the next
//! signature after a restart, the last leaf of a range, and a rotated key. Lab only.
//!
//! Covered elsewhere (not repeated here):
//! - reservation then crash burns the leaf: `leaflog::tests::reserve_then_crash_burns_leaf` and
//!   `b0_leanxmss_process_abort_recovery`;
//! - same message again returns the stored bytes: `same_message_returns_stored_bytes_after_restart`;
//! - a second open of a locked log is refused: `second_handle_fenced`.
#![allow(clippy::expect_used)] // test code

use std::path::Path;
use xone_pq_profile::keys::{LeanKey, MlDsaKey, PqSigningKey};
use xone_pq_profile::leaflog::{ChainFloor, LeafLog, Refusal};
use xone_pq_profile::msg::{Intent, Kind, LeafError, LeafRule};
use xone_pq_profile::pair::PqPair;

const R0: u64 = 1790;
const RULE: LeafRule = LeafRule {
    origin_round: R0,
    stride: 3,
    epoch_len: 900,
    gap_len: 450,
};
const LEAN: PqPair = PqPair::EcdsaLeanXmss;
const MLDSA: PqPair = PqPair::EcdsaMlDsa65;

fn lean(seed: u8, hi: u32) -> LeanKey {
    LeanKey::pruned(&[seed; 32], 0, hi).expect("range")
}

fn intent(kind: Kind, round: u64) -> Intent {
    Intent {
        kind,
        chain_id: 0x007a_69b0,
        genesis: [0x11; 32],
        fork_id: 0xb0b0_0001,
        profile_id: 1,
        round,
        epoch: round / 900,
        gap: 0,
        keyset_version: 1,
        keyset_hash: [0x22; 32],
        payload: if kind == Kind::Timeout {
            [0; 32]
        } else {
            [0x33; 32]
        },
    }
}

fn log_path(dir: &tempfile::TempDir, name: &str) -> std::path::PathBuf {
    dir.path().join(name)
}

fn sign_one<K: PqSigningKey>(path: &Path, k: &K, pair: PqPair, i: &Intent) -> u32 {
    let mut s = LeafLog::open(path, k, pair, RULE).expect("open");
    s.sign(k, i).expect("sign");
    s.reserve(i).expect("slot of the signed record")
}

/// (1) A log restored with a range that differs from the key's is refused, on the restore path.
#[test]
fn b0_restore_with_other_leaf_range_refused() {
    let dir = tempfile::tempdir().expect("scratch");
    let path = log_path(&dir, "pq-leaf.log");
    let k = lean(0x50, 63);
    sign_one(&path, &k, LEAN, &intent(Kind::Vote, 1796));
    let floor = Some(ChainFloor(1));

    // same key, header of the backup names another range
    let text = std::fs::read_to_string(&path).expect("read");
    std::fs::write(&path, text.replacen(" 0 63\n", " 0 127\n", 1)).expect("edit");
    assert_eq!(
        LeafLog::restore(&path, &k, LEAN, RULE, floor).err(),
        Some(Refusal::KeyRange)
    );
    // the refused restore wrote nothing: no floor line was appended
    assert_eq!(
        std::fs::read_to_string(&path).expect("read"),
        text.replacen(" 0 63\n", " 0 127\n", 1)
    );

    // a key with another range is another public key: refused too
    std::fs::write(&path, &text).expect("put back");
    let wide = lean(0x50, 127);
    let e = LeafLog::restore(&path, &wide, LEAN, RULE, floor).err();
    assert!(
        matches!(e, Some(Refusal::WrongKey | Refusal::KeyRange)),
        "{e:?}"
    );
    assert_eq!(std::fs::read_to_string(&path).expect("read"), text);

    // the matching key restores
    assert!(LeafLog::restore(&path, &k, LEAN, RULE, floor).is_ok());
}

/// (2) After a restart the next signature takes a later leaf; no leaf is used twice.
#[test]
fn b0_restart_next_signature_takes_a_later_leaf() {
    let dir = tempfile::tempdir().expect("scratch");
    let k = lean(0x50, 63);
    let path = log_path(&dir, "lean.log");
    let a = sign_one(&path, &k, LEAN, &intent(Kind::Vote, 1796));
    let b = sign_one(&path, &k, LEAN, &intent(Kind::Seal, 1796));
    let c = sign_one(&path, &k, LEAN, &intent(Kind::Vote, 1797));
    assert!(a < c && b < c && a != b, "{a} {b} {c}");
    // after the restart the log, not the rule alone, refuses another message at a used leaf
    let mut s = LeafLog::open(&path, &k, LEAN, RULE).expect("reopen");
    let other = Intent {
        payload: [0x44; 32],
        ..intent(Kind::Vote, 1796)
    };
    assert!(
        matches!(s.sign(&k, &other), Err(Refusal::LeafUsedForOtherMessage)),
        "a used leaf signed another message after a restart"
    );

    let m = MlDsaKey::from_seed(&[0x60; 32]);
    let path = log_path(&dir, "mldsa.log");
    let a = sign_one(&path, &m, MLDSA, &intent(Kind::Vote, 1796));
    let c = sign_one(&path, &m, MLDSA, &intent(Kind::Vote, 1797));
    assert!(a < c, "{a} {c}");
}

/// (5) The last leaf of the range signs; the next request is refused and nothing is written.
#[test]
fn b0_last_leaf_signs_then_exhausted() {
    let dir = tempfile::tempdir().expect("scratch");
    let path = log_path(&dir, "pq-leaf.log");
    let k = lean(0x50, 63);
    let mut s = LeafLog::open(&path, &k, LEAN, RULE).expect("open");
    let last = intent(Kind::Seal, R0 + 20); // leaf 1 + 3 * 20 + 2 = 63
    assert!(s.sign(&k, &last).is_ok());
    assert_eq!(s.reserve(&last), Ok(63));
    let before = std::fs::read(&path).expect("read");
    for kind in Kind::ALL {
        assert_eq!(
            s.sign(&k, &intent(kind, R0 + 21)),
            Err(Refusal::Leaf(LeafError::OutsideKeyRange))
        );
    }
    assert_eq!(
        std::fs::read(&path).expect("read"),
        before,
        "nothing reserved or signed"
    );
    drop(s);
    // and after a restart
    let mut s = LeafLog::open(&path, &k, LEAN, RULE).expect("reopen");
    assert_eq!(
        s.sign(&k, &intent(Kind::Vote, R0 + 21)),
        Err(Refusal::Leaf(LeafError::OutsideKeyRange))
    );
}

/// (6) A rotated key with a new range needs a new log; the old log refuses it.
#[test]
fn b0_rotated_key_needs_a_new_log() {
    let dir = tempfile::tempdir().expect("scratch");
    let old_path = log_path(&dir, "old.log");
    let (old, new) = (lean(0x50, 63), lean(0x51, 127));
    sign_one(&old_path, &old, LEAN, &intent(Kind::Vote, 1796));
    let before = std::fs::read(&old_path).expect("read");

    let e = LeafLog::open(&old_path, &new, LEAN, RULE).err();
    assert!(
        matches!(e, Some(Refusal::WrongKey | Refusal::KeyRange)),
        "{e:?}"
    );
    let e = LeafLog::restore(&old_path, &new, LEAN, RULE, Some(ChainFloor(1))).err();
    assert!(
        matches!(e, Some(Refusal::WrongKey | Refusal::KeyRange)),
        "{e:?}"
    );
    assert_eq!(
        std::fs::read(&old_path).expect("read"),
        before,
        "old log untouched"
    );

    // a new log starts empty and signs a leaf past the old key's range
    let new_path = log_path(&dir, "new.log");
    let mut s = LeafLog::open(&new_path, &new, LEAN, RULE).expect("new log");
    assert_eq!(s.records(), 0);
    assert!(s.sign(&new, &intent(Kind::Vote, R0 + 25)).is_ok());
}
