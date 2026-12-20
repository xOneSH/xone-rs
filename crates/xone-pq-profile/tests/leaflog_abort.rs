//! A real process abort between the leaf record and the signature, and after the signature but
//! before the return: the child aborts, this process reopens the log it left.
#![allow(clippy::expect_used, clippy::disallowed_methods)] // test code; the child reads its job from the environment

use std::path::Path;
use xone_pq_profile::keys::{LeanKey, PqSigningKey};
use xone_pq_profile::leaflog::{LeafLog, Refusal};
use xone_pq_profile::msg::{Intent, Kind, LeafRule};
use xone_pq_profile::pair::PqPair;

const TEST: &str = "b0_leanxmss_process_abort_recovery";
const CHILD: &str = "XONE_LEAFLOG_CHILD";
const RULE: LeafRule = LeafRule {
    origin_round: 1790,
    stride: 3,
    epoch_len: 900,
    gap_len: 450,
};
const PAIR: PqPair = PqPair::EcdsaLeanXmss;

fn key() -> LeanKey {
    LeanKey::pruned(&[0x50; 32], 0, 63).expect("range")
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

/// Runs this test again as a child with `mode` and the log path, and returns once it has aborted.
fn child(mode: &str, path: &Path) {
    let st = std::process::Command::new(std::env::current_exe().expect("exe"))
        .args([TEST, "--exact", "--test-threads=1"])
        .env(CHILD, format!("{mode} {}", path.display()))
        .status()
        .expect("spawn child");
    assert!(!st.success(), "the child must abort");
}

#[test]
fn b0_leanxmss_process_abort_recovery() {
    let (k, vote, timeout) = (key(), intent(Kind::Vote, 1796), intent(Kind::Timeout, 1797));
    if let Ok(job) = std::env::var(CHILD) {
        let (mode, path) = job.split_once(' ').expect("job");
        let mut log = LeafLog::open(Path::new(path), &k, PAIR, RULE).expect("child open");
        match mode {
            "reserve" => drop(log.reserve(&timeout).expect("reserve")),
            _ => drop(log.sign(&k, &vote).expect("sign")),
        }
        std::process::abort();
    }
    let dir = tempfile::tempdir().expect("scratch");
    let path = dir.path().join("pq-leaf.log");

    // crash between the record and the signature: the leaf is burned, never re-signed
    child("reserve", &path);
    let mut log = LeafLog::open(&path, &k, PAIR, RULE).expect("reopen after abort");
    assert_eq!(log.records(), 1, "the record survived the abort");
    let other = Intent {
        payload: [0x55; 32],
        ..timeout
    };
    assert_eq!(log.sign(&k, &other), Err(Refusal::LeafUsedForOtherMessage));
    assert_eq!(log.sign(&k, &timeout), Err(Refusal::Burned));
    drop(log);

    // crash after the signature is durable, before it returns: the resend is the stored bytes
    child("sign", &path);
    let mut log = LeafLog::open(&path, &k, PAIR, RULE).expect("reopen after abort");
    assert_eq!(log.records(), 2);
    let sig = log.sign(&k, &vote).expect("resend");
    let slot = log.reserve(&vote).expect("slot");
    assert_eq!(
        PAIR.verify(&k.public_key(), &vote.msg36(), Kind::Vote, &sig),
        Some(Some(slot))
    );
    assert_eq!(
        log.sign(&k, &vote),
        Ok(sig.clone()),
        "a second resend is identical"
    );
    let hexed: String = sig.iter().map(|b| format!("{b:02x}")).collect();
    let text = std::fs::read_to_string(&path).expect("log");
    assert!(
        text.lines()
            .any(|l| l.starts_with("S ") && l.ends_with(&hexed)),
        "the resend is the signature the child stored"
    );
    assert_eq!(
        log.sign(
            &k,
            &Intent {
                payload: [0x55; 32],
                ..vote
            }
        ),
        Err(Refusal::LeafUsedForOtherMessage)
    );
}
