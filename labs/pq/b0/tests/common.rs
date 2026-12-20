//! Shared harness glue: receipts, the typed-message known answers and the full case run.

use pq_lab_b0::*;
use std::path::{Path, PathBuf};

pub fn scratch(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("pq-lab-b0-{name}-"))
        .tempdir()
        .expect("scratch dir")
}

/// Writes `<name>-<profile>` into `B0_RECEIPT_DIR` (`.txt`) when it is set.
pub fn receipt(name: &str, body: &str) {
    if let Ok(dir) = std::env::var("B0_RECEIPT_DIR") {
        let prof = if cfg!(debug_assertions) {
            "debug"
        } else {
            "release"
        };
        std::fs::create_dir_all(&dir).expect("receipt dir");
        std::fs::write(PathBuf::from(dir).join(format!("{name}-{prof}.txt")), body)
            .expect("write receipt");
    }
}

pub fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Both candidate binaries check the same committed file: one reduction for both.
pub fn typed_message_kat() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/typed_message.tsv");
    let got: String = typed_message_rows()
        .iter()
        .map(|(id, m)| format!("{id}\t{}\n", hexs(m)))
        .collect();
    if std::env::var("B0_UPDATE_KAT").is_ok() {
        std::fs::write(&path, &got).expect("write kat");
    }
    let want = std::fs::read_to_string(&path).expect("typed_message.tsv");
    assert_eq!(
        got, want,
        "typed-message reduction drifted from the committed vectors"
    );
}

/// The stride-4 timeout-slot vectors (first two epochs, real gap path, head named in each verdict).
pub fn timeout_slot_kat() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/timeout_slot.tsv");
    let got: String = timeout_slot_rows()
        .iter()
        .map(|l| format!("{l}\n"))
        .collect();
    if std::env::var("B0_UPDATE_KAT").is_ok() {
        std::fs::write(&path, &got).expect("write kat");
    }
    let want = std::fs::read_to_string(&path).expect("timeout_slot.tsv");
    assert_eq!(
        got, want,
        "timeout-slot vectors drifted from the committed file"
    );
}

/// Every common case for one candidate (`v` holds 108 validators). Asserts zero failures.
pub fn run_all<S: PqScheme>(v: &[Validator<S>], name: &str) -> Report {
    let mut r = Report::default();
    leaf_vectors(&mut r, &RULE3, "rule3");
    leaf_vectors(&mut r, &RULE4, "rule4");
    gap_cases(&mut r);
    let tmp = scratch(name);
    let dir = tmp.path().to_path_buf();
    hybrid_cases(&mut r, &v[..5], &dir);
    signer_cases(&mut r, v, &dir);
    parity_cases(&mut r, &v[1], &dir);
    timeout_fixture(&mut r, &v[..5], &dir);
    round_only_cases(&mut r, &v[..8], &dir);
    quorum_cases(&mut r, v);
    let (p, f, b, n) = r.counts();
    let t = r.transcript();
    println!("B0 {name}: pass {p}, fail {f}, blocked {b}, not applicable {n}");
    print!("{t}");
    receipt(&format!("{name}-cases"), &t);
    drop(tmp);
    assert_eq!(f, 0, "failing cases:\n{t}");
    r
}

/// A crash between the durable record and the signature, in a real child process: the child
/// reserves `it` and aborts. After the reopen the record is there, `other` (same slot) is refused
/// and `it` is burned, never signed.
pub fn process_abort_case<S: PqScheme>(test: &str, v: &Validator<S>, it: Intent, other: Intent) {
    if let Ok(path) = std::env::var("B0_CRASH_CHILD") {
        let mut s = DurableSigner::open(&v.pq, &v.ec, RULE3, Path::new(&path)).expect("open");
        s.reserve(&it).expect("reserve");
        std::process::abort();
    }
    let dir = scratch("abort");
    let path = dir.path().join("signer.log");
    let st = std::process::Command::new(std::env::current_exe().expect("exe"))
        .args([test, "--exact", "--test-threads=1"])
        .env("B0_CRASH_CHILD", &path)
        .status()
        .expect("spawn child");
    assert!(!st.success(), "child must abort");
    let mut s = DurableSigner::open(&v.pq, &v.ec, RULE3, &path).expect("reopen after abort");
    assert_eq!(s.records(), 1, "the record survived the abort");
    assert_eq!(
        s.sign(&other),
        Err(Refusal::LeafUsedForOtherMessage),
        "no second message after restart"
    );
    assert_eq!(
        s.sign(&it),
        Err(Refusal::Burned),
        "a record with no signature burns its slot"
    );
}

/// The abort cases every candidate runs: a vote, a round-only timeout and a proof of possession.
pub fn abort_intents<S: PqScheme>(v: &Validator<S>) -> [(&'static str, Intent, Intent); 3] {
    let vote = base_intent(Kind::Vote, 1796);
    let t = round_only_timeout(&base_intent(Kind::Timeout, 1797));
    let owner = eth_address(&v.vk());
    let pop = pop_intent(50, owner, &v.pq.pk_bytes());
    [
        (
            "vote",
            vote,
            Intent {
                payload: [0x55; 32],
                ..vote
            },
        ),
        (
            "round-only-timeout",
            t,
            round_only_timeout(&Intent {
                fork_id: t.fork_id + 1,
                ..t
            }),
        ),
        ("pop", pop, pop_intent(51, owner, &v.pq.pk_bytes())),
    ]
}

/// A crash after the signature is durable but before it returns, in a real child process: the
/// child signs `it` and aborts. After the reopen the resend of `resend` (the same bytes as `it`,
/// possibly built from another head view) is Ok, verifies, carries the signature stored in the log
/// and is byte-identical on a second resend; `other` (same slot) is refused.
pub fn process_sign_abort_case<S: PqScheme>(
    test: &str,
    v: &Validator<S>,
    it: Intent,
    resend: Intent,
    other: Intent,
    verifies: impl Fn(&Hybrid) -> bool,
) {
    assert_eq!(it.msg36(), resend.msg36(), "resend must be the same bytes");
    if let Ok(path) = std::env::var("B0_CRASH_CHILD_SIGN") {
        let mut s = DurableSigner::open(&v.pq, &v.ec, RULE3, Path::new(&path)).expect("open");
        s.sign(&it).expect("sign");
        std::process::abort();
    }
    let dir = scratch("abort-sign");
    let path = dir.path().join("signer.log");
    let st = std::process::Command::new(std::env::current_exe().expect("exe"))
        .args([test, "--exact", "--test-threads=1"])
        .env("B0_CRASH_CHILD_SIGN", &path)
        .status()
        .expect("spawn child");
    assert!(!st.success(), "child must abort");
    let mut s = DurableSigner::open(&v.pq, &v.ec, RULE3, &path).expect("reopen after abort");
    assert_eq!(s.records(), 1, "the record survived the abort");
    let h = s.sign(&resend).expect("resend after abort");
    assert!(verifies(&h), "the resend verifies");
    assert_eq!(
        s.sign(&resend),
        Ok(h.clone()),
        "a second resend is identical"
    );
    let log = std::fs::read_to_string(&path).expect("log");
    assert!(
        log.lines()
            .any(|l| l.starts_with("S ") && l.ends_with(&hexs(&h.pq))),
        "the resend carries the signature stored before the abort"
    );
    assert_eq!(
        s.sign(&other),
        Err(Refusal::LeafUsedForOtherMessage),
        "no second message after the abort"
    );
}

/// Proof of possession: sign, abort, resend the original bytes.
pub fn sign_abort_pop<S: PqScheme>(test: &str, v: &Validator<S>) {
    let owner = eth_address(&v.vk());
    let pk = v.pq.pk_bytes();
    let it = pop_intent(50, owner, &pk);
    process_sign_abort_case(test, v, it, it, pop_intent(51, owner, &pk), |h| {
        verify_pop(&v.pq, &v.vk(), owner, &it, h) == Verdict::Accept
    });
}

/// Round-only timeout seen from two views on both sides of an epoch change: sign from the first,
/// abort, resend from the second.
pub fn sign_abort_round_only<S: PqScheme>(test: &str, v: &Validator<S>) {
    let base = base_intent(Kind::Timeout, 2 * EPOCH_LEN);
    let la = Intent {
        epoch: 1,
        gap: 0,
        ..base
    };
    let lb = Intent {
        epoch: 2,
        gap: GAP_LEN,
        ..base
    };
    let (it, resend) = (round_only_timeout(&la), round_only_timeout(&lb));
    let other = round_only_timeout(&Intent {
        fork_id: base.fork_id + 1,
        ..base
    });
    process_sign_abort_case(test, v, it, resend, other, |h| {
        verify_hybrid(&v.pq, &v.vk(), &RULE3, &resend, h) == Verdict::Accept
    });
}
