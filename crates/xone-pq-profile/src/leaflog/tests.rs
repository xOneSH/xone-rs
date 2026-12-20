//! Leaf log cases. The in-memory stores model a power cut (unsynced bytes lost, or a torn prefix
//! kept) and a failing disk; the file cases use a scratch directory under `TMPDIR`.
#![allow(clippy::expect_used)] // test helper functions

use super::*;
use crate::keys::{LeanKey, MlDsaKey};

const R0: u64 = 1790;
const RULE: LeafRule = LeafRule {
    origin_round: R0,
    stride: 3,
    epoch_len: 900,
    gap_len: 450,
};
const LEAN: PqPair = PqPair::EcdsaLeanXmss;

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

fn other(i: &Intent) -> Intent {
    Intent {
        payload: [0x44; 32],
        ..*i
    }
}

#[derive(Clone, Debug, Default)]
struct CrashStore {
    durable: Vec<u8>,
    pending: Vec<u8>,
}

impl CrashStore {
    /// The bytes on disk after a power cut that kept `torn` bytes of the unsynced tail.
    fn crash(&self, torn: usize) -> CrashStore {
        let mut durable = self.durable.clone();
        durable.extend(self.pending.iter().take(torn));
        CrashStore {
            durable,
            pending: Vec::new(),
        }
    }
}

impl LogStore for CrashStore {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        let all = [self.durable.as_slice(), self.pending.as_slice()].concat();
        Ok((!all.is_empty()).then_some(all))
    }
    fn append(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.pending.extend_from_slice(b);
        Ok(())
    }
    fn sync(&mut self) -> std::io::Result<()> {
        let tail = std::mem::take(&mut self.pending);
        self.durable.extend(tail);
        Ok(())
    }
}

/// A store whose next append, sync or load fails.
#[derive(Clone, Debug, Default)]
struct FailStore {
    inner: CrashStore,
    fail_append: bool,
    fail_sync: bool,
    fail_load: bool,
}

impl LogStore for FailStore {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        if self.fail_load {
            return Err(std::io::Error::other("load"));
        }
        self.inner.load()
    }
    fn append(&mut self, b: &[u8]) -> std::io::Result<()> {
        if self.fail_append {
            return Err(std::io::Error::other("append"));
        }
        self.inner.append(b)
    }
    fn sync(&mut self) -> std::io::Result<()> {
        if self.fail_sync {
            return Err(std::io::Error::other("sync"));
        }
        self.inner.sync()
    }
}

fn mem<K: PqSigningKey>(k: &K, st: CrashStore) -> Result<LeafLog<CrashStore>, Refusal> {
    LeafLog::open_store(st, k, LEAN, RULE)
}

fn scratch() -> tempfile::TempDir {
    tempfile::tempdir().expect("scratch dir")
}

#[test]
fn reserve_then_crash_burns_leaf() {
    let k = lean(0x50, 63);
    let t = intent(Kind::Timeout, 1795);
    let mut s = mem(&k, CrashStore::default()).expect("open");
    s.reserve(&t).expect("reserve");
    // the record is durable on return from reserve: a cut with no torn bytes keeps it
    let mut s = mem(&k, s.store().crash(0)).expect("reopen after crash");
    assert_eq!(s.records(), 1);
    assert_eq!(
        s.sign(&k, &other(&t)),
        Err(Refusal::LeafUsedForOtherMessage)
    );
    assert_eq!(s.sign(&k, &t), Err(Refusal::Burned));
    // another slot of the same round is a different leaf and still signs
    assert!(s.sign(&k, &intent(Kind::Vote, 1795)).is_ok());
}

#[test]
fn a_crash_between_signature_and_return_keeps_the_stored_bytes() {
    let k = lean(0x50, 63);
    let v = intent(Kind::Vote, 1796);
    let mut s = mem(&k, CrashStore::default()).expect("open");
    let sig = s.sign(&k, &v).expect("sign");
    let mut s = mem(&k, s.store().crash(0)).expect("reopen");
    assert_eq!(s.sign(&k, &v), Ok(sig));
}

#[test]
fn torn_tail_fails_closed() {
    let k = lean(0x50, 63);
    let v = intent(Kind::Vote, 1796);
    let mut s = mem(&k, CrashStore::default()).expect("open");
    s.sign(&k, &v).expect("sign");
    let whole = s.store().crash(0).durable;
    let last = whole[..whole.len() - 1]
        .iter()
        .rposition(|b| *b == b'\n')
        .expect("a line break")
        + 1;
    // every proper prefix of the last line (the S line), with and without its text, is refused
    for cut in last + 1..whole.len() {
        let st = CrashStore {
            durable: whole[..cut].to_vec(),
            pending: Vec::new(),
        };
        assert_eq!(mem(&k, st).err(), Some(Refusal::Corrupt), "cut {cut}");
    }
    // a torn header too
    let st = CrashStore {
        durable: whole[..10].to_vec(),
        pending: Vec::new(),
    };
    assert_eq!(mem(&k, st).err(), Some(Refusal::Corrupt));
    // the cut exactly after the R line is the "record without signature" case: opens, burned
    let st = CrashStore {
        durable: whole[..last].to_vec(),
        pending: Vec::new(),
    };
    assert_eq!(
        mem(&k, st).expect("opens").sign(&k, &v),
        Err(Refusal::Burned)
    );
}

#[test]
fn same_message_returns_stored_bytes_after_restart() {
    let dir = scratch();
    let path = dir.path().join("pq-leaf.log");
    let k = lean(0x50, 63);
    let v = intent(Kind::Vote, 1796);
    let first = {
        let mut s = LeafLog::open(&path, &k, LEAN, RULE).expect("open");
        let a = s.sign(&k, &v).expect("sign");
        assert_eq!(s.sign(&k, &v), Ok(a.clone()), "same handle, same bytes");
        assert_eq!(s.records(), 1);
        a
    };
    let mut s = LeafLog::open(&path, &k, LEAN, RULE).expect("reopen");
    assert_eq!(s.sign(&k, &v), Ok(first.clone()));
    assert_eq!(
        LEAN.verify(&k.public_key(), &v.msg36(), Kind::Vote, &first),
        Some(Some(s.slot(&v).expect("slot")))
    );
}

/// ML-DSA-65 is hedged: two fresh signatures of one message differ, so the log must hand back the
/// first one after a restart.
#[test]
fn mldsa_hedged_bytes_are_stored() {
    let dir = scratch();
    let path = dir.path().join("pq-leaf.log");
    let k = MlDsaKey::from_seed(&[0x60; 32]);
    let pair = PqPair::EcdsaMlDsa65;
    let v = intent(Kind::Vote, 1796);
    let a = {
        let mut s = LeafLog::open(&path, &k, pair, RULE).expect("open");
        let a = s.sign(&k, &v).expect("sign");
        assert_eq!(
            s.sign(&k, &other(&v)),
            Err(Refusal::LeafUsedForOtherMessage)
        );
        a
    };
    assert_ne!(a, k.sign(0, &v.msg36(), Kind::Vote).expect("fresh"));
    let mut s = LeafLog::open(&path, &k, pair, RULE).expect("reopen");
    assert_eq!(s.sign(&k, &v), Ok(a));
}

#[test]
fn other_message_same_slot_refused() {
    let k = lean(0x50, 63);
    let v = intent(Kind::Vote, 1796);
    let mut s = mem(&k, CrashStore::default()).expect("open");
    s.sign(&k, &v).expect("sign");
    let n = s.records();
    // another payload, another gap under stride 3 (same slot), another fork id
    for o in [
        other(&v),
        Intent { gap: 900, ..v },
        Intent { fork_id: 7, ..v },
    ] {
        assert_eq!(s.sign(&k, &o), Err(Refusal::LeafUsedForOtherMessage));
    }
    assert_eq!(s.records(), n);
}

#[test]
fn restore_without_chain_floor_refuses() {
    let k = lean(0x50, 63);
    let mut s = mem(&k, CrashStore::default()).expect("open");
    s.sign(&k, &intent(Kind::Vote, 1796)).expect("sign");
    let backup = s.store().crash(0);
    let r = LeafLog::restore_store(backup, &k, LEAN, RULE, None);
    assert_eq!(r.err(), Some(Refusal::NoChainFloor));
}

#[test]
fn restore_floor_refuses_floor_plus_one() {
    let k = lean(0x50, 63);
    let mut s = mem(&k, CrashStore::default()).expect("open");
    s.sign(&k, &intent(Kind::Vote, 1796)).expect("sign");
    let backup = s.store().crash(0);
    let mut r =
        LeafLog::restore_store(backup, &k, LEAN, RULE, Some(ChainFloor(1800))).expect("restore");
    for kind in Kind::ALL {
        for round in [1799, 1800, 1801] {
            assert_eq!(
                r.sign(&k, &intent(kind, round)),
                Err(Refusal::BelowRestoreFloor),
                "{kind:?} {round}"
            );
        }
        assert!(r.sign(&k, &intent(kind, 1802)).is_ok(), "{kind:?} 1802");
    }
    // a replay of what the backup signed is refused as well, and the floor survives a restart
    assert_eq!(
        r.sign(&k, &intent(Kind::Vote, 1796)),
        Err(Refusal::BelowRestoreFloor)
    );
    let mut r = mem(&k, r.store().crash(0)).expect("reopen");
    assert_eq!(
        r.sign(&k, &intent(Kind::Vote, 1801)),
        Err(Refusal::BelowRestoreFloor)
    );
    // the backup's own highest round wins over a lagging chain floor
    let mut s = mem(&k, CrashStore::default()).expect("open");
    s.sign(&k, &intent(Kind::Vote, 1805)).expect("sign");
    let mut r = LeafLog::restore_store(s.store().crash(0), &k, LEAN, RULE, Some(ChainFloor(1796)))
        .expect("restore");
    assert_eq!(
        r.sign(&k, &intent(Kind::Seal, 1806)),
        Err(Refusal::BelowRestoreFloor)
    );
    assert!(r.sign(&k, &intent(Kind::Seal, 1807)).is_ok());
    // a floor of u64::MAX refuses every round, without wrapping
    let r = LeafLog::restore_store(
        CrashStore::default(),
        &k,
        LEAN,
        RULE,
        Some(ChainFloor(u64::MAX)),
    );
    assert_eq!(
        r.expect("restore").reserve(&intent(Kind::Vote, 1796)),
        Err(Refusal::BelowRestoreFloor)
    );
}

#[test]
fn second_handle_fenced() {
    let dir = scratch();
    let path = dir.path().join("pq-leaf.log");
    let k = lean(0x50, 63);
    let v = intent(Kind::Vote, 1796);
    let mut first = LeafLog::open(&path, &k, LEAN, RULE).expect("open");
    assert_eq!(
        LeafLog::open(&path, &k, LEAN, RULE).err(),
        Some(Refusal::Fenced)
    );
    let r = LeafLog::restore(&path, &k, LEAN, RULE, Some(ChainFloor(1)));
    assert_eq!(r.err(), Some(Refusal::Fenced));
    first.sign(&k, &v).expect("the first handle still signs");
    // a log changed under the handle is refused at its next write
    OpenOptions::new()
        .append(true)
        .open(&path)
        .expect("open")
        .write_all(b"F 9\n")
        .expect("write");
    assert_eq!(
        first.sign(&k, &intent(Kind::Seal, 1797)),
        Err(Refusal::Fenced)
    );
    drop(first);
    assert!(
        LeafLog::open(&path, &k, LEAN, RULE).is_ok(),
        "the lock goes with the handle"
    );
}

#[test]
fn header_line_binds_key_and_range() {
    let k = lean(0x50, 63);
    let mut s = mem(&k, CrashStore::default()).expect("open");
    let v = intent(Kind::Vote, 1796);
    s.sign(&k, &v).expect("sign");
    let disk = s.store().crash(0);
    let text = String::from_utf8(disk.durable.clone()).expect("text");
    let first = text.lines().next().expect("header");
    assert!(
        first.starts_with("H ecdsa-leanxmss ") && first.ends_with(" 0 63"),
        "{first}"
    );
    // another public key, another range
    let wrong = [lean(0x51, 63), lean(0x50, 127)];
    for w in &wrong {
        let e = mem(w, disk.clone()).err();
        assert!(
            matches!(e, Some(Refusal::WrongKey | Refusal::KeyRange)),
            "{e:?}"
        );
    }
    // the same key and a header with another range, or another pair, or another digest
    let edit = |from: &str, to: &str| CrashStore {
        durable: text.replacen(from, to, 1).into_bytes(),
        pending: Vec::new(),
    };
    assert_eq!(
        mem(&k, edit(" 0 63\n", " 0 127\n")).err(),
        Some(Refusal::KeyRange)
    );
    assert_eq!(
        mem(&k, edit("ecdsa-leanxmss", "ecdsa-mldsa65")).err(),
        Some(Refusal::WrongKey)
    );
    let digest = first.split(' ').nth(2).expect("digest");
    assert_eq!(
        mem(&k, edit(digest, &"0".repeat(64))).err(),
        Some(Refusal::WrongKey)
    );
    // a log with records and no header is not accepted
    let body = text.split_once('\n').expect("lines").1.as_bytes().to_vec();
    assert_eq!(
        mem(
            &k,
            CrashStore {
                durable: body,
                pending: Vec::new()
            }
        )
        .err(),
        Some(Refusal::Corrupt)
    );
    // a handle opened for one key does not sign with another
    for w in &wrong {
        let e = s.sign(w, &intent(Kind::Seal, 1797));
        assert!(
            matches!(e, Err(Refusal::WrongKey | Refusal::KeyRange)),
            "{e:?}"
        );
    }
    assert_eq!(s.records(), 1, "a refused key reserved nothing");
}

#[test]
fn fail_append_sync_load_refuse() {
    let k = lean(0x50, 63);
    let v = intent(Kind::Vote, 1796);
    let open = |f: FailStore| LeafLog::open_store(f, &k, LEAN, RULE);
    assert_eq!(
        open(FailStore {
            fail_load: true,
            ..Default::default()
        })
        .err(),
        Some(Refusal::Corrupt)
    );
    assert_eq!(
        open(FailStore {
            fail_append: true,
            ..Default::default()
        })
        .err(),
        Some(Refusal::Corrupt)
    );
    assert_eq!(
        open(FailStore {
            fail_sync: true,
            ..Default::default()
        })
        .err(),
        Some(Refusal::Corrupt)
    );
    for which in 0..3 {
        let mut s = open(FailStore::default()).expect("open");
        {
            let st = s.store_mut();
            st.fail_append = which == 0;
            st.fail_sync = which == 1;
            st.fail_load = which == 2;
        }
        assert_eq!(s.sign(&k, &v), Err(Refusal::Corrupt), "case {which}");
        assert!(
            s.store().inner.durable.iter().all(|b| *b != b'S'),
            "no signature line"
        );
        assert!(s.store().inner.pending.is_empty() || which == 1);
        // the store comes back: a failed sync left an unseen record, so the handle stays fenced
        let st = s.store_mut();
        (st.fail_append, st.fail_sync, st.fail_load) = (false, false, false);
        let again = s.sign(&k, &v);
        if which == 1 {
            assert_eq!(
                again,
                Err(Refusal::Fenced),
                "the unsynced record is not in this handle's view"
            );
        } else {
            assert!(
                again.is_ok(),
                "case {which}: nothing was written, a retry is clean"
            );
        }
    }
    // a failed signature line burns the leaf, and the signature is not returned
    let mut s = open(FailStore::default()).expect("open");
    s.reserve(&v).expect("reserve");
    s.store_mut().fail_append = true;
    assert_eq!(s.sign(&k, &v), Err(Refusal::Corrupt));
    s.store_mut().fail_append = false;
    assert_eq!(s.sign(&k, &v), Err(Refusal::Burned));
}

#[test]
fn leaf_zero_and_out_of_range_never_sign() {
    let k = lean(0x50, 63);
    let mut s = mem(&k, CrashStore::default()).expect("open");
    // before the origin, past the last leaf: refused with no record
    assert_eq!(
        s.reserve(&intent(Kind::Vote, R0 - 1)),
        Err(Refusal::Leaf(LeafError::BeforeOrigin))
    );
    assert_eq!(
        s.reserve(&intent(Kind::Vote, R0 + 21)),
        Err(Refusal::Leaf(LeafError::OutsideKeyRange))
    );
    assert_eq!(s.records(), 0);
    // the lowest consensus leaf is 1
    assert_eq!(s.reserve(&intent(Kind::Vote, R0)), Ok(1));
    // a log that holds a record at leaf 0 fails closed
    let m = intent(Kind::Vote, R0).msg36();
    let mut text = String::from_utf8(s.store().crash(0).durable).expect("text");
    text.push_str(&format!("R 0 {R0} {}\n", hex::encode(m)));
    let st = CrashStore {
        durable: text.into_bytes(),
        pending: Vec::new(),
    };
    assert_eq!(mem(&k, st).err(), Some(Refusal::Corrupt));
}

#[test]
fn a_signature_that_does_not_verify_fails_closed() {
    let k = lean(0x50, 63);
    let v = intent(Kind::Vote, 1796);
    let mut s = mem(&k, CrashStore::default()).expect("open");
    let sig = s.sign(&k, &v).expect("sign");
    let text = String::from_utf8(s.store().crash(0).durable).expect("text");
    let (head, _) = text.trim_end().rsplit_once('\n').expect("lines");
    let with = |line: String| CrashStore {
        durable: format!("{head}\n{line}\n").into_bytes(),
        pending: Vec::new(),
    };
    let slot = s.slot(&v).expect("slot");
    assert!(
        mem(&k, with(format!("S {slot} {}", hex::encode(&sig)))).is_ok(),
        "control"
    );
    let mut bad = sig.clone();
    bad[100] ^= 1;
    assert_eq!(
        mem(&k, with(format!("S {slot} {}", hex::encode(&bad)))).err(),
        Some(Refusal::Corrupt)
    );
    // a good signature of another leaf under this record: the carried leaf differs
    let w = intent(Kind::Seal, 1796);
    let other_leaf = k
        .sign(s.slot(&w).expect("slot"), &w.msg36(), Kind::Seal)
        .expect("sign");
    assert_eq!(
        mem(&k, with(format!("S {slot} {}", hex::encode(&other_leaf)))).err(),
        Some(Refusal::Corrupt)
    );
    // a second signature line for one record
    let twice = format!(
        "{head}\nS {slot} {}\nS {slot} {}\n",
        hex::encode(&sig),
        hex::encode(&sig)
    );
    assert_eq!(
        mem(
            &k,
            CrashStore {
                durable: twice.into_bytes(),
                pending: Vec::new()
            }
        )
        .err(),
        Some(Refusal::Corrupt)
    );
}

#[test]
fn audit_reads_a_log_with_public_data_only() {
    let k = lean(0x50, 63);
    let mut s = mem(&k, CrashStore::default()).expect("open");
    s.sign(&k, &intent(Kind::Vote, 1796)).expect("sign");
    s.sign(&k, &intent(Kind::Seal, 1796)).expect("sign");
    // reserved and never signed: burned at the next open
    s.reserve(&intent(Kind::Timeout, 1797)).expect("reserve");
    let bytes = s.store().crash(0).durable;
    let pk = k.public_key();
    assert_eq!(log_key_digest(&bytes), Ok(keccak256(&pk).0));
    assert_eq!(
        audit(&bytes, LEAN, &pk, RULE, Some((1, 63))),
        Ok(Audit {
            key_range: (0, 63),
            records: 3,
            signed: 2,
            burned: 1,
            // 1 + 3 * (round - 1790) + slot: vote 1796 is 19, seal 1796 is 21, timeout 1797 is 23
            leaves: Some((19, 23)),
            last_round: Some(1797),
            floor: None,
        })
    );
    // the audit wrote nothing: a signer opens the same bytes and goes on
    let mut s = mem(
        &k,
        CrashStore {
            durable: bytes.clone(),
            pending: Vec::new(),
        },
    )
    .expect("reopen");
    assert_eq!(
        s.sign(&k, &intent(Kind::Timeout, 1797)),
        Err(Refusal::Burned)
    );
    assert!(s.sign(&k, &intent(Kind::Vote, 1798)).is_ok());

    // ML-DSA-65: no leaf range in the row, the key's range in the header
    let m = MlDsaKey::from_seed(&[0x60; 32]);
    let mldsa = PqPair::EcdsaMlDsa65;
    let mut s = LeafLog::open_store(CrashStore::default(), &m, mldsa, RULE).expect("open");
    s.sign(&m, &intent(Kind::Vote, 1796)).expect("sign");
    let b = s.store().crash(0).durable;
    let a = audit(&b, mldsa, &m.public_key(), RULE, None).expect("audit");
    assert_eq!(
        (a.key_range, a.records, a.signed, a.burned),
        ((0, u32::MAX), 1, 1, 0)
    );
}

#[test]
fn audit_refuses_what_a_signer_refuses_and_a_leaf_outside_the_row() {
    let k = lean(0x50, 63);
    let mut s = mem(&k, CrashStore::default()).expect("open");
    s.sign(&k, &intent(Kind::Vote, 1796)).expect("sign");
    let bytes = s.store().crash(0).durable;
    let pk = k.public_key();
    let run = |b: &[u8], leaves: Option<(u32, u32)>| audit(b, LEAN, &pk, RULE, leaves);
    assert!(run(&bytes, Some((19, 19))).is_ok());
    // a recorded leaf outside the range of the key's genesis row
    assert_eq!(run(&bytes, Some((20, 63))), Err(Refusal::KeyRange));
    assert_eq!(run(&bytes, Some((1, 18))), Err(Refusal::KeyRange));
    // an empty log and a torn tail
    assert_eq!(run(b"", None), Err(Refusal::Corrupt));
    assert_eq!(log_key_digest(b""), Err(Refusal::Corrupt));
    assert_eq!(run(&bytes[..bytes.len() - 1], None), Err(Refusal::Corrupt));
    // another key, another pair
    let other_pk = lean(0x51, 63).public_key();
    assert_eq!(
        audit(&bytes, LEAN, &other_pk, RULE, None),
        Err(Refusal::WrongKey)
    );
    let mldsa = PqPair::EcdsaMlDsa65;
    assert_eq!(
        audit(&bytes, mldsa, &pk, RULE, None),
        Err(Refusal::WrongKey)
    );
    // another leaf rule: the recorded leaf is not the leaf of its round
    let shifted = LeafRule {
        origin_round: R0 + 1,
        ..RULE
    };
    assert_eq!(
        audit(&bytes, LEAN, &pk, shifted, None),
        Err(Refusal::Corrupt)
    );
    let text = String::from_utf8(bytes.clone()).expect("utf8");
    let r_line = text.lines().find(|l| l.starts_with("R ")).expect("record");
    let s_line = text
        .lines()
        .find(|l| l.starts_with("S "))
        .expect("signature");
    // the same leaf recorded twice, and a second signature for one record
    assert_eq!(
        run(format!("{text}{r_line}\n").as_bytes(), None),
        Err(Refusal::Corrupt)
    );
    assert_eq!(
        run(format!("{text}{s_line}\n").as_bytes(), None),
        Err(Refusal::Corrupt)
    );
    // a valid signature at the recorded leaf over another message
    let mut s2 = mem(&k, CrashStore::default()).expect("open");
    let sig = s2
        .sign(&k, &other(&intent(Kind::Vote, 1796)))
        .expect("sign");
    let forged = text.replace(s_line, &format!("S 19 {}", hex::encode(sig)));
    assert_ne!(forged, text);
    assert_eq!(run(forged.as_bytes(), None), Err(Refusal::Corrupt));
}

#[test]
fn restore_bytes_is_restore_store_without_a_key() {
    let k = lean(0x70, 255);
    let pk = k.public_key();
    let mut s = mem(&k, CrashStore::default()).expect("open");
    s.sign(&k, &intent(Kind::Vote, 1796)).expect("sign");
    s.sign(&k, &intent(Kind::Seal, 1800)).expect("sign");
    // reserved and never signed: burned by the restore, as a signer's open burns it
    s.reserve(&intent(Kind::Timeout, 1801)).expect("reserve");
    let backup = s.store().crash(0).durable;
    // no chain floor: refused, nothing returned
    assert_eq!(
        restore_bytes(&backup, LEAN, &pk, RULE, Some((1, 255)), None),
        Err(Refusal::NoChainFloor)
    );
    // the same bytes as the restore of a signer with the key
    let (out, a) = restore_bytes(
        &backup,
        LEAN,
        &pk,
        RULE,
        Some((1, 255)),
        Some(ChainFloor(1810)),
    )
    .expect("restore");
    let via_key = LeafLog::restore_store(
        CrashStore {
            durable: backup.clone(),
            pending: Vec::new(),
        },
        &k,
        LEAN,
        RULE,
        Some(ChainFloor(1810)),
    )
    .expect("restore with key");
    assert_eq!(out, via_key.store().crash(0).durable);
    assert_eq!(
        (a.floor, a.last_round, a.burned),
        (Some(1810), Some(1801), 1)
    );
    // a signer on the restored log refuses every round up to the floor plus one, after a restart too
    let mut r = mem(
        &k,
        CrashStore {
            durable: out.clone(),
            pending: Vec::new(),
        },
    )
    .expect("open restored");
    for kind in Kind::ALL {
        for round in [1796, 1805, 1810, 1811] {
            assert_eq!(
                r.sign(&k, &intent(kind, round)),
                Err(Refusal::BelowRestoreFloor),
                "{kind:?} {round}"
            );
        }
    }
    assert!(r.sign(&k, &intent(Kind::Vote, 1812)).is_ok());
    // a chain floor below what the backup recorded does not lower the floor
    let (_, a) = restore_bytes(
        &backup,
        LEAN,
        &pk,
        RULE,
        Some((1, 255)),
        Some(ChainFloor(1)),
    )
    .expect("restore");
    assert_eq!(a.floor, Some(1801));
    // the backup is left as it was, and a log that is not this key's, torn, or out of range is refused
    let other_pk = lean(0x71, 255).public_key();
    assert_eq!(
        restore_bytes(
            &backup,
            LEAN,
            &other_pk,
            RULE,
            Some((1, 255)),
            Some(ChainFloor(1))
        ),
        Err(Refusal::WrongKey)
    );
    assert_eq!(
        restore_bytes(
            &backup,
            LEAN,
            &pk,
            RULE,
            Some((40, 255)),
            Some(ChainFloor(1))
        ),
        Err(Refusal::KeyRange)
    );
    assert!(restore_bytes(
        &backup[..backup.len() - 3],
        LEAN,
        &pk,
        RULE,
        Some((1, 255)),
        Some(ChainFloor(1))
    )
    .is_err());
    assert!(restore_bytes(&[], LEAN, &pk, RULE, None, Some(ChainFloor(1))).is_err());
}

/// Counts directory syncs. An empty load is a file left by a create that died before the
/// directory entry was synced.
#[derive(Clone, Debug, Default)]
struct DirCount {
    inner: CrashStore,
    dir_syncs: u32,
}

impl LogStore for DirCount {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        self.inner.load()
    }
    fn append(&mut self, b: &[u8]) -> std::io::Result<()> {
        self.inner.append(b)
    }
    fn sync(&mut self) -> std::io::Result<()> {
        self.inner.sync()
    }
    fn sync_dir(&mut self) -> std::io::Result<()> {
        self.dir_syncs += 1;
        Ok(())
    }
}

/// A create that died after the file existed and before its directory sync: the next open writes
/// the header and syncs the directory. A log that already holds bytes does not. The count is the
/// test store's; [`FileStore`] runs the same call on a real empty file.
#[test]
fn an_interrupted_create_syncs_the_directory() {
    let k = lean(0x50, 63);
    let log = LeafLog::open_store(DirCount::default(), &k, LEAN, RULE).expect("open");
    assert_eq!(
        log.store().dir_syncs,
        1,
        "an empty log syncs its directory when the header is written"
    );
    let kept = log.store().inner.crash(0);
    assert!(!kept.durable.is_empty(), "the header was stored");
    let again = LeafLog::open_store(
        DirCount {
            inner: kept,
            dir_syncs: 0,
        },
        &k,
        LEAN,
        RULE,
    )
    .expect("reopen");
    assert_eq!(
        again.store().dir_syncs,
        0,
        "a log that already has bytes does not sync the directory"
    );

    let dir = scratch();
    let path = dir.path().join("pq-leaf.log");
    std::fs::File::create(&path).expect("empty file left by the interrupted create");
    let opened = LeafLog::open(&path, &k, LEAN, RULE).expect("file open");
    assert_eq!(opened.records(), 0);
    let text = std::fs::read(&path).expect("read");
    assert!(
        text.starts_with(b"H "),
        "the header was written into the empty file"
    );
    drop(opened);
    let reopened = LeafLog::open(&path, &k, LEAN, RULE).expect("reopen file");
    assert_eq!(reopened.records(), 0);
}

#[test]
fn eip8559_export_import_enforces_monotonic_refusal_and_exported_halt() {
    let dir = scratch();
    let path = dir.path().join("pq-leaf.log");
    let key = lean(0x61, 63);
    let chain_root = alloy_primitives::B256::repeat_byte(0x55);

    let mut log = LeafLog::open(&path, &key, LEAN, RULE).expect("open");
    let i1 = intent(Kind::Vote, R0 + 1);
    let s1 = log.reserve(&i1).expect("reserve i1");
    // Export includes recorded leaf s1 and PoP leaf 0, and halts further signing.
    let doc = log.export_interchange(chain_root, true).expect("export");
    let ranges = doc.ranges_for_pubkey(&key.public_key());
    assert!(crate::interchange::contains_leaf(&ranges, 0));
    assert!(crate::interchange::contains_leaf(&ranges, s1));

    let i2 = intent(Kind::Vote, R0 + 2);
    assert_eq!(log.reserve(&i2), Err(Refusal::Exported));

    // Import into a fresh log on another host refuses any leaf inside the imported range.
    let dir2 = scratch();
    let path2 = dir2.path().join("pq-leaf.log");
    let mut log2 = LeafLog::open(&path2, &key, LEAN, RULE).expect("open2");
    assert_eq!(
        log2.import_interchange(&doc, alloy_primitives::B256::repeat_byte(0x99)),
        Err(Refusal::Interchange)
    );
    log2.import_interchange(&doc, chain_root).expect("import");
    assert_eq!(log2.reserve(&i1), Err(Refusal::LeafImported));
    // A leaf outside the imported range succeeds.
    assert!(log2.reserve(&i2).is_ok());

    // Monotonicity: importing an empty doc never clears previously imported leaf s1.
    let empty_doc = crate::interchange::Interchange::single_key(chain_root, key.public_key(), &[]);
    log2.import_interchange(&empty_doc, chain_root)
        .expect("import empty");
    assert_eq!(log2.reserve(&i1), Err(Refusal::LeafImported));
}
