//! B0 candidate 1: leanXMSS at leanVM `c61a17c4` (release tag `bindings-v0.23.0-beta.3`).
//! Every key is a pruned key over a small leaf range: its public key is NOT the specification
//! key, and the full 2^32-leaf key build is reported as blocked, not run.

mod common;

use common::*;
use lean_xmss::{
    LeanXmssExpandedSecretKey, LeanXmssPublicKey, LeanXmssSignature, PUB_KEY_SIZE, SIG_SIZE, sign,
    verify,
};
use pq_lab_b0::*;
use std::time::Instant;

const LEAVES: u32 = 64;

struct Lean {
    sk: LeanXmssExpandedSecretKey,
    pk: LeanXmssPublicKey,
}

impl Lean {
    fn new(seed: u8) -> Self {
        let sk = LeanXmssExpandedSecretKey::pruned(&[seed; 32], 0..=LEAVES - 1)
            .expect("non-empty range");
        let pk = sk.public_key();
        Lean { sk, pk }
    }
}

impl PqScheme for Lean {
    const NAME: &'static str = "leanXMSS";
    const STATEFUL: bool = true;
    fn key_range(&self) -> (u32, u32) {
        (
            *self.sk.leaf_indices().start(),
            *self.sk.leaf_indices().end(),
        )
    }
    fn pk_bytes(&self) -> Vec<u8> {
        self.pk.to_bytes().to_vec()
    }
    fn pq_sign(&self, leaf: u32, m: &Msg36, _kind: Kind) -> Vec<u8> {
        sign(&self.sk, m, leaf).to_bytes().to_vec()
    }
    fn pq_verify(&self, m: &Msg36, _kind: Kind, sig: &[u8]) -> Option<Option<u32>> {
        let arr: &[u8; SIG_SIZE] = sig.try_into().ok()?;
        let s = LeanXmssSignature::from_bytes(arr);
        verify(&self.pk, m, &s).then_some(Some(s.leaf_index()))
    }
}

fn validators(n: u8) -> Vec<Validator<Lean>> {
    (0..n)
        .map(|i| Validator {
            pq: Lean::new(0x50 + i),
            ec: Classical::from_seed(0x70 + i),
        })
        .collect()
}

#[test]
fn b0_leanxmss_common_cases() {
    typed_message_kat();
    timeout_slot_kat();
    run_all(&validators(108), "leanxmss");
}

/// Crash between the durable record and the signature, in a real child process (abort).
#[test]
fn b0_leanxmss_process_abort_recovery() {
    let v = validators(1);
    let it = base_intent(Kind::Vote, 1796);
    if let Ok(path) = std::env::var("B0_CRASH_CHILD") {
        let mut s = DurableSigner::open(&v[0].pq, &v[0].ec, RULE3, std::path::Path::new(&path))
            .expect("open");
        s.reserve(&it).expect("reserve");
        std::process::abort();
    }
    let dir = scratch("abort");
    let path = dir.path().join("signer.log");
    let st = std::process::Command::new(std::env::current_exe().expect("exe"))
        .args([
            "b0_leanxmss_process_abort_recovery",
            "--exact",
            "--test-threads=1",
        ])
        .env("B0_CRASH_CHILD", &path)
        .status()
        .expect("spawn child");
    assert!(!st.success(), "child must abort");
    let mut s = DurableSigner::open(&v[0].pq, &v[0].ec, RULE3, &path).expect("reopen after abort");
    assert_eq!(s.records(), 1, "the record survived the abort");
    let other = Intent {
        payload: [0x55; 32],
        ..it
    };
    assert_eq!(
        s.sign(&other),
        Err(Refusal::LeafUsedForOtherMessage),
        "no leaf reuse after restart"
    );
    assert_eq!(
        s.sign(&it),
        Err(Refusal::Burned),
        "a record with no signature burns its leaf"
    );
    println!("B0 leanxmss abort: record survived, other message refused, same message burned");
}

/// Key setup recovery: the expanded-key cache round-trips to the same key and signatures.
#[test]
fn b0_leanxmss_key_cache_recovery() {
    let seed = [0x5a; 32];
    let sk = LeanXmssExpandedSecretKey::pruned(&seed, 0..=255).expect("key");
    let pk = sk.public_key();
    let cache = sk.cache_to_bytes();
    let back =
        LeanXmssExpandedSecretKey::from_cache_bytes(&seed, &pk, &cache).expect("cache loads");
    let m = base_intent(Kind::Vote, 1791).msg36();
    assert_eq!(sign(&sk, &m, 4).to_bytes(), sign(&back, &m, 4).to_bytes());
    assert!(
        LeanXmssExpandedSecretKey::from_cache_bytes(&[0x5b; 32], &pk, &cache).is_none_or(|k| k
            .public_key()
            .to_bytes()
            != pk.to_bytes()
            || sign(&k, &m, 4).to_bytes() != sign(&sk, &m, 4).to_bytes())
    );
    println!(
        "B0 leanxmss key cache: {} bytes for 256 leaves; reload gives identical signatures",
        cache.len()
    );
}

/// Measurements. Sizes are measured; times are one-host lab timings; no bound is asserted.
#[test]
fn b0_leanxmss_measure() {
    if cfg!(debug_assertions) {
        println!("B0 leanxmss measure: release build only (timings)");
        return;
    }
    let v = validators(1);
    let m = base_intent(Kind::Vote, 1791).msg36();
    let sig = v[0].pq.pq_sign(4, &m, Kind::Vote);
    assert_eq!((PUB_KEY_SIZE, SIG_SIZE, sig.len()), (36, 1894, 1894));
    let n = 50u32;
    let t = Instant::now();
    let sigs: Vec<_> = (1..=n)
        .map(|l| v[0].pq.pq_sign(l, &m, Kind::Vote))
        .collect();
    let sign_us = t.elapsed().as_micros() / u128::from(n);
    let t = Instant::now();
    for s in &sigs {
        assert!(v[0].pq.pq_verify(&m, Kind::Vote, s).is_some());
    }
    let verify_us = t.elapsed().as_micros() / u128::from(n);
    let mut keygen = String::new();
    for log in [10u32, 14, 16] {
        let t = Instant::now();
        let k = LeanXmssExpandedSecretKey::pruned(&[1; 32], 0..=(1u32 << log) - 1).expect("key");
        keygen.push_str(&format!("keygen_2^{log}_ms\t{}\n", t.elapsed().as_millis()));
        assert_eq!(k.leaf_indices().count(), 1 << log);
    }
    let w = wire(sig.len());
    let body = format!(
        "candidate\tleanXMSS\npk_bytes\t{}\nsig_bytes\t{}\nsign_us_mean\t{sign_us}\nverify_us_mean\t{verify_us}\n{keygen}vote\t{}\ntimeout\t{}\nqc73\t{}\nqc108\t{}\ntc73\t{}\nextra108\t{}\n",
        PUB_KEY_SIZE,
        sig.len(),
        w.vote,
        w.timeout,
        w.qc73,
        w.qc108,
        w.tc73,
        w.extra108
    );
    print!("{body}");
    receipt("leanxmss-measure", &body);
}

/// Crash between the durable record and the signature, in a real child process (abort): round-only-timeout.
#[test]
fn b0_leanxmss_round_only_timeout_process_abort_recovery() {
    let v = validators(1);
    let (_, it, other) = abort_intents(&v[0])
        .into_iter()
        .find(|c| c.0 == "round-only-timeout")
        .expect("case");
    process_abort_case(
        "b0_leanxmss_round_only_timeout_process_abort_recovery",
        &v[0],
        it,
        other,
    );
    println!(
        "B0 leanxmss abort (round-only-timeout): record survived, other message refused, same message burned"
    );
}

/// Crash between the durable record and the signature, in a real child process (abort): pop.
#[test]
fn b0_leanxmss_pop_process_abort_recovery() {
    let v = validators(1);
    let (_, it, other) = abort_intents(&v[0])
        .into_iter()
        .find(|c| c.0 == "pop")
        .expect("case");
    process_abort_case("b0_leanxmss_pop_process_abort_recovery", &v[0], it, other);
    println!(
        "B0 leanxmss abort (pop): record survived, other message refused, same message burned"
    );
}

/// Crash after the signature is durable, before it returns (real child process): proof of possession.
#[test]
fn b0_leanxmss_pop_sign_abort_resend() {
    let v = validators(1);
    sign_abort_pop("b0_leanxmss_pop_sign_abort_resend", &v[0]);
    println!("B0 leanxmss sign-abort (pop): resend carries the stored signature");
}

/// Crash after the signature is durable, before it returns (real child process): round-only
/// timeout, resent from the other side of an epoch change.
#[test]
fn b0_leanxmss_round_only_sign_abort_resend() {
    let v = validators(1);
    sign_abort_round_only("b0_leanxmss_round_only_sign_abort_resend", &v[0]);
    println!("B0 leanxmss sign-abort (round-only timeout): resend carries the stored signature");
}

// ---- the shared corpus conformance/pq-sig/leanxmss.tsv ----

const CORPUS: &str = "../../../conformance/pq-sig/leanxmss.tsv";
const HEADER: &str =
    "# id\tkind\tround\tsigner\tpk_hex\tmsg36_hex\titem_hex\tleaf\tprim\tpq\thybrid\tnote";

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Vote => "vote",
        Kind::Timeout => "timeout",
        Kind::Seal => "seal",
        Kind::Pop => "pop",
    }
}

struct Row {
    id: &'static str,
    i: Intent,
    m: Msg36,
    pk: Vec<u8>,
    item: Vec<u8>,
    prim: bool,
    pq: bool,
    hybrid: bool,
    note: &'static str,
}

impl Row {
    /// The leaf the stride-3 rule assigns to the row's kind and round; `-` when it refuses.
    fn leaf(&self) -> String {
        RULE3
            .leaf(&self.i)
            .map_or_else(|_| "-".to_string(), |l| l.to_string())
    }

    fn line(&self, signer: &[u8; 20]) -> String {
        let v = |b| if b { "accept" } else { "reject" };
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.id,
            kind_name(self.i.kind),
            self.i.round,
            hexs(signer),
            hexs(&self.pk),
            hexs(&self.m),
            hexs(&self.item),
            self.leaf(),
            v(self.prim),
            v(self.pq),
            v(self.hybrid),
            self.note
        )
    }
}

/// The rows, from fixed seeds. leanXMSS signing is deterministic and the ECDSA half is RFC 6979, so
/// a rebuild is byte for byte the committed file. Row keys are pruned over leaves 0 to 63.
fn corpus_rows() -> ([u8; 20], Vec<Row>) {
    let (k0, k1) = (Lean::new(0x60), Lean::new(0x61));
    let (pk0, pk1) = (k0.pk_bytes(), k1.pk_bytes());
    let (ec0, ec1) = (Classical::from_seed(0x70), Classical::from_seed(0x71));
    let signer = eth_address(ec0.0.verifying_key());
    let sig = |i: &Intent, leaf: u32| k0.pq_sign(leaf, &i.msg36(), i.kind);
    let leaf = |i: &Intent| RULE3.leaf(i).expect("the rule assigns a leaf");
    let item = |e: &[u8], p: &[u8]| [e, p].concat();
    let mut rows = vec![];
    let mut push = |id, i: Intent, m: Msg36, pk: &[u8], it: Vec<u8>, v: [bool; 3], note| {
        rows.push(Row {
            id,
            i,
            m,
            pk: pk.to_vec(),
            item: it,
            prim: v[0],
            pq: v[1],
            hybrid: v[2],
            note,
        })
    };
    const OK: [bool; 3] = [true, true, true];
    const PRIM: [bool; 3] = [true, false, false];
    const PQ: [bool; 3] = [true, true, false];
    const NO: [bool; 3] = [false, false, false];
    let iv = base_intent(Kind::Vote, 1791);
    let it = base_intent(Kind::Timeout, 1791);
    let is = base_intent(Kind::Seal, 1792);
    for (id, i, note) in [
        ("V01-vote", iv, "valid item at the rule's leaf 4"),
        ("V02-timeout", it, "valid item at the rule's leaf 5"),
        ("V03-seal", is, "valid item at the rule's leaf 9"),
    ] {
        push(
            id,
            i,
            i.msg36(),
            &pk0,
            item(&ec0.sign(&i), &sig(&i, leaf(&i))),
            OK,
            note,
        );
    }
    let ev = ec0.sign(&iv);
    let good = sig(&iv, leaf(&iv));
    assert_eq!(
        good,
        sig(&iv, leaf(&iv)),
        "leanXMSS signing is deterministic"
    );
    let flip = |mut v: Vec<u8>, at: usize| {
        v[at] ^= 0x01;
        v
    };
    let m = iv.msg36();
    push(
        "N01-leaf-not-the-rule",
        iv,
        m,
        &pk0,
        item(&ev, &sig(&iv, 5)),
        PRIM,
        "the signature verifies at leaf 5; the rule gives leaf 4",
    );
    push(
        "N02-leaf-zero",
        iv,
        m,
        &pk0,
        item(&ev, &sig(&iv, 0)),
        PRIM,
        "a vote at leaf 0, the proof-of-possession leaf",
    );
    let mut moved = good.clone();
    moved[..4].copy_from_slice(&5u32.to_le_bytes());
    push(
        "N03-leaf-index-field-changed",
        iv,
        m,
        &pk0,
        item(&ev, &moved),
        NO,
        "V01's signature with its leaf index field set to 5",
    );
    for (id, at, note) in [
        ("N04-pq-flip-randomizer", 4, "first randomizer byte flipped"),
        (
            "N05-pq-flip-chain",
            good.len() / 2,
            "a chain value bit flipped",
        ),
        (
            "N06-pq-flip-path",
            good.len() - 1,
            "last path node bit flipped",
        ),
    ] {
        push(
            id,
            iv,
            m,
            &pk0,
            item(&ev, &flip(good.clone(), at)),
            NO,
            note,
        );
    }
    push(
        "N07-ecdsa-flip",
        iv,
        m,
        &pk0,
        item(&flip(ev.to_vec(), 10), &good),
        PQ,
        "one half valid: the ECDSA half is not the signer's",
    );
    let other = base_intent(Kind::Vote, 1792);
    push(
        "N08-pq-other-message",
        iv,
        m,
        &pk0,
        item(&ev, &sig(&other, leaf(&iv))),
        NO,
        "one half valid: the leanXMSS half signs round 1792 at leaf 4",
    );
    push(
        "N09-ecdsa-other-key",
        iv,
        m,
        &pk0,
        item(&ec1.sign(&iv), &good),
        PQ,
        "one half valid: the ECDSA half recovers another address",
    );
    push(
        "N10-item-short",
        iv,
        m,
        &pk0,
        item(&ev, &good[..good.len() - 1]),
        NO,
        "1,958-byte item",
    );
    let mut long = good.clone();
    long.push(0);
    push(
        "N11-item-long",
        iv,
        m,
        &pk0,
        item(&ev, &long),
        NO,
        "1,960-byte item",
    );
    // a timeout message signed at the vote's leaf and offered as a vote: only the trailer refuses it
    push(
        "N12-trailer-of-another-kind",
        iv,
        it.msg36(),
        &pk0,
        item(&ec0.sign(&it), &sig(&it, leaf(&iv))),
        PRIM,
        "the message trailer names a timeout; the leanXMSS bytes alone verify at leaf 4",
    );
    push(
        "N13-other-public-key",
        iv,
        m,
        &pk1,
        item(&ev, &good),
        NO,
        "the key row holds another leanXMSS key",
    );
    push(
        "N14-pq-all-zero",
        iv,
        m,
        &pk0,
        item(&ev, &vec![0; good.len()]),
        NO,
        "1,894 zero bytes",
    );
    for (id, o, note) in [
        (
            "N15-wrong-chain",
            Intent {
                chain_id: iv.chain_id + 1,
                ..iv
            },
            "both halves sign another chain id at leaf 4",
        ),
        (
            "N16-wrong-epoch",
            Intent {
                epoch: iv.epoch + 1,
                ..iv
            },
            "both halves sign another epoch at leaf 4",
        ),
        (
            "N17-wrong-fork",
            Intent {
                fork_id: iv.fork_id + 1,
                ..iv
            },
            "both halves sign another fork id at leaf 4",
        ),
    ] {
        push(
            id,
            iv,
            m,
            &pk0,
            item(&ec0.sign(&o), &sig(&o, leaf(&iv))),
            NO,
            note,
        );
    }
    let early = base_intent(Kind::Vote, R_F - 1);
    push(
        "N18-round-before-origin",
        early,
        early.msg36(),
        &pk0,
        item(&ec0.sign(&early), &sig(&early, 1)),
        PRIM,
        "round 1789 is before the key's first round: the rule assigns no leaf",
    );
    (signer, rows)
}

/// The verdicts every client gives one row: `prim` the leanXMSS primitive alone over the
/// 36-byte message (the answer an independent verifier of the primitive must give); `pq` the
/// trailer names the kind, the primitive passes and the carried leaf is the rule's leaf; `hybrid`
/// the item is exactly 65 + 1,894 bytes, its ECDSA half recovers the signer from the first 32
/// message bytes, and `pq` holds.
fn corpus_verdict(
    kind: Kind,
    signer: &[u8],
    pk: &[u8],
    m: &Msg36,
    it: &[u8],
    leaf: Option<u32>,
) -> (bool, bool, bool) {
    let pq = it.get(65..).unwrap_or(&[]);
    let carried = <&[u8; PUB_KEY_SIZE]>::try_from(pk)
        .ok()
        .zip(<&[u8; SIG_SIZE]>::try_from(pq).ok())
        .and_then(|(k, s)| {
            let s = LeanXmssSignature::from_bytes(s);
            verify(&LeanXmssPublicKey::from_bytes(k), m, &s).then_some(s.leaf_index())
        });
    let prim = carried.is_some();
    let pq_ok = trailer_ok(m, kind) && leaf.is_some() && carried == leaf;
    let ec_ok = it.len() == 65 + SIG_SIZE
        && k256::ecdsa::Signature::from_slice(&it[..64])
            .ok()
            .zip(k256::ecdsa::RecoveryId::from_byte(it[64]))
            .and_then(|(s, r)| {
                k256::ecdsa::VerifyingKey::recover_from_prehash(&m[..32], &s, r).ok()
            })
            .is_some_and(|vk| eth_address(&vk) == signer);
    (prim, pq_ok, pq_ok && ec_ok)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Rebuilds the corpus and compares it with the committed file (`B0_UPDATE_KAT=1` rewrites it), then
/// runs every committed row through the verdict rule.
#[test]
fn b0_leanxmss_shared_corpus() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CORPUS);
    let (signer, rows) = corpus_rows();
    for r in &rows {
        assert_eq!(
            corpus_verdict(
                r.i.kind,
                &signer,
                &r.pk,
                &r.m,
                &r.item,
                RULE3.leaf(&r.i).ok()
            ),
            (r.prim, r.pq, r.hybrid),
            "{}: the verdict is not the expected one",
            r.id
        );
    }
    let got: String = std::iter::once(HEADER.to_string())
        .chain(rows.iter().map(|r| r.line(&signer)))
        .map(|l| l + "\n")
        .collect();
    if std::env::var("B0_UPDATE_KAT").is_ok() {
        std::fs::write(&path, &got).expect("write corpus");
    }
    let want = std::fs::read_to_string(&path).expect("conformance/pq-sig/leanxmss.tsv");
    assert_eq!(got, want, "the corpus drifted from its generator");
    let mut n = [0usize; 3];
    for l in want.lines().filter(|l| !l.starts_with('#')) {
        let c: Vec<&str> = l.split('\t').collect();
        assert_eq!(c.len(), 12, "{l:.40}");
        let kind = Kind::ALL
            .into_iter()
            .find(|k| kind_name(*k) == c[1])
            .expect("kind");
        let leaf = (c[7] != "-").then(|| c[7].parse::<u32>().expect("leaf"));
        let m: Msg36 = unhex(c[5]).try_into().expect("36-byte message");
        let v = corpus_verdict(kind, &unhex(c[3]), &unhex(c[4]), &m, &unhex(c[6]), leaf);
        let want = |s: &str| s == "accept";
        assert_eq!(v, (want(c[8]), want(c[9]), want(c[10])), "{}", c[0]);
        n[0] += usize::from(v.0);
        n[1] += usize::from(v.1);
        n[2] += usize::from(v.2);
    }
    let body = format!(
        "corpus\tconformance/pq-sig/leanxmss.tsv\nrows\t{}\nprim_accept\t{}\npq_accept\t{}\nhybrid_accept\t{}\n",
        rows.len(),
        n[0],
        n[1],
        n[2]
    );
    print!("B0 leanxmss shared corpus:\n{body}");
    receipt("leanxmss-corpus", &body);
}
