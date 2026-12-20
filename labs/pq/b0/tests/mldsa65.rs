//! B0 candidate 2: ML-DSA-65, signed by `fips204` 0.5.0 (hedged, with the kind's context
//! string) and cross-verified by `ml-dsa` 0.1.2. ML-DSA-44 is not a candidate.

mod common;

use common::*;
use fips204::ml_dsa_65 as f;
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use pq_lab_b0::*;
use std::time::Instant;

struct Mldsa {
    sk: f::PrivateKey,
    pk: f::PublicKey,
}

impl Mldsa {
    fn new(seed: u8) -> Self {
        let (pk, sk) = f::KG::keygen_from_seed(&[seed; 32]);
        Mldsa { sk, pk }
    }
    /// The second implementation: `ml-dsa` 0.1.2 must agree with `fips204` on every verdict.
    fn cross_verify(&self, m: &Msg36, kind: Kind, sig: &[u8]) -> bool {
        let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&self.pk.clone().into_bytes().into());
        let Ok(enc) = EncodedSignature::<MlDsa65>::try_from(sig) else {
            return false;
        };
        ml_dsa::Signature::<MlDsa65>::decode(&enc)
            .is_some_and(|s| vk.verify_with_context(m, kind.tag(), &s))
    }
}

impl PqScheme for Mldsa {
    const NAME: &'static str = "ML-DSA-65";
    const STATEFUL: bool = false;
    fn key_range(&self) -> (u32, u32) {
        (0, u32::MAX)
    }
    fn pk_bytes(&self) -> Vec<u8> {
        self.pk.clone().into_bytes().to_vec()
    }
    fn pq_sign(&self, _leaf: u32, m: &Msg36, kind: Kind) -> Vec<u8> {
        self.sk.try_sign(m, kind.tag()).expect("sign").to_vec()
    }
    fn pq_verify(&self, m: &Msg36, kind: Kind, sig: &[u8]) -> Option<Option<u32>> {
        let arr: &[u8; f::SIG_LEN] = sig.try_into().ok()?;
        let a = self.pk.verify(m, arr, kind.tag());
        assert_eq!(
            a,
            self.cross_verify(m, kind, sig),
            "fips204 and ml-dsa disagree"
        );
        a.then_some(None)
    }
}

fn validators(n: u8) -> Vec<Validator<Mldsa>> {
    (0..n)
        .map(|i| Validator {
            pq: Mldsa::new(0x60 + i),
            ec: Classical::from_seed(0x70 + i),
        })
        .collect()
}

#[test]
fn b0_mldsa65_common_cases() {
    typed_message_kat();
    timeout_slot_kat();
    run_all(&validators(108), "mldsa65");
}

/// Context strings: a vote signature under the timeout context is rejected by both libraries.
#[test]
fn b0_mldsa65_context_binding() {
    let v = Mldsa::new(0x61);
    let m = base_intent(Kind::Vote, 1791).msg36();
    let sig = v.pq_sign(0, &m, Kind::Vote);
    assert!(v.pq_verify(&m, Kind::Vote, &sig).is_some());
    assert!(v.pq_verify(&m, Kind::Timeout, &sig).is_none());
    assert!(!v.cross_verify(&m, Kind::Seal, &sig));
    // Hedged signing: two signatures of one message differ, and both verify.
    let sig2 = v.pq_sign(0, &m, Kind::Vote);
    assert_ne!(sig, sig2);
    assert!(v.pq_verify(&m, Kind::Vote, &sig2).is_some());
    println!(
        "B0 mldsa65 context: cross-context rejected by both libraries; hedged signatures differ and verify"
    );
}

#[test]
fn b0_mldsa65_measure() {
    if cfg!(debug_assertions) {
        println!("B0 mldsa65 measure: release build only (timings)");
        return;
    }
    let v = Mldsa::new(0x61);
    let m = base_intent(Kind::Vote, 1791).msg36();
    let n = 50u32;
    let t = Instant::now();
    let sigs: Vec<_> = (0..n).map(|_| v.pq_sign(0, &m, Kind::Vote)).collect();
    let sign_us = t.elapsed().as_micros() / u128::from(n);
    let t = Instant::now();
    for s in &sigs {
        let arr: &[u8; f::SIG_LEN] = s.as_slice().try_into().expect("len");
        assert!(v.pk.verify(&m, arr, Kind::Vote.tag()));
    }
    let verify_us = t.elapsed().as_micros() / u128::from(n);
    let t = Instant::now();
    let _ = Mldsa::new(0x62);
    let keygen_us = t.elapsed().as_micros();
    let pk = v.pk_bytes().len();
    assert_eq!((pk, sigs[0].len()), (1952, 3309));
    let w = wire(sigs[0].len());
    let c = wire(0);
    let body = format!(
        "candidate\tML-DSA-65\npk_bytes\t{pk}\nsig_bytes\t{}\nsign_us_mean\t{sign_us}\nverify_us_mean\t{verify_us}\nkeygen_us\t{keygen_us}\nvote\t{}\ntimeout\t{}\nqc73\t{}\nqc108\t{}\ntc73\t{}\nextra108\t{}\nclassical_vote\t{}\nclassical_timeout\t{}\nclassical_qc73\t{}\nclassical_qc108\t{}\nclassical_tc73\t{}\nclassical_extra108\t{}\n",
        sigs[0].len(),
        w.vote,
        w.timeout,
        w.qc73,
        w.qc108,
        w.tc73,
        w.extra108,
        c.vote,
        c.timeout,
        c.qc73,
        c.qc108,
        c.tc73,
        c.extra108
    );
    print!("{body}");
    receipt("mldsa65-measure", &body);
}

// ---- the reverse direction: `ml-dsa` signs (hedged), `fips204` verifies ----

/// ML-DSA.Sign with an explicit 32-byte `rnd` (FIPS 204 Algorithm 2): pure mode, so
/// M' = 0x00 || len(ctx) || ctx || M. `rnd` = 0 is the deterministic variant; any other `rnd` is
/// one hedged signature. The node's `MlDsaKey` draws `rnd` from the operating system instead.
fn ml_sign(
    sk: &ml_dsa::ExpandedSigningKey<MlDsa65>,
    m: &[u8],
    ctx: &[u8],
    rnd: [u8; 32],
) -> Vec<u8> {
    let len = [u8::try_from(ctx.len()).expect("context below 256 bytes")];
    sk.sign_internal(&[&[0u8], &len, ctx, m], &rnd.into())
        .encode()
        .to_vec()
}

/// `ml-dsa` 0.1.2 signs hedged with the kind's context; `fips204` 0.5.0 verifies and `ml-dsa`
/// must agree on every verdict. The key pair comes from one seed in both libraries.
struct MldsaRev {
    sk: ml_dsa::ExpandedSigningKey<MlDsa65>,
    pk: f::PublicKey,
    ctr: std::cell::Cell<u64>,
}

impl MldsaRev {
    fn new(seed: u8) -> Self {
        let sk = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_seed(&[seed; 32].into());
        let (pk, _) = f::KG::keygen_from_seed(&[seed; 32]);
        assert_eq!(
            sk.verifying_key().encode().as_slice(),
            pk.clone().into_bytes().as_slice(),
            "the two libraries derive another public key from one seed"
        );
        MldsaRev {
            sk,
            pk,
            ctr: std::cell::Cell::new(0),
        }
    }
}

impl PqScheme for MldsaRev {
    const NAME: &'static str = "ML-DSA-65 (ml-dsa signs, fips204 verifies)";
    const STATEFUL: bool = false;
    fn key_range(&self) -> (u32, u32) {
        (0, u32::MAX)
    }
    fn pk_bytes(&self) -> Vec<u8> {
        self.pk.clone().into_bytes().to_vec()
    }
    fn pq_sign(&self, _leaf: u32, m: &Msg36, kind: Kind) -> Vec<u8> {
        let n = self.ctr.get() + 1;
        self.ctr.set(n);
        ml_sign(&self.sk, m, kind.tag(), keccak(&n.to_be_bytes()))
    }
    fn pq_verify(&self, m: &Msg36, kind: Kind, sig: &[u8]) -> Option<Option<u32>> {
        let a = sig
            .try_into()
            .is_ok_and(|arr: &[u8; f::SIG_LEN]| self.pk.verify(m, arr, kind.tag()));
        let vk = self.sk.verifying_key();
        let b = EncodedSignature::<MlDsa65>::try_from(sig)
            .ok()
            .and_then(|e| ml_dsa::Signature::<MlDsa65>::decode(&e))
            .is_some_and(|s| vk.verify_with_context(m, kind.tag(), &s));
        assert_eq!(a, b, "fips204 and ml-dsa disagree (reverse direction)");
        a.then_some(None)
    }
}

/// The full common-case matrix again with the signing and verifying libraries swapped.
#[test]
fn b0_mldsa65_reverse_common_cases() {
    let v: Vec<_> = (0..108u8)
        .map(|i| Validator {
            pq: MldsaRev::new(0x60 + i),
            ec: Classical::from_seed(0x70 + i),
        })
        .collect();
    run_all(&v, "mldsa65-reverse");
}

/// The explicit-`rnd` path is ML-DSA.Sign: with `rnd` = 0 it is byte for byte `sign_deterministic`.
#[test]
fn b0_mldsa65_rnd_zero_is_the_deterministic_signature() {
    let sk = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_seed(&[0x61; 32].into());
    let m = base_intent(Kind::Vote, 1791).msg36();
    let det = sk.sign_deterministic(&m, Kind::Vote.tag()).expect("sign");
    assert_eq!(
        ml_sign(&sk, &m, Kind::Vote.tag(), [0; 32]),
        det.encode().to_vec()
    );
}

// ---- the shared corpus conformance/pq-sig/mldsa65.tsv ----

const CORPUS: &str = "../../../conformance/pq-sig/mldsa65.tsv";
const HEADER: &str = "# id\tkind\tctx_hex\tsigner\tpk_hex\tmsg36_hex\titem_hex\tpq\thybrid\tnote";
/// ML-DSA-65: omega = 55 hint slots, k = 6 polynomials, c-tilde = 48 bytes (FIPS 204 Table 1).
const OMEGA: usize = 55;
const K: usize = 6;
const CT: usize = 48;

fn kind_name(k: Kind) -> &'static str {
    match k {
        Kind::Vote => "vote",
        Kind::Timeout => "timeout",
        Kind::Seal => "seal",
        Kind::Pop => "pop",
    }
}

fn address(vk: &k256::ecdsa::VerifyingKey) -> [u8; 20] {
    let p = vk.to_encoded_point(false);
    let h = keccak(&p.as_bytes()[1..]);
    h[12..].try_into().expect("20 bytes")
}

struct Row {
    id: &'static str,
    kind: Kind,
    signer: [u8; 20],
    pk: Vec<u8>,
    m: Msg36,
    item: Vec<u8>,
    pq: bool,
    hybrid: bool,
    note: &'static str,
}

impl Row {
    fn line(&self) -> String {
        let v = |b| if b { "accept" } else { "reject" };
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.id,
            kind_name(self.kind),
            hexs(self.kind.tag()),
            hexs(&self.signer),
            hexs(&self.pk),
            hexs(&self.m),
            hexs(&self.item),
            v(self.pq),
            v(self.hybrid),
            self.note
        )
    }
}

/// The rows, rebuilt from fixed seeds: deterministic ECDSA (RFC 6979) and ML-DSA with a `rnd`
/// derived from the row id, so a rebuild is byte for byte the committed file.
fn corpus_rows() -> Vec<Row> {
    let sk0 = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_seed(&[0x60; 32].into());
    let sk1 = ml_dsa::ExpandedSigningKey::<MlDsa65>::from_seed(&[0x61; 32].into());
    let pk0 = sk0.verifying_key().encode().to_vec();
    let pk1 = sk1.verifying_key().encode().to_vec();
    let (ec0, ec1) = (Classical::from_seed(0x70), Classical::from_seed(0x71));
    let a0 = address(ec0.0.verifying_key());
    let rnd = |id: &str| keccak(id.as_bytes());
    let pq = |i: &Intent, ctx: &[u8], id: &str| ml_sign(&sk0, &i.msg36(), ctx, rnd(id));
    let item = |e: &[u8], p: &[u8]| [e, p].concat();
    let mut rows = vec![];
    let mut extra = vec![];
    let mut push = |id, kind, m: Msg36, it: Vec<u8>, pq_ok, hy_ok, note| {
        rows.push(Row {
            id,
            kind,
            signer: a0,
            pk: pk0.clone(),
            m,
            item: it,
            pq: pq_ok,
            hybrid: hy_ok,
            note,
        })
    };
    let iv = base_intent(Kind::Vote, 1791);
    let it = base_intent(Kind::Timeout, 1791);
    let is = base_intent(Kind::Seal, 1792);
    for (id, i) in [("V01-vote", iv), ("V02-timeout", it), ("V03-seal", is)] {
        let h = item(&ec0.sign(&i), &pq(&i, i.kind.tag(), id));
        push(id, i.kind, i.msg36(), h, true, true, "valid item");
    }
    let ev = ec0.sign(&iv);
    let good = pq(&iv, Kind::Vote.tag(), "V01-vote");
    push(
        "V04-vote-hedged-2",
        Kind::Vote,
        iv.msg36(),
        item(&ev, &pq(&iv, Kind::Vote.tag(), "V04")),
        true,
        true,
        "a second hedged signature of V01's message: other bytes, also valid",
    );
    push(
        "V05-vote-deterministic",
        Kind::Vote,
        iv.msg36(),
        item(&ev, &ml_sign(&sk0, &iv.msg36(), Kind::Vote.tag(), [0; 32])),
        true,
        true,
        "rnd = 0: a verifier accepts any rnd",
    );
    let flip = |mut v: Vec<u8>, at: usize| {
        v[at] ^= 0x01;
        v
    };
    for (id, at, note) in [
        ("N01-pq-flip-first", 0, "c-tilde bit flipped"),
        ("N02-pq-flip-mid", good.len() / 2, "z bit flipped"),
        ("N03-pq-flip-last", good.len() - 1, "hint count bit flipped"),
    ] {
        push(
            id,
            Kind::Vote,
            iv.msg36(),
            item(&ev, &flip(good.clone(), at)),
            false,
            false,
            note,
        );
    }
    push(
        "N04-ecdsa-flip",
        Kind::Vote,
        iv.msg36(),
        item(&flip(ev.to_vec(), 10), &good),
        true,
        false,
        "one half valid: the ECDSA half is not the signer's",
    );
    let other = Intent { round: 1792, ..iv };
    push(
        "N05-pq-other-message",
        Kind::Vote,
        iv.msg36(),
        item(&ev, &pq(&other, Kind::Vote.tag(), "N05")),
        false,
        false,
        "one half valid: the ML-DSA half signs round 1792",
    );
    push(
        "N06-ecdsa-other-key",
        Kind::Vote,
        iv.msg36(),
        item(&ec1.sign(&iv), &good),
        true,
        false,
        "one half valid: the ECDSA half recovers another address",
    );
    push(
        "N07-item-short",
        Kind::Vote,
        iv.msg36(),
        item(&ev, &good[..good.len() - 1]),
        false,
        false,
        "3,373-byte item",
    );
    let mut long = good.clone();
    long.push(0);
    push(
        "N08-item-long",
        Kind::Vote,
        iv.msg36(),
        item(&ev, &long),
        false,
        false,
        "3,375-byte item",
    );
    push(
        "N09-pq-timeout-context",
        Kind::Vote,
        iv.msg36(),
        item(&ev, &pq(&iv, Kind::Timeout.tag(), "N09")),
        false,
        false,
        "ML-DSA half signed under the timeout context",
    );
    push(
        "N10-pq-empty-context",
        Kind::Vote,
        iv.msg36(),
        item(&ev, &pq(&iv, b"", "N10")),
        false,
        false,
        "ML-DSA half signed with an empty context",
    );
    extra.push(Row {
        id: "N11-pq-other-public-key",
        kind: Kind::Vote,
        signer: a0,
        pk: pk1,
        m: iv.msg36(),
        item: item(&ev, &good),
        pq: false,
        hybrid: false,
        note: "the key row holds another ML-DSA-65 key",
    });
    // a timeout message signed under the vote context and offered as a vote: the trailer refuses it
    let tm = it.msg36();
    let tlen = [u8::try_from(Kind::Vote.tag().len()).expect("tag")];
    let tsig = sk0
        .sign_internal(&[&[0u8], &tlen, Kind::Vote.tag(), &tm], &rnd("N12").into())
        .encode()
        .to_vec();
    extra.push(Row {
        id: "N12-trailer-of-another-kind",
        kind: Kind::Vote,
        signer: a0,
        pk: pk0.clone(),
        m: tm,
        item: item(&ec0.sign(&it), &tsig),
        pq: false,
        hybrid: false,
        note: "the message trailer names a timeout; the ML-DSA bytes alone verify",
    });
    // repeated hint index: the first polynomial with two hints gets its second index equal to the first
    let mut rep = good.clone();
    let h = rep.len() - OMEGA - K;
    let (mut lo, mut done) = (0usize, false);
    for i in 0..K {
        let hi = usize::from(rep[h + OMEGA + i]);
        if hi >= lo + 2 {
            rep[h + lo + 1] = rep[h + lo];
            done = true;
            break;
        }
        lo = hi;
    }
    assert!(done, "the V01 signature has no polynomial with two hints");
    push(
        "N13-repeated-hint-index",
        Kind::Vote,
        iv.msg36(),
        item(&ev, &rep),
        false,
        false,
        "two equal hint indices in one polynomial",
    );
    let mut over = good.clone();
    let last = over.len() - 1;
    over[last] = u8::try_from(OMEGA + 1).expect("omega");
    push(
        "N14-hint-count-over-omega",
        Kind::Vote,
        iv.msg36(),
        item(&ev, &over),
        false,
        false,
        "hint count 56 > omega",
    );
    let mut z = good.clone();
    z[CT..CT + 5].fill(0);
    push(
        "N15-z-out-of-range",
        Kind::Vote,
        iv.msg36(),
        item(&ev, &z),
        false,
        false,
        "z[0] = gamma1, outside the bound",
    );
    push(
        "N16-pq-all-zero",
        Kind::Vote,
        iv.msg36(),
        item(&ev, &vec![0; good.len()]),
        false,
        false,
        "3,309 zero bytes",
    );
    for (id, i, note) in [
        (
            "N17-wrong-chain",
            Intent {
                chain_id: iv.chain_id + 1,
                ..iv
            },
            "both halves sign another chain id",
        ),
        (
            "N18-wrong-epoch",
            Intent {
                epoch: iv.epoch + 1,
                ..iv
            },
            "both halves sign another epoch",
        ),
        (
            "N19-wrong-fork",
            Intent {
                fork_id: iv.fork_id + 1,
                ..iv
            },
            "both halves sign another fork id",
        ),
    ] {
        let h = item(&ec0.sign(&i), &pq(&i, Kind::Vote.tag(), id));
        push(id, Kind::Vote, iv.msg36(), h, false, false, note);
    }
    rows.extend(extra);
    rows
}

/// The verdict rule every client applies to one row: the PQ half verifies under the row's key over
/// the 36-byte message with the kind's tag as context, after the trailer check; the hybrid item is
/// exactly 65 + 3,309 bytes, its ECDSA half recovers the signer from the first 32 message bytes,
/// and its PQ half passes. Both libraries must give the same PQ verdict.
fn corpus_verdict(kind: Kind, signer: &[u8], pk: &[u8], m: &Msg36, it: &[u8]) -> (bool, bool) {
    let trailer = m[32..] == base_intent(kind, 0).msg36()[32..];
    let pq = it.get(65..).unwrap_or(&[]);
    let a = trailer
        && <&[u8; f::PK_LEN]>::try_from(pk)
            .ok()
            .and_then(|b| f::PublicKey::try_from_bytes(*b).ok())
            .zip(<&[u8; f::SIG_LEN]>::try_from(pq).ok())
            .is_some_and(|(k, s)| k.verify(m, s, kind.tag()));
    let b = trailer
        && EncodedVerifyingKey::<MlDsa65>::try_from(pk)
            .ok()
            .map(|e| ml_dsa::VerifyingKey::<MlDsa65>::decode(&e))
            .zip(
                EncodedSignature::<MlDsa65>::try_from(pq)
                    .ok()
                    .and_then(|e| ml_dsa::Signature::<MlDsa65>::decode(&e)),
            )
            .is_some_and(|(k, s)| k.verify_with_context(m, kind.tag(), &s));
    assert_eq!(a, b, "fips204 and ml-dsa disagree on a corpus row");
    let ec_ok = it.len() == 65 + f::SIG_LEN
        && k256::ecdsa::Signature::from_slice(&it[..64])
            .ok()
            .zip(k256::ecdsa::RecoveryId::from_byte(it[64]))
            .and_then(|(s, r)| {
                k256::ecdsa::VerifyingKey::recover_from_prehash(&m[..32], &s, r).ok()
            })
            .is_some_and(|vk| address(&vk) == signer);
    (a, a && ec_ok)
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// Rebuilds the corpus and compares it with the committed file (`B0_UPDATE_KAT=1` rewrites it), then
/// runs every committed row through both libraries and the hybrid rule.
#[test]
fn b0_mldsa65_shared_corpus() {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(CORPUS);
    let rows = corpus_rows();
    for r in &rows {
        assert_eq!(
            corpus_verdict(r.kind, &r.signer, &r.pk, &r.m, &r.item),
            (r.pq, r.hybrid),
            "{}: the verdict is not the expected one",
            r.id
        );
    }
    let got: String = std::iter::once(HEADER.to_string())
        .chain(rows.iter().map(Row::line))
        .map(|l| l + "\n")
        .collect();
    if std::env::var("B0_UPDATE_KAT").is_ok() {
        std::fs::write(&path, &got).expect("write corpus");
    }
    let want = std::fs::read_to_string(&path).expect("conformance/pq-sig/mldsa65.tsv");
    assert_eq!(got, want, "the corpus drifted from its generator");
    let (mut accept, mut reject) = (0, 0);
    for l in want.lines().filter(|l| !l.starts_with('#')) {
        let c: Vec<&str> = l.split('\t').collect();
        assert_eq!(c.len(), 10, "{l:.40}");
        let kind = Kind::ALL
            .into_iter()
            .find(|k| kind_name(*k) == c[1])
            .expect("kind");
        assert_eq!(
            unhex(c[2]),
            kind.tag(),
            "{}: context is not the kind's tag",
            c[0]
        );
        let m: Msg36 = unhex(c[5]).try_into().expect("36-byte message");
        let (pq, hy) = corpus_verdict(kind, &unhex(c[3]), &unhex(c[4]), &m, &unhex(c[6]));
        assert_eq!((pq, hy), (c[7] == "accept", c[8] == "accept"), "{}", c[0]);
        if hy { accept += 1 } else { reject += 1 }
    }
    let body = format!(
        "corpus\tconformance/pq-sig/mldsa65.tsv\nrows\t{}\naccept\t{accept}\nreject\t{reject}\n",
        rows.len()
    );
    print!("B0 mldsa65 shared corpus:\n{body}");
    receipt("mldsa65-corpus", &body);
}

/// Crash between the durable record and the signature, in a real child process (abort): vote.
#[test]
fn b0_mldsa65_process_abort_recovery() {
    let v = validators(1);
    let (_, it, other) = abort_intents(&v[0])
        .into_iter()
        .find(|c| c.0 == "vote")
        .expect("case");
    process_abort_case("b0_mldsa65_process_abort_recovery", &v[0], it, other);
    println!(
        "B0 mldsa65 abort (vote): record survived, other message refused, same message burned"
    );
}

/// Crash between the durable record and the signature, in a real child process (abort): round-only-timeout.
#[test]
fn b0_mldsa65_round_only_timeout_process_abort_recovery() {
    let v = validators(1);
    let (_, it, other) = abort_intents(&v[0])
        .into_iter()
        .find(|c| c.0 == "round-only-timeout")
        .expect("case");
    process_abort_case(
        "b0_mldsa65_round_only_timeout_process_abort_recovery",
        &v[0],
        it,
        other,
    );
    println!(
        "B0 mldsa65 abort (round-only-timeout): record survived, other message refused, same message burned"
    );
}

/// Crash between the durable record and the signature, in a real child process (abort): pop.
#[test]
fn b0_mldsa65_pop_process_abort_recovery() {
    let v = validators(1);
    let (_, it, other) = abort_intents(&v[0])
        .into_iter()
        .find(|c| c.0 == "pop")
        .expect("case");
    process_abort_case("b0_mldsa65_pop_process_abort_recovery", &v[0], it, other);
    println!("B0 mldsa65 abort (pop): record survived, other message refused, same message burned");
}

/// Crash after the signature is durable, before it returns (real child process): proof of possession.
#[test]
fn b0_mldsa65_pop_sign_abort_resend() {
    let v = validators(1);
    sign_abort_pop("b0_mldsa65_pop_sign_abort_resend", &v[0]);
    println!("B0 mldsa65 sign-abort (pop): resend carries the stored signature");
}

/// Crash after the signature is durable, before it returns (real child process): round-only
/// timeout, resent from the other side of an epoch change.
#[test]
fn b0_mldsa65_round_only_sign_abort_resend() {
    let v = validators(1);
    sign_abort_round_only("b0_mldsa65_round_only_sign_abort_resend", &v[0]);
    println!("B0 mldsa65 sign-abort (round-only timeout): resend carries the stored signature");
}
