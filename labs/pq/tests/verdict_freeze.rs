//! Verdict freeze for the consensus signature libraries (`docs/pq/implementations.md` section 7b).
//!
//! A version change of `ml-dsa` or `fips205` must not change a single accept or reject. This test
//! runs every row of the committed Bor and Wycheproof vector files, plus fixed mutations of each Bor
//! row (bit flips in key, signature and message, truncation), through the pinned libraries and
//! compares each 1/0 with `testdata/verdict-freeze/verdicts.tsv`. That file is the record of the
//! old version: a bump that moves one verdict fails here and lists every differing row.
//!
//! It also freezes Falcon-512 and Falcon-1024: each fitting round-3 known-answer vector through the
//! devnet verifier (`pq_falcon`) and through `fn-dsa`, one fixed `fn-dsa` signature per degree, a
//! flipped message byte of every fitting vector, and a flipped signature byte of the first vector
//! and of the fixed signature. The two verifiers do not accept each other's signatures.
//!
//! It also ties the record to the pins: the exact `=` pin in both `Cargo.toml` files and the
//! `Cargo.lock` version must equal the `# pin` lines of the record, so a bump cannot pass without
//! the record being re-made on purpose (rule item 4). Lab only; no scheme is activated.
//!
//! Re-make the record after a reviewed bump (verdicts unchanged, or changed behind a fork row):
//!
//!     PQ_LAB_VERDICT_BLESS=1 cargo test -p pq-lab --release --test verdict_freeze

#[allow(dead_code)]
#[path = "../src/precompile.rs"]
mod precompile;

use fips205::slh_dsa_sha2_128s as slh;
use fips205::traits::{SerDes as _, Verifier as _};
use std::fmt::Write as _;

const RECORD: &str = "testdata/verdict-freeze/verdicts.tsv";
const COVERED: [&str; 2] = ["ml-dsa", "fips205"];

fn hex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s.trim()).expect("hex")
}

fn big_stack(f: fn()) {
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(f)
        .unwrap()
        .join()
        .unwrap();
}

fn root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn slh_verify(input: &[u8]) -> bool {
    if input.len() < slh::PK_LEN + slh::SIG_LEN {
        return false;
    }
    let (pk, rest) = input.split_at(slh::PK_LEN);
    let (sig, msg) = rest.split_at(slh::SIG_LEN);
    let sig: [u8; slh::SIG_LEN] = sig.try_into().unwrap();
    <[u8; slh::PK_LEN]>::try_from(pk)
        .ok()
        .and_then(|pk| slh::PublicKey::try_from_bytes(pk).ok())
        .is_some_and(|pk| pk.verify(msg, &sig, &[]))
}

/// Fixed mutations of one input: (label, mutated input). Offsets are positions in `pk || sig || msg`.
fn mutations(input: &[u8], pk_len: usize, sig_len: usize) -> Vec<(String, Vec<u8>)> {
    let mut out = vec![("as-is".to_string(), input.to_vec())];
    let flips = [
        ("pk-first", 0),
        ("pk-last", pk_len - 1),
        ("sig-first", pk_len),
        ("sig-mid", pk_len + sig_len / 2),
        ("sig-last", pk_len + sig_len - 1),
        ("msg-first", pk_len + sig_len),
    ];
    for (label, at) in flips {
        if at < input.len() {
            let mut m = input.to_vec();
            m[at] ^= 1;
            out.push((format!("flip-{label}"), m));
        }
    }
    out.push(("cut-1".to_string(), input[..input.len() - 1].to_vec()));
    out.push(("cut-to-pk".to_string(), input[..pk_len].to_vec()));
    out
}

fn tsv_rows(text: &str) -> Vec<(String, bool, Vec<u8>)> {
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| {
            let mut c = l.split('\t');
            let (name, exp, input) = (c.next().unwrap(), c.next().unwrap(), c.next().unwrap());
            (name.to_string(), exp == "1", hex(input))
        })
        .collect()
}

/// The pinned versions, read from `Cargo.lock`: the version of each covered crate.
fn lock_versions() -> Vec<(String, String)> {
    let lock = std::fs::read_to_string(root().join("Cargo.lock")).expect("Cargo.lock");
    COVERED
        .iter()
        .map(|krate| {
            let mut found = Vec::new();
            let mut lines = lock.lines();
            while let Some(l) = lines.next() {
                if l == format!("name = \"{krate}\"") {
                    let v = lines
                        .next()
                        .and_then(|v| v.strip_prefix("version = \""))
                        .unwrap();
                    found.push(v.trim_end_matches('"').to_string());
                }
            }
            assert_eq!(
                found.len(),
                1,
                "Cargo.lock must hold exactly one {krate}: {found:?}"
            );
            (krate.to_string(), found.remove(0))
        })
        .collect()
}

/// Every verdict row, `id <TAB> 1|0`, in a fixed order.
fn compute() -> Vec<(String, bool)> {
    let mut v = Vec::new();
    let mldsa = include_str!("../testdata/bor-2516/mldsa65.tsv");
    for (name, _, input) in tsv_rows(mldsa) {
        for (m, bytes) in mutations(&input, 1952, 3309) {
            let ok = precompile::MLDSA65.run(&bytes) == precompile::ONE;
            v.push((format!("bor-mldsa65/{name}/{m}"), ok));
        }
    }
    let slhdsa = include_str!("../testdata/bor-2516/slhdsa-sha2-128s.tsv");
    for (name, _, input) in tsv_rows(slhdsa) {
        for (m, bytes) in mutations(&input, slh::PK_LEN, slh::SIG_LEN) {
            v.push((
                format!("bor-slhdsa-sha2-128s/{name}/{m}"),
                slh_verify(&bytes),
            ));
        }
    }
    let wyche = include_str!("../testdata/mldsa_wycheproof.tsv");
    for l in wyche
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = l.split('\t').collect();
        let pc = match f[0] {
            "44" => precompile::MLDSA44,
            "65" => precompile::MLDSA65,
            _ => precompile::MLDSA87,
        };
        let mut input = hex(f[2]);
        input.extend(hex(f[4]));
        input.extend(hex(f[3]));
        v.push((
            format!("wycheproof-mldsa{}/{}", f[0], f[1]),
            pc.run(&input) == precompile::ONE,
        ));
    }
    v
}

fn render(pins: &[(String, String)], rows: &[(String, bool)]) -> String {
    let mut s = String::from(
        "# Verdict record for the consensus signature libraries (docs/pq/implementations.md section 7b).\n\
         # Columns: row id, verdict (1 accept, 0 reject). Made by tests/verdict_freeze.rs with PQ_LAB_VERDICT_BLESS=1.\n",
    );
    for (k, v) in pins {
        writeln!(s, "# pin {k} {v}").unwrap();
    }
    for (id, ok) in rows {
        writeln!(s, "{id}\t{}", *ok as u8).unwrap();
    }
    s
}

#[test]
fn verdicts_equal_the_committed_record() {
    big_stack(|| {
        let pins = lock_versions();
        let rows = compute();
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(RECORD);
        if std::env::var("PQ_LAB_VERDICT_BLESS").is_ok() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, render(&pins, &rows)).unwrap();
            return;
        }
        let want = std::fs::read_to_string(&path)
            .expect("verdict record (run with PQ_LAB_VERDICT_BLESS=1 once)");
        let want_rows: Vec<(String, bool)> = want
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| {
                let (id, v) = l.split_once('\t').expect("id TAB verdict");
                (id.to_string(), v == "1")
            })
            .collect();
        // Report every differing row, not only the first (rule item 3).
        let mut diff = Vec::new();
        for (id, ok) in &rows {
            match want_rows.iter().find(|(i, _)| i == id) {
                Some((_, w)) if w == ok => {}
                Some((_, w)) => diff.push(format!("{id}: record {} now {}", *w as u8, *ok as u8)),
                None => diff.push(format!("{id}: not in the record")),
            }
        }
        for (id, _) in &want_rows {
            if !rows.iter().any(|(i, _)| i == id) {
                diff.push(format!("{id}: in the record, no longer produced"));
            }
        }
        assert!(
            diff.is_empty(),
            "{} verdict(s) changed; a verdict change ships only behind a fork row (section 7b item 3):\n{}",
            diff.len(),
            diff.join("\n")
        );
        // The record must keep both verdicts: a file that is all 1 or all 0 proves nothing.
        assert!(rows.iter().any(|r| r.1) && rows.iter().any(|r| !r.1));
        assert!(rows.len() >= 200, "{} rows", rows.len());
    });
}

#[test]
fn record_names_the_pins_in_cargo_lock_and_manifests_stay_exact() {
    let record =
        std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(RECORD))
            .expect("verdict record");
    for (krate, ver) in lock_versions() {
        assert!(
            record.lines().any(|l| l == format!("# pin {krate} {ver}")),
            "Cargo.lock has {krate} {ver} but the verdict record names another version: a bump of a \
             consensus verify library needs the vector run and a re-made record (docs/pq/implementations.md section 7b)"
        );
        for manifest in ["crates/xone-evm/Cargo.toml", "labs/pq/Cargo.toml"] {
            let text = std::fs::read_to_string(root().join(manifest)).unwrap();
            let line = text
                .lines()
                .find(|l| l.starts_with(&format!("{krate} =")))
                .unwrap_or_else(|| panic!("{manifest} declares no {krate}"));
            assert!(
                line.contains(&format!("version = \"={ver}\"")),
                "{manifest}: {krate} must be exact-pinned to ={ver}: {line}"
            );
        }
    }
}

/// Round-3 known answers, reshaped the way `pq_falcon` reads them: header, 40-byte salt, compressed
/// `s2`, zero-padded to the scheme length. A vector whose signature does not fit is omitted.
fn fitting_kats(text: &str, logn: u8, padded: usize) -> Vec<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let (mut mlen, mut pk, mut out) = (0usize, Vec::new(), Vec::new());
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("mlen = ") {
            mlen = v.trim().parse().unwrap();
        } else if let Some(v) = line.strip_prefix("pk = ") {
            pk = hex(v);
        } else if let Some(v) = line.strip_prefix("sm = ") {
            let sm = hex(v);
            let (nonce, rest) = sm[2..].split_at(40);
            let (msg, rest) = rest.split_at(mlen);
            assert_eq!(rest[0], 0x20 | logn);
            let mut sig = vec![rest[0]];
            sig.extend_from_slice(nonce);
            sig.extend_from_slice(&rest[1..]);
            if sig.len() <= padded {
                sig.resize(padded, 0);
                out.push((pk.clone(), msg.to_vec(), sig));
            }
        }
    }
    out
}

fn pq_ok(id: u16, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    xone_evm::precompiles::pq_devnet_verify(id, pk, msg, sig)
}

/// `fn-dsa` verify of a round-3 signature: the header byte becomes `0x30 | logn`, which is the
/// header that library writes. A key it cannot decode is a reject.
fn fndsa_on_round3(logn: u8, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if sig.first() != Some(&(0x20 | logn)) {
        return false;
    }
    let mut native = sig.to_vec();
    native[0] = 0x30 | logn;
    fndsa_native(logn, pk, msg, &native)
}

fn fndsa_native(logn: u8, pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    use fn_dsa::{
        DomainContext, VerifyingKey as _, VerifyingKey1024, VerifyingKey512, HASH_ID_RAW,
    };
    let ctx = DomainContext(&[][..]);
    match logn {
        9 => VerifyingKey512::decode(pk).is_some_and(|vk| vk.verify(sig, &ctx, &HASH_ID_RAW, msg)),
        10 => {
            VerifyingKey1024::decode(pk).is_some_and(|vk| vk.verify(sig, &ctx, &HASH_ID_RAW, msg))
        }
        _ => false,
    }
}

/// A deterministic `fn-dsa` key and signature at `logn`, header left as the library wrote it.
fn fndsa_sign(logn: u8, padded: usize, seed: u64, msg: &[u8]) -> (Vec<u8>, Vec<u8>) {
    use fn_dsa::{
        sign_key_size, vrfy_key_size, CryptoRng, DomainContext, KeyPairGenerator as _,
        KeyPairGenerator1024, KeyPairGenerator512, RngCore, SigningKey as _, SigningKey1024,
        SigningKey512, FN_DSA_LOGN_1024, FN_DSA_LOGN_512, HASH_ID_RAW,
    };
    struct CounterRng(u64);
    impl RngCore for CounterRng {
        fn next_u32(&mut self) -> u32 {
            self.next_u64() as u32
        }
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            self.0
        }
        fn fill_bytes(&mut self, dest: &mut [u8]) {
            for chunk in dest.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
        }
        fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fn_dsa::RngError> {
            self.fill_bytes(dest);
            Ok(())
        }
    }
    impl CryptoRng for CounterRng {}

    let mut rng = CounterRng(seed);
    let mut sk_bytes = vec![0u8; sign_key_size(u32::from(logn))];
    let mut pk = vec![0u8; vrfy_key_size(u32::from(logn))];
    match logn {
        9 => {
            KeyPairGenerator512::default().keygen(FN_DSA_LOGN_512, &mut rng, &mut sk_bytes, &mut pk)
        }
        10 => KeyPairGenerator1024::default().keygen(
            FN_DSA_LOGN_1024,
            &mut rng,
            &mut sk_bytes,
            &mut pk,
        ),
        _ => panic!("degree"),
    }
    let mut sig = vec![0u8; padded];
    let signed = match logn {
        9 => SigningKey512::decode(&sk_bytes)
            .expect("fn-dsa decodes its own key")
            .sign(
                &mut rng,
                &DomainContext(&[][..]),
                &HASH_ID_RAW,
                msg,
                &mut sig,
            ),
        10 => SigningKey1024::decode(&sk_bytes)
            .expect("fn-dsa decodes its own key")
            .sign(
                &mut rng,
                &DomainContext(&[][..]),
                &HASH_ID_RAW,
                msg,
                &mut sig,
            ),
        _ => None,
    };
    assert!(signed.is_some(), "fn-dsa sign, degree {logn}");
    (pk, sig)
}

#[test]
fn falcon_512_and_1024_differential_against_fn_dsa() {
    big_stack(|| {
        let sets = [
            (
                0x0009u16,
                9u8,
                include_str!("../testdata/falcon512-KAT.rsp"),
                666usize,
                100usize,
            ),
            (
                0x000au16,
                10u8,
                include_str!("../testdata/falcon1024-KAT.rsp"),
                1280usize,
                99usize,
            ),
        ];
        for (id, logn, kat, padded, fit) in sets {
            let rows = fitting_kats(kat, logn, padded);
            assert_eq!(rows.len(), fit, "degree {logn}");
            for (i, (pk, msg, sig)) in rows.iter().enumerate() {
                assert!(pq_ok(id, pk, msg, sig), "round-3 kat {i}, degree {logn}");
                assert!(
                    !fndsa_on_round3(logn, pk, msg, sig),
                    "fn-dsa accepted round-3 kat {i}, degree {logn}"
                );
                let mut flipped = msg.clone();
                flipped[0] ^= 1;
                assert!(
                    !pq_ok(id, pk, &flipped, sig),
                    "flipped message still accepted, kat {i}"
                );
                assert!(
                    !fndsa_on_round3(logn, pk, &flipped, sig),
                    "fn-dsa accepted a flipped round-3 message, kat {i}"
                );
            }
            let (pk, msg, sig) = &rows[0];
            let mut bad = sig.clone();
            bad[41] ^= 1;
            assert!(
                !pq_ok(id, pk, msg, &bad),
                "flipped signature still accepted, degree {logn}"
            );
            assert!(
                !fndsa_on_round3(logn, pk, msg, &bad),
                "fn-dsa accepted a flipped round-3 signature"
            );
            assert!(
                !pq_ok(id, pk, msg, &sig[..sig.len() - 1]),
                "truncated signature, degree {logn}"
            );
            assert!(
                !fndsa_on_round3(logn, pk, msg, &sig[..sig.len() - 1]),
                "fn-dsa accepted a truncated round-3 signature"
            );

            let message = b"verdict-freeze";
            let (pk, native) = fndsa_sign(logn, padded, 0xFA10_0512 + u64::from(logn), message);
            assert!(
                fndsa_native(logn, &pk, message, &native),
                "fn-dsa rejected its own signature, degree {logn}"
            );
            let mut round3 = native.clone();
            round3[0] = 0x20 | logn;
            assert!(
                !pq_ok(id, &pk, message, &round3),
                "devnet verifier accepted an fn-dsa signature, degree {logn}"
            );
            let mut flipped = message.to_vec();
            flipped[0] ^= 1;
            assert!(
                !fndsa_native(logn, &pk, &flipped, &native),
                "fn-dsa accepted a flipped message"
            );
            assert!(
                !pq_ok(id, &pk, &flipped, &round3),
                "devnet verifier accepted a flipped fn-dsa message"
            );
            let mut bad = native.clone();
            bad[41] ^= 1;
            assert!(
                !fndsa_native(logn, &pk, message, &bad),
                "fn-dsa accepted a flipped signature"
            );
            bad[0] = 0x20 | logn;
            assert!(
                !pq_ok(id, &pk, message, &bad),
                "devnet verifier accepted a flipped fn-dsa signature"
            );
        }
    });
}
