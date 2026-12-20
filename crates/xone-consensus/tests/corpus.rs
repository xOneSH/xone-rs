#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    reason = "test code: vectors are trusted inputs and a panic is the failure signal"
)]
//! The consensus corpus: every valid vector is accepted, every negative vector is
//! rejected with exactly the typed error its mutation names, and no switch can
//! disable a check. Vectors are written by `conformance/exporter blocks` (valid) and
//! `conformance/negative-gen` (negative); nothing here is typed by hand.

#[path = "../../../conformance/negative-gen/src/vector.rs"]
mod vector;

use std::collections::BTreeMap;

use alloy_primitives::Bytes;
use vector::{VContext, Vector};
use xone_consensus::verify::{
    Body, BodyError, BodyVerifier, Context, HeaderError, HeaderVerifier, V1Context, V2Context,
};
use xone_primitives::Header;

fn header_of(b: &Bytes) -> Header {
    alloy_rlp::decode_exact(b).unwrap()
}

fn context_of(c: &VContext) -> Context {
    match c.consensus.as_str() {
        "v1" => Context::V1(Box::new(V1Context {
            masternodes: c.masternodes.clone(),
            parent_masternodes: c.parent_masternodes.clone(),
            signers: c.signers.clone(),
            checkpoint: c.checkpoint.as_ref().map(header_of),
            checkpoint_signers: c.checkpoint_signers.clone(),
        })),
        "v2" => Context::V2(V2Context {
            masternodes: c.masternodes.clone(),
            penalties: c.penalties.clone(),
            next_validators: Vec::new(),
            parent_masternodes: (!c.parent_masternodes.is_empty())
                .then(|| c.parent_masternodes.clone()),
            parent_epoch_switch: c
                .parent_epoch_switch
                .expect("V2 vector without parentEpochSwitch"),
            pq_keys: Default::default(),
        }),
        other => panic!("consensus {other}"),
    }
}

fn run_header(v: &Vector) -> Result<(), HeaderError> {
    let spec = vector::spec_of(v);
    HeaderVerifier::new(&spec).verify(
        &header_of(&v.header),
        &header_of(&v.parent),
        v.context.now,
        &context_of(&v.context),
    )
}

fn run_body(v: &Vector) -> Result<(), BodyError> {
    let spec = vector::spec_of(v);
    let body = Body {
        transactions: v.body.transactions.clone(),
        uncles: v.body.uncles.iter().map(header_of).collect(),
        withdrawals: v.body.withdrawals.clone(),
    };
    BodyVerifier::new(&spec).verify(&header_of(&v.header), &body, &v.receipts)
}

fn valid() -> Vec<Vector> {
    let mut all = vec![];
    for net in ["apothem", "net2040"] {
        all.extend(vector::load_file(
            &vector::vectors_dir().join(format!("valid/{net}.jsonl")),
        ));
    }
    all
}

fn negatives() -> Vec<Vector> {
    let dir = vector::vectors_dir().join("negative");
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "jsonl"))
        .collect();
    files.sort();
    files.iter().flat_map(|f| vector::load_file(f)).collect()
}

#[test]
fn every_valid_vector_is_accepted() {
    let all = valid();
    let mut classes: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut failures = vec![];
    for v in &all {
        *classes
            .entry((v.network.clone(), v.class.clone()))
            .or_default() += 1;
        if header_of(&v.header).hash() != v.hash {
            failures.push(format!(
                "{}: header rlp does not hash to the archive hash",
                v.id
            ));
        }
        if let Err(e) = run_header(v) {
            failures.push(format!("{}: header: {e:?}", v.id));
        }
        if let Err(e) = run_body(v) {
            failures.push(format!("{}: body: {e:?}", v.id));
        }
    }
    println!("valid vectors per class: {classes:#?}");
    assert!(
        failures.is_empty(),
        "{} of {} valid vectors rejected:\n{}",
        failures.len(),
        all.len(),
        failures.join("\n")
    );
}

#[test]
fn every_negative_vector_is_rejected_with_its_error() {
    let all = negatives();
    let mut per_rule: BTreeMap<String, usize> = BTreeMap::new();
    let mut failures = vec![];
    for v in &all {
        let m = v
            .mutation
            .as_ref()
            .expect("a negative vector names its mutation");
        let got = match m.stage.as_str() {
            "header" => run_header(v).err().map(|e| e.code()),
            "body" => run_body(v).err().map(|e| e.code()),
            s => panic!("stage {s}"),
        };
        *per_rule.entry(m.rule.clone()).or_default() += 1;
        if got.as_deref() != Some(m.expect.as_str()) {
            failures.push(format!(
                "{} [{}]: want {}, got {:?}",
                v.id, m.rule, m.expect, got
            ));
        }
    }
    println!("negative vectors per rule: {per_rule:#?}");
    assert!(
        failures.is_empty(),
        "{} of {} negative vectors wrong:\n{}",
        failures.len(),
        all.len(),
        failures.join("\n")
    );
}

#[test]
fn the_corpus_has_the_required_shape() {
    let all = valid();
    let count = |net: &str| all.iter().filter(|v| v.network == net).count();
    assert!(
        count("apothem") >= 300 && count("net2040") >= 40,
        "{} {}",
        count("apothem"),
        count("net2040")
    );
    for class in [
        "v1_epoch",
        "v1",
        "v2_switch",
        "v2_epoch",
        "v2",
        "sign",
        "side",
    ] {
        assert!(
            all.iter().any(|v| v.class == class),
            "no vector of class {class}"
        );
    }
    assert!(all.iter().filter(|v| v.class == "v2_epoch").count() >= 20);
}

/// Substrings that would turn a consensus or execution check off. The scan of
/// `xone-consensus` and `xone-evm` sources uses this list as-is; do not drop
/// an entry to make a library constructor name pass.
const FORBIDDEN_CHECK_SWITCHES: [&str; 17] = [
    "cfg(feature",
    "cfg!(feature",
    "cfg_attr(feature",
    "env::var",
    "std::env",
    "option_env!",
    "skip_check",
    "skip_verif",
    "skip_valid",
    "no_verify",
    "approx",
    "lenient",
    "toleran",
    "bypass",
    "no_verify",
    "dont_check",
    "unchecked",
];

/// Hits reviewed by hand: (file path ending, text on the line, why it turns no check off). A hit is
/// accepted only if the forbidden word is gone once that text is taken out of the line, so any other
/// switch on the same line still fails the test.
const REVIEWED: [(&str, &str, &str); 18] = [
    (
        "xone-consensus/src/",
        "feature = \"pq-profiles-lab\"",
        "adds lab-only verification under a signature profile row of a custom genesis (`v2::profile`); a chain without the row, which is every built-in network, keeps the classical check, and on a chain with the row a classical-only item is refused; it removes no check",
    ),
    (
        "xone-consensus/src/verify/",
        "feature = \"pq-devnet\"",
        "header verification uses the devnet-only hybrid QC and seal check in place of the classical one only where the chain spec sets pq_devnet and the caller gives the registered keys; the classical path and the low-S rule are unchanged and no check is removed",
    ),
    (
        "xone-consensus/src/",
        "feature = \"pq-devnet\"",
        "adds the devnet-only hybrid ECDSA + ML-DSA-65 scheme (`v2::hybrid`), used only where the chain spec sets pq_devnet; it removes no check",
    ),
    (
        "xone-evm/src/precompiles.rs",
        "feature = \"pq-devnet\"",
        "adds the devnet-only PQ verify precompiles (0x0113, 0x0115) when the chain spec sets pq_devnet; it removes no check",
    ),
    (
        "xone-evm/src/lib.rs",
        "feature = \"pq-devnet\"",
        "builds the Falcon-512 verifier of the devnet PQ scheme registry (pq_falcon.rs); it removes no check",
    ),
    (
        "xone-evm/src/evm2_precompiles.rs",
        "feature = \"pq-devnet\"",
        "registers the same devnet-only PQ verify precompiles (0x0113, 0x0115) on evm2 when the chain spec sets pq_devnet, matching revm; it removes no check",
    ),
    (
        "xone-evm/src/fees.rs",
        "feature = \"pq-profiles-lab\"",
        "names the coinbase as the author of a lab-only profile V2 block where the genesis has a signature profile row; header verification recovers the profile seal signer and refuses a header whose coinbase is not that signer, so no check is removed",
    ),
    (
        "xone-evm/src/fees.rs",
        "feature = \"pq-devnet\"",
        "names the author of a devnet-only hybrid V2 seal from its ECDSA half where the chain spec sets pq_devnet; header verification still checks both halves and no check is removed",
    ),
    (
        "xone-evm/src/",
        "feature = \"evm2-backend\"",
        "selects the EVM backend (`api::Engine::Evm2`); both backends run the same checks, compared by the revm vs evm2 harness",
    ),
    (
        "xone-evm/src/precompiles.rs",
        "G1Affine::new_unchecked(w[0], w[1])",
        "`is_on_curve` is checked on the next lines; G1 has cofactor 1",
    ),
    (
        "xone-evm/src/precompiles.rs",
        "G2Affine::new_unchecked(Fq2::new(w[3], w[2]), Fq2::new(w[5], w[4]))",
        "`is_on_curve` and `bn254_g2_in_subgroup` are checked on the next lines",
    ),
    (
        "xone-evm/src/precompiles.rs",
        "Some(G2Affine::new_unchecked(x, y))",
        "test helper: the point is on the curve by construction",
    ),
    (
        "xone-evm/src/api.rs",
        "RecoveredAuthorization::new_unchecked(",
        "`Auth::authority` is the signer, recovered before `run_tx`",
    ),
    (
        "xone-evm/src/evm2_engine.rs",
        "SignedAuthorization::new_unchecked(",
        "`Auth::authority` is the signer, recovered before `run_tx`; the signature fields are unused",
    ),
    (
        "xone-evm/src/evm2_engine.rs",
        "Recovered::new_unchecked(",
        "the sender is recovered before execution, as on the revm path",
    ),
    (
        "xone-evm/src/evm2_bogota.rs",
        "Log::new_unchecked(",
        "three constant topics, below the four-topic limit that `Log::new` checks",
    ),
    (
        "xone-consensus/src/v2/pq_v05_wiring.rs",
        "LogData::new_unchecked(topics, Bytes::from(data))",
        "alloy `LogData` constructor that skips the topic-count check; the v0.5 wiring builds its own fixed topic list, so no consensus check is removed",
    ),
    (
        "xone-evm/src/engine.rs",
        "#[cfg(feature = \"pq-devnet\")]",
        "compiles the devnet-only `system_call_with_caller` used by the Stage 3 Exit Path 2 dispatch; it removes no check",
    ),
];

/// Feature names a crate manifest may declare: `evm2-backend` and `pq-devnet` are in [`REVIEWED`]; `testkit` only adds
/// the shared test fakes (`xone_consensus::testkit`) for dev-dependencies and gates no check.
const REVIEWED_FEATURES: [&str; 4] = ["evm2-backend", "pq-devnet", "pq-profiles-lab", "testkit"];

fn reviewed(path: &str, word: &str, line: &str) -> bool {
    REVIEWED.iter().any(|(file, text, _)| {
        path.contains(file)
            && line.contains(text)
            && !line
                .replace(text, "")
                .split("//")
                .next()
                .unwrap()
                .to_lowercase()
                .contains(word)
    })
}

fn switch_hits(text: &str) -> Vec<(usize, &'static str, String)> {
    let mut hits = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let code = line.split("//").next().unwrap().to_lowercase();
        for word in FORBIDDEN_CHECK_SWITCHES {
            if code.contains(word) {
                hits.push((i + 1, word, line.trim().to_string()));
            }
        }
    }
    hits
}

/// No Cargo feature, environment variable or boolean switch in the consensus or
/// execution sources may turn a check off.
#[test]
fn no_switch_can_disable_a_check() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = vec![];
    for krate in ["xone-consensus", "xone-evm"] {
        let src = root.join(krate).join("src");
        if src.is_dir() {
            walk(&src, &mut files);
        }
    }
    assert!(!files.is_empty());
    let mut hits = vec![];
    for f in &files {
        let path = f.to_string_lossy().replace('\\', "/");
        for (i, word, line) in switch_hits(&std::fs::read_to_string(f).unwrap()) {
            if !reviewed(&path, word, &line) {
                hits.push(format!("{}:{i}: {word}: {line}", f.display()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "possible check switches:\n{}",
        hits.join("\n")
    );
    // The crate manifests declare no feature either, other than the reviewed ones.
    for krate in ["xone-consensus", "xone-evm"] {
        let manifest = root.join(krate).join("Cargo.toml");
        if let Ok(text) = std::fs::read_to_string(&manifest) {
            let extra: Vec<&str> = manifest_features(&text)
                .into_iter()
                .filter(|f| !REVIEWED_FEATURES.contains(f))
                .collect();
            assert!(
                extra.is_empty(),
                "{} declares features {extra:?}",
                manifest.display()
            );
        }
    }
}

/// The names declared in the `[features]` table of a Cargo manifest.
fn manifest_features(text: &str) -> Vec<&str> {
    let mut on = false;
    let mut out = vec![];
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            on = line == "[features]";
        } else if on && !line.starts_with('#') {
            if let Some((name, _)) = line.split_once('=') {
                out.push(name.trim().trim_matches('"'));
            }
        }
    }
    out
}

/// A reviewed text accepts its own hit only: a second switch on the same line, or the same text
/// in another file, is still reported; a feature other than the reviewed ones is still reported.
#[test]
fn reviewed_hits_accept_only_their_own_text() {
    let both =
        "#[cfg(all(feature = \"evm2-backend\", feature = \"fast\"))] fn f(unchecked: bool) {}";
    assert!(!reviewed("crates/xone-evm/src/lib.rs", "unchecked", both));
    assert!(reviewed(
        "crates/xone-evm/src/lib.rs",
        "cfg(feature",
        "#[cfg(feature = \"evm2-backend\")]"
    ));
    assert!(!reviewed(
        "crates/xone-evm/src/lib.rs",
        "cfg(feature",
        "#[cfg(feature = \"no-sig-check\")]"
    ));
    assert!(!reviewed(
        "crates/xone-consensus/src/v2/cert.rs",
        "unchecked",
        "Recovered::new_unchecked(x, y)"
    ));
    assert_eq!(
        manifest_features(
            "[features]\n# c\nevm2-backend = [\"dep:evm2\"]\nskip = []\n[deps]\nx = 1\n"
        ),
        vec!["evm2-backend", "skip"]
    );
}

/// The guard still catches a real `unchecked` switch (a boolean that skips
/// verification). Library constructor names such as `Log::new` are used
/// instead of `new_unchecked` in the scanned sources, so this sample is the
/// proof that the substring itself was not dropped.
#[test]
fn no_switch_still_catches_an_unchecked_switch() {
    let src = "fn verify_body(_body: &Body, unchecked: bool) -> Result<(), BodyError> {\n    if unchecked {\n        return Ok(());\n    }\n    Ok(())\n}\n";
    let hits = switch_hits(src);
    assert!(
        hits.iter().any(|&(_, word, _)| word == "unchecked"),
        "the guard must still catch an unchecked switch, got {hits:?}"
    );
}

fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            walk(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}
