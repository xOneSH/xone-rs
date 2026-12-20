#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! No shipping source file may call `verify_hybrid` or implement `PqVerifier`. Activating a PQ
//! id is a fork-row decision (`docs/pq/README.md` rule 1), so a new caller must be added to
//! `ALLOWED` in the same change as the rule that gates it.
//!
//! Limit: a text scan of non-comment lines, not a proof. A renamed import or a macro can hide a call. The path
//! `crypto_hybrid::` is not matched on purpose: `pq_tx.rs` imports `pq_sizes` through it.

use std::path::{Path, PathBuf};

/// Where the names may appear: the definition, its re-export, and the gated PQ devnet slice.
const ALLOWED: &[&str] = &[
    "crates/xone-primitives/src/crypto_hybrid.rs",
    "crates/xone-primitives/src/lib.rs",
    // Holds no verifier; the caller passes it in with the activation predicate
    "crates/xone-primitives/src/pq_tx.rs",
    // Behind the executor's default-off `pq-devnet` feature (not enabled by bin/xone)
    // and `XdcRules::pq_tx`, false on every chain spec row
    "crates/xone-executor/src/pq_devnet.rs",
];
const NAMES: &[&str] = &["verify_hybrid", "PqVerifier"];

fn rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.map(Result::unwrap) {
        let p = e.path();
        if p.is_dir() {
            rs_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// `(relative path, line number)` of every use of a guarded name outside `allowed`.
fn offenders(root: &Path, allowed: &[&str]) -> (usize, Vec<(String, usize)>) {
    let mut files = Vec::new();
    for group in ["crates", "bin"] {
        for member in std::fs::read_dir(root.join(group)).into_iter().flatten() {
            rs_files(&member.unwrap().path().join("src"), &mut files);
        }
    }
    let (mut hits, mut allowed_hits) = (Vec::new(), 0);
    for f in files {
        let rel = f
            .strip_prefix(root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        for (i, line) in std::fs::read_to_string(&f).unwrap().lines().enumerate() {
            // a comment may name them (the `Verifier` docs point to `PqVerifier`)
            if !line.trim_start().starts_with("//") && NAMES.iter().any(|n| line.contains(n)) {
                if allowed.contains(&rel.as_str()) {
                    allowed_hits += 1;
                } else {
                    hits.push((rel.clone(), i + 1));
                }
            }
        }
    }
    (allowed_hits, hits)
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn only_the_definition_and_its_reexport_name_the_hybrid_verifier() {
    let (_, hits) = offenders(&root(), ALLOWED);
    assert!(
        hits.is_empty(),
        "verify_hybrid or PqVerifier used outside the allowlist (docs/pq/README.md rule 1): {hits:?}"
    );
}

/// Positive control: the scan reads the source tree and sees the definition. Without it an
/// empty walk would pass.
#[test]
fn the_scan_finds_the_definition() {
    let (allowed_hits, _) = offenders(&root(), ALLOWED);
    assert!(allowed_hits > 0);
    // and with an empty allowlist the same files are reported, naming file and line
    let (_, hits) = offenders(&root(), &[]);
    assert!(hits
        .iter()
        .any(|(f, _)| f == "crates/xone-primitives/src/crypto_hybrid.rs"));
}
