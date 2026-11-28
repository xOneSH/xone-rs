#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! The documented path of the signer safety record is the path the node opens (issue #820). A restore
//! step that names another directory would keep the current record where nothing reads it and bring an
//! older one back where the node does.

use std::path::{Path, PathBuf};

use xone_node::services::safety_file;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn markdown(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            if p.file_name().is_some_and(|n| n == "book" || n == "plans") {
                continue; // symlinks to spec/ and adr/, and dated plan records
            }
            markdown(&p, out);
        } else if p.extension().is_some_and(|x| x == "md") {
            out.push(p);
        }
    }
}

#[test]
fn the_code_opens_datadir_xone_safety() {
    assert_eq!(
        safety_file::dir(Path::new("<datadir>")),
        PathBuf::from("<datadir>/xone/safety")
    );
}

#[test]
fn no_document_names_another_path_and_the_runbook_names_the_real_one() {
    let mut files = vec![];
    for d in ["docs", "ops", "tests", "spec"] {
        markdown(&root().join(d), &mut files);
    }
    assert!(files.len() > 20);
    for f in &files {
        let text = std::fs::read_to_string(f).unwrap();
        for bad in [
            "datadir/safety",
            ">/safety",
            "apothem/safety",
            "safety/LOCK",
        ] {
            assert!(
                !text.contains(bad),
                "{} names `{bad}`; the node opens <datadir>/xone/safety",
                f.display()
            );
        }
    }
    // the restore tool reads and writes the record where the node opens it
    let tool = std::fs::read_to_string(root().join("ops/tools/xone-rollback-restore.sh")).unwrap();
    assert!(
        tool.contains("S=xone/safety"),
        "the restore tool must use <datadir>/xone/safety"
    );
    assert!(
        !tool.contains("$D/safety") && !tool.contains("$B/safety"),
        "old path in the restore tool"
    );
    for must in [
        "ops/upgrade-rollback.md",
        "docs/adr/ADR-010-signer-safety.md",
    ] {
        let text = std::fs::read_to_string(root().join(must)).unwrap();
        assert!(text.contains("datadir/xone/safety"), "{must}");
    }
}
