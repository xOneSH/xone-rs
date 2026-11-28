//! #465: the Hive exclusion manifest is explicit, and every excluded suite has a reason.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
struct Manifest {
    harness: String,
    client: String,
    supported: Vec<Entry>,
    exclusions: Vec<Exclusion>,
}

#[derive(Deserialize)]
struct Entry {
    suite: String,
    note: String,
}

#[derive(Deserialize)]
struct Exclusion {
    suite: String,
    reason: String,
}

fn load() -> Manifest {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../hive/exclusions.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn exclusions_name_ethereum_only_suites_with_reasons() {
    let m = load();
    assert_eq!(m.harness, "ethereum/hive");
    assert_eq!(m.client, "xoners");
    assert!(!m.supported.is_empty());
    for s in &m.supported {
        assert!(!s.suite.is_empty() && !s.note.is_empty());
    }
    let names: BTreeSet<_> = m.exclusions.iter().map(|e| e.suite.as_str()).collect();
    for must in ["ethash", "clique", "optimism"] {
        assert!(names.contains(must), "missing exclusion {must}");
    }
    // The Engine API suites run on Ethereum rules (#1508); they are not excluded.
    for gone in [
        "engine",
        "engine-auth",
        "engine-withdrawals",
        "cancun",
        "prague-engine",
    ] {
        assert!(!names.contains(gone), "stale exclusion {gone}");
    }
    for e in &m.exclusions {
        assert!(!e.reason.is_empty(), "exclusion {} has no reason", e.suite);
        assert!(
            !names.is_empty() && e.reason.to_lowercase().contains("xdc")
                || e.reason.contains("Ethereum")
                || e.reason.contains("#214")
                || e.reason.contains("blob")
                || e.reason.contains("XDC")
                || e.reason.contains("XDPoS")
                || e.reason.contains("not an XDC")
                || e.reason.contains("Not an XDC"),
            "exclusion {} reason should say why it is not an XDC case: {}",
            e.suite,
            e.reason
        );
    }
}

#[test]
fn adapter_script_and_dockerfile_exist() {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../hive/xoners");
    let sh = std::fs::read_to_string(format!("{root}/xone.sh")).unwrap();
    assert!(
        sh.contains("init /genesis.json"),
        "script must init from genesis"
    );
    assert!(sh.contains("import"), "script must import fixtures");
    assert!(sh.contains("using the image default genesis"));
    assert!(std::path::Path::new(&format!("{root}/default-genesis.json")).is_file());
    assert!(sh.contains("exec \"$XONE\""));
    assert!(std::path::Path::new(&format!("{root}/Dockerfile")).is_file());
}
