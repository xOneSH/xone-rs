//! The TLS versions and ordered key exchange groups of each `xone_tls::Policy` against the
//! committed expectations in `ci/crypto-assets.toml` (read by ci/check-cbom.sh). The reserved
//! xOne ids in that file stay refused by `AlgorithmId::from_id`.
//! `CRYPTO_ASSETS` overrides the path (ci/test-check-cbom.sh seeds drift with it).

use xone_primitives::AlgorithmId;
use xone_tls::Policy;

/// `key = "x"` -> "x"; `key = ["a", "b"]` -> "a,b"; `key = 5` -> "5".
fn value(line: &str) -> Option<(&str, String)> {
    let (k, v) = line.split_once(" = ")?;
    Some((k, v.trim_matches(['[', ']']).replace(['"', ' '], "")))
}

/// Entries of `[[table]]`: each is its lines as (key, value) pairs.
fn entries(text: &str, table: &str) -> Vec<Vec<(String, String)>> {
    let mut out: Vec<Vec<(String, String)>> = Vec::new();
    let mut on = false;
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            on = line == format!("[[{table}]]");
            if on {
                out.push(Vec::new());
            }
        } else if let (true, Some((k, v))) = (on, value(line)) {
            if let Some(e) = out.last_mut() {
                e.push((k.into(), v));
            }
        }
    }
    out
}

fn get<'a>(e: &'a [(String, String)], key: &str) -> &'a str {
    e.iter().find(|(k, _)| k == key).map_or("", |(_, v)| v)
}

fn assets() -> String {
    let path = std::env::var("CRYPTO_ASSETS").unwrap_or_else(|_| {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/crypto-assets.toml").into()
    });
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn policy(name: &str) -> Policy {
    match name {
        "Compatible" => Policy::Compatible,
        "Tls13" => Policy::Tls13,
        "PqOnly" => Policy::PqOnly,
        "Mlkem1024" => Policy::Mlkem1024,
        other => panic!("ci/crypto-assets.toml: unknown policy {other}"),
    }
}

#[test]
fn each_policy_matches_ci_crypto_assets_toml() {
    let text = assets();
    let policies = entries(&text, "policy");
    assert_eq!(
        policies.len(),
        4,
        "ci/crypto-assets.toml must list all four Policy values"
    );
    for e in &policies {
        let p = policy(get(e, "name"));
        let groups: Vec<String> = p
            .provider()
            .kx_groups
            .iter()
            .map(|g| format!("{:?}", g.name()))
            .collect();
        let versions: Vec<String> = p
            .versions()
            .iter()
            .map(|v| format!("{:?}", v.version))
            .collect();
        assert_eq!(
            groups.join(","),
            get(e, "groups"),
            "{:?} groups: update ci/crypto-assets.toml",
            p
        );
        assert_eq!(
            versions.join(","),
            get(e, "tls_versions"),
            "{:?} TLS versions: update ci/crypto-assets.toml",
            p
        );
    }
}

#[test]
fn reserved_ids_in_the_assets_are_refused_and_ml_kem_768_in_tls_is_active() {
    let text = assets();
    let all = entries(&text, "asset");
    let reserved: Vec<u16> = all
        .iter()
        .filter(|e| get(e, "status") == "reserved")
        .map(|e| get(e, "xone_id").parse().expect("xone_id"))
        .collect();
    assert_eq!(
        reserved,
        [2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21]
    );
    for id in reserved {
        assert!(
            AlgorithmId::from_id(id).is_err(),
            "id {id} must stay refused"
        );
    }
    let tls_kem = all
        .iter()
        .find(|e| get(e, "id") == "kem-mlkem768-tls")
        .expect("kem-mlkem768-tls");
    assert_eq!(
        (get(tls_kem, "status"), get(tls_kem, "parameter_set")),
        ("active", "ML-KEM-768")
    );
}
