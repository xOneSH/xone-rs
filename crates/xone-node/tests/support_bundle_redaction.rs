#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::disallowed_methods,
    reason = "test code: a panic is the failure signal"
)]
//! `ops/xone-support-bundle.sh` never copies a secret from the instance env file into the
//! bundle, whatever the key spelling (lower case, `export`, indent, digits) and whether the
//! secret is a plain value or the `name:secret@host:port` ethstats form.

use std::{path::PathBuf, process::Command};

use proptest::prelude::*;

/// One env line that holds `secret`.
fn secret_line(secret: String) -> impl Strategy<Value = String> {
    let word = prop::sample::select(vec![
        "SECRET", "PASSWORD", "TOKEN", "KEY", "MNEMONIC", "SEED", "ETHSTATS",
    ]);
    let key =
        ("[A-Z0-9_]{0,6}", word, "[A-Z0-9_]{0,6}", any::<bool>()).prop_map(|(a, w, b, lower)| {
            let k = format!("{a}{w}{b}");
            if lower {
                k.to_ascii_lowercase()
            } else {
                k
            }
        });
    let lead = prop::sample::select(vec!["", "export ", "  ", "  export "]);
    let quote = prop::sample::select(vec!["", "\""]);
    let ethstats = (
        "[A-Za-z0-9_-]{1,8}",
        "[a-z][a-z0-9.-]{0,10}",
        1u16..,
        "[A-Z][A-Z0-9_]{0,6}",
        prop::sample::select(vec!["", "--foo "]),
    );
    prop_oneof![
        (lead.clone(), key, quote).prop_map({
            let s = secret.clone();
            move |(l, k, q)| format!("{l}{k}={q}{s}{q}")
        }),
        (lead, ethstats).prop_map(move |(l, (name, host, port, k, pre))| {
            format!("{l}{k}={pre}{name}:{secret}@{host}:{port}")
        }),
    ]
}

fn case() -> impl Strategy<Value = (String, Vec<String>)> {
    "S3c[a-z0-9]{8,20}"
        .prop_flat_map(|s| (Just(s.clone()), prop::collection::vec(secret_line(s), 1..6)))
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]
    #[test]
    fn prop_support_bundle_env_never_holds_a_generated_secret((secret, lines) in case()) {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("xone-bundle-prop-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let d = dir.as_path();
        let body = format!("NETWORK=apothem\n{}\n", lines.join("\n"));
        std::fs::write(d.join("n1.env"), &body).unwrap();
        // the script reads the archive size with GNU `stat -c`; a stub keeps it portable
        let bin = d.join("bin");
        std::fs::create_dir(&bin).unwrap();
        std::fs::write(bin.join("stat"), "#!/bin/sh\necho 1\n").unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(bin.join("stat"), std::fs::Permissions::from_mode(0o755)).unwrap();
        let out = d.join("b.tgz");
        // a datadir keeps the script's optional `--datadir` array non-empty (bash 3.2 `set -u`)
        let datadir = d.join("dd");
        std::fs::create_dir(&datadir).unwrap();
        let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
        let r = Command::new("bash")
            .arg(root.join("ops/xone-support-bundle.sh"))
            .args(["n1", "--out"])
            .arg(&out)
            .arg("--datadir")
            .arg(&datadir)
            .env("XONE_ENV_DIR", d)
            .env("XONE_BIN", "true")
            .env("PATH", path)
            .output()
            .unwrap();
        prop_assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stderr));
        let x = Command::new("tar")
            .args(["-xzOf"])
            .arg(&out)
            .arg("bundle/instance.env")
            .output()
            .unwrap();
        prop_assert!(x.status.success());
        let text = String::from_utf8_lossy(&x.stdout).to_string();
        let _ = std::fs::remove_dir_all(&dir);
        prop_assert!(text.contains("NETWORK=apothem"), "{}", text);
        prop_assert!(!text.contains(&secret), "{} leaked from\n{}\ninto\n{}", secret, body, text);
    }
}
