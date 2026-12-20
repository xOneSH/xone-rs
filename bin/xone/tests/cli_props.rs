#![allow(clippy::unwrap_used, clippy::expect_used)]
//! Generated-input tests of the xone binary on a temp datadir. Every run is in a
//! [`sandbox::Sandbox`]: its own datadir, HOME and TMPDIR, a PATH with only the tools the case
//! puts there, and no network.

mod sandbox;

use proptest::prelude::*;
use sandbox::{text, Sandbox};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b)
        .iter()
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// The key line of a pinned release key file of the repository.
fn pinned(file: &str) -> String {
    let text = fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../keys")
            .join(file),
    )
    .unwrap();
    text.lines().last().unwrap().to_owned()
}

/// A stand-in `minisign -V`: the signature file holds the key line and the sha256 of the signed
/// file; it passes only when both match (`-P key` or `-p keyfile`).
const MINISIGN_STUB: &str = r#"while [ $# -gt 0 ]; do
  case "$1" in
    -m) m=$2; shift ;;
    -x) x=$2; shift ;;
    -P) key=$2; shift ;;
    -p) key=$(tail -n 1 "$2"); shift ;;
  esac
  shift
done
[ "$(sed -n 1p "$x")" = "$key" ] || exit 1
[ "$(sed -n 2p "$x")" = "$(sha256sum "$m" | cut -d' ' -f1)" ] || exit 1
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signer {
    Pinned,
    Legacy,
    Other,
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// `upgrade prepare --sums` stages a release exactly when SHA256SUMS carries a minisign
    /// signature by a trusted key (a pinned release key, or the `--pubkey` file instead of them)
    /// over the unchanged file, minisign is on PATH and the binary matches its line. Every other
    /// case is refused before anything is written to the datadir.
    #[test]
    fn prepare_stages_exactly_a_release_signed_by_a_trusted_key(
        signer in prop_oneof![Just(Signer::Pinned), Just(Signer::Legacy), Just(Signer::Other)],
        other in "RW[A-Za-z0-9+/]{54}",
        pubkey_file in proptest::bool::weighted(0.3),
        signed in proptest::bool::weighted(0.85),
        minisign in proptest::bool::weighted(0.85),
        sums_kept in proptest::bool::weighted(0.85),
        binary_kept in proptest::bool::weighted(0.85),
        payload in proptest::collection::vec(any::<u8>(), 1..64),
    ) {
        let sb = Sandbox::new();
        if minisign {
            sb.tool("minisign", MINISIGN_STUB);
        }
        let bin = sb.root.join("xone-rs-v9.9.9-linux-amd64");
        let mut body = b"#!/bin/sh\nexit 0\n".to_vec();
        body.extend(&payload);
        fs::write(&bin, &body).unwrap();
        let sums = sb.root.join("SHA256SUMS");
        let line = format!("{}  xone-rs-v9.9.9-linux-amd64\n", sha256_hex(&body));
        fs::write(&sums, &line).unwrap();
        let key = match signer {
            Signer::Pinned => pinned("xone-release.minisign.pub"),
            Signer::Legacy => pinned("xone-release-2026-v1.minisign.pub"),
            Signer::Other => other.clone(),
        };
        if signed {
            fs::write(
                sb.root.join("SHA256SUMS.minisig"),
                format!("{key}\n{}\n", sha256_hex(line.as_bytes())),
            )
            .unwrap();
        }
        if !sums_kept {
            fs::write(&sums, format!("{line}0000  extra\n")).unwrap();
        }
        if !binary_kept {
            body.push(b'!');
            fs::write(&bin, &body).unwrap();
        }
        let mut args = vec![
            "upgrade".to_owned(),
            "prepare".to_owned(),
            bin.display().to_string(),
            "--at".to_owned(),
            "10".to_owned(),
            "--sums".to_owned(),
            sums.display().to_string(),
            "--datadir".to_owned(),
            sb.datadir_str().to_owned(),
            "--json".to_owned(),
        ];
        if pubkey_file {
            let f = sb.root.join("other.pub");
            fs::write(&f, format!("untrusted comment: test\n{other}\n")).unwrap();
            args.extend(["--pubkey".to_owned(), f.display().to_string()]);
        }
        let trusted = if pubkey_file { signer == Signer::Other } else { signer != Signer::Other };
        let accept = signed && minisign && trusted && sums_kept && binary_kept;
        let out = sb.xone(&args);
        prop_assert_eq!(out.status.success(), accept, "{}", text(&out));
        prop_assert_eq!(sb.datadir.join("upgrades").exists(), accept, "{}", text(&out));
        if accept {
            let plan: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
            prop_assert_eq!(&plan["status"], "staged");
        }
        prop_assert!(sb.forbidden_calls().is_empty());
    }
}
