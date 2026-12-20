#![cfg(unix)]
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "integration test: a panic is the failure report"
)]
//! The keystore helpers behind `xone pq convert` and `xone pq register`: each reads the password
//! file itself, so the command never handles the password.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use xone_node::keystore;

fn secret_file(dir: &Path, name: &str, body: &[u8]) -> PathBuf {
    let f = dir.join(name);
    std::fs::write(&f, body).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    f
}

/// The signer for a keystore account carries that account's address, and a wrong password is
/// refused with the keystore named.
#[test]
fn local_signer_is_the_keystore_account() {
    let dir = tempfile::tempdir().unwrap();
    let pw = secret_file(dir.path(), "pw.txt", b"secret\n");
    let acct = keystore::create(
        dir.path(),
        &keystore::PasswordSource::File(pw.clone()),
        true,
    )
    .unwrap();
    let (address, _signer) = keystore::local_signer(&acct.path, &pw).unwrap();
    assert_eq!(address, acct.address);
    let bad = secret_file(dir.path(), "bad.txt", b"wrong\n");
    let err = keystore::local_signer(&acct.path, &bad).err().unwrap();
    assert!(err.starts_with("--keystore "), "{err}");
}

#[cfg(feature = "pq-devnet")]
mod pq {
    use super::*;
    use xone_consensus::v2::hybrid::{PqKey, ML_DSA_65};
    use xone_primitives::pq_registry::Role;

    const GP5: &str = include_str!("../../xone-consensus/tests/data/gp5-pq1-seal.json");

    fn scrypt_n(v2: &str) -> u64 {
        let v: serde_json::Value = serde_json::from_str(v2).unwrap();
        v["crypto"]["kdfparams"]["n"].as_u64().unwrap()
    }

    /// An `xone-pq-1` file converts to an `xone-pq-2` file of the same key under the password
    /// from the file, at the light or the standard scrypt cost as asked.
    #[test]
    fn pq_convert_key_file_keeps_the_key_and_the_asked_kdf() {
        let dir = tempfile::tempdir().unwrap();
        let pw = secret_file(dir.path(), "pw.txt", b"test-password\n");
        let v1 = secret_file(dir.path(), "v1.json", GP5.as_bytes());
        let pass = xone_signer::Password::new(b"test-password".to_vec());
        let want = PqKey::open(&v1, &pass).unwrap().public_key();

        let light = keystore::pq_convert_key_file(&v1, &pw, true).unwrap();
        assert_eq!(scrypt_n(&light), 1 << 12);
        let f = secret_file(dir.path(), "v2.json", light.as_bytes());
        assert_eq!(PqKey::open(&f, &pass).unwrap().public_key(), want);

        let standard = keystore::pq_convert_key_file(&v1, &pw, false).unwrap();
        assert_eq!(scrypt_n(&standard), 1 << 18);
    }

    /// The error text is exactly what `xone pq convert` printed before the move: the password
    /// file is read first and its error carries `--password` only; the key file error carries
    /// `--in`; so with both unreadable the password error shows.
    #[test]
    fn pq_convert_errors_name_the_flag_and_check_the_password_first() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = secret_file(dir.path(), "v1.json", GP5.as_bytes());
        let good = secret_file(dir.path(), "pw.txt", b"test-password\n");
        let bad = secret_file(dir.path(), "bad.txt", b"wrong\n");
        let (no_pw, no_in) = (dir.path().join("no-pw.txt"), dir.path().join("no-in.json"));
        let wide = secret_file(dir.path(), "wide.txt", b"test-password\n");
        std::fs::set_permissions(&wide, std::fs::Permissions::from_mode(0o644)).unwrap();

        let pw_err = |p: &Path| {
            format!(
                "--password: {}",
                xone_signer::local_keystore::read_password_file(p).unwrap_err()
            )
        };
        // both unreadable: the password error, with no `--in`
        let e = keystore::pq_convert_key_file(&no_in, &no_pw, true).unwrap_err();
        assert_eq!(e, pw_err(&no_pw));
        assert!(!e.contains("--in"), "{e}");
        // a password file open to others
        let e = keystore::pq_convert_key_file(&v1, &wide, true).unwrap_err();
        assert_eq!(e, pw_err(&wide));
        // password fine, key file missing
        let e = keystore::pq_convert_key_file(&no_in, &good, true).unwrap_err();
        let os = std::fs::read(&no_in).unwrap_err();
        assert_eq!(e, format!("--in {}: {os}", no_in.display()));
        // password fine, key file there, wrong password: the conversion error under `--in`
        let pass = xone_signer::Password::new(b"wrong".to_vec());
        let inner = xone_consensus::v2::hybrid::convert_key_file(
            GP5.as_bytes(),
            &pass,
            xone_signer::keystore_dir::Kdf::Light,
        )
        .unwrap_err();
        let e = keystore::pq_convert_key_file(&v1, &bad, true).unwrap_err();
        assert_eq!(e, format!("--in {}: {inner}", v1.display()));
        assert!(!e.contains("--password"), "{e}");
    }

    /// `xone pq keygen --scheme mldsa87`: three ML-DSA-87 role keys (id 3, 2,592-byte public keys)
    /// that the register path opens; an id that is no hybrid consensus scheme writes nothing.
    #[test]
    fn pq_keygen_for_mldsa87_writes_id_3_role_keys_and_refuses_other_ids() {
        let dir = tempfile::tempdir().unwrap();
        let pw = secret_file(dir.path(), "pw.txt", b"test-password\n");
        let prefix = dir.path().join("v87").display().to_string();
        let files = keystore::pq_keygen_role_files_for(0x0003, &pw, &prefix, true).unwrap();
        assert_eq!(files.len(), 3);
        for (path, _) in &files {
            let v: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(v["version"], "xone-pq-2");
        }
        let keys = keystore::pq_open_role_keys(&pw, &prefix).unwrap();
        for ((_, hash), (_, k)) in files.iter().zip(&keys) {
            let pk = k.public_key();
            assert_eq!(pk.len(), 2_592);
            assert_eq!(*hash, alloy_primitives::keccak256(&pk));
        }
        for id in [0x0004u16, 0x0006, 0x0008] {
            let other = dir.path().join(format!("v{id}")).display().to_string();
            let e = keystore::pq_keygen_role_files_for(id, &pw, &other, true).unwrap_err();
            assert!(e.contains("not a hybrid consensus scheme"), "{e}");
            assert!(!Path::new(&format!("{other}-seal.json")).exists());
        }
    }

    /// `xone pq keygen` writes three different ML-DSA-65 keys at mode 0600 that open under the
    /// password, returns the keccak256 of each public key, and refuses to write anything when one
    /// of the three files is already there.
    #[test]
    fn pq_keygen_writes_three_different_role_keys_and_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let pw = secret_file(
            dir.path(),
            "pw.txt",
            b"test-password
",
        );
        let prefix = dir.path().join("v1").display().to_string();
        let files = keystore::pq_keygen_role_files(&pw, &prefix, true).unwrap();
        let names: Vec<String> = files.iter().map(|(p, _)| p.display().to_string()).collect();
        assert_eq!(
            names,
            ["seal", "vote", "timeout"].map(|r| format!("{prefix}-{r}.json"))
        );
        for (path, _) in &files {
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", path.display());
            let v: serde_json::Value =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(v["version"], "xone-pq-2");
            assert_eq!(v["crypto"]["kdfparams"]["n"], 1 << 12);
        }
        // the register path opens all three under the same password, in role order
        let keys = keystore::pq_open_role_keys(&pw, &prefix).unwrap();
        let roles: Vec<Role> = keys.iter().map(|(r, _)| *r).collect();
        assert_eq!(roles, [Role::Seal, Role::Vote, Role::Timeout]);
        let pks: Vec<_> = keys.iter().map(|(_, k)| k.public_key()).collect();
        for ((_, hash), pk) in files.iter().zip(&pks) {
            assert_eq!(pk.len(), 1952);
            assert_eq!(*hash, alloy_primitives::keccak256(pk));
        }
        assert_ne!(pks[0], pks[1]);
        assert_ne!(pks[0], pks[2]);
        assert_ne!(pks[1], pks[2]);

        // a second run over the same prefix writes nothing and names the first file in the way
        let before: Vec<Vec<u8>> = files
            .iter()
            .map(|(p, _)| std::fs::read(p).unwrap())
            .collect();
        let e = keystore::pq_keygen_role_files(&pw, &prefix, true).unwrap_err();
        assert!(e.contains(&format!("{prefix}-seal.json")), "{e}");
        let after: Vec<Vec<u8>> = files
            .iter()
            .map(|(p, _)| std::fs::read(p).unwrap())
            .collect();
        assert_eq!(before, after);

        // one file of the three in the way: none is written
        let other = dir.path().join("v2").display().to_string();
        secret_file(dir.path(), "v2-timeout.json", b"{}");
        let e = keystore::pq_keygen_role_files(&pw, &other, true).unwrap_err();
        assert!(e.contains("v2-timeout.json"), "{e}");
        assert!(!Path::new(&format!("{other}-seal.json")).exists());
        assert!(!Path::new(&format!("{other}-vote.json")).exists());

        // a dangling symlink in the way is refused by name before any file is written: it is not
        // followed, and it does not read as absent
        let linked = dir.path().join("v3").display().to_string();
        std::os::unix::fs::symlink("/nonexistent", format!("{linked}-vote.json")).unwrap();
        let e = keystore::pq_keygen_role_files(&pw, &linked, true).unwrap_err();
        assert_eq!(
            e,
            format!("--out {linked}-vote.json: the file is already there")
        );
        assert!(!Path::new(&format!("{linked}-seal.json")).exists());
        assert!(!Path::new(&format!("{linked}-timeout.json")).exists());

        // a wrong password does not open them
        let bad = secret_file(
            dir.path(),
            "bad.txt",
            b"wrong
",
        );
        assert!(keystore::pq_open_role_keys(&bad, &prefix).is_err());
    }

    /// A write that fails part way removes the files this call made, and never touches one that was
    /// already there: a rerun is not blocked by an orphan whose hash was never shown.
    #[test]
    fn a_failed_key_write_removes_the_files_it_made() {
        let dir = tempfile::tempdir().unwrap();
        let at = |n: &str| dir.path().join(n);
        let body = |s: &str| s.to_string();
        // the third file cannot be made: its directory is missing
        let files = vec![
            (at("a.json"), body("a")),
            (at("b.json"), body("b")),
            (at("missing/c.json"), body("c")),
        ];
        let e = keystore::write_new_files(&files).unwrap_err();
        assert!(
            e.starts_with("--out ") && e.contains("missing/c.json"),
            "{e}"
        );
        assert!(!at("a.json").exists() && !at("b.json").exists());
        // the same run succeeds once the way is clear, at mode 0600, so nothing was left to block it
        std::fs::create_dir(at("missing")).unwrap();
        keystore::write_new_files(&files).unwrap();
        for (p, b) in &files {
            assert_eq!(std::fs::read_to_string(p).unwrap(), *b);
            assert_eq!(
                std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        // a file that was already there stays, byte for byte, and the one made before it goes
        std::fs::write(at("pre.json"), "old").unwrap();
        let e =
            keystore::write_new_files(&[(at("d.json"), body("d")), (at("pre.json"), body("new"))])
                .unwrap_err();
        assert!(e.contains("pre.json"), "{e}");
        assert!(!at("d.json").exists());
        assert_eq!(std::fs::read_to_string(at("pre.json")).unwrap(), "old");
    }

    /// A password file is its first line with a CR before the newline dropped, and nothing else:
    /// CRLF works, trailing spaces are part of the password.
    #[test]
    fn password_files_keep_trailing_spaces_and_drop_a_cr() {
        let dir = tempfile::tempdir().unwrap();
        let v1 = secret_file(dir.path(), "v1.json", GP5.as_bytes());
        let crlf = secret_file(dir.path(), "crlf.txt", b"test-password\r\nignored\n");
        assert!(keystore::pq_convert_key_file(&v1, &crlf, true).is_ok());
        let bare = secret_file(dir.path(), "bare.txt", b"test-password");
        assert!(keystore::pq_convert_key_file(&v1, &bare, true).is_ok());
        let spaced = secret_file(dir.path(), "spaced.txt", b"test-password \n");
        let e = keystore::pq_convert_key_file(&v1, &spaced, true).unwrap_err();
        assert!(e.starts_with("--in "), "{e}");

        // role keys under a password with an inner and a trailing space, in a CRLF file
        let pass = xone_signer::Password::new(b"se cret ".to_vec());
        let key = PqKey::from_seed(&[4; 32]);
        let json = xone_signer::pq_keystore::encrypt(
            ML_DSA_65,
            &[4; 32],
            &key.public_key(),
            &pass,
            xone_signer::keystore_dir::Kdf::Light,
        )
        .unwrap();
        let prefix = dir.path().join("k");
        for name in ["seal", "vote", "timeout"] {
            secret_file(dir.path(), &format!("k-{name}.json"), json.as_bytes());
        }
        let prefix = prefix.to_str().unwrap();
        let ok = secret_file(dir.path(), "ok.txt", b"se cret \r\nignored\n");
        assert_eq!(keystore::pq_open_role_keys(&ok, prefix).unwrap().len(), 3);
        let trimmed = secret_file(dir.path(), "trimmed.txt", b"se cret\n");
        assert!(keystore::pq_open_role_keys(&trimmed, prefix).is_err());
    }

    /// `<prefix>-seal.json`, `-vote.json` and `-timeout.json` open as seal, vote and timeout, in
    /// that order, each key from its own file; a wrong password or a missing file opens none.
    #[test]
    fn pq_open_role_keys_maps_each_role_to_its_file() {
        let dir = tempfile::tempdir().unwrap();
        let pass = xone_signer::Password::new(b"x".to_vec());
        let pw = secret_file(dir.path(), "pw.txt", b"x\n");
        let mut want = Vec::new();
        for (role, name, seed) in [
            (Role::Seal, "seal", 1u8),
            (Role::Vote, "vote", 2),
            (Role::Timeout, "timeout", 3),
        ] {
            let key = PqKey::from_seed(&[seed; 32]);
            let json = xone_signer::pq_keystore::encrypt(
                ML_DSA_65,
                &[seed; 32],
                &key.public_key(),
                &pass,
                xone_signer::keystore_dir::Kdf::Light,
            )
            .unwrap();
            secret_file(dir.path(), &format!("p-{name}.json"), json.as_bytes());
            want.push((role, key.public_key()));
        }
        let prefix = dir.path().join("p");
        let prefix = prefix.to_str().unwrap();
        let got: Vec<_> = keystore::pq_open_role_keys(&pw, prefix)
            .unwrap()
            .into_iter()
            .map(|(role, key)| (role, key.public_key()))
            .collect();
        assert_eq!(got, want);
        assert_eq!(
            got.iter().map(|g| u8::from(g.0)).collect::<Vec<_>>(),
            [0, 1, 2]
        );

        let bad = secret_file(dir.path(), "bad.txt", b"wrong\n");
        assert!(keystore::pq_open_role_keys(&bad, prefix).is_err());
        let err = keystore::pq_open_role_keys(&dir.path().join("missing.txt"), prefix).unwrap_err();
        assert!(err.starts_with("--password: "), "{err}");
        std::fs::remove_file(dir.path().join("p-vote.json")).unwrap();
        assert!(keystore::pq_open_role_keys(&pw, prefix).is_err());
    }
}
