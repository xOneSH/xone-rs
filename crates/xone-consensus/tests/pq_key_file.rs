#![cfg(all(unix, feature = "pq-devnet"))]
#![allow(
    clippy::unwrap_used,
    reason = "test code: a panic is the failure signal"
)]
//! A producer's PQ vote-key keystore input (`v2::hybrid::PqKey::open`).

use xone_consensus::v2::hybrid::{PqKey, ML_DSA_65};

/// An `xone-pq-2` keystore file opens at 0600 and is refused when others may read it.
#[test]
fn a_pq_key_file_open_to_others_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = std::env::temp_dir().join(format!("xone-pqkey-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("vote.json");
    let pw = xone_signer::Password::new(b"x".to_vec());
    let key = PqKey::from_seed(&[7; 32]);
    let json = xone_signer::pq_keystore::encrypt(
        ML_DSA_65,
        &[7; 32],
        &key.public_key(),
        &pw,
        xone_signer::keystore_dir::Kdf::Light,
    )
    .unwrap();
    std::fs::write(&f, json).unwrap();
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(PqKey::open(&f, &pw).unwrap_err().contains("0600"));
    std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(PqKey::open(&f, &pw).unwrap().public_key(), key.public_key());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// An `xone-pq-1` file made by GP5 `geth account pq-keygen --lightkdf` (password
/// `test-password`, a throwaway test key) opens with the real ML-DSA-65 pair check, and
/// `pq_keystore::convert` makes an `xone-pq-2` file of the same key that also opens.
#[test]
fn a_gp5_xone_pq_1_file_opens_and_converts_to_pq_2() {
    use std::os::unix::fs::PermissionsExt as _;
    const GP5: &str = include_str!("data/gp5-pq1-seal.json");
    let pw = xone_signer::Password::new(b"test-password".to_vec());
    let dir = std::env::temp_dir().join(format!("xone-pqkey-gp5-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (f1, f2) = (dir.join("v1.json"), dir.join("v2.json"));
    std::fs::write(&f1, GP5).unwrap();
    std::fs::set_permissions(&f1, std::fs::Permissions::from_mode(0o600)).unwrap();
    let k1 = PqKey::open(&f1, &pw).unwrap();
    let want: serde_json::Value = serde_json::from_str(GP5).unwrap();
    assert_eq!(want["version"], "xone-pq-1");
    assert_eq!(
        alloy_primitives::hex::encode(k1.public_key()),
        want["public_key"].as_str().unwrap()
    );
    assert!(PqKey::open(&f1, &xone_signer::Password::new(b"no".to_vec())).is_err());
    let v2 = xone_consensus::v2::hybrid::convert_key_file(
        GP5.as_bytes(),
        &pw,
        xone_signer::keystore_dir::Kdf::Light,
    )
    .unwrap();
    assert!(v2.contains("\"xone-pq-2\""));
    std::fs::write(&f2, v2).unwrap();
    std::fs::set_permissions(&f2, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(PqKey::open(&f2, &pw).unwrap().public_key(), k1.public_key());
    std::fs::remove_dir_all(&dir).unwrap();
}
