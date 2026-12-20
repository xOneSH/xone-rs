#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! `pqkey sign-chain` (lab and devnet only): chain messages are signed in pure mode with an EMPTY
//! FIPS 204 / 205 context, from an `xone-pq-2` keystore. The signatures are checked with the
//! libraries the devnet precompiles use (`ml-dsa` 0.1.2, `fips205` 0.5.0), through the in-memory
//! 0x0113 precompile, and for the `tx-0x50` kind against `hybrid_message`. The binary is run as a
//! process, so the keystore reader, the password rule and stdout are the real ones.

use std::path::Path;
use std::process::{Command, Output};

use alloy_primitives::{hex, Address};
use fips205::traits::{SerDes as _, Verifier as _};
use ml_dsa::{EncodedSignature, MlDsa65, MlDsa87, MlDsaParams, VerifyingKey};
use xone_chainspec::Network;
use xone_evm::{
    precompiles::{row, Outcome, PrecompileRow},
    spec::rules,
};
use xone_primitives::{hybrid_message, AlgorithmId, Domain};
use xone_signer::pq_keystore::{decrypt_checked, PairCheck};
use xone_signer::secret::Password;

/// Pair check that trusts the stored public key: this test needs the secret, not the pairing.
struct StoredPk(Vec<u8>);
impl PairCheck for StoredPk {
    fn public_key(&self, _id: u16, _secret: &[u8]) -> Option<Vec<u8>> {
        Some(self.0.clone())
    }
}

const PASSWORD: &str = "lab-password-5426";

fn pqkey(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pqkey"))
        .env("PQKEY_PASSWORD", PASSWORD)
        .args(args)
        .output()
        .unwrap()
}

fn ok(o: &Output) -> String {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout.clone())
        .unwrap()
        .trim()
        .to_owned()
}

/// A fresh keystore of `id`; returns the key file, its public key and the root (for the leak check).
fn keystore(dir: &Path, id: &str) -> (String, Vec<u8>, String) {
    let root = dir.join("root.hex");
    if !root.exists() {
        ok(&pqkey(&["root", "--out", root.to_str().unwrap()]));
    }
    let key = dir
        .join(format!("key-{id}.json"))
        .to_str()
        .unwrap()
        .to_owned();
    ok(&pqkey(&[
        "generate",
        "--root",
        root.to_str().unwrap(),
        "--alg",
        id,
        "--out",
        &key,
    ]));
    let info = ok(&pqkey(&["info", "--key", &key]));
    let pk = hex::decode(info.rsplit(' ').next().unwrap()).unwrap();
    (
        key,
        pk,
        std::fs::read_to_string(root).unwrap().trim().to_owned(),
    )
}

fn sign_chain(key: &str, kind: &str, msg: &[u8]) -> Output {
    pqkey(&[
        "sign-chain",
        "--key",
        key,
        "--kind",
        kind,
        "--msg-hex",
        &hex::encode(msg),
    ])
}

fn ml_verify<P: MlDsaParams>(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let vk = VerifyingKey::<P>::decode(pk.try_into().unwrap());
    let Ok(sig) = EncodedSignature::<P>::try_from(sig) else {
        return false;
    };
    ml_dsa::Signature::<P>::decode(&sig).is_some_and(|s| vk.verify_with_context(msg, ctx, &s))
}

fn slh_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    use fips205::slh_dsa_sha2_128s as p;
    let (Ok(k), Ok(s)) = (pk.try_into(), sig.try_into()) else {
        return false;
    };
    p::PublicKey::try_from_bytes(k).is_ok_and(|k| k.verify(msg, &s, ctx))
}

fn verify(id: &str, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    match id {
        "2" => ml_verify::<MlDsa65>(pk, msg, ctx, sig),
        "3" => ml_verify::<MlDsa87>(pk, msg, ctx, sig),
        _ => slh_verify(pk, msg, ctx, sig),
    }
}

#[test]
fn empty_context_verifies_and_a_non_empty_context_fails_for_each_allowed_id() {
    let dir = tempfile::tempdir().unwrap();
    let msg = b"chain message of the lab";
    for id in ["2", "3", "4"] {
        let (key, pk, _) = keystore(dir.path(), id);
        let sig = hex::decode(ok(&sign_chain(&key, "account", msg))).unwrap();
        assert!(verify(id, &pk, msg, &[], &sig), "id {id}: empty context");
        for ctx in [&b"xone/tx-typed"[..], b"x"] {
            assert!(!verify(id, &pk, msg, ctx, &sig), "id {id}: context {ctx:?}");
        }
    }
}

#[test]
fn account_message_is_accepted_by_the_in_memory_0x0113_precompile() {
    let dir = tempfile::tempdir().unwrap();
    let (key, pk, _) = keystore(dir.path(), "2");
    // M = chain_id || account || nonce || calldata_prefix, as in tests/pq_account.rs
    let m: Vec<u8> = [
        &[&[0u8; 31][..], &[50]].concat()[..],
        &[0u8; 31],
        &[0xc1],
        &[0u8; 32],
        b"\x02calldata-prefix",
    ]
    .concat();
    let sig = hex::decode(ok(&sign_chain(&key, "account", &m))).unwrap();
    let input = [pk.as_slice(), &sig, &m].concat();
    let mut flipped = input.clone();
    flipped[1952 + 7] ^= 1;
    let (good, bad) = std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            let spec = Network::Net2040.spec();
            let r = row(&spec, &rules(&spec, 19_800).unwrap(), 19_800);
            let r = PrecompileRow {
                pq_devnet: true,
                ..r
            };
            let mut a = [0u8; 20];
            a[18] = 0x01;
            a[19] = 0x13;
            let a = Address::new(a);
            let call = |i: &[u8]| {
                let Some(Outcome::Success(_, out)) = r.call(&a, i, 1 << 30) else {
                    panic!("not a success");
                };
                out[31]
            };
            (call(&input), call(&flipped))
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!((good, bad), (1, 0));
}

#[test]
fn tx_0x50_signs_the_hybrid_message_not_the_bare_preimage() {
    let dir = tempfile::tempdir().unwrap();
    let (key, pk, _) = keystore(dir.path(), "2");
    let pre = b"0x50 || rlp(...) preimage";
    let sig = hex::decode(ok(&sign_chain(&key, "tx-0x50", pre))).unwrap();
    let m = hybrid_message(Domain::TxTyped, AlgorithmId::Secp256k1Keccak as u16, 2, pre);
    assert!(ml_verify::<MlDsa65>(&pk, &m, &[], &sig));
    assert!(!ml_verify::<MlDsa65>(&pk, pre, &[], &sig), "bare preimage");
    let other = hybrid_message(Domain::PersonalMessage, 1, 2, pre);
    assert!(
        !ml_verify::<MlDsa65>(&pk, &other, &[], &sig),
        "other domain"
    );
}

#[test]
fn stateful_kem_and_unknown_ids_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (key, _, _) = keystore(dir.path(), "2");
    // the keystore writer refuses 0x0005 and 0x0006, so no key file exists for them; the signer
    // itself refuses them too (pqkey unit test `chain_signing_refuses_kem_stateful_and_unknown`)
    for id in ["5", "6", "9"] {
        let o = pqkey(&[
            "generate",
            "--root",
            dir.path().join("root.hex").to_str().unwrap(),
            "--alg",
            id,
            "--out",
            dir.path().join(format!("k{id}.json")).to_str().unwrap(),
        ]);
        assert!(!o.status.success(), "id {id}");
    }
    let o = sign_chain(&key, "tx-0x99", b"m");
    assert!(!o.status.success() && o.stdout.is_empty());
    // a leftover off-chain --domain is refused, not ignored
    let o = pqkey(&[
        "sign-chain",
        "--key",
        &key,
        "--kind",
        "account",
        "--msg-hex",
        "00",
        "--domain",
        "typed-data",
    ]);
    assert!(!o.status.success() && o.stdout.is_empty());
}

#[test]
fn stdout_holds_only_the_signature_and_no_secret_bytes() {
    let dir = tempfile::tempdir().unwrap();
    for id in ["2", "3", "4"] {
        let (key, _, root) = keystore(dir.path(), id);
        let o = sign_chain(&key, "account", b"m");
        let out = String::from_utf8(o.stdout.clone()).unwrap();
        let text = out.trim();
        assert!(
            hex::decode(text).is_ok_and(|b| !b.is_empty()),
            "one hex line"
        );
        assert_eq!(out.lines().count(), 1);
        assert!(!out.contains(&root) && !out.contains(PASSWORD));
        assert!(!o.stderr.windows(root.len()).any(|w| w == root.as_bytes()));
        // the stored secret, read through the shipping reader, is not inside the output either
        let f = std::fs::read(&key).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&f).unwrap();
        let pk = hex::decode(v["public_key"].as_str().unwrap()).unwrap();
        let s = decrypt_checked(
            &f,
            &Password::new(PASSWORD.as_bytes().to_vec()),
            &StoredPk(pk),
        )
        .unwrap();
        assert!(!out.contains(&hex::encode(&s.secret)));
    }
}

/// ML-DSA-44 (`8`) and the eleven SLH-DSA sets of ids 11 to 21 generate, and a
/// `tx-0x50` signature of each is accepted by the verifier the devnet node runs for type `0x50`
/// (`xone_evm::precompiles::pq_devnet_verify`), over `M'` and not over the bare preimage.
#[test]
fn every_new_account_id_signs_a_tx_0x50_the_devnet_verifier_accepts() {
    use xone_evm::precompiles::pq_devnet_verify;
    let dir = tempfile::tempdir().unwrap();
    let pre = b"0x50 || rlp(...) preimage || sender";
    for id in [
        "8", "b", "c", "d", "e", "f", "10", "11", "12", "13", "14", "15",
    ] {
        let n = u16::from_str_radix(id, 16).unwrap();
        let (key, pk, _) = keystore(dir.path(), id);
        let sizes = xone_primitives::pq_sizes(n).unwrap();
        assert_eq!(pk.len(), sizes.public_key, "id {id}");
        let sig = hex::decode(ok(&sign_chain(&key, "tx-0x50", pre))).unwrap();
        assert_eq!(sig.len(), sizes.signature, "id {id}");
        let m = hybrid_message(Domain::TxTyped, AlgorithmId::Secp256k1Keccak as u16, n, pre);
        assert!(pq_devnet_verify(n, &pk, &m, &sig), "id {id}");
        assert!(
            !pq_devnet_verify(n, &pk, pre, &sig),
            "id {id}: bare preimage"
        );
    }
}
