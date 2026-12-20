//! Lab: the `keys.json` release-key list (`docs/pq/proposals/bridges-release-signing.md` 3.1).
//!
//! Lab keys are secp256k1 test keys: the file format, rotation, revocation and date rules do not
//! depend on the scheme, and the release scheme is the owner's choice. The `scheme` field names it.
//!
//! The signed bytes are a fixed text (`list_text`), not re-serialised JSON, so two tools agree.

use alloy_primitives::hex;
use k256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use k256::ecdsa::{Signature, SigningKey, VerifyingKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const SCHEME: &str = "lab-ecdsa-secp256k1";

pub struct Key {
    pub id: String,
    pub public_key: Vec<u8>,
    pub not_before: u64,
    pub not_after: Option<u64>,
    pub revoked_at: Option<u64>,
}

pub struct KeysFile {
    pub seq: u64,
    pub keys: Vec<Key>,
    /// (key id, signature) over `list_text`.
    pub sigs: Vec<(String, Vec<u8>)>,
}

pub fn key_id(public_key: &[u8]) -> String {
    hex::encode(&Sha256::digest(public_key)[..8])
}

pub fn public_key(sk: &SigningKey) -> Vec<u8> {
    sk.verifying_key().to_sec1_bytes().to_vec()
}

fn sign(sk: &SigningKey, msg: &[u8]) -> Vec<u8> {
    let sig: Signature = sk.sign_prehash(&Sha256::digest(msg)).expect("sign");
    sig.to_bytes().to_vec()
}

fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(vk), Ok(sig)) = (
        VerifyingKey::from_sec1_bytes(pk),
        Signature::from_slice(sig),
    ) else {
        return false;
    };
    vk.verify_prehash(&Sha256::digest(msg), &sig).is_ok()
}

fn opt(v: Option<u64>) -> String {
    v.map_or("-".into(), |n| n.to_string())
}

/// The bytes every signer of the list signs.
pub fn list_text(f: &KeysFile) -> Vec<u8> {
    let mut s = format!("xone-keys-1\nseq {}\n", f.seq);
    for k in &f.keys {
        s += &format!(
            "{} {SCHEME} {} {} {} {}\n",
            k.id,
            hex::encode(&k.public_key),
            k.not_before,
            opt(k.not_after),
            opt(k.revoked_at)
        );
    }
    s.into_bytes()
}

pub fn sign_list(f: &mut KeysFile, signers: &[&SigningKey]) {
    let text = list_text(f);
    f.sigs = signers
        .iter()
        .map(|sk| (key_id(&public_key(sk)), sign(sk, &text)))
        .collect();
}

pub fn to_json(f: &KeysFile) -> String {
    let n = |v: Option<u64>| v.map_or(Value::Null, Value::from);
    json!({
        "format": "xone-keys-1",
        "seq": f.seq,
        "keys": f.keys.iter().map(|k| json!({
            "id": k.id, "scheme": SCHEME, "public_key": hex::encode(&k.public_key),
            "not_before": k.not_before, "not_after": n(k.not_after), "revoked_at": n(k.revoked_at),
        })).collect::<Vec<_>>(),
        "signatures": f.sigs.iter().map(|(id, s)| json!({"key_id": id, "sig": hex::encode(s)})).collect::<Vec<_>>(),
    })
    .to_string()
}

pub fn from_json(text: &str) -> Result<KeysFile, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| e.to_string())?;
    if v["format"] != "xone-keys-1" {
        return Err("format".into());
    }
    let bad = |what: &str| format!("bad {what}");
    let hexf = |x: &Value, what: &str| {
        hex::decode(x.as_str().ok_or_else(|| bad(what))?).map_err(|_| bad(what))
    };
    let optn = |x: &Value| {
        if x.is_null() {
            Ok(None)
        } else {
            x.as_u64().map(Some).ok_or_else(|| bad("number"))
        }
    };
    let mut keys = vec![];
    for k in v["keys"].as_array().ok_or_else(|| bad("keys"))? {
        if k["scheme"] != SCHEME {
            return Err(bad("scheme"));
        }
        let public_key = hexf(&k["public_key"], "public_key")?;
        if k["id"] != key_id(&public_key).as_str() {
            return Err(bad("id"));
        }
        keys.push(Key {
            id: key_id(&public_key),
            public_key,
            not_before: k["not_before"].as_u64().ok_or_else(|| bad("not_before"))?,
            not_after: optn(&k["not_after"])?,
            revoked_at: optn(&k["revoked_at"])?,
        });
    }
    let mut sigs = vec![];
    for s in v["signatures"]
        .as_array()
        .ok_or_else(|| bad("signatures"))?
    {
        sigs.push((
            s["key_id"]
                .as_str()
                .ok_or_else(|| bad("key_id"))?
                .to_string(),
            hexf(&s["sig"], "sig")?,
        ));
    }
    Ok(KeysFile {
        seq: v["seq"].as_u64().ok_or_else(|| bad("seq"))?,
        keys,
        sigs,
    })
}

fn signed_by(f: &KeysFile, pk: &[u8]) -> bool {
    let id = key_id(pk);
    let text = list_text(f);
    f.sigs.iter().any(|(i, s)| *i == id && verify(pk, &text, s))
}

/// A new list is accepted when the offline root signed it and, if there is a previous list, one of
/// that list's keys that is not revoked signed it too, and `seq` went up (no rollback).
pub fn accept_list(
    new: &KeysFile,
    root_pk: &[u8],
    prev: Option<&KeysFile>,
) -> Result<(), &'static str> {
    if !signed_by(new, root_pk) {
        return Err("no root signature");
    }
    if let Some(p) = prev {
        if new.seq <= p.seq {
            return Err("seq did not increase");
        }
        if !p
            .keys
            .iter()
            .any(|k| k.revoked_at.is_none() && signed_by(new, &k.public_key))
        {
            return Err("no signature by a previous key");
        }
    }
    Ok(())
}

/// The bytes an artifact signature covers: the date is inside the signed message, so it is the
/// signer's claim, not a timestamp (a holder of a revoked key can backdate; see the test).
pub fn artifact_msg(date: u64, artifact: &[u8]) -> Vec<u8> {
    let mut m = format!("xone-artifact-1\n{date}\n").into_bytes();
    m.extend_from_slice(artifact);
    m
}

pub fn sign_artifact(sk: &SigningKey, date: u64, artifact: &[u8]) -> Vec<u8> {
    sign(sk, &artifact_msg(date, artifact))
}

/// Verify against the key that was current at `date`: listed, inside its validity window, and not
/// revoked at or before `date`.
pub fn verify_artifact(
    f: &KeysFile,
    key_id: &str,
    date: u64,
    artifact: &[u8],
    sig: &[u8],
) -> Result<(), &'static str> {
    let k = f
        .keys
        .iter()
        .find(|k| k.id == key_id)
        .ok_or("unlisted key")?;
    if date < k.not_before || k.not_after.is_some_and(|a| date > a) {
        return Err("outside validity window");
    }
    if k.revoked_at.is_some_and(|r| date >= r) {
        return Err("key revoked at that date");
    }
    verify(&k.public_key, &artifact_msg(date, artifact), sig)
        .then_some(())
        .ok_or("bad signature")
}
