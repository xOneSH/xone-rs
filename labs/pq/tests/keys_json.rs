#![allow(clippy::unwrap_used, clippy::expect_used)] // lab test: a panic is the failure report
//! `keys.json` lab (`docs/pq/proposals/bridges-release-signing.md` 3.1 and the step-2 vectors
//! that apply to the key list): rotation, revocation, an old artifact against the key current at
//! its date. Lab ECDSA test keys; the release scheme is not chosen here.

#[allow(dead_code)]
#[path = "../src/keys_json.rs"]
mod keys_json;

use k256::ecdsa::SigningKey;
use keys_json::*;

const DAY: u64 = 86_400;
const T0: u64 = 1_800_000_000;

fn sk(n: u8) -> SigningKey {
    SigningKey::from_slice(&[n; 32]).unwrap()
}

fn key(sk: &SigningKey, not_before: u64, not_after: Option<u64>, revoked_at: Option<u64>) -> Key {
    let public_key = public_key(sk);
    Key {
        id: key_id(&public_key),
        public_key,
        not_before,
        not_after,
        revoked_at,
    }
}

fn file(seq: u64, keys: Vec<Key>, signers: &[&SigningKey]) -> KeysFile {
    let mut f = KeysFile {
        seq,
        keys,
        sigs: vec![],
    };
    sign_list(&mut f, signers);
    f
}

/// root = sk(1), release key A = sk(2) (T0..T0+100d), release key B = sk(3) (from T0+90d).
fn v1_v2() -> (KeysFile, KeysFile) {
    let (root, a, b) = (sk(1), sk(2), sk(3));
    let v1 = file(1, vec![key(&a, T0, None, None)], &[&root]);
    let v2 = file(
        2,
        vec![
            key(&a, T0, Some(T0 + 100 * DAY), None),
            key(&b, T0 + 90 * DAY, None, None),
        ],
        &[&root, &a],
    );
    (v1, v2)
}

fn id(n: u8) -> String {
    key_id(&public_key(&sk(n)))
}

#[test]
fn json_round_trip_keeps_signatures_valid() {
    let (v1, v2) = v1_v2();
    let root_pk = public_key(&sk(1));
    let back = from_json(&to_json(&v2)).unwrap();
    assert_eq!(list_text(&back), list_text(&v2));
    assert_eq!(accept_list(&back, &root_pk, Some(&v1)), Ok(()));
}

#[test]
fn rotation_needs_root_and_a_previous_key_and_a_higher_seq() {
    let (root, a, b) = (sk(1), sk(2), sk(3));
    let root_pk = public_key(&root);
    let (v1, v2) = v1_v2();
    assert_eq!(accept_list(&v1, &root_pk, None), Ok(()));
    assert_eq!(accept_list(&v2, &root_pk, Some(&v1)), Ok(()));

    let keys = || {
        vec![
            key(&a, T0, Some(T0 + 100 * DAY), None),
            key(&b, T0 + 90 * DAY, None, None),
        ]
    };
    // root only, previous key missing
    assert_eq!(
        accept_list(&file(2, keys(), &[&root]), &root_pk, Some(&v1)),
        Err("no signature by a previous key")
    );
    // previous key only, root missing
    assert_eq!(
        accept_list(&file(2, keys(), &[&a]), &root_pk, Some(&v1)),
        Err("no root signature")
    );
    // the new key B cannot vouch for itself: it is not in the previous list
    assert_eq!(
        accept_list(&file(2, keys(), &[&root, &b]), &root_pk, Some(&v1)),
        Err("no signature by a previous key")
    );
    // rollback or replay of the same seq
    assert_eq!(
        accept_list(&file(1, keys(), &[&root, &a]), &root_pk, Some(&v1)),
        Err("seq did not increase")
    );
    // a different root
    assert_eq!(
        accept_list(&v2, &public_key(&sk(9)), Some(&v1)),
        Err("no root signature")
    );
}

#[test]
fn revoked_previous_key_cannot_sign_the_next_list() {
    let (root, a, b) = (sk(1), sk(2), sk(3));
    let prev = file(
        2,
        vec![key(&a, T0, None, Some(T0 + DAY)), key(&b, T0, None, None)],
        &[&root],
    );
    let by_a = file(3, vec![key(&b, T0, None, None)], &[&root, &a]);
    let by_b = file(3, vec![key(&b, T0, None, None)], &[&root, &b]);
    let root_pk = public_key(&root);
    assert_eq!(
        accept_list(&by_a, &root_pk, Some(&prev)),
        Err("no signature by a previous key")
    );
    assert_eq!(accept_list(&by_b, &root_pk, Some(&prev)), Ok(()));
}

#[test]
fn tampered_list_is_rejected() {
    let (v1, v2) = v1_v2();
    let root_pk = public_key(&sk(1));
    let mut t = from_json(&to_json(&v2)).unwrap();
    t.keys[1].not_before = T0; // widen the window of key B
    assert_eq!(
        accept_list(&t, &root_pk, Some(&v1)),
        Err("no root signature")
    );
}

#[test]
fn old_artifact_verifies_against_the_key_current_at_its_date() {
    let (_, v2) = v1_v2();
    let art = b"SHA256SUMS of release 1";
    let d_old = T0 + 10 * DAY; // A was current, B not yet listed
    let sig = sign_artifact(&sk(2), d_old, art);
    // against the current list, where A is past its window: still valid at its own date
    assert_eq!(verify_artifact(&v2, &id(2), d_old, art, &sig), Ok(()));
    // the same signature claiming a date after A's window is refused
    assert_eq!(
        verify_artifact(&v2, &id(2), T0 + 200 * DAY, art, &sig),
        Err("outside validity window")
    );
    // the date is signed: a changed date or a changed file does not verify
    assert_eq!(
        verify_artifact(&v2, &id(2), d_old + 1, art, &sig),
        Err("bad signature")
    );
    assert_eq!(
        verify_artifact(&v2, &id(2), d_old, b"other", &sig),
        Err("bad signature")
    );
    // B signs a new release in its own window
    let d_new = T0 + 120 * DAY;
    assert_eq!(
        verify_artifact(&v2, &id(3), d_new, art, &sign_artifact(&sk(3), d_new, art)),
        Ok(())
    );
    // B cannot sign before its window
    assert_eq!(
        verify_artifact(&v2, &id(3), d_old, art, &sign_artifact(&sk(3), d_old, art)),
        Err("outside validity window")
    );
}

#[test]
fn unlisted_key_is_refused() {
    let (_, v2) = v1_v2();
    let art = b"x";
    let d = T0 + 120 * DAY;
    let sig = sign_artifact(&sk(7), d, art);
    assert_eq!(
        verify_artifact(&v2, &id(7), d, art, &sig),
        Err("unlisted key")
    );
    // a listed id with another key's signature
    assert_eq!(
        verify_artifact(&v2, &id(3), d, art, &sig),
        Err("bad signature")
    );
}

#[test]
fn revoked_key_signature_dated_after_revocation_is_refused() {
    let (root, a) = (sk(1), sk(2));
    let rev = T0 + 50 * DAY;
    let f = file(3, vec![key(&a, T0, None, Some(rev))], &[&root]);
    let art = b"x";
    let before = sign_artifact(&a, rev - 1, art);
    let after = sign_artifact(&a, rev, art);
    assert_eq!(verify_artifact(&f, &id(2), rev - 1, art, &before), Ok(()));
    assert_eq!(
        verify_artifact(&f, &id(2), rev, art, &after),
        Err("key revoked at that date")
    );
    // Known limit, pinned so nobody reads this as a guarantee: the date is the signer's claim.
    // A holder of the revoked key can sign with an earlier date; only a timestamp service, a
    // transparency log or a dated countersigned release list closes this (proposal 3.1).
    let backdated = sign_artifact(&a, rev - 1, b"forged");
    assert_eq!(
        verify_artifact(&f, &id(2), rev - 1, b"forged", &backdated),
        Ok(())
    );
}
