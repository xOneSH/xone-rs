//! Public leanXMSS verification vectors through the pinned primitive the node's
//! `PqPair::EcdsaLeanXmss` calls: leanVM `c61a17c4` (tag `bindings-v0.23.0-beta.3`), with the same
//! byte conversions as `PqPair::verify`. The vectors are `vectors/` of
//! `ethereum/leanxmss-evm-verifier` at `b7378cb34a98ad8d5670fdc3204780e74929a2a9`, which follows the same
//! leanVM commit. They are not vendored (the source repository has no licence file):
//! `labs/pq/xcheck/leanxmss/run.sh` checks them out, checks their `SHA256SUMS` and runs this test
//! with `LEANXMSS_EVM_VECTORS` set (at build time) to that `vectors/` directory. The test is ignored in
//! a plain run and fails when the variable is unset, so it never passes on an empty corpus.
//!
//! Every case must give its listed output: `true` verifies (and carries the listed leaf), `false`
//! does not, `null` (a field that is not 36, 36 and 1,894 bytes) is refused by the length conversion.
#![allow(clippy::expect_used, clippy::indexing_slicing)] // test code: a panic is the failure signal

use lean_xmss::{LeanXmssPublicKey, LeanXmssSignature, PUB_KEY_SIZE, SIG_SIZE};
use std::path::{Path, PathBuf};

fn unhex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").expect("0x prefix");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

/// `data.yaml`: three single-quoted hex fields in the order public key, message, signature (the
/// format the source's own loaders split on quotes).
fn load(dir: &Path, path: &str) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let text = std::fs::read_to_string(dir.join(path).join("data.yaml")).expect("data.yaml");
    let q: Vec<&str> = text.split('\'').collect();
    assert!(q.len() >= 7, "{path}: three quoted fields");
    (unhex(q[1]), unhex(q[3]), unhex(q[5]))
}

/// The node's conversions then the primitive: `None` when a length is not the scheme's.
fn verdict(pk: &[u8], m: &[u8], sig: &[u8]) -> Option<Option<u32>> {
    let pk = LeanXmssPublicKey::from_bytes(<&[u8; PUB_KEY_SIZE]>::try_from(pk).ok()?);
    let m: &[u8; 36] = m.try_into().ok()?;
    let sig = LeanXmssSignature::from_bytes(<&[u8; SIG_SIZE]>::try_from(sig).ok()?);
    Some(lean_xmss::verify(&pk, m, &sig).then_some(sig.leaf_index()))
}

#[test]
#[ignore = "needs the pinned vector checkout: labs/pq/xcheck/leanxmss/run.sh"]
fn leanxmss_evm_vectors_give_their_outputs() {
    // read at build time (cargo rebuilds the test when it changes): no environment read at run time
    let Some(dir) = option_env!("LEANXMSS_EVM_VECTORS") else {
        panic!("LEANXMSS_EVM_VECTORS: the vectors/ dir of the pinned checkout (run.sh sets it)")
    };
    let dir = PathBuf::from(dir);
    let list: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("cases.json")).expect("cases.json"))
            .expect("cases.json is JSON");
    let cases = list["cases"].as_array().expect("cases");
    let mut n = [0usize; 3]; // true, false, null
    for c in cases {
        let path = c["path"].as_str().expect("path");
        let (pk, m, sig) = load(&dir, path);
        let got = verdict(&pk, &m, &sig);
        match c["output"].as_bool() {
            Some(true) => {
                let leaf = u32::try_from(c["leaf"].as_u64().expect("leaf")).expect("u32 leaf");
                assert_eq!(got, Some(Some(leaf)), "{path}: must verify at its leaf");
                n[0] += 1;
            }
            Some(false) => {
                assert_eq!(got, Some(None), "{path}: must not verify");
                n[1] += 1;
            }
            None => {
                assert!(c["output"].is_null(), "{path}: output");
                assert_eq!(got, None, "{path}: a wrong length must be refused");
                n[2] += 1;
            }
        }
    }
    println!(
        "leanxmss-evm vectors: {} cases, {} verify, {} rejected, {} refused by length",
        cases.len(),
        n[0],
        n[1],
        n[2]
    );
    // the pinned list: 756 cases, 233 verify, 500 rejected at valid sizes, 23 of another size
    assert_eq!((cases.len(), n), (756, [233, 500, 23]));
}
