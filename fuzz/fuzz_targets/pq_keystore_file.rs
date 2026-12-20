//! Lab PQ groundwork: the PQ keystore file reader. The input is the file. `stored_public_key` and
//! `decrypt_checked` must refuse or accept without a panic, and no input may pass the pair check
//! of a reader that derives no public key. A scrypt cost above the light profile is skipped here
//! (the reader's own resource policy refuses most of them; this keeps one run short), the same
//! cap as the hostile-input tests in `pq_keystore.rs`. Do not seed this target with a real file.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_signer::pq_keystore::{decrypt_checked, stored_public_key, PairCheck};
use xone_signer::Password;

/// A reader that derives no public key from any secret.
struct NoKey;

impl PairCheck for NoKey {
    fn public_key(&self, _: u16, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// The scrypt cost the file asks for, as the reader will see it; `None` when it is not a
/// JSON object with numbers there.
fn cheap_enough(data: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<serde_json::Value>(data) else {
        return true;
    };
    let p = &v["crypto"]["kdfparams"];
    let n = p["n"].as_u64().unwrap_or(0);
    let r = p["r"].as_u64().unwrap_or(0);
    let p = p["p"].as_u64().unwrap_or(0);
    n <= 1 << 12 && r <= 8 && p <= 1
}

fuzz_target!(|data: &[u8]| {
    let _ = stored_public_key(data);
    if cheap_enough(data) {
        assert!(decrypt_checked(data, &Password::new(b"fuzz".to_vec()), &NoKey).is_err());
    }
});
