//! ERC-8499 curve-free post-quantum seed derivation (`HKDF-SHA256` with salt `"HBKD/v1"`)
//! and ERC-8517/8519 non-BLS hierarchical key derivation (`m/5326/3600/...`).
//!
//! Stateless schemes (`ML-DSA-65`, `SLH-DSA-128s`) can be deterministically derived and
//! exported into encrypted `xone-pq-2` non-BLS keystores. Stateful hash-based schemes
//! (`leanXMSS`) are strictly blocked from seed-only restoration unless a validated EIP-8559
//! version `"6"` signing-protection interchange document (`used_leaf_ranges`) is supplied.

use alloy_primitives::hex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::keystore_dir::Kdf;
use crate::pq_keystore;
use crate::secret::Password;

/// ERC-8499 domain separation salt for curve-free hierarchical backup key derivation.
pub const HBKD_SALT: &[u8] = b"HBKD/v1";

/// ERC-8517 / ERC-8519 non-BLS derivation root prefix (`m/5326/3600`).
pub const NON_BLS_PURPOSE: u32 = 5326;
pub const NON_BLS_COIN_TYPE: u32 = 3600;

/// Supported post-quantum schemes for HBKD derivation and safety checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqScheme {
    /// FIPS 204 ML-DSA-65 (stateless, algorithm id 0x0002).
    MlDsa65,
    /// FIPS 205 SLH-DSA-SHA2-128s (stateless, algorithm id 0x0004).
    SlhDsa128s,
    /// Stateful leanXMSS (algorithm id 0x0006; requires EIP-8559 interchange on any restore).
    LeanXmss,
}

impl PqScheme {
    pub fn parse(name: &str) -> Result<Self, HbkdError> {
        match name.to_ascii_lowercase().as_str() {
            "ml-dsa-65" | "mldsa65" => Ok(Self::MlDsa65),
            "slh-dsa-128s" | "slhdsa128s" => Ok(Self::SlhDsa128s),
            "lean-xmss" | "leanxmss" => Ok(Self::LeanXmss),
            _ => Err(HbkdError::UnknownScheme(name.to_string())),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::MlDsa65 => "ML-DSA-65",
            Self::SlhDsa128s => "SLH-DSA-128s",
            Self::LeanXmss => "leanXMSS",
        }
    }

    pub fn algorithm_id(self) -> u16 {
        match self {
            Self::MlDsa65 => xone_primitives::pq_scheme::ML_DSA_65.id,
            Self::SlhDsa128s => xone_primitives::pq_scheme::SLH_DSA_SHA2_128S.id,
            Self::LeanXmss => xone_primitives::pq_scheme::LEAN_XMSS_2L16.id,
        }
    }

    pub fn is_stateful(self) -> bool {
        matches!(self, Self::LeanXmss)
    }

    /// Expected derived seed length in bytes for each scheme.
    pub fn seed_len(self) -> usize {
        match self {
            Self::MlDsa65 => 32,
            Self::SlhDsa128s => 48,
            Self::LeanXmss => 32,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HbkdError {
    #[error("seed must be at least 16 bytes (got {0})")]
    SeedTooShort(usize),
    #[error("invalid derivation path: {0}")]
    InvalidPath(String),
    #[error("invalid HKDF output length: {0}")]
    InvalidLength(usize),
    #[error("unknown PQ scheme: {0}")]
    UnknownScheme(String),
    #[error(
        "refused seed-only restore for stateful scheme {0}: an EIP-8559 version 6 interchange file with used_leaf_ranges is required to prevent one-time leaf reuse"
    )]
    StatefulRestoreRequiresInterchange(&'static str),
    #[error("invalid EIP-8559 interchange file: {0}")]
    InvalidInterchange(String),
    #[error("keystore error: {0}")]
    Keystore(String),
}

/// Result of an ERC-8499 / ERC-8517 curve-free derivation.
pub struct DerivedPqSeed {
    pub scheme: PqScheme,
    pub path: String,
    pub fingerprint: [u8; 8],
    pub seed: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for DerivedPqSeed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DerivedPqSeed")
            .field("scheme", &self.scheme)
            .field("path", &self.path)
            .field(
                "fingerprint",
                &format!("0x{}", hex::encode(self.fingerprint)),
            )
            .field("seed", &"[REDACTED]")
            .finish()
    }
}

/// Pure RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let h = Sha256::digest(key);
        k[..32].copy_from_slice(&h);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut res = [0u8; 32];
    res.copy_from_slice(&out);
    res
}

/// RFC 5869 HKDF-Extract(salt, ikm) using SHA-256.
pub fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; 32]> {
    let salt_bytes = if salt.is_empty() {
        &[0u8; 32][..]
    } else {
        salt
    };
    Zeroizing::new(hmac_sha256(salt_bytes, ikm))
}

/// RFC 5869 HKDF-Expand(prk, info, len) using SHA-256.
pub fn hkdf_expand(
    prk: &[u8; 32],
    info: &[u8],
    len: usize,
) -> Result<Zeroizing<Vec<u8>>, HbkdError> {
    if len == 0 || len > 255 * 32 {
        return Err(HbkdError::InvalidLength(len));
    }
    let mut okm = Zeroizing::new(Vec::with_capacity(len));
    let mut prev: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let t = hmac_sha256(prk, &msg);
        let take = (len - okm.len()).min(32);
        okm.extend_from_slice(&t[..take]);
        prev = t.to_vec();
        counter = counter
            .checked_add(1)
            .ok_or(HbkdError::InvalidLength(len))?;
    }
    Ok(okm)
}

/// ERC-8499 master PRK: `HKDF-Extract(salt="HBKD/v1", ikm=seed)`.
pub fn master_prk(seed: &[u8]) -> Result<Zeroizing<[u8; 32]>, HbkdError> {
    if seed.len() < 16 {
        return Err(HbkdError::SeedTooShort(seed.len()));
    }
    Ok(hkdf_extract(HBKD_SALT, seed))
}

/// Deterministic 8-byte ERC-8499 restore fingerprint for `seed`.
pub fn restore_fingerprint(seed: &[u8]) -> Result<[u8; 8], HbkdError> {
    let prk = master_prk(seed)?;
    let expanded = hkdf_expand(&prk, b"HBKD/v1/fingerprint", 32)?;
    let mut fp = [0u8; 8];
    fp.copy_from_slice(&expanded[..8]);
    Ok(fp)
}

fn parse_path(path: &str) -> Result<Vec<u32>, HbkdError> {
    let rest = path
        .strip_prefix("m/")
        .ok_or_else(|| HbkdError::InvalidPath(path.to_string()))?;
    if rest.is_empty() {
        return Err(HbkdError::InvalidPath(path.to_string()));
    }
    let mut out = Vec::new();
    for seg in rest.split('/') {
        let (num_str, hardened) = match seg.strip_suffix('\'') {
            Some(s) => (s, true),
            None => (seg, false),
        };
        if num_str.is_empty() || !num_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HbkdError::InvalidPath(path.to_string()));
        }
        let n: u32 = num_str
            .parse()
            .map_err(|_| HbkdError::InvalidPath(path.to_string()))?;
        if hardened && n >= 0x8000_0000 {
            return Err(HbkdError::InvalidPath(path.to_string()));
        }
        out.push(if hardened { n | 0x8000_0000 } else { n });
    }
    Ok(out)
}

/// Curve-free hierarchical derivation along `path` (e.g. `m/5326/3600/0/0/2`).
pub fn derive_path(
    seed: &[u8],
    path: &str,
    out_len: usize,
) -> Result<Zeroizing<Vec<u8>>, HbkdError> {
    let segments = parse_path(path)?;
    let mut prk = master_prk(seed)?;
    for seg in segments {
        let mut info = Vec::with_capacity(18);
        info.extend_from_slice(b"HBKD/v1/child:");
        info.extend_from_slice(&seg.to_be_bytes());
        let child = hkdf_expand(&prk, &info, 32)?;
        let mut next = [0u8; 32];
        next.copy_from_slice(&child);
        prk = Zeroizing::new(next);
    }
    let mut final_info = Vec::with_capacity(12 + path.len());
    final_info.extend_from_slice(b"HBKD/v1/key:");
    final_info.extend_from_slice(path.as_bytes());
    hkdf_expand(&prk, &final_info, out_len)
}

/// Canonical ERC-8517/8519 non-BLS derivation path for `scheme` and `account_index`.
pub fn non_bls_path(scheme: PqScheme, account_index: u32) -> String {
    format!(
        "m/{NON_BLS_PURPOSE}/{NON_BLS_COIN_TYPE}/{account_index}/0/{}",
        scheme.algorithm_id()
    )
}

/// Validate an EIP-8559 version `"6"` interchange JSON document before allowing stateful restore.
pub fn validate_eip8559_interchange(json_text: &str) -> Result<usize, HbkdError> {
    let doc: Value = serde_json::from_str(json_text)
        .map_err(|e| HbkdError::InvalidInterchange(e.to_string()))?;
    let ver = doc["metadata"]["interchange_format_version"]
        .as_str()
        .ok_or_else(|| {
            HbkdError::InvalidInterchange("missing metadata.interchange_format_version".into())
        })?;
    if ver != "6" {
        return Err(HbkdError::InvalidInterchange(format!(
            "unsupported interchange_format_version {ver:?} (expected '6')"
        )));
    }
    let root = doc["metadata"]["genesis_validators_root"]
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .and_then(|h| hex::decode(h).ok())
        .filter(|b| b.len() == 32)
        .ok_or_else(|| {
            HbkdError::InvalidInterchange("invalid metadata.genesis_validators_root".into())
        })?;
    let _ = root;
    let data = doc["data"]
        .as_array()
        .filter(|a| !a.is_empty())
        .ok_or_else(|| HbkdError::InvalidInterchange("data array must be non-empty".into()))?;
    let mut total_ranges = 0usize;
    for entry in data {
        let ranges = entry["used_leaf_ranges"]
            .as_array()
            .filter(|a| !a.is_empty())
            .ok_or_else(|| {
                HbkdError::InvalidInterchange("entry has empty or missing used_leaf_ranges".into())
            })?;
        for r in ranges {
            let first: u32 = r["first"]
                .as_str()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| HbkdError::InvalidInterchange("invalid range.first".into()))?;
            let last: u32 = r["last"]
                .as_str()
                .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| HbkdError::InvalidInterchange("invalid range.last".into()))?;
            if first > last {
                return Err(HbkdError::InvalidInterchange(format!(
                    "range first ({first}) > last ({last})"
                )));
            }
            total_ranges += 1;
        }
    }
    Ok(total_ranges)
}

/// Derive a PQ seed for `scheme` at `account_index`, enforcing the stateful-key safety guard:
/// `PqScheme::LeanXmss` is refused unless a valid EIP-8559 version 6 interchange JSON document
/// is provided.
pub fn derive_for_restore(
    seed: &[u8],
    scheme: PqScheme,
    account_index: u32,
    eip8559_interchange_json: Option<&str>,
) -> Result<DerivedPqSeed, HbkdError> {
    if scheme.is_stateful() {
        let Some(ic) = eip8559_interchange_json else {
            return Err(HbkdError::StatefulRestoreRequiresInterchange(scheme.name()));
        };
        validate_eip8559_interchange(ic)?;
    }
    let fingerprint = restore_fingerprint(seed)?;
    let path = non_bls_path(scheme, account_index);
    let derived = derive_path(seed, &path, scheme.seed_len())?;
    Ok(DerivedPqSeed {
        scheme,
        path,
        fingerprint,
        seed: derived,
    })
}

/// Encrypt a derived stateless PQ seed into a `xone-pq-2` non-BLS keystore JSON file annotated
/// with `hbkd` derivation metadata (`HBKD/v1`, path, restore fingerprint).
pub fn encrypt_derived_keystore(
    derived: &DerivedPqSeed,
    secret_key_bytes: &[u8],
    public_key_bytes: &[u8],
    password: &Password,
    kdf: Kdf,
) -> Result<String, HbkdError> {
    if derived.scheme.is_stateful() {
        return Err(HbkdError::StatefulRestoreRequiresInterchange(
            derived.scheme.name(),
        ));
    }
    let base_json = pq_keystore::encrypt(
        derived.scheme.algorithm_id(),
        secret_key_bytes,
        public_key_bytes,
        password,
        kdf,
    )
    .map_err(|e| HbkdError::Keystore(e.to_string()))?;
    let mut doc: Value =
        serde_json::from_str(&base_json).map_err(|e| HbkdError::Keystore(e.to_string()))?;
    doc["hbkd"] = json!({
        "version": "HBKD/v1",
        "path": derived.path,
        "fingerprint": format!("0x{}", hex::encode(derived.fingerprint)),
    });
    serde_json::to_string_pretty(&doc).map_err(|e| HbkdError::Keystore(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5869 Appendix A.1 (Basic test case with SHA-256).
    #[test]
    fn rfc5869_test_case_1_sha256_vector() {
        let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let salt = hex::decode("000102030405060708090a0b0c").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let prk = hkdf_extract(&salt, &ikm);
        assert_eq!(
            hex::encode(*prk),
            "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
        );
        let okm = hkdf_expand(&prk, &info, 42).unwrap();
        assert_eq!(
            hex::encode(okm.as_slice()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn hbkd_v1_deterministic_derivation_and_fingerprint() {
        let seed = [0x42u8; 32];
        let d1 = derive_for_restore(&seed, PqScheme::MlDsa65, 0, None).unwrap();
        let d2 = derive_for_restore(&seed, PqScheme::MlDsa65, 0, None).unwrap();
        assert_eq!(d1.path, "m/5326/3600/0/0/2");
        assert_eq!(d1.fingerprint, d2.fingerprint);
        assert_eq!(d1.seed.as_slice(), d2.seed.as_slice());
        assert_eq!(d1.seed.len(), 32);

        let slh = derive_for_restore(&seed, PqScheme::SlhDsa128s, 0, None).unwrap();
        assert_eq!(slh.path, "m/5326/3600/0/0/4");
        assert_eq!(slh.seed.len(), 48);
        assert_eq!(slh.fingerprint, d1.fingerprint);
        assert_ne!(&slh.seed[..32], d1.seed.as_slice());

        let acc1 = derive_for_restore(&seed, PqScheme::MlDsa65, 1, None).unwrap();
        assert_ne!(acc1.seed.as_slice(), d1.seed.as_slice());
    }

    #[test]
    fn stateful_leanxmss_restore_refused_without_valid_eip8559_interchange() {
        let seed = [0x77u8; 32];
        assert!(matches!(
            derive_for_restore(&seed, PqScheme::LeanXmss, 0, None),
            Err(HbkdError::StatefulRestoreRequiresInterchange("leanXMSS"))
        ));

        // Version 5 is refused.
        let bad_v5 = r#"{"metadata":{"interchange_format_version":"5","genesis_validators_root":"0x1111111111111111111111111111111111111111111111111111111111111111"},"data":[{"pubkey":"0x01","used_leaf_ranges":[{"first":"0","last":"0"}]}]}"#;
        assert!(matches!(
            derive_for_restore(&seed, PqScheme::LeanXmss, 0, Some(bad_v5)),
            Err(HbkdError::InvalidInterchange(_))
        ));

        // Valid EIP-8559 version 6 with used_leaf_ranges is accepted.
        let good_v6 = r#"{"metadata":{"interchange_format_version":"6","genesis_validators_root":"0x1111111111111111111111111111111111111111111111111111111111111111"},"data":[{"pubkey":"0x01","used_leaf_ranges":[{"first":"0","last":"12"}]}]}"#;
        let ok = derive_for_restore(&seed, PqScheme::LeanXmss, 0, Some(good_v6)).unwrap();
        assert_eq!(ok.path, "m/5326/3600/0/0/6");
    }

    #[test]
    fn non_bls_keystore_round_trips_with_hbkd_metadata() {
        let seed = [0x99u8; 32];
        let derived = derive_for_restore(&seed, PqScheme::MlDsa65, 0, None).unwrap();
        let (sk_len, pk_len) = pq_keystore::sizes(0x0002).unwrap();
        let sk = vec![0x11u8; sk_len];
        let pk = vec![0x22u8; pk_len];
        let pw = Password::new(b"test-pw".to_vec());
        let ks = encrypt_derived_keystore(&derived, &sk, &pk, &pw, Kdf::Light).unwrap();
        let parsed: Value = serde_json::from_str(&ks).unwrap();
        assert_eq!(parsed["hbkd"]["version"], "HBKD/v1");
        assert_eq!(parsed["hbkd"]["path"], "m/5326/3600/0/0/2");
        assert_eq!(
            parsed["hbkd"]["fingerprint"],
            format!("0x{}", hex::encode(derived.fingerprint))
        );
        struct Accept(Vec<u8>);
        impl pq_keystore::PairCheck for Accept {
            fn public_key(&self, _: u16, _: &[u8]) -> Option<Vec<u8>> {
                Some(self.0.clone())
            }
        }
        let opened = pq_keystore::decrypt_checked(ks.as_bytes(), &pw, &Accept(pk.clone())).unwrap();
        assert_eq!(opened.algorithm, 0x0002);
        assert_eq!(opened.secret.as_slice(), sk.as_slice());
        assert_eq!(opened.public_key.as_slice(), pk.as_slice());
    }

    #[test]
    fn hbkd_algorithm_ids_match_pq_scheme_table() {
        assert_eq!(
            PqScheme::MlDsa65.algorithm_id(),
            xone_primitives::pq_scheme::ML_DSA_65.id
        );
        assert_eq!(PqScheme::MlDsa65.algorithm_id(), 0x0002);

        assert_eq!(
            PqScheme::SlhDsa128s.algorithm_id(),
            xone_primitives::pq_scheme::SLH_DSA_SHA2_128S.id
        );
        assert_eq!(PqScheme::SlhDsa128s.algorithm_id(), 0x0004);
        assert_ne!(
            PqScheme::SlhDsa128s.algorithm_id(),
            xone_primitives::pq_scheme::ML_DSA_87.id,
            "SLH-DSA-SHA2-128s must not collide with ML-DSA-87 (0x0003)"
        );

        assert_eq!(
            PqScheme::LeanXmss.algorithm_id(),
            xone_primitives::pq_scheme::LEAN_XMSS_2L16.id
        );
        assert_eq!(PqScheme::LeanXmss.algorithm_id(), 0x0006);
    }
}
