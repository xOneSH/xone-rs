//! Pinned official execution-spec fixtures (#10). A missing or unfetched pin
//! cannot mark a gate green.

use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EestError {
    #[error("execution-spec fixtures are not fetched (PIN sha256 is unfetched or missing)")]
    Unfetched,
    #[error("skip {0} has no reason")]
    SkipWithoutReason(String),
    #[error("{0}")]
    Io(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub tag: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SkipFile {
    pub skips: Vec<Skip>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Skip {
    pub id: String,
    pub reason: String,
}

fn pin_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../eest/PIN")
}

fn skips_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../eest/SKIPS.json")
}

/// Parse `conformance/eest/PIN`.
pub fn load_pin() -> Result<Pin, EestError> {
    load_pin_from(&pin_path())
}

pub fn load_pin_from(path: &Path) -> Result<Pin, EestError> {
    let text = std::fs::read_to_string(path).map_err(|e| EestError::Io(e.to_string()))?;
    let mut tag = String::new();
    let mut sha256 = String::new();
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("tag:") {
            tag = v.trim().to_string();
        }
        if let Some(v) = line.strip_prefix("sha256:") {
            sha256 = v.trim().to_string();
        }
    }
    if tag.is_empty() {
        return Err(EestError::Io("PIN has no tag".into()));
    }
    Ok(Pin { tag, sha256 })
}

/// Official fixtures may be used as a gate only when the pin records a hash.
pub fn fixtures_ready(pin: &Pin) -> Result<(), EestError> {
    if pin.sha256.is_empty() || pin.sha256 == "unfetched" {
        Err(EestError::Unfetched)
    } else {
        Ok(())
    }
}

pub fn load_skips() -> Result<SkipFile, EestError> {
    let text = std::fs::read_to_string(skips_path()).map_err(|e| EestError::Io(e.to_string()))?;
    let f: SkipFile = serde_json::from_str(&text).map_err(|e| EestError::Io(e.to_string()))?;
    for s in &f.skips {
        if s.id.is_empty() || s.reason.is_empty() {
            return Err(EestError::SkipWithoutReason(s.id.clone()));
        }
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pin_is_v21_and_records_the_fetched_archive_hash() {
        let p = load_pin().expect("PIN");
        assert_eq!(p.tag, "tests@v21.0.3");
        assert_eq!(
            p.sha256,
            "46bd48fb71a23da084218fe856fe442ab0c8d00c85c1c1aead0d2a965804fd24"
        );
        assert_eq!(fixtures_ready(&p), Ok(()));
    }

    #[test]
    fn unfetched_pin_cannot_mark_a_gate() {
        let p = Pin {
            tag: "tests@v21.0.2".into(),
            sha256: "unfetched".into(),
        };
        assert_eq!(fixtures_ready(&p), Err(EestError::Unfetched));
    }

    #[test]
    fn every_skip_has_a_reason() {
        let f = load_skips().expect("SKIPS");
        assert!(!f.skips.is_empty());
        for s in f.skips {
            assert!(!s.reason.is_empty(), "{}", s.id);
            // #2980: the Engine API stub of #1463 is gone; the skip names where the fixtures run
            assert!(!s.reason.contains("stub"), "{}", s.id);
        }
    }
}
