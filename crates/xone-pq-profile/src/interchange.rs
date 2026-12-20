//! EIP-8559 leanXMSS Signing Protection Interchange (version `"6"`).
//!
//! Defines a portable JSON format for exporting and importing `used_leaf_ranges` for stateful
//! hash-based signing keys (`leanXMSS`) so a key can move between clients or hosts without ever
//! reusing a one-time leaf.
//!
//! Chain identity mapping: EIP-8559 uses `metadata.genesis_validators_root` (a 32-byte hex root).
//! On XDC chains (`xdc-1`), this field carries the chain's 32-byte `genesis_hash`.

use alloy_primitives::{hex, B256};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Required `metadata.interchange_format_version` value defined by EIP-8559.
pub const INTERCHANGE_FORMAT_VERSION: &str = "6";

/// Typed validation and serialization errors for EIP-8559 interchange documents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterchangeError {
    /// `metadata.interchange_format_version` was not `"6"`.
    UnsupportedVersion(String),
    /// `metadata.genesis_validators_root` was missing or not 32-byte 0x-prefixed hex.
    InvalidRoot(String),
    /// `data[].pubkey` was not valid 0x-prefixed hex or was empty.
    InvalidPubkey(String),
    /// A `used_leaf_ranges` item had non-decimal bounds, out-of-range `u32`, or `first > last`.
    InvalidRange(String),
    /// The document's `genesis_validators_root` did not match this chain's identity.
    WrongChain { expected: B256, got: B256 },
    /// Underlying JSON parse or format error.
    Json(String),
}

impl std::fmt::Display for InterchangeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnsupportedVersion(v) => {
                write!(
                    f,
                    "unsupported interchange_format_version: {v:?} (expected '6')"
                )
            }
            Self::InvalidRoot(s) => write!(f, "invalid genesis_validators_root: {s}"),
            Self::InvalidPubkey(s) => write!(f, "invalid pubkey: {s}"),
            Self::InvalidRange(s) => write!(f, "invalid used_leaf_ranges entry: {s}"),
            Self::WrongChain { expected, got } => {
                write!(
                    f,
                    "wrong chain identity: expected {expected:#x}, got {got:#x}"
                )
            }
            Self::Json(s) => write!(f, "interchange JSON error: {s}"),
        }
    }
}

impl std::error::Error for InterchangeError {}

/// Inclusive one-time leaf range `[first, last]` within `0..=u32::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct LeafRange {
    pub first: u32,
    pub last: u32,
}

impl LeafRange {
    pub fn new(first: u32, last: u32) -> Result<Self, InterchangeError> {
        if first > last {
            return Err(InterchangeError::InvalidRange(format!(
                "first ({first}) > last ({last})"
            )));
        }
        Ok(Self { first, last })
    }

    pub fn single(leaf: u32) -> Self {
        Self {
            first: leaf,
            last: leaf,
        }
    }

    pub fn contains(&self, leaf: u32) -> bool {
        leaf >= self.first && leaf <= self.last
    }
}

/// Sort and merge overlapping or adjacent leaf ranges so the exported file stays compact.
pub fn merge_ranges(ranges: &[LeafRange]) -> Vec<LeafRange> {
    if ranges.is_empty() {
        return Vec::new();
    }
    let mut sorted = ranges.to_vec();
    sorted.sort_by_key(|r| (r.first, r.last));
    let mut out: Vec<LeafRange> = Vec::with_capacity(sorted.len());
    for r in sorted {
        if let Some(last) = out.last_mut() {
            if r.first <= last.last.saturating_add(1) {
                last.last = last.last.max(r.last);
                continue;
            }
        }
        out.push(r);
    }
    out
}

/// Whether `leaf` falls inside any range of `ranges`.
pub fn contains_leaf(ranges: &[LeafRange], leaf: u32) -> bool {
    ranges.iter().any(|r| r.contains(leaf))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metadata {
    pub interchange_format_version: String,
    pub genesis_validators_root: B256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterchangeData {
    pub pubkey: Vec<u8>,
    pub used_leaf_ranges: Vec<LeafRange>,
    pub signed_blocks: Vec<Value>,
    pub signed_attestations: Vec<Value>,
}

/// Validated EIP-8559 version 6 signing protection interchange document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interchange {
    pub metadata: Metadata,
    pub data: Vec<InterchangeData>,
}

#[derive(Serialize, Deserialize)]
struct RawDoc {
    metadata: RawMetadata,
    data: Vec<RawData>,
}

#[derive(Serialize, Deserialize)]
struct RawMetadata {
    interchange_format_version: String,
    genesis_validators_root: String,
}

#[derive(Serialize, Deserialize)]
struct RawRange {
    first: String,
    last: String,
}

#[derive(Serialize, Deserialize)]
struct RawData {
    pubkey: String,
    used_leaf_ranges: Vec<RawRange>,
    #[serde(default)]
    signed_blocks: Vec<Value>,
    #[serde(default)]
    signed_attestations: Vec<Value>,
}

fn parse_decimal_u32(s: &str, field: &str) -> Result<u32, InterchangeError> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InterchangeError::InvalidRange(format!(
            "{field} is not a decimal integer: {s:?}"
        )));
    }
    s.parse::<u32>()
        .map_err(|_| InterchangeError::InvalidRange(format!("{field} out of u32 range: {s:?}")))
}

fn parse_hex_prefixed(s: &str) -> Option<Vec<u8>> {
    let rest = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    hex::decode(rest).ok()
}

impl Interchange {
    /// Construct a fresh version 6 interchange document for a single key.
    pub fn single_key(
        genesis_validators_root: B256,
        pubkey: Vec<u8>,
        ranges: &[LeafRange],
    ) -> Self {
        Self {
            metadata: Metadata {
                interchange_format_version: INTERCHANGE_FORMAT_VERSION.to_string(),
                genesis_validators_root,
            },
            data: vec![InterchangeData {
                pubkey,
                used_leaf_ranges: merge_ranges(ranges),
                signed_blocks: Vec::new(),
                signed_attestations: Vec::new(),
            }],
        }
    }

    /// Keygen interchange output for a newly generated leanXMSS key whose proof of possession
    /// was signed at `pop_leaf` (leaf 0).
    pub fn for_keygen(genesis_validators_root: B256, pubkey: &[u8], pop_leaf: u32) -> Self {
        Self::single_key(
            genesis_validators_root,
            pubkey.to_vec(),
            &[LeafRange::single(pop_leaf)],
        )
    }

    /// Parse and strictly validate an EIP-8559 version 6 JSON document.
    pub fn from_json(json: &str) -> Result<Self, InterchangeError> {
        let raw: RawDoc =
            serde_json::from_str(json).map_err(|e| InterchangeError::Json(e.to_string()))?;
        if raw.metadata.interchange_format_version != INTERCHANGE_FORMAT_VERSION {
            return Err(InterchangeError::UnsupportedVersion(
                raw.metadata.interchange_format_version,
            ));
        }
        let root_bytes =
            parse_hex_prefixed(&raw.metadata.genesis_validators_root).ok_or_else(|| {
                InterchangeError::InvalidRoot(raw.metadata.genesis_validators_root.clone())
            })?;
        if root_bytes.len() != 32 {
            return Err(InterchangeError::InvalidRoot(format!(
                "expected 32 bytes, got {}",
                root_bytes.len()
            )));
        }
        let genesis_validators_root = B256::from_slice(&root_bytes);

        let mut data = Vec::with_capacity(raw.data.len());
        for entry in raw.data {
            let pubkey = parse_hex_prefixed(&entry.pubkey)
                .filter(|b| !b.is_empty())
                .ok_or_else(|| InterchangeError::InvalidPubkey(entry.pubkey.clone()))?;
            let mut ranges = Vec::with_capacity(entry.used_leaf_ranges.len());
            for rr in entry.used_leaf_ranges {
                let first = parse_decimal_u32(&rr.first, "first")?;
                let last = parse_decimal_u32(&rr.last, "last")?;
                ranges.push(LeafRange::new(first, last)?);
            }
            data.push(InterchangeData {
                pubkey,
                used_leaf_ranges: ranges,
                signed_blocks: entry.signed_blocks,
                signed_attestations: entry.signed_attestations,
            });
        }

        Ok(Self {
            metadata: Metadata {
                interchange_format_version: INTERCHANGE_FORMAT_VERSION.to_string(),
                genesis_validators_root,
            },
            data,
        })
    }

    /// Serialize to pretty-printed EIP-8559 version 6 JSON with merged ranges.
    pub fn to_json_pretty(&self) -> Result<String, InterchangeError> {
        let raw = RawDoc {
            metadata: RawMetadata {
                interchange_format_version: INTERCHANGE_FORMAT_VERSION.to_string(),
                genesis_validators_root: format!("{:#x}", self.metadata.genesis_validators_root),
            },
            data: self
                .data
                .iter()
                .map(|d| RawData {
                    pubkey: format!("0x{}", hex::encode(&d.pubkey)),
                    used_leaf_ranges: merge_ranges(&d.used_leaf_ranges)
                        .into_iter()
                        .map(|r| RawRange {
                            first: r.first.to_string(),
                            last: r.last.to_string(),
                        })
                        .collect(),
                    signed_blocks: d.signed_blocks.clone(),
                    signed_attestations: d.signed_attestations.clone(),
                })
                .collect(),
        };
        serde_json::to_string_pretty(&raw).map_err(|e| InterchangeError::Json(e.to_string()))
    }

    /// Verify that this document targets `expected_chain_root` (`genesis_hash` on XDC).
    pub fn verify_chain(&self, expected_chain_root: B256) -> Result<(), InterchangeError> {
        if self.metadata.genesis_validators_root != expected_chain_root {
            return Err(InterchangeError::WrongChain {
                expected: expected_chain_root,
                got: self.metadata.genesis_validators_root,
            });
        }
        Ok(())
    }

    /// Return merged `used_leaf_ranges` across all entries matching `pubkey`.
    pub fn ranges_for_pubkey(&self, pubkey: &[u8]) -> Vec<LeafRange> {
        let all: Vec<LeafRange> = self
            .data
            .iter()
            .filter(|d| d.pubkey == pubkey)
            .flat_map(|d| d.used_leaf_ranges.iter().copied())
            .collect();
        merge_ranges(&all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_merges_overlapping_and_unordered_ranges() {
        let root = B256::repeat_byte(0xab);
        let pk = vec![0x42u8; 36];
        let json = format!(
            r#"{{
              "metadata": {{
                "interchange_format_version": "6",
                "genesis_validators_root": "{root:#x}"
              }},
              "data": [{{
                "pubkey": "0x{}",
                "used_leaf_ranges": [
                  {{"first": "10", "last": "20"}},
                  {{"first": "0", "last": "5"}},
                  {{"first": "6", "last": "9"}},
                  {{"first": "15", "last": "25"}},
                  {{"first": "100", "last": "100"}}
                ],
                "signed_blocks": [],
                "signed_attestations": []
              }}]
            }}"#,
            hex::encode(&pk)
        );
        let parsed = Interchange::from_json(&json).expect("valid v6");
        parsed.verify_chain(root).expect("matching chain");
        let merged = parsed.ranges_for_pubkey(&pk);
        assert_eq!(
            merged,
            vec![
                LeafRange::new(0, 25).unwrap(),
                LeafRange::new(100, 100).unwrap(),
            ]
        );
        assert!(contains_leaf(&merged, 0));
        assert!(contains_leaf(&merged, 25));
        assert!(!contains_leaf(&merged, 26));
        assert!(contains_leaf(&merged, 100));

        let out = parsed.to_json_pretty().unwrap();
        let reparsed = Interchange::from_json(&out).unwrap();
        assert_eq!(reparsed.ranges_for_pubkey(&pk), merged);
    }

    #[test]
    fn rejects_wrong_version_bad_bounds_and_wrong_chain() {
        let root = B256::repeat_byte(0x11);
        let bad_ver = format!(
            r#"{{"metadata":{{"interchange_format_version":"5","genesis_validators_root":"{root:#x}"}},"data":[]}}"#
        );
        assert!(matches!(
            Interchange::from_json(&bad_ver),
            Err(InterchangeError::UnsupportedVersion(_))
        ));

        let reversed = format!(
            r#"{{"metadata":{{"interchange_format_version":"6","genesis_validators_root":"{root:#x}"}},"data":[{{"pubkey":"0x01","used_leaf_ranges":[{{"first":"10","last":"9"}}]}}]}}"#
        );
        assert!(matches!(
            Interchange::from_json(&reversed),
            Err(InterchangeError::InvalidRange(_))
        ));

        let overflow = format!(
            r#"{{"metadata":{{"interchange_format_version":"6","genesis_validators_root":"{root:#x}"}},"data":[{{"pubkey":"0x01","used_leaf_ranges":[{{"first":"0","last":"4294967296"}}]}}]}}"#
        );
        assert!(matches!(
            Interchange::from_json(&overflow),
            Err(InterchangeError::InvalidRange(_))
        ));

        let ok = Interchange::for_keygen(root, &[0xaa; 36], 0);
        assert_eq!(
            ok.ranges_for_pubkey(&[0xaa; 36]),
            vec![LeafRange::single(0)]
        );
        assert!(matches!(
            ok.verify_chain(B256::repeat_byte(0x22)),
            Err(InterchangeError::WrongChain { .. })
        ));
    }
}
