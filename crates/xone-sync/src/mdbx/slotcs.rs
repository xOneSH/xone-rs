//! The one owner of the `StorageChangeSets` row shape.
//!
//! A row is `block u64 BE || keccak(address) || keccak(slot)` (72 bytes) to the slot's prior value
//! as [`enc_slot_value`](super::codec::enc_slot_value) writes it: big-endian without leading zeros,
//! `[0]` for an absent or zero slot, at most 32 bytes (a legacy 32-byte or empty value reads the
//! same). Inside this crate the table is named only as [`TABLE`] and a row key is built and split
//! only here, so a change of the row layout touches this module, not its callers. The version-1
//! migration (`check_v1`, `rekey_changesets`) keeps its own 60-byte shape.
//!
//! The test `sites_are_known` pins every place in the workspace that names the table or reads its
//! rows without this module (`histidx::idx_of`, `histidx::changeset_value`, `changeset_of`,
//! `spill_changes`), and the generic table tools of the db and tool crates (`Env::open`, `T::ALL`,
//! `T::from_name`, `raw_get`, compaction): a new site fails it until it is routed through this
//! module or reviewed and listed in `slotcs_sites.in`.

use alloy_primitives::{B256, U256};
use xone_db::mdbx::T;

use super::codec::dec_slot_value;

/// The table of per-block storage priors.
pub(crate) const TABLE: T = T::StorageChangeSets;

/// Bytes of a row key: block, address hash, slot hash.
pub(crate) const KEY_LEN: usize = 8 + 32 + 32;

/// The row key of the prior of slot `hs` of account `ha` at block `n`.
pub(crate) fn key(n: u64, ha: &B256, hs: &B256) -> [u8; KEY_LEN] {
    let mut k = [0u8; KEY_LEN];
    k[..8].copy_from_slice(&n.to_be_bytes());
    k[8..40].copy_from_slice(ha.as_slice());
    k[40..].copy_from_slice(hs.as_slice());
    k
}

/// `(block, address hash, slot hash)` of a row key; `None` unless it is exactly [`KEY_LEN`] bytes.
pub(crate) fn split(key: &[u8]) -> Option<(u64, B256, B256)> {
    if key.len() != KEY_LEN {
        return None;
    }
    let n = u64::from_be_bytes(key[..8].try_into().ok()?);
    Some((
        n,
        B256::from_slice(&key[8..40]),
        B256::from_slice(&key[40..]),
    ))
}

/// The prior value a row holds; `None` for a value longer than 32 bytes.
pub(crate) fn prior(val: &[u8]) -> Option<U256> {
    dec_slot_value(val)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    #[test]
    fn key_round_trips_and_only_exact_keys_split() {
        let (ha, hs) = (B256::repeat_byte(0xaa), B256::repeat_byte(0x55));
        let k = key(0x0102_0304_0506_0708, &ha, &hs);
        assert_eq!(k.len(), KEY_LEN);
        assert_eq!(&k[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(split(&k), Some((0x0102_0304_0506_0708, ha, hs)));
        assert_eq!(split(&k[..KEY_LEN - 1]), None);
        assert_eq!(split(&[&k[..], &[0][..]].concat()), None);
        assert_eq!(
            split(&k[..40]),
            None,
            "an account-changeset-length key is refused"
        );
        assert_eq!(split(&[]), None);
    }

    #[test]
    fn prior_reads_compact_legacy_and_empty_values_and_refuses_long_ones() {
        assert_eq!(prior(&[0]), Some(U256::ZERO));
        assert_eq!(prior(&[]), Some(U256::ZERO));
        assert_eq!(prior(&[1, 0]), Some(U256::from(256u64)));
        let legacy = U256::from(7u64).to_be_bytes::<32>();
        assert_eq!(prior(&legacy), Some(U256::from(7u64)));
        assert_eq!(prior(&[0u8; 33]), None);
    }

    /// Patterns that bypass this module's row shape wherever they appear: the table's name (also
    /// as a string), the changeset readers (`changeset_of`, `histidx::changeset_value`, the
    /// `spill_changes` walker), and `histidx::idx_of`, which picks the changeset table of a history
    /// table without naming it.
    const PATTERNS: &[&str] = &[
        "StorageChangeSets",
        "changeset_of(",
        "changeset_value(",
        "idx_of(",
        "spill_changes(",
    ];

    /// Generic table access that reaches the table by walking every table or by name: counted only
    /// in the db and tool crates ([`TOOL_DIRS`]) and the short [`TOOL_ALLOW`] list.
    const TOOL_PATTERNS: &[&str] = &[
        "Env::open(",
        "T::ALL",
        "T::from_name",
        "raw_get(",
        "compact_from(",
        "mdbx::compact(",
    ];

    /// The db and tool crates.
    const TOOL_DIRS: &[&str] = &["bin/xone/", "crates/xone-db/"];

    /// Files outside them that hold a generic tool: the `db_get` debug RPC and compaction after
    /// import.
    const TOOL_ALLOW: &[&str] = &[
        "crates/xone-node/src/services/rpc.rs",
        "crates/xone-node/src/autocompact.rs",
    ];

    fn in_tool_scope(rel: &str) -> bool {
        TOOL_DIRS.iter().any(|d| rel.starts_with(d)) || TOOL_ALLOW.contains(&rel)
    }

    /// `(path from the workspace root, pattern, occurrences)`. Update only with a review of the
    /// new site: it must go through this module, or handle the table generically by logical key.
    const KNOWN: &[(&str, &str, usize)] = &include!("slotcs_sites.in");

    fn workspace_root() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            let p = e.path();
            let name = e.file_name();
            let name = name.to_string_lossy();
            if name.starts_with('.') || name == "target" || name == "fuzz" {
                continue;
            }
            if p.is_dir() {
                walk(&p, out);
            } else if name.ends_with(".rs") {
                out.push(p);
            }
        }
    }

    #[test]
    fn sites_are_known() {
        let root = workspace_root();
        assert!(
            root.join("crates").is_dir(),
            "workspace root not found from {}",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut files = Vec::new();
        for top in ["crates", "bin", "tests"] {
            walk(&root.join(top), &mut files);
        }
        let me = Path::new("crates/xone-sync/src/mdbx/slotcs.rs");
        let mut found: BTreeMap<(String, &str), usize> = BTreeMap::new();
        for f in &files {
            let rel = f.strip_prefix(&root).unwrap_or(f);
            if rel == me {
                continue;
            }
            let Ok(text) = std::fs::read_to_string(f) else {
                continue;
            };
            let rel = rel.to_string_lossy().replace('\\', "/");
            let tool: &[&str] = if in_tool_scope(&rel) {
                TOOL_PATTERNS
            } else {
                &[]
            };
            for &p in PATTERNS.iter().chain(tool) {
                let n = text.matches(p).count();
                if n > 0 {
                    found.insert((rel.clone(), p), n);
                }
            }
        }
        let known: BTreeMap<(String, &str), usize> = KNOWN
            .iter()
            .map(|(f, p, n)| (((*f).to_string(), *p), *n))
            .collect();
        let mut msg = String::new();
        for (k, n) in &found {
            if known.get(k) != Some(n) {
                msg.push_str(&format!(
                    "  {} `{}`: {} now, {:?} known\n",
                    k.0,
                    k.1,
                    n,
                    known.get(k)
                ));
            }
        }
        for (k, n) in &known {
            if !found.contains_key(k) {
                msg.push_str(&format!("  {} `{}`: gone, {} known\n", k.0, k.1, n));
            }
        }
        assert!(
            msg.is_empty(),
            "StorageChangeSets access sites changed (route a new site through slotcs, or review it \
             and update slotcs_sites.in):\n{msg}"
        );
    }
}
