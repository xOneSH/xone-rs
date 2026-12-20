//! Runtime validator-key manager: list, import, disable, enable, and rotate
//! without exposing secret material. Changes go through the keystore and a disabled-set
//! file; production is paused on an unsafe transition.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use alloy_primitives::Address;
use serde_json::{json, Value};

use crate::keystore::{self, PasswordSource};

const STATE: &str = "key-manager.json";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyInfo {
    pub address: Address,
    pub file: String,
    pub enabled: bool,
    pub has_safety: bool,
}

fn state_path(datadir: &Path) -> PathBuf {
    datadir.join("xone").join(STATE)
}

/// `address` has its own signer safety record: the base record is this key's, or its
/// `identities/<addr>` record is. Another key's base record does not count.
pub fn has_key_safety(datadir: &Path, address: Address) -> bool {
    use crate::services::safety_file::{dir, peek_record};
    let own = |d: &Path| {
        peek_record(d)
            .and_then(|r| xone_consensus::v2::safety::SafetyRecord::decode(&r).ok())
            .is_some_and(|r| r.identity == address)
    };
    let base = dir(datadir);
    own(&base) || own(&crate::services::producer::identity_dir(&base, address))
}

/// The disabled set. A missing file is an empty set; an unreadable or damaged file is an error,
/// never "nothing disabled".
fn load_disabled(datadir: &Path) -> Result<BTreeSet<Address>, String> {
    let p = state_path(datadir);
    let raw = match std::fs::read(&p) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(e) => return Err(format!("{}: {e}", p.display())),
    };
    let v: Value =
        serde_json::from_slice(&raw).map_err(|e| format!("{}: damaged: {e}", p.display()))?;
    let list = v
        .get("disabled")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{}: damaged: no \"disabled\" list", p.display()))?;
    list.iter()
        .map(|x| {
            x.as_str()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| format!("{}: damaged: not an address: {x}", p.display()))
        })
        .collect()
}

/// Written to a temporary file, synced, renamed over the state file, and the directory synced,
/// so a crash leaves the old or the new set, never a truncated one.
fn store_disabled(datadir: &Path, set: &BTreeSet<Address>) -> Result<(), String> {
    use std::io::Write;
    let dir = datadir.join("xone");
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let body = json!({
        "disabled": set.iter().map(|a| a.to_checksum(None)).collect::<Vec<_>>(),
    });
    let p = state_path(datadir);
    let tmp = p.with_extension("json.tmp");
    let err = |e: std::io::Error| format!("{}: {e}", p.display());
    {
        let mut f = std::fs::File::create(&tmp).map_err(err)?;
        f.write_all(body.to_string().as_bytes()).map_err(err)?;
        f.sync_all().map_err(err)?;
    }
    std::fs::rename(&tmp, &p).map_err(err)?;
    if let Ok(d) = std::fs::File::open(&dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

/// Whether `address` is in the disabled set of `datadir`. The node checks it before it builds
/// the producer's signer and before `miner_start` resumes production.
pub fn is_disabled(datadir: &Path, address: Address) -> Result<bool, String> {
    Ok(load_disabled(datadir)?.contains(&address))
}

/// Refuses a key in the disabled set (or any key when the set cannot be read). Every path that
/// makes a key the producer's signer (`miner_start`, a run-time swap) goes through it.
pub fn refuse_disabled(datadir: &Path, address: Address) -> Result<(), String> {
    if is_disabled(datadir, address)? {
        return Err(format!(
            "validator key {} is disabled; enable it first",
            address.to_checksum(None)
        ));
    }
    Ok(())
}

/// The datadir of a store directory (`<datadir>/xone`), which the admin RPC holds.
pub fn datadir_of(store: &Path) -> &Path {
    match store.file_name() {
        Some(n) if n == "xone" => store.parent().unwrap_or(store),
        _ => store,
    }
}

/// The keys of the keystore. A missing keystore directory has none; one that cannot be read is an
/// error, never an empty list.
pub fn list(datadir: &Path) -> Result<Vec<KeyInfo>, String> {
    let ks = datadir.join("keystore");
    let disabled = load_disabled(datadir)?;
    let mut out = Vec::new();
    for a in keystore::list(&ks)? {
        let file = a
            .path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("")
            .to_owned();
        out.push(KeyInfo {
            address: a.address,
            file,
            enabled: !disabled.contains(&a.address),
            has_safety: has_key_safety(datadir, a.address),
        });
    }
    out.sort_by_key(|k| k.address);
    Ok(out)
}

pub fn import(datadir: &Path, file: &Path, password_file: &Path) -> Result<KeyInfo, String> {
    let a = keystore::import_keystore(
        &datadir.join("keystore"),
        file,
        &PasswordSource::File(password_file.to_path_buf()),
    )?;
    disable(datadir, a.address)?;
    list(datadir)?
        .into_iter()
        .find(|k| k.address == a.address)
        .ok_or_else(|| "imported key not listed".into())
}

pub fn disable(datadir: &Path, address: Address) -> Result<KeyInfo, String> {
    let mut set = load_disabled(datadir)?;
    set.insert(address);
    store_disabled(datadir, &set)?;
    list(datadir)?
        .into_iter()
        .find(|k| k.address == address)
        .ok_or_else(|| format!("{} is not in the keystore", address.to_checksum(None)))
}

/// Removes `address` from the disabled set. It needs a safety record of its own
/// ([`has_key_safety`]); `force` enables it without one and is logged (a key that never signed:
/// its record is made at its first round, and nothing here can know whether it signed elsewhere).
pub fn enable(datadir: &Path, address: Address, force: bool) -> Result<KeyInfo, String> {
    if !has_key_safety(datadir, address) {
        let who = address.to_checksum(None);
        if !force {
            return Err(format!(
                "refuse to enable: no signer safety record of {who}; a slashing-protection record of this key is required (import its history into identities/<address>/safety.rec under the safety directory, since `xone account safety-import` writes the base record, which counts only when its identity is this key; or pass force=true if it never signed anywhere)"
            ));
        }
        tracing::warn!(target: "keyman", "enabling validator key {who} without a safety record of its own (force)");
    }
    let mut set = load_disabled(datadir)?;
    set.remove(&address);
    store_disabled(datadir, &set)?;
    list(datadir)?
        .into_iter()
        .find(|k| k.address == address)
        .ok_or_else(|| format!("{} is not in the keystore", address.to_checksum(None)))
}

pub fn rotate(datadir: &Path, file: &Path, password_file: &Path) -> Result<KeyInfo, String> {
    // The new key is imported and left disabled until enable sees a safety record.
    import(datadir, file, password_file)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn scratch(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("xone-keyman-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).expect("dir");
        p
    }

    /// a record of `who` in `dir`, as the producer writes it.
    fn record(dir: &Path, who: Address) {
        use xone_db::safety::SafetyStore as _;
        let mut f = crate::services::safety_file::FileSafety::open(dir).unwrap();
        let rec = xone_consensus::v2::safety::SafetyRecord::new(who).encode();
        f.persist_intent(b"i", &rec).unwrap();
    }

    #[test]
    fn enable_refuses_without_safety_and_hides_nothing_secret() {
        let d = scratch("enable");
        let pw = d.join("pw");
        std::fs::write(&pw, "s3cret-pass\n").unwrap();
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
        let a = keystore::create(&d.join("keystore"), &PasswordSource::File(pw.clone()), true)
            .expect("new");
        let listed = list(&d).expect("list");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].address, a.address);
        assert!(listed[0].enabled);
        assert!(!listed[0].file.is_empty());
        assert!(!listed[0].has_safety);
        let err = enable(&d, a.address, false).expect_err("safety");
        assert!(err.contains("safety"), "{err}");
        record(&crate::services::safety_file::dir(&d), a.address);
        disable(&d, a.address).expect("disable");
        assert!(!list(&d).unwrap()[0].enabled);
        enable(&d, a.address, false).expect("enable");
        assert!(list(&d).unwrap()[0].enabled);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The base record of key A does not let key B (rotated or imported in) be enabled;
    /// B's own `identities/<addr>` record or an explicit force does.
    #[test]
    fn enable_needs_a_record_of_this_key_not_any_record() {
        let d = scratch("perkey");
        let pw = d.join("pw");
        std::fs::write(&pw, "s3cret-pass\n").unwrap();
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ks = d.join("keystore");
        let a = keystore::create(&ks, &PasswordSource::File(pw.clone()), true).expect("a");
        let b = keystore::create(&ks, &PasswordSource::File(pw.clone()), true).expect("b");
        let base = crate::services::safety_file::dir(&d);
        record(&base, a.address);
        disable(&d, b.address).expect("disable b");
        let has = |who: Address| {
            list(&d)
                .unwrap()
                .iter()
                .find(|k| k.address == who)
                .unwrap()
                .has_safety
        };
        assert!(has(a.address) && !has(b.address));
        let e = enable(&d, b.address, false).expect_err("b has no record");
        assert!(e.contains("safety record"), "{e}");
        assert!(is_disabled(&d, b.address).unwrap());
        assert!(enable(&d, b.address, true).expect("force").enabled);
        disable(&d, b.address).expect("disable b");
        record(
            &crate::services::producer::identity_dir(&base, b.address),
            b.address,
        );
        assert!(has(b.address));
        assert!(enable(&d, b.address, false).expect("own record").enabled);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// a damaged state file is an error and is not rewritten; a missing one is empty;
    /// a store leaves no temporary file.
    #[test]
    fn a_damaged_state_file_fails_closed() {
        let d = scratch("damaged");
        assert!(load_disabled(&d).unwrap().is_empty());
        let b = Address::repeat_byte(0xbb);
        store_disabled(&d, &BTreeSet::from([b])).unwrap();
        assert_eq!(load_disabled(&d).unwrap(), BTreeSet::from([b]));
        assert!(!state_path(&d).with_extension("json.tmp").exists());
        std::fs::write(state_path(&d), b"{\"disabled\": [\"0xbb").unwrap();
        let before = std::fs::read(state_path(&d)).unwrap();
        assert!(load_disabled(&d).is_err());
        assert!(disable(&d, Address::repeat_byte(0xcc)).is_err());
        assert!(list(&d).is_err());
        assert_eq!(std::fs::read(state_path(&d)).unwrap(), before);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// the admin RPC's store dir maps to the datadir, so the state, safety and keystore
    /// paths are the ones the node uses; the disabled set is readable for the producer.
    #[test]
    fn the_store_dir_maps_to_the_datadir_and_disabled_is_seen() {
        let d = scratch("paths");
        let store = d.join("xone");
        assert_eq!(datadir_of(&store), d.as_path());
        assert_eq!(datadir_of(&d), d.as_path());
        let a = Address::repeat_byte(0xaa);
        assert!(!is_disabled(&d, a).unwrap());
        store_disabled(&d, &BTreeSet::from([a])).unwrap();
        assert!(is_disabled(datadir_of(&store), a).unwrap());
        assert_eq!(state_path(&d), store.join(STATE));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// a keystore directory that cannot be read is an error, not an empty keystore; a missing
    /// one is still empty.
    #[test]
    fn an_unreadable_keystore_is_an_error_not_an_empty_list() {
        let d = scratch("unreadable");
        assert!(list(&d).unwrap().is_empty(), "a missing keystore is empty");
        // read_dir cannot open a file (ENOTDIR), also as root, unlike chmod 000
        std::fs::write(d.join("keystore"), b"not a directory").unwrap();
        assert!(
            list(&d).is_err(),
            "an unreadable keystore was listed as empty"
        );
        // the disable is still stored (disabling fails safe), and the unreadable keystore is
        // reported, not taken as a key it does not hold
        assert!(disable(&d, Address::repeat_byte(0xaa)).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
