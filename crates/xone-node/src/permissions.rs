//! Besu's local account allowlist (#2240; `--permissions-accounts-config-file`): a TOML file with
//! `accounts-allowlist = ["0x…", …]`. With `--permissions.accounts <file>` the pool admits a
//! transaction only when its sender is listed. XDPoS signing (0x89) and randomize (0x90)
//! transactions are exempt so a validator keeps sealing. Block import does not look at the list:
//! it is a local admission policy, as in Besu, not a consensus rule. The opt-in `perm` namespace
//! edits the list and writes it back to the file. Other keys in the file are kept.

use alloy_primitives::{address, Address};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

const KEY: &str = "accounts-allowlist";
/// The XDPoS system contracts whose transactions the allowlist never stops.
const EXEMPT: [Address; 2] = [
    address!("0000000000000000000000000000000000000089"),
    address!("0000000000000000000000000000000000000090"),
];

/// Besu `AllowlistOperationResult`, as the error each one answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermError {
    Empty,
    Invalid,
    Duplicated,
    Existing,
    Absent,
    PersistFail,
    FileSync,
    Reload,
}

impl PermError {
    /// Besu `RpcErrorType` text (all -32000).
    pub fn message(self) -> &'static str {
        match self {
            Self::Empty => "Request contains an empty list of accounts",
            Self::Invalid => "Request contains an invalid account",
            Self::Duplicated => "Request contains duplicate accounts",
            Self::Existing => "Cannot add an existing account to allowlist",
            Self::Absent => "Cannot remove an absent account from allowlist",
            Self::PersistFail => {
                "Unable to persist changes to allowlist configuration file. Changes reverted"
            }
            Self::FileSync => {
                "The permissioning allowlist configuration file is out of sync.  The changes have been applied, but not persisted to disk"
            }
            Self::Reload => {
                "Error reloading permissions file. Please use perm_getAccountsAllowlist and perm_getNodesAllowlist to review the current state of the allowlists"
            }
        }
    }
}

#[derive(Debug)]
pub struct AccountAllowlist {
    path: PathBuf,
    list: Mutex<Vec<Address>>,
}

fn parse_entry(s: &str) -> Option<Address> {
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
    (h.len() == 40).then(|| h.parse::<Address>().ok()).flatten()
}

fn read_file(path: &Path) -> Result<(toml::Table, Vec<Address>), String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let table: toml::Table = text
        .parse()
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut list = Vec::new();
    if let Some(v) = table.get(KEY) {
        let arr = v
            .as_array()
            .ok_or_else(|| format!("{}: {KEY} must be a list", path.display()))?;
        for e in arr {
            let a = e
                .as_str()
                .and_then(parse_entry)
                .ok_or_else(|| format!("{}: invalid account {e}", path.display()))?;
            if !list.contains(&a) {
                list.push(a);
            }
        }
    }
    Ok((table, list))
}

impl AccountAllowlist {
    /// Reads `path` (a missing file is an empty list, written on the first change).
    pub fn load(path: impl Into<PathBuf>) -> Result<Self, String> {
        let path = path.into();
        let (_, list) = read_file(&path)?;
        Ok(Self {
            path,
            list: Mutex::new(list),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Address>> {
        self.list.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The listed accounts, lowercase hex, in file order (`perm_getAccountsAllowlist`).
    pub fn accounts(&self) -> Vec<String> {
        self.lock().iter().map(|a| format!("{a:#x}")).collect()
    }

    /// Whether the pool may admit a transaction from `from` to `to`.
    pub fn permits(&self, from: Address, to: Option<Address>) -> bool {
        to.is_some_and(|t| EXEMPT.contains(&t)) || self.lock().contains(&from)
    }

    fn validate(entries: &[String]) -> Result<Vec<Address>, PermError> {
        if entries.is_empty() {
            return Err(PermError::Empty);
        }
        let list: Vec<Address> = entries
            .iter()
            .map(|s| parse_entry(s).ok_or(PermError::Invalid))
            .collect::<Result<_, _>>()?;
        for (i, a) in list.iter().enumerate() {
            if list[..i].contains(a) {
                return Err(PermError::Duplicated);
            }
        }
        Ok(list)
    }

    /// Writes `next` to the file when the file still holds `prev`; Besu's order: an out-of-sync
    /// file keeps the change in memory and reports it, a failed write reverts it.
    fn commit(&self, g: &mut Vec<Address>, prev: Vec<Address>) -> Result<(), PermError> {
        let (mut table, on_disk) = match read_file(&self.path) {
            Ok(x) => x,
            Err(_) => return Err(PermError::FileSync),
        };
        if on_disk != prev {
            return Err(PermError::FileSync);
        }
        table.insert(
            KEY.to_owned(),
            toml::Value::Array(
                g.iter()
                    .map(|a| toml::Value::String(format!("{a:#x}")))
                    .collect(),
            ),
        );
        let tmp = self.path.with_extension("toml.tmp");
        let wrote = toml::to_string(&table)
            .map_err(|e| e.to_string())
            .and_then(|s| std::fs::write(&tmp, s).map_err(|e| e.to_string()))
            .and_then(|()| std::fs::rename(&tmp, &self.path).map_err(|e| e.to_string()));
        if wrote.is_err() {
            *g = prev;
            return Err(PermError::PersistFail);
        }
        Ok(())
    }

    /// `perm_addAccountsToAllowlist`.
    pub fn add(&self, entries: &[String]) -> Result<(), PermError> {
        let add = Self::validate(entries)?;
        let mut g = self.lock();
        if add.iter().any(|a| g.contains(a)) {
            return Err(PermError::Existing);
        }
        let prev = g.clone();
        g.extend(add);
        self.commit(&mut g, prev)
    }

    /// `perm_removeAccountsFromAllowlist`.
    pub fn remove(&self, entries: &[String]) -> Result<(), PermError> {
        let rm = Self::validate(entries)?;
        let mut g = self.lock();
        if rm.iter().any(|a| !g.contains(a)) {
            return Err(PermError::Absent);
        }
        let prev = g.clone();
        g.retain(|a| !rm.contains(a));
        self.commit(&mut g, prev)
    }

    /// `perm_reloadPermissionsFromFile`: the list becomes the file's; a bad file changes nothing.
    pub fn reload(&self) -> Result<(), PermError> {
        let (_, list) = read_file(&self.path).map_err(|_| PermError::Reload)?;
        *self.lock() = list;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-perm-{name}-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&d);
        d.join("permissions_config.toml")
    }

    const A: &str = "0x00000000000000000000000000000000000000aa";
    const B: &str = "0x00000000000000000000000000000000000000bb";

    #[test]
    fn edits_follow_besu_and_are_written_back() {
        let p = tmp("edit");
        std::fs::write(&p, format!("nodes-allowlist = []\n{KEY} = [\"{A}\"]\n")).unwrap();
        let l = AccountAllowlist::load(&p).unwrap();
        assert_eq!(l.accounts(), vec![A.to_owned()]);
        assert_eq!(l.add(&[]), Err(PermError::Empty));
        assert_eq!(l.add(&["0x12".into()]), Err(PermError::Invalid));
        assert_eq!(l.add(&[B.into(), B.into()]), Err(PermError::Duplicated));
        assert_eq!(l.add(&[A.into()]), Err(PermError::Existing));
        assert_eq!(l.add(&[B.into()]), Ok(()));
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(
            text.contains(B) && text.contains("nodes-allowlist"),
            "{text}"
        );
        assert_eq!(
            l.remove(&[B.into(), "0x".to_owned() + &"cc".repeat(20)]),
            Err(PermError::Absent)
        );
        assert_eq!(l.remove(&[A.into()]), Ok(()));
        assert_eq!(l.accounts(), vec![B.to_owned()]);
        std::fs::write(&p, format!("{KEY} = [\"{A}\", \"{B}\"]\n")).unwrap();
        // The file changed under the node: the change stays in memory and is reported.
        assert_eq!(l.remove(&[B.into()]), Err(PermError::FileSync));
        assert_eq!(l.reload(), Ok(()));
        assert_eq!(l.accounts(), vec![A.to_owned(), B.to_owned()]);
        std::fs::write(&p, "not toml [").unwrap();
        assert_eq!(l.reload(), Err(PermError::Reload));
        assert_eq!(l.accounts().len(), 2);
    }

    #[test]
    fn only_listed_senders_pass_and_system_transactions_are_exempt() {
        let p = tmp("permit");
        let _ = std::fs::remove_file(&p);
        let l = AccountAllowlist::load(&p).unwrap();
        let a: Address = A.parse().unwrap();
        assert!(!l.permits(a, None));
        assert!(l.permits(a, Some(EXEMPT[0])));
        assert!(l.permits(a, Some(EXEMPT[1])));
        l.add(&[A.into()]).unwrap();
        assert!(l.permits(a, Some(Address::ZERO)));
    }
}
