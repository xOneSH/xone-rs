//! `--txpool.filter <addresses|file>` (Tempo `--txpool.filter`): a local denylist for pool
//! admission. A transaction is refused when any address it names (sender, recipient, EIP-7702
//! delegates and authorities, access list) is listed. Block import never reads it: it is a local
//! admission policy, not a consensus rule. A file is read again when its modification time changes,
//! checked at most once a second.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use alloy_primitives::Address;

#[derive(Debug)]
pub struct AddressFilter {
    file: Option<PathBuf>,
    st: Mutex<State>,
}

#[derive(Debug)]
struct State {
    set: HashSet<Address>,
    mtime: Option<SystemTime>,
    checked: Instant,
}

/// Addresses from comma, space or line separated text; `#` starts a comment.
pub fn parse(text: &str) -> Result<HashSet<Address>, String> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or_default())
        .flat_map(|l| l.split([',', ' ', '\t']))
        .map(str::trim)
        .filter(|a| !a.is_empty())
        .map(|a| {
            a.parse::<Address>()
                .map_err(|_| format!("{a}: not a 0x address"))
        })
        .collect()
}

impl AddressFilter {
    /// `spec` is a comma-separated address list, or the path of a file of addresses.
    pub fn new(spec: &str) -> Result<Self, String> {
        let looks_inline =
            spec.trim_start().starts_with("0x") && !std::path::Path::new(spec).exists();
        let (file, set, mtime) = if looks_inline {
            (None, parse(spec)?, None)
        } else {
            let p = PathBuf::from(spec);
            let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            let m = std::fs::metadata(&p).and_then(|m| m.modified()).ok();
            (
                Some(p.clone()),
                parse(&text).map_err(|e| format!("{}: {e}", p.display()))?,
                m,
            )
        };
        Ok(Self {
            file,
            st: Mutex::new(State {
                set,
                mtime,
                checked: Instant::now(),
            }),
        })
    }

    pub fn len(&self) -> usize {
        self.lock().set.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Re-reads the file when its modification time changed; a file that no longer parses keeps
    /// the last good list (and says so once).
    fn refresh(&self, st: &mut State) {
        let Some(p) = &self.file else { return };
        if st.checked.elapsed() < Duration::from_secs(1) {
            return;
        }
        st.checked = Instant::now();
        let m = std::fs::metadata(p).and_then(|m| m.modified()).ok();
        if m == st.mtime {
            return;
        }
        st.mtime = m;
        match std::fs::read_to_string(p)
            .map_err(|e| e.to_string())
            .and_then(|t| parse(&t))
        {
            Ok(set) => {
                eprintln!(
                    "txpool: filter {} reloaded ({} addresses)",
                    p.display(),
                    set.len()
                );
                st.set = set;
            }
            Err(e) => eprintln!(
                "txpool: filter {}: {e}; keeping the previous list",
                p.display()
            ),
        }
    }

    /// The first listed address among `named`, if any.
    pub fn blocks(&self, named: &[Address]) -> Option<Address> {
        let mut st = self.lock();
        self.refresh(&mut st);
        named.iter().copied().find(|a| st.set.contains(a))
    }

    #[cfg(test)]
    fn force_check(&self) {
        self.lock().checked = Instant::now() - Duration::from_secs(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_filter_sees_access_list_and_delegates() {
        use alloy_primitives::{Bytes, U256};
        use xone_executor::tx::{AccessItem, Auth, Tx};
        let d: Address = "0x00000000000000000000000000000000000000dd"
            .parse()
            .unwrap();
        let al: Address = "0x00000000000000000000000000000000000000ee"
            .parse()
            .unwrap();
        let tx = Tx {
            ty: 4,
            chain_id: Some(1),
            nonce: 0,
            gas_price: U256::from(1),
            priority_fee: Some(U256::from(1)),
            gas: 21_000,
            to: Some(Address::repeat_byte(1)),
            value: U256::ZERO,
            data: Bytes::new(),
            access_list: vec![AccessItem {
                address: al,
                keys: vec![],
            }],
            from: Address::repeat_byte(2),
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![Auth {
                chain_id: U256::from(1),
                address: d,
                nonce: 0,
                y: 0,
                r: U256::ZERO,
                s: U256::ZERO,
            }],
            authorities: vec![],
            frame: None,
        };
        let named = xone_builder::txpool::validate::named_addresses(&tx);
        assert_eq!(
            AddressFilter::new(&al.to_string()).unwrap().blocks(&named),
            Some(al)
        );
        assert_eq!(
            AddressFilter::new(&d.to_string()).unwrap().blocks(&named),
            Some(d)
        );
        let other = Address::repeat_byte(9).to_string();
        assert_eq!(AddressFilter::new(&other).unwrap().blocks(&named), None);
    }

    #[test]
    fn inline_list_and_file_reload() {
        let a: Address = "0x00000000000000000000000000000000000000aa"
            .parse()
            .unwrap();
        let b: Address = "0x00000000000000000000000000000000000000bb"
            .parse()
            .unwrap();
        let f = AddressFilter::new(&format!("{a}, {b}")).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f.blocks(&[Address::ZERO, b]), Some(b));
        assert_eq!(f.blocks(&[Address::ZERO]), None);
        assert!(AddressFilter::new("0xnope").is_err());

        let dir = std::env::temp_dir().join(format!("xone-txfilter-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("deny.txt");
        std::fs::write(&p, format!("# denied\n{a}\n")).unwrap();
        let f = AddressFilter::new(p.to_str().unwrap()).unwrap();
        assert_eq!(f.blocks(&[b]), None);
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&p, format!("{a}\n{b} # added\n")).unwrap();
        let later = SystemTime::now() + Duration::from_secs(5);
        std::fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(later)
            .unwrap();
        f.force_check();
        assert_eq!(f.blocks(&[b]), Some(b));
        std::fs::write(&p, "garbage").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(later + Duration::from_secs(5))
            .unwrap();
        f.force_check();
        assert_eq!(
            f.blocks(&[b]),
            Some(b),
            "a bad file keeps the last good list"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
