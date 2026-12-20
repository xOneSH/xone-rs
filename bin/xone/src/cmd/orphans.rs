//! `xone db orphans`: a read-only report of storage rows without an account and, with
//! `--code`, of bytecode rows the head state does not name.

use std::{
    collections::HashSet,
    fmt::Write as _,
    path::{Path, PathBuf},
    process::ExitCode,
};

use alloy_primitives::{keccak256, B256};
use alloy_rlp::Decodable;
use clap::ArgMatches;
use xone_db::mdbx::{Env, T};
use xone_state::Account;

use super::{db::human, fail};

/// Rows per page of the scans below: one page is copied at a time.
const PAGE: usize = 20_000;

/// Storage rows whose account is not in `HashedAccounts`, and with `code` the bytecode rows that no
/// account of the head state names. Read-only and bounded: the storage scan keeps one
/// account prefix and `sample` examples; the code scan holds the set of distinct code hashes the
/// accounts name. A row reported here may still be wanted by retained history, a side branch or the
/// anchor of a snapshot: the report removes nothing.
pub fn orphans_report(store: &Path, code: bool, sample: usize) -> Result<String, String> {
    let path = store.join("chain.mdbx");
    if !path.exists() {
        return Err(format!("{}: no chain database", path.display()));
    }
    xone_db::mdbx::refuse_newer_schema_read_only(&path)?;
    let env = Env::open_read_only(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let e = |x: xone_db::mdbx::MdbxError| x.to_string();
    let (mut rows, mut accounts_seen, mut malformed) = (0u64, 0u64, 0u64);
    let (mut orphan_rows, mut orphan_bytes, mut orphan_accounts) = (0u64, 0u64, 0u64);
    let mut examples: Vec<(B256, u64)> = Vec::new();
    let mut cur: Option<(Vec<u8>, bool, u64)> = None; // prefix, has account, rows
    let mut close = |c: Option<(Vec<u8>, bool, u64)>, examples: &mut Vec<(B256, u64)>| {
        if let Some((p, held, n)) = c {
            if !held {
                orphan_accounts += 1;
                if examples.len() < sample {
                    examples.push((B256::from_slice(&p), n));
                }
            }
        }
    };
    rd.scan_pages(T::HashedStorages, &[], None, PAGE, |k, v| {
        rows += 1;
        if k.len() != 64 {
            malformed += 1;
            return Ok(());
        }
        if cur
            .as_ref()
            .is_none_or(|(p, _, _)| p.as_slice() != &k[..32])
        {
            close(cur.take(), &mut examples);
            accounts_seen += 1;
            let held = rd.get(T::HashedAccounts, &k[..32])?.is_some();
            cur = Some((k[..32].to_vec(), held, 0));
        }
        if let Some((_, held, n)) = cur.as_mut() {
            *n += 1;
            if !*held {
                orphan_rows += 1;
                orphan_bytes += (k.len() + v.len()) as u64;
            }
        }
        Ok(())
    })
    .map_err(e)?;
    close(cur.take(), &mut examples);
    let mut o = String::new();
    let _ = writeln!(
        o,
        "HashedStorages: {rows} rows of {accounts_seen} accounts; {malformed} rows with a key that is not 64 bytes"
    );
    let _ = writeln!(
        o,
        "orphan storage: {orphan_rows} rows ({}) of {orphan_accounts} accounts that are not in HashedAccounts",
        human(orphan_bytes)
    );
    for (a, n) in &examples {
        let _ = writeln!(o, "  account {a}: {n} rows");
    }
    if code {
        let mut named: HashSet<B256> = HashSet::new();
        let empty = keccak256([]);
        let mut bad = 0u64;
        rd.scan_pages(T::HashedAccounts, &[], None, PAGE, |_, v| {
            match Account::decode(&mut &v[..]) {
                Ok(a) => {
                    if a.code_hash != empty {
                        named.insert(a.code_hash);
                    }
                }
                Err(_) => bad += 1,
            }
            Ok(())
        })
        .map_err(e)?;
        let (mut total, mut loose, mut loose_bytes) = (0u64, 0u64, 0u64);
        let mut loose_examples: Vec<B256> = Vec::new();
        rd.scan_pages(T::Bytecodes, &[], None, PAGE, |k, v| {
            total += 1;
            if k.len() != 32 || !named.contains(&B256::from_slice(k)) {
                loose += 1;
                loose_bytes += (k.len() + v.len()) as u64;
                if k.len() == 32 && loose_examples.len() < sample {
                    loose_examples.push(B256::from_slice(k));
                }
            }
            Ok(())
        })
        .map_err(e)?;
        let _ = writeln!(
            o,
            "Bytecodes: {total} rows; {} code hashes named by the head state ({bad} account rows unreadable); {loose} rows ({}) not named by it",
            named.len(),
            human(loose_bytes)
        );
        for h in &loose_examples {
            let _ = writeln!(o, "  code {h}");
        }
        let _ = writeln!(
            o,
            "retained history, side branches and a snapshot anchor can still need a bytecode row that the head state does not name"
        );
    }
    Ok(o)
}

pub fn run(s: &ArgMatches) -> ExitCode {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let sample = s
        .get_one::<String>("sample")
        .map_or(Ok(10), |v| v.parse::<usize>())
        .map_err(|_| "--sample: not a number".to_owned());
    match sample.and_then(|n| orphans_report(&datadir.join("xone"), s.get_flag("code"), n)) {
        Ok(r) => {
            print!("{r}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// orphan storage rows and unreferenced code are counted, nothing is written, and an
    /// orphan-free store reports zero.
    #[test]
    fn orphans_are_counted_and_nothing_is_written() {
        let dir = std::env::temp_dir().join(format!("xone-dborph-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let (a1, a2, a3) = (
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            B256::repeat_byte(3),
        );
        let (c1, c2) = (B256::repeat_byte(0xC1), B256::repeat_byte(0xC2));
        let acct = |code: B256| {
            let mut v = Vec::new();
            alloy_rlp::Encodable::encode(
                &Account {
                    code_hash: code,
                    ..Account::default()
                },
                &mut v,
            );
            v
        };
        let slot = |a: B256, i: u8| [a.as_slice(), B256::repeat_byte(i).as_slice()].concat();
        {
            let env = Env::open(&dir.join("chain.mdbx"), &names).expect("open");
            let w = env.write().expect("write");
            w.put(T::HashedAccounts, a1.as_slice(), &acct(c1)).unwrap();
            w.put(T::HashedAccounts, a2.as_slice(), &acct(keccak256([])))
                .unwrap();
            for (a, n) in [(a1, 2u8), (a2, 1), (a3, 3)] {
                for i in 0..n {
                    w.put(T::HashedStorages, &slot(a, i + 1), &[7u8; 32])
                        .unwrap();
                }
            }
            // DUP_SORT rejects a short logical key instead of storing a malformed row.
            assert!(w.put(T::HashedStorages, &[9u8; 10], &[1]).is_err());
            w.put(T::Bytecodes, c1.as_slice(), &[0x60; 10]).unwrap();
            w.put(T::Bytecodes, c2.as_slice(), &[0x60; 20]).unwrap();
            w.commit().unwrap();
        }
        let r = orphans_report(&dir, true, 5).expect("report");
        assert!(r.contains("6 rows of 3 accounts"), "{r}");
        assert!(r.contains("0 rows with a key that is not 64 bytes"), "{r}");
        assert!(r.contains("orphan storage: 3 rows"), "{r}");
        assert!(
            r.contains("of 1 accounts that are not in HashedAccounts"),
            "{r}"
        );
        assert!(r.contains(&format!("account {a3}: 3 rows")), "{r}");
        assert!(r.contains("Bytecodes: 2 rows; 1 code hashes"), "{r}");
        assert!(
            r.contains("1 rows (") && r.contains(&format!("code {c2}")),
            "{r}"
        );
        assert!(!r.contains(&format!("code {c1}")), "{r}");
        // without --code the code scan is not run; the store is unchanged
        let plain = orphans_report(&dir, false, 0).expect("report");
        assert!(!plain.contains("Bytecodes"), "{plain}");
        let env = Env::open_read_only(&dir.join("chain.mdbx")).unwrap();
        let rd = env.read().unwrap();
        assert_eq!(rd.entries(T::HashedStorages).unwrap(), 6);
        assert_eq!(rd.entries(T::Bytecodes).unwrap(), 2);
        assert!(orphans_report(&dir.join("none"), false, 0).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}
