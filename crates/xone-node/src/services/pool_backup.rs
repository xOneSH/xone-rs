//! Pool backup across restarts, Ethereum rules only: the pool's transactions are written
//! to `txpool-backup.bin` in the chain directory (`Core::dir`) on a timer and at shutdown, and added back (revalidated like
//! any RPC submission) at start. reth keeps a similar backup file
//! (`crates/transaction-pool/src/maintain.rs`).
//!
//! Format: the magic `XPB2`, the write time (u64, big-endian unix seconds), then per transaction its length (u32, big-endian) and its consensus
//! encoding. A torn tail (a crash during a write) loses only the records after the last whole one;
//! the file is written to a temporary name and renamed, so that does not happen in practice.

use alloy_primitives::Bytes;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

pub const FILE: &str = "txpool-backup.bin";
const HEADER: usize = 12;
const MAGIC: &[u8; 4] = b"XPB2";
/// The backup never grows past this many bytes; later transactions are left out.
pub const MAX_BYTES: usize = 64 << 20;

pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// Write `txs` (encoding, tip) in order, within `cap` bytes: when they do not fit, the lowest
/// tips are left out first and the rest keep their order. `now` is the write time. Returns how
/// many were written.
pub fn save(file: &Path, txs: &[(Bytes, u128)], cap: usize, now: u64) -> io::Result<usize> {
    let mut by_tip: Vec<usize> = (0..txs.len()).collect();
    by_tip.sort_by_key(|i| std::cmp::Reverse(txs[*i].1)); // stable: ties keep pool order
    let mut keep = vec![false; txs.len()];
    let mut size = HEADER;
    for i in by_tip {
        let need = 4 + txs[i].0.len();
        if u32::try_from(txs[i].0.len()).is_ok() && size + need <= cap {
            keep[i] = true;
            size += need;
        }
    }
    let tmp = file.with_extension("bin.tmp");
    let mut out = io::BufWriter::new(std::fs::File::create(&tmp)?);
    out.write_all(MAGIC)?;
    out.write_all(&now.to_be_bytes())?;
    let mut n = 0;
    for (raw, _) in txs.iter().zip(&keep).filter(|(_, k)| **k).map(|(t, _)| t) {
        let len = raw.len() as u32; // ponytail: checked above
        out.write_all(&len.to_be_bytes())?;
        out.write_all(raw)?;
        n += 1;
    }
    out.into_inner()
        .map_err(io::IntoInnerError::into_error)?
        .sync_all()?;
    std::fs::rename(&tmp, file)?;
    Ok(n)
}

/// Append one record to `file` (the local journal), writing the header with `now` first
/// when the file is new or empty. The record is in the page cache when this returns: a process
/// crash keeps it; [`sync`] puts it on the device.
pub fn append(file: &Path, raw: &[u8], now: u64) -> io::Result<()> {
    let len = u32::try_from(raw.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "transaction too large"))?;
    if let Some(d) = file.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)?;
    // a file shorter than the header is a first append killed mid-header: start it again,
    // else every later record is read behind a torn header and lost
    if f.metadata()?.len() < HEADER as u64 {
        f.set_len(0)?;
        let mut head = [0u8; HEADER];
        head[..4].copy_from_slice(MAGIC);
        head[4..].copy_from_slice(&now.to_be_bytes());
        f.write_all(&head)?;
    }
    f.write_all(&len.to_be_bytes())?;
    f.write_all(raw)
}

/// Put the appended records of `file` on the device.
pub fn sync(file: &Path) -> io::Result<()> {
    #[cfg(test)]
    SYNCS.with(|c| c.set(c.get() + 1));
    std::fs::OpenOptions::new()
        .append(true)
        .open(file)?
        .sync_data()
}

#[cfg(test)]
thread_local! {
    /// Journal device syncs made on this thread (tests).
    pub static SYNCS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// The transactions of a backup, in the saved order, and its write time. No file is an empty
/// backup; a file with another magic is refused.
pub fn load(file: &Path) -> io::Result<(u64, Vec<Bytes>)> {
    let mut buf = Vec::new();
    match std::fs::File::open(file) {
        Ok(f) => {
            f.take(u64::try_from(MAX_BYTES).unwrap_or(u64::MAX) + 1)
                .read_to_end(&mut buf)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, Vec::new())),
        Err(e) => return Err(e),
    }
    let Some((saved, mut rest)) = buf
        .strip_prefix(MAGIC.as_slice())
        .and_then(|r| r.split_first_chunk::<8>())
    else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a txpool backup",
        ));
    };
    let saved = u64::from_be_bytes(*saved);
    let mut out = Vec::new();
    while let Some((len, tail)) = rest.split_first_chunk::<4>() {
        let Ok(len) = usize::try_from(u32::from_be_bytes(*len)) else {
            break;
        };
        let Some((raw, tail)) = tail.split_at_checked(len) else {
            break; // torn tail
        };
        out.push(Bytes::copy_from_slice(raw));
        rest = tail;
    }
    Ok((saved, out))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::core::now;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-pool-backup-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn tx(n: u8, len: usize) -> Bytes {
        Bytes::from(vec![n; len])
    }

    #[test]
    fn a_backup_reads_back_in_order_and_drops_the_lowest_tips_at_the_cap() {
        let d = dir("roundtrip");
        let f = path(&d);
        assert!(load(&f).unwrap().1.is_empty(), "no file: empty");
        let txs = vec![(tx(1, 10), 5), (tx(2, 10), 1), (tx(3, 10), 9)];
        assert_eq!(save(&f, &txs, MAX_BYTES, 77).unwrap(), 3);
        let (saved, raws) = load(&f).unwrap();
        assert_eq!(saved, 77);
        assert_eq!(raws, vec![tx(1, 10), tx(2, 10), tx(3, 10)]);
        // room for two records: the tip-1 transaction goes, the others keep their order
        assert_eq!(save(&f, &txs, HEADER + 2 * 14, 77).unwrap(), 2);
        assert_eq!(load(&f).unwrap().1, vec![tx(1, 10), tx(3, 10)]);
        assert!(std::fs::metadata(&f).unwrap().len() <= (HEADER + 2 * 14) as u64);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_torn_tail_keeps_the_whole_records_and_a_foreign_file_is_refused() {
        let d = dir("torn");
        let f = path(&d);
        save(&f, &[(tx(9, 10), 1), (tx(8, 10), 1)], MAX_BYTES, 1).unwrap();
        let mut bytes = std::fs::read(&f).unwrap();
        bytes.truncate(bytes.len() - 3);
        std::fs::write(&f, &bytes).unwrap();
        assert_eq!(load(&f).unwrap().1, vec![tx(9, 10)]);
        std::fs::write(&f, b"geth journal").unwrap();
        assert!(load(&f).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A kill at any byte of the first append's header (after the first of its two writes,
    /// or inside one) never makes a later record unreadable.
    #[test]
    fn a_kill_at_any_byte_of_the_journal_header_loses_no_later_record() {
        let d = dir("kill-header");
        let f = path(&d);
        append(&f, &tx(1, 10), 7).unwrap();
        let first = std::fs::read(&f).unwrap();
        for cut in 0..HEADER {
            std::fs::write(&f, &first[..cut]).unwrap();
            append(&f, &tx(2, 10), 9).unwrap();
            append(&f, &tx(3, 10), 9).unwrap();
            assert_eq!(load(&f).unwrap().1, vec![tx(2, 10), tx(3, 10)], "cut {cut}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    fn core(
        tag: &str,
        spec: xone_chainspec::ChainSpec,
        g: &xone_chainspec::Genesis,
    ) -> std::sync::Arc<crate::services::core::Core> {
        let d = dir(tag);
        std::sync::Arc::new(crate::services::core::Core::open(spec, g, &d.join("xone"), 0).unwrap())
    }

    #[test]
    fn ethereum_pools_back_up_and_restore_through_validation() {
        let net = xone_chainspec::EthereumNetwork::Hoodi;
        let core = core("eth", net.spec().unwrap(), &net.genesis().unwrap());
        let pool = crate::services::pool::PoolShared::new(core.clone()).unwrap();
        assert_eq!(pool.backup().unwrap().unwrap(), 0);
        assert!(path(&core.dir).exists());
        // a record that is not a valid transaction is read and refused on restore
        save(
            &path(&core.dir),
            &[(Bytes::from_static(&[0xc0]), 0)],
            MAX_BYTES,
            now(),
        )
        .unwrap();
        assert_eq!(pool.restore().unwrap().unwrap(), (1, 0));
        assert_eq!(pool.pending_count(), 0);
    }

    #[test]
    fn appended_records_read_back_after_a_save() {
        let d = dir("append");
        let f = d.join("locals.bin");
        append(&f, &tx(1, 5), 3).unwrap();
        append(&f, &tx(2, 6), 4).unwrap();
        assert_eq!(load(&f).unwrap(), (3, vec![tx(1, 5), tx(2, 6)]));
        save(&f, &[(tx(2, 6), 0)], MAX_BYTES, 9).unwrap();
        append(&f, &tx(3, 7), 10).unwrap();
        assert_eq!(load(&f).unwrap(), (9, vec![tx(2, 6), tx(3, 7)]));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_torn_journal_header_is_written_again_by_the_next_append() {
        let d = dir("torn-header");
        let f = d.join("txpool-locals.bin");
        std::fs::write(&f, MAGIC).unwrap(); // killed after the magic, before the time
        append(&f, &tx(7, 5), 42).unwrap();
        append(&f, &tx(8, 6), 43).unwrap();
        assert_eq!(load(&f).unwrap(), (42, vec![tx(7, 5), tx(8, 6)]));
    }

    #[test]
    fn xdc_pools_keep_no_backup() {
        let net = xone_chainspec::Network::Apothem;
        let core = core("xdc", net.spec(), &net.genesis().unwrap());
        let pool = crate::services::pool::PoolShared::new(core.clone()).unwrap();
        assert!(pool.backup().is_none());
        assert!(pool.restore().is_none());
        assert!(!path(&core.dir).exists());
    }
}
