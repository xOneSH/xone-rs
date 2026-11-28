//! Evidence of a block that failed a check (#588): `<dir>/invalid/<number>-<hash>/` (the full
//! 64-digit hash, #1636; older entries named by 8 digits are still read) with
//! `block.rlp`, `error.txt`, and when execution can be repeated, `prestate.json`, `diff.json`
//! and `receipts.json`. The directory is bounded: at most [`MAX_ENTRIES`] entries and
//! [`MAX_BYTES`] bytes, the oldest entry dropped first, each drop counted. A write failure is logged
//! once per block and never changes the import result.

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

/// Entries kept.
pub const MAX_ENTRIES: usize = 16;
/// Bytes kept, over all entries.
pub const MAX_BYTES: u64 = 1 << 30;

/// Dumps entries dropped to stay inside the bounds (`xone_invalid_block_dumps_dropped_total`).
#[derive(Default)]
pub struct Dropped(pub AtomicU64);

fn size_of(dir: &Path) -> u64 {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| e.metadata().ok())
        .map(|m| m.len())
        .sum()
}

/// `(modified time, name, path, bytes)` of every entry, oldest first.
fn entries(root: &Path) -> Vec<(std::time::SystemTime, String, PathBuf, u64)> {
    let mut v: Vec<_> = fs::read_dir(root)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().is_dir())
        .filter_map(|e| {
            let t = e.metadata().ok()?.modified().ok()?;
            Some((
                t,
                e.file_name().to_string_lossy().into_owned(),
                e.path(),
                size_of(&e.path()),
            ))
        })
        .collect();
    v.sort();
    v
}

/// Writes the entry of block `number` (`hash`) under `dir/invalid` and then drops the oldest entries
/// until the bounds hold. Returns the entry directory, or `None` when it could not be written.
pub fn record(
    dir: &Path,
    number: u64,
    hash: &[u8; 32],
    block_rlp: &[u8],
    error: &str,
    dropped: &Dropped,
) -> Option<PathBuf> {
    record_files(dir, number, hash, block_rlp, error, &[], dropped)
}

/// [`record`], also writing `extras` (name, bytes) such as `prestate.json`, `diff.json` and
/// `receipts.json` (#588) before the directory bounds are applied.
pub fn record_files(
    dir: &Path,
    number: u64,
    hash: &[u8; 32],
    block_rlp: &[u8],
    error: &str,
    extras: &[(&str, &[u8])],
    dropped: &Dropped,
) -> Option<PathBuf> {
    let root = dir.join("invalid");
    let name = format!("{number}-{}", hex(hash));
    let entry = root.join(&name);
    let written = fs::create_dir_all(&entry)
        .and_then(|()| fs::write(entry.join("block.rlp"), block_rlp))
        .and_then(|()| fs::write(entry.join("error.txt"), format!("{error}\n")))
        .and_then(|()| {
            for (n, b) in extras {
                fs::write(entry.join(n), b)?;
            }
            Ok(())
        });
    if let Err(e) = written {
        eprintln!(
            "invalid block {number}: evidence not written to {}: {e}",
            entry.display()
        );
        return None;
    }
    let all = entries(&root);
    let mut bytes: u64 = all.iter().map(|e| e.3).sum();
    // never drop the entry just written: skip it and go on with the next oldest (#1636)
    let mut count = all.len();
    for (_, n, p, b) in all {
        if count <= MAX_ENTRIES && (bytes <= MAX_BYTES || count <= 1) {
            break;
        }
        if n == name {
            continue;
        }
        if fs::remove_dir_all(&p).is_ok() {
            bytes = bytes.saturating_sub(b);
            count -= 1;
            dropped.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    Some(entry)
}

/// The RLP of a rejected block previously written by [`record`], keyed by its header hash.
/// An entry named by the full hash matches exactly; an older entry named by the first 4 bytes is
/// returned only when its RLP hashes to `hash` (#1636).
pub fn load_rlp(dir: &Path, hash: &[u8; 32]) -> Option<Vec<u8>> {
    let full = hex(hash);
    let prefix = &full[..8];
    for (_, name, path, _) in entries(&dir.join("invalid")) {
        match name.rsplit('-').next() {
            Some(h) if h == full => return fs::read(path.join("block.rlp")).ok(),
            Some(h) if h == prefix => {
                if let Ok(rlp) = fs::read(path.join("block.rlp")) {
                    if header_hash(&rlp) == Some(*hash) {
                        return Some(rlp);
                    }
                }
            }
            _ => {}
        }
    }
    None
}

fn hex(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// keccak of the first item (the header) of a block RLP list.
fn header_hash(block_rlp: &[u8]) -> Option<[u8; 32]> {
    let mut buf = block_rlp;
    let outer = alloy_rlp::Header::decode(&mut buf).ok()?;
    if !outer.list {
        return None;
    }
    let start = buf;
    let inner = alloy_rlp::Header::decode(&mut buf).ok()?;
    let len = start.len() - buf.len() + inner.payload_length;
    let raw = start.get(..len)?;
    Some(alloy_primitives::keccak256(raw).0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-invalid-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn one_entry_has_both_files_and_the_17th_drops_the_oldest() {
        let d = scratch("a");
        let dropped = Dropped::default();
        let hash = |n: u64| {
            let mut h = [0u8; 32];
            h[0] = n as u8;
            h
        };
        let first = record(&d, 1, &hash(1), b"rlp", "receipts root mismatch", &dropped).unwrap();
        assert_eq!(fs::read(first.join("block.rlp")).unwrap(), b"rlp");
        assert_eq!(
            fs::read_to_string(first.join("error.txt")).unwrap(),
            "receipts root mismatch\n"
        );
        for n in 2..=17u64 {
            // modification times of directories created in one tick can tie: the name breaks the tie
            record(&d, n, &hash(n), b"rlp", "e", &dropped).unwrap();
        }
        let left: Vec<_> = entries(&d.join("invalid"))
            .into_iter()
            .map(|e| e.1)
            .collect();
        assert_eq!(left.len(), MAX_ENTRIES, "{left:?}");
        assert_eq!(dropped.0.load(Ordering::Relaxed), 1);
        assert!(!d
            .join("invalid")
            .join(format!("1-{}", hex(&hash(1))))
            .exists());
        assert!(d
            .join("invalid")
            .join(format!("17-{}", hex(&hash(17))))
            .exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_directory_that_cannot_be_written_gives_none_not_a_panic() {
        let d = scratch("b");
        // a file where the directory must go
        fs::write(d.join("invalid"), b"x").unwrap();
        assert!(record(&d, 5, &[0; 32], b"rlp", "e", &Dropped::default()).is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn load_rlp_finds_the_recorded_block() {
        let d = scratch("load");
        let mut h = [0u8; 32];
        h[0] = 9;
        record(&d, 99, &h, b"rlp-99", "bad", &Dropped::default()).unwrap();
        assert_eq!(load_rlp(&d, &h).as_deref(), Some(&b"rlp-99"[..]));
        let mut other = [0u8; 32];
        other[0] = 8;
        assert!(load_rlp(&d, &other).is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn extras_are_written_before_the_bounds_run() {
        let d = scratch("extras");
        let mut h = [0u8; 32];
        h[0] = 3;
        let entry = record_files(
            &d,
            3,
            &h,
            b"rlp",
            "bad root",
            &[
                ("prestate.json", b"{\"accounts\":{}}"),
                ("diff.json", b"{\"accounts\":{}}"),
                ("receipts.json", b"[]"),
            ],
            &Dropped::default(),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(entry.join("prestate.json")).unwrap(),
            "{\"accounts\":{}}"
        );
        assert_eq!(
            fs::read_to_string(entry.join("diff.json")).unwrap(),
            "{\"accounts\":{}}"
        );
        assert_eq!(
            fs::read_to_string(entry.join("receipts.json")).unwrap(),
            "[]"
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn two_hashes_with_the_same_prefix_keep_two_entries() {
        let d = scratch("prefix");
        let mut a = [0u8; 32];
        a[..4].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let mut b = [0xffu8; 32];
        b[..4].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd]);
        let dropped = Dropped::default();
        record(&d, 100, &a, b"rlp-a", "x", &dropped).unwrap();
        record(&d, 100, &b, b"rlp-b", "y", &dropped).unwrap();
        assert_eq!(entries(&d.join("invalid")).len(), 2);
        assert_eq!(load_rlp(&d, &a).as_deref(), Some(&b"rlp-a"[..]));
        assert_eq!(load_rlp(&d, &b).as_deref(), Some(&b"rlp-b"[..]));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_old_short_name_is_returned_only_when_the_rlp_hashes_to_the_hash() {
        use alloy_rlp::Encodable;
        let d = scratch("old");
        // block = [header, [], []] with header = [1u64]
        let mut header = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: 1,
        }
        .encode(&mut header);
        1u64.encode(&mut header);
        let mut block = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: header.len() + 2,
        }
        .encode(&mut block);
        block.extend_from_slice(&header);
        block.extend_from_slice(&[0xc0, 0xc0]);
        let h = alloy_primitives::keccak256(&header).0;
        let old = d.join("invalid").join(format!("7-{}", &hex(&h)[..8]));
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join("block.rlp"), &block).unwrap();
        assert_eq!(load_rlp(&d, &h), Some(block));
        let mut other = h;
        other[31] ^= 1;
        assert!(load_rlp(&d, &other).is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_new_entry_sorting_oldest_does_not_stop_the_cleanup() {
        let d = scratch("loop");
        let dropped = Dropped::default();
        let hash = |n: u8| {
            let mut h = [0u8; 32];
            h[0] = n;
            h
        };
        for n in 1..=16u8 {
            record(&d, u64::from(n), &hash(n), b"rlp", "e", &dropped).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // a 17th entry put there by hand: the directory is over its bound
        fs::create_dir_all(d.join("invalid").join(format!("99-{}", hex(&[9u8; 32])))).unwrap();
        // rewriting entry 1 keeps its old directory time, so the new entry sorts oldest
        record(&d, 1, &hash(1), b"rlp2", "e", &dropped).unwrap();
        let left: Vec<_> = entries(&d.join("invalid"))
            .into_iter()
            .map(|e| e.1)
            .collect();
        assert_eq!(left.len(), MAX_ENTRIES, "{left:?}");
        assert!(left.contains(&format!("1-{}", hex(&hash(1)))), "{left:?}");
        assert!(!left.contains(&format!("2-{}", hex(&hash(2)))), "{left:?}");
        let _ = fs::remove_dir_all(&d);
    }
}
