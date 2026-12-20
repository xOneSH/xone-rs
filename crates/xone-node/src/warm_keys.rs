//! Keys-only warm-start checkpoint of the hot cache keys: the file format, the durable
//! writer, a reader that ignores a file it cannot trust, and a bounded, cancellable refill loop.
//!
//! The file lists only keys: hashed account keys, hashed storage slots (hashed address and hashed
//! slot key, the keys of the disk-state caches), code hashes and the hashed addresses of storage
//! tries kept in the trie cache. It never holds a value, so a stale or wrong file can only warm
//! the wrong keys; it can never change a consensus result, because every refill read goes through
//! the database. The head hash is stored with the keys and a file whose head differs from the head
//! after start is ignored. `--state.warm-start` wires it: a clean shutdown writes the file, the
//! next start fills the disk-state caches from it before the import runs (`services::core`).
//!
//! Layout, all integers big-endian. A file with no kept tries uses the second version:
//! "XHK2" | head hash (32) | head number (8) | accounts (4) | slots (4) | codes (4)
//! | hashed accounts (32 each) | hashed slots (32 + 32 each) | code hashes (32 each)
//! | sha256 of every byte before it (32).
//! A file that names kept tries uses the third version, which adds a trie count and those hashes:
//! "XHK3" | head hash (32) | head number (8) | accounts (4) | slots (4) | codes (4) | tries (4)
//! | hashed accounts | hashed slots | code hashes | kept-trie accounts (32 each)
//! | sha256 of every byte before it (32).

use std::{fs, io, path::Path};

use alloy_primitives::B256;
use sha2::{Digest, Sha256};

use crate::fsutil::write_durable;

/// File name inside the datadir.
pub const FILE_NAME: &str = "hot-keys.bin";
const MAGIC: [u8; 4] = *b"XHK2";
const MAGIC3: [u8; 4] = *b"XHK3";
const HEADER_LEN: usize = 4 + 32 + 8 + 4 + 4 + 4;
const HEADER3_LEN: usize = HEADER_LEN + 4;
const DIGEST_LEN: usize = 32;
/// Most keys one file may name, over all three lists. A larger count in a header is refused
/// before anything is allocated, so a corrupt count cannot ask for gigabytes.
pub const MAX_KEYS: usize = 4_000_000;

/// The hot keys of the state, trie and code caches at a clean shutdown, with the head they were
/// taken at.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HotKeys {
    pub head_hash: B256,
    pub head_number: u64,
    /// keccak256 of each account address (the account cache key).
    pub accounts: Vec<B256>,
    /// keccak256 of the address and of the slot key (the slot cache key).
    pub slots: Vec<(B256, B256)>,
    pub codes: Vec<B256>,
    /// keccak256 of each account whose storage trie the kept-trie cache held.
    pub tries: Vec<B256>,
}

/// Why a file was not used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignored {
    /// Shorter than a header, or shorter than its counts say (a torn write).
    Truncated,
    /// Wrong magic or version.
    BadMagic,
    /// The counts name more than [MAX_KEYS] keys.
    TooManyKeys,
    /// The trailing digest does not match the bytes, or bytes follow the digest.
    BadDigest,
    /// The file was taken at another head than the one after start.
    StaleHead,
}

impl HotKeys {
    /// Number of keys over all three lists.
    pub fn len(&self) -> usize {
        self.accounts.len() + self.slots.len() + self.codes.len() + self.tries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The file bytes. Panics if the lists name more than [MAX_KEYS] keys: the caller takes the
    /// top N of each cache and N is far below the cap.
    pub fn encode(&self) -> Vec<u8> {
        assert!(self.len() <= MAX_KEYS, "hot key list over MAX_KEYS");
        let v3 = !self.tries.is_empty();
        let header = if v3 { HEADER3_LEN } else { HEADER_LEN };
        let mut b = Vec::with_capacity(
            header
                + self.accounts.len() * 32
                + self.slots.len() * 64
                + self.codes.len() * 32
                + self.tries.len() * 32
                + DIGEST_LEN,
        );
        b.extend_from_slice(if v3 { &MAGIC3 } else { &MAGIC });
        b.extend_from_slice(self.head_hash.as_slice());
        b.extend_from_slice(&self.head_number.to_be_bytes());
        b.extend_from_slice(&(self.accounts.len() as u32).to_be_bytes());
        b.extend_from_slice(&(self.slots.len() as u32).to_be_bytes());
        b.extend_from_slice(&(self.codes.len() as u32).to_be_bytes());
        if v3 {
            b.extend_from_slice(&(self.tries.len() as u32).to_be_bytes());
        }
        for a in &self.accounts {
            b.extend_from_slice(a.as_slice());
        }
        for (a, k) in &self.slots {
            b.extend_from_slice(a.as_slice());
            b.extend_from_slice(k.as_slice());
        }
        for c in &self.codes {
            b.extend_from_slice(c.as_slice());
        }
        for t in &self.tries {
            b.extend_from_slice(t.as_slice());
        }
        let d = Sha256::digest(&b);
        b.extend_from_slice(&d);
        b
    }

    /// Parses a file. Every length is checked against the bytes before a list is allocated.
    pub fn decode(b: &[u8]) -> Result<Self, Ignored> {
        if b.len() < HEADER_LEN + DIGEST_LEN {
            return Err(Ignored::Truncated);
        }
        let v3 = if b[..4] == MAGIC {
            false
        } else if b[..4] == MAGIC3 {
            true
        } else {
            return Err(Ignored::BadMagic);
        };
        let header = if v3 { HEADER3_LEN } else { HEADER_LEN };
        if b.len() < header + DIGEST_LEN {
            return Err(Ignored::Truncated);
        }
        let u32_at = |i: usize| u32::from_be_bytes(b[i..i + 4].try_into().unwrap()) as usize;
        let (na, ns, nc) = (u32_at(44), u32_at(48), u32_at(52));
        let nt = if v3 { u32_at(56) } else { 0 };
        let total = na.saturating_add(ns).saturating_add(nc).saturating_add(nt);
        if total > MAX_KEYS {
            return Err(Ignored::TooManyKeys);
        }
        let want = header + na * 32 + ns * 64 + nc * 32 + nt * 32 + DIGEST_LEN;
        if b.len() < want {
            return Err(Ignored::Truncated);
        }
        if b.len() > want {
            return Err(Ignored::BadDigest);
        }
        let (body, digest) = b.split_at(want - DIGEST_LEN);
        let want_digest: [u8; DIGEST_LEN] = Sha256::digest(body).into();
        if want_digest[..] != *digest {
            return Err(Ignored::BadDigest);
        }
        let mut at = header;
        let mut take = |n: usize| {
            let s = &body[at..at + n];
            at += n;
            s
        };
        let accounts = (0..na).map(|_| B256::from_slice(take(32))).collect();
        let slots = (0..ns)
            .map(|_| {
                let a = B256::from_slice(take(32));
                (a, B256::from_slice(take(32)))
            })
            .collect();
        let codes = (0..nc).map(|_| B256::from_slice(take(32))).collect();
        let tries = (0..nt).map(|_| B256::from_slice(take(32))).collect();
        Ok(HotKeys {
            head_hash: B256::from_slice(&b[4..36]),
            head_number: u64::from_be_bytes(b[36..44].try_into().unwrap()),
            accounts,
            slots,
            codes,
            tries,
        })
    }
}

/// Writes the checkpoint to `<dir>/hot-keys.bin` with the durable replace of [write_durable]: after a
/// power loss the file is the old one or the new one, never a torn one.
pub fn write(dir: &Path, keys: &HotKeys) -> io::Result<()> {
    write_durable(&dir.join(FILE_NAME), &keys.encode())
}

/// Reads `<dir>/hot-keys.bin` for the head after start. A missing file is Ok(None). A file that is
/// torn, corrupt, over the key cap or taken at another head is Ok(None) with its reason in the
/// second field, so the caller can log it; an I/O error other than a missing file is an Err.
pub fn read_for_head(
    dir: &Path,
    head_hash: B256,
) -> io::Result<(Option<HotKeys>, Option<Ignored>)> {
    let bytes = match fs::read(dir.join(FILE_NAME)) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((None, None)),
        Err(e) => return Err(e),
    };
    match HotKeys::decode(&bytes) {
        Ok(k) if k.head_hash == head_hash => Ok((Some(k), None)),
        Ok(_) => Ok((None, Some(Ignored::StaleHead))),
        Err(why) => Ok((None, Some(why))),
    }
}

/// Most account and slot keys a shutdown writes (about 32 MB of file at the cap).
pub const WRITE_MAX: usize = 500_000;
/// Most code hashes a shutdown writes, on top of [`WRITE_MAX`].
pub const WRITE_CODE_MAX: usize = 100_000;
/// Most kept storage tries a shutdown writes, on top of [`WRITE_MAX`].
pub const WRITE_TRIE_MAX: usize = 100_000;
/// Longest a start spends filling the caches from the file before it goes on.
pub const START_BUDGET: std::time::Duration = std::time::Duration::from_secs(15);

/// What a refill did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RefillStats {
    pub read: usize,
    /// True when the loop ended because `stop` returned true (a block arrived), not because
    /// the keys or the read budget ran out.
    pub stopped: bool,
}

/// Reads up to `budget` keys through `read` (accounts first, then slots, then code, then kept
/// tries), checking
/// `stop` before each read, and returns how many it read. The caller keeps the file and calls
/// again with `skip` set to the count already read to continue in the next idle gap. `read` is
/// the database read of one key; its result is dropped here, the read itself is what fills the cache.
pub fn refill(
    keys: &HotKeys,
    skip: usize,
    budget: usize,
    mut stop: impl FnMut() -> bool,
    mut read: impl FnMut(Key),
) -> RefillStats {
    let mut stats = RefillStats::default();
    let all = keys
        .accounts
        .iter()
        .map(|a| Key::Account(*a))
        .chain(keys.slots.iter().map(|(a, k)| Key::Slot(*a, *k)))
        .chain(keys.codes.iter().map(|c| Key::Code(*c)))
        .chain(keys.tries.iter().map(|t| Key::Trie(*t)))
        .skip(skip);
    for key in all {
        if stats.read >= budget {
            break;
        }
        if stop() {
            stats.stopped = true;
            break;
        }
        read(key);
        stats.read += 1;
    }
    stats
}

/// One key of the checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    Account(B256),
    Slot(B256, B256),
    Code(B256),
    /// Hashed account of a storage trie the kept-trie cache held.
    Trie(B256),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> HotKeys {
        HotKeys {
            head_hash: B256::repeat_byte(0xaa),
            head_number: 94_029,
            accounts: vec![B256::repeat_byte(1), B256::repeat_byte(2)],
            slots: vec![(B256::repeat_byte(3), B256::repeat_byte(4))],
            codes: vec![
                B256::repeat_byte(5),
                B256::repeat_byte(6),
                B256::repeat_byte(7),
            ],
            tries: Vec::new(),
        }
    }

    #[test]
    fn kept_tries_use_the_third_layout_and_the_second_still_decodes() {
        let old = sample();
        let b2 = old.encode();
        assert_eq!(&b2[..4], b"XHK2");
        assert_eq!(HotKeys::decode(&b2).unwrap().tries, Vec::<B256>::new());
        let mut k = old;
        k.tries = vec![B256::repeat_byte(8), B256::repeat_byte(9)];
        let b3 = k.encode();
        assert_eq!(&b3[..4], b"XHK3");
        assert_eq!(HotKeys::decode(&b3), Ok(k));
    }

    #[test]
    fn round_trip_and_empty() {
        let k = sample();
        assert_eq!(HotKeys::decode(&k.encode()), Ok(k));
        let e = HotKeys {
            head_hash: B256::repeat_byte(1),
            ..Default::default()
        };
        assert_eq!(HotKeys::decode(&e.encode()), Ok(e.clone()));
        assert!(e.is_empty());
    }

    #[test]
    fn file_holds_keys_and_no_values() {
        let k = sample();
        let want = HEADER_LEN + 2 * 32 + 64 + 3 * 32 + DIGEST_LEN;
        assert_eq!(k.encode().len(), want);
    }

    #[test]
    fn every_truncation_is_refused() {
        let b = sample().encode();
        for n in 0..b.len() {
            assert!(
                HotKeys::decode(&b[..n]).is_err(),
                "prefix of {n} bytes was accepted"
            );
        }
    }

    #[test]
    fn every_v3_truncation_and_flipped_byte_is_refused() {
        let mut k = sample();
        k.tries = vec![B256::repeat_byte(8), B256::repeat_byte(9)];
        let b = k.encode();
        assert_eq!(&b[..4], b"XHK3");
        for n in 0..b.len() {
            assert!(
                HotKeys::decode(&b[..n]).is_err(),
                "prefix of {n} bytes was accepted"
            );
        }
        for i in 0..b.len() {
            let mut c = b.clone();
            c[i] ^= 1;
            assert!(
                HotKeys::decode(&c).is_err(),
                "flip at byte {i} was accepted"
            );
        }
    }

    #[test]
    fn every_flipped_byte_is_refused() {
        let b = sample().encode();
        for i in 0..b.len() {
            let mut c = b.clone();
            c[i] ^= 1;
            assert!(
                HotKeys::decode(&c).is_err(),
                "flip at byte {i} was accepted"
            );
        }
    }

    #[test]
    fn trailing_bytes_and_bad_magic_are_refused() {
        let mut b = sample().encode();
        b.push(0);
        assert_eq!(HotKeys::decode(&b), Err(Ignored::BadDigest));
        let mut c = sample().encode();
        c[3] = b'1';
        // the first layout (addresses, never written by a node) is refused, not misread
        assert_eq!(HotKeys::decode(&c), Err(Ignored::BadMagic));
    }

    #[test]
    fn a_huge_count_is_refused_before_allocation() {
        let mut b = sample().encode();
        b[44..48].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(HotKeys::decode(&b), Err(Ignored::TooManyKeys));
    }

    #[test]
    fn write_then_read_for_head() {
        let d = tempfile::tempdir().unwrap();
        assert_eq!(read_for_head(d.path(), B256::ZERO).unwrap(), (None, None));
        let k = sample();
        write(d.path(), &k).unwrap();
        assert_eq!(
            read_for_head(d.path(), k.head_hash).unwrap(),
            (Some(k.clone()), None)
        );
        // another head after start: the file is ignored and says why
        assert_eq!(
            read_for_head(d.path(), B256::repeat_byte(0xbb)).unwrap(),
            (None, Some(Ignored::StaleHead))
        );
    }

    #[test]
    fn a_torn_file_on_disk_is_ignored() {
        let d = tempfile::tempdir().unwrap();
        let k = sample();
        let b = k.encode();
        fs::write(d.path().join(FILE_NAME), &b[..b.len() - 7]).unwrap();
        assert_eq!(
            read_for_head(d.path(), k.head_hash).unwrap(),
            (None, Some(Ignored::Truncated))
        );
    }

    #[test]
    fn refill_reads_in_order_and_honours_the_budget_and_skip() {
        let k = sample();
        let mut seen = Vec::new();
        let s = refill(&k, 0, 4, || false, |key| seen.push(key));
        assert_eq!(
            s,
            RefillStats {
                read: 4,
                stopped: false
            }
        );
        assert_eq!(seen[0], Key::Account(B256::repeat_byte(1)));
        assert_eq!(
            seen[2],
            Key::Slot(B256::repeat_byte(3), B256::repeat_byte(4))
        );
        assert_eq!(seen[3], Key::Code(B256::repeat_byte(5)));
        // the next idle gap continues where the last one stopped
        let mut rest = Vec::new();
        let s = refill(&k, 4, 100, || false, |key| rest.push(key));
        assert_eq!(s.read, 2);
        assert_eq!(
            rest,
            vec![
                Key::Code(B256::repeat_byte(6)),
                Key::Code(B256::repeat_byte(7))
            ]
        );
    }

    #[test]
    fn refill_stops_when_a_block_arrives() {
        let k = sample();
        let mut n = 0;
        let mut calls = 0;
        let s = refill(
            &k,
            0,
            100,
            || {
                calls += 1;
                calls > 2
            },
            |_| n += 1,
        );
        assert_eq!(n, 2);
        assert_eq!(
            s,
            RefillStats {
                read: 2,
                stopped: true
            }
        );
    }
}
