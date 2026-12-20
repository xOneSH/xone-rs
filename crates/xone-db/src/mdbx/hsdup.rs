//! Tables kept as MDBX DUP_SORT tables behind their logical keys: `HashedStorages` and,
//! in a database made by this version, `TrieNodes`.
//!
//! `HashedStorages`: key = `keccak(address)` (32), duplicate = `keccak(slot)` (32) || stored
//! bytes. `TrieNodes`: key = the owner prefix (`[0]` for the account trie, `[1] ++
//! keccak(address)` for a storage trie), duplicate = the packed path (`pathpack::PACK_VER`, then
//! 2-byte chunks of up to 3 nibbles, the last one not full: 3 to 45 bytes) || the node. The
//! path is prefix-free, so where it ends is read from the duplicate itself. The public `Tx` API uses
//! the logical key (owner || sub-key) and the stored bytes as the value, in the same order, so
//! reads, ranges, prefix scans and deletes give what the unique-key table gives. A storage row
//! does not repeat its 33-byte owner: 3.1 GiB of a mainnet datadir. A `TrieNodes` branch of hashed
//! children is stored as its child mask and hashes ([`pack_node`]) and read back as its RLP.
use super::{prefix_end, Table, Transaction, TransactionKind, WriteFlags, R};
use libmdbx::{TableFlags, WriteMap, RW};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::{PoisonError, RwLock};

pub(crate) const NAME: &str = "HashedStorages";
pub(crate) const TMP: &str = "_HashedStoragesDup";
pub(crate) const TRIE: &str = "TrieNodes";
pub(crate) const SLOT: usize = 32;
/// `pathpack::PACK_VER`: the first byte of a packed path (never a nibble of a legacy key).
const PACK_VER: u8 = 0x81;
/// `pathpack`: values of a 2-byte chunk are below this; a chunk of 3 nibbles is full.
const CHUNK_VALUES: u16 = 4369;
/// `pathpack`: `S(d)` for `d` in `0..3`, the strides of the nibbles of a chunk.
const STRIDE: [u16; 3] = [1, 17, 273];

/// The byte length of the packed path at the start of `b` (`pathpack::path_len`): `None` unless `b`
/// starts with a whole path of the variable-length layout.
pub(crate) fn path_len(b: &[u8]) -> Option<usize> {
    if b.first() != Some(&PACK_VER) {
        return None;
    }
    let (mut at, mut nibs) = (1usize, 0usize);
    loop {
        let c = b.get(at..at + 2)?;
        at += 2;
        let mut v = u16::from_be_bytes([c[0], c[1]]);
        if v >= CHUNK_VALUES {
            return None;
        }
        let mut n = 0;
        while v > 0 && n < 3 {
            v -= 1;
            v %= STRIDE[2 - n];
            n += 1;
        }
        nibs += n;
        if nibs > 64 {
            return None;
        }
        if n < 3 {
            return Some(at);
        }
    }
}

/// Which table, which split of the logical key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Shape {
    Hs,
    Tn,
}

impl Shape {
    /// The owner (physical key) length of a logical key that starts like `key`.
    fn owner(self, key: &[u8]) -> usize {
        match self {
            Self::Hs => SLOT,
            Self::Tn => match key.first() {
                None => 0,
                Some(1) => 1 + SLOT,
                Some(_) => 1,
            },
        }
    }

    /// The sub-key length at the start of `b` (a duplicate, or the part of a logical key after
    /// the owner): `None` when `b` does not start with a whole sub-key.
    fn sub(self, b: &[u8]) -> Option<usize> {
        match self {
            Self::Hs => (b.len() >= SLOT).then_some(SLOT),
            Self::Tn => path_len(b),
        }
    }

    /// The owner and sub-key of a whole logical key; `None` for a key this layout cannot hold
    /// (`TrieNodes`: a legacy one-byte-per-nibble key, which only a unique-key table of an older
    /// datadir has).
    fn split(self, key: &[u8]) -> Option<(&[u8], &[u8])> {
        let o = self.owner(key);
        match self {
            Self::Hs => (key.len() >= o + SLOT).then(|| (&key[..o], &key[o..o + SLOT])),
            Self::Tn => (o > 0 && key.len() > o && self.sub(&key[o..]) == Some(key.len() - o))
                .then(|| (&key[..o], &key[o..])),
        }
    }
}

/// Whether the layout can hold the logical key `key` ([`put`] refuses one it cannot).
pub(crate) fn holds(sh: Shape, key: &[u8]) -> bool {
    sh.split(key).is_some()
}

pub(crate) fn flags_for(name: &str) -> TableFlags {
    if name == NAME || name == TRIE {
        TableFlags::DUP_SORT
    } else {
        TableFlags::default()
    }
}

pub(crate) fn is_dup<K: TransactionKind>(
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
) -> R<bool> {
    Ok(tx.table_flags(tb)?.contains(TableFlags::DUP_SORT))
}

/// First byte of a packed branch: never the first byte of a node RLP (a list, 0xc0 and up).
const BRANCH_TAG: u8 = 0x00;

/// The stored form of a `TrieNodes` node (schema 6). A branch whose 16 children are each a
/// 32-byte hash or empty and whose value is empty (every branch of a secure trie but one with an
/// inline child) is `BRANCH_TAG`, the 16-bit child mask (big-endian, bit `i` = child `i`) and the
/// hashes in child order: 3 + 32 * children bytes against 32 * children + 19 (or 20) of its RLP. Any
/// other node, and any branch whose RLP is not the one [`unpack_node`] rebuilds, is stored as it is.
pub(crate) fn pack_node(rlp: &[u8]) -> Cow<'_, [u8]> {
    match pack_branch(rlp) {
        Some(p) if unpack_node(&p).as_ref() == rlp => Cow::Owned(p),
        _ => Cow::Borrowed(rlp),
    }
}

fn pack_branch(rlp: &[u8]) -> Option<Vec<u8>> {
    let (&h, rest) = rlp.split_first()?;
    // a list of more than 55 bytes: 0xf8 + 1 length byte or 0xf9 + 2
    let (len, mut body) = match h {
        0xf8 => (usize::from(*rest.first()?), rest.get(1..)?),
        0xf9 => (
            usize::from(u16::from_be_bytes([*rest.first()?, *rest.get(1)?])),
            rest.get(2..)?,
        ),
        _ => return None,
    };
    if body.len() != len {
        return None;
    }
    let mut mask = 0u16;
    let mut out = vec![BRANCH_TAG, 0, 0];
    for i in 0..16 {
        match body.first()? {
            0x80 => body = &body[1..],
            0xa0 => {
                out.extend_from_slice(body.get(1..33)?);
                body = &body[33..];
                mask |= 1 << i;
            }
            _ => return None,
        }
    }
    if body != [0x80] {
        return None;
    }
    out[1..3].copy_from_slice(&mask.to_be_bytes());
    Some(out)
}

/// The stored rows of `TrieNodes` as written: rows, rows whose stored value is a packed
/// branch, and the bytes of the stored values (the sub-key not counted). `dup` is the layout of the
/// table: a unique-key table stores the value as it is.
pub(crate) fn stored<K: TransactionKind>(
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
    dup: bool,
) -> R<(u64, u64, u64)> {
    let mut cur = tx.cursor(tb)?;
    let (mut rows, mut packed, mut bytes) = (0u64, 0u64, 0u64);
    let mut row = cur.first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
    while let Some((_, data)) = row {
        let val = if dup {
            match path_len(&data) {
                Some(n) => data.get(n..).unwrap_or(&[]),
                None => &data[..],
            }
        } else {
            &data[..]
        };
        rows += 1;
        packed += u64::from(val.first() == Some(&BRANCH_TAG));
        bytes += u64::try_from(val.len()).unwrap_or(u64::MAX);
        row = cur.next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?;
    }
    Ok((rows, packed, bytes))
}

/// The node RLP of a stored `TrieNodes` value ([`pack_node`]): a packed branch is rebuilt, any
/// other value is the RLP itself (a value of schema 5 too).
pub(crate) fn unpack_node(v: &[u8]) -> Cow<'_, [u8]> {
    if v.first() != Some(&BRANCH_TAG) || v.len() < 3 {
        return Cow::Borrowed(v);
    }
    let mask = u16::from_be_bytes([v[1], v[2]]);
    let hashes = &v[3..];
    let kids = usize::try_from(mask.count_ones()).unwrap_or(0);
    if hashes.len() != 32 * kids {
        // not a packed branch: the caller's RLP decoding refuses it
        return Cow::Borrowed(v);
    }
    let payload = 33 * kids + (16 - kids) + 1;
    let mut out = Vec::with_capacity(payload + 3);
    match payload {
        0..=55 => out.push(0xc0 + u8::try_from(payload).unwrap_or(0)),
        56..=255 => out.extend([0xf8, u8::try_from(payload).unwrap_or(0)]),
        _ => {
            out.push(0xf9);
            out.extend_from_slice(&u16::try_from(payload).unwrap_or(0).to_be_bytes());
        }
    }
    let mut h = hashes.as_chunks::<32>().0.iter();
    for i in 0..16 {
        if mask & (1 << i) != 0 {
            out.push(0xa0);
            out.extend_from_slice(h.next().map_or(&[][..], |c| &c[..]));
        } else {
            out.push(0x80);
        }
    }
    out.push(0x80);
    Cow::Owned(out)
}

/// The value of a stored duplicate's tail for `sh`.
fn load(sh: Shape, v: &[u8]) -> Cow<'_, [u8]> {
    match sh {
        Shape::Hs => Cow::Borrowed(v),
        Shape::Tn => unpack_node(v),
    }
}

fn logical(sh: Shape, ha: &[u8], data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if ha.is_empty() || ha.len() != sh.owner(ha) {
        return None;
    }
    let sub = sh.sub(data)?;
    let mut k = Vec::with_capacity(ha.len() + sub);
    k.extend_from_slice(ha);
    k.extend_from_slice(&data[..sub]);
    Some((k, load(sh, &data[sub..]).into_owned()))
}

fn next_account<K: TransactionKind>(
    sh: Shape,
    cur: &mut libmdbx::Cursor<'_, K>,
    ha: &[u8],
) -> R<Option<(Vec<u8>, Vec<u8>)>> {
    let Some(n) = prefix_end(ha) else {
        return Ok(None);
    };
    if n.is_empty() {
        return Ok(None);
    }
    Ok(cur
        .set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(&n)?
        .and_then(|(k, v)| logical(sh, &k, &v)))
}

/// First logical row with key `>= from`.
pub(crate) fn seek<K: TransactionKind>(
    sh: Shape,
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
    from: &[u8],
) -> R<Option<(Vec<u8>, Vec<u8>)>> {
    seek_at(sh, &mut tx.cursor(tb)?, from)
}

/// [`seek`] on `cur`, which is left at the row it answers.
fn seek_at<K: TransactionKind>(
    sh: Shape,
    cur: &mut libmdbx::Cursor<'_, K>,
    from: &[u8],
) -> R<Option<(Vec<u8>, Vec<u8>)>> {
    let o = sh.owner(from);
    if from.is_empty() {
        return Ok(cur
            .first::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            .and_then(|(k, v)| logical(sh, &k, &v)));
    }
    if from.len() <= o {
        return Ok(cur
            .set_range::<Cow<'_, [u8]>, Cow<'_, [u8]>>(from)?
            .and_then(|(k, v)| logical(sh, &k, &v)));
    }
    let ha = &from[..o];
    let Some(sub) = sh.sub(&from[o..]) else {
        // part of a sub-key: the first duplicate at or above those bytes
        return match cur.get_both_range::<Cow<'_, [u8]>>(ha, &from[o..])? {
            Some(v) => Ok(logical(sh, ha, &v)),
            None => next_account(sh, cur, ha),
        };
    };
    let hs = &from[o..o + sub];
    let after = from.len() > o + sub;
    match cur.get_both_range::<Cow<'_, [u8]>>(ha, hs)? {
        Some(v) if v.starts_with(hs) && !after => Ok(logical(sh, ha, &v)),
        Some(v) if !v.starts_with(hs) => Ok(logical(sh, ha, &v)),
        Some(_) if after => match cur.next_dup::<Cow<'_, [u8]>, Cow<'_, [u8]>>()? {
            Some((k, v)) => Ok(logical(sh, &k, &v)),
            None => next_account(sh, cur, ha),
        },
        _ => next_account(sh, cur, ha),
    }
}

pub(crate) fn get_val<K: TransactionKind>(
    sh: Shape,
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
    key: &[u8],
) -> R<Option<Vec<u8>>> {
    get_with(sh, tx, tb, key, |v| v.to_vec())
}

pub(crate) fn get_with<K, X>(
    sh: Shape,
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
    key: &[u8],
    f: impl FnOnce(&[u8]) -> X,
) -> R<Option<X>>
where
    K: TransactionKind,
{
    let Some((ha, hs)) = sh.split(key) else {
        return Ok(None);
    };
    let sub = hs.len();
    let mut cur = tx.cursor(tb)?;
    match cur.get_both_range::<Cow<'_, [u8]>>(ha, hs)? {
        Some(v) if v.starts_with(hs) && v.len() >= sub => Ok(Some(f(&load(sh, &v[sub..])))),
        _ => Ok(None),
    }
}

pub(crate) fn range_limit<K: TransactionKind>(
    sh: Shape,
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
    from: &[u8],
    to: Option<&[u8]>,
    limit: usize,
) -> R<Vec<(Vec<u8>, Vec<u8>)>> {
    let mut out = Vec::new();
    // one cursor walks the rows in order (dups of a key, then the next key): no new seek per row
    let mut cur = tx.cursor(tb)?;
    let mut at = seek_at(sh, &mut cur, from)?;
    while let Some((k, v)) = at {
        if out.len() >= limit || to.is_some_and(|to| k.as_slice() >= to) {
            break;
        }
        if k.as_slice() >= from {
            out.push((k, v));
        }
        at = cur
            .next::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
            .and_then(|(k, v)| logical(sh, &k, &v));
    }
    Ok(out)
}

pub(crate) fn first<K: TransactionKind>(
    sh: Shape,
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
) -> R<Option<(Vec<u8>, Vec<u8>)>> {
    seek(sh, tx, tb, &[])
}

pub(crate) fn last<K: TransactionKind>(
    sh: Shape,
    tx: &Transaction<'_, K, WriteMap>,
    tb: &Table<'_>,
) -> R<Option<(Vec<u8>, Vec<u8>)>> {
    let mut cur = tx.cursor(tb)?;
    Ok(cur
        .last::<Cow<'_, [u8]>, Cow<'_, [u8]>>()?
        .and_then(|(k, v)| logical(sh, &k, &v)))
}

pub(crate) fn put(
    sh: Shape,
    tx: &Transaction<'_, RW, WriteMap>,
    tb: &Table<'_>,
    key: &[u8],
    val: &[u8],
) -> R<()> {
    // a key the layout cannot hold is refused, never stored under another key
    let (ha, hs) = sh.split(key).ok_or(libmdbx::Error::Corrupted)?;
    del_one(tx, tb, ha, hs)?;
    Ok(tx.put(tb, ha, data_of(sh, hs, val), WriteFlags::UPSERT)?)
}

fn data_of(sh: Shape, hs: &[u8], val: &[u8]) -> Vec<u8> {
    let val = match sh {
        Shape::Hs => Cow::Borrowed(val),
        Shape::Tn => pack_node(val),
    };
    let mut data = Vec::with_capacity(hs.len() + val.len());
    data.extend_from_slice(hs);
    data.extend_from_slice(&val);
    data
}

/// Ordered rows (logical keys rising strictly). The rows of an owner that all lie above the
/// duplicates it holds (or of an owner not there yet) go in as appended duplicates (`APPENDDUP`: no
/// page search, full pages), wherever the owner sits in the table; any other row is put as [`put`]
/// does. Returns the rows and whether every one was appended. The rows are those of [`put`] one by
/// one either way.
pub(crate) fn put_ordered<K: AsRef<[u8]>, V: AsRef<[u8]>>(
    sh: Shape,
    tx: &Transaction<'_, RW, WriteMap>,
    tb: &Table<'_>,
    rows: impl IntoIterator<Item = (K, V)>,
) -> R<(usize, bool)> {
    let mut cur = tx.cursor(tb)?;
    let (mut n, mut appended) = (0, true);
    let mut prev: Option<Vec<u8>> = None;
    // the owner being written, and whether its rows are appended
    let mut owner: Option<(Vec<u8>, bool)> = None;
    for (k, v) in rows {
        let k = k.as_ref();
        if prev.as_deref().is_some_and(|p| k <= p) {
            return Err(libmdbx::Error::KeyMismatch.into());
        }
        let (ha, hs) = sh.split(k).ok_or(libmdbx::Error::Corrupted)?;
        if owner.as_ref().is_none_or(|(o, _)| o.as_slice() != ha) {
            let last: Option<Vec<u8>> = match cur.set::<Cow<'_, [u8]>>(ha)? {
                Some(_) => cur.last_dup::<Cow<'_, [u8]>>()?.map(Cow::into_owned),
                None => None,
            };
            let above = last
                .as_deref()
                .is_none_or(|l| hs > &l[..sh.sub(l).unwrap_or(l.len()).min(l.len())]);
            owner = Some((ha.to_vec(), above));
        }
        if owner.as_ref().is_some_and(|(_, a)| *a) {
            tx.put(tb, ha, data_of(sh, hs, v.as_ref()), WriteFlags::APPEND_DUP)?;
        } else {
            put(sh, tx, tb, k, v.as_ref())?;
            appended = false;
        }
        prev = Some(k.to_vec());
        n += 1;
    }
    Ok((n, appended))
}

fn del_one(tx: &Transaction<'_, RW, WriteMap>, tb: &Table<'_>, ha: &[u8], hs: &[u8]) -> R<()> {
    let mut cur = tx.cursor(tb)?;
    if let Some(v) = cur.get_both_range::<Cow<'_, [u8]>>(ha, hs)? {
        if v.starts_with(hs) {
            cur.del(WriteFlags::empty())?;
        }
    }
    Ok(())
}

pub(crate) fn del(
    sh: Shape,
    tx: &Transaction<'_, RW, WriteMap>,
    tb: &Table<'_>,
    key: &[u8],
) -> R<()> {
    // `HashedStorages`: the account key alone deletes its storage. `TrieNodes`: an owner alone is
    // the legacy key of a storage root, deleted with every node a trie writes: it deletes nothing
    if sh == Shape::Hs && key.len() == SLOT {
        let mut cur = tx.cursor(tb)?;
        if cur.set::<Cow<'_, [u8]>>(key)?.is_some() {
            cur.del(WriteFlags::ALLDUPS)?;
        }
        return Ok(());
    }
    match sh.split(key) {
        Some((ha, hs)) => del_one(tx, tb, ha, hs),
        None => Ok(()),
    }
}

pub(crate) fn del_range(
    sh: Shape,
    tx: &Transaction<'_, RW, WriteMap>,
    tb: &Table<'_>,
    from: &[u8],
    to: Option<&[u8]>,
) -> R<()> {
    let mut at = from.to_vec();
    loop {
        let Some((k, _)) = seek(sh, tx, tb, &at)? else {
            break;
        };
        if to.is_some_and(|to| k.as_slice() >= to) {
            break;
        }
        del(sh, tx, tb, &k)?;
        at = [k.as_slice(), &[0]].concat();
    }
    Ok(())
}

pub(crate) fn forget(dbis: &RwLock<HashMap<String, u32>>, name: &str) {
    dbis.write()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(name);
}

pub(crate) fn remember(dbis: &RwLock<HashMap<String, u32>>, name: &str, dbi: u32) {
    dbis.write()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(name.to_string(), dbi);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The RLP of a branch with `kids` (child index, hash byte) and an empty value.
    fn branch(kids: &[(usize, u8)]) -> Vec<u8> {
        let mut body = Vec::new();
        for i in 0..16 {
            match kids.iter().find(|k| k.0 == i) {
                Some(&(_, b)) => {
                    body.push(0xa0);
                    body.extend([b; 32]);
                }
                None => body.push(0x80),
            }
        }
        body.push(0x80);
        let mut out = match body.len() {
            0..=55 => vec![0xc0 + u8::try_from(body.len()).unwrap()],
            56..=255 => vec![0xf8, u8::try_from(body.len()).unwrap()],
            n => {
                let mut h = vec![0xf9];
                h.extend(u16::try_from(n).unwrap().to_be_bytes());
                h
            }
        };
        out.extend(body);
        out
    }

    #[test]
    fn a_hashed_branch_is_packed_and_read_back_as_its_rlp() {
        for n in 0..=16usize {
            let kids: Vec<(usize, u8)> = (0..n)
                .map(|i| ((i * 7) % 16, u8::try_from(i + 1).unwrap()))
                .collect();
            let rlp = branch(&kids);
            let p = pack_node(&rlp);
            assert_eq!(unpack_node(&p).as_ref(), rlp.as_slice(), "{n} children");
            if n >= 2 {
                // a long list: packed, 3 + 32 per child
                assert_eq!(p.first(), Some(&BRANCH_TAG), "{n}");
                assert_eq!(p.len(), 3 + 32 * n, "{n}");
                assert!(
                    rlp.len() - p.len() >= 16,
                    "{n}: {} -> {}",
                    rlp.len(),
                    p.len()
                );
            } else {
                // a short list (under 56 bytes) is kept
                assert_eq!(p.as_ref(), rlp.as_slice(), "{n}");
            }
        }
        // a full branch: 532 bytes of RLP, 515 packed
        let full: Vec<(usize, u8)> = (0..16).map(|i| (i, 0xab)).collect();
        assert_eq!(
            (branch(&full).len(), pack_node(&branch(&full)).len()),
            (532, 515)
        );
    }

    #[test]
    fn other_nodes_are_stored_as_they_are() {
        // a leaf, an extension, a branch with a value, a branch with an inline child
        let leaf = vec![0xc4, 0x20, 0x82, 1, 2];
        let ext = [vec![0xe2, 0x10, 0xa0], vec![9; 32]].concat();
        let mut with_value = branch(&[(1, 1), (2, 2)]);
        let at = with_value.len() - 1;
        with_value[at] = 0x05;
        let mut inline = vec![0xc2, 0x20, 0x01];
        inline.extend([0x80; 15]);
        inline.push(0x80);
        let mut inline_branch = vec![0xd3];
        inline_branch.extend(inline);
        for v in [leaf, ext, with_value, inline_branch, vec![], vec![0x80]] {
            assert!(matches!(pack_node(&v), Cow::Borrowed(_)), "{v:?}");
            assert_eq!(unpack_node(&v).as_ref(), v.as_slice(), "{v:?}");
        }
        // a tag byte with a length that is no packed branch is read as it is
        let bad = [BRANCH_TAG, 0x00, 0x03, 1, 2];
        assert_eq!(unpack_node(&bad).as_ref(), &bad);
        assert_eq!(
            load(Shape::Hs, &[BRANCH_TAG, 0, 3]).as_ref(),
            &[BRANCH_TAG, 0, 3]
        );
    }
}
