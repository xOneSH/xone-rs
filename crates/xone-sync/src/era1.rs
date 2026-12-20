//! era1 history archives: read, verify and write the e2store `.era1` files that
//! Ethereum clients exchange for pre-merge history (eth-clients/e2store-format-specs, geth
//! `internal/era`, reth `crates/era`). Pure functions over byte slices: no file or network I/O.
//!
//! ```text
//! era1  := Version | block-tuple* | other-entries* | Accumulator | BlockIndex
//! block-tuple := CompressedHeader | CompressedBody | CompressedReceipts | TotalDifficulty
//! entry := type u16 LE | length u32 LE | reserved u16 (0) | data
//! ```
//! Header, body and receipts are snappy-framed RLP. The accumulator is the SSZ
//! `hash_tree_root(List[HeaderRecord(block_hash, total_difficulty), 8192])`.

use alloy_primitives::{B256, U256};
use alloy_rlp::Decodable;
use sha2::{Digest, Sha256};
use xone_primitives::Header;

pub use crate::e2store::MAX_ENTRY;
use crate::e2store::{self, entries, put, snappy, u256_le, unsnappy, Entry};

pub const VERSION: u16 = 0x3265;
pub const COMPRESSED_HEADER: u16 = 0x03;
pub const COMPRESSED_BODY: u16 = 0x04;
pub const COMPRESSED_RECEIPTS: u16 = 0x05;
pub const TOTAL_DIFFICULTY: u16 = 0x06;
pub const ACCUMULATOR: u16 = 0x07;
pub const BLOCK_INDEX: u16 = 0x3266;

/// Blocks per era1 file, and the SSZ list limit of the accumulator.
pub const MAX_BLOCKS: usize = 8192;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Era1Error {
    #[error("era1: truncated entry at offset {0}")]
    Truncated(usize),
    #[error("era1: entry at offset {0} has a non-zero reserved field")]
    Reserved(usize),
    #[error("era1: expected entry type {want:#06x} at offset {at}, found {got:#06x}")]
    Type { at: usize, want: u16, got: u16 },
    #[error("era1: {0}")]
    Malformed(&'static str),
    #[error("era1: snappy: {0}")]
    Snappy(String),
    #[error("era1: rlp of block {0}: {1}")]
    Rlp(u64, String),
    #[error("era1: {0} blocks is more than the 8192 of one file")]
    TooMany(usize),
    #[error("era1: block index offset of block {0} does not point at its header")]
    Index(u64),
    #[error("era1: block {0} is not the child of the block before it")]
    Chain(u64),
    #[error("era1: total difficulty of block {0} is not the parent's plus its difficulty")]
    Difficulty(u64),
    #[error("era1: accumulator root {got} does not match {want}")]
    Accumulator { got: B256, want: B256 },
}

/// One block of an era1 file. Body and receipts stay RLP: the importer decodes them with the
/// node's own codecs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub header: Header,
    pub header_rlp: Vec<u8>,
    pub body_rlp: Vec<u8>,
    pub receipts_rlp: Vec<u8>,
    pub total_difficulty: U256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Era1 {
    pub start: u64,
    pub blocks: Vec<Block>,
    pub accumulator: B256,
}

impl From<e2store::Error> for Era1Error {
    fn from(e: e2store::Error) -> Self {
        match e {
            e2store::Error::Truncated(at) => Self::Truncated(at),
            e2store::Error::Reserved(at) => Self::Reserved(at),
            e2store::Error::Snappy(s) => Self::Snappy(s),
            e2store::Error::Malformed(m) => Self::Malformed(m),
        }
    }
}

fn expect<'a>(e: Option<&'a Entry<'a>>, want: u16, end: usize) -> Result<&'a Entry<'a>, Era1Error> {
    let e = e.ok_or(Era1Error::Truncated(end))?;
    if e.kind != want {
        return Err(Era1Error::Type {
            at: e.at,
            want,
            got: e.kind,
        });
    }
    Ok(e)
}

fn u64_le(data: &[u8], at: usize) -> Result<u64, Era1Error> {
    Ok(u64::from_le_bytes(e2store::le_8(data, at, "block index")?))
}

/// Parse an era1 file. Checks the layout and the block index; [`verify`] checks the content.
pub fn read(bytes: &[u8]) -> Result<Era1, Era1Error> {
    let es = entries(bytes)?;
    let end = bytes.len();
    let mut it = es.iter().peekable();
    expect(it.next(), VERSION, end)?;
    let mut tuples = Vec::new();
    while it.peek().is_some_and(|e| e.kind == COMPRESSED_HEADER) {
        let h = expect(it.next(), COMPRESSED_HEADER, end)?;
        let b = expect(it.next(), COMPRESSED_BODY, end)?;
        let r = expect(it.next(), COMPRESSED_RECEIPTS, end)?;
        let t = expect(it.next(), TOTAL_DIFFICULTY, end)?;
        tuples.push((h, b, r, t));
    }
    if tuples.len() > MAX_BLOCKS {
        return Err(Era1Error::TooMany(tuples.len()));
    }
    // other entries may sit between the last tuple and the accumulator
    let rest: Vec<&Entry<'_>> = it.collect();
    let (acc, idx) = match rest.as_slice() {
        [.., a, i] => (
            expect(Some(a), ACCUMULATOR, end)?,
            expect(Some(i), BLOCK_INDEX, end)?,
        ),
        _ => return Err(Era1Error::Truncated(end)),
    };
    let accumulator = B256::try_from(acc.data).map_err(|_| Era1Error::Malformed("accumulator"))?;
    let d = idx.data;
    let count = u64_le(d, d.len().saturating_sub(8))?;
    if usize::try_from(count).ok() != Some(tuples.len())
        || d.len() != 16usize.saturating_add(tuples.len().saturating_mul(8))
    {
        return Err(Era1Error::Malformed("block index count"));
    }
    let start = u64_le(d, 0)?;
    let base = i64::try_from(idx.at).map_err(|_| Era1Error::Malformed("offset"))?;
    let mut blocks = Vec::with_capacity(tuples.len());
    for (i, (h, b, r, t)) in tuples.into_iter().enumerate() {
        let n = start.saturating_add(u64::try_from(i).unwrap_or(u64::MAX));
        let off = i64::from_le_bytes(
            d.get(8 + 8 * i..16 + 8 * i)
                .and_then(|s| s.try_into().ok())
                .ok_or(Era1Error::Index(n))?,
        );
        if base.checked_add(off).and_then(|p| usize::try_from(p).ok()) != Some(h.at) {
            return Err(Era1Error::Index(n));
        }
        let header_rlp = unsnappy(h.data)?;
        let header = Header::decode(&mut header_rlp.as_slice())
            .map_err(|e| Era1Error::Rlp(n, e.to_string()))?;
        if header.number != n {
            return Err(Era1Error::Index(n));
        }
        blocks.push(Block {
            header,
            header_rlp,
            body_rlp: unsnappy(b.data)?,
            receipts_rlp: unsnappy(r.data)?,
            total_difficulty: u256_le(t.data)?,
        });
    }
    Ok(Era1 {
        start,
        blocks,
        accumulator,
    })
}

fn sha(a: &[u8], b: &[u8]) -> B256 {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    B256::from_slice(&h.finalize())
}

/// SSZ `hash_tree_root(List[HeaderRecord, 8192])` of `(block_hash, total_difficulty)` records.
pub fn accumulator_root(records: &[(B256, U256)]) -> Result<B256, Era1Error> {
    if records.len() > MAX_BLOCKS {
        return Err(Era1Error::TooMany(records.len()));
    }
    let mut layer: Vec<B256> = records
        .iter()
        .map(|(h, td)| sha(h.as_slice(), &td.to_le_bytes::<32>()))
        .collect();
    let mut zero = B256::ZERO;
    // depth 13: 2^13 = 8192 leaves, the missing ones are zero subtrees
    for _ in 0..13 {
        if layer.len() % 2 == 1 {
            layer.push(zero);
        }
        layer = layer
            .chunks(2)
            .map(|p| sha(p[0].as_slice(), p[1].as_slice()))
            .collect();
        zero = sha(zero.as_slice(), zero.as_slice());
    }
    let root = layer.first().copied().unwrap_or(zero);
    let len = U256::from(records.len()).to_le_bytes::<32>();
    Ok(sha(root.as_slice(), &len))
}

/// Check the content of a parsed file: contiguous numbers, every header the child of the one
/// before, total difficulty growing by each block's difficulty, and the accumulator root.
pub fn verify(e: &Era1) -> Result<(), Era1Error> {
    for w in e.blocks.windows(2) {
        let (p, c) = (&w[0], &w[1]);
        if c.header.parent_hash != p.header.hash()
            || c.header.number != p.header.number.saturating_add(1)
        {
            return Err(Era1Error::Chain(c.header.number));
        }
        if p.total_difficulty.checked_add(c.header.difficulty) != Some(c.total_difficulty) {
            return Err(Era1Error::Difficulty(c.header.number));
        }
    }
    let records: Vec<(B256, U256)> = e
        .blocks
        .iter()
        .map(|b| (b.header.hash(), b.total_difficulty))
        .collect();
    let got = accumulator_root(&records)?;
    if got != e.accumulator {
        return Err(Era1Error::Accumulator {
            got,
            want: e.accumulator,
        });
    }
    Ok(())
}

/// Write an era1 file of up to 8192 consecutive blocks (`xone export-era`). The accumulator is
/// computed from the blocks.
pub fn write(blocks: &[Block]) -> Result<Vec<u8>, Era1Error> {
    if blocks.len() > MAX_BLOCKS {
        return Err(Era1Error::TooMany(blocks.len()));
    }
    let start = blocks.first().map_or(0, |b| b.header.number);
    let mut out = Vec::new();
    put(&mut out, VERSION, &[])?;
    let mut offsets = Vec::with_capacity(blocks.len());
    for b in blocks {
        offsets.push(out.len());
        put(&mut out, COMPRESSED_HEADER, &snappy(&b.header_rlp))?;
        put(&mut out, COMPRESSED_BODY, &snappy(&b.body_rlp))?;
        put(&mut out, COMPRESSED_RECEIPTS, &snappy(&b.receipts_rlp))?;
        put(
            &mut out,
            TOTAL_DIFFICULTY,
            &b.total_difficulty.to_le_bytes::<32>(),
        )?;
    }
    let records: Vec<(B256, U256)> = blocks
        .iter()
        .map(|b| (b.header.hash(), b.total_difficulty))
        .collect();
    put(
        &mut out,
        ACCUMULATOR,
        accumulator_root(&records)?.as_slice(),
    )?;
    let idx_at = i64::try_from(out.len()).map_err(|_| Era1Error::Malformed("offset"))?;
    let mut idx = start.to_le_bytes().to_vec();
    for o in offsets {
        let o = i64::try_from(o).map_err(|_| Era1Error::Malformed("offset"))?;
        idx.extend_from_slice(&o.saturating_sub(idx_at).to_le_bytes());
    }
    idx.extend_from_slice(
        &u64::try_from(blocks.len())
            .unwrap_or(u64::MAX)
            .to_le_bytes(),
    );
    put(&mut out, BLOCK_INDEX, &idx)?;
    Ok(out)
}

/// `<network>-<era:05>-<first 4 bytes of the accumulator root, hex>.era1`.
pub fn file_name(network: &str, era: u64, accumulator: B256) -> String {
    format!(
        "{network}-{era:05}-{}.era1",
        alloy_primitives::hex::encode(&accumulator[..4])
    )
}

/// A transaction or receipt list item: legacy items are already an RLP list, typed ones go in as
/// an RLP string (the shape of block bodies).
fn rlp_items(items: &[alloy_primitives::Bytes]) -> Vec<u8> {
    use alloy_rlp::Encodable;
    let mut payload = Vec::new();
    for i in items {
        if i.first().is_some_and(|b| *b >= 0xc0) {
            payload.extend_from_slice(i);
        } else {
            i.as_ref().encode(&mut payload);
        }
    }
    list(&payload)
}

fn list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 9);
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(payload);
    out
}

/// The era1 tuple of a stored block: `body_rlp` is the body without its header, and receipts are
/// the consensus encodings in an RLP list.
pub fn block_of(
    header: &Header,
    body: &xone_consensus::verify::Body,
    receipts: &[alloy_primitives::Bytes],
    total_difficulty: U256,
) -> Result<Block, Era1Error> {
    let header_rlp = alloy_rlp::encode(header);
    let whole = crate::export::encode_block(header, body);
    let mut rest = whole.as_slice();
    alloy_rlp::Header::decode(&mut rest).map_err(|_| Era1Error::Malformed("block rlp"))?;
    let fields = rest
        .strip_prefix(header_rlp.as_slice())
        .ok_or(Era1Error::Malformed("block rlp"))?;
    Ok(Block {
        header: header.clone(),
        header_rlp,
        body_rlp: list(fields),
        receipts_rlp: rlp_items(receipts),
        total_difficulty,
    })
}

/// The header and body of an era1 tuple, for the node's import path.
pub fn parts_of(b: &Block) -> Result<(Header, xone_consensus::verify::Body), Era1Error> {
    let mut rest = b.body_rlp.as_slice();
    let h = alloy_rlp::Header::decode(&mut rest).map_err(|_| Era1Error::Malformed("body rlp"))?;
    if !h.list || h.payload_length != rest.len() {
        return Err(Era1Error::Malformed("body rlp"));
    }
    let mut payload = b.header_rlp.clone();
    payload.extend_from_slice(rest);
    crate::import::decode_block(&list(&payload)).map_err(|_| Era1Error::Malformed("block body"))
}

/// The first four bytes of the accumulator root a file name carries
/// (`<network>-<era>-<8 hex>.era1`), when it has that shape.
pub fn name_prefix(name: &str) -> Option<[u8; 4]> {
    let stem = name.strip_suffix(".era1")?;
    let hex = stem.rsplit('-').next()?;
    let b = alloy_primitives::hex::decode(hex).ok()?;
    b.try_into().ok()
}

/// The accumulator roots of mainnet era1 files 0..=1895 (the full epochs, blocks 0..=15532031),
/// from `ethereum/portal-accumulators` `epoch_index.txt` (sha256 `c4ab3b09…de0c`): the epoch records
/// of the pre-merge historical hashes accumulator (EIP-7643), the same SSZ root as an era1 file's.
/// Every prefix matches the file names of two public era1 mirrors. The last, partial file 1896 is
/// the accumulator's current epoch: it is checked by its name only.
const MAINNET_ROOTS: &str = include_str!("era1_mainnet.txt");

/// Number of full epochs in [`mainnet_accumulators`].
pub const MAINNET_FULL_EPOCHS: usize = 1896;

/// The built-in roots of mainnet era1 files, in era order (see [`MAINNET_ROOTS`]).
pub fn mainnet_accumulators() -> Vec<B256> {
    MAINNET_ROOTS
        .lines()
        .filter_map(|l| l.trim().parse().ok())
        .collect()
}

/// Check a parsed file against a known accumulator: the root its name carries and, when given,
/// the full root of its era from an operator list (one `0x` root per line, era order).
pub fn check_known(e: &Era1, name: &str, list: Option<&[B256]>) -> Result<(), Era1Error> {
    if let Some(p) = name_prefix(name) {
        if p != e.accumulator[..4] {
            return Err(Era1Error::Accumulator {
                got: e.accumulator,
                want: B256::right_padding_from(&p),
            });
        }
    }
    if let Some(want) = list.and_then(|l| l.get(usize::try_from(e.start / 8192).ok()?)) {
        if *want != e.accumulator {
            return Err(Era1Error::Accumulator {
                got: e.accumulator,
                want: *want,
            });
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_mainnet_table_holds_every_full_epoch() {
        let t = mainnet_accumulators();
        assert_eq!(t.len(), MAINNET_FULL_EPOCHS);
        assert_eq!(MAINNET_ROOTS.lines().count(), MAINNET_FULL_EPOCHS);
        // the first five match the era1 files imported on the box (mainnet-0000{0..4})
        let names = ["5ec1ffb8", "a5364e9a", "98cbd8a9", "d8b8a40b", "6e3baba7"];
        for (r, n) in t.iter().zip(names) {
            assert_eq!(alloy_primitives::hex::encode(&r[..4]), n);
        }
        let set: std::collections::HashSet<_> = t.iter().collect();
        assert_eq!(set.len(), t.len());
    }

    fn chain(n: u64, start: u64) -> Vec<Block> {
        let mut out: Vec<Block> = Vec::new();
        let mut td = U256::from(1000);
        for i in 0..n {
            let mut h = Header {
                number: start + i,
                difficulty: U256::from(17 + i),
                gas_limit: 5000,
                timestamp: 1_438_269_973 + i,
                layout: xone_primitives::HeaderLayout::Ethereum,
                ..Header::default()
            };
            if let Some(p) = out.last() {
                h.parent_hash = p.header.hash();
            }
            td += h.difficulty;
            let header_rlp = alloy_rlp::encode(&h);
            out.push(Block {
                header: h,
                header_rlp,
                body_rlp: vec![0xc2, 0xc0, 0xc0],
                receipts_rlp: vec![0xc0],
                total_difficulty: td,
            });
        }
        out
    }

    #[test]
    fn written_files_read_back_and_verify() {
        let blocks = chain(5, 8192);
        let raw = write(&blocks).unwrap();
        let e = read(&raw).unwrap();
        assert_eq!(e.start, 8192);
        assert_eq!(e.blocks, blocks);
        verify(&e).unwrap();
        assert!(file_name("mainnet", e.start / 8192, e.accumulator).starts_with("mainnet-00001-"));
    }

    #[test]
    fn broken_files_are_refused_with_the_reason() {
        let blocks = chain(4, 0);
        let raw = write(&blocks).unwrap();
        // a broken parent link
        let mut b = blocks.clone();
        b[2].header.parent_hash = B256::repeat_byte(1);
        b[2].header_rlp = alloy_rlp::encode(&b[2].header);
        let e = read(&write(&b).unwrap()).unwrap();
        assert_eq!(verify(&e), Err(Era1Error::Chain(2)));
        // a wrong total difficulty
        let mut b = blocks.clone();
        b[1].total_difficulty += U256::from(1);
        assert_eq!(
            verify(&read(&write(&b).unwrap()).unwrap()),
            Err(Era1Error::Difficulty(1))
        );
        // a wrong accumulator
        let mut e = read(&raw).unwrap();
        e.accumulator = B256::ZERO;
        assert!(matches!(verify(&e), Err(Era1Error::Accumulator { .. })));
        // truncation, reserved bytes, a bad index
        assert!(read(&raw[..raw.len() - 3]).is_err());
        let mut r = raw.clone();
        r[6] = 1;
        assert_eq!(read(&r), Err(Era1Error::Reserved(0)));
        let mut r = raw.clone();
        let n = r.len();
        r[n - 16] ^= 1; // last block's offset
        assert_eq!(read(&r), Err(Era1Error::Index(3)));
        assert_eq!(
            write(&vec![chain(1, 0)[0].clone(); 8193]),
            Err(Era1Error::TooMany(8193))
        );
    }

    #[test]
    fn empty_accumulator_is_the_ssz_root_of_an_empty_list() {
        // hash_tree_root of an empty List[_, 8192]: mix_in_length(zero_hashes[13], 0)
        let mut z = B256::ZERO;
        for _ in 0..13 {
            z = sha(z.as_slice(), z.as_slice());
        }
        assert_eq!(
            accumulator_root(&[]).unwrap(),
            sha(z.as_slice(), &[0u8; 32])
        );
    }

    #[test]
    fn a_stored_block_round_trips_through_its_era1_tuple() {
        let mut b = chain(1, 1).remove(0);
        let legacy = alloy_primitives::Bytes::from(vec![0xc2, 0x80, 0x80]);
        let typed = alloy_primitives::Bytes::from(vec![2, 0xc1, 0x80]);
        let body = xone_consensus::verify::Body {
            transactions: vec![legacy, typed],
            uncles: vec![],
            withdrawals: None,
        };
        let rc = [alloy_primitives::Bytes::from(vec![0xc0])];
        let t = block_of(&b.header, &body, &rc, b.total_difficulty).unwrap();
        let (h, back) = parts_of(&t).unwrap();
        assert_eq!(h, b.header);
        assert_eq!(back.transactions, body.transactions);
        assert!(back.uncles.is_empty() && back.withdrawals.is_none());
        b = t;
        assert_eq!(b.receipts_rlp, vec![0xc1, 0xc0]);
    }

    #[test]
    fn a_known_accumulator_must_match_the_name_and_the_list() {
        let blocks = chain(3, 0);
        let e = read(&write(&blocks).unwrap()).unwrap();
        let name = file_name("mainnet", 0, e.accumulator);
        check_known(&e, &name, None).unwrap();
        check_known(&e, &name, Some(&[e.accumulator])).unwrap();
        assert!(check_known(&e, "mainnet-00000-deadbeef.era1", None).is_err());
        assert!(check_known(&e, &name, Some(&[B256::repeat_byte(1)])).is_err());
        // a name without the shape is not checked
        check_known(&e, "blocks.era1", None).unwrap();
    }
}
