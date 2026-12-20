//! EraE / `.ere` history archives: read, verify and write the e2store
//! files Nethermind and ethpandaops publish for pre- and post-merge Ethereum history
//! ([e2store-format-specs `formats/ere.md`](https://github.com/eth-clients/e2store-format-specs/blob/main/formats/ere.md),
//! Nethermind `Nethermind.EraE`). Pure functions over byte slices: no file or network I/O.
//!
//! ```text
//! ere := Version | CompressedHeader+ | CompressedBody+ | CompressedSlimReceipts*
//!      | TotalDifficulty* | AccumulatorRoot? | ComponentIndex
//! ```
//!
//! This writer emits the `noproofs` profile (no Portal `Proof` entries), which is what
//! Nethermind exports. Header and body are snappy-framed RLP, as in era1. Receipts are
//! snappy-framed slim RLP (`rlp([txType, postStateOrStatus, cumulativeGas, logs])`, no
//! bloom). Pre-merge (and transition) epochs also carry total difficulty and the era1
//! accumulator of the pre-merge blocks only.

use alloy_primitives::{hex, B256, U256};
#[cfg(test)]
use alloy_rlp::Encodable;
use alloy_rlp::{Decodable, Header as RlpHeader};
use sha2::{Digest, Sha256};
use xone_primitives::Header;

pub use crate::e2store::MAX_ENTRY;
use crate::e2store::{self, entries, put, snappy, u256_le, unsnappy, Entry};
use crate::era1;

pub const VERSION: u16 = 0x3265;
pub const COMPRESSED_HEADER: u16 = 0x03;
pub const COMPRESSED_BODY: u16 = 0x04;
pub const TOTAL_DIFFICULTY: u16 = 0x06;
pub const ACCUMULATOR: u16 = 0x07;
pub const COMPRESSED_SLIM_RECEIPTS: u16 = 0x0a;
pub const PROOF: u16 = 0x0b;
pub const COMPONENT_INDEX: u16 = 0x3267;

/// Blocks per EraE file (same as era1 and `SLOTS_PER_HISTORICAL_ROOT`).
pub const MAX_BLOCKS: usize = 8192;

pub const FILE_EXTENSION: &str = "ere";
pub const NOPROOFS: &str = "noproofs";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EraeError {
    #[error("erae: truncated entry at offset {0}")]
    Truncated(usize),
    #[error("erae: entry at offset {0} has a non-zero reserved field")]
    Reserved(usize),
    #[error("erae: expected entry type {want:#06x} at offset {at}, found {got:#06x}")]
    Type { at: usize, want: u16, got: u16 },
    #[error("erae: {0}")]
    Malformed(&'static str),
    #[error("erae: snappy: {0}")]
    Snappy(String),
    #[error("erae: rlp of block {0}: {1}")]
    Rlp(u64, String),
    #[error("erae: {0} blocks is more than the 8192 of one file")]
    TooMany(usize),
    #[error("erae: component index offset of block {0} does not point at its {1}")]
    Index(u64, &'static str),
    #[error("erae: block {0} is not the child of the block before it")]
    Chain(u64),
    #[error("erae: total difficulty of block {0} is not the parent's plus its difficulty")]
    Difficulty(u64),
    #[error("erae: accumulator root {got} does not match {want}")]
    Accumulator { got: B256, want: B256 },
    #[error("erae: proof-profile files are not imported; use a noproofs archive")]
    Proofs,
    #[error("erae: slim receipts of block {0}: {1}")]
    Slim(u64, String),
}

/// One block of an EraE file. Body stays RLP; receipts are the slim encoding (an RLP list of
/// slim receipts), not the consensus trie encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub header: Header,
    pub header_rlp: Vec<u8>,
    pub body_rlp: Vec<u8>,
    pub slim_receipts_rlp: Vec<u8>,
    /// Present when the file carries total-difficulty entries (pre-merge or transition).
    pub total_difficulty: Option<U256>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Erae {
    pub start: u64,
    pub blocks: Vec<Block>,
    pub accumulator: Option<B256>,
}

impl From<e2store::Error> for EraeError {
    fn from(e: e2store::Error) -> Self {
        match e {
            e2store::Error::Truncated(at) => Self::Truncated(at),
            e2store::Error::Reserved(at) => Self::Reserved(at),
            e2store::Error::Snappy(s) => Self::Snappy(s),
            e2store::Error::Malformed(m) => Self::Malformed(m),
        }
    }
}

fn i64_le(data: &[u8], at: usize) -> Result<i64, EraeError> {
    Ok(i64::from_le_bytes(e2store::le_8(
        data,
        at,
        "component index",
    )?))
}

fn expect_kind(e: &Entry<'_>, want: u16) -> Result<(), EraeError> {
    if e.kind != want {
        return Err(EraeError::Type {
            at: e.at,
            want,
            got: e.kind,
        });
    }
    Ok(())
}

/// Parse an EraE file. Checks the layout and the component index; [`verify`] checks the content.
pub fn read(bytes: &[u8]) -> Result<Erae, EraeError> {
    let es = entries(bytes)?;
    if es.is_empty() {
        return Err(EraeError::Truncated(0));
    }
    expect_kind(&es[0], VERSION)?;
    if es.iter().any(|e| e.kind == PROOF) {
        return Err(EraeError::Proofs);
    }
    let idx = es.last().ok_or(EraeError::Truncated(bytes.len()))?;
    expect_kind(idx, COMPONENT_INDEX)?;
    let d = idx.data;
    if d.len() < 24 {
        return Err(EraeError::Malformed("component index"));
    }
    let count = u64::try_from(i64_le(d, d.len() - 8)?)
        .map_err(|_| EraeError::Malformed("component index count"))?;
    let components = i64_le(d, d.len() - 16)?;
    if components != 3 && components != 4 {
        return Err(EraeError::Malformed("component count (want 3 or 4)"));
    }
    let has_td = components == 4;
    let n = usize::try_from(count).map_err(|_| EraeError::Malformed("component index count"))?;
    let expect_len = 16usize
        .saturating_add(
            n.saturating_mul(usize::try_from(components).unwrap_or(0).saturating_mul(8)),
        )
        .saturating_add(8);
    if n == 0 || n > MAX_BLOCKS || d.len() != expect_len {
        return Err(EraeError::Malformed("component index length"));
    }
    let start =
        u64::try_from(i64_le(d, 0)?).map_err(|_| EraeError::Malformed("starting number"))?;
    let base = i64::try_from(idx.at).map_err(|_| EraeError::Malformed("offset"))?;

    let headers: Vec<&Entry<'_>> = es.iter().filter(|e| e.kind == COMPRESSED_HEADER).collect();
    let bodies: Vec<&Entry<'_>> = es.iter().filter(|e| e.kind == COMPRESSED_BODY).collect();
    let receipts: Vec<&Entry<'_>> = es
        .iter()
        .filter(|e| e.kind == COMPRESSED_SLIM_RECEIPTS)
        .collect();
    let tds: Vec<&Entry<'_>> = es.iter().filter(|e| e.kind == TOTAL_DIFFICULTY).collect();
    let acc = es.iter().rev().nth(1).filter(|e| e.kind == ACCUMULATOR);
    if headers.len() != n || bodies.len() != n || receipts.len() != n {
        return Err(EraeError::Malformed("section counts"));
    }
    if has_td {
        if tds.len() != n || acc.is_none() {
            return Err(EraeError::Malformed("total difficulty or accumulator"));
        }
    } else if !tds.is_empty() || acc.is_some() {
        return Err(EraeError::Malformed(
            "unexpected total difficulty or accumulator",
        ));
    }

    let off_at = |block: usize, comp: usize| -> Result<usize, EraeError> {
        let at = 8 + (block * usize::try_from(components).unwrap_or(0) + comp) * 8;
        let off = i64_le(d, at)?;
        usize::try_from(
            base.checked_add(off)
                .ok_or(EraeError::Malformed("offset"))?,
        )
        .map_err(|_| EraeError::Malformed("offset"))
    };

    let mut blocks = Vec::with_capacity(n);
    for i in 0..n {
        let num = start.saturating_add(u64::try_from(i).unwrap_or(u64::MAX));
        if off_at(i, 0)? != headers[i].at {
            return Err(EraeError::Index(num, "header"));
        }
        if off_at(i, 1)? != bodies[i].at {
            return Err(EraeError::Index(num, "body"));
        }
        if off_at(i, 2)? != receipts[i].at {
            return Err(EraeError::Index(num, "receipts"));
        }
        if has_td && off_at(i, 3)? != tds[i].at {
            return Err(EraeError::Index(num, "total difficulty"));
        }
        let header_rlp = unsnappy(headers[i].data)?;
        let header = Header::decode(&mut header_rlp.as_slice())
            .map_err(|e| EraeError::Rlp(num, e.to_string()))?;
        if header.number != num {
            return Err(EraeError::Index(num, "header number"));
        }
        blocks.push(Block {
            header,
            header_rlp,
            body_rlp: unsnappy(bodies[i].data)?,
            slim_receipts_rlp: unsnappy(receipts[i].data)?,
            total_difficulty: if has_td {
                Some(u256_le(tds[i].data)?)
            } else {
                None
            },
        });
    }
    let accumulator = acc
        .map(|a| B256::try_from(a.data).map_err(|_| EraeError::Malformed("accumulator")))
        .transpose()?;
    Ok(Erae {
        start,
        blocks,
        accumulator,
    })
}

fn is_pre_merge(h: &Header) -> bool {
    !h.difficulty.is_zero()
}

/// Check the content of a parsed file: contiguous parent links, total difficulty (when present)
/// and the accumulator of the pre-merge blocks.
pub fn verify(e: &Erae) -> Result<(), EraeError> {
    for w in e.blocks.windows(2) {
        let (p, c) = (&w[0], &w[1]);
        if c.header.parent_hash != p.header.hash()
            || c.header.number != p.header.number.saturating_add(1)
        {
            return Err(EraeError::Chain(c.header.number));
        }
    }
    if e.blocks.iter().any(|b| b.total_difficulty.is_some()) {
        let mut last_pre = U256::ZERO;
        for (i, b) in e.blocks.iter().enumerate() {
            let td = b
                .total_difficulty
                .ok_or(EraeError::Malformed("missing total difficulty"))?;
            if is_pre_merge(&b.header) {
                if i == 0 {
                    last_pre = td;
                    continue;
                }
                let parent = &e.blocks[i - 1];
                let want = if is_pre_merge(&parent.header) {
                    parent
                        .total_difficulty
                        .and_then(|p| p.checked_add(b.header.difficulty))
                } else {
                    None
                };
                if want != Some(td) {
                    return Err(EraeError::Difficulty(b.header.number));
                }
                last_pre = td;
            } else if i > 0
                && e.blocks[..i].iter().any(|p| is_pre_merge(&p.header))
                && td != last_pre
            {
                return Err(EraeError::Difficulty(b.header.number));
            }
        }
        let records: Vec<(B256, U256)> = e
            .blocks
            .iter()
            .filter(|b| is_pre_merge(&b.header))
            .map(|b| (b.header.hash(), b.total_difficulty.unwrap_or(U256::ZERO)))
            .collect();
        let want = e
            .accumulator
            .ok_or(EraeError::Malformed("missing accumulator"))?;
        let got = era1::accumulator_root(&records).map_err(|err| match err {
            era1::Era1Error::TooMany(n) => EraeError::TooMany(n),
            _ => EraeError::Malformed("accumulator"),
        })?;
        if got != want {
            return Err(EraeError::Accumulator { got, want });
        }
    } else if e.accumulator.is_some() {
        return Err(EraeError::Malformed("unexpected accumulator"));
    }
    Ok(())
}

/// Write an EraE `noproofs` file of up to 8192 consecutive blocks.
pub fn write(blocks: &[Block]) -> Result<Vec<u8>, EraeError> {
    if blocks.is_empty() {
        return Err(EraeError::Malformed("no blocks"));
    }
    if blocks.len() > MAX_BLOCKS {
        return Err(EraeError::TooMany(blocks.len()));
    }
    let start = blocks[0].header.number;
    let pre = blocks.iter().filter(|b| is_pre_merge(&b.header)).count();
    let has_td = pre > 0;
    let components: i64 = if has_td { 4 } else { 3 };

    let mut last_pre = U256::ZERO;
    let tds: Vec<U256> = blocks
        .iter()
        .map(|b| {
            if is_pre_merge(&b.header) {
                let td = b.total_difficulty.unwrap_or(U256::ZERO);
                last_pre = td;
                td
            } else if has_td {
                last_pre
            } else {
                U256::ZERO
            }
        })
        .collect();

    let mut out = Vec::new();
    put(&mut out, VERSION, &[])?;
    let mut header_off = Vec::new();
    for b in blocks {
        header_off.push(out.len());
        put(&mut out, COMPRESSED_HEADER, &snappy(&b.header_rlp))?;
    }
    let mut body_off = Vec::new();
    for b in blocks {
        body_off.push(out.len());
        put(&mut out, COMPRESSED_BODY, &snappy(&b.body_rlp))?;
    }
    let mut receipt_off = Vec::new();
    for b in blocks {
        receipt_off.push(out.len());
        put(
            &mut out,
            COMPRESSED_SLIM_RECEIPTS,
            &snappy(&b.slim_receipts_rlp),
        )?;
    }
    let mut td_off = Vec::new();
    if has_td {
        for td in &tds {
            td_off.push(out.len());
            put(&mut out, TOTAL_DIFFICULTY, &td.to_le_bytes::<32>())?;
        }
        let records: Vec<(B256, U256)> = blocks
            .iter()
            .zip(tds.iter())
            .filter(|(b, _)| is_pre_merge(&b.header))
            .map(|(b, td)| (b.header.hash(), *td))
            .collect();
        let acc = era1::accumulator_root(&records).map_err(|err| match err {
            era1::Era1Error::TooMany(n) => EraeError::TooMany(n),
            _ => EraeError::Malformed("accumulator"),
        })?;
        put(&mut out, ACCUMULATOR, acc.as_slice())?;
    }

    let idx_at = i64::try_from(out.len()).map_err(|_| EraeError::Malformed("offset"))?;
    let mut idx = Vec::new();
    idx.extend_from_slice(
        &i64::try_from(start)
            .map_err(|_| EraeError::Malformed("starting number"))?
            .to_le_bytes(),
    );
    for i in 0..blocks.len() {
        let mut offs = vec![header_off[i], body_off[i], receipt_off[i]];
        if has_td {
            offs.push(td_off[i]);
        }
        for off in offs {
            let o = i64::try_from(off).map_err(|_| EraeError::Malformed("offset"))?;
            idx.extend_from_slice(&o.saturating_sub(idx_at).to_le_bytes());
        }
    }
    idx.extend_from_slice(&components.to_le_bytes());
    idx.extend_from_slice(
        &i64::try_from(blocks.len())
            .unwrap_or(i64::MAX)
            .to_le_bytes(),
    );
    put(&mut out, COMPONENT_INDEX, &idx)?;
    Ok(out)
}

/// `<network>-<era:05>-<first 4 bytes of the last block hash>-noproofs.ere`.
pub fn file_name(network: &str, era: u64, last_block_hash: B256) -> String {
    format!(
        "{network}-{era:05}-{}-{NOPROOFS}.{FILE_EXTENSION}",
        hex::encode(&last_block_hash[..4])
    )
}

/// Whether `name` ends with `.ere` or the legacy `.erae`.
pub fn is_erae_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".ere") || lower.ends_with(".erae")
}

/// SHA-256 of `bytes`, lower-case hex, for a checksums file.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// One line of `checksums_sha256.txt`: `<sha256> <filename>`.
pub fn checksum_line(bytes: &[u8], file_name: &str) -> String {
    format!("{} {file_name}", sha256_hex(bytes))
}

/// The digest a checksums line names for `file_name`, if any.
pub fn checksum_for(sums: &str, file_name: &str) -> Option<String> {
    for line in sums.lines().filter(|l| !l.trim().is_empty()) {
        let mut w = line.split_whitespace();
        let h = w.next()?.trim().trim_start_matches("0x");
        let n = w.next()?.trim_start_matches('*');
        if n == file_name {
            return Some(h.to_ascii_lowercase());
        }
    }
    None
}

pub fn parts_of(b: &Block) -> Result<(Header, xone_consensus::verify::Body), EraeError> {
    let mut rest = b.body_rlp.as_slice();
    let h = RlpHeader::decode(&mut rest).map_err(|_| EraeError::Malformed("body rlp"))?;
    if !h.list || h.payload_length != rest.len() {
        return Err(EraeError::Malformed("body rlp"));
    }
    let mut payload = b.header_rlp.clone();
    payload.extend_from_slice(rest);
    crate::import::decode_block(&list(&payload)).map_err(|_| EraeError::Malformed("block body"))
}

fn list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 9);
    RlpHeader {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(payload);
    out
}

fn rlp_header(payload: usize, list: bool) -> Vec<u8> {
    let mut out = Vec::new();
    RlpHeader {
        list,
        payload_length: payload,
    }
    .encode(&mut out);
    out
}

/// Encode consensus receipt encodings (the node's stored `Vec<Bytes>`) as a slim receipts list.
pub fn slim_from_consensus(receipts: &[alloy_primitives::Bytes]) -> Result<Vec<u8>, EraeError> {
    let mut items = Vec::new();
    for (i, raw) in receipts.iter().enumerate() {
        items.push(
            slim_one(raw).map_err(|e| EraeError::Slim(u64::try_from(i).unwrap_or(u64::MAX), e))?,
        );
    }
    let mut payload = Vec::new();
    for it in &items {
        payload.extend_from_slice(it);
    }
    Ok(list(&payload))
}

fn slim_one(raw: &[u8]) -> Result<Vec<u8>, String> {
    let (tx_type, rest) = if raw.first().is_some_and(|b| *b < 0xc0 && *b != 0x80) {
        (raw[0], &raw[1..])
    } else {
        (0u8, raw)
    };
    let mut s = rest;
    let h = RlpHeader::decode(&mut s).map_err(|e| e.to_string())?;
    if !h.list || h.payload_length != s.len() {
        return Err("receipt rlp".into());
    }
    let first = take_raw(&mut s)?; // status or post-state
    let gas = take_raw(&mut s)?;
    let _bloom = take_raw(&mut s)?;
    let logs = take_raw(&mut s)?;
    if !s.is_empty() {
        return Err("receipt rlp leftover".into());
    }
    let tx = if tx_type == 0 {
        vec![0x80]
    } else {
        vec![tx_type]
    };
    let mut inner = Vec::new();
    inner.extend_from_slice(&tx);
    inner.extend_from_slice(&first);
    inner.extend_from_slice(&gas);
    inner.extend_from_slice(&logs);
    let mut out = rlp_header(inner.len(), true);
    out.extend_from_slice(&inner);
    Ok(out)
}

/// Decode a slim receipts list into consensus receipt encodings (bloom recomputed from logs).
#[cfg(test)]
pub fn consensus_from_slim(slim: &[u8]) -> Result<Vec<alloy_primitives::Bytes>, EraeError> {
    let mut s = slim;
    let h = RlpHeader::decode(&mut s).map_err(|_| EraeError::Malformed("slim receipts list"))?;
    if !h.list || h.payload_length != s.len() {
        return Err(EraeError::Malformed("slim receipts list"));
    }
    let mut out = Vec::new();
    let mut i = 0u64;
    while !s.is_empty() {
        let item = take_raw(&mut s).map_err(|e| EraeError::Slim(i, e))?;
        out.push(alloy_primitives::Bytes::from(
            consensus_one(&item).map_err(|e| EraeError::Slim(i, e))?,
        ));
        i += 1;
    }
    Ok(out)
}

#[cfg(test)]
fn consensus_one(item: &[u8]) -> Result<Vec<u8>, String> {
    let mut s = item;
    let h = RlpHeader::decode(&mut s).map_err(|e| e.to_string())?;
    if !h.list || h.payload_length != s.len() {
        return Err("slim receipt rlp".into());
    }
    let tx_raw = take_raw(&mut s)?;
    let tx_type = match tx_raw.as_slice() {
        [] | [0x80] => 0u8,
        [t] => *t,
        // take_raw returns the raw RLP item; a single byte < 0x80 is already the value
        // but empty 0x80 is a zero-length string whose raw form is [0x80]. A typed
        // WriteByte(t) is a single byte t.
        other if other.len() == 1 => other[0],
        _ => return Err("slim tx type".into()),
    };
    // take_raw on 0x02 returns [0x02] (the item bytes). Treat one-byte items < 0x80 as that type.
    let tx_type = if tx_raw.len() == 1 && tx_raw[0] < 0x80 {
        tx_raw[0]
    } else {
        tx_type
    };
    let first = take_raw(&mut s)?;
    let gas = take_raw(&mut s)?;
    let logs_raw = take_raw(&mut s)?;
    if !s.is_empty() {
        return Err("slim receipt leftover".into());
    }
    let logs: Vec<alloy_primitives::Log> = {
        let mut l = logs_raw.as_slice();
        let lh = RlpHeader::decode(&mut l).map_err(|e| e.to_string())?;
        if !lh.list || lh.payload_length != l.len() {
            return Err("slim logs".into());
        }
        let mut v = Vec::new();
        while !l.is_empty() {
            v.push(alloy_primitives::Log::decode(&mut l).map_err(|e| e.to_string())?);
        }
        v
    };
    let bloom = alloy_primitives::logs_bloom(logs.iter());
    let mut inner = Vec::new();
    inner.extend_from_slice(&first);
    inner.extend_from_slice(&gas);
    bloom.encode(&mut inner);
    inner.extend_from_slice(&logs_raw);
    let mut out = Vec::new();
    if tx_type != 0 {
        out.push(tx_type);
    }
    out.extend_from_slice(&rlp_header(inner.len(), true));
    out.extend_from_slice(&inner);
    Ok(out)
}

/// The raw RLP encoding of the next item, consumed from `s`.
fn take_raw(s: &mut &[u8]) -> Result<Vec<u8>, String> {
    let start = *s;
    let mut tmp = *s;
    let h = RlpHeader::decode(&mut tmp).map_err(|e| e.to_string())?;
    let payload_end = tmp
        .len()
        .checked_sub(h.payload_length)
        .and_then(|rest| start.len().checked_sub(rest))
        .ok_or_else(|| "rlp item".to_string())?;
    // Header::decode consumed the header bytes; payload is h.payload_length after that.
    let _ = h;
    let item_len = start.len() - tmp.len() + h.payload_length;
    if item_len > start.len() {
        return Err("rlp item".into());
    }
    let item = start[..item_len].to_vec();
    *s = &start[item_len..];
    let _ = payload_end;
    Ok(item)
}

/// The era1-style tuple of a stored block, with slim receipts.
pub fn block_of(
    header: &Header,
    body: &xone_consensus::verify::Body,
    receipts: &[alloy_primitives::Bytes],
    total_difficulty: Option<U256>,
) -> Result<Block, EraeError> {
    let header_rlp = alloy_rlp::encode(header);
    let whole = crate::export::encode_block(header, body);
    let mut rest = whole.as_slice();
    RlpHeader::decode(&mut rest).map_err(|_| EraeError::Malformed("block rlp"))?;
    let fields = rest
        .strip_prefix(header_rlp.as_slice())
        .ok_or(EraeError::Malformed("block rlp"))?;
    Ok(Block {
        header: header.clone(),
        header_rlp,
        body_rlp: list(fields),
        slim_receipts_rlp: slim_from_consensus(receipts)?,
        total_difficulty,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use alloy_primitives::Bytes;
    use xone_evm::special::Receipt;

    fn chain(n: u64, start: u64, post_merge_from: Option<u64>) -> Vec<Block> {
        let mut out: Vec<Block> = Vec::new();
        let mut td = U256::from(1000);
        for i in 0..n {
            let number = start + i;
            let post = post_merge_from.is_some_and(|m| number >= m);
            let mut h = Header {
                number,
                difficulty: if post { U256::ZERO } else { U256::from(17 + i) },
                gas_limit: 5000,
                timestamp: 1_438_269_973 + i,
                layout: xone_primitives::HeaderLayout::Ethereum,
                ..Header::default()
            };
            if let Some(p) = out.last() {
                h.parent_hash = p.header.hash();
            }
            if !post {
                td += h.difficulty;
            }
            let header_rlp = alloy_rlp::encode(&h);
            out.push(Block {
                header: h,
                header_rlp,
                body_rlp: vec![0xc2, 0xc0, 0xc0],
                slim_receipts_rlp: vec![0xc0],
                total_difficulty: if post && post_merge_from.is_some_and(|m| start < m) {
                    Some(td)
                } else if post {
                    None
                } else {
                    Some(td)
                },
            });
        }
        out
    }

    #[test]
    fn pre_merge_files_read_back_and_verify() {
        let blocks = chain(5, 8192, None);
        let raw = write(&blocks).unwrap();
        let e = read(&raw).unwrap();
        assert_eq!(e.start, 8192);
        assert_eq!(e.blocks, blocks);
        assert!(e.accumulator.is_some());
        verify(&e).unwrap();
        let last = blocks.last().unwrap().header.hash();
        assert_eq!(
            file_name("mainnet", e.start / 8192, last),
            format!("mainnet-00001-{}-noproofs.ere", hex::encode(&last[..4]))
        );
    }

    #[test]
    fn post_merge_files_have_no_total_difficulty() {
        let blocks = chain(3, 20_000_000, Some(0));
        let raw = write(&blocks).unwrap();
        let e = read(&raw).unwrap();
        assert!(e.accumulator.is_none());
        assert!(e.blocks.iter().all(|b| b.total_difficulty.is_none()));
        verify(&e).unwrap();
    }

    #[test]
    fn a_transition_epoch_fills_post_merge_total_difficulty() {
        let blocks = chain(4, 10, Some(12));
        let raw = write(&blocks).unwrap();
        let e = read(&raw).unwrap();
        verify(&e).unwrap();
        let last_pre = e.blocks[1].total_difficulty.unwrap();
        assert_eq!(e.blocks[2].total_difficulty, Some(last_pre));
        assert_eq!(e.blocks[3].total_difficulty, Some(last_pre));
        assert!(e.accumulator.is_some());
    }

    #[test]
    fn broken_files_are_refused() {
        let blocks = chain(4, 0, None);
        let raw = write(&blocks).unwrap();
        let mut b = blocks.clone();
        b[2].header.parent_hash = B256::repeat_byte(1);
        b[2].header_rlp = alloy_rlp::encode(&b[2].header);
        assert_eq!(
            verify(&read(&write(&b).unwrap()).unwrap()),
            Err(EraeError::Chain(2))
        );
        assert!(read(&raw[..raw.len() - 3]).is_err());
        let mut r = raw.clone();
        r[6] = 1;
        assert_eq!(read(&r), Err(EraeError::Reserved(0)));
        assert_eq!(write(&[]), Err(EraeError::Malformed("no blocks")));
        assert_eq!(
            write(&vec![chain(1, 0, None)[0].clone(); 8193]),
            Err(EraeError::TooMany(8193))
        );
    }

    #[test]
    fn slim_receipts_round_trip_legacy_and_typed() {
        let legacy = Receipt::new(0, true, 21_000, 21_000, vec![]);
        let typed = Receipt::new(2, false, 42_000, 21_000, vec![]);
        let enc = [Bytes::from(legacy.encode()), Bytes::from(typed.encode())];
        let slim = slim_from_consensus(&enc).unwrap();
        let back = consensus_from_slim(&slim).unwrap();
        assert_eq!(back, enc);
        // empty list
        assert_eq!(slim_from_consensus(&[]).unwrap(), vec![0xc0]);
        assert!(consensus_from_slim(&[0xc0]).unwrap().is_empty());
    }

    #[test]
    fn checksum_lines_name_the_file() {
        let b = b"hello";
        let line = checksum_line(b, "mainnet-00000-aabbccdd-noproofs.ere");
        assert!(line.starts_with(&sha256_hex(b)));
        assert!(checksum_for(&line, "mainnet-00000-aabbccdd-noproofs.ere").is_some());
        assert!(checksum_for(&line, "other.ere").is_none());
        assert!(is_erae_name("x.ere") && is_erae_name("x.ERAE") && !is_erae_name("x.era1"));
    }

    #[test]
    fn a_proof_entry_is_refused() {
        let mut raw = write(&chain(1, 0, None)).unwrap();
        // append a proof entry before we'd have to rewrite the index: insert after version
        // easier: overwrite a header type as Proof and expect either Proofs or Type
        // insert a Proof entry at the end after index — read looks for proofs anywhere
        put(&mut raw, PROOF, &[0u8; 4]).unwrap();
        assert_eq!(read(&raw), Err(EraeError::Proofs));
    }
}
