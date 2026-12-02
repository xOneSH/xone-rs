//! eth/68+ `NewPooledTransactionHashes` and eth/72 `GetCells` / `Cells`.

use alloy_primitives::{Bytes, B256};
use alloy_rlp::{Decodable, Encodable, Header};

use super::WireError;

/// eth/72 custody bitmap (geth `types.CustodyBitmap`, 16 bytes).
pub type CustodyBitmap = [u8; 16];

/// Every custody bit set (`types.CustodyBitmapAll`).
pub const CUSTODY_BITMAP_ALL: CustodyBitmap = [0xff; 16];

/// Set bit positions in ascending order (geth `CustodyBitmap.Indices`).
pub fn custody_indices(mask: &CustodyBitmap) -> Vec<u64> {
    let mut out = Vec::new();
    for (byte_idx, val) in mask.iter().enumerate() {
        let mut v = *val;
        while v != 0 {
            let tz = v.trailing_zeros();
            out.push(u64::try_from(byte_idx).unwrap_or(u64::MAX) * 8 + u64::from(tz));
            v &= !(1u8 << tz);
        }
    }
    out
}

/// `NewPooledTransactionHashes` (0x08) on public eth/68–72. eth/72 adds `mask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewPooledHashes {
    pub types: Bytes,
    pub sizes: Vec<u64>,
    pub hashes: Vec<B256>,
    pub mask: Option<CustodyBitmap>,
}

/// geth txfetcher-class cap on announced types, sizes and hashes.
pub const MAX_POOLED_HASH_ITEMS: usize = 4096;

impl NewPooledHashes {
    pub fn decode(body: &[u8]) -> Result<Self, WireError> {
        let mut b = body;
        let h = Header::decode(&mut b)?;
        if !h.list {
            return Err(alloy_rlp::Error::UnexpectedString.into());
        }
        if b.len() != h.payload_length {
            return Err(WireError::Trailing);
        }
        // Count (or measure) each field first so a long sizes list cannot grow
        // a Vec past the cap, then require the three lengths to match.
        let types = decode_types_capped(&mut b, MAX_POOLED_HASH_ITEMS)?;
        let sizes = decode_u64_list_capped(&mut b, MAX_POOLED_HASH_ITEMS)?;
        let hashes = decode_b256_list_capped(&mut b, MAX_POOLED_HASH_ITEMS)?;
        if types.len() != sizes.len() || sizes.len() != hashes.len() {
            return Err(WireError::Rlp(alloy_rlp::Error::Custom(
                "types, sizes and hashes must have the same length",
            )));
        }
        let mask = if b.is_empty() {
            None
        } else {
            Some(decode_mask(&mut b)?)
        };
        if !b.is_empty() {
            return Err(WireError::Trailing);
        }
        Ok(Self {
            types,
            sizes,
            hashes,
            mask,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut p = Vec::new();
        self.types.encode(&mut p);
        self.sizes.encode(&mut p);
        self.hashes.encode(&mut p);
        if let Some(m) = &self.mask {
            Bytes::copy_from_slice(m).encode(&mut p);
        }
        let mut out = Vec::with_capacity(p.len() + 9);
        Header {
            list: true,
            payload_length: p.len(),
        }
        .encode(&mut out);
        out.extend(p);
        out
    }
}

/// Number of RLP items in `payload`, refused as soon as the count exceeds `max`.
fn count_list_items(payload: &[u8], max: usize) -> Result<usize, WireError> {
    let mut count = 0usize;
    let mut probe = payload;
    while !probe.is_empty() {
        count += 1;
        if count > max {
            return Err(WireError::TooManyItems { max });
        }
        let mut p = probe;
        let ih = Header::decode(&mut p)?;
        probe = p
            .get(ih.payload_length..)
            .ok_or(alloy_rlp::Error::InputTooShort)?;
    }
    Ok(count)
}

fn take_list_payload<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], WireError> {
    let h = Header::decode(buf)?;
    if !h.list {
        return Err(alloy_rlp::Error::UnexpectedString.into());
    }
    let (payload, rest) = buf
        .split_at_checked(h.payload_length)
        .ok_or(alloy_rlp::Error::InputTooShort)?;
    *buf = rest;
    Ok(payload)
}

fn decode_types_capped(buf: &mut &[u8], max: usize) -> Result<Bytes, WireError> {
    let h = Header::decode(buf)?;
    if h.list {
        return Err(alloy_rlp::Error::UnexpectedList.into());
    }
    if h.payload_length > max {
        return Err(WireError::TooManyItems { max });
    }
    let (bytes, rest) = buf
        .split_at_checked(h.payload_length)
        .ok_or(alloy_rlp::Error::InputTooShort)?;
    *buf = rest;
    Ok(Bytes::copy_from_slice(bytes))
}

fn decode_u64_list_capped(buf: &mut &[u8], max: usize) -> Result<Vec<u64>, WireError> {
    let mut payload = take_list_payload(buf)?;
    let count = count_list_items(payload, max)?;
    let mut out = Vec::with_capacity(count);
    while !payload.is_empty() {
        out.push(u64::decode(&mut payload)?);
    }
    Ok(out)
}

fn decode_b256_list_capped(buf: &mut &[u8], max: usize) -> Result<Vec<B256>, WireError> {
    let mut payload = take_list_payload(buf)?;
    let count = count_list_items(payload, max)?;
    let mut out = Vec::with_capacity(count);
    while !payload.is_empty() {
        out.push(B256::decode(&mut payload)?);
    }
    Ok(out)
}

pub fn decode_mask(buf: &mut &[u8]) -> Result<CustodyBitmap, WireError> {
    let b = Bytes::decode(buf)?;
    <[u8; 16]>::try_from(b.as_ref())
        .map_err(|_| WireError::Rlp(alloy_rlp::Error::Custom("custody bitmap must be 16 bytes")))
}

/// Typed transactions start with a type byte below 0xc0. `raw` may be the typed
/// bytes (`0x03 || payload`) or that string wrapped as an RLP item.
pub fn is_blob_tx(raw: &[u8]) -> bool {
    payload(raw).first() == Some(&0x03)
}

fn payload(raw: &[u8]) -> &[u8] {
    let mut b = raw;
    if let Ok(h) = alloy_rlp::Header::decode(&mut b) {
        if !h.list && b.len() >= h.payload_length {
            return &b[..h.payload_length];
        }
    }
    raw
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::b256;

    #[test]
    fn eth71_announce_round_trips_without_a_mask() {
        let a = NewPooledHashes {
            types: Bytes::from_static(&[0x02, 0x03]),
            sizes: vec![100, 200],
            hashes: vec![
                B256::ZERO,
                b256!("1111111111111111111111111111111111111111111111111111111111111111"),
            ],
            mask: None,
        };
        let back = NewPooledHashes::decode(&a.encode()).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn eth72_announce_keeps_the_custody_mask() {
        let a = NewPooledHashes {
            types: Bytes::from_static(&[0x03]),
            sizes: vec![500],
            hashes: vec![B256::repeat_byte(0xab)],
            mask: Some(CUSTODY_BITMAP_ALL),
        };
        let back = NewPooledHashes::decode(&a.encode()).unwrap();
        assert_eq!(back, a);
        assert_eq!(back.mask.unwrap(), CUSTODY_BITMAP_ALL);
    }

    #[test]
    fn blob_tx_type_is_seen_through_an_rlp_string() {
        let typed = [0x03u8, 0xaa, 0xbb];
        assert!(is_blob_tx(&typed));
        assert!(is_blob_tx(&alloy_rlp::encode(typed.as_slice())));
        assert!(!is_blob_tx(&[0x02, 0xaa]));
        assert!(!is_blob_tx(&alloy_rlp::encode(&[0x02u8, 0xaa][..])));
    }
}
