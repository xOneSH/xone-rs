//! eth/68+ `NewPooledTransactionHashes` and eth/72 `GetCells` / `Cells` (#1398).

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
        let types = Bytes::decode(&mut b)?;
        let sizes = Vec::<u64>::decode(&mut b)?;
        let hashes = Vec::<B256>::decode(&mut b)?;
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
