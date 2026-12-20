//! eth/73 indexed cell requests (EIP-8408, Draft, ethereum/EIPs
//! `EIPS/eip-8408.md` at commit `13cf588471edc93dd7a6b88cbac937843535eb4c`, 21 Oct 2026).
//!
//! eth/73 extends eth/72. `GetCells` (0x14) and `Cells` (0x15) gain an indexed form, in which
//! every transaction hash points by a one-byte id into a table of unique 16-byte cell masks:
//!
//! - `GetCells`: `[id, [hash..], [mask..], mask_ids]`
//! - `Cells`: `[id, [hash..], [[cell..]..], [mask..], mask_ids]`
//!
//! The shared (eth/72) forms stay valid on eth/73; the RLP item count tells them apart. The
//! version is offered only with `--net.eth73`; [`super::PUBLIC_VERSIONS`] does not carry it.

use alloy_primitives::{Bytes, B256};
use alloy_rlp::{Decodable, Encodable, Header};

use super::pooled::{decode_mask, CustodyBitmap};
use super::WireError;

/// The eth version of EIP-8408.
pub const VERSION: u64 = 73;
/// EIP-8408 "Mask table" requirement 1: at most 64 hashes in an indexed message.
pub const MAX_HASHES: usize = 64;
/// EIP-8408 "Mask table" requirement 3: at most 64 masks in an indexed message.
pub const MAX_MASKS: usize = 64;

/// Why an indexed mask table is invalid. Each variant names the EIP-8408 "Mask table"
/// requirement it breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MaskTableError {
    #[error("req 1: {0} hashes, want 1..=64")]
    HashCount(usize),
    #[error("req 2: {ids} mask ids for {hashes} hashes")]
    IdCount { ids: usize, hashes: usize },
    #[error("req 3: {0} masks, want 1..=64")]
    MaskCount(usize),
    #[error("req 4: mask id {id} is not below {masks}")]
    IdRange { id: u8, masks: usize },
    #[error("req 5: mask {0} is never referenced")]
    Unreferenced(usize),
    #[error("req 6: mask {0} repeats an earlier mask")]
    DuplicateMask(usize),
    #[error("req 7: mask id {id} at position {pos} skips the first-reference order")]
    Order { id: u8, pos: usize },
    #[error("req 8: hash at position {0} repeats an earlier hash")]
    DuplicateHash(usize),
}

/// Checks the eight EIP-8408 mask-table requirements. `empty_ok` admits the empty indexed
/// response (`[id, [], [], [], ""]`), which the EIP exempts from requirements 1 and 3. Runs on
/// the decoded lists before any lookup or response allocation (EIP-8408 "Resource limits" 1).
pub fn validate(
    hashes: &[B256],
    masks: &[CustodyBitmap],
    ids: &[u8],
    empty_ok: bool,
) -> Result<(), MaskTableError> {
    if empty_ok && hashes.is_empty() && masks.is_empty() && ids.is_empty() {
        return Ok(());
    }
    if hashes.is_empty() || hashes.len() > MAX_HASHES {
        return Err(MaskTableError::HashCount(hashes.len()));
    }
    if ids.len() != hashes.len() {
        return Err(MaskTableError::IdCount {
            ids: ids.len(),
            hashes: hashes.len(),
        });
    }
    if masks.is_empty() || masks.len() > MAX_MASKS {
        return Err(MaskTableError::MaskCount(masks.len()));
    }
    // first-reference order: each id is an earlier one or exactly the next new one
    let mut next = 0usize;
    for (pos, &id) in ids.iter().enumerate() {
        let i = usize::from(id);
        if i >= masks.len() {
            return Err(MaskTableError::IdRange {
                id,
                masks: masks.len(),
            });
        }
        if i == next {
            next += 1;
        } else if i > next {
            return Err(MaskTableError::Order { id, pos });
        }
    }
    if next < masks.len() {
        return Err(MaskTableError::Unreferenced(next));
    }
    for (i, m) in masks.iter().enumerate() {
        if masks[..i].contains(m) {
            return Err(MaskTableError::DuplicateMask(i));
        }
    }
    for (i, h) in hashes.iter().enumerate() {
        if hashes[..i].contains(h) {
            return Err(MaskTableError::DuplicateHash(i));
        }
    }
    Ok(())
}

/// The canonical table for per-hash masks `per_hash`: unique masks in first-reference order and
/// one id per hash. `None` when more than [`MAX_MASKS`] distinct masks are given.
pub fn table(per_hash: &[CustodyBitmap]) -> Option<(Vec<CustodyBitmap>, Vec<u8>)> {
    let mut masks: Vec<CustodyBitmap> = Vec::new();
    let mut ids = Vec::with_capacity(per_hash.len());
    for m in per_hash {
        let i = match masks.iter().position(|x| x == m) {
            Some(i) => i,
            None => {
                if masks.len() == MAX_MASKS {
                    return None;
                }
                masks.push(*m);
                masks.len() - 1
            }
        };
        ids.push(u8::try_from(i).ok()?);
    }
    Some((masks, ids))
}

/// Number of RLP items in the list payload `p` (no allocation).
pub(super) fn item_count(p: &[u8]) -> Result<usize, WireError> {
    let mut n = 0usize;
    let mut b = p;
    while !b.is_empty() {
        let h = Header::decode(&mut b)?;
        b = b
            .get(h.payload_length..)
            .ok_or(alloy_rlp::Error::InputTooShort)?;
        n += 1;
    }
    Ok(n)
}

/// A list of at most `max` 32-byte hashes, refused on the count before any is copied.
fn hashes_capped(buf: &mut &[u8], max: usize) -> Result<Vec<B256>, WireError> {
    let mut p = list_payload(buf)?;
    if item_count(p)? > max {
        return Err(WireError::TooManyItems { max });
    }
    let mut out = Vec::new();
    while !p.is_empty() {
        out.push(B256::decode(&mut p)?);
    }
    Ok(out)
}

fn masks_capped(buf: &mut &[u8]) -> Result<Vec<CustodyBitmap>, WireError> {
    let mut p = list_payload(buf)?;
    if item_count(p)? > MAX_MASKS {
        return Err(WireError::TooManyItems { max: MAX_MASKS });
    }
    let mut out = Vec::new();
    while !p.is_empty() {
        out.push(decode_mask(&mut p)?);
    }
    Ok(out)
}

fn ids_capped(buf: &mut &[u8]) -> Result<Vec<u8>, WireError> {
    let mut probe = *buf;
    let h = Header::decode(&mut probe)?;
    if h.list {
        return Err(alloy_rlp::Error::UnexpectedList.into());
    }
    if h.payload_length > MAX_HASHES {
        return Err(WireError::TooManyItems { max: MAX_HASHES });
    }
    Ok(Bytes::decode(buf)?.to_vec())
}

fn list_payload<'a>(buf: &mut &'a [u8]) -> Result<&'a [u8], WireError> {
    let h = Header::decode(buf)?;
    if !h.list {
        return Err(alloy_rlp::Error::UnexpectedString.into());
    }
    let (p, rest) = buf
        .split_at_checked(h.payload_length)
        .ok_or(alloy_rlp::Error::InputTooShort)?;
    *buf = rest;
    Ok(p)
}

fn table_error(e: MaskTableError) -> WireError {
    tracing::debug!(target: "xone_net::eth", "eth/73 indexed message refused: {e}");
    WireError::Rlp(alloy_rlp::Error::Custom("eth/73: invalid mask table"))
}

/// The fields after the request id of an indexed `GetCells`, validated.
#[allow(clippy::type_complexity)]
pub(super) fn decode_get(
    mut p: &[u8],
) -> Result<(Vec<B256>, Vec<CustodyBitmap>, Vec<u8>), WireError> {
    let hashes = hashes_capped(&mut p, MAX_HASHES)?;
    let masks = masks_capped(&mut p)?;
    let ids = ids_capped(&mut p)?;
    if !p.is_empty() {
        return Err(WireError::Trailing);
    }
    // an indexed request MUST NOT be empty
    validate(&hashes, &masks, &ids, false).map_err(table_error)?;
    Ok((hashes, masks, ids))
}

/// The fields after the request id of an indexed `Cells`, validated (the empty answer allowed).
#[allow(clippy::type_complexity)]
pub(super) fn decode_cells(
    mut p: &[u8],
) -> Result<(Vec<B256>, super::Raw, Vec<CustodyBitmap>, Vec<u8>), WireError> {
    let hashes = hashes_capped(&mut p, MAX_HASHES)?;
    let cells = super::Raw::decode(&mut p)?;
    let masks = masks_capped(&mut p)?;
    let ids = ids_capped(&mut p)?;
    if !p.is_empty() {
        return Err(WireError::Trailing);
    }
    validate(&hashes, &masks, &ids, true).map_err(table_error)?;
    Ok((hashes, cells, masks, ids))
}

/// `[hashes, masks, ids]` (and `cells` after the hashes when given), without the outer list.
pub(super) fn encode_fields(
    hashes: &[B256],
    cells: Option<&super::Raw>,
    masks: &[CustodyBitmap],
    ids: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    alloy_rlp::encode_list::<B256, B256>(hashes, &mut out);
    if let Some(c) = cells {
        c.encode(&mut out);
    }
    let ms: Vec<Bytes> = masks.iter().map(|m| Bytes::copy_from_slice(m)).collect();
    ms.encode(&mut out);
    Bytes::copy_from_slice(ids).encode(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(i: u8) -> B256 {
        B256::repeat_byte(i)
    }
    fn m(i: u8) -> CustodyBitmap {
        let mut x = [0u8; 16];
        x[0] = i;
        x
    }

    #[test]
    fn a_canonical_table_passes() {
        assert_eq!(
            validate(&[h(1), h(2), h(3)], &[m(1), m(2)], &[0, 1, 0], false),
            Ok(())
        );
        assert_eq!(validate(&[h(1)], &[m(1)], &[0], false), Ok(()));
    }

    #[test]
    fn each_requirement_is_enforced() {
        let hs: Vec<B256> = (0..65).map(h).collect();
        assert_eq!(
            validate(&[], &[m(1)], &[], false),
            Err(MaskTableError::HashCount(0))
        );
        assert_eq!(
            validate(&hs, &[m(1)], &[0; 65], false),
            Err(MaskTableError::HashCount(65))
        );
        assert_eq!(
            validate(&[h(1), h(2)], &[m(1)], &[0], false),
            Err(MaskTableError::IdCount { ids: 1, hashes: 2 })
        );
        assert_eq!(
            validate(&[h(1)], &[], &[0], false),
            Err(MaskTableError::MaskCount(0))
        );
        let ms: Vec<CustodyBitmap> = (0..65).map(m).collect();
        assert_eq!(
            validate(&[h(1)], &ms, &[0], false),
            Err(MaskTableError::MaskCount(65))
        );
        assert_eq!(
            validate(&[h(1)], &[m(1)], &[1], false),
            Err(MaskTableError::IdRange { id: 1, masks: 1 })
        );
        assert_eq!(
            validate(&[h(1), h(2)], &[m(1), m(2)], &[0, 0], false),
            Err(MaskTableError::Unreferenced(1))
        );
        assert_eq!(
            validate(&[h(1), h(2)], &[m(1), m(1)], &[0, 1], false),
            Err(MaskTableError::DuplicateMask(1))
        );
        assert_eq!(
            validate(&[h(1), h(2)], &[m(1), m(2)], &[1, 0], false),
            Err(MaskTableError::Order { id: 1, pos: 0 })
        );
        assert_eq!(
            validate(&[h(1), h(1)], &[m(1)], &[0, 0], false),
            Err(MaskTableError::DuplicateHash(1))
        );
    }

    #[test]
    fn only_a_response_may_be_empty() {
        assert_eq!(validate(&[], &[], &[], true), Ok(()));
        assert_eq!(
            validate(&[], &[], &[], false),
            Err(MaskTableError::HashCount(0))
        );
    }

    #[test]
    fn table_is_canonical_and_bounded() {
        let (ms, ids) = table(&[m(5), m(7), m(5), m(9)]).unwrap();
        assert_eq!(ms, vec![m(5), m(7), m(9)]);
        assert_eq!(ids, vec![0, 1, 0, 2]);
        let hs: Vec<B256> = (0..4).map(h).collect();
        assert_eq!(validate(&hs, &ms, &ids, false), Ok(()));
        let many: Vec<CustodyBitmap> = (0..65).map(m).collect();
        assert!(table(&many).is_none());
    }
}
