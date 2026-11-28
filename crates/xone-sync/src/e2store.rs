//! Shared e2store TLV + Snappy framing for [`crate::era1`] and [`crate::erae`].

use alloy_primitives::U256;
use std::io::{Read, Write};

/// Largest decompressed entry accepted (a decompression bomb is refused, not followed).
pub const MAX_ENTRY: u64 = 64 << 20;

pub(crate) struct Entry<'a> {
    pub(crate) at: usize,
    pub(crate) kind: u16,
    pub(crate) data: &'a [u8],
}

#[derive(Debug)]
pub(crate) enum Error {
    Truncated(usize),
    Reserved(usize),
    Snappy(String),
    Malformed(&'static str),
}

pub(crate) fn entries(bytes: &[u8]) -> Result<Vec<Entry<'_>>, Error> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let head = bytes
            .get(at..at.checked_add(8).ok_or(Error::Truncated(at))?)
            .ok_or(Error::Truncated(at))?;
        let kind = u16::from_le_bytes([head[0], head[1]]);
        let len = u32::from_le_bytes([head[2], head[3], head[4], head[5]]);
        if head[6] != 0 || head[7] != 0 {
            return Err(Error::Reserved(at));
        }
        let start = at.checked_add(8).ok_or(Error::Truncated(at))?;
        let end = usize::try_from(len)
            .ok()
            .and_then(|l| start.checked_add(l))
            .ok_or(Error::Truncated(at))?;
        let data = bytes.get(start..end).ok_or(Error::Truncated(at))?;
        out.push(Entry { at, kind, data });
        at = end;
    }
    Ok(out)
}

pub(crate) fn unsnappy(data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    snap::read::FrameDecoder::new(data)
        .take(MAX_ENTRY.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| Error::Snappy(e.to_string()))?;
    if u64::try_from(out.len()).unwrap_or(u64::MAX) > MAX_ENTRY {
        return Err(Error::Malformed("decompressed entry above 64 MiB"));
    }
    Ok(out)
}

pub(crate) fn snappy(data: &[u8]) -> Vec<u8> {
    let mut enc = snap::write::FrameEncoder::new(Vec::new());
    // writing into a Vec cannot fail; an error would only come from the inner writer
    let _ = enc.write_all(data);
    enc.into_inner().unwrap_or_else(|_| Vec::new())
}

pub(crate) fn put(out: &mut Vec<u8>, kind: u16, data: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(data.len()).map_err(|_| Error::Malformed("entry above 4 GiB"))?;
    out.extend_from_slice(&kind.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(data);
    Ok(())
}

pub(crate) fn u256_le(data: &[u8]) -> Result<U256, Error> {
    let b: [u8; 32] = data
        .try_into()
        .map_err(|_| Error::Malformed("a 32-byte little-endian value"))?;
    Ok(U256::from_le_bytes(b))
}

pub(crate) fn le_8(data: &[u8], at: usize, label: &'static str) -> Result<[u8; 8], Error> {
    data.get(at..at.saturating_add(8))
        .and_then(|s| s.try_into().ok())
        .ok_or(Error::Malformed(label))
}
