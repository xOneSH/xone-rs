//! Versioned raw-or-compressed contract-code record (#865, first part). Pure codec: the
//! `Bytecodes` table, the migration and the readers are not changed here.
//!
//! Record: `[1][0][code]` is raw; `[1][1][len u32 LE][deflate]` is compressed, where `len` is the
//! decoded length. Code shorter than [`COMPRESS_MIN`], and code that does not shrink by at least
//! [`MIN_GAIN`] bytes, stays raw. A record is trusted only after the decoded bytes hash to the
//! code hash the row is keyed by, so a forged length, a bad stream and a changed byte all fail
//! the same way, and the decoder never allocates more than [`MAX_CODE_LEN`] bytes: it checks `len`
//! before allocating and reads the stream through a limit. A row written before this format
//! holds the bare code; [`decode`] accepts it only when it hashes to the key.

use alloy_primitives::{keccak256, B256};
use flate2::{read::DeflateDecoder, write::DeflateEncoder, Compression};
use std::io::{Read, Write};

pub const VERSION: u8 = 1;
/// Largest decoded code accepted (the EIP-3860 initcode ceiling is 49,152 bytes; deployed code is
/// at most half that on Ethereum rules, and XDC code is below it).
pub const MAX_CODE_LEN: usize = 49_152;
pub const COMPRESS_MIN: usize = 256;
pub const MIN_GAIN: usize = 16;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CodeError {
    #[error("code record is malformed")]
    Malformed,
    #[error("declared length {0} is above the limit")]
    TooLong(usize),
    #[error("decoded code does not hash to the key")]
    HashMismatch,
}

pub fn encode(code: &[u8]) -> Vec<u8> {
    let raw = || [&[VERSION, 0][..], code].concat();
    if code.len() < COMPRESS_MIN || code.len() > MAX_CODE_LEN {
        return raw();
    }
    let mut e = DeflateEncoder::new(Vec::new(), Compression::new(6));
    if e.write_all(code).is_err() {
        return raw();
    }
    let Ok(z) = e.finish() else { return raw() };
    if z.len() + MIN_GAIN > code.len() {
        return raw();
    }
    let mut v = vec![VERSION, 1];
    v.extend_from_slice(&u32::try_from(code.len()).unwrap_or(u32::MAX).to_le_bytes());
    v.extend_from_slice(&z);
    v
}

/// The code of a row keyed by `hash`, or why the row cannot be trusted.
pub fn decode(hash: &B256, record: &[u8]) -> Result<Vec<u8>, CodeError> {
    let versioned = match record {
        [VERSION, 0, rest @ ..] => Some(rest.to_vec()),
        [VERSION, 1, l0, l1, l2, l3, z @ ..] => {
            let len =
                usize::try_from(u32::from_le_bytes([*l0, *l1, *l2, *l3])).unwrap_or(usize::MAX);
            if len > MAX_CODE_LEN {
                return Err(CodeError::TooLong(len));
            }
            let mut out = Vec::with_capacity(len);
            let got = DeflateDecoder::new(z)
                .take(u64::try_from(len).unwrap_or(0) + 1)
                .read_to_end(&mut out);
            // exactly `len` bytes: a short or a longer stream is a forged length
            (got.is_ok() && out.len() == len).then_some(out)
        }
        _ => None,
    };
    if let Some(code) = versioned {
        return if keccak256(&code) == *hash {
            Ok(code)
        } else {
            Err(CodeError::HashMismatch)
        };
    }
    // A pre-format row: the bare code, trusted only by its hash.
    if keccak256(record) == *hash {
        return Ok(record.to_vec());
    }
    Err(if matches!(record.first(), Some(&VERSION)) {
        CodeError::Malformed
    } else {
        CodeError::HashMismatch
    })
}

/// What one [`convert_rows`] call did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct ConvertReport {
    /// Rows rewritten as a compressed record.
    pub converted: usize,
    /// Rows left as they are: already a record, or not worth compressing.
    pub unchanged: usize,
    /// Rows whose bytes do not hash to their key; never rewritten.
    pub damaged: usize,
    pub bytes_before: usize,
    pub bytes_after: usize,
    /// Rows consumed from the input: a resumed run starts after this many.
    pub consumed: usize,
}

/// One bounded, resumable step of a conversion (#865). It looks at up to `max_rows` rows of
/// `(code hash, stored value)` in key order and calls `put(hash, record)` only for a row that
/// shrinks as a compressed record. A pre-format row that stays raw is left as it is (it keeps
/// reading through the legacy path), a row that already is a valid record is not touched, and a
/// row that does not hash to its key is counted and never rewritten. The caller commits the puts
/// and resumes from `consumed`; a crash between steps loses no row, because every put is the
/// same code in another encoding.
pub fn convert_rows(
    rows: impl IntoIterator<Item = (B256, Vec<u8>)>,
    max_rows: usize,
    mut put: impl FnMut(B256, Vec<u8>),
) -> ConvertReport {
    let mut r = ConvertReport::default();
    for (hash, stored) in rows.into_iter().take(max_rows) {
        r.consumed += 1;
        r.bytes_before += stored.len();
        let Ok(code) = decode(&hash, &stored) else {
            r.damaged += 1;
            r.bytes_after += stored.len();
            continue;
        };
        let already_record = matches!(stored.as_slice(), [VERSION, 0 | 1, ..]) && stored != code;
        let new = encode(&code);
        let compressed = new.get(1) == Some(&1);
        if !already_record && compressed && new.len() < stored.len() {
            r.converted += 1;
            r.bytes_after += new.len();
            put(hash, new);
        } else {
            r.unchanged += 1;
            r.bytes_after += stored.len();
        }
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(n: usize) -> Vec<u8> {
        (0..n)
            .map(|i| u8::try_from((i * 7 + i / 13) % 251).unwrap())
            .collect()
    }
    fn zeros(n: usize) -> Vec<u8> {
        vec![0x5b; n]
    }

    #[test]
    fn raw_and_compressed_decode_to_the_same_code() {
        for c in [
            vec![],
            vec![0x60],
            code(100),
            zeros(5_000),
            code(3_000),
            zeros(MAX_CODE_LEN),
        ] {
            let h = keccak256(&c);
            let r = encode(&c);
            assert_eq!(decode(&h, &r).unwrap(), c, "len {}", c.len());
        }
        assert_eq!(
            encode(&zeros(5_000))[1],
            1,
            "compressible code is compressed"
        );
        assert!(encode(&zeros(5_000)).len() < 200);
        assert_eq!(encode(&code(100))[1], 0, "short code stays raw");
        let noise: Vec<u8> = (0..1_000u32)
            .map(|i| keccak256(i.to_le_bytes())[0])
            .collect();
        assert_eq!(encode(&noise)[1], 0, "incompressible code stays raw");
    }

    #[test]
    fn a_pre_format_row_reads_only_by_its_hash() {
        let c = code(500);
        assert_eq!(decode(&keccak256(&c), &c).unwrap(), c);
        assert_eq!(decode(&B256::ZERO, &c), Err(CodeError::HashMismatch));
    }

    #[test]
    fn truncation_forged_length_bad_stream_and_changed_bytes_fail() {
        let c = zeros(5_000);
        let h = keccak256(&c);
        let r = encode(&c);
        for n in 0..r.len() {
            assert!(decode(&h, &r[..n]).is_err(), "cut at {n}");
        }
        let mut forged = r.clone();
        forged[2..6].copy_from_slice(&(u32::MAX).to_le_bytes());
        assert!(matches!(decode(&h, &forged), Err(CodeError::TooLong(_))));
        let mut short = r.clone();
        short[2..6].copy_from_slice(&10u32.to_le_bytes());
        assert!(decode(&h, &short).is_err());
        let mut longer = r.clone();
        longer[2..6].copy_from_slice(&6_000u32.to_le_bytes());
        assert!(decode(&h, &longer).is_err());
        for i in 2..r.len() {
            let mut x = r.clone();
            x[i] ^= 0x40;
            // a flip may land in padding bits and still decode; it may never give other code
            if let Ok(d) = decode(&h, &x) {
                assert_eq!(d, c, "flip at {i}");
            }
        }
        let mut raw = encode(&code(100));
        raw[5] ^= 1;
        assert!(decode(&keccak256(code(100)), &raw).is_err());
        assert_eq!(decode(&h, &[VERSION, 9, 1, 2]), Err(CodeError::Malformed));
    }

    #[test]
    fn random_bytes_never_panic() {
        for i in 0..2_000u32 {
            let b: Vec<u8> = keccak256(i.to_le_bytes())
                .iter()
                .copied()
                .cycle()
                .take(usize::try_from(i % 97).unwrap())
                .collect();
            let _ = decode(&B256::ZERO, &b);
            let mut v = vec![VERSION, u8::try_from(i % 3).unwrap()];
            v.extend_from_slice(&b);
            let _ = decode(&B256::ZERO, &v);
        }
    }

    #[test]
    fn a_conversion_step_compresses_only_what_shrinks_and_is_resumable() {
        let big = zeros(5_000);
        let small = code(100);
        let noise: Vec<u8> = (0..1_000u32)
            .map(|i| keccak256(i.to_le_bytes())[0])
            .collect();
        let already = encode(&big);
        let rows = vec![
            (keccak256(&big), big.clone()),
            (keccak256(&small), small.clone()),
            (keccak256(&noise), noise.clone()),
            (keccak256(&big), already.clone()),
            (B256::ZERO, vec![1, 2, 3]),
        ];
        let mut puts = Vec::new();
        let r = convert_rows(rows.clone(), 10, |h, v| puts.push((h, v)));
        assert_eq!(
            (r.converted, r.unchanged, r.damaged, r.consumed),
            (1, 3, 1, 5)
        );
        assert_eq!(puts.len(), 1);
        assert_eq!(decode(&puts[0].0, &puts[0].1).unwrap(), big);
        assert!(r.bytes_after < r.bytes_before);
        // bounded and resumable: two steps of two rows give the same puts as one of five
        let mut again = Vec::new();
        let a = convert_rows(rows.clone(), 2, |h, v| again.push((h, v)));
        let b = convert_rows(rows.into_iter().skip(a.consumed), 10, |h, v| {
            again.push((h, v))
        });
        assert_eq!((a.consumed, b.consumed), (2, 3));
        assert_eq!(again, puts);
        // running it again over its own output changes nothing
        let out = vec![(puts[0].0, puts[0].1.clone())];
        assert_eq!(
            convert_rows(out, 5, |_, _| panic!("rewrote a record")).converted,
            0
        );
    }
}
