//! Versioned record of derived jump-destination analysis. Raw bytecode stays authoritative:
//! a derived record is accepted only when every check below passes, and any failure means
//! "recompute from the code".
//!
//! V1: `[1][fmt=1][code_len u32 LE][bitmap][check 8]` (no padded length: a restart cannot safely
//! build analysed revm bytecode from it, so it is treated as stale).
//! V2: `[1][fmt=2][code_len u32 LE][padded_len u32 LE][bitmap][check 8]`. `check` is the first
//! 8 bytes of keccak256 of the format, the code hash, the padded length and the bitmap.
//! Format [`FMT_JUMPDEST_V2`] is the current one; any other format is "stale".

use alloy_primitives::{keccak256, Bytes, B256};
use revm::state::Bytecode;

pub const VERSION: u8 = 1;
pub const FMT_JUMPDEST_V1: u8 = 1;
/// Current on-disk format: V1 plus the padded length revm needs for `new_analyzed`.
pub const FMT_JUMPDEST_V2: u8 = 2;
/// Largest padding revm's `analyze_legacy` is known to add (PUSH32 overflow + STOP + immediate).
const MAX_PAD: usize = 64;
const JUMPDEST: u8 = 0x5b;
const PUSH1: u8 = 0x60;
const PUSH32: u8 = 0x7f;

#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    Malformed,
    UnsupportedFormat(u8),
    WrongCode,
    BadChecksum,
    /// A bit is set at a byte that is not a `JUMPDEST`.
    InvalidJumpTarget(usize),
}

/// The reference analysis: a bit per byte, set at a `JUMPDEST` that is not inside PUSH data.
pub fn analyze(code: &[u8]) -> Vec<u8> {
    let mut bits = vec![0u8; code.len().div_ceil(8)];
    let mut i = 0;
    while i < code.len() {
        let op = code[i];
        if op == JUMPDEST {
            bits[i / 8] |= 1 << (i % 8);
        }
        i += 1 + if (PUSH1..=PUSH32).contains(&op) {
            usize::from(op - PUSH1) + 1
        } else {
            0
        };
    }
    bits
}

fn check(fmt: u8, hash: &B256, bitmap: &[u8]) -> [u8; 8] {
    let mut m = vec![fmt];
    m.extend_from_slice(hash.as_slice());
    m.extend_from_slice(bitmap);
    let mut c = [0u8; 8];
    c.copy_from_slice(&keccak256(&m)[..8]);
    c
}

fn check_v2(fmt: u8, hash: &B256, padded_len: u32, bitmap: &[u8]) -> [u8; 8] {
    let mut m = vec![fmt];
    m.extend_from_slice(hash.as_slice());
    m.extend_from_slice(&padded_len.to_le_bytes());
    m.extend_from_slice(bitmap);
    let mut c = [0u8; 8];
    c.copy_from_slice(&keccak256(&m)[..8]);
    c
}

/// `new_raw` without its panic: code with the EIP-7702 prefix but a bad length runs as
/// legacy code (it starts with 0xef, so it halts at once).
pub fn raw_code(b: Bytes) -> Bytecode {
    Bytecode::new_raw_checked(b.clone()).unwrap_or_else(|_| Bytecode::new_legacy(b))
}

/// A V2 record for `code`, from a fresh revm analysis (so padded length matches `new_raw`).
pub fn encode(hash: &B256, code: &[u8]) -> Vec<u8> {
    let b = if code.is_empty() {
        Bytecode::new()
    } else {
        raw_code(Bytes::copy_from_slice(code))
    };
    let bits = b
        .legacy_jump_table()
        .map(|j| {
            let n = code.len().div_ceil(8);
            let s = j.as_slice();
            s.get(..n).unwrap_or(s).to_vec()
        })
        .unwrap_or_else(|| analyze(code));
    let padded = u32::try_from(b.bytecode().len()).unwrap_or(u32::MAX);
    let mut v = vec![VERSION, FMT_JUMPDEST_V2];
    v.extend_from_slice(&u32::try_from(code.len()).unwrap_or(u32::MAX).to_le_bytes());
    v.extend_from_slice(&padded.to_le_bytes());
    v.extend_from_slice(&bits);
    v.extend_from_slice(&check_v2(FMT_JUMPDEST_V2, hash, padded, &bits));
    v
}

/// The bitmap of a record for `code`, or why the caller must recompute. `hash` is the code hash the
/// row is keyed by and the caller has already verified that `code` hashes to it (the raw bytecode
/// row is hash-verified); this function does not hash the code again.
/// The padded length recorded in a V2 record, if the header parses.
pub fn padded_len(record: &[u8]) -> Option<usize> {
    let [ver, fmt, _, _, _, _, p0, p1, p2, p3, ..] = record else {
        return None;
    };
    (*ver == VERSION && *fmt == FMT_JUMPDEST_V2)
        .then(|| usize::try_from(u32::from_le_bytes([*p0, *p1, *p2, *p3])).ok())
        .flatten()
}

pub fn decode(hash: &B256, code: &[u8], record: &[u8]) -> Result<Vec<u8>, Reject> {
    let [ver, fmt, l0, l1, l2, l3, rest @ ..] = record else {
        return Err(Reject::Malformed);
    };
    if *ver != VERSION {
        return Err(Reject::Malformed);
    }
    let v2 = *fmt == FMT_JUMPDEST_V2;
    if *fmt != FMT_JUMPDEST_V1 && !v2 {
        return Err(Reject::UnsupportedFormat(*fmt));
    }
    let len = usize::try_from(u32::from_le_bytes([*l0, *l1, *l2, *l3])).unwrap_or(usize::MAX);
    if len != code.len() {
        return Err(Reject::WrongCode);
    }
    let (bits_and_sum, pad) = if v2 {
        let [p0, p1, p2, p3, rest @ ..] = rest else {
            return Err(Reject::Malformed);
        };
        let p = usize::try_from(u32::from_le_bytes([*p0, *p1, *p2, *p3])).unwrap_or(usize::MAX);
        if p < len || p - len > MAX_PAD {
            return Err(Reject::Malformed);
        }
        (rest, Some(p))
    } else {
        (rest, None)
    };
    let want = len.div_ceil(8);
    if bits_and_sum.len() != want + 8 {
        return Err(Reject::Malformed);
    }
    let (bits, sum) = bits_and_sum.split_at(want);
    let expect = match pad {
        Some(p) => check_v2(*fmt, hash, u32::try_from(p).unwrap_or(u32::MAX), bits),
        None => check(*fmt, hash, bits),
    };
    if sum != expect {
        return Err(Reject::BadChecksum);
    }
    // padding bits past the end must be clear
    if len % 8 != 0 && bits.last().is_some_and(|b| b >> (len % 8) != 0) {
        return Err(Reject::Malformed);
    }
    // a set bit must sit on a JUMPDEST byte; whether it is outside PUSH data is the analysis
    // itself, so the caller may still call `analyze` to compare when it wants the full proof
    for (i, b) in code.iter().enumerate() {
        if bits[i / 8] >> (i % 8) & 1 == 1 && *b != JUMPDEST {
            return Err(Reject::InvalidJumpTarget(i));
        }
    }
    Ok(bits.to_vec())
}

/// [`decode`] plus the exact proof: the bitmap must equal the reference analysis, so no bit inside
/// PUSH data can survive. This keeps the safety of a recompute and saves only the storage read of
/// the analysis; use it where a skipped analysis pass is not worth a doubt.
pub fn decode_verified(hash: &B256, code: &[u8], record: &[u8]) -> Result<Vec<u8>, Reject> {
    let bits = decode(hash, code, record)?;
    if bits != analyze(code) {
        let at = code
            .iter()
            .enumerate()
            .position(|(i, _)| (bits[i / 8] ^ analyze(code)[i / 8]) >> (i % 8) & 1 == 1)
            .unwrap_or(0);
        return Err(Reject::InvalidJumpTarget(at));
    }
    Ok(bits)
}

/// Where a bitmap came from.
#[derive(Debug, PartialEq, Eq)]
pub enum Source {
    /// A stored record passed every check, including the exact one.
    Stored,
    /// There was no record: computed from the code.
    Computed,
    /// A record was refused and the bitmap was computed from the code instead.
    Recomputed(Reject),
}

/// The bitmap to use for `code`: the stored record when it passes [`decode_verified`], else the
/// reference analysis. Raw bytecode stays authoritative, so a corrupt or stale record can never
/// change execution: it costs one recomputation and says why in the [`Source`].
pub fn bitmap_for(hash: &B256, code: &[u8], record: Option<&[u8]>) -> (Vec<u8>, Source) {
    match record {
        None => (analyze(code), Source::Computed),
        Some(r) => match decode_verified(hash, code, r) {
            Ok(b) => (b, Source::Stored),
            Err(e) => (analyze(code), Source::Recomputed(e)),
        },
    }
}

/// Analysed [`Bytecode`] (always revm's `new_raw`) and whether the stored V2 record agreed with it:
/// [`Source::Stored`] when it passes every check and its padded length is revm's. V1 records have no
/// padded length and count as recomputed.
pub fn bytecode_for(hash: &B256, code: &[u8], record: Option<&[u8]>) -> (Bytecode, Source) {
    // A jumpdest record must not turn an EIP-7702 designator into legacy analysed
    // bytecode (the interpreter would then run 0xef as an opcode).
    if code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x00]) {
        return (raw_code(Bytes::copy_from_slice(code)), Source::Computed);
    }
    let raw = || raw_code(Bytes::copy_from_slice(code));
    let Some(r) = record else {
        return (raw(), Source::Computed);
    };
    match decode_verified(hash, code, r) {
        Ok(_) => {
            let Some(pad) = padded_len(r) else {
                return (
                    raw(),
                    Source::Recomputed(Reject::UnsupportedFormat(FMT_JUMPDEST_V1)),
                );
            };
            if code.is_empty() {
                return (Bytecode::new(), Source::Stored);
            }
            // The interpreter reads PUSH immediates and the final STOP unchecked, so the buffer is
            // revm's own (`new_raw`), never one sized from the record: a stored padded length that
            // differs from revm's (forged row, or a revm release that pads differently) is stale.
            let b = raw();
            if b.bytecode().len() != pad {
                return (b, Source::Recomputed(Reject::Malformed));
            }
            (b, Source::Stored)
        }
        Err(e) => (raw(), Source::Recomputed(e)),
    }
}

/// One step of a bounded backfill: the record to write for `code`, or `None` when the stored one
/// is already valid and current. A damaged or stale record is replaced.
pub fn backfill(hash: &B256, code: &[u8], record: Option<&[u8]>) -> Option<Vec<u8>> {
    match bitmap_for(hash, code, record).1 {
        Source::Stored => None,
        Source::Computed | Source::Recomputed(_) => Some(encode(hash, code)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // PUSH2 0x5b5b, JUMPDEST, STOP, PUSH1 0x5b, JUMPDEST
    const CODE: [u8; 9] = [0x61, 0x5b, 0x5b, 0x5b, 0x00, 0x60, 0x5b, 0x5b, 0x00];

    #[test]
    fn push_data_is_not_a_jump_target() {
        let bits = analyze(&CODE);
        let set: Vec<usize> = (0..CODE.len())
            .filter(|i| bits[i / 8] >> (i % 8) & 1 == 1)
            .collect();
        assert_eq!(set, vec![3, 7]);
    }

    #[test]
    fn a_record_round_trips_for_its_own_code() {
        for code in [
            vec![],
            CODE.to_vec(),
            vec![0x5b; 64],
            (0..=255u8).cycle().take(1000).collect(),
        ] {
            let h = keccak256(&code);
            assert_eq!(decode(&h, &code, &encode(&h, &code)), Ok(analyze(&code)));
        }
    }

    #[test]
    fn stale_foreign_or_damaged_records_are_rejected_for_recompute() {
        let h = keccak256(CODE);
        let r = encode(&h, &CODE);
        let other = [0x5b; 9];
        assert_eq!(
            decode(&keccak256(other), &other, &r),
            Err(Reject::BadChecksum)
        ); // same length, other code
        assert_eq!(decode(&h, &CODE[..5], &r), Err(Reject::WrongCode));
        assert_eq!(decode(&B256::ZERO, &CODE, &r), Err(Reject::BadChecksum));
        let mut v2 = r.clone();
        v2[1] = 3;
        assert_eq!(decode(&h, &CODE, &v2), Err(Reject::UnsupportedFormat(3)));
        for n in 0..r.len() {
            assert!(decode(&h, &CODE, &r[..n]).is_err(), "cut {n}");
        }
        for i in 0..r.len() {
            let mut x = r.clone();
            x[i] ^= 1;
            assert!(decode(&h, &CODE, &x).is_err(), "flip {i}");
        }
    }

    #[test]
    fn a_forged_bit_on_a_non_jumpdest_byte_is_refused_even_with_a_valid_checksum() {
        let h = keccak256(CODE);
        let mut bits = analyze(&CODE);
        bits[0] |= 1; // byte 0 is PUSH2
        let mut v = vec![VERSION, FMT_JUMPDEST_V1];
        v.extend_from_slice(&u32::try_from(CODE.len()).unwrap().to_le_bytes());
        v.extend_from_slice(&bits);
        v.extend_from_slice(&check(FMT_JUMPDEST_V1, &h, &bits));
        assert_eq!(decode(&h, &CODE, &v), Err(Reject::InvalidJumpTarget(0)));
    }

    #[test]
    fn a_bit_inside_push_data_passes_the_cheap_check_and_fails_the_exact_one() {
        let h = keccak256(CODE);
        let mut bits = analyze(&CODE);
        bits[0] |= 1 << 1; // byte 1 is 0x5b, but it is PUSH2 data
        let mut v = vec![VERSION, FMT_JUMPDEST_V1];
        v.extend_from_slice(&u32::try_from(CODE.len()).unwrap().to_le_bytes());
        v.extend_from_slice(&bits);
        v.extend_from_slice(&check(FMT_JUMPDEST_V1, &h, &bits));
        assert!(
            decode(&h, &CODE, &v).is_ok(),
            "documented limit of the cheap check"
        );
        assert_eq!(
            decode_verified(&h, &CODE, &v),
            Err(Reject::InvalidJumpTarget(1))
        );
        assert_eq!(
            decode_verified(&h, &CODE, &encode(&h, &CODE)),
            Ok(analyze(&CODE))
        );
    }

    #[test]
    fn a_bad_record_falls_back_to_the_fresh_analysis_and_backfill_repairs_it() {
        let h = keccak256(CODE);
        let good = encode(&h, &CODE);
        assert_eq!(
            bitmap_for(&h, &CODE, Some(&good)),
            (analyze(&CODE), Source::Stored)
        );
        assert_eq!(
            bitmap_for(&h, &CODE, None),
            (analyze(&CODE), Source::Computed)
        );
        let mut bad = good.clone();
        bad[7] ^= 0xff;
        let (bits, src) = bitmap_for(&h, &CODE, Some(&bad));
        assert_eq!(bits, analyze(&CODE), "execution never sees the bad record");
        assert!(matches!(src, Source::Recomputed(_)));
        let mut stale = good.clone();
        stale[1] = 9;
        assert_eq!(
            bitmap_for(&h, &CODE, Some(&stale)).1,
            Source::Recomputed(Reject::UnsupportedFormat(9))
        );
        // backfill: nothing for a valid record; a new record for none, damaged or stale
        assert_eq!(backfill(&h, &CODE, Some(&good)), None);
        assert_eq!(backfill(&h, &CODE, None), Some(good.clone()));
        assert_eq!(backfill(&h, &CODE, Some(&bad)), Some(good.clone()));
        assert_eq!(backfill(&h, &CODE, Some(&stale)), Some(good));
    }

    /// A checksummed record whose padded length differs from revm's is not used: the buffer
    /// would lack the PUSH immediate and STOP padding the interpreter reads.
    #[test]
    fn a_record_with_a_padded_length_other_than_revms_is_recomputed() {
        let code = [PUSH1, 0, PUSH32];
        let h = keccak256(code);
        let honest = encode(&h, &code);
        let want = raw_code(Bytes::copy_from_slice(&code)).bytecode().len();
        assert!(want > code.len() + 32);
        let (b, src) = bytecode_for(&h, &code, Some(&honest));
        assert_eq!((b.bytecode().len(), src), (want, Source::Stored));
        // forge the same record with padded length = code length and a valid checksum
        let bits = analyze(&code);
        let p = u32::try_from(code.len()).unwrap();
        let mut forged = vec![VERSION, FMT_JUMPDEST_V2];
        forged.extend_from_slice(&p.to_le_bytes());
        forged.extend_from_slice(&p.to_le_bytes());
        forged.extend_from_slice(&bits);
        forged.extend_from_slice(&check_v2(FMT_JUMPDEST_V2, &h, p, &bits));
        assert_eq!(decode_verified(&h, &code, &forged), Ok(bits));
        let (b, src) = bytecode_for(&h, &code, Some(&forged));
        assert_eq!(
            (b.bytecode().len(), src),
            (want, Source::Recomputed(Reject::Malformed))
        );
    }

    #[test]
    fn jump_dense_and_push_heavy_code_gives_the_reference_bitmap_through_the_record() {
        for code in [
            vec![0x5b; 300],
            [0x7f]
                .iter()
                .chain([0x5b; 40].iter())
                .copied()
                .collect::<Vec<u8>>(),
            (0..2048u32)
                .map(|i| [0x5b, 0x61, 0x5b, 0x5b][usize::try_from(i % 4).unwrap()])
                .collect(),
        ] {
            let h = keccak256(&code);
            let (bits, src) = bitmap_for(&h, &code, Some(&encode(&h, &code)));
            assert_eq!((bits, src), (analyze(&code), Source::Stored));
        }
    }
}
