//! Lab view of the PQ size limits. The pure sizing function now lives in shipping code,
//! `xone_primitives::pq_limits` (its `SigSizes` was this module's `Scheme`); this module
//! re-exports it so the lab models and `tests/limits.rs` read one copy.

pub use xone_primitives::pq_limits::*;

/// Blocks per day at 2 s blocks (86,400 s / 2 s), arithmetic.
pub const BLOCKS_PER_DAY: usize = 43_200;
/// Bytes of the QC hash a sidecar header carries.
pub const SIDECAR_HASH_LEN: usize = 32;

/// The sidecar QC option for one (scheme, signers) pair: the header keeps a 32-byte hash of the
/// signature list plus the same fixed QC fields as the list option (`Overheads::cert`), and the
/// signature list travels and is stored apart. Pure arithmetic; the layout is not decided, so the
/// hash is counted as an RLP string (33 B) and the fixed fields as `Overheads::cert`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sidecar {
    /// QC bytes in the header with the sidecar option: RLP hash plus the fixed fields.
    pub header_qc_bytes: usize,
    /// QC bytes in the header with the list option (`Limits::cert_bytes`).
    pub list_qc_bytes: usize,
    /// Encoded header with the sidecar QC.
    pub header_bytes: usize,
    /// Signature list kept apart: `signers` items plus the RLP list head.
    pub sidecar_bytes: usize,
    /// `sidecar_bytes` at `BLOCKS_PER_DAY` blocks (u64: over 4 GiB on 32-bit targets).
    pub sidecar_bytes_per_day: u64,
    /// Headers in one response under `MAX_HEADERS_FETCH` and `MAX_MESSAGE`, sidecar header.
    pub headers_per_response: usize,
    /// The same count with the list option (`Limits::headers_per_response`).
    pub list_headers_per_response: usize,
}

pub fn sidecar(scheme: SigSizes, signers: usize, o: Overheads) -> Sidecar {
    let list = limits(scheme, signers, o);
    let header_qc_bytes = rlp_string(SIDECAR_HASH_LEN) + o.cert;
    let extra = 1 + rlp_string(9 + header_qc_bytes);
    let header_bytes = o.header_fixed + rlp_string(extra);
    let fit = MAX_MESSAGE.saturating_sub(o.response) / header_bytes;
    let sidecar_bytes = rlp_string(signers * list.sig_item);
    Sidecar {
        header_qc_bytes,
        list_qc_bytes: list.cert_bytes,
        header_bytes,
        sidecar_bytes,
        sidecar_bytes_per_day: sidecar_bytes as u64 * BLOCKS_PER_DAY as u64,
        headers_per_response: MAX_HEADERS_FETCH.min(fit),
        list_headers_per_response: list.headers_per_response,
    }
}

/// The V2 extra cap for a header at `height` (proposed, lab). `pq_hybrid_height` is the height of
/// a PQ hybrid row, or `None` for a network without one. Below the height, and on every network
/// without a row, the cap is the classical `FLOOR_V2_EXTRA`; from the height it is `pq_cap`.
pub const fn extra_cap(height: u64, pq_hybrid_height: Option<u64>, pq_cap: usize) -> usize {
    match pq_hybrid_height {
        Some(h) if height >= h => pq_cap,
        _ => FLOOR_V2_EXTRA,
    }
}

/// The PQ cap of the model: the extra bytes one hybrid ML-DSA-65 QC of all `masternodes` needs.
pub fn pq_extra_cap(masternodes: usize, o: Overheads) -> usize {
    limits(HYBRID_MLDSA65, masternodes, o).v2_extra
}

/// A refused or failed extra field.
#[derive(Debug, PartialEq, Eq)]
pub enum ExtraCheckError<E> {
    /// Longer than the cap for its height; the decoder was not called.
    TooLong {
        len: usize,
        cap: usize,
    },
    Decode(E),
}

/// Check the length against `extra_cap` first, and only then call `decode` on the signature list.
pub fn check_extra_then_decode<T, E>(
    extra: &[u8],
    height: u64,
    pq_hybrid_height: Option<u64>,
    pq_cap: usize,
    decode: impl FnOnce(&[u8]) -> Result<T, E>,
) -> Result<T, ExtraCheckError<E>> {
    let cap = extra_cap(height, pq_hybrid_height, pq_cap);
    if extra.len() > cap {
        return Err(ExtraCheckError::TooLong {
            len: extra.len(),
            cap,
        });
    }
    decode(extra).map_err(ExtraCheckError::Decode)
}
