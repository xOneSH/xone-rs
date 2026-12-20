//! Offline export: the canonical blocks of a [`Store`] as a geth block file, byte for byte what
//! geth's `exportChain` writes (`cmd/utils/cmd.go:479-499`, `core/blockchain.go:1840-1869`): per
//! block the RLP of `[header, [transactions], [uncles]]`, and when the body has a withdrawals list
//! (post-Shanghai, including empty XDC lists) a fourth list, ascending, a check that each block
//! links to the one before. Spec: `spec/sync/import-export.md`.

use crate::store::Store;
use alloy_primitives::B256;
use alloy_rlp::Encodable;
use std::io::Write;
use xone_consensus::verify::Body;
use xone_primitives::Header;

#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("export failed: first ({first}) is greater than last ({last})")]
    Range { first: u64, last: u64 },
    #[error("export failed on #{0}: not found")]
    NotFound(u64),
    #[error("export failed: chain reorg during export")]
    Reorg,
}

/// The inverse of [`crate::import::decode_block`].
pub fn encode_block(header: &Header, body: &Body) -> Vec<u8> {
    let mut txs = Vec::new();
    for t in &body.transactions {
        if t.first().is_some_and(|b| *b >= 0xc0) {
            txs.extend_from_slice(t); // legacy: already the RLP list
        } else {
            t.as_ref().encode(&mut txs); // typed: an RLP string
        }
    }
    let mut payload = alloy_rlp::encode(header);
    alloy_rlp::Header {
        list: true,
        payload_length: txs.len(),
    }
    .encode(&mut payload);
    payload.extend_from_slice(&txs);
    body.uncles.encode(&mut payload);
    // Post-Shanghai (geth `exportBlock`): a fourth list of withdrawals. XDC bodies after
    // Shanghai carry this too, often empty. Omit the field when the body has none.
    if let Some(w) = &body.withdrawals {
        let mut items = Vec::new();
        for item in w {
            items.extend_from_slice(item);
        }
        alloy_rlp::Header {
            list: true,
            payload_length: items.len(),
        }
        .encode(&mut payload);
        payload.extend_from_slice(&items);
    }
    let mut out = Vec::with_capacity(payload.len() + 9);
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(&payload);
    out
}

/// Writes blocks `first..=last` of the canonical chain; returns how many.
pub fn export<S: Store>(
    store: &S,
    first: u64,
    last: u64,
    w: &mut impl Write,
) -> Result<u64, ExportError> {
    export_linked(store, first, last, &mut None, w)
}

/// [`export`] continuing a file: `parent` is the hash of the block written before `first`
/// (`None` at the start) and is the hash of `last` after, so an export written in several calls
/// (each under its own store lock) refuses a reorg between them.
pub fn export_linked<S: Store>(
    store: &S,
    first: u64,
    last: u64,
    parent: &mut Option<B256>,
    w: &mut impl Write,
) -> Result<u64, ExportError> {
    if first > last {
        return Err(ExportError::Range { first, last });
    }
    for n in first..=last {
        let hash = store.canonical_hash(n).ok_or(ExportError::NotFound(n))?;
        let rec = store.record(hash).ok_or(ExportError::NotFound(n))?;
        if parent.is_some_and(|p| p != rec.block.parent()) {
            return Err(ExportError::Reorg);
        }
        *parent = Some(hash);
        w.write_all(&encode_block(&rec.block.header, &rec.block.body))?;
    }
    Ok(last - first + 1)
}

#[cfg(test)]
mod tests {
    use super::encode_block;
    use crate::import::decode_block;
    use alloy_primitives::Bytes;
    use xone_consensus::verify::Body;
    use xone_primitives::Header;

    fn empty_root() -> alloy_primitives::B256 {
        alloy_primitives::keccak256([alloy_rlp::EMPTY_LIST_CODE])
    }

    /// A V1 XDC header: 32-byte vanity plus 65-byte seal. `Header::default()` has
    /// empty `extra_data`, so decode would pick the Ethereum layout.
    fn xdc_header() -> Header {
        Header {
            layout: xone_primitives::HeaderLayout::Xdc,
            extra_data: Bytes::from(vec![0u8; 32 + 65]),
            ..Header::default()
        }
    }

    #[test]
    fn xdc_post_shanghai_empty_withdrawals_round_trip() {
        let mut header = xdc_header();
        header.number = 55;
        header.withdrawals_hash = Some(empty_root());
        let body = Body {
            transactions: vec![],
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        let raw = encode_block(&header, &body);
        let (back_h, back_b) = decode_block(&raw).expect("decode");
        assert!(!back_h.is_ethereum_layout());
        assert_eq!(back_h.number, 55);
        assert_eq!(back_h.withdrawals_hash, header.withdrawals_hash);
        assert_eq!(back_b.withdrawals, Some(vec![]));
    }

    #[test]
    fn pre_shanghai_body_has_no_fourth_list() {
        let header = Header::default();
        let body = Body::default();
        assert!(body.withdrawals.is_none());
        let raw = encode_block(&header, &body);
        let (_, back) = decode_block(&raw).expect("decode");
        assert!(back.withdrawals.is_none());
    }

    #[test]
    fn withdrawal_items_round_trip() {
        let mut header = xdc_header();
        header.withdrawals_hash = Some(empty_root());
        let item = Bytes::from_static(&[0xc0]);
        let body = Body {
            transactions: vec![],
            uncles: vec![],
            withdrawals: Some(vec![item.clone()]),
        };
        let (back_h, back_b) = decode_block(&encode_block(&header, &body)).expect("decode");
        assert!(!back_h.is_ethereum_layout());
        assert_eq!(back_b.withdrawals, Some(vec![item]));
    }
}
