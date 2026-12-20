//! Body checks of geth-XDC `core/block_validator.go` `ValidateBody` and the
//! receipt part of `ValidateState`. Every commitment is recomputed from the
//! body and the receipts; none is taken from the input.

use alloy_primitives::{keccak256, logs_bloom, Address, Bloom, Bytes, B256};
use alloy_rlp::{Decodable, Encodable, Header as RlpHeader, RlpDecodable, RlpEncodable};
use alloy_trie::root::ordered_trie_root_encoded;
use xone_chainspec::ChainSpec;
use xone_evm::special::{FrameReceipt, FrameTxReceipt};
use xone_primitives::Header;

use super::error::BodyError;

/// geth `params.MaxBlockSize` (`params/protocol_params.go:227`).
pub const MAX_BLOCK_SIZE: usize = 8_388_608;
/// geth `maxBlockSizeBufferZone` (`miner/worker.go:111`): room a built block keeps below the cap.
pub const BLOCK_SIZE_BUFFER: usize = 1_000_000;
/// geth `params.BlobTxBlobGasPerBlob`.
const BLOB_GAS_PER_BLOB: u64 = 1 << 17;
/// geth `common.BlockSignersBinary` (`common/xdc_contracts.go:19`).
const BLOCK_SIGNERS: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x89,
]);

/// The block body as it travels: consensus-encoded transactions (legacy: the RLP list; typed:
/// type byte and payload), the uncle headers and, after Shanghai, the encoded withdrawals.
#[derive(Debug, Clone, Default)]
pub struct Body {
    pub transactions: Vec<Bytes>,
    pub uncles: Vec<Header>,
    pub withdrawals: Option<Vec<Bytes>>,
}

impl Body {
    /// The body of a block with no transactions, uncles or withdrawals: geth's empty body, which
    /// carries an empty withdrawals list when the header has a withdrawals root (a Shanghai
    /// genesis). An XDC header has no withdrawals root, so its empty body is unchanged.
    pub fn empty_for(header: &Header) -> Body {
        Body {
            withdrawals: header.withdrawals_hash.map(|_| Vec::new()),
            ..Body::default()
        }
    }
}

#[derive(RlpEncodable, RlpDecodable)]
struct ReceiptFields {
    post_state_or_status: Bytes,
    cumulative_gas_used: u64,
    bloom: Bloom,
    logs: Vec<alloy_primitives::Log>,
}

/// A receipt in geth's consensus encoding (`core/types/receipt.go:91`, `:123`): the same list for
/// every type, with the type byte in front of it for a typed receipt. XDC adds no field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Receipt {
    pub tx_type: u8,
    pub post_state_or_status: Bytes,
    pub cumulative_gas_used: u64,
    pub logs: Vec<alloy_primitives::Log>,
    /// EIP-8141 (type 6): payer and frame receipts. `logs` then holds every frame's logs in
    /// frame order and `post_state_or_status` a derived status (see [`Receipt::decode`]).
    pub frame: Option<Box<FrameTxReceipt>>,
}

/// `[cumulativeGasUsed, payer, frameReceipts]`, the type-6 receipt payload.
#[derive(RlpEncodable, RlpDecodable)]
struct FrameFields {
    cumulative_gas_used: u64,
    payer: Address,
    frames: Vec<FrameReceipt>,
}

impl Receipt {
    /// Decode `Receipt.MarshalBinary` output. Anything the encoder would not write is rejected.
    pub fn decode(raw: &[u8]) -> Result<Self, BodyError> {
        let bad = |e: alloy_rlp::Error| BodyError::ReceiptDecode(e.to_string());
        let (tx_type, mut rlp) = match raw.first() {
            Some(0xc0..) => (0, raw),
            Some(t @ 1..=4) => (*t, &raw[1..]),
            // devnet: a type 0x50 receipt has the typed-receipt payload
            #[cfg(feature = "pq-devnet")]
            Some(&xone_primitives::pq_tx::PQ_TX_TYPE) => {
                (xone_primitives::pq_tx::PQ_TX_TYPE, &raw[1..])
            }
            Some(6) => return Self::decode_frame(&raw[1..]),
            _ => return Err(BodyError::ReceiptDecode("unsupported receipt type".into())),
        };
        let f = ReceiptFields::decode(&mut rlp).map_err(bad)?;
        if !rlp.is_empty() {
            return Err(BodyError::ReceiptDecode("trailing bytes".into()));
        }
        Ok(Self {
            tx_type,
            post_state_or_status: f.post_state_or_status,
            cumulative_gas_used: f.cumulative_gas_used,
            logs: f.logs,
            frame: None,
        })
    }

    /// Type 6. The payload has no transaction status. The derived one is 1 unless a frame
    /// failed (status 0); skipped frames (2) count as not failed.
    fn decode_frame(mut rlp: &[u8]) -> Result<Self, BodyError> {
        let f =
            FrameFields::decode(&mut rlp).map_err(|e| BodyError::ReceiptDecode(e.to_string()))?;
        if !rlp.is_empty() {
            return Err(BodyError::ReceiptDecode("trailing bytes".into()));
        }
        if f.frames.iter().any(|r| r.status > 2) {
            return Err(BodyError::ReceiptDecode("bad frame status".into()));
        }
        let ok = f.frames.iter().all(|r| r.status != 0);
        Ok(Self {
            tx_type: 6,
            post_state_or_status: if ok {
                Bytes::from_static(&[1])
            } else {
                Bytes::new()
            },
            cumulative_gas_used: f.cumulative_gas_used,
            logs: f.frames.iter().flat_map(|r| r.logs.clone()).collect(),
            frame: Some(Box::new(FrameTxReceipt {
                payer: f.payer,
                frames: f.frames,
            })),
        })
    }

    fn frame_fields(&self, f: &FrameTxReceipt) -> FrameFields {
        FrameFields {
            cumulative_gas_used: self.cumulative_gas_used,
            payer: f.payer,
            frames: f.frames.clone(),
        }
    }

    pub fn bloom(&self) -> Bloom {
        logs_bloom(self.logs.iter())
    }

    /// `Receipt.MarshalBinary`, with the bloom derived from the logs.
    pub fn encode_consensus(&self) -> Vec<u8> {
        if let Some(f) = &self.frame {
            let mut out = vec![6];
            self.frame_fields(f).encode(&mut out);
            return out;
        }
        let mut out = if self.tx_type == 0 {
            vec![]
        } else {
            vec![self.tx_type]
        };
        ReceiptFields {
            post_state_or_status: self.post_state_or_status.clone(),
            cumulative_gas_used: self.cumulative_gas_used,
            bloom: self.bloom(),
            logs: self.logs.clone(),
        }
        .encode(&mut out);
        out
    }

    /// eth/69+ network form (`eth/protocols/eth/receipt.go`): the list
    /// `[txType, status or post-state, cumulativeGasUsed, logs]`, with no bloom.
    /// Hive GetLargeReceipts hashes this list, not the consensus encoding.
    pub fn encode_network(&self) -> Vec<u8> {
        let mut inner = Vec::new();
        self.tx_type.encode(&mut inner);
        if let Some(f) = &self.frame {
            // EIP-8141 networking: `[txType, cumulativeGas, payer, frameReceipts]`.
            self.cumulative_gas_used.encode(&mut inner);
            f.payer.encode(&mut inner);
            f.frames.encode(&mut inner);
        } else {
            self.post_state_or_status.encode(&mut inner);
            self.cumulative_gas_used.encode(&mut inner);
            self.logs.encode(&mut inner);
        }
        let mut out = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: inner.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&inner);
        out
    }
}

/// What the body check needs of one transaction.
struct TxFacts {
    ty: u8,
    to: Option<Address>,
    blobs: u64,
    has_blob_hashes: bool,
}

fn rlp_items(mut payload: &[u8]) -> Result<Vec<&[u8]>, alloy_rlp::Error> {
    let mut out = vec![];
    while !payload.is_empty() {
        let mut probe = payload;
        let h = RlpHeader::decode(&mut probe)?;
        let end = payload.len() - probe.len() + h.payload_length;
        out.push(payload.get(..end).ok_or(alloy_rlp::Error::InputTooShort)?);
        payload = &payload[end..];
    }
    Ok(out)
}

/// The recipient of a consensus-encoded transaction, `None` for a contract creation.
pub fn tx_recipient(raw: &[u8]) -> Result<Option<Address>, String> {
    tx_facts(raw).map(|f| f.to)
}

/// The PQ transaction type, a body transaction only from a pq-devnet `pqTxBlock`
/// ([`BodyVerifier::verify_body_with`]).
const PQ_TX: u8 = xone_primitives::pq_tx::PQ_TX_TYPE;

/// Field positions per transaction type: (index of `to`, index of the blob hash list).
fn tx_facts(raw: &[u8]) -> Result<TxFacts, String> {
    let (ty, mut rlp) = match raw.first() {
        Some(0xc0..) => (0u8, raw),
        Some(&t @ (1..=4 | 6 | PQ_TX)) => (t, &raw[1..]),
        _ => return Err("unsupported transaction type".into()),
    };
    let e = |e: alloy_rlp::Error| e.to_string();
    let list = RlpHeader::decode(&mut rlp).map_err(e)?;
    if !list.list || list.payload_length != rlp.len() {
        return Err("not a single RLP list".into());
    }
    let items = rlp_items(rlp).map_err(e)?;
    let (to_at, blobs_at) = match ty {
        0 => (Some(3), None),
        1 => (Some(4), None),
        // Devnet type 0x50: `to` where type 2 has it, no blobs
        2 | 4 | PQ_TX => (Some(5), None),
        // EIP-8141 frame transaction (hegota-devnet-0): no single recipient; seven fields, the blob
        // hashes last. A network wrapper (blobs, commitments, proofs) has more and is no body item.
        6 if items.len() == 7 => (None, Some(6)),
        6 => return Err("a frame transaction has seven fields".into()),
        _ => (Some(5), Some(10)),
    };
    let to = match to_at {
        Some(i) => {
            let mut to_item = *items.get(i).ok_or("too few fields")?;
            let to = Bytes::decode(&mut to_item).map_err(e)?;
            match to.len() {
                0 => None,
                20 => Some(Address::from_slice(&to)),
                _ => return Err("bad recipient".into()),
            }
        }
        None => None,
    };
    let (blobs, has_blob_hashes) = match blobs_at {
        Some(i) => {
            let mut hashes = *items.get(i).ok_or("too few fields")?;
            let h = RlpHeader::decode(&mut hashes).map_err(e)?;
            (h.list).then_some(()).ok_or("blob hashes are not a list")?;
            let count = u64::try_from(hashes.len() / 33).map_err(|_| "too many blob hashes")?;
            (count, !hashes.is_empty())
        }
        None => (0, false),
    };
    Ok(TxFacts {
        ty,
        to,
        blobs,
        has_blob_hashes,
    })
}

fn list_len(payload: usize) -> usize {
    payload + alloy_rlp::length_of_length(payload)
}

/// Bytes a consensus-encoded transaction adds to the block's transaction list (legacy: the RLP
/// list itself; typed: the type byte and payload as an RLP string).
fn tx_rlp_len(t: &Bytes) -> usize {
    if t.first().is_some_and(|b| *b >= 0xc0) {
        t.len()
    } else {
        list_len_str(t.len())
    }
}

/// Byte budget of a block under construction (EIP-7934; geth `miner/worker.go:88-111,171-179`):
/// the header and withdrawals are counted first, then each transaction, and the total stays below
/// [`MAX_BLOCK_SIZE`] minus [`BLOCK_SIZE_BUFFER`].
#[derive(Clone)]
pub struct SizeBudget(usize);

impl SizeBudget {
    /// `None` when the header and withdrawals alone leave no room.
    pub fn new(header: &Header, withdrawals: Option<&[Bytes]>) -> Option<Self> {
        let body = Body {
            withdrawals: withdrawals.map(<[Bytes]>::to_vec),
            ..Body::default()
        };
        (MAX_BLOCK_SIZE - BLOCK_SIZE_BUFFER)
            .checked_sub(BodyVerifier::block_size(header, &body))
            .map(Self)
    }

    /// Takes the room of a consensus-encoded transaction; `false` (nothing taken) if it does not fit.
    pub fn take(&mut self, tx: &Bytes) -> bool {
        let n = tx_rlp_len(tx);
        // ponytail: the tx-list length prefix (at most 5 bytes) is not counted; the buffer covers it
        self.0.checked_sub(n).map(|l| self.0 = l).is_some()
    }
}

pub struct BodyVerifier<'a> {
    spec: &'a ChainSpec,
}

impl<'a> BodyVerifier<'a> {
    pub fn new(spec: &'a ChainSpec) -> Self {
        Self { spec }
    }

    /// RLP length of the block (geth `Block.Size`): header, transaction list, uncle list and,
    /// when present, the withdrawal list.
    fn block_size(header: &Header, body: &Body) -> usize {
        let txs: usize = body.transactions.iter().map(tx_rlp_len).sum();
        let uncles: usize = body.uncles.iter().map(Encodable::length).sum();
        let mut payload = header.length() + list_len(txs) + list_len(uncles);
        // an empty list after Shanghai is still encoded (`0xc0`), as geth's optional field is set
        if let Some(w) = body.withdrawals.as_ref() {
            payload += list_len(w.iter().map(|b| b.len()).sum());
        }
        list_len(payload)
    }

    /// geth `ValidateBody` followed by the receipt checks of `ValidateState`: [`Self::verify_body`]
    /// then [`Self::verify_receipts`].
    pub fn verify(
        &self,
        header: &Header,
        body: &Body,
        receipts: &[Bytes],
    ) -> Result<(), BodyError> {
        self.verify_body(header, body)?;
        self.verify_receipts(header, body.transactions.len(), receipts)
    }

    /// geth `ValidateBody` (`core/block_validator.go:52-190`): what the body must satisfy before the
    /// block is executed. Needs no receipts, so an importer runs it first and never executes a body
    /// that does not match its header.
    pub fn verify_body(&self, header: &Header, body: &Body) -> Result<(), BodyError> {
        self.verify_body_with(header, body, false)
    }

    /// [`Self::verify_body`]; `tx_root_derived` skips only the transaction-root comparison, for a
    /// header whose `tx_root` the caller computed from this same `body` (Engine API `newPayload`).
    /// A header that came from elsewhere must pass `false`.
    pub fn verify_body_with(
        &self,
        header: &Header,
        body: &Body,
        tx_root_derived: bool,
    ) -> Result<(), BodyError> {
        let (n, t, spec) = (header.number, header.timestamp, self.spec);
        let size = Self::block_size(header, body);
        // EIP-7934: Osaka is a timestamp fork on Ethereum networks
        if spec.is_osaka_at(n, header.timestamp) && size > MAX_BLOCK_SIZE {
            return Err(BodyError::BlockOversized(size));
        }
        let facts = body
            .transactions
            .iter()
            .map(|t| tx_facts(t))
            .collect::<Result<Vec<_>, _>>()
            .map_err(BodyError::TxDecode)?;
        // EIP-8141: a frame transaction is only valid from Bogota.
        if !spec.is_bogota_at(n, header.timestamp) && facts.iter().any(|f| f.ty == 6) {
            return Err(BodyError::TxDecode("unsupported transaction type".into()));
        }
        // A type 0x50 only from a pq-devnet `pqTxBlock`; before it, and in any other
        // build, it is an unknown type as it always was.
        if !(cfg!(feature = "pq-devnet") && xone_evm::spec::pq_tx_at(spec, n))
            && facts.iter().any(|f| f.ty == PQ_TX)
        {
            return Err(BodyError::TxDecode("unsupported transaction type".into()));
        }
        // XDC blocks exclude type 3 and require an empty blob-hash list on type 6.
        if !spec.ethereum_rules
            && facts
                .iter()
                .any(|f| f.ty == 3 || (f.ty == 6 && f.has_blob_hashes))
        {
            return Err(BodyError::BlobTxUnsupported);
        }
        // CertiK XDC-04 / XDC-09 (`block_validator.go:292`).
        if spec.signing_tx_bound.is_active(n) {
            if size > MAX_BLOCK_SIZE {
                return Err(BodyError::BlockOversized(size));
            }
            let max = 2 * spec.xdpos.max_masternodes_v2;
            let count = facts
                .iter()
                .filter(|f| f.to == Some(BLOCK_SIGNERS) && spec.effective.tip_signing.is_active(n))
                .count();
            if u64::try_from(count).map_or(true, |c| c > max) {
                return Err(BodyError::TooManySigningTxs { count, max });
            }
        }
        if header.is_ethereum_layout() && !spec.merge.is_active(n) {
            // Pre-merge Ethereum (Hive) carries uncles; the uncle hash is rlp(uncles).
            let computed = keccak256(alloy_rlp::encode(&body.uncles));
            if header.uncle_hash != computed {
                return Err(BodyError::UncleHashMismatch {
                    header: header.uncle_hash,
                    computed,
                });
            }
        } else {
            if !body.uncles.is_empty() {
                return Err(BodyError::UnclesNotAllowed);
            }
            let computed = keccak256([alloy_rlp::EMPTY_LIST_CODE]);
            if header.uncle_hash != computed {
                return Err(BodyError::UncleHashMismatch {
                    header: header.uncle_hash,
                    computed,
                });
            }
        }
        if !tx_root_derived {
            let computed = ordered_trie_root_encoded(&body.transactions);
            if header.tx_root != computed {
                return Err(BodyError::TxRootMismatch {
                    header: header.tx_root,
                    computed,
                });
            }
        }
        match (&header.withdrawals_hash, &body.withdrawals) {
            (Some(_), None) => return Err(BodyError::WithdrawalsMissing),
            (Some(h), Some(w)) => {
                // each item decodes as geth's `types.Withdrawal` before the root is taken
                for item in w {
                    decode_withdrawal(item).map_err(BodyError::WithdrawalDecode)?;
                }
                let computed = ordered_trie_root_encoded(w);
                if *h != computed {
                    return Err(BodyError::WithdrawalsRootMismatch {
                        header: *h,
                        computed,
                    });
                }
            }
            (None, Some(_)) => return Err(BodyError::WithdrawalsUnexpected),
            (None, None) => {}
        }
        let blobs: u64 = facts.iter().map(|f| f.blobs).sum();
        match header.blob_gas_used {
            Some(g) if g / BLOB_GAS_PER_BLOB != blobs => {
                return Err(BodyError::BlobGasMismatch { header: g, blobs })
            }
            None if blobs > 0 => return Err(BodyError::BlobsUnexpected),
            _ => {}
        }
        // Ethereum rules only: per-fork max blob gas per block (Cancun 6, Prague+ 9).
        if spec.ethereum_rules {
            // EIP-7840 blobSchedule in force at the header time (BPO forks raise the max).
            let scheduled = spec
                .eip7910
                .as_ref()
                .and_then(|i| xone_chainspec::eip7910::active_blob_schedule(i, header.timestamp))
                .map(|s| s.max);
            let max_blobs = if let Some(m) = scheduled {
                m
            } else if spec.is_prague_at(n, t)
                || spec.is_osaka_at(n, t)
                || spec.is_amsterdam_at(n, t)
            {
                9
            } else if spec.is_cancun_at(n, t) {
                6
            } else {
                0
            };
            if max_blobs > 0 {
                let cap = max_blobs * BLOB_GAS_PER_BLOB;
                if let Some(g) = header.blob_gas_used {
                    if g > cap {
                        return Err(BodyError::BlobGasLimit { used: g, max: cap });
                    }
                }
                if blobs > max_blobs {
                    return Err(BodyError::BlobGasLimit {
                        used: blobs * BLOB_GAS_PER_BLOB,
                        max: cap,
                    });
                }
            }
        }
        // an XDC header has no access list hash at any fork (geth-XDC v3.0.0-testnet-2)
        match (
            spec.ethereum_rules && spec.is_amsterdam_at(n, header.timestamp),
            header.block_access_list_hash,
        ) {
            (true, None) => return Err(BodyError::AccessListHashMissing),
            (false, Some(_)) => return Err(BodyError::AccessListHashUnexpected),
            _ => {}
        }

        Ok(())
    }

    /// The receipt checks of geth `ValidateState` (`core/block_validator.go:217`, `:227`): count,
    /// bloom and receipt root, from receipts that execution produced. `txs` is the number of
    /// transactions of the body.
    pub fn verify_receipts(
        &self,
        header: &Header,
        txs: usize,
        receipts: &[Bytes],
    ) -> Result<(), BodyError> {
        // Receipts: derived fields only; the bloom comes from the logs.
        if receipts.len() != txs {
            return Err(BodyError::ReceiptCount {
                receipts: receipts.len(),
                txs,
            });
        }
        let decoded = receipts
            .iter()
            .map(|r| Receipt::decode(r))
            .collect::<Result<Vec<_>, _>>()?;
        let bloom = decoded.iter().fold(Bloom::ZERO, |acc, r| acc | r.bloom());
        if bloom != header.bloom {
            return Err(BodyError::BloomMismatch {
                header: header.bloom.to_string(),
                computed: bloom.to_string(),
            });
        }
        let encoded: Vec<Vec<u8>> = decoded.iter().map(Receipt::encode_consensus).collect();
        let computed: B256 = ordered_trie_root_encoded(&encoded);
        if header.receipt_root != computed {
            return Err(BodyError::ReceiptRootMismatch {
                header: header.receipt_root,
                computed,
            });
        }
        Ok(())
    }
}

impl BodyVerifier<'_> {
    /// [`Self::verify_receipts`] with the bloom and receipts root the executor derived from the
    /// receipts it produced (geth `ValidateState` computes them once, `core/block_validator.go:217-232`):
    /// the same checks, in the same order, without decoding and re-encoding every receipt.
    pub fn verify_receipt_roots(
        &self,
        header: &Header,
        txs: usize,
        receipts: usize,
        bloom: Bloom,
        root: B256,
    ) -> Result<(), BodyError> {
        if receipts != txs {
            return Err(BodyError::ReceiptCount { receipts, txs });
        }
        if bloom != header.bloom {
            return Err(BodyError::BloomMismatch {
                header: header.bloom.to_string(),
                computed: bloom.to_string(),
            });
        }
        if header.receipt_root != root {
            return Err(BodyError::ReceiptRootMismatch {
                header: header.receipt_root,
                computed: root,
            });
        }
        Ok(())
    }
}

/// Length of a byte string of `n` bytes (more than one byte, so it has a header).
fn list_len_str(n: usize) -> usize {
    n + alloy_rlp::length_of_length(n)
}

/// EIP-4895 `rlp([index, validator_index, address, amount])`: three uint64 and a 20-byte
/// address, canonical and with nothing after them (geth `types.Withdrawal` decoding).
fn decode_withdrawal(item: &[u8]) -> Result<(), String> {
    let mut s = item;
    let h = RlpHeader::decode(&mut s).map_err(|e| e.to_string())?;
    if !h.list || h.payload_length != s.len() {
        return Err("not a list of its own length".into());
    }
    u64::decode(&mut s).map_err(|e| format!("index: {e}"))?;
    u64::decode(&mut s).map_err(|e| format!("validator index: {e}"))?;
    Address::decode(&mut s).map_err(|e| format!("address: {e}"))?;
    u64::decode(&mut s).map_err(|e| format!("amount: {e}"))?;
    if !s.is_empty() {
        return Err("trailing fields".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ethereum/tests bc4895-withdrawals/withdrawalsAmountBounds: a 9-byte amount is not a uint64.
    #[test]
    fn a_withdrawal_with_a_field_over_uint64_does_not_decode() {
        // [0, 0, 0x11.., amount]: a list of 24 bytes plus the amount's own length
        let enc = |len_byte: u8, list_byte: u8, amount: &[u8]| {
            let mut out = vec![list_byte, 0x80, 0x80, 0x94];
            out.extend_from_slice(&[0x11; 20]);
            out.push(len_byte);
            out.extend_from_slice(amount);
            out
        };
        assert_eq!(
            decode_withdrawal(&enc(0x88, 0xc0 + 24 + 8, &[0xff; 8])),
            Ok(())
        );
        assert!(decode_withdrawal(&enc(0x89, 0xc0 + 24 + 9, &[0x01; 9])).is_err());
        let mut trailing = enc(0x81, 0xc0 + 24 + 3, &[0x80]);
        trailing.push(0x80);
        assert!(decode_withdrawal(&trailing).is_err());
    }

    /// Hoodi genesis is Shanghai: its empty body carries an empty withdrawals list, so the block
    /// is 583 bytes (geth and public Hoodi RPCs answer `size` 0x247). XDC unchanged: an XDC
    /// genesis has no withdrawals root and its empty body has no list.
    /// a built block stops taking transactions below the EIP-7934 cap minus the buffer.
    #[test]
    fn size_budget_stops_below_cap() {
        let h = Header::default();
        assert!(SizeBudget::new(&h, Some(&[Bytes::from(vec![0u8; MAX_BLOCK_SIZE])])).is_none());
        let mut b = SizeBudget::new(&h, None).unwrap();
        let tx = Bytes::from(vec![0u8; 120_000]);
        let mut body = Body::default();
        while b.take(&tx) {
            body.transactions.push(tx.clone());
        }
        let size = BodyVerifier::block_size(&h, &body);
        assert!(size <= MAX_BLOCK_SIZE - BLOCK_SIZE_BUFFER && size > MAX_BLOCK_SIZE - 1_200_000);
    }

    #[test]
    fn a_shanghai_genesis_body_carries_empty_withdrawals() {
        let net = xone_chainspec::EthereumNetwork::Hoodi;
        let spec = net.spec().unwrap();
        let g = net.genesis().unwrap().to_header(&spec).unwrap();
        let body = Body::empty_for(&g);
        assert_eq!(body.withdrawals, Some(vec![]));
        // geth `Block.Size`: [header, txs, uncles, withdrawals], each list empty (0xc0)
        let lists = 1 + 1 + body.withdrawals.as_ref().map_or(0, |_| 1);
        assert_eq!(list_len(g.length() + lists), 0x247);
        let xdc = xone_chainspec::mainnet();
        let h = xone_chainspec::Genesis::from_json(xone_chainspec::Network::Mainnet.genesis_json())
            .unwrap()
            .to_header(&xdc)
            .unwrap();
        assert_eq!(Body::empty_for(&h).withdrawals, None);
    }

    /// Sepolia schedules Amsterdam by timestamp: the BAL hash is allowed from `amsterdamTime`.
    #[test]
    fn the_access_list_hash_follows_the_amsterdam_timestamp() {
        let net = xone_chainspec::EthereumNetwork::Sepolia;
        let spec = net.spec().unwrap();
        let at = spec.time_fork("amsterdam").unwrap();
        let mut h = net.genesis().unwrap().to_header(&spec).unwrap();
        (h.number, h.timestamp) = (5, at);
        h.block_access_list_hash = Some(B256::repeat_byte(7));
        let v = BodyVerifier::new(&spec);
        let r = v.verify_body(&h, &Body::empty_for(&h));
        assert!(
            !matches!(r, Err(BodyError::AccessListHashUnexpected)),
            "{r:?}"
        );
        h.timestamp = at - 1;
        let r = v.verify_body(&h, &Body::empty_for(&h));
        assert!(
            matches!(r, Err(BodyError::AccessListHashUnexpected)),
            "{r:?}"
        );
    }

    /// An empty encoded transaction (wire `0x80`) is a typed rejection, not a panic in sizing.
    #[test]
    fn empty_transaction_is_rejected_not_panicking() {
        let spec = xone_chainspec::mainnet();
        let body = Body {
            transactions: vec![Bytes::new()],
            uncles: vec![],
            withdrawals: None,
        };
        let r = BodyVerifier::new(&spec).verify_body(&Header::default(), &body);
        assert!(matches!(r, Err(BodyError::TxDecode(_))), "{r:?}");
    }

    /// the compare-only path gives the verdict of the deriving path, a wrong root or bloom
    /// included.
    #[test]
    fn receipt_roots_from_the_executor_give_the_derived_verdict() {
        let spec = xone_chainspec::mainnet();
        let v = BodyVerifier::new(&spec);
        let empty = alloy_trie::EMPTY_ROOT_HASH;
        let good = Header {
            receipt_root: empty,
            ..Header::default()
        };
        let kind = |r: Result<(), BodyError>| r.map_err(|e| std::mem::discriminant(&e));
        let both = |h: &Header, txs: usize| {
            (
                kind(v.verify_receipt_roots(h, txs, 0, Bloom::ZERO, empty)),
                kind(v.verify_receipts(h, txs, &[])),
            )
        };
        let (a, b) = both(&good, 0);
        assert_eq!(a, b);
        assert!(v
            .verify_receipt_roots(&good, 0, 0, Bloom::ZERO, empty)
            .is_ok());
        let wrong_root = Header {
            receipt_root: B256::repeat_byte(1),
            ..good.clone()
        };
        let (a, b) = both(&wrong_root, 0);
        assert_eq!(a, b);
        assert!(matches!(
            v.verify_receipt_roots(&wrong_root, 0, 0, Bloom::ZERO, empty),
            Err(BodyError::ReceiptRootMismatch { .. })
        ));
        let wrong_bloom = Header {
            bloom: Bloom::repeat_byte(1),
            ..good.clone()
        };
        let (a, b) = both(&wrong_bloom, 0);
        assert_eq!(a, b);
        assert!(matches!(
            v.verify_receipt_roots(&wrong_bloom, 0, 0, Bloom::ZERO, empty),
            Err(BodyError::BloomMismatch { .. })
        ));
        let (a, b) = both(&good, 1);
        assert_eq!(a, b);
        assert!(matches!(
            v.verify_receipt_roots(&good, 1, 0, Bloom::ZERO, empty),
            Err(BodyError::ReceiptCount { .. })
        ));
    }

    /// EIP-7934: on Ethereum Osaka is a timestamp fork, so the RLP cap starts at
    /// `osakaTime`; a block at `MAX_BLOCK_SIZE` is accepted and one byte over is rejected, an
    /// empty withdrawals list counts (`0xc0`). Before Osaka time the cap does not apply.
    #[test]
    fn the_rlp_size_cap_follows_osaka_time() {
        let spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        let osaka = spec.time_fork("osaka").unwrap();
        let v = BodyVerifier::new(&spec);
        let body_of = |len: usize| Body {
            transactions: vec![Bytes::from(vec![0xffu8; len])],
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        let header = |time: u64| Header {
            number: 1,
            timestamp: time,
            ..Header::default()
        };
        let h = header(osaka);
        let mut len = MAX_BLOCK_SIZE - 4096;
        while BodyVerifier::block_size(&h, &body_of(len)) < MAX_BLOCK_SIZE {
            len += 1;
        }
        assert_eq!(BodyVerifier::block_size(&h, &body_of(len)), MAX_BLOCK_SIZE);
        let oversized = |r: &Result<(), BodyError>| matches!(r, Err(BodyError::BlockOversized(_)));
        assert!(!oversized(&v.verify_body(&h, &body_of(len))));
        assert!(oversized(&v.verify_body(&h, &body_of(len + 1))));
        assert!(!oversized(
            &v.verify_body(&header(osaka - 1), &body_of(len + 1))
        ));
        // the empty withdrawals list is one byte of the block
        let none = Body {
            withdrawals: None,
            ..body_of(len)
        };
        assert_eq!(BodyVerifier::block_size(&h, &none) + 1, MAX_BLOCK_SIZE);
        // XDC unchanged: no time forks, the cap stays with the signing-tx bound
        let xdc = xone_chainspec::mainnet();
        assert_eq!(xdc.time_fork("osaka"), None);
        let r = BodyVerifier::new(&xdc).verify_body(&header(osaka), &none);
        assert!(!oversized(&r), "{r:?}");
    }

    fn encode_list(items: &[&[u8]]) -> Vec<u8> {
        let payload_len: usize = items.iter().map(|i| i.len()).sum();
        let mut out = Vec::with_capacity(payload_len + 8);
        RlpHeader {
            list: true,
            payload_length: payload_len,
        }
        .encode(&mut out);
        for item in items {
            out.extend_from_slice(item);
        }
        out
    }

    fn rlp_bytes(b: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        Bytes::copy_from_slice(b).encode(&mut out);
        out
    }

    fn make_legacy_tx(to: Option<Address>) -> Bytes {
        let empty = rlp_bytes(&[]);
        let to_enc = match to {
            Some(a) => rlp_bytes(a.as_slice()),
            None => rlp_bytes(&[]),
        };
        let fields: [&[u8]; 9] = [
            &empty, &empty, &empty, &to_enc, &empty, &empty, &empty, &empty, &empty,
        ];
        Bytes::from(encode_list(&fields))
    }

    fn make_typed_tx(ty: u8, to: Option<Address>, blobs: usize, pad_len: usize) -> Bytes {
        let empty = rlp_bytes(&[]);
        let to_enc = match to {
            Some(a) => rlp_bytes(a.as_slice()),
            None => rlp_bytes(&[]),
        };
        let data = rlp_bytes(&vec![0xaa; pad_len]);
        let hashes: Vec<Vec<u8>> = (0..blobs)
            .map(|i| rlp_bytes(&[u8::try_from(i).unwrap_or(0); 32]))
            .collect();
        let hash_refs: Vec<&[u8]> = hashes.iter().map(Vec::as_slice).collect();
        let hashes_list = encode_list(&hash_refs);
        let payload = match ty {
            1 => encode_list(&[
                &empty,
                &empty,
                &empty,
                &empty,
                &to_enc,
                &empty,
                &data,
                &encode_list(&[]),
                &empty,
                &empty,
                &empty,
            ]),
            2 | 4 => encode_list(&[
                &empty,
                &empty,
                &empty,
                &empty,
                &empty,
                &to_enc,
                &empty,
                &data,
                &encode_list(&[]),
                &empty,
                &empty,
                &empty,
            ]),
            3 => encode_list(&[
                &empty,
                &empty,
                &empty,
                &empty,
                &empty,
                &to_enc,
                &empty,
                &data,
                &encode_list(&[]),
                &empty,
                &hashes_list,
                &empty,
                &empty,
                &empty,
            ]),
            _ => unreachable!(),
        };
        let mut out = Vec::with_capacity(1 + payload.len());
        out.push(ty);
        out.extend_from_slice(&payload);
        Bytes::from(out)
    }

    /// A type 0x50 receipt round-trips in a `pq-devnet` build (the typed-receipt payload,
    /// trailing bytes refused) and is an unsupported receipt type without the feature.
    #[test]
    fn a_pq_tx_receipt_round_trips_only_in_a_pq_devnet_build() {
        let t = xone_primitives::pq_tx::PQ_TX_TYPE;
        let r = Receipt {
            tx_type: t,
            post_state_or_status: Bytes::from(vec![1]),
            cumulative_gas_used: 91_000,
            logs: vec![alloy_primitives::Log::new(
                Address::repeat_byte(0x50),
                vec![B256::repeat_byte(1)],
                Bytes::from(vec![2, 3]),
            )
            .expect("one topic")],
            frame: None,
        };
        let raw = r.encode_consensus();
        assert_eq!(raw.first(), Some(&t));
        let back = Receipt::decode(&raw);
        if cfg!(feature = "pq-devnet") {
            let back = back.unwrap();
            assert_eq!(back.encode_consensus(), raw);
            assert_eq!((back.tx_type, back.cumulative_gas_used), (t, 91_000));
            let mut long = raw.clone();
            long.push(0);
            assert!(Receipt::decode(&long).is_err());
        } else {
            assert!(back.is_err());
        }
    }

    #[test]
    fn receipt_encode_network_and_tx_recipient_cover_types_and_blobs() {
        let r = Receipt {
            tx_type: 2,
            post_state_or_status: Bytes::from(vec![1]),
            cumulative_gas_used: 21_000,
            logs: vec![],
            frame: None,
        };
        let net = r.encode_network();
        assert!(!net.is_empty());
        assert_ne!(net, vec![0]);
        assert!(net.len() > 4);

        let target = Address::repeat_byte(0x42);
        assert_eq!(
            tx_recipient(&make_legacy_tx(Some(target))),
            Ok(Some(target))
        );
        assert_eq!(tx_recipient(&make_legacy_tx(None)), Ok(None));
        assert_eq!(
            tx_recipient(&make_typed_tx(1, Some(target), 0, 0)),
            Ok(Some(target))
        );
        assert_eq!(tx_recipient(&make_typed_tx(2, None, 0, 0)), Ok(None));
        assert_eq!(
            tx_recipient(&make_typed_tx(3, Some(target), 2, 0)),
            Ok(Some(target))
        );

        let f = tx_facts(&make_typed_tx(3, Some(target), 3, 0));
        assert!(matches!(f, Ok(TxFacts { to: Some(a), blobs: 3, .. }) if a == target));
    }

    /// A type 0x50 body transaction has its recipient where type 2 has it, and is an
    /// unsupported type in a block before `pqTxBlock`, on a network without the row, and in a
    /// build without `pq-devnet`.
    #[test]
    fn a_pq_tx_in_a_body_only_from_pq_tx_block() {
        let target = Address::repeat_byte(0x42);
        let mut raw = make_typed_tx(2, Some(target), 0, 0).to_vec();
        raw[0] = PQ_TX;
        assert_eq!(tx_recipient(&raw), Ok(Some(target)));
        let body = Body {
            transactions: vec![raw.into()],
            uncles: vec![],
            withdrawals: None,
        };
        let at = |number| Header {
            number,
            uncle_hash: keccak256([alloy_rlp::EMPTY_LIST_CODE]),
            tx_root: ordered_trie_root_encoded(&body.transactions),
            ..Header::default()
        };
        let unsupported = || Err(BodyError::TxDecode("unsupported transaction type".into()));
        let mut spec = xone_chainspec::devnet();
        assert_eq!(
            BodyVerifier::new(&spec).verify_body(&at(5), &body),
            unsupported()
        );
        spec.pq_tx_block = xone_chainspec::ForkBlock::At(5);
        let v = BodyVerifier::new(&spec);
        assert_eq!(v.verify_body(&at(4), &body), unsupported());
        for n in [5, 6] {
            let want = if cfg!(feature = "pq-devnet") {
                Ok(())
            } else {
                unsupported()
            };
            assert_eq!(v.verify_body(&at(n), &body), want, "block {n}");
        }
    }

    /// GETH-AUDIT-2067: a type 3 tx in a block is refused on XDC rules, accepted on Ethereum rules.
    #[test]
    fn blob_tx_in_block_is_refused_on_xdc_only() {
        let tx = make_typed_tx(3, Some(BLOCK_SIGNERS), 1, 0);
        let body = Body {
            transactions: vec![tx],
            uncles: vec![],
            withdrawals: None,
        };
        let h = Header {
            number: 100,
            uncle_hash: keccak256([alloy_rlp::EMPTY_LIST_CODE]),
            tx_root: ordered_trie_root_encoded(&body.transactions),
            blob_gas_used: Some(BLOB_GAS_PER_BLOB),
            ..Header::default()
        };
        let xdc = xone_chainspec::mainnet();
        assert_eq!(
            BodyVerifier::new(&xdc).verify_body(&h, &body),
            Err(BodyError::BlobTxUnsupported)
        );
        let mut eth = xdc.clone();
        eth.ethereum_rules = true;
        assert_eq!(BodyVerifier::new(&eth).verify_body(&h, &body), Ok(()));
    }

    /// A type-6 body item of `tx_facts`: `fields` RLP items, the last one the blob hash list.
    fn make_frame_tx(fields: usize, blobs: usize) -> Bytes {
        let empty = rlp_bytes(&[]);
        let hashes: Vec<Vec<u8>> = (0..blobs)
            .map(|i| rlp_bytes(&[u8::try_from(i).unwrap_or(0); 32]))
            .collect();
        let hash_refs: Vec<&[u8]> = hashes.iter().map(Vec::as_slice).collect();
        let hashes_list = encode_list(&hash_refs);
        let mut items: Vec<&[u8]> = vec![empty.as_slice(); fields - 1];
        items.push(&hashes_list);
        let mut out = vec![6u8];
        out.extend_from_slice(&encode_list(&items));
        Bytes::from(out)
    }

    /// hegota-devnet-0: a type-6 body item has exactly seven fields, no recipient, and its blob
    /// hashes last. Fewer fields, or more (a network wrapper with blobs, commitments and proofs),
    /// are no body item.
    #[test]
    fn a_frame_transaction_body_item_has_exactly_seven_fields() {
        let f = tx_facts(&make_frame_tx(7, 2)).unwrap();
        assert_eq!((f.ty, f.to, f.blobs), (6, None, 2));
        let msg = Some("a frame transaction has seven fields".to_owned());
        for fields in [6, 8, 11] {
            assert_eq!(
                tx_facts(&make_frame_tx(fields, 0)).err(),
                msg,
                "{fields} fields"
            );
        }
        // the same refusal reaches the block check as a typed rejection
        let body = Body {
            transactions: vec![make_frame_tx(8, 0)],
            uncles: vec![],
            withdrawals: None,
        };
        let spec = xone_chainspec::mainnet();
        let r = BodyVerifier::new(&spec).verify_body(&Header::default(), &body);
        assert!(
            matches!(&r, Err(BodyError::TxDecode(m)) if m.contains("seven fields")),
            "{r:?}"
        );
    }

    #[test]
    fn xdc_frame_body_requires_an_empty_blob_list() {
        use xone_chainspec::Network;

        let mut genesis: serde_json::Value =
            serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
        genesis["config"]["bogotaTime"] = 0u64.into();
        let xdc = xone_chainspec::ChainSpec::from_genesis_json(&genesis.to_string()).unwrap();
        let mut eth = xdc.clone();
        eth.ethereum_rules = true;

        for blobs in [0, 1] {
            let body = Body {
                transactions: vec![make_frame_tx(7, blobs)],
                ..Body::default()
            };
            let header = Header {
                number: 30_000,
                uncle_hash: keccak256([alloy_rlp::EMPTY_LIST_CODE]),
                tx_root: ordered_trie_root_encoded(&body.transactions),
                blob_gas_used: (blobs > 0).then_some(BLOB_GAS_PER_BLOB),
                ..Header::default()
            };
            let expected = if blobs == 0 {
                Ok(())
            } else {
                Err(BodyError::BlobTxUnsupported)
            };
            assert_eq!(
                BodyVerifier::new(&xdc).verify_body(&header, &body),
                expected
            );

            let eth_header = Header {
                block_access_list_hash: eth
                    .is_amsterdam_at(header.number, header.timestamp)
                    .then_some(B256::ZERO),
                ..header
            };
            assert_eq!(
                BodyVerifier::new(&eth).verify_body(&eth_header, &body),
                Ok(())
            );
        }
    }

    /// EIP-8141: a type-6 receipt from the executor decodes, re-encodes to the same bytes, and
    /// takes the networking form `[6, cumulativeGas, payer, frameReceipts]`.
    #[test]
    fn frame_receipt_round_trip() {
        use xone_evm::special::{FrameGasUsed, Receipt as ExecReceipt};
        let log = alloy_primitives::Log::new(
            Address::repeat_byte(0xcc),
            vec![B256::repeat_byte(2)],
            Bytes::from_static(b"x"),
        )
        .expect("one topic is a valid log");
        let fr = |status, logs| FrameReceipt {
            status,
            gas_used: FrameGasUsed {
                execution: 7,
                state: 3,
            },
            logs,
        };
        let f = FrameTxReceipt {
            payer: Address::repeat_byte(0xaa),
            frames: vec![fr(1, vec![]), fr(1, vec![log.clone()]), fr(2, vec![])],
        };
        let raw = ExecReceipt::frame(50_000, 40_000, f.clone()).encode();
        let r = Receipt::decode(&raw).unwrap();
        assert_eq!(r.tx_type, 6);
        assert_eq!(r.post_state_or_status, Bytes::from_static(&[1]));
        assert_eq!(r.logs, vec![log]);
        assert_eq!(r.encode_consensus(), raw);
        let mut want = Vec::new();
        let inner = 6u8.length() + 50_000u64.length() + f.payer.length() + f.frames.length();
        RlpHeader {
            list: true,
            payload_length: inner,
        }
        .encode(&mut want);
        6u8.encode(&mut want);
        50_000u64.encode(&mut want);
        f.payer.encode(&mut want);
        f.frames.encode(&mut want);
        assert_eq!(r.encode_network(), want);
        let mut failed = f;
        failed.frames[0].status = 0;
        let raw = ExecReceipt::frame(50_000, 40_000, failed).encode();
        assert!(Receipt::decode(&raw)
            .unwrap()
            .post_state_or_status
            .is_empty());
        let mut bad = raw.clone();
        bad.push(0);
        assert!(Receipt::decode(&bad).is_err());
    }

    /// Transaction-root timing: the transaction root that `verify_body_with(.., true)` no longer recomputes, for a
    /// 60M-gas block of plain transfers (2,857 transactions).
    /// `cargo test -p xone-consensus --release --lib tx_root_timing -- --ignored --nocapture`
    #[test]
    #[ignore]
    #[allow(clippy::print_stdout)]
    fn tx_root_timing() {
        let txs: Vec<Bytes> = (0..2_857)
            .map(|_| make_legacy_tx(Some(Address::repeat_byte(7))))
            .collect();
        for _ in 0..5 {
            let t = std::time::Instant::now();
            let n = 20u32;
            for _ in 0..n {
                std::hint::black_box(ordered_trie_root_encoded(std::hint::black_box(&txs)));
            }
            println!("tx root of 2,857 txs: {:?} per block", t.elapsed() / n);
        }
    }

    #[test]
    fn tx_root_check_is_skipped_only_when_the_caller_derived_it() {
        let Ok(spec) = xone_chainspec::EthereumNetwork::Sepolia.spec() else {
            panic!("sepolia spec");
        };
        let v = BodyVerifier::new(&spec);
        let body = Body {
            transactions: vec![make_legacy_tx(None)],
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        let mut h = Header {
            number: 100,
            layout: xone_primitives::HeaderLayout::Ethereum,
            uncle_hash: keccak256([alloy_rlp::EMPTY_LIST_CODE]),
            tx_root: ordered_trie_root_encoded(&body.transactions),
            withdrawals_hash: Some(ordered_trie_root_encoded::<Bytes>(&[])),
            ..Header::default()
        };
        assert_eq!(v.verify_body(&h, &body), Ok(()));
        assert_eq!(v.verify_body_with(&h, &body, true), Ok(()));
        // a P2P body whose root is wrong still fails; only the derived flag skips the compare
        h.tx_root = B256::repeat_byte(1);
        assert!(matches!(
            v.verify_body(&h, &body),
            Err(BodyError::TxRootMismatch { .. })
        ));
        assert_eq!(v.verify_body_with(&h, &body, true), Ok(()));
    }

    /// Per-function walk: geth-XDC `checkSigningTxBound` caps signing transactions at
    /// `2 * cfg.XDPoS.MaxMasternodesV2` (`core/block_validator.go:299` at the pin, `:323` on main),
    /// and the mainnet and Apothem `XDPoSConfig` leave that field unset (`params/config.go:90`,
    /// `:1058`), so geth's cap is 0 there: once `SigningTxBoundBlock` is given a real block (today
    /// the 99,999,999,999 placeholder, never active here), geth refuses every block that carries a
    /// signing transaction, its own miner's included (`miner/worker.go:124` falls back to 256).
    /// xOne fills the network constant (108 and 15, `xone-chainspec` `apply_network_constants`) and
    /// allows 216 and 30. This pins xOne's side of the split until the rule is settled.
    #[test]
    fn the_signing_bound_reads_the_network_constant_not_an_unset_config_field() {
        let bound = 100_000_000;
        for (mut spec, cap) in [
            (xone_chainspec::mainnet(), 216),
            (xone_chainspec::apothem(), 30),
        ] {
            spec.signing_tx_bound = xone_chainspec::ForkBlock::At(bound);
            assert!(spec.effective.tip_signing.is_active(bound));
            let block = |n: usize| {
                let body = Body {
                    transactions: vec![make_typed_tx(2, Some(BLOCK_SIGNERS), 0, 0); n],
                    uncles: vec![],
                    withdrawals: None,
                };
                let h = Header {
                    number: bound,
                    uncle_hash: keccak256([alloy_rlp::EMPTY_LIST_CODE]),
                    tx_root: ordered_trie_root_encoded(&body.transactions),
                    ..Header::default()
                };
                (h, body)
            };
            let v = BodyVerifier::new(&spec);
            // geth refuses this block: one signing transaction is above its cap of 0
            let (h, b) = block(1);
            assert_eq!(v.verify_body(&h, &b), Ok(()), "chain {}", spec.chain_id);
            let (h, b) = block(cap + 1);
            assert!(matches!(
                v.verify_body(&h, &b),
                Err(BodyError::TooManySigningTxs { max, .. }) if Some(max) == u64::try_from(cap).ok()
            ));
        }
    }

    #[test]
    fn blob_gas_and_fork_limits_and_signing_bound_are_exact() {
        let Ok(mut spec) = xone_chainspec::EthereumNetwork::Sepolia.spec() else {
            panic!("sepolia spec");
        };
        if let Some(i) = spec.eip7910.as_mut() {
            i.blob_schedule.clear();
        }
        let v = BodyVerifier::new(&spec);
        let addr = Address::repeat_byte(0x11);
        let one_blob = make_typed_tx(3, Some(addr), 1, 0);

        // Cancun timestamp: max 6 blobs
        let cancun = spec.time_fork("cancun").unwrap_or(0);
        let prague = spec.time_fork("prague").unwrap_or(0);
        let make_eth_header = |ts: u64, blob_gas: Option<u64>, txs: &[Bytes]| {
            let body = Body {
                transactions: txs.to_vec(),
                uncles: vec![],
                withdrawals: Some(vec![]),
            };
            let h = Header {
                number: 100,
                timestamp: ts,
                layout: xone_primitives::HeaderLayout::Ethereum,
                uncle_hash: keccak256([alloy_rlp::EMPTY_LIST_CODE]),
                tx_root: ordered_trie_root_encoded(&body.transactions),
                withdrawals_hash: Some(ordered_trie_root_encoded::<Bytes>(&[])),
                blob_gas_used: blob_gas,
                ..Header::default()
            };
            (h, body)
        };

        // 0 blobs but blob_gas_used = BLOB_GAS_PER_BLOB -> BlobGasMismatch (kills / -> % and *)
        let (h, b) = make_eth_header(cancun, Some(BLOB_GAS_PER_BLOB), &[]);
        assert!(matches!(
            v.verify_body(&h, &b),
            Err(BodyError::BlobGasMismatch { .. })
        ));

        // >0 blobs with blob_gas_used = None -> BlobsUnexpected
        let (h, b) = make_eth_header(cancun, None, std::slice::from_ref(&one_blob));
        assert!(matches!(
            v.verify_body(&h, &b),
            Err(BodyError::BlobsUnexpected)
        ));

        // Cancun: 6 blobs passes, 7 blobs fails
        let six_txs = vec![one_blob.clone(); 6];
        let (h, b) = make_eth_header(cancun, Some(6 * BLOB_GAS_PER_BLOB), &six_txs);
        assert_eq!(v.verify_body(&h, &b), Ok(()));
        let seven_txs = vec![one_blob.clone(); 7];
        let (h, b) = make_eth_header(cancun, Some(7 * BLOB_GAS_PER_BLOB), &seven_txs);
        assert!(matches!(
            v.verify_body(&h, &b),
            Err(BodyError::BlobGasLimit { .. })
        ));

        // Prague / Osaka / Amsterdam: 9 blobs passes, 10 blobs fails
        let nine_txs = vec![one_blob.clone(); 9];
        let ten_txs = vec![one_blob; 10];
        for ts in [
            prague,
            spec.time_fork("osaka").unwrap_or(prague),
            spec.time_fork("amsterdam").unwrap_or(prague),
        ] {
            let (mut h, b) = make_eth_header(ts, Some(9 * BLOB_GAS_PER_BLOB), &nine_txs);
            if spec.is_amsterdam_at(h.number, ts) {
                h.block_access_list_hash = Some(B256::ZERO);
            }
            assert_eq!(v.verify_body(&h, &b), Ok(()));
            let (mut h2, b2) = make_eth_header(ts, Some(10 * BLOB_GAS_PER_BLOB), &ten_txs);
            if spec.is_amsterdam_at(h2.number, ts) {
                h2.block_access_list_hash = Some(B256::ZERO);
            }
            assert!(matches!(
                v.verify_body(&h2, &b2),
                Err(BodyError::BlobGasLimit { .. })
            ));
        }

        // XDC signing_tx_bound: exact MAX_BLOCK_SIZE and 2 * max_masternodes_v2 with typed txs
        let mut xdc = xone_chainspec::mainnet();
        xdc.signing_tx_bound = xone_chainspec::ForkBlock::At(0);
        xdc.effective.tip_signing = xone_chainspec::ForkBlock::At(0);
        let xv = BodyVerifier::new(&xdc);
        let n = 100u64;
        let max_sig = usize::try_from(2 * xdc.xdpos.max_masternodes_v2).unwrap_or(216);
        let sig_tx = make_typed_tx(2, Some(BLOCK_SIGNERS), 0, 0);
        let make_xdc = |txs: Vec<Bytes>| {
            let body = Body {
                transactions: txs,
                uncles: vec![],
                withdrawals: None,
            };
            let h = Header {
                number: n,
                uncle_hash: keccak256([alloy_rlp::EMPTY_LIST_CODE]),
                tx_root: ordered_trie_root_encoded(&body.transactions),
                ..Header::default()
            };
            (h, body)
        };
        let (h_ok, b_ok) = make_xdc(vec![sig_tx.clone(); max_sig]);
        assert_eq!(xv.verify_body(&h_ok, &b_ok), Ok(()));
        let (h_over, b_over) = make_xdc(vec![sig_tx; max_sig + 1]);
        assert!(matches!(
            xv.verify_body(&h_over, &b_over),
            Err(BodyError::TooManySigningTxs { .. })
        ));
        let mut no_tip = xdc.clone();
        no_tip.effective.tip_signing = xone_chainspec::ForkBlock::Never;
        assert_eq!(
            BodyVerifier::new(&no_tip).verify_body(&h_over, &b_over),
            Ok(())
        );

        // Exact MAX_BLOCK_SIZE with a typed transaction (exercises list_len_str)
        let h_base = Header {
            number: n,
            uncle_hash: keccak256([alloy_rlp::EMPTY_LIST_CODE]),
            ..Header::default()
        };
        let mut lo = MAX_BLOCK_SIZE - 1024;
        let mut hi = MAX_BLOCK_SIZE;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let sz = BodyVerifier::block_size(
                &h_base,
                &Body {
                    transactions: vec![make_typed_tx(2, Some(addr), 0, mid)],
                    uncles: vec![],
                    withdrawals: None,
                },
            );
            if sz < MAX_BLOCK_SIZE {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let pad = lo;
        let tx_at = make_typed_tx(2, Some(addr), 0, pad);
        let (h_at, b_at) = make_xdc(vec![tx_at]);
        assert_eq!(BodyVerifier::block_size(&h_at, &b_at), MAX_BLOCK_SIZE);
        assert_eq!(xv.verify_body(&h_at, &b_at), Ok(()));
        let tx_big = make_typed_tx(2, Some(addr), 0, pad + 1);
        let (h_big, b_big) = make_xdc(vec![tx_big]);
        assert!(matches!(
            xv.verify_body(&h_big, &b_big),
            Err(BodyError::BlockOversized(_))
        ));
    }
}
