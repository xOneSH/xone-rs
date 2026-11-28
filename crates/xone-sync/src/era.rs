//! Consensus-layer `.era` files (#2625): the execution blocks inside the beacon blocks of an era
//! ([e2store-format-specs `formats/era.md`](https://github.com/eth-clients/e2store-format-specs/blob/main/formats/era.md)).
//!
//! ```text
//! era := group+    group := Version | CompressedSignedBeaconBlock* | CompressedBeaconState | SlotIndex*
//! ```
//!
//! Each `CompressedSignedBeaconBlock` (type `0x0001`) is snappy-framed SSZ. From Bellatrix the
//! block body carries an `ExecutionPayload`; this reader rebuilds the execution header and body
//! from it and refuses a block whose rebuilt header does not hash to the payload's `block_hash`.
//! Pre-merge beacon blocks (Phase 0, Altair, and Bellatrix blocks with an empty payload) hold no
//! execution block and are skipped. The body version (Bellatrix, Capella, Deneb, Electra/Fulu)
//! is found from the SSZ layout itself (the first offset of the body is the size of its fixed
//! part), so no fork schedule is needed. The beacon state entries are not read.

use alloy_primitives::{Address, Bloom, Bytes, B256, U256};
use alloy_rlp::Encodable;
use xone_consensus::verify::Body;
use xone_primitives::Header;

use crate::e2store::{entries, unsnappy};

pub const VERSION: u16 = 0x3265;
pub const COMPRESSED_SIGNED_BEACON_BLOCK: u16 = 0x0001;
pub const COMPRESSED_BEACON_STATE: u16 = 0x0002;
pub const SLOT_INDEX: u16 = 0x3269;
pub const FILE_EXTENSION: &str = "era";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum EraError {
    #[error("era: {0}")]
    Layout(String),
    #[error("era: beacon block at offset {at}: {why}")]
    Block { at: usize, why: String },
    #[error("era: slot {slot}: the execution header hashes to {got}, the payload says {want}")]
    Hash { slot: u64, got: B256, want: B256 },
    #[error("era: block {0} is not the child of the block before it")]
    Parent(u64),
}

/// One execution block of an era file, with the beacon slot that carried it.
#[derive(Debug, Clone)]
pub struct EraBlock {
    pub slot: u64,
    pub header: Header,
    pub body: Body,
}

/// `name.era`: a consensus era file (era1 files end in `.era1`).
pub fn is_era_name(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(_, e)| e == FILE_EXTENSION)
}

/// The execution blocks of one `.era` file, in slot order, each checked against its block hash
/// and its parent.
pub fn read(raw: &[u8]) -> Result<Vec<EraBlock>, EraError> {
    let es = entries(raw).map_err(|e| EraError::Layout(format!("{e:?}")))?;
    if es.first().map(|e| e.kind) != Some(VERSION) {
        return Err(EraError::Layout("no version entry first".into()));
    }
    let mut out: Vec<EraBlock> = Vec::new();
    for e in es
        .iter()
        .filter(|e| e.kind == COMPRESSED_SIGNED_BEACON_BLOCK)
    {
        let ssz = unsnappy(e.data).map_err(|x| EraError::Block {
            at: e.at,
            why: format!("snappy: {x:?}"),
        })?;
        let Some(b) = execution_block(&ssz).map_err(|why| EraError::Block { at: e.at, why })?
        else {
            continue;
        };
        if let Some(prev) = out.last() {
            if b.header.parent_hash != prev.header.hash()
                || b.header.number != prev.header.number + 1
            {
                return Err(EraError::Parent(b.header.number));
            }
        }
        out.push(b);
    }
    Ok(out)
}

fn u32_at(b: &[u8], at: usize) -> Result<usize, String> {
    let s = b.get(at..at + 4).ok_or("truncated offset")?;
    usize::try_from(u32::from_le_bytes([s[0], s[1], s[2], s[3]])).map_err(|e| e.to_string())
}

fn u64_at(b: &[u8], at: usize) -> Result<u64, String> {
    let s = b.get(at..at + 8).ok_or("truncated u64")?;
    let mut a = [0u8; 8];
    a.copy_from_slice(s);
    Ok(u64::from_le_bytes(a))
}

fn b32(b: &[u8], at: usize) -> Result<B256, String> {
    b.get(at..at + 32)
        .map(B256::from_slice)
        .ok_or_else(|| "truncated root".into())
}

fn part(b: &[u8], from: usize, to: usize) -> Result<&[u8], String> {
    if from > to {
        return Err("offsets out of order".into());
    }
    b.get(from..to).ok_or_else(|| "offset past the end".into())
}

/// Body layouts by the size of their fixed part.
const BELLATRIX: usize = 384;
const CAPELLA: usize = 388;
const DENEB: usize = 392;
const ELECTRA: usize = 396;
/// Where the body's `execution_payload` offset is (after randao, eth1 data, graffiti, five list
/// offsets and the sync aggregate).
const PAYLOAD_OFFSET_AT: usize = 96 + 72 + 32 + 20 + 160;

/// The execution block of one SSZ `SignedBeaconBlock`, or `None` before the merge.
pub fn execution_block(ssz: &[u8]) -> Result<Option<EraBlock>, String> {
    // SignedBeaconBlock: message offset, signature (96)
    let msg = part(ssz, u32_at(ssz, 0)?, ssz.len())?;
    // BeaconBlock: slot, proposer_index, parent_root, state_root, body offset
    let slot = u64_at(msg, 0)?;
    let parent_root = b32(msg, 16)?;
    let body = part(msg, u32_at(msg, 80)?, msg.len())?;
    let fixed = u32_at(body, 96 + 72 + 32)?;
    let fork = match fixed {
        BELLATRIX | CAPELLA | DENEB | ELECTRA => fixed,
        // Phase 0 (220) and Altair (380) bodies have no payload
        220 | 380 => return Ok(None),
        other => {
            return Err(format!(
                "unknown beacon block body layout ({other} fixed bytes)"
            ))
        }
    };
    let start = u32_at(body, PAYLOAD_OFFSET_AT)?;
    let end = if fork == BELLATRIX {
        body.len()
    } else {
        u32_at(body, PAYLOAD_OFFSET_AT + 4)?
    };
    let p = part(body, start, end)?;
    let pfixed = match fork {
        BELLATRIX => 508,
        CAPELLA => 512,
        _ => 528,
    };
    if p.len() < pfixed {
        return Err("execution payload shorter than its fixed part".into());
    }
    let block_hash = b32(p, 472)?;
    if block_hash.is_zero() {
        return Ok(None); // a Bellatrix block before the transition
    }
    let extra_at = u32_at(p, 436)?;
    let txs_at = u32_at(p, 504)?;
    let wd_at = (fork != BELLATRIX).then(|| u32_at(p, 508)).transpose()?;
    let extra = part(p, extra_at, txs_at)?;
    let txs = part(p, txs_at, wd_at.unwrap_or(p.len()))?;
    let transactions = byte_lists(txs)?;
    let withdrawals = wd_at
        .map(|w| {
            let raw = part(p, w, p.len())?;
            if raw.len() % 44 != 0 {
                return Err("withdrawals are not 44-byte items".to_string());
            }
            raw.chunks(44)
                .map(|c| {
                    let mut out = Vec::new();
                    let (index, validator) = (u64_at(c, 0)?, u64_at(c, 8)?);
                    let address = Address::from_slice(&c[16..36]);
                    let amount = u64_at(c, 36)?;
                    let payload =
                        index.length() + validator.length() + address.length() + amount.length();
                    alloy_rlp::Header {
                        list: true,
                        payload_length: payload,
                    }
                    .encode(&mut out);
                    index.encode(&mut out);
                    validator.encode(&mut out);
                    address.encode(&mut out);
                    amount.encode(&mut out);
                    Ok(Bytes::from(out))
                })
                .collect::<Result<Vec<_>, String>>()
        })
        .transpose()?;
    let requests_hash = if fork == ELECTRA {
        let at = u32_at(body, PAYLOAD_OFFSET_AT + 12)?;
        Some(requests_hash(part(body, at, body.len())?)?)
    } else {
        None
    };
    let deneb = fork >= DENEB;
    let mut bloom = [0u8; 256];
    bloom.copy_from_slice(&p[116..372]);
    let header = Header {
        parent_hash: b32(p, 0)?,
        uncle_hash: xone_executor::simulate::EMPTY_UNCLE_HASH,
        coinbase: Address::from_slice(&p[32..52]),
        state_root: b32(p, 52)?,
        tx_root: alloy_trie::root::ordered_trie_root_encoded(&transactions),
        receipt_root: b32(p, 84)?,
        bloom: Bloom::from(bloom),
        difficulty: U256::ZERO,
        number: u64_at(p, 404)?,
        gas_limit: u64_at(p, 412)?,
        gas_used: u64_at(p, 420)?,
        timestamp: u64_at(p, 428)?,
        extra_data: Bytes::copy_from_slice(extra),
        mix_digest: b32(p, 372)?,
        base_fee: Some(U256::from_le_slice(&p[440..472])),
        withdrawals_hash: withdrawals
            .as_ref()
            .map(|w| alloy_trie::root::ordered_trie_root_encoded(w)),
        blob_gas_used: deneb.then(|| u64_at(p, 512)).transpose()?,
        excess_blob_gas: deneb.then(|| u64_at(p, 520)).transpose()?,
        parent_beacon_root: deneb.then_some(parent_root),
        requests_hash,
        ethereum_layout: true,
        ..Header::default()
    };
    let got = header.hash();
    if got != block_hash {
        return Err(EraError::Hash {
            slot,
            got,
            want: block_hash,
        }
        .to_string());
    }
    Ok(Some(EraBlock {
        slot,
        header,
        body: Body {
            transactions,
            uncles: vec![],
            withdrawals,
        },
    }))
}

/// An SSZ `List[ByteList]`: a table of offsets (the first one is four times the count), then the items.
fn byte_lists(b: &[u8]) -> Result<Vec<Bytes>, String> {
    if b.is_empty() {
        return Ok(vec![]);
    }
    let first = u32_at(b, 0)?;
    if first % 4 != 0 || first == 0 || first > b.len() {
        return Err("bad transaction offset table".into());
    }
    let n = first / 4;
    let mut offs = Vec::with_capacity(n + 1);
    for i in 0..n {
        offs.push(u32_at(b, 4 * i)?);
    }
    offs.push(b.len());
    offs.windows(2)
        .map(|w| part(b, w[0], w[1]).map(Bytes::copy_from_slice))
        .collect()
}

/// EIP-7685 `requests_hash` of the Electra `ExecutionRequests` container (deposits, withdrawals,
/// consolidations: three offsets, then the SSZ lists of fixed-size items, which are the request
/// data as the execution layer encodes it).
fn requests_hash(r: &[u8]) -> Result<B256, String> {
    let (a, b, c) = (u32_at(r, 0)?, u32_at(r, 4)?, u32_at(r, 8)?);
    let parts = [
        (0u8, part(r, a, b)?.to_vec()),
        (1, part(r, b, c)?.to_vec()),
        (2, part(r, c, r.len())?.to_vec()),
    ];
    Ok(xone_executor::requests::requests_hash(
        &xone_executor::requests::request_list(parts),
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A Deneb `SignedBeaconBlock` (SSZ) carrying `header` and `body` as its execution payload.
    /// Lists other than the payload are empty; the signature and roots are filler.
    pub(crate) fn signed_block(
        slot: u64,
        parent_root: B256,
        h: &Header,
        body: &Body,
        electra: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(h.parent_hash.as_slice());
        p.extend_from_slice(h.coinbase.as_slice());
        p.extend_from_slice(h.state_root.as_slice());
        p.extend_from_slice(h.receipt_root.as_slice());
        p.extend_from_slice(h.bloom.as_slice());
        p.extend_from_slice(h.mix_digest.as_slice());
        for v in [h.number, h.gas_limit, h.gas_used, h.timestamp] {
            p.extend_from_slice(&v.to_le_bytes());
        }
        let extra_at = 528u32;
        let txs_at = extra_at + u32::try_from(h.extra_data.len()).unwrap();
        let mut txs = Vec::new();
        let mut off = 4 * u32::try_from(body.transactions.len()).unwrap();
        for t in &body.transactions {
            txs.extend_from_slice(&off.to_le_bytes());
            off += u32::try_from(t.len()).unwrap();
        }
        for t in &body.transactions {
            txs.extend_from_slice(t);
        }
        let wd_at = txs_at + u32::try_from(txs.len()).unwrap();
        p.extend_from_slice(&extra_at.to_le_bytes());
        p.extend_from_slice(&h.base_fee.unwrap().to_le_bytes::<32>());
        p.extend_from_slice(h.hash().as_slice());
        p.extend_from_slice(&txs_at.to_le_bytes());
        p.extend_from_slice(&wd_at.to_le_bytes());
        p.extend_from_slice(&h.blob_gas_used.unwrap().to_le_bytes());
        p.extend_from_slice(&h.excess_blob_gas.unwrap().to_le_bytes());
        assert_eq!(p.len(), 528);
        p.extend_from_slice(&h.extra_data);
        p.extend_from_slice(&txs);
        for w in body.withdrawals.iter().flatten() {
            use alloy_rlp::Decodable;
            let mut s = &w[..];
            let _ = alloy_rlp::Header::decode(&mut s).unwrap();
            let (i, v) = (u64::decode(&mut s).unwrap(), u64::decode(&mut s).unwrap());
            let a = Address::decode(&mut s).unwrap();
            let amt = u64::decode(&mut s).unwrap();
            p.extend_from_slice(&i.to_le_bytes());
            p.extend_from_slice(&v.to_le_bytes());
            p.extend_from_slice(a.as_slice());
            p.extend_from_slice(&amt.to_le_bytes());
        }
        let fixed = if electra.is_some() { ELECTRA } else { DENEB };
        let mut body_ssz = vec![0u8; 96 + 72 + 32];
        let fx = u32::try_from(fixed).unwrap();
        for _ in 0..5 {
            body_ssz.extend_from_slice(&fx.to_le_bytes()); // empty lists
        }
        body_ssz.extend_from_slice(&[0u8; 160]);
        let pay_at = fx;
        let after = pay_at + u32::try_from(p.len()).unwrap();
        body_ssz.extend_from_slice(&pay_at.to_le_bytes());
        body_ssz.extend_from_slice(&after.to_le_bytes()); // bls changes (empty)
        body_ssz.extend_from_slice(&after.to_le_bytes()); // blob commitments (empty)
        if electra.is_some() {
            body_ssz.extend_from_slice(&after.to_le_bytes());
        }
        assert_eq!(body_ssz.len(), fixed);
        body_ssz.extend_from_slice(&p);
        if let Some(r) = electra {
            body_ssz.extend_from_slice(r);
        }
        let mut msg = Vec::new();
        msg.extend_from_slice(&slot.to_le_bytes());
        msg.extend_from_slice(&7u64.to_le_bytes());
        msg.extend_from_slice(parent_root.as_slice());
        msg.extend_from_slice(&[0u8; 32]);
        msg.extend_from_slice(&84u32.to_le_bytes());
        msg.extend_from_slice(&body_ssz);
        let mut out = 100u32.to_le_bytes().to_vec();
        out.extend_from_slice(&[0u8; 96]);
        out.extend_from_slice(&msg);
        out
    }

    pub(crate) fn era_file(blocks: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        crate::e2store::put(&mut out, VERSION, &[]).unwrap();
        for b in blocks {
            crate::e2store::put(
                &mut out,
                COMPRESSED_SIGNED_BEACON_BLOCK,
                &crate::e2store::snappy(b),
            )
            .unwrap();
        }
        crate::e2store::put(
            &mut out,
            COMPRESSED_BEACON_STATE,
            &crate::e2store::snappy(&[1, 2]),
        )
        .unwrap();
        out
    }

    pub(crate) fn deneb_header(
        number: u64,
        parent: B256,
        beacon_parent: B256,
        body: &Body,
    ) -> Header {
        Header {
            parent_hash: parent,
            uncle_hash: xone_executor::simulate::EMPTY_UNCLE_HASH,
            coinbase: Address::repeat_byte(0xfe),
            state_root: B256::repeat_byte(5),
            tx_root: alloy_trie::root::ordered_trie_root_encoded(&body.transactions),
            receipt_root: B256::repeat_byte(6),
            number,
            gas_limit: 30_000_000,
            gas_used: 21_000,
            timestamp: 1_700_000_000 + 12 * number,
            extra_data: Bytes::from_static(b"era"),
            mix_digest: B256::repeat_byte(7),
            base_fee: Some(U256::from(7u64)),
            withdrawals_hash: body
                .withdrawals
                .as_ref()
                .map(|w| alloy_trie::root::ordered_trie_root_encoded(w)),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_root: Some(beacon_parent),
            ethereum_layout: true,
            ..Header::default()
        }
    }

    fn withdrawal(i: u64) -> Bytes {
        let mut out = Vec::new();
        let a = Address::repeat_byte(0x11);
        let n = i.length() * 2 + a.length() + 32u64.length();
        alloy_rlp::Header {
            list: true,
            payload_length: n,
        }
        .encode(&mut out);
        i.encode(&mut out);
        i.encode(&mut out);
        a.encode(&mut out);
        32u64.encode(&mut out);
        Bytes::from(out)
    }

    /// #2625: two Deneb blocks and a pre-merge Altair-shaped one are read back: the pre-merge one
    /// is skipped, the headers hash to their payload hashes and keep the beacon parent root; a
    /// payload with a wrong block hash and a broken parent link are refused.
    #[test]
    fn era_blocks_rebuild_their_execution_headers() {
        let body = Body {
            transactions: vec![
                Bytes::from_static(&[0x02, 0xc0]),
                Bytes::from_static(&[0xc1, 0x80]),
            ],
            uncles: vec![],
            withdrawals: Some(vec![withdrawal(1), withdrawal(2)]),
        };
        let h1 = deneb_header(100, B256::repeat_byte(1), B256::repeat_byte(9), &body);
        let empty = Body {
            transactions: vec![],
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        let h2 = deneb_header(101, h1.hash(), B256::repeat_byte(8), &empty);
        let mut altair = signed_block(1, B256::ZERO, &h1, &body, None);
        // an Altair body: its first offset (the fixed size) is 380
        let body_at = 100 + 84;
        altair[body_at + 200..body_at + 204].copy_from_slice(&380u32.to_le_bytes());
        let file = era_file(&[
            altair,
            signed_block(64, B256::repeat_byte(9), &h1, &body, None),
            signed_block(65, B256::repeat_byte(8), &h2, &empty, None),
        ]);
        let got = read(&file).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].header, h1);
        assert_eq!(got[0].body.transactions, body.transactions);
        assert_eq!(got[0].body.withdrawals, body.withdrawals);
        assert_eq!(got[1].header.hash(), h2.hash());
        assert_eq!(got[1].slot, 65);
        assert_eq!(got[0].header.parent_beacon_root, Some(B256::repeat_byte(9)));

        let mut bad = signed_block(64, B256::repeat_byte(9), &h1, &body, None);
        bad[100 + 84 + DENEB + 30] ^= 1; // a byte of the payload parent hash
        assert!(matches!(
            read(&era_file(&[bad])),
            Err(EraError::Block { .. })
        ));
        let h3 = deneb_header(102, B256::repeat_byte(3), B256::ZERO, &empty);
        let broken = era_file(&[
            signed_block(64, B256::repeat_byte(9), &h1, &body, None),
            signed_block(66, B256::ZERO, &h3, &empty, None),
        ]);
        assert!(matches!(read(&broken), Err(EraError::Parent(102))));
        assert!(is_era_name("mainnet-01000-ab12cd34.era") && !is_era_name("x.era1"));
    }

    /// #2625: an Electra block's requests hash comes from its `ExecutionRequests` lists.
    #[test]
    fn electra_requests_hash_is_rebuilt() {
        let empty = Body {
            transactions: vec![],
            uncles: vec![],
            withdrawals: Some(vec![]),
        };
        let consolidation = [0x42u8; 116];
        let mut reqs = Vec::new();
        reqs.extend_from_slice(&12u32.to_le_bytes());
        reqs.extend_from_slice(&12u32.to_le_bytes());
        reqs.extend_from_slice(&12u32.to_le_bytes());
        reqs.extend_from_slice(&consolidation);
        let mut h = deneb_header(200, B256::repeat_byte(1), B256::repeat_byte(2), &empty);
        h.requests_hash = Some(xone_executor::requests::requests_hash(
            &xone_executor::requests::request_list([(2u8, consolidation.to_vec())]),
        ));
        let got = read(&era_file(&[signed_block(
            9,
            B256::repeat_byte(2),
            &h,
            &empty,
            Some(&reqs),
        )]))
        .unwrap();
        assert_eq!(got[0].header.hash(), h.hash());
    }
}
