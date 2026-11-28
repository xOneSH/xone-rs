//! Byte formats of the rows the store keeps in MDBX and in the segments. Segment payloads are
//! RLP (header, body, receipts list), as the ADR says; the rest are fixed layouts. Every decoder
//! returns `None` on a short or malformed input and never panics: the bytes come off a disk.

use alloy_primitives::{logs_bloom, Address, Bloom, Bytes, Log, B256, U256};
use alloy_rlp::{Decodable, Encodable, RlpDecodable, RlpEncodable};
use xone_consensus::{v2::commit::Link, verify::Body};
use xone_primitives::{Header, HeaderLayout};
use xone_state::{Account, StateDiff};

use crate::store::{Block, Record};

#[derive(RlpEncodable, RlpDecodable)]
#[rlp(trailing)]
struct BodyFrame {
    txs: Vec<Bytes>,
    uncles: Vec<Header>,
    withdrawals: Option<Vec<Bytes>>,
}

/// The block RLP of the journal: header, transactions, uncles.
#[derive(RlpEncodable)]
struct BlockFrame<'a> {
    header: &'a Header,
    txs: &'a Vec<Bytes>,
    uncles: &'a Vec<Header>,
}

pub fn header_rlp(h: &Header) -> Vec<u8> {
    alloy_rlp::encode(h)
}

pub fn body_rlp(b: &Body) -> Vec<u8> {
    alloy_rlp::encode(BodyFrame {
        txs: b.transactions.clone(),
        uncles: b.uncles.clone(),
        withdrawals: b.withdrawals.clone(),
    })
}

/// Storage envelope for compact receipts (#332): magic so an old binary refuses the
/// payload instead of decoding it as a consensus RLP list. The frame is still an
/// XSEG payload; this version is independent of XSEG v2 compression (#194).
const RECEIPT_MAGIC: &[u8; 4] = b"XRCT";
const RECEIPT_VERSION: u8 = 1;

#[derive(RlpEncodable, RlpDecodable)]
struct CompactReceipt {
    tx_type: u8,
    /// 0: `outcome` is a 0/1 status; 1: `outcome` is a 32-byte post-state root.
    kind: u8,
    outcome: Bytes,
    cumulative_gas_used: u64,
    logs: Vec<Log>,
}

/// Encode receipts for storage: compact form without per-receipt blooms. Falls back
/// to the consensus RLP list when a receipt cannot be parsed.
pub fn receipts_rlp(r: &[Bytes]) -> Vec<u8> {
    match compact_receipts(r) {
        Some(v) => v,
        None => {
            let mut v = Vec::new();
            alloy_rlp::encode_list::<Bytes, Bytes>(r, &mut v);
            v
        }
    }
}

fn compact_receipts(r: &[Bytes]) -> Option<Vec<u8>> {
    let items: Vec<CompactReceipt> = r
        .iter()
        .map(|b| parse_consensus_receipt(b))
        .collect::<Option<_>>()?;
    let mut v = RECEIPT_MAGIC.to_vec();
    v.push(RECEIPT_VERSION);
    alloy_rlp::encode_list::<CompactReceipt, CompactReceipt>(&items, &mut v);
    Some(v)
}

fn parse_consensus_receipt(mut b: &[u8]) -> Option<CompactReceipt> {
    if b.is_empty() {
        return None;
    }
    let tx_type = if b[0] < 0x80 {
        let t = b[0];
        b = &b[1..];
        t
    } else {
        0
    };
    let header = alloy_rlp::Header::decode(&mut b).ok()?;
    if !header.list {
        return None;
    }
    let (kind, outcome) = if b.first() == Some(&0xa0) {
        let root = Bytes::decode(&mut b).ok()?;
        if root.len() != 32 {
            return None;
        }
        (1u8, root)
    } else {
        let status = u64::decode(&mut b).ok()?;
        (0u8, Bytes::from(vec![u8::try_from(status).ok()?]))
    };
    let cumulative_gas_used = u64::decode(&mut b).ok()?;
    let _bloom = Bloom::decode(&mut b).ok()?;
    let logs = Vec::<Log>::decode(&mut b).ok()?;
    Some(CompactReceipt {
        tx_type,
        kind,
        outcome,
        cumulative_gas_used,
        logs,
    })
}

fn encode_consensus_receipt(c: &CompactReceipt) -> Option<Vec<u8>> {
    let bloom = logs_bloom(c.logs.iter());
    let mut payload_length = c.cumulative_gas_used.length() + bloom.length() + c.logs.length();
    payload_length += if c.kind == 1 {
        c.outcome.length()
    } else {
        u64::from(c.outcome.first().copied().unwrap_or(0)).length()
    };
    let mut out = Vec::new();
    if c.tx_type != 0 {
        out.push(c.tx_type);
    }
    alloy_rlp::Header {
        list: true,
        payload_length,
    }
    .encode(&mut out);
    if c.kind == 1 {
        c.outcome.encode(&mut out);
    } else {
        u64::from(c.outcome.first().copied().unwrap_or(0)).encode(&mut out);
    }
    c.cumulative_gas_used.encode(&mut out);
    bloom.encode(&mut out);
    c.logs.encode(&mut out);
    Some(out)
}

fn expand_compact(mut b: &[u8]) -> Option<Vec<Bytes>> {
    let items = Vec::<CompactReceipt>::decode(&mut b).ok()?;
    items
        .iter()
        .map(|c| encode_consensus_receipt(c).map(Bytes::from))
        .collect()
}

pub fn block_rlp(b: &Block) -> Vec<u8> {
    alloy_rlp::encode(BlockFrame {
        header: &b.header,
        txs: &b.body.transactions,
        uncles: &b.body.uncles,
    })
}

pub fn dec_header(b: &[u8]) -> Option<Header> {
    // Mainnet and Ethereum headers always take the first path. A subnet
    // header fails that path (lists vs packed strings) and is then decoded
    // with the official layout. Default `Header::decode` is unchanged.
    Header::decode(&mut &b[..])
        .ok()
        .or_else(|| Header::decode_as(&mut &b[..], HeaderLayout::XdcSubnet).ok())
}

pub fn dec_body(b: &[u8]) -> Option<Body> {
    let f = BodyFrame::decode(&mut &b[..]).ok()?;
    Some(Body {
        transactions: f.txs,
        uncles: f.uncles,
        withdrawals: f.withdrawals,
    })
}

pub fn dec_receipts(b: &[u8]) -> Option<Vec<Bytes>> {
    if let Some(rest) = b.strip_prefix(RECEIPT_MAGIC) {
        let (ver, rest) = rest.split_first()?;
        if *ver != RECEIPT_VERSION {
            // unknown compact version: refuse, do not treat as a consensus list
            return None;
        }
        return expand_compact(rest);
    }
    Vec::<Bytes>::decode(&mut &b[..]).ok()
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&u32::try_from(b.len()).unwrap_or(u32::MAX).to_le_bytes());
    out.extend_from_slice(b);
}

/// A cursor over length-prefixed fields.
pub struct Cur<'a>(pub &'a [u8]);

impl<'a> Cur<'a> {
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = (self.0.get(..n)?, self.0.get(n..)?);
        self.0 = b;
        Some(a)
    }
    pub fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    pub fn u32(&mut self) -> Option<usize> {
        let b: [u8; 4] = self.take(4)?.try_into().ok()?;
        usize::try_from(u32::from_le_bytes(b)).ok()
    }
    pub fn field(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()?;
        self.take(n)
    }
    pub fn addr(&mut self) -> Option<Address> {
        Some(Address::from_slice(self.take(20)?))
    }
    pub fn b256(&mut self) -> Option<B256> {
        Some(B256::from_slice(self.take(32)?))
    }
}

/// Compact slot / storage-changeset value: leading zeros stripped, zero is a single `0` byte.
/// A legacy 32-byte big-endian row still decodes.
pub fn enc_slot_value(v: U256) -> Vec<u8> {
    let be = v.to_be_bytes::<32>();
    let i = be.iter().position(|&b| b != 0).unwrap_or(32);
    if i == 32 {
        vec![0]
    } else {
        be[i..].to_vec()
    }
}

pub fn dec_slot_value(b: &[u8]) -> Option<U256> {
    (b.len() <= 32).then(|| U256::from_be_slice(b))
}

const DIFF_MAGIC: &[u8] = b"XD2\x01";

fn put_u256(out: &mut Vec<u8>, v: U256) {
    let b = enc_slot_value(v);
    out.push(u8::try_from(b.len()).unwrap_or(u8::MAX));
    out.extend_from_slice(&b);
}

fn take_u256(c: &mut Cur<'_>) -> Option<U256> {
    let n = usize::from(c.u8()?);
    if n > 32 {
        return None;
    }
    dec_slot_value(c.take(n)?)
}

fn enc_accounts_and_slots(d: &StateDiff, compact_slots: bool) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend_from_slice(
        &u32::try_from(d.accounts.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for (a, acc) in &d.accounts {
        v.extend_from_slice(a.as_slice());
        match acc {
            None => v.push(0),
            Some(x) => {
                v.push(1);
                put(&mut v, &x.rlp());
            }
        }
    }
    v.extend_from_slice(
        &u32::try_from(d.storage.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for ((a, s), x) in &d.storage {
        v.extend_from_slice(a.as_slice());
        v.extend_from_slice(s.as_slice());
        if compact_slots {
            put_u256(&mut v, *x);
        } else {
            v.extend_from_slice(&x.to_be_bytes::<32>());
        }
    }
    v
}

/// Version-2 compact encoding: magic, then accounts, compact slot values, and a wiped
/// section that is always present (count may be zero).
pub fn enc_diff(d: &StateDiff) -> Vec<u8> {
    let mut v = DIFF_MAGIC.to_vec();
    v.extend_from_slice(&enc_accounts_and_slots(d, true));
    v.extend_from_slice(
        &u32::try_from(d.wiped.len())
            .unwrap_or(u32::MAX)
            .to_le_bytes(),
    );
    for a in &d.wiped {
        v.extend_from_slice(a.as_slice());
    }
    v
}

/// The pre-compact encoding, kept so existing BlockDiffs rows still decode.
pub fn enc_diff_v1(d: &StateDiff) -> Vec<u8> {
    let mut v = enc_accounts_and_slots(d, false);
    if !d.wiped.is_empty() {
        v.extend_from_slice(
            &u32::try_from(d.wiped.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for a in &d.wiped {
            v.extend_from_slice(a.as_slice());
        }
    }
    v
}

fn finish_wiped(c: &mut Cur<'_>, d: &mut StateDiff, required: bool) -> Option<()> {
    if c.0.is_empty() {
        return if required { None } else { Some(()) };
    }
    for _ in 0..c.u32()? {
        let a = c.addr()?;
        // a wiped account is a surviving one: a `None` entry wipes by itself
        matches!(d.accounts.get(&a), Some(Some(_))).then_some(())?;
        d.wiped.insert(a);
    }
    Some(())
}

pub fn dec_diff(b: &[u8]) -> Option<StateDiff> {
    if let Some(rest) = b.strip_prefix(DIFF_MAGIC) {
        dec_diff_body(rest, true, true)
    } else {
        dec_diff_body(b, false, false)
    }
}

/// Version tag of [`T::TxStateHist`] values (#547).
const TX_STATE_MAGIC: &[u8] = b"TXH1";

/// Encodes one incremental `StateDiff` per transaction of a block.
pub fn enc_tx_state(diffs: &[StateDiff]) -> Vec<u8> {
    let mut v = TX_STATE_MAGIC.to_vec();
    v.extend_from_slice(&u32::try_from(diffs.len()).unwrap_or(u32::MAX).to_le_bytes());
    for d in diffs {
        let e = enc_diff(d);
        v.extend_from_slice(&u32::try_from(e.len()).unwrap_or(u32::MAX).to_le_bytes());
        v.extend_from_slice(&e);
    }
    v
}

/// Inverse of [`enc_tx_state`]. `None` when the bytes are not a well-formed row.
pub fn dec_tx_state(b: &[u8]) -> Option<Vec<StateDiff>> {
    let rest = b.strip_prefix(TX_STATE_MAGIC)?;
    if rest.len() < 4 {
        return None;
    }
    let n = usize::try_from(u32::from_le_bytes(rest[0..4].try_into().ok()?)).ok()?;
    let mut cur = &rest[4..];
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        if cur.len() < 4 {
            return None;
        }
        let len = usize::try_from(u32::from_le_bytes(cur[0..4].try_into().ok()?)).ok()?;
        cur = &cur[4..];
        if cur.len() < len {
            return None;
        }
        out.push(dec_diff(&cur[..len])?);
        cur = &cur[len..];
    }
    cur.is_empty().then_some(out)
}

fn dec_diff_body(b: &[u8], compact_slots: bool, wiped_required: bool) -> Option<StateDiff> {
    let mut c = Cur(b);
    let mut d = StateDiff::default();
    for _ in 0..c.u32()? {
        let a = c.addr()?;
        let acc = match c.u8()? {
            0 => None,
            _ => Some(dec_account(c.field()?)?),
        };
        d.accounts.insert(a, acc);
    }
    for _ in 0..c.u32()? {
        let (a, s) = (c.addr()?, c.b256()?);
        let v = if compact_slots {
            take_u256(&mut c)?
        } else {
            U256::from_be_slice(c.take(32)?)
        };
        d.storage.insert((a, s), v);
    }
    finish_wiped(&mut c, &mut d, wiped_required)?;
    c.0.is_empty().then_some(d)
}

pub fn dec_account(b: &[u8]) -> Option<Account> {
    Account::decode(&mut &b[..]).ok()
}

/// A record as a side block keeps it: header, body, receipts, diff, aux.
pub fn enc_record(r: &Record) -> Vec<u8> {
    let mut v = Vec::new();
    put(&mut v, &header_rlp(&r.block.header));
    put(&mut v, &body_rlp(&r.block.body));
    put(&mut v, &receipts_rlp(&r.receipts));
    put(&mut v, &enc_diff(&r.diff));
    put(&mut v, &r.aux);
    v
}

pub fn dec_record(b: &[u8]) -> Option<Record> {
    let mut c = Cur(b);
    let header = dec_header(c.field()?)?;
    let body = dec_body(c.field()?)?;
    let receipts = dec_receipts(c.field()?)?;
    let diff = dec_diff(c.field()?)?;
    let aux = Bytes::copy_from_slice(c.field()?);
    c.0.is_empty().then(|| Record {
        block: Block::new(header, body),
        receipts,
        diff,
        aux,
    })
}

/// A block stored without state.
pub fn enc_block(b: &Block) -> Vec<u8> {
    let mut v = Vec::new();
    put(&mut v, &header_rlp(&b.header));
    put(&mut v, &body_rlp(&b.body));
    v
}

pub fn dec_block(b: &[u8]) -> Option<Block> {
    let mut c = Cur(b);
    let header = dec_header(c.field()?)?;
    let body = dec_body(c.field()?)?;
    c.0.is_empty().then(|| Block::new(header, body))
}

pub fn enc_link(l: &Link) -> Vec<u8> {
    let mut v = l.number.to_le_bytes().to_vec();
    v.extend_from_slice(&l.round.to_le_bytes());
    v.extend_from_slice(l.hash.as_slice());
    v.extend_from_slice(l.parent.as_slice());
    v
}

pub fn dec_link(b: &[u8]) -> Option<Link> {
    let mut c = Cur(b);
    let number = u64::from_le_bytes(c.take(8)?.try_into().ok()?);
    let round = u64::from_le_bytes(c.take(8)?.try_into().ok()?);
    let (hash, parent) = (c.b256()?, c.b256()?);
    c.0.is_empty().then_some(Link {
        number,
        round,
        hash,
        parent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR-011: the wipe marker is a last section. The compact codec and the
    /// pre-compact (`enc_diff_v1`) codec decode to the same diff; a marker on an
    /// account the diff deletes or does not list is refused.
    #[test]
    fn the_wipe_marker_is_a_compatible_last_section() {
        let a = Address::repeat_byte(2);
        let mut d = StateDiff::default();
        d.accounts.insert(a, Some(Account::default()));
        d.storage.insert((a, B256::repeat_byte(3)), U256::from(9));
        let v1 = enc_diff_v1(&d);
        let v2 = enc_diff(&d);
        assert_eq!(dec_diff(&v1).unwrap().wiped.len(), 0);
        assert_eq!(dec_diff(&v2).unwrap().wiped.len(), 0);
        assert_eq!(dec_diff(&v1), dec_diff(&v2));
        assert!(
            enc_slot_value(U256::from(9)).len() < 32,
            "small values use fewer bytes"
        );
        assert!(enc_slot_value(U256::ZERO).len() < 32);
        d.wiped.insert(a);
        let new = enc_diff(&d);
        assert_eq!(dec_diff(&new), Some(d.clone()));
        assert_eq!(dec_diff(&enc_diff_v1(&d)), Some(d.clone()));
        for n in 1..new.len() {
            assert_eq!(dec_diff(&new[..n]), None, "cut at {n}");
        }
        // a marker on a deleted account, or on one that is not listed, is not a diff
        let mut bad = StateDiff::default();
        bad.accounts.insert(a, None);
        bad.wiped.insert(a);
        assert_eq!(dec_diff(&enc_diff(&bad)), None);
        let mut unlisted = StateDiff::default();
        unlisted.wiped.insert(a);
        assert_eq!(dec_diff(&enc_diff(&unlisted)), None);
    }

    #[test]
    fn diff_roundtrip_and_short_input() {
        let mut d = StateDiff::default();
        d.accounts.insert(Address::repeat_byte(1), None);
        d.accounts.insert(
            Address::repeat_byte(2),
            Some(Account {
                nonce: 7,
                ..Default::default()
            }),
        );
        d.storage.insert(
            (Address::repeat_byte(2), B256::repeat_byte(3)),
            U256::from(9),
        );
        let b = enc_diff(&d);
        assert_eq!(dec_diff(&b), Some(d));
        for n in 0..b.len() {
            assert!(dec_diff(&b[..n]).is_none(), "cut at {n}");
        }
    }

    #[test]
    fn link_roundtrip() {
        let l = Link {
            number: 4,
            round: 9,
            hash: B256::repeat_byte(1),
            parent: B256::repeat_byte(2),
        };
        assert_eq!(dec_link(&enc_link(&l)), Some(l));
        assert!(dec_link(&enc_link(&l)[1..]).is_none());
    }

    fn fixture_header() -> Header {
        Header {
            number: 1,
            gas_limit: 30_000_000,
            gas_used: 21_000,
            timestamp: 1_700_000_000,
            difficulty: U256::from(1u64),
            extra_data: Bytes::from_static(b"xone"),
            ..Header::default()
        }
    }

    fn fixture_body() -> Body {
        Body {
            transactions: vec![Bytes::from_static(&[0x01, 0x02, 0x03])],
            uncles: vec![],
            withdrawals: None,
        }
    }

    fn fixture_account() -> Account {
        Account {
            nonce: 7,
            balance: xone_primitives::WideBalance::from(U256::from(1_000u64)),
            storage_root: B256::repeat_byte(0x11),
            code_hash: B256::repeat_byte(0x22),
        }
    }

    fn fixture_diff() -> StateDiff {
        let mut d = StateDiff::default();
        d.accounts
            .insert(Address::repeat_byte(1), Some(fixture_account()));
        d.accounts.insert(Address::repeat_byte(2), None);
        d.storage.insert(
            (Address::repeat_byte(1), B256::repeat_byte(3)),
            U256::from(9u64),
        );
        d
    }

    fn fixture_link() -> Link {
        Link {
            number: 4,
            round: 9,
            hash: B256::repeat_byte(1),
            parent: B256::repeat_byte(2),
        }
    }

    /// Pinned encodings of every public stored codec (#590). A change of bytes fails this test.
    #[test]
    fn stored_encodings_match_the_pinned_vectors() {
        let block = Block::new(fixture_header(), fixture_body());
        let rec = Record {
            block: Block::new(fixture_header(), fixture_body()),
            receipts: vec![Bytes::from_static(&[
                0x01, 0xc4, 0x01, 0x82, 0x52, 0x08, 0xc0,
            ])],
            diff: fixture_diff(),
            aux: Bytes::from_static(b"aux"),
        };
        let rows: [(&str, Vec<u8>, &str); 9] = [
            ("header", header_rlp(&fixture_header()), "f901fea00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000940000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000b901000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001018401c9c380825208846553f10084786f6e65a00000000000000000000000000000000000000000000000000000000000000000880000000000000000808080"),
            ("body", body_rlp(&fixture_body()), "c6c483010203c0"),
            ("receipts", receipts_rlp(&[Bytes::from_static(&[0x01, 0xc4, 0x01, 0x82, 0x52, 0x08, 0xc0])]), "c88701c401825208c0"),
            ("diff", enc_diff(&fixture_diff()), "584432010200000001010101010101010101010101010101010101010148000000f846078203e8a01111111111111111111111111111111111111111111111111111111111111111a022222222222222222222222222222222222222222222222222222222222222220202020202020202020202020202020202020202000100000001010101010101010101010101010101010101010303030303030303030303030303030303030303030303030303030303030303010900000000"),
            ("account", alloy_rlp::encode(fixture_account()), "f846078203e8a01111111111111111111111111111111111111111111111111111111111111111a02222222222222222222222222222222222222222222222222222222222222222"),
            ("block", enc_block(&block), "01020000f901fea00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000940000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000b901000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001018401c9c380825208846553f10084786f6e65a0000000000000000000000000000000000000000000000000000000000000000088000000000000000080808007000000c6c483010203c0"),
            ("block_rlp", block_rlp(&block), "f90207f901fea00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000940000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000b901000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001018401c9c380825208846553f10084786f6e65a00000000000000000000000000000000000000000000000000000000000000000880000000000000000808080c483010203c0"),
            ("record", enc_record(&rec), "01020000f901fea00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000940000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000a00000000000000000000000000000000000000000000000000000000000000000b901000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001018401c9c380825208846553f10084786f6e65a0000000000000000000000000000000000000000000000000000000000000000088000000000000000080808007000000c6c483010203c009000000c88701c401825208c0bc000000584432010200000001010101010101010101010101010101010101010148000000f846078203e8a01111111111111111111111111111111111111111111111111111111111111111a02222222222222222222222222222222222222222222222222222222222222222020202020202020202020202020202020202020200010000000101010101010101010101010101010101010101030303030303030303030303030303030303030303030303030303030303030301090000000003000000617578"),
            ("link", enc_link(&fixture_link()), "0400000000000000090000000000000001010101010101010101010101010101010101010101010101010101010101010202020202020202020202020202020202020202020202020202020202020202"),
        ];

        let mut report = String::new();
        for (name, got, want) in &rows {
            let h = alloy_primitives::hex::encode(got);
            if h != *want {
                report.push_str(&format!("{name}: {h}\n"));
            }
        }
        if !report.is_empty() {
            panic!("pinned encodings changed; new pins:\n{report}");
        }
        let _ = rec;
        // every pinned payload still decodes
        assert!(dec_header(&header_rlp(&fixture_header())).is_some());
        assert!(dec_body(&body_rlp(&fixture_body())).is_some());
        assert!(dec_diff(&enc_diff(&fixture_diff())).is_some());
        assert!(dec_account(&alloy_rlp::encode(fixture_account())).is_some());
        assert!(dec_block(&enc_block(&Block::new(fixture_header(), fixture_body()))).is_some());
        assert!(dec_link(&enc_link(&fixture_link())).is_some());
        assert_eq!(
            dec_record(&enc_record(&rec)).as_ref().map(enc_record),
            Some(enc_record(&rec))
        );
    }

    #[test]
    fn unknown_receipt_version_and_truncated_records_are_refused() {
        let rec = Record {
            block: Block::new(fixture_header(), fixture_body()),
            receipts: vec![Bytes::from_static(&[
                0x01, 0xc4, 0x01, 0x82, 0x52, 0x08, 0xc0,
            ])],
            diff: fixture_diff(),
            aux: Bytes::from_static(b"aux"),
        };
        let encoded = enc_record(&rec);
        for n in 0..encoded.len() {
            assert!(dec_record(&encoded[..n]).is_none(), "cut record at {n}");
        }
        let mut trail = encoded.clone();
        trail.push(0);
        assert!(dec_record(&trail).is_none());
        let compact = receipts_rlp(&rec.receipts);
        if compact.starts_with(b"XRCT") {
            let mut v = compact.clone();
            v[4] = compact[4].wrapping_add(1);
            assert!(
                dec_receipts(&v).is_none(),
                "unknown compact receipt version"
            );
            assert!(dec_receipts(&compact[..4]).is_none());
            assert!(dec_receipts(&b"XRCT"[..]).is_none());
        }
    }

    /// Persisted-format robustness (#850): structured valid records round-trip, and a cut, a changed
    /// byte, trailing bytes or a forged length either fail or give a value that re-encodes to the
    /// same bytes. Nothing panics, and a forged count cannot allocate more than the input holds
    /// (the decoders read item by item and stop at the first short read).
    mod robustness {
        use super::*;
        use proptest::prelude::*;
        use xone_primitives::WideBalance;

        fn acct() -> impl Strategy<Value = Account> {
            (
                any::<u64>(),
                prop::collection::vec(any::<u8>(), 0..40),
                any::<[u8; 32]>(),
                any::<[u8; 32]>(),
            )
                .prop_map(|(nonce, bal, sr, ch)| Account {
                    nonce,
                    // up to 40 bytes: beyond 32 is a wide XDC balance
                    balance: WideBalance::from_be_bytes(&bal),
                    storage_root: B256::from(sr),
                    code_hash: B256::from(ch),
                })
        }

        fn diff() -> impl Strategy<Value = StateDiff> {
            (
                prop::collection::btree_map(any::<[u8; 20]>(), prop::option::of(acct()), 0..6),
                prop::collection::btree_map(
                    (any::<[u8; 20]>(), any::<[u8; 32]>()),
                    any::<[u8; 32]>(),
                    0..6,
                ),
            )
                .prop_map(|(a, s)| StateDiff {
                    accounts: a.into_iter().map(|(k, v)| (Address::from(k), v)).collect(),
                    storage: s
                        .into_iter()
                        .map(|((a, k), v)| {
                            ((Address::from(a), B256::from(k)), U256::from_be_bytes(v))
                        })
                        .collect(),
                    wiped: Default::default(),
                })
        }

        proptest! {
            #![proptest_config(ProptestConfig::with_cases(256))]

            #[test]
            fn diff_round_trips_and_mutations_never_panic(d in diff(), at in any::<usize>(), x in 1u8..=255) {
                let b = enc_diff(&d);
                prop_assert_eq!(dec_diff(&b), Some(d));
                if !b.is_empty() {
                    prop_assert!(dec_diff(&b[..at % b.len()]).is_none());
                    let mut m = b.clone();
                    m[at % b.len()] ^= x;
                    if let Some(v) = dec_diff(&m) {
                        // a mutated input is either refused or a value that itself round-trips
                        prop_assert_eq!(dec_diff(&enc_diff(&v)), Some(v));
                    }
                }
                let mut t = b;
                t.push(0);
                prop_assert!(dec_diff(&t).is_none());
            }

            #[test]
            fn random_bytes_never_panic_any_decoder(b in prop::collection::vec(any::<u8>(), 0..300)) {
                let _ = (dec_diff(&b), dec_record(&b), dec_block(&b), dec_link(&b), dec_header(&b), dec_body(&b), dec_receipts(&b), dec_account(&b));
            }

            #[test]
            fn forged_counts_and_lengths_fail_fast(n in any::<u32>(), tail in prop::collection::vec(any::<u8>(), 0..64)) {
                // a count of n items followed by too little data
                let mut b = n.to_le_bytes().to_vec();
                b.extend_from_slice(&tail);
                if usize::try_from(n).unwrap_or(usize::MAX).saturating_mul(21) > tail.len() + 4 {
                    prop_assert!(dec_diff(&b).is_none());
                }
                // a field length larger than the rest
                let mut f = u32::MAX.to_le_bytes().to_vec();
                f.extend_from_slice(&tail);
                prop_assert!(Cur(&f).field().is_none());
            }

            #[test]
            fn link_round_trips_and_rejects_any_other_length(number in any::<u64>(), round in any::<u64>(), h in any::<[u8; 32]>(), p in any::<[u8; 32]>(), cut in 0usize..80) {
                let l = Link { number, round, hash: B256::from(h), parent: B256::from(p) };
                let b = enc_link(&l);
                prop_assert_eq!(dec_link(&b), Some(l));
                if cut < b.len() {
                    prop_assert!(dec_link(&b[..cut]).is_none());
                }
            }
        }
    }
}
