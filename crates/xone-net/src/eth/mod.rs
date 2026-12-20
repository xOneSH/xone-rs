//! The `eth` protocol of XDC: versions 100 and 101, plus the public Ethereum versions 66–72
//! so a Hive tester that only offers eth/72 can complete a handshake. 100 and 101 share
//! one status ([`status62`]) and one code space ([`codes`]); they differ only in the framing of
//! headers, bodies and receipts ([`Framing`]). Bodies of opaque items (transactions, receipts)
//! are kept as canonical raw RLP ([`Raw`]); their content is checked by the stage that uses them.

use alloy_primitives::{Bytes, B256, U256};
use alloy_rlp::{BufMut, Decodable, Encodable, RlpDecodable, RlpEncodable};
use xone_primitives::{Header, SyncInfo, Timeout, Vote};

pub mod codes;
pub mod indexed;
mod pooled;
pub mod sender_announce;
pub mod status62;
mod status69;
pub mod v100;
pub mod v101;

pub use pooled::{
    custody_indices, is_blob_tx, CustodyBitmap, NewPooledHashes, CUSTODY_BITMAP_ALL,
    MAX_POOLED_HASH_ITEMS,
};
pub use status62::Status62;
pub use status69::{
    uses_status68, uses_status69, BlockRange, ForkId as StatusForkId, Status68, Status69,
};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WireError {
    #[error("rlp: {0}")]
    Rlp(#[from] alloy_rlp::Error),
    #[error("unknown message code {0:#x}")]
    UnknownCode(u64),
    #[error("trailing bytes after message")]
    Trailing,
    #[error("request id: {0}")]
    RequestId(&'static str),
    #[error("message code {code:#x}: {len} bytes exceeds the cap of {max}")]
    TooLarge { code: u64, len: usize, max: usize },
    #[error("list of more than {max} items")]
    TooManyItems { max: usize },
}

/// eth/100 (and Ethereum eth/65 and older) send data-plane messages bare.
/// eth/101 and public Ethereum eth/66–72 put a request id first.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Bare,
    RequestId,
}

/// Public Ethereum eth versions, highest first. Hive devp2p testers speak eth/72
/// (sometimes 71). eth/66 is the first version with request ids.
pub const PUBLIC_VERSIONS: &[u64] = &[72, 71, 70, 69, 68, 67, 66];

/// Versions we offer by default: XDC 101 then 100, then the public Ethereum set.
pub fn default_versions() -> Vec<u64> {
    let mut v = vec![v101::VERSION, v100::VERSION];
    v.extend_from_slice(PUBLIC_VERSIONS);
    v
}

/// `versions` with eth/73 (EIP-8408) offered just above eth/72, for `--net.eth73`. A list without
/// eth/72 is returned unchanged; eth/73 is never added twice.
pub fn with_eth73(mut versions: Vec<u64>) -> Vec<u64> {
    if !versions.contains(&indexed::VERSION) {
        if let Some(i) = versions.iter().position(|v| *v == 72) {
            versions.insert(i, indexed::VERSION);
        }
    }
    versions
}

/// `versions` with the EIP-8077 devnet version ([`sender_announce::VERSION`]) offered above
/// eth/73 (when present) and eth/72, for `--net.eth-tx-sender-announce`. A list with neither eth/72
/// nor eth/73 is returned unchanged; the version is never added twice.
pub fn with_sender_announce(mut versions: Vec<u64>) -> Vec<u64> {
    if !versions.contains(&sender_announce::VERSION) {
        if let Some(i) = versions
            .iter()
            .position(|v| *v == indexed::VERSION || *v == 72)
        {
            versions.insert(i, sender_announce::VERSION);
        }
    }
    versions
}

/// Whether a session at `version` carries the PQ consensus messages 0xe5..=0xe8.
pub fn carries_pq_wire(version: u64) -> bool {
    version == codes::PQ_WIRE_VERSION
}

/// `versions` with the PQ devnet version ([`codes::PQ_WIRE_VERSION`]) offered first, above the XDC
/// versions, for a `pq-devnet` build on a `pq_devnet` chain spec. The version is never added twice.
pub fn with_pq_wire(mut versions: Vec<u64>) -> Vec<u64> {
    if !versions.contains(&codes::PQ_WIRE_VERSION) {
        versions.insert(0, codes::PQ_WIRE_VERSION);
    }
    versions
}

/// Request-id framing for eth/101 and for public eth/66 and later; bare otherwise.
pub fn framing(version: u64) -> Framing {
    match version {
        100 | 0..=65 => Framing::Bare,
        _ => Framing::RequestId,
    }
}

/// The ranges of a canonical RLP item that `Raw` accepts nest at most this deep.
const MAX_DEPTH: usize = 32;

/// One RLP item (string or list) kept as the bytes it was received in. Decoding walks the whole
/// item and rejects any non-canonical length or a nesting deeper than 32.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Raw(pub Bytes);

fn check_item(item: &[u8], depth: usize) -> alloy_rlp::Result<()> {
    if depth > MAX_DEPTH {
        return Err(alloy_rlp::Error::Custom("rlp nesting too deep"));
    }
    let mut b = item;
    let h = alloy_rlp::Header::decode(&mut b)?;
    if h.list {
        let mut p = b;
        while !p.is_empty() {
            let mut probe = p;
            let child = alloy_rlp::Header::decode(&mut probe)?;
            let total = (p.len() - probe.len())
                .checked_add(child.payload_length)
                .ok_or(alloy_rlp::Error::Overflow)?;
            let (one, rest) = p
                .split_at_checked(total)
                .ok_or(alloy_rlp::Error::InputTooShort)?;
            check_item(one, depth + 1)?;
            p = rest;
        }
    }
    Ok(())
}

impl Decodable for Raw {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut probe = *buf;
        let h = alloy_rlp::Header::decode(&mut probe)?;
        let total = (buf.len() - probe.len())
            .checked_add(h.payload_length)
            .ok_or(alloy_rlp::Error::Overflow)?;
        let (item, rest) = buf
            .split_at_checked(total)
            .ok_or(alloy_rlp::Error::InputTooShort)?;
        check_item(item, 0)?;
        *buf = rest;
        Ok(Raw(Bytes::copy_from_slice(item)))
    }
}

impl Encodable for Raw {
    fn encode(&self, out: &mut dyn BufMut) {
        out.put_slice(&self.0);
    }
    fn length(&self) -> usize {
        self.0.len()
    }
}

/// Origin of a header query: a hash (32-byte string) or a number (at most 8 bytes)
/// (`protocol.go:239-273`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Hash(B256),
    Number(u64),
}

impl Encodable for Origin {
    fn encode(&self, out: &mut dyn BufMut) {
        match self {
            Origin::Hash(h) => h.encode(out),
            Origin::Number(n) => n.encode(out),
        }
    }
    fn length(&self) -> usize {
        match self {
            Origin::Hash(h) => h.length(),
            Origin::Number(n) => n.length(),
        }
    }
}

impl Decodable for Origin {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut probe = *buf;
        let h = alloy_rlp::Header::decode(&mut probe)?;
        match (h.list, h.payload_length) {
            (false, 32) => B256::decode(buf).map(Origin::Hash),
            (false, 0..=8) => u64::decode(buf).map(Origin::Number),
            _ => Err(alloy_rlp::Error::Custom("invalid origin")),
        }
    }
}

/// `GetBlockHeadersRequest` (`protocol.go:226-231`).
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct GetHeaders {
    pub origin: Origin,
    pub amount: u64,
    pub skip: u64,
    pub reverse: bool,
}

/// `NewBlockHashesPacket` entry (`protocol.go:208-211`).
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct BlockAnnounce {
    pub hash: B256,
    pub number: u64,
}

/// `BlockBody` (`eth/protocols/eth/protocol.go:325-329`): withdrawals are `rlp:"optional"`, present
/// from the fork that adds `withdrawalsHash` to the header.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable)]
#[rlp(trailing)]
pub struct BlockBody {
    pub transactions: Vec<Raw>,
    pub uncles: Vec<Header>,
    pub withdrawals: Option<Vec<Raw>>,
}

/// The payload of the list at the front of `buf`, which is advanced past it.
fn list_payload<'a>(buf: &mut &'a [u8]) -> alloy_rlp::Result<&'a [u8]> {
    let h = alloy_rlp::Header::decode(buf)?;
    if !h.list {
        return Err(alloy_rlp::Error::UnexpectedString);
    }
    let (payload, rest) = buf
        .split_at_checked(h.payload_length)
        .ok_or(alloy_rlp::Error::InputTooShort)?;
    *buf = rest;
    Ok(payload)
}

/// The optional trailing withdrawals: absent, or a list. An empty string is not "absent" here (the
/// derived `Option` decoder takes it for that, which breaks canonical re-encoding; geth's
/// `rlp:"optional"` field rejects it, found by the `net_chain` fuzz target).
fn trailing_withdrawals(p: &mut &[u8], budget: &mut usize) -> alloy_rlp::Result<Option<Vec<Raw>>> {
    if p.is_empty() {
        return Ok(None);
    }
    let w = raw_list_capped(p, budget)?;
    if p.is_empty() {
        Ok(Some(w))
    } else {
        Err(alloy_rlp::Error::ListLengthMismatch {
            expected: 0,
            got: p.len(),
        })
    }
}

impl Decodable for BlockBody {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut budget = MAX_RAW_ITEMS;
        decode_body_spec(buf, false, &mut budget)
    }
}

/// `extblock` (`core/types/block.go:278-283`), the same optional withdrawals.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable)]
#[rlp(trailing)]
pub struct Block {
    pub header: Header,
    pub transactions: Vec<Raw>,
    pub uncles: Vec<Header>,
    pub withdrawals: Option<Vec<Raw>>,
}

impl Decodable for Block {
    fn decode(buf: &mut &[u8]) -> alloy_rlp::Result<Self> {
        let mut p = list_payload(buf)?;
        let header = Header::decode(&mut p)?;
        decode_block_rest(&mut p, header, false)
    }
}

/// `NewBlockPacket` (`protocol.go:215-218`): the block and the announcer's TD (rank only).
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct NewBlock {
    pub block: Block,
    pub td: U256,
}

/// A BFT consensus message (codes 0xe0 to 0xe2). The body is the bare RLP of the type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BftMessage {
    Vote(Vote),
    Timeout(Timeout),
    SyncInfo(SyncInfo),
}

impl BftMessage {
    pub fn code(&self) -> u64 {
        match self {
            BftMessage::Vote(_) => codes::VOTE,
            BftMessage::Timeout(_) => codes::TIMEOUT,
            BftMessage::SyncInfo(_) => codes::SYNC_INFO,
        }
    }

    pub fn encode_body(&self) -> Vec<u8> {
        match self {
            BftMessage::Vote(m) => alloy_rlp::encode(m),
            BftMessage::Timeout(m) => alloy_rlp::encode(m),
            BftMessage::SyncInfo(m) => alloy_rlp::encode(m),
        }
    }

    /// Strict decode of a message body of BFT `code`: one canonical RLP value, nothing after it.
    pub fn decode_body(code: u64, body: &[u8]) -> Result<Self, WireError> {
        Self::decode_body_with(code, body, xone_primitives::pq_limits::active().as_ref())
    }

    /// [`Self::decode_body`] under `pq` limits (PQ devnet only): the QC and TC of a
    /// SyncInfo must fit them, checked before any signature is.
    pub fn decode_body_with(
        code: u64,
        body: &[u8],
        pq: Option<&xone_primitives::pq_limits::Limits>,
    ) -> Result<Self, WireError> {
        Ok(match code {
            codes::VOTE => BftMessage::Vote(exact(body)?),
            codes::TIMEOUT => BftMessage::Timeout(exact(body)?),
            codes::SYNC_INFO => {
                let s: SyncInfo = exact(body)?;
                if let Some(l) = pq {
                    let (qc, tc) = (&s.highest_quorum_cert, &s.highest_timeout_cert);
                    if !l.cert_fits(&qc.signatures) || !l.cert_fits(&tc.signatures) {
                        return Err(WireError::TooManyItems { max: l.cert_items });
                    }
                }
                BftMessage::SyncInfo(s)
            }
            c => return Err(WireError::UnknownCode(c)),
        })
    }
}

/// Every message of eth/100 and eth/101. `id` is `Some` exactly under [`Framing::RequestId`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Status(Status62),
    NewBlockHashes(Vec<BlockAnnounce>),
    Transactions(Vec<Raw>),
    GetBlockHeaders {
        id: Option<u64>,
        query: GetHeaders,
    },
    BlockHeaders {
        id: Option<u64>,
        headers: Vec<Header>,
    },
    GetBlockBodies {
        id: Option<u64>,
        hashes: Vec<B256>,
    },
    BlockBodies {
        id: Option<u64>,
        bodies: Vec<BlockBody>,
    },
    NewBlock(Box<NewBlock>),
    /// `first_index` and `last_incomplete` exist only in eth/70-72 and XDC eth/101 (the eth/70
    /// shape); in eth/100 and eth/66-69 they are 0 and false.
    GetReceipts {
        id: Option<u64>,
        first_index: u64,
        hashes: Vec<B256>,
    },
    /// One raw RLP list of receipts per block.
    Receipts {
        id: Option<u64>,
        last_incomplete: bool,
        per_block: Vec<Raw>,
    },
    /// `GetPooledTransactions` (eth/100 bare, eth/101 with a request id).
    GetPooledTransactions {
        id: Option<u64>,
        hashes: Vec<B256>,
    },
    /// `PooledTransactions`: the exact stored bytes of each known hash, unknown hashes omitted.
    PooledTransactions {
        id: Option<u64>,
        txs: Vec<Raw>,
    },
    /// eth/71 `GetBlockAccessLists` (0x12).
    GetBlockAccessLists {
        id: Option<u64>,
        hashes: Vec<B256>,
    },
    /// eth/71 `BlockAccessLists` (0x13). Each entry is a raw RLP value: the BAL, or the empty
    /// string (`0x80`) when that hash is unknown or the list is not stored (EIP-8159).
    BlockAccessLists {
        id: Option<u64>,
        lists: Vec<Raw>,
    },
    /// Public eth/68–72 `NewPooledTransactionHashes` (0x08). XDC 100/101 still drains 0x08.
    NewPooledHashes(NewPooledHashes),
    /// eth/72 `GetCells` (0x14).
    GetCells {
        id: Option<u64>,
        hashes: Vec<B256>,
        mask: pooled::CustodyBitmap,
    },
    /// eth/72 `Cells` (0x15). `cells` is the raw RLP list of per-tx cell lists.
    Cells {
        id: Option<u64>,
        hashes: Vec<B256>,
        cells: Raw,
        mask: pooled::CustodyBitmap,
    },
    /// eth/73 indexed `GetCells` (0x14, EIP-8408): `mask_ids[i]` picks the mask of `hashes[i]`
    /// from `masks`. Decoded only on eth/73 and with a valid table ([`indexed::validate`]).
    GetCellsIndexed {
        id: Option<u64>,
        hashes: Vec<B256>,
        masks: Vec<pooled::CustodyBitmap>,
        mask_ids: Vec<u8>,
    },
    /// eth/73 indexed `Cells` (0x15, EIP-8408), the answer to [`Message::GetCellsIndexed`].
    CellsIndexed {
        id: Option<u64>,
        hashes: Vec<B256>,
        cells: Raw,
        masks: Vec<pooled::CustodyBitmap>,
        mask_ids: Vec<u8>,
    },
    Bft(BftMessage),
    /// GetNodeData, NodeData, BlockRangeUpdate: one canonical RLP item whose
    /// content belongs to a later work item.
    Opaque {
        code: u64,
        item: Raw,
    },
    /// A message of snap/1 or xpre/1: the code relative to that capability and the body, which
    /// the application decodes (`xone_snap::codec`). Sent only to a peer that shares the capability.
    Sub {
        sub: crate::rlpx::Sub,
        code: u64,
        body: Bytes,
    },
    /// Code 0x08: DEX order transactions on legacy peers, drained without decoding
    /// (`handler.go:238-246`), within the size cap. 0x09 is `GetPooledTransactions`.
    Drained {
        code: u64,
    },
}

impl Message {
    pub fn code(&self) -> u64 {
        match self {
            Message::Status(_) => codes::STATUS,
            Message::NewBlockHashes(_) => codes::NEW_BLOCK_HASHES,
            Message::Transactions(_) => codes::TRANSACTIONS,
            Message::GetBlockHeaders { .. } => codes::GET_BLOCK_HEADERS,
            Message::BlockHeaders { .. } => codes::BLOCK_HEADERS,
            Message::GetBlockBodies { .. } => codes::GET_BLOCK_BODIES,
            Message::BlockBodies { .. } => codes::BLOCK_BODIES,
            Message::NewBlock(_) => codes::NEW_BLOCK,
            Message::GetReceipts { .. } => codes::GET_RECEIPTS,
            Message::Receipts { .. } => codes::RECEIPTS,
            Message::GetPooledTransactions { .. } => codes::GET_POOLED_TXS,
            Message::PooledTransactions { .. } => codes::POOLED_TXS,
            Message::GetBlockAccessLists { .. } => codes::GET_BLOCK_ACCESS_LISTS,
            Message::BlockAccessLists { .. } => codes::BLOCK_ACCESS_LISTS,
            Message::NewPooledHashes(_) => codes::NEW_POOLED_TX_HASHES,
            Message::GetCells { .. } => codes::GET_CELLS,
            Message::Cells { .. } => codes::CELLS,
            Message::GetCellsIndexed { .. } => codes::GET_CELLS,
            Message::CellsIndexed { .. } => codes::CELLS,
            Message::Bft(m) => m.code(),
            Message::Opaque { code, .. }
            | Message::Drained { code }
            | Message::Sub { code, .. } => *code,
        }
    }
}

/// Every signed transaction carries a 65-byte signature, so none encodes in fewer than 64 bytes:
/// a transaction list of the largest message holds at most this many items.
pub const MAX_TX_ITEMS: usize = codes::MAX_MESSAGE / 64;
/// Per-block entries of a `Receipts` or `BlockAccessLists` reply. An entry may be one byte (a
/// block with no receipts, an unknown BAL), so the bound is a count: geth serves at most 1024
/// blocks per request (`maxReceiptsServe`); 8192 leaves room and stays small.
pub const MAX_BLOCK_ITEMS: usize = 8192;

/// A list of raw items that fills `body` exactly, refused before any item is copied when it holds
/// more than `max` items. Each [`Raw`] is its own allocation, so a 10 MiB list of one-byte
/// items would otherwise make millions of them.
pub fn exact_capped(body: &[u8], max: usize) -> Result<Vec<Raw>, WireError> {
    let mut b = body;
    let h = alloy_rlp::Header::decode(&mut b)?;
    if !h.list {
        return Err(alloy_rlp::Error::UnexpectedString.into());
    }
    let (mut payload, rest) = b
        .split_at_checked(h.payload_length)
        .ok_or(alloy_rlp::Error::InputTooShort)?;
    if !rest.is_empty() {
        return Err(WireError::Trailing);
    }
    let mut count = 0usize;
    let mut probe = payload;
    while !probe.is_empty() {
        count += 1;
        if count > max {
            return Err(WireError::TooManyItems { max });
        }
        let mut p = probe;
        let ih = alloy_rlp::Header::decode(&mut p)?;
        probe = p
            .get(ih.payload_length..)
            .ok_or(alloy_rlp::Error::InputTooShort)?;
    }
    let mut out = Vec::with_capacity(count);
    while !payload.is_empty() {
        out.push(Raw::decode(&mut payload)?);
    }
    Ok(out)
}

/// One RLP value that fills `body` exactly.
pub fn exact<T: Decodable>(body: &[u8]) -> Result<T, WireError> {
    let mut b = body;
    let v = T::decode(&mut b)?;
    if b.is_empty() {
        Ok(v)
    } else {
        Err(WireError::Trailing)
    }
}

fn exact_headers(body: &[u8], subnet: bool) -> Result<Vec<Header>, WireError> {
    let mut b = body;
    let v = Header::decode_list_spec(&mut b, subnet)?;
    if b.is_empty() {
        Ok(v)
    } else {
        Err(WireError::Trailing)
    }
}

/// The smallest withdrawal (`[index, validator, address, amount]`) encodes in 25 bytes and every
/// signed transaction in more, so the raw transaction and withdrawal items of one message (and the
/// bodies holding them) number at most this many.
pub const MAX_RAW_ITEMS: usize = codes::MAX_MESSAGE / 24;

/// A list of raw items, refused before any item is copied when it holds more than `budget` items;
/// the count is taken from `budget`, so one budget can bound every list of a message. Each
/// [`Raw`] is its own allocation, so a list of one-byte items would otherwise cost about 64 bytes
/// of memory per wire byte.
fn raw_list_capped(buf: &mut &[u8], budget: &mut usize) -> alloy_rlp::Result<Vec<Raw>> {
    let mut payload = list_payload(buf)?;
    let mut count = 0usize;
    let mut probe = payload;
    while !probe.is_empty() {
        count += 1;
        if count > *budget {
            return Err(alloy_rlp::Error::Custom("list of too many items"));
        }
        let mut p = probe;
        let ih = alloy_rlp::Header::decode(&mut p)?;
        probe = p
            .get(ih.payload_length..)
            .ok_or(alloy_rlp::Error::InputTooShort)?;
    }
    *budget -= count;
    let mut out = Vec::with_capacity(count);
    while !payload.is_empty() {
        out.push(Raw::decode(&mut payload)?);
    }
    Ok(out)
}

fn decode_body_spec(
    buf: &mut &[u8],
    subnet: bool,
    budget: &mut usize,
) -> alloy_rlp::Result<BlockBody> {
    *budget = budget
        .checked_sub(1)
        .ok_or(alloy_rlp::Error::Custom("list of too many items"))?;
    let mut p = list_payload(buf)?;
    let transactions = raw_list_capped(&mut p, budget)?;
    let uncles = Header::decode_list_spec(&mut p, subnet)?;
    let withdrawals = trailing_withdrawals(&mut p, budget)?;
    Ok(BlockBody {
        transactions,
        uncles,
        withdrawals,
    })
}

fn exact_bodies(body: &[u8], subnet: bool) -> Result<Vec<BlockBody>, WireError> {
    let mut b = body;
    let h = alloy_rlp::Header::decode(&mut b)?;
    if !h.list {
        return Err(alloy_rlp::Error::UnexpectedString.into());
    }
    let (mut payload, rest) = b
        .split_at_checked(h.payload_length)
        .ok_or(alloy_rlp::Error::InputTooShort)?;
    if !rest.is_empty() {
        return Err(WireError::Trailing);
    }
    let mut out = Vec::new();
    let mut budget = MAX_RAW_ITEMS;
    while !payload.is_empty() {
        out.push(decode_body_spec(&mut payload, subnet, &mut budget)?);
    }
    Ok(out)
}

fn decode_block_spec(buf: &mut &[u8], subnet: bool) -> alloy_rlp::Result<Block> {
    let mut p = list_payload(buf)?;
    let header = Header::decode_spec(&mut p, subnet)?;
    decode_block_rest(&mut p, header, subnet)
}

/// The fields of a block after its header, the raw lists bounded by [`MAX_RAW_ITEMS`].
fn decode_block_rest(p: &mut &[u8], header: Header, subnet: bool) -> alloy_rlp::Result<Block> {
    let mut budget = MAX_RAW_ITEMS;
    let transactions = raw_list_capped(p, &mut budget)?;
    let uncles = Header::decode_list_spec(p, subnet)?;
    let withdrawals = trailing_withdrawals(p, &mut budget)?;
    Ok(Block {
        header,
        transactions,
        uncles,
        withdrawals,
    })
}

fn exact_new_block(body: &[u8], subnet: bool) -> Result<NewBlock, WireError> {
    if !subnet {
        return exact(body);
    }
    let mut b = body;
    let mut p = list_payload(&mut b)?;
    if !b.is_empty() {
        return Err(WireError::Trailing);
    }
    let block = decode_block_spec(&mut p, true)?;
    let td = U256::decode(&mut p)?;
    if !p.is_empty() {
        return Err(WireError::Trailing);
    }
    Ok(NewBlock { block, td })
}

/// geth `BlockRangeUpdatePacket.Validate`: earliest <= latest and a non-zero latest hash.
/// A decode error is also invalid. The body is `[earliest, latest, latestHash]` with no request id.
pub fn block_range_valid(body: &[u8]) -> bool {
    block_range(body).is_some()
}

/// `(earliest, latest, latestHash)` of a valid eth/69 BlockRangeUpdate body, else `None`
/// (the rules of [`block_range_valid`]).
pub fn block_range(body: &[u8]) -> Option<(u64, u64, B256)> {
    let mut b = body;
    let h = alloy_rlp::Header::decode(&mut b).ok()?;
    if !h.list || h.payload_length > b.len() {
        return None;
    }
    let mut p = &b[..h.payload_length];
    let earliest = u64::decode(&mut p).ok()?;
    let latest = u64::decode(&mut p).ok()?;
    let hash = B256::decode(&mut p).ok()?;
    (p.is_empty() && range_ok(earliest, latest, hash)).then_some((earliest, latest, hash))
}

/// geth's block range rule, shared by the eth/69 Status and BlockRangeUpdate: earliest <= latest
/// and a non-zero latest hash.
pub fn range_ok(earliest: u64, latest: u64, latest_hash: B256) -> bool {
    earliest <= latest && latest_hash != B256::ZERO
}

fn list(payload: Vec<u8>) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 9);
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend(payload);
    out
}

/// Frame `mid ++ payload`: bare is the payload alone, request-id framing is `[id, mid.., payload]`.
fn frame(
    f: Framing,
    id: Option<u64>,
    mid: &[u8],
    payload: &impl Encodable,
) -> Result<Vec<u8>, WireError> {
    match (f, id) {
        (Framing::Bare, None) => Ok(alloy_rlp::encode(payload)),
        (Framing::RequestId, Some(id)) => {
            let mut p = alloy_rlp::encode(id);
            p.extend_from_slice(mid);
            payload.encode(&mut p);
            Ok(list(p))
        }
        (Framing::Bare, Some(_)) => Err(WireError::RequestId("eth/100 has no request id")),
        (Framing::RequestId, None) => Err(WireError::RequestId("eth/101 needs a request id")),
    }
}

/// Split `[id, rest..]` (eth/101) or pass the body through (eth/100).
/// geth v1.17.5 and older (before go-ethereum #35428) put the `GetCells` and `Cells` fields in one
/// list after the request id: `[id, [hashes, (cells,) mask]]`. EIP-8070 and geth v1.17.6+ use
/// `[id, hashes, (cells,) mask]`. The flat form always has an item after the hash list, so a
/// rest that is exactly one list is the nested form; its payload is returned.
fn unnest_cells(rest: &[u8]) -> Result<&[u8], WireError> {
    let mut b = rest;
    let h = alloy_rlp::Header::decode(&mut b)?;
    if h.list && b.len() == h.payload_length {
        let mut inner = b;
        // the nested form starts with the hash list; the flat form's single list would be the
        // hash list itself, whose items are 32-byte strings
        if alloy_rlp::Header::decode(&mut inner).is_ok_and(|x| x.list) {
            return Ok(b);
        }
    }
    Ok(rest)
}

/// `[id, a, b, ..]` to `[id, [a, b, ..]]`: the `GetCells` / `Cells` layout of geth v1.17.5 and
/// older (see [`unnest_cells`]).
pub fn nest_after_id(body: &[u8]) -> Result<Vec<u8>, WireError> {
    let mut b = body;
    let h = alloy_rlp::Header::decode(&mut b)?;
    if !h.list || b.len() != h.payload_length {
        return Err(WireError::Trailing);
    }
    let start = b;
    let _id = u64::decode(&mut b)?;
    let id_len = start.len() - b.len();
    let mut out = start[..id_len].to_vec();
    out.extend(list(b.to_vec()));
    Ok(list(out))
}

/// Whether a Hello client name is a geth release with the nested `GetCells` / `Cells` layout
/// (eth/72 up to v1.17.5).
pub fn nested_cells_client(name: &str) -> bool {
    let Some(v) = name.strip_prefix("Geth/v1.17.") else {
        return false;
    };
    let patch: String = v.chars().take_while(char::is_ascii_digit).collect();
    patch.parse::<u32>().is_ok_and(|p| p <= 5)
}

fn unframe(f: Framing, body: &[u8]) -> Result<(Option<u64>, &[u8]), WireError> {
    match f {
        Framing::Bare => Ok((None, body)),
        Framing::RequestId => {
            let mut b = body;
            let h = alloy_rlp::Header::decode(&mut b)?;
            if !h.list {
                return Err(alloy_rlp::Error::UnexpectedString.into());
            }
            if b.len() != h.payload_length {
                return Err(WireError::Trailing);
            }
            let id = u64::decode(&mut b)?;
            Ok((Some(id), b))
        }
    }
}

pub fn decode(f: Framing, code: u64, body: &[u8]) -> Result<Message, WireError> {
    decode_for(f, 100, code, body)
}

/// Like [`decode`], but public eth/68–72 decode 0x08 as [`Message::NewPooledHashes`]
/// instead of draining it as a legacy XDC order message.
pub fn decode_for(f: Framing, version: u64, code: u64, body: &[u8]) -> Result<Message, WireError> {
    decode_for_layout(f, version, code, body, false)
}

/// [`decode_for`], using official subnet header layout when `subnet` is true.
pub fn decode_for_layout(
    f: Framing,
    version: u64,
    code: u64,
    body: &[u8],
    subnet: bool,
) -> Result<Message, WireError> {
    use codes::*;
    Ok(match code {
        STATUS => Message::Status(exact(body)?),
        NEW_BLOCK_HASHES => Message::NewBlockHashes(exact(body)?),
        TRANSACTIONS => Message::Transactions(exact_capped(body, MAX_TX_ITEMS)?),
        GET_BLOCK_HEADERS => {
            let (id, rest) = unframe(f, body)?;
            Message::GetBlockHeaders {
                id,
                query: exact(rest)?,
            }
        }
        BLOCK_HEADERS => {
            let (id, rest) = unframe(f, body)?;
            Message::BlockHeaders {
                id,
                headers: exact_headers(rest, subnet)?,
            }
        }
        GET_BLOCK_BODIES => {
            let (id, rest) = unframe(f, body)?;
            Message::GetBlockBodies {
                id,
                hashes: exact(rest)?,
            }
        }
        BLOCK_BODIES => {
            let (id, rest) = unframe(f, body)?;
            Message::BlockBodies {
                id,
                bodies: exact_bodies(rest, subnet)?,
            }
        }
        NEW_BLOCK => Message::NewBlock(Box::new(exact_new_block(body, subnet)?)),
        GET_RECEIPTS => {
            let (id, mut rest) = unframe(f, body)?;
            let first_index = if id.is_some() && receipts_v70(version) {
                u64::decode(&mut rest)?
            } else {
                0
            };
            Message::GetReceipts {
                id,
                first_index,
                hashes: exact(rest)?,
            }
        }
        RECEIPTS => {
            let (id, mut rest) = unframe(f, body)?;
            let last_incomplete = if id.is_some() && receipts_v70(version) {
                bool::decode(&mut rest)?
            } else {
                false
            };
            Message::Receipts {
                id,
                last_incomplete,
                per_block: exact_capped(rest, MAX_BLOCK_ITEMS)?,
            }
        }
        VOTE | TIMEOUT | SYNC_INFO => Message::Bft(BftMessage::decode_body(code, body)?),
        GET_POOLED_TXS => {
            let (id, rest) = unframe(f, body)?;
            Message::GetPooledTransactions {
                id,
                hashes: exact(rest)?,
            }
        }
        POOLED_TXS => {
            let (id, rest) = unframe(f, body)?;
            Message::PooledTransactions {
                id,
                txs: exact_capped(rest, MAX_TX_ITEMS)?,
            }
        }
        GET_BLOCK_ACCESS_LISTS => {
            let (id, rest) = unframe(f, body)?;
            Message::GetBlockAccessLists {
                id,
                hashes: exact(rest)?,
            }
        }
        BLOCK_ACCESS_LISTS => {
            let (id, rest) = unframe(f, body)?;
            Message::BlockAccessLists {
                id,
                lists: exact_capped(rest, MAX_BLOCK_ITEMS)?,
            }
        }
        GET_NODE_DATA | NODE_DATA | BLOCK_RANGE_UPDATE => Message::Opaque {
            code,
            item: exact(body)?,
        },
        NEW_POOLED_TX_HASHES if sender_announce::carries_sources(version) => {
            Message::NewPooledHashes(NewPooledHashes::decode_with_sources(body)?)
        }
        NEW_POOLED_TX_HASHES if (68..100).contains(&version) => {
            Message::NewPooledHashes(NewPooledHashes::decode(body)?)
        }
        NEW_POOLED_TX_HASHES => Message::Drained { code },
        GET_CELLS
            if version == indexed::VERSION && indexed::item_count(unframe(f, body)?.1)? == 3 =>
        {
            let (id, rest) = unframe(f, body)?;
            let (hashes, masks, mask_ids) = indexed::decode_get(rest)?;
            Message::GetCellsIndexed {
                id,
                hashes,
                masks,
                mask_ids,
            }
        }
        CELLS if version == indexed::VERSION && indexed::item_count(unframe(f, body)?.1)? == 4 => {
            let (id, rest) = unframe(f, body)?;
            let (hashes, cells, masks, mask_ids) = indexed::decode_cells(rest)?;
            Message::CellsIndexed {
                id,
                hashes,
                cells,
                masks,
                mask_ids,
            }
        }
        GET_CELLS => {
            let (id, rest) = unframe(f, body)?;
            let mut p = unnest_cells(rest)?;
            let hashes = Vec::<B256>::decode(&mut p)?;
            let mask = pooled::decode_mask(&mut p)?;
            if !p.is_empty() {
                return Err(WireError::Trailing);
            }
            Message::GetCells { id, hashes, mask }
        }
        CELLS => {
            let (id, rest) = unframe(f, body)?;
            let mut p = unnest_cells(rest)?;
            let hashes = Vec::<B256>::decode(&mut p)?;
            let cells = Raw::decode(&mut p)?;
            let mask = pooled::decode_mask(&mut p)?;
            if !p.is_empty() {
                return Err(WireError::Trailing);
            }
            Message::Cells {
                id,
                hashes,
                cells,
                mask,
            }
        }
        // PQ consensus messages: carried as one raw RLP item, decoded by the PQ gossip handler.
        // Only the PQ devnet version has them; every other version refuses them as unknown.
        c if carries_pq_wire(version) && PQ_WIRE_RESERVED.contains(&c) => {
            let max = codes::max_size_for(version, c);
            if body.len() > max {
                return Err(WireError::TooLarge {
                    code: c,
                    len: body.len(),
                    max,
                });
            }
            Message::Opaque {
                code: c,
                item: exact(body)?,
            }
        }
        c => return Err(WireError::UnknownCode(c)),
    })
}

/// `[id, fields..]` of an eth/73 indexed message. Only an eth/73 session has the indexed
/// forms; for any other version encoding fails, so the message is never sent.
fn indexed_frame(
    f: Framing,
    version: u64,
    id: Option<u64>,
    fields: Vec<u8>,
) -> Result<Vec<u8>, WireError> {
    if version != indexed::VERSION {
        return Err(WireError::RequestId("indexed cell messages need eth/73"));
    }
    match (f, id) {
        (Framing::RequestId, Some(id)) => {
            let mut p = alloy_rlp::encode(id);
            p.extend(fields);
            Ok(list(p))
        }
        _ => Err(WireError::RequestId("eth/73 needs a request id")),
    }
}

/// `firstBlockReceiptIndex` / `lastBlockIncomplete` are eth/70 fields, carried by eth/70-72 and
/// XDC eth/101; eth/66-69 receipt messages are `[id, [hash..]]` and `[id, [[receipt..]..]]`.
pub fn receipts_v70(version: u64) -> bool {
    version >= 70
}

/// [`encode_for`] in the eth/101 shape.
pub fn encode(f: Framing, msg: &Message) -> Result<(u64, Vec<u8>), WireError> {
    encode_for(f, 101, msg)
}

/// Encode `msg` for a session of eth `version`: the receipt messages take the shape of that
/// version.
pub fn encode_for(f: Framing, version: u64, msg: &Message) -> Result<(u64, Vec<u8>), WireError> {
    let body = match msg {
        Message::Status(s) => alloy_rlp::encode(s),
        Message::NewBlockHashes(v) => alloy_rlp::encode(v),
        Message::Transactions(v) => alloy_rlp::encode(v),
        Message::GetBlockHeaders { id, query } => frame(f, *id, &[], query)?,
        Message::BlockHeaders { id, headers } => frame(f, *id, &[], headers)?,
        Message::GetBlockBodies { id, hashes } => frame(f, *id, &[], hashes)?,
        Message::BlockBodies { id, bodies } => frame(f, *id, &[], bodies)?,
        Message::GetPooledTransactions { id, hashes } => frame(f, *id, &[], hashes)?,
        Message::PooledTransactions { id, txs } => frame(f, *id, &[], txs)?,
        Message::GetBlockAccessLists { id, hashes } => frame(f, *id, &[], hashes)?,
        Message::BlockAccessLists { id, lists } => frame(f, *id, &[], lists)?,
        Message::NewPooledHashes(a) => a.encode_for_version(version)?,
        Message::GetCells { id, hashes, mask } => {
            let mut mid = alloy_rlp::encode(hashes);
            Bytes::copy_from_slice(mask).encode(&mut mid);
            // frame() treats `payload` as one item; build [id, hashes, mask] by hand.
            match (f, *id) {
                (Framing::Bare, None) => {
                    let mut p = mid;
                    let mut out = Vec::new();
                    alloy_rlp::Header {
                        list: true,
                        payload_length: p.len(),
                    }
                    .encode(&mut out);
                    out.append(&mut p);
                    out
                }
                (Framing::RequestId, Some(id)) => {
                    let mut p = alloy_rlp::encode(id);
                    p.extend(mid);
                    list(p)
                }
                (Framing::Bare, Some(_)) => {
                    return Err(WireError::RequestId("eth/100 has no request id"))
                }
                (Framing::RequestId, None) => {
                    return Err(WireError::RequestId("eth/69+ needs a request id"))
                }
            }
        }
        Message::Cells {
            id,
            hashes,
            cells,
            mask,
        } => {
            let mut mid = alloy_rlp::encode(hashes);
            cells.encode(&mut mid);
            Bytes::copy_from_slice(mask).encode(&mut mid);
            match (f, *id) {
                (Framing::Bare, None) => {
                    let mut p = mid;
                    let mut out = Vec::new();
                    alloy_rlp::Header {
                        list: true,
                        payload_length: p.len(),
                    }
                    .encode(&mut out);
                    out.append(&mut p);
                    out
                }
                (Framing::RequestId, Some(id)) => {
                    let mut p = alloy_rlp::encode(id);
                    p.extend(mid);
                    list(p)
                }
                (Framing::Bare, Some(_)) => {
                    return Err(WireError::RequestId("eth/100 has no request id"))
                }
                (Framing::RequestId, None) => {
                    return Err(WireError::RequestId("eth/69+ needs a request id"))
                }
            }
        }
        Message::GetCellsIndexed {
            id,
            hashes,
            masks,
            mask_ids,
        } => indexed_frame(
            f,
            version,
            *id,
            indexed::encode_fields(hashes, None, masks, mask_ids),
        )?,
        Message::CellsIndexed {
            id,
            hashes,
            cells,
            masks,
            mask_ids,
        } => indexed_frame(
            f,
            version,
            *id,
            indexed::encode_fields(hashes, Some(cells), masks, mask_ids),
        )?,
        Message::NewBlock(b) => alloy_rlp::encode(&**b),
        Message::GetReceipts {
            id,
            first_index,
            hashes,
        } => {
            let mid = if receipts_v70(version) {
                alloy_rlp::encode(first_index)
            } else {
                Vec::new()
            };
            frame(f, *id, &mid, hashes)?
        }
        Message::Receipts {
            id,
            last_incomplete,
            per_block,
        } => {
            let mid = if receipts_v70(version) {
                alloy_rlp::encode(last_incomplete)
            } else {
                Vec::new()
            };
            frame(f, *id, &mid, per_block)?
        }
        Message::Bft(m) => m.encode_body(),
        Message::Opaque { code, item } if codes::PQ_WIRE_RESERVED.contains(code) => {
            if !carries_pq_wire(version) {
                return Err(WireError::UnknownCode(*code));
            }
            item.0.to_vec()
        }
        Message::Opaque { item, .. } => item.0.to_vec(),
        Message::Drained { code } | Message::Sub { code, .. } => {
            return Err(WireError::UnknownCode(*code))
        }
    };
    let code = msg.code();
    let max = codes::max_size_for(version, code);
    if body.len() > max {
        return Err(WireError::TooLarge {
            code,
            len: body.len(),
            max,
        });
    }
    Ok((code, body))
}

#[cfg(test)]
mod pooled_tests {
    use super::*;
    use alloy_primitives::B256;

    fn hash(n: u8) -> B256 {
        B256::repeat_byte(n)
    }

    fn tx(n: u8) -> Raw {
        Raw(Bytes::from(vec![0xc1, n]))
    }

    fn roundtrip(f: Framing, msg: Message) -> Message {
        let (code, body) = encode(f, &msg).expect("encode");
        decode(f, code, &body).expect("decode")
    }

    #[test]
    fn request_ids_and_empty_and_known_bytes() {
        let empty = Message::GetPooledTransactions {
            id: None,
            hashes: vec![],
        };
        assert!(matches!(
            roundtrip(Framing::Bare, empty.clone()),
            Message::GetPooledTransactions { id: None, hashes } if hashes.is_empty()
        ));
        let req = Message::GetPooledTransactions {
            id: Some(7),
            hashes: vec![hash(1), hash(2)],
        };
        match roundtrip(Framing::RequestId, req) {
            Message::GetPooledTransactions { id, hashes } => {
                assert_eq!(id, Some(7));
                assert_eq!(hashes, vec![hash(1), hash(2)]);
            }
            other => panic!("{other:?}"),
        }
        let ans = Message::PooledTransactions {
            id: Some(7),
            txs: vec![],
        };
        match roundtrip(Framing::RequestId, ans) {
            Message::PooledTransactions { id, txs } => {
                assert_eq!(id, Some(7));
                assert!(txs.is_empty());
            }
            other => panic!("{other:?}"),
        }
        let raw = tx(0x42);
        let ans = Message::PooledTransactions {
            id: None,
            txs: vec![raw.clone()],
        };
        match roundtrip(Framing::Bare, ans) {
            Message::PooledTransactions { txs, .. } => assert_eq!(txs[0].0, raw.0),
            other => panic!("{other:?}"),
        }
        // eth/100 cannot carry an id; eth/101 requires one
        assert!(encode(
            Framing::Bare,
            &Message::GetPooledTransactions {
                id: Some(1),
                hashes: vec![],
            },
        )
        .is_err());
        assert!(encode(
            Framing::RequestId,
            &Message::GetPooledTransactions {
                id: None,
                hashes: vec![],
            },
        )
        .is_err());
    }
}

#[cfg(test)]
mod body_item_tests {
    use super::*;

    /// A body list built by hand from already-encoded items.
    fn list(items: &[&[u8]]) -> Vec<u8> {
        let payload: Vec<u8> = items.concat();
        let mut out = Vec::new();
        alloy_rlp::Header {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&payload);
        out
    }

    /// Hacken F-2026-20596: a block body is `[txs, uncles]` or `[txs, uncles, withdrawals]`; a fourth item, a
    /// withdrawals item that is not a list, and bytes after the list are all refused, so a body hashes only
    /// when its item count is right.
    #[test]
    fn audit_f20596_a_body_with_the_wrong_item_count_is_refused() {
        let empty_list: &[u8] = &[0xc0];
        let two = list(&[empty_list, empty_list]);
        let three = list(&[empty_list, empty_list, empty_list]);
        let four = list(&[empty_list, empty_list, empty_list, empty_list]);
        let one = list(&[empty_list]);
        let string_third = list(&[empty_list, empty_list, &[0x80]]);
        let b = <BlockBody as Decodable>::decode(&mut &two[..]).unwrap();
        assert!(b.withdrawals.is_none());
        let b = <BlockBody as Decodable>::decode(&mut &three[..]).unwrap();
        assert_eq!(b.withdrawals.map(|w| w.len()), Some(0));
        assert!(<BlockBody as Decodable>::decode(&mut &four[..]).is_err());
        assert!(<BlockBody as Decodable>::decode(&mut &one[..]).is_err());
        assert!(<BlockBody as Decodable>::decode(&mut &string_third[..]).is_err());
        // the same rule through the wire entry point, with bytes after the list
        let mut trailing = two.clone();
        trailing.push(0x00);
        assert!(exact::<BlockBody>(&trailing).is_err());
        assert!(exact::<BlockBody>(&four).is_err());
        assert!(exact::<BlockBody>(&two).is_ok());
    }
}
