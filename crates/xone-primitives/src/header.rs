//! XDC block header and its RLP encoding.
//!
//! The encoding mirrors geth-XDC `core/types/gen_header_rlp.go`: 15 standard
//! fields, then the XDPoS fields `validators`, `validator`, `penalties` (always
//! written, even when empty), then the optional trailing fields. Optional
//! fields are omitted from the end; a `None` that precedes a `Some` is written
//! as the empty string `0x80`.
//!
//! An XDC subnet header (#2376) uses a different tail: `validator`, then RLP
//! lists of `validators`, `nextValidators` and `penalties`, and no optional
//! Ethereum trailing fields. Default `Header::decode` still only distinguishes
//! the XDC and Ethereum layouts, so mainnet and Apothem decoding is unchanged.

use alloy_primitives::{keccak256, Address, Bloom, Bytes, B256, B64, U256};
use alloy_rlp::{BufMut, Decodable, Encodable, Error as RlpError};

/// 8-byte block nonce, RLP-encoded as a byte string (not as an integer).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BlockNonce(pub B64);

impl BlockNonce {
    /// Big-endian, as geth `types.EncodeNonce`.
    pub fn from_u64(n: u64) -> Self {
        Self(B64::from(n.to_be_bytes()))
    }
}

/// XDC block header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Header {
    pub parent_hash: B256,
    pub uncle_hash: B256,
    pub coinbase: Address,
    pub state_root: B256,
    pub tx_root: B256,
    pub receipt_root: B256,
    pub bloom: Bloom,
    pub difficulty: U256,
    pub number: u64,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub timestamp: u64,
    pub extra_data: Bytes,
    pub mix_digest: B256,
    pub nonce: BlockNonce,
    // XDPoS fields: always encoded on the XDC layout.
    pub validators: Bytes,
    pub validator: Bytes,
    pub penalties: Bytes,
    /// When true, RLP encode/hash omit the three XDPoS fields so the bytes match
    /// a public Ethereum header (Hive `chain.rlp`, #1350). Not itself an RLP field.
    pub ethereum_layout: bool,
    /// When true, encode and hash the official XDC-Subnet tail (#2376): `validator`
    /// (bytes), then RLP address lists for `validators`, `next_validators` and
    /// `penalties`, and no optional trailing fields. Mutually exclusive with
    /// `ethereum_layout`. Default false, so mainnet and Apothem headers are unchanged.
    pub subnet_layout: bool,
    /// Packed 20-byte addresses; encoded as an RLP list only on `subnet_layout`.
    pub next_validators: Bytes,
    // Optional trailing fields.
    pub base_fee: Option<U256>,
    pub withdrawals_hash: Option<B256>,
    pub blob_gas_used: Option<u64>,
    pub excess_blob_gas: Option<u64>,
    pub parent_beacon_root: Option<B256>,
    pub requests_hash: Option<B256>,
    pub block_access_list_hash: Option<B256>,
    pub slot_number: Option<u64>,
}

/// An RLP list wrapping `payload`.
pub(crate) fn list(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 9);
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(payload);
    out
}

pub(crate) fn enc<T: Encodable>(v: &T) -> Vec<u8> {
    let mut out = Vec::new();
    v.encode(&mut out);
    out
}

impl Header {
    /// The 15 standard fields, with `extra` standing in for `extra_data`.
    pub(crate) fn standard_payload(&self, extra: &[u8]) -> Vec<u8> {
        let mut p = Vec::new();
        self.parent_hash.encode(&mut p);
        self.uncle_hash.encode(&mut p);
        self.coinbase.encode(&mut p);
        self.state_root.encode(&mut p);
        self.tx_root.encode(&mut p);
        self.receipt_root.encode(&mut p);
        self.bloom.encode(&mut p);
        self.difficulty.encode(&mut p);
        self.number.encode(&mut p);
        self.gas_limit.encode(&mut p);
        self.gas_used.encode(&mut p);
        self.timestamp.encode(&mut p);
        extra.encode(&mut p);
        self.mix_digest.encode(&mut p);
        self.nonce.0.encode(&mut p);
        p
    }

    /// The 15 standard fields plus validators, `validator`, penalties.
    fn core_payload(&self, validator: &Bytes) -> Vec<u8> {
        let mut p = self.standard_payload(&self.extra_data);
        self.validators.encode(&mut p);
        validator.encode(&mut p);
        self.penalties.encode(&mut p);
        p
    }

    /// Official XDC-Subnet tail (core/types/block.go at 5f9d76693293): `validator`,
    /// then address lists for `validators`, `nextValidators` and `penalties`.
    fn subnet_payload(&self, validator: &Bytes, next_validators: &Bytes) -> Vec<u8> {
        let mut p = self.standard_payload(&self.extra_data);
        validator.encode(&mut p);
        encode_addr_list(&mut p, &self.validators);
        encode_addr_list(&mut p, next_validators);
        encode_addr_list(&mut p, &self.penalties);
        p
    }

    fn rlp_bytes(&self) -> Vec<u8> {
        let mut p = if self.ethereum_layout {
            self.standard_payload(&self.extra_data)
        } else if self.subnet_layout {
            self.subnet_payload(&self.validator, &self.next_validators)
        } else {
            self.core_payload(&self.validator)
        };
        let slots: [Option<Vec<u8>>; 8] = if self.subnet_layout {
            [None, None, None, None, None, None, None, None]
        } else {
            [
                self.base_fee.as_ref().map(enc),
                self.withdrawals_hash.as_ref().map(enc),
                self.blob_gas_used.as_ref().map(enc),
                self.excess_blob_gas.as_ref().map(enc),
                self.parent_beacon_root.as_ref().map(enc),
                self.requests_hash.as_ref().map(enc),
                self.block_access_list_hash.as_ref().map(enc),
                self.slot_number.as_ref().map(enc),
            ]
        };
        if let Some(last) = slots.iter().rposition(Option::is_some) {
            for slot in &slots[..=last] {
                match slot {
                    Some(b) => p.extend_from_slice(b),
                    None => p.push(alloy_rlp::EMPTY_STRING_CODE),
                }
            }
        }
        list(&p)
    }

    /// Decode a header with an explicit RLP layout rather than inferring it from `extraData`.
    pub fn decode_with_layout(buf: &mut &[u8], ethereum_layout: bool) -> Result<Self, RlpError> {
        Self::decode_as(
            buf,
            if ethereum_layout {
                HeaderLayout::Ethereum
            } else {
                HeaderLayout::Xdc
            },
        )
    }

    /// Decode a header with an explicit layout, including the XDC-Subnet tail (#2376).
    pub fn decode_as(buf: &mut &[u8], layout: HeaderLayout) -> Result<Self, RlpError> {
        let whole = *buf;
        let h = alloy_rlp::Header::decode(buf)?;
        if !h.list {
            return Err(RlpError::UnexpectedString);
        }
        if buf.len() < h.payload_length {
            return Err(RlpError::InputTooShort);
        }
        let (payload, rest) = buf.split_at(h.payload_length);
        *buf = rest;
        let item = &whole[..whole.len() - buf.len()];
        let hd = decode_payload(payload, layout)?;
        if hd.rlp_bytes() != item {
            return Err(RlpError::Custom("non-canonical header encoding"));
        }
        Ok(hd)
    }

    /// Decode with the default XDC/Ethereum path, or the official subnet layout
    /// when `subnet` is true. [`Header::decode`] itself never auto-detects subnet.
    pub fn decode_spec(buf: &mut &[u8], subnet: bool) -> Result<Self, RlpError> {
        if subnet {
            Self::decode_as(buf, HeaderLayout::XdcSubnet)
        } else {
            Self::decode(buf)
        }
    }

    /// A list of headers in the same layout as [`Self::decode_spec`].
    pub fn decode_list_spec(buf: &mut &[u8], subnet: bool) -> Result<Vec<Self>, RlpError> {
        if !subnet {
            return Vec::<Self>::decode(buf);
        }
        let h = alloy_rlp::Header::decode(buf)?;
        if !h.list {
            return Err(RlpError::UnexpectedString);
        }
        if buf.len() < h.payload_length {
            return Err(RlpError::InputTooShort);
        }
        let (payload, rest) = buf.split_at(h.payload_length);
        *buf = rest;
        let q = &mut &*payload;
        let mut out = Vec::new();
        while !q.is_empty() {
            out.push(Self::decode_as(q, HeaderLayout::XdcSubnet)?);
        }
        Ok(out)
    }

    /// The V2 fields in `extra_data`: version byte 2, then RLP.
    pub fn extra_fields_v2(&self) -> Result<crate::ExtraFieldsV2, crate::ExtraV2Error> {
        crate::ExtraFieldsV2::decode_extra(&self.extra_data)
    }

    /// keccak256 of the RLP encoding.
    pub fn hash(&self) -> B256 {
        keccak256(self.rlp_bytes())
    }

    /// Header hash with an empty `validator` field and no optional fields
    /// (geth-XDC `Header.HashNoValidator`). On a subnet header this matches
    /// XDC-Subnet `HashNoValidator`: the 15 standard fields, the validators
    /// list, an empty byte string in place of `nextValidators`, and penalties.
    pub fn hash_no_validator(&self) -> B256 {
        if self.subnet_layout {
            // Official HashNoValidator (block.go): 15 standard + validators list
            // + empty byte string + penalties list. Validator and nextValidators
            // are not in this hash.
            let mut p = self.standard_payload(&self.extra_data);
            encode_addr_list(&mut p, &self.validators);
            p.push(alloy_rlp::EMPTY_STRING_CODE);
            encode_addr_list(&mut p, &self.penalties);
            keccak256(list(&p))
        } else {
            keccak256(list(&self.core_payload(&Bytes::new())))
        }
    }
}

impl Encodable for Header {
    fn encode(&self, out: &mut dyn BufMut) {
        out.put_slice(&self.rlp_bytes());
    }
    fn length(&self) -> usize {
        self.rlp_bytes().len()
    }
}

fn is_empty_string(buf: &[u8]) -> bool {
    buf.first() == Some(&alloy_rlp::EMPTY_STRING_CODE)
}

/// Optional hash: the `0x80` placeholder decodes to `None`.
fn opt_hash(buf: &mut &[u8]) -> Result<Option<B256>, RlpError> {
    if is_empty_string(buf) {
        *buf = &buf[1..];
        return Ok(None);
    }
    B256::decode(buf).map(Some)
}

// ponytail: an optional integer cannot tell a `0x80` placeholder from a real
// zero (same as geth), so a leading `None` before a later `Some` decodes as
// `Some(0)`. Real XDC headers never produce that shape.
fn opt_int<T: Decodable>(buf: &mut &[u8]) -> Result<Option<T>, RlpError> {
    T::decode(buf).map(Some)
}

impl Decodable for Header {
    fn decode(buf: &mut &[u8]) -> Result<Self, RlpError> {
        let whole = *buf;
        let h = alloy_rlp::Header::decode(buf)?;
        if !h.list {
            return Err(RlpError::UnexpectedString);
        }
        if buf.len() < h.payload_length {
            return Err(RlpError::InputTooShort);
        }
        let (payload, rest) = buf.split_at(h.payload_length);
        *buf = rest;
        let item = &whole[..whole.len() - buf.len()];

        // Both layouts can re-encode identically when the three XDPoS fields
        // are `Bytes` and happen to look like Ethereum optional ints/hashes
        // (Cancun: baseFee, withdrawalsRoot, blob gas, …). If both match,
        // a short `extraData` is the Ethereum layout; a vanity+seal is XDC
        // (#1350).
        let xdc = decode_payload(payload, HeaderLayout::Xdc)
            .ok()
            .filter(|hd| hd.rlp_bytes() == item);
        let eth = decode_payload(payload, HeaderLayout::Ethereum)
            .ok()
            .filter(|hd| hd.rlp_bytes() == item);
        match (xdc, eth) {
            (Some(_), Some(eth)) if eth.extra_data.len() < 32 + 65 => Ok(eth),
            // #1463: a Cancun header with a vanity+signer+seal extraData (the Hive engine
            // genesis) also re-encodes as XDC. Its XDC `validator` would be the 32-byte
            // withdrawals root; a real XDC `validator` is empty or a 65-byte signature.
            (Some(xdc), Some(eth))
                if xdc.validator.len() == 32 && eth.withdrawals_hash.is_some() =>
            {
                Ok(eth)
            }
            (Some(xdc), Some(_)) => Ok(xdc),
            (Some(xdc), None) => Ok(xdc),
            (None, Some(eth)) => Ok(eth),
            (None, None) => Err(RlpError::Custom("non-canonical header encoding")),
        }
    }
}

/// The RLP tail of a header. `Header::decode` only tries [`HeaderLayout::Xdc`] and
/// [`HeaderLayout::Ethereum`], so a subnet header is decoded with [`Header::decode_as`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HeaderLayout {
    #[default]
    Xdc,
    Ethereum,
    XdcSubnet,
}

/// Packed 20-byte addresses as an official `[]common.Address` RLP list (empty list `0xc0`).
pub(crate) fn encode_addr_list(out: &mut Vec<u8>, packed: &[u8]) {
    let mut payload = Vec::new();
    for chunk in packed.chunks_exact(Address::len_bytes()) {
        Address::from_slice(chunk).encode(&mut payload);
    }
    out.extend_from_slice(&list(&payload));
}

fn decode_addr_list(p: &mut &[u8]) -> Result<Bytes, RlpError> {
    let h = alloy_rlp::Header::decode(p)?;
    if !h.list {
        return Err(RlpError::UnexpectedString);
    }
    if p.len() < h.payload_length {
        return Err(RlpError::InputTooShort);
    }
    let (payload, rest) = p.split_at(h.payload_length);
    *p = rest;
    let q = &mut &*payload;
    let mut out = Vec::new();
    while !q.is_empty() {
        let a = Address::decode(q)?;
        out.extend_from_slice(a.as_slice());
    }
    Ok(Bytes::from(out))
}

fn decode_payload(payload: &[u8], layout: HeaderLayout) -> Result<Header, RlpError> {
    let p = &mut &*payload;
    let mut hd = Header {
        parent_hash: Decodable::decode(p)?,
        uncle_hash: Decodable::decode(p)?,
        coinbase: Decodable::decode(p)?,
        state_root: Decodable::decode(p)?,
        tx_root: Decodable::decode(p)?,
        receipt_root: Decodable::decode(p)?,
        bloom: Decodable::decode(p)?,
        difficulty: Decodable::decode(p)?,
        number: Decodable::decode(p)?,
        gas_limit: Decodable::decode(p)?,
        gas_used: Decodable::decode(p)?,
        timestamp: Decodable::decode(p)?,
        extra_data: Decodable::decode(p)?,
        mix_digest: Decodable::decode(p)?,
        nonce: BlockNonce(Decodable::decode(p)?),
        ethereum_layout: layout == HeaderLayout::Ethereum,
        subnet_layout: layout == HeaderLayout::XdcSubnet,
        ..Default::default()
    };
    match layout {
        HeaderLayout::Ethereum => {}
        HeaderLayout::Xdc => {
            hd.validators = Decodable::decode(p)?;
            hd.validator = Decodable::decode(p)?;
            hd.penalties = Decodable::decode(p)?;
        }
        HeaderLayout::XdcSubnet => {
            hd.validator = Decodable::decode(p)?;
            hd.validators = decode_addr_list(p)?;
            hd.next_validators = decode_addr_list(p)?;
            hd.penalties = decode_addr_list(p)?;
        }
    }
    if !p.is_empty() {
        hd.base_fee = opt_int(p)?;
    }
    if !p.is_empty() {
        hd.withdrawals_hash = opt_hash(p)?;
    }
    if !p.is_empty() {
        hd.blob_gas_used = opt_int(p)?;
    }
    if !p.is_empty() {
        hd.excess_blob_gas = opt_int(p)?;
    }
    if !p.is_empty() {
        hd.parent_beacon_root = opt_hash(p)?;
    }
    if !p.is_empty() {
        hd.requests_hash = opt_hash(p)?;
    }
    if !p.is_empty() {
        hd.block_access_list_hash = opt_hash(p)?;
    }
    if !p.is_empty() {
        hd.slot_number = opt_int(p)?;
    }
    if !p.is_empty() {
        return Err(RlpError::ListLengthMismatch {
            expected: 0,
            got: p.len(),
        });
    }
    Ok(hd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::b256;

    fn sample() -> Header {
        Header {
            parent_hash: b256!("1111111111111111111111111111111111111111111111111111111111111111"),
            difficulty: U256::from(1),
            number: 7,
            gas_limit: 4_712_388,
            timestamp: 0x5d02164f,
            extra_data: Bytes::from_static(&[0xaa; 97]),
            nonce: BlockNonce::from_u64(0x0102),
            validators: Bytes::from_static(&[1, 2, 3]),
            penalties: Bytes::from_static(&[9]),
            ..Default::default()
        }
    }

    /// Top-level items of the encoded header (every field is a byte string).
    fn items(h: &Header) -> Vec<Bytes> {
        let mut out = Vec::new();
        h.encode(&mut out);
        let mut s = out.as_slice();
        let v = Vec::<Bytes>::decode(&mut s).unwrap();
        assert!(s.is_empty());
        v
    }

    #[test]
    fn xdpos_fields_always_encoded() {
        // 15 standard + validators, validator, penalties; validator is empty.
        let it = items(&sample());
        assert_eq!(it.len(), 18);
        assert!(it[16].is_empty());
        assert_eq!(it[14].as_ref(), &[0, 0, 0, 0, 0, 0, 1, 2]);
        // A fully empty header still has the three XDPoS items.
        assert_eq!(items(&Header::default()).len(), 18);
    }

    #[test]
    fn optional_fields_trail_from_the_end() {
        let mut h = sample();
        h.base_fee = Some(U256::from(1_000_000_000u64));
        assert_eq!(items(&h).len(), 19);

        // A later field forces placeholders (0x80) for the earlier None ones.
        h.blob_gas_used = Some(5);
        let it = items(&h);
        assert_eq!(it.len(), 21);
        assert!(it[19].is_empty(), "withdrawals_hash placeholder");
        assert_eq!(it[20].as_ref(), &[5]);

        // Only the last field set: all seven before it are placeholders.
        let mut h = sample();
        h.slot_number = Some(3);
        let it = items(&h);
        assert_eq!(it.len(), 26);
        assert!(it[18..25].iter().all(|b| b.is_empty()));
    }

    #[test]
    fn round_trip() {
        let mut h = sample();
        for step in 0..=8 {
            // Grow the header one trailing field at a time.
            match step {
                1 => h.base_fee = Some(U256::from(1_000_000_000u64)),
                2 => h.withdrawals_hash = Some(B256::repeat_byte(2)),
                3 => h.blob_gas_used = Some(10),
                4 => h.excess_blob_gas = Some(20),
                5 => h.parent_beacon_root = Some(B256::ZERO),
                6 => h.requests_hash = Some(B256::repeat_byte(6)),
                7 => h.block_access_list_hash = Some(B256::repeat_byte(7)),
                8 => h.slot_number = Some(99),
                _ => {}
            }
            let mut out = Vec::new();
            h.encode(&mut out);
            assert_eq!(out.len(), h.length());
            let back = Header::decode(&mut out.as_slice()).unwrap();
            assert_eq!(back, h, "step {step}");
            assert_eq!(back.hash(), h.hash());
        }
    }

    #[test]
    fn hash_no_validator_ignores_validator_and_optionals() {
        let h = sample();
        // Empty validator and no optionals: both hashes cover the same 18 items.
        assert_eq!(h.hash(), h.hash_no_validator());
        let mut signed = h.clone();
        signed.validator = Bytes::from_static(&[0xde; 65]);
        assert_ne!(signed.hash(), h.hash());
        assert_eq!(signed.hash_no_validator(), h.hash_no_validator());
        signed.base_fee = Some(U256::from(1));
        assert_eq!(signed.hash_no_validator(), h.hash_no_validator());
    }

    #[test]
    fn ethereum_layout_omits_xdpos_fields_and_round_trips() {
        let mut h = sample();
        h.ethereum_layout = true;
        h.validators = Bytes::new();
        h.validator = Bytes::new();
        h.penalties = Bytes::new();
        h.base_fee = Some(U256::from(7));
        assert_eq!(items(&h).len(), 16);
        let mut enc = Vec::new();
        h.encode(&mut enc);
        let back = Header::decode(&mut enc.as_slice()).unwrap();
        assert!(back.ethereum_layout);
        assert_eq!(back.hash(), h.hash());
        assert_eq!(back.base_fee, Some(U256::from(7)));
    }

    /// First header of the Hive rpc-compat `chain.rlp` (15 Nov 2026 campaign).
    #[test]
    fn hive_ethereum_header_decodes_and_reencodes() {
        const RAW: &[u8] = &[
            0xf9, 0x01, 0xf7, 0xa0, 0x20, 0x2f, 0x4e, 0xff, 0x9f, 0x2f, 0x94, 0x47, 0xe4, 0x97,
            0x28, 0x0d, 0x37, 0xec, 0xa3, 0x04, 0xec, 0x07, 0x50, 0x91, 0xbc, 0x3c, 0x69, 0x4f,
            0x88, 0x7c, 0xfe, 0x06, 0x7f, 0x9c, 0xd4, 0x3f, 0xa0, 0x1d, 0xcc, 0x4d, 0xe8, 0xde,
            0xc7, 0x5d, 0x7a, 0xab, 0x85, 0xb5, 0x67, 0xb6, 0xcc, 0xd4, 0x1a, 0xd3, 0x12, 0x45,
            0x1b, 0x94, 0x8a, 0x74, 0x13, 0xf0, 0xa1, 0x42, 0xfd, 0x40, 0xd4, 0x93, 0x47, 0x94,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xa0, 0x4d, 0xbb, 0x60, 0x48, 0x0e, 0x7e, 0xd3,
            0x70, 0xac, 0x5a, 0xb4, 0x6a, 0x6f, 0x9c, 0xd4, 0xf1, 0x97, 0x8e, 0xb4, 0x21, 0xa2,
            0x80, 0xa2, 0x02, 0xf2, 0x2d, 0x2e, 0xd0, 0xfd, 0x04, 0xc8, 0x47, 0xa0, 0xe5, 0x92,
            0x76, 0xe8, 0x36, 0xdb, 0x85, 0x6f, 0x91, 0x37, 0xc2, 0x47, 0xad, 0xd7, 0x33, 0x38,
            0x79, 0xb9, 0x8b, 0xdf, 0x82, 0xdb, 0x67, 0xc4, 0x0d, 0x25, 0x91, 0x4f, 0xa0, 0xab,
            0x8e, 0x48, 0xa0, 0x99, 0x56, 0xfd, 0x11, 0x33, 0x79, 0x2c, 0x6b, 0x29, 0x8e, 0x55,
            0x8c, 0x04, 0x9a, 0xdd, 0xef, 0x0d, 0xab, 0xba, 0x18, 0xa4, 0x40, 0x9d, 0x91, 0xae,
            0xf8, 0x8a, 0x31, 0x5c, 0x62, 0x0a, 0x40, 0xb9, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x83, 0x02, 0x00, 0x00, 0x01, 0x84, 0x05, 0xf5, 0xe1, 0x00, 0x83, 0x05, 0x27, 0xeb,
            0x0a, 0x80, 0xa0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x88, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00,
        ];
        let back = Header::decode(&mut &RAW[..]).expect("decode hive header");
        assert!(back.ethereum_layout);
        let mut enc = Vec::new();
        back.encode(&mut enc);
        assert_eq!(enc, RAW);
        assert_ne!(back.number, 0);
    }

    /// #1463: the Hive engine-cancun genesis has a 117-byte clique extraData, so both layouts
    /// re-encode its header; it must decode as Ethereum (else the stored parent's base fee is
    /// misread and block 1 is INVALID "invalid base fee: want 0"), and an XDC header with a
    /// 65-byte validator and the same field count stays XDC.
    #[test]
    fn a_cancun_header_with_a_long_extra_is_ethereum_layout() {
        let eth = Header {
            gas_limit: 0x2fefd8,
            extra_data: Bytes::from(vec![0x11; 32 + 20 + 65]),
            base_fee: Some(U256::from(1_000_000_000u64)),
            withdrawals_hash: Some(B256::repeat_byte(0x56)),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_root: Some(B256::ZERO),
            ethereum_layout: true,
            ..Default::default()
        };
        let raw = eth.rlp_bytes();
        let back = Header::decode(&mut &raw[..]).unwrap();
        assert!(back.ethereum_layout);
        assert_eq!(back.base_fee, eth.base_fee);
        assert_eq!(back.hash(), eth.hash());

        let xdc = Header {
            extra_data: Bytes::from(vec![0x22; 32 + 65]),
            validators: Bytes::from(vec![0x33; 20]),
            validator: Bytes::from(vec![0x44; 65]),
            penalties: Bytes::new(),
            base_fee: Some(U256::from(12_500_000_000u64)),
            ..Default::default()
        };
        let raw = xdc.rlp_bytes();
        let back = Header::decode(&mut &raw[..]).unwrap();
        assert!(!back.ethereum_layout);
        assert_eq!(back.validator, xdc.validator);
    }

    #[test]
    fn hive_cancun_header_is_ethereum_layout() {
        // Both layouts re-encode identically for this Cancun header; short extraData
        // must pick the Ethereum layout so the body can carry withdrawals (#1350).
        const RAW: &[u8] = include_bytes!("fixtures/hive-cancun-header.rlp");
        let back = Header::decode(&mut &RAW[..]).expect("decode hive cancun header");
        assert!(back.ethereum_layout);
        assert_eq!(back.number, 42);
        assert!(back.blob_gas_used.is_some());
        assert!(back.parent_beacon_root.is_some());
        let mut enc = Vec::new();
        back.encode(&mut enc);
        assert_eq!(enc, RAW);
    }

    fn addr(n: u8) -> Bytes {
        Bytes::from(Address::repeat_byte(n).to_vec())
    }

    fn subnet_sample() -> Header {
        Header {
            parent_hash: b256!("1111111111111111111111111111111111111111111111111111111111111111"),
            difficulty: U256::from(1),
            number: 90,
            gas_limit: 4_712_388,
            timestamp: 0x6a9368ff,
            extra_data: Bytes::from_static(&[0xaa; 32]),
            nonce: BlockNonce::from_u64(0),
            validator: Bytes::from_static(&[0xbb; 65]),
            validators: addr(1),
            next_validators: addr(2),
            penalties: addr(3),
            subnet_layout: true,
            ..Default::default()
        }
    }

    #[test]
    fn subnet_headers_round_trip() {
        let h = subnet_sample();
        let mut out = Vec::new();
        h.encode(&mut out);
        assert_eq!(out.len(), h.length());
        assert!(
            Header::decode(&mut out.as_slice()).is_err(),
            "default decode stays XDC/Ethereum"
        );
        let back = Header::decode_as(&mut out.as_slice(), HeaderLayout::XdcSubnet).unwrap();
        assert_eq!(back, h);
        assert_eq!(back.hash(), h.hash());
        assert_eq!(back.next_validators, addr(2));
        assert_eq!(back.validators, addr(1));
        assert_eq!(back.penalties, addr(3));
        assert_eq!(back.validator.len(), 65);
    }

    #[test]
    fn subnet_hash_no_validator_drops_validator_and_next_validators() {
        let h = subnet_sample();
        let mut cleared = h.clone();
        cleared.validator = Bytes::new();
        cleared.next_validators = Bytes::new();
        assert_eq!(h.hash_no_validator(), cleared.hash_no_validator());
        assert_ne!(h.hash(), h.hash_no_validator());
        assert_ne!(
            h.hash(),
            cleared.hash(),
            "full hash still covers nextValidators"
        );
        // Same validators and penalties, different nextValidators: HashNoValidator matches.
        let mut other = h.clone();
        other.next_validators = addr(9);
        other.validator = Bytes::from_static(&[0xcc; 65]);
        assert_eq!(h.hash_no_validator(), other.hash_no_validator());
        assert_ne!(h.hash(), other.hash());
    }

    #[test]
    fn subnet_and_xdc_layouts_do_not_share_a_hash() {
        let s = subnet_sample();
        let mut x = s.clone();
        x.subnet_layout = false;
        x.next_validators = Bytes::new();
        assert_ne!(s.hash(), x.hash());
        let mut out = Vec::new();
        s.encode(&mut out);
        assert!(Header::decode_as(&mut out.as_slice(), HeaderLayout::Xdc).is_err());
    }

    #[test]
    fn empty_subnet_address_lists_are_empty_rlp_lists() {
        let h = Header {
            subnet_layout: true,
            number: 0,
            ..Default::default()
        };
        let mut out = Vec::new();
        h.encode(&mut out);
        // payload starts after the list prefix; last four items: validator 0x80,
        // then three empty lists 0xc0.
        assert!(out.ends_with(&[0x80, 0xc0, 0xc0, 0xc0]), "{out:x?}");
        let back = Header::decode_as(&mut out.as_slice(), HeaderLayout::XdcSubnet).unwrap();
        assert_eq!(back, h);
    }

    #[test]
    fn decode_spec_uses_the_subnet_layout_only_when_asked() {
        let h = subnet_sample();
        let raw = h.rlp_bytes();
        assert!(Header::decode(&mut raw.as_slice()).is_err());
        assert!(Header::decode_spec(&mut raw.as_slice(), false).is_err());
        let back = Header::decode_spec(&mut raw.as_slice(), true).unwrap();
        assert_eq!(back, h);
        assert!(back.subnet_layout);
    }

    #[test]
    fn official_subnet_sig_hash_is_not_hash_no_validator() {
        let h = subnet_sample();
        assert_ne!(h.v2_sig_hash(), h.hash_no_validator());
        // Changing nextValidators leaves the official digest unchanged.
        let mut other = h.clone();
        other.next_validators = alloy_primitives::Bytes::from(vec![7u8; 20]);
        assert_eq!(h.v2_sig_hash(), other.v2_sig_hash());
        // Changing validator (the signature) also leaves it unchanged.
        let mut signed = h.clone();
        signed.validator = alloy_primitives::Bytes::from(vec![1u8; 65]);
        assert_eq!(h.v2_sig_hash(), signed.v2_sig_hash());
        // Changing penalties changes it.
        let mut pens = h.clone();
        pens.penalties = alloy_primitives::Bytes::from(vec![9u8; 20]);
        assert_ne!(h.v2_sig_hash(), pens.v2_sig_hash());
    }

    #[test]
    fn mainnet_headers_still_decode_through_the_default_path() {
        let h = Header {
            number: 1,
            ..Default::default()
        };
        let raw = h.rlp_bytes();
        let a = Header::decode(&mut raw.as_slice()).unwrap();
        let b = Header::decode_spec(&mut raw.as_slice(), false).unwrap();
        assert_eq!(a, b);
        assert_eq!(a.hash(), h.hash());
        assert!(!a.subnet_layout);
    }
}

/// An immutable header with its hash and RLP length computed once (issue #480). `Header::hash`
/// and `Encodable::length` encode the whole header again on every call; code that asks for
/// either more than once (import, peer header batches, RPC) seals the header first. There is no
/// `&mut` access: changing a header means `into_inner`, edit, `seal` again, so a stale cached
/// hash cannot exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedHeader {
    header: Header,
    hash: B256,
    len: usize,
}

impl SealedHeader {
    /// Encodes once; the hash and length come from that one encoding.
    pub fn seal(header: Header) -> Self {
        let rlp = header.rlp_bytes();
        Self {
            hash: keccak256(&rlp),
            len: rlp.len(),
            header,
        }
    }

    /// The cached `keccak256` of the RLP encoding; equal to `Header::hash`.
    pub fn hash(&self) -> B256 {
        self.hash
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn into_inner(self) -> Header {
        self.header
    }
}

impl From<Header> for SealedHeader {
    fn from(h: Header) -> Self {
        Self::seal(h)
    }
}

impl std::ops::Deref for SealedHeader {
    type Target = Header;
    fn deref(&self) -> &Header {
        &self.header
    }
}

impl Encodable for SealedHeader {
    fn encode(&self, out: &mut dyn BufMut) {
        self.header.encode(out);
    }
    fn length(&self) -> usize {
        self.len
    }
}

#[cfg(test)]
mod sealed_tests {
    use super::*;

    #[test]
    fn sealed_header_caches_the_same_hash_and_length() {
        let mut h = Header {
            number: 7,
            extra_data: Bytes::from_static(&[1, 2, 3]),
            ..Default::default()
        };
        h.base_fee = Some(alloy_primitives::U256::from(1));
        let s = SealedHeader::seal(h.clone());
        assert_eq!(s.hash(), h.hash());
        assert_eq!(s.length(), h.length());
        let mut out = vec![];
        s.encode(&mut out);
        assert_eq!(out.len(), s.length());
        assert_eq!(s.number, 7);
        let mut back = s.into_inner();
        back.number = 8;
        assert_ne!(SealedHeader::seal(back).hash(), h.hash());
    }
}
