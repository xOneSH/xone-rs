//! `HeaderVerifier::verify` on a header and parent built from the input, on a V1 chain (Mainnet) and a V2
//! chain (Apothem), with V1 and V2 contexts that carry masternode lists built from the same input. The
//! numbers sit around the fork blocks, and the header is linked to its parent when the flag says so, so the
//! checks past the parent link run (extra data and seal lengths, epoch switch lists, penalties, timestamps).
//! Both headers round-trip through RLP. An accepted header is linked to its parent and uses the
//! matching V1/V2 context; typed refusals match the header that produced them. Nothing may panic.
#![no_main]
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::Decodable;
use libfuzzer_sys::fuzz_target;
use xone_chainspec::Network;
use xone_consensus::verify::{Context, HeaderError, HeaderVerifier, V1Context, V2Context};
use xone_primitives::Header;

struct R<'a>(&'a [u8]);
impl R<'_> {
    fn u8(&mut self) -> u8 {
        let (b, rest) = self.0.split_first().map_or((0, &[][..]), |(b, r)| (*b, r));
        self.0 = rest;
        b
    }
    fn u64(&mut self) -> u64 {
        (0..8).fold(0, |a, _| (a << 8) | u64::from(self.u8()))
    }
    fn bytes(&mut self, max: usize) -> Bytes {
        let n = usize::from(self.u8()) * max / 255;
        let n = n.min(self.0.len());
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Bytes::copy_from_slice(a)
    }
    fn b256(&mut self) -> B256 {
        B256::repeat_byte(self.u8())
    }
    fn addrs(&mut self) -> Vec<Address> {
        (0..self.u8() % 6)
            .map(|_| Address::repeat_byte(self.u8() % 8))
            .collect()
    }
    fn header(&mut self, number: u64) -> Header {
        Header {
            parent_hash: self.b256(),
            coinbase: Address::repeat_byte(self.u8() % 8),
            difficulty: U256::from(self.u8() % 4),
            number,
            gas_limit: self.u64() % (1 << 33),
            gas_used: self.u64() % (1 << 33),
            timestamp: self.u64() % (1 << 33),
            extra_data: self.bytes(400),
            validators: self.bytes(200),
            validator: self.bytes(100),
            penalties: self.bytes(100),
            base_fee: (self.u8() & 1 == 1).then(|| U256::from(self.u64() % (1 << 40))),
            ..Header::default()
        }
    }
}

fuzz_target!(|data: &[u8]| {
    let mut r = R(data);
    let flags = r.u8();
    let near = [0, 1, 899, 900, 901, 1800];
    let base = [0u64, 3_000_000, 56_828_700, 80_370_000, 85_000_000][usize::from(flags >> 4) % 5];
    let number = base + near[usize::from(flags >> 1) % near.len()] + 1;
    let parent = r.header(number - 1);
    let mut h = r.header(number);
    if flags & 1 != 0 {
        h.parent_hash = parent.hash();
    }
    let now = r.u64() % (1 << 33);
    let v1 = V1Context {
        masternodes: r.addrs(),
        parent_masternodes: r.addrs(),
        signers: r.addrs(),
        checkpoint_signers: r.addrs(),
        checkpoint: (r.u8() & 1 == 1).then(|| r.header(number - number % 900)),
    };
    let v2 = V2Context {
        masternodes: r.addrs(),
        penalties: r.addrs(),
        parent_masternodes: (r.u8() & 1 == 1).then(|| r.addrs()),
        parent_epoch_switch: r.u64() % (1 << 27),
        next_validators: r.addrs(),
        pq_keys: Default::default(),
    };
    // the XDC header (validators, validator, penalties, optional base fee) round-trips through RLP.
    // Bytes, not fields: empty XDPoS fields re-encode the same as Ethereum optional fields.
    for x in [&parent, &h] {
        let rlp = alloy_rlp::encode(x);
        let back = Header::decode(&mut rlp.as_slice()).expect("own encoding decodes");
        assert_eq!(alloy_rlp::encode(&back), rlp);
    }
    for net in [Network::Mainnet, Network::Apothem] {
        let spec = net.spec();
        let v = HeaderVerifier::new(&spec);
        for ctx in [Context::V1(Box::new(v1.clone())), Context::V2(v2.clone())] {
            match v.verify(&h, &parent, now, &ctx) {
                Ok(()) => {
                    // an accepted header passed the parent link and used the matching context
                    assert_ne!(h.number, 0);
                    assert_eq!(parent.number.checked_add(1), Some(h.number));
                    assert_eq!(parent.hash(), h.parent_hash);
                    assert_eq!(v.is_v2(h.number), matches!(ctx, Context::V2(_)));
                }
                Err(HeaderError::Genesis) => assert_eq!(h.number, 0),
                Err(HeaderError::UnknownAncestor(n)) => {
                    assert_eq!(n, h.number - 1);
                    assert!(parent.number != h.number - 1 || parent.hash() != h.parent_hash);
                }
                Err(HeaderError::WrongContext(n)) => {
                    assert_eq!(n, h.number);
                    assert_ne!(v.is_v2(h.number), matches!(ctx, Context::V2(_)));
                }
                Err(HeaderError::FutureBlock { time, now: clock }) => assert!(time > clock),
                Err(HeaderError::InvalidTimestamp {
                    time,
                    parent: p,
                    period,
                }) => {
                    assert_eq!((time, p), (h.timestamp, parent.timestamp));
                    assert!(p.wrapping_add(period) > time);
                }
                Err(_) => {}
            }
        }
    }
});
