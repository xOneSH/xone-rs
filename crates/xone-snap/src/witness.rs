//! xpre/2 witness-hash protocol (#1197): request and serve the node hashes of a
//! block execution witness (issue #467), then fetch the advertised node bodies.
//!
//! Codes 0 and 1 remain xpre/1 preimages. Codes 2 and 3 are GetBlockWitnessHashes
//! and BlockWitnessHashes. Unknown blocks are refused. Hashes are sorted. A rate
//! and size limit apply.

use std::collections::BTreeMap;

use alloy_primitives::{Bytes, B256};
use alloy_rlp::{RlpDecodable, RlpEncodable};

use crate::codec::{CodecError, MAX_MESSAGE, MAX_REQUEST_ITEMS};

pub const GET_BLOCK_WITNESS_HASHES: u64 = 0x02;
pub const BLOCK_WITNESS_HASHES: u64 = 0x03;
pub const MAX_WITNESS_HASHES: usize = 4096;
/// Requests of one peer in a 1-second window.
pub const RATE: usize = 8;
/// Peers tracked in `hits` before past-window entries are dropped (#1630).
const MAX_HIT_PEERS: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct GetBlockWitnessHashes {
    pub id: u64,
    pub hash: B256,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct BlockWitnessHashes {
    pub id: u64,
    pub hash: B256,
    pub hashes: Vec<B256>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Get(GetBlockWitnessHashes),
    Answer(BlockWitnessHashes),
}

impl Message {
    pub fn code(&self) -> u64 {
        match self {
            Self::Get(_) => GET_BLOCK_WITNESS_HASHES,
            Self::Answer(_) => BLOCK_WITNESS_HASHES,
        }
    }

    pub fn id(&self) -> u64 {
        match self {
            Self::Get(m) => m.id,
            Self::Answer(m) => m.id,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Self::Get(m) => alloy_rlp::encode(m),
            Self::Answer(m) => alloy_rlp::encode(m),
        }
    }

    pub fn decode(code: u64, body: &[u8]) -> Result<Self, CodecError> {
        if body.len() > MAX_MESSAGE {
            return Err(CodecError::TooLarge(body.len()));
        }
        Ok(match code {
            GET_BLOCK_WITNESS_HASHES => Self::Get(alloy_rlp::decode_exact(body)?),
            BLOCK_WITNESS_HASHES => {
                let m: BlockWitnessHashes = alloy_rlp::decode_exact(body)?;
                if m.hashes.len() > MAX_WITNESS_HASHES {
                    return Err(CodecError::TooMany {
                        what: "hashes",
                        len: m.hashes.len(),
                        max: MAX_WITNESS_HASHES,
                    });
                }
                Self::Answer(m)
            }
            c => return Err(CodecError::UnknownCode(c)),
        })
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("unknown block {0}")]
    Unknown(B256),
    #[error("oversized request: {0} items (max {MAX_REQUEST_ITEMS})")]
    Oversized(usize),
    #[error("rate limit")]
    RateLimit,
}

/// Blocks the server holds a witness for: advertised hashes and the node bodies they name.
#[derive(Default)]
pub struct Server {
    blocks: BTreeMap<B256, (Vec<B256>, BTreeMap<B256, Bytes>)>,
    /// `(peer, window_start_ms)` hits in the current window.
    hits: BTreeMap<u64, (u64, usize)>,
}

impl Server {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, block: B256, hashes: Vec<B256>, nodes: BTreeMap<B256, Bytes>) {
        let mut hashes = hashes;
        hashes.sort();
        hashes.dedup();
        self.blocks.insert(block, (hashes, nodes));
    }

    pub fn serve(
        &mut self,
        peer: u64,
        now_ms: u64,
        req: &GetBlockWitnessHashes,
    ) -> Result<BlockWitnessHashes, Error> {
        let window = now_ms / 1000;
        // entries of past windows hold nothing; drop them before the map grows (#1630)
        if !self.hits.contains_key(&peer) && self.hits.len() >= MAX_HIT_PEERS {
            self.hits.retain(|_, (w, _)| *w == window);
        }
        let e = self.hits.entry(peer).or_insert((window, 0));
        if e.0 != window {
            *e = (window, 0);
        }
        if e.1 >= RATE {
            return Err(Error::RateLimit);
        }
        e.1 += 1;
        let (hashes, _) = self.blocks.get(&req.hash).ok_or(Error::Unknown(req.hash))?;
        Ok(BlockWitnessHashes {
            id: req.id,
            hash: req.hash,
            hashes: hashes.clone(),
        })
    }

    /// Later request: the node bodies of previously advertised hashes.
    pub fn nodes(&self, hashes: &[B256]) -> Result<Vec<Bytes>, Error> {
        if hashes.len() > MAX_REQUEST_ITEMS {
            return Err(Error::Oversized(hashes.len()));
        }
        let mut out = Vec::new();
        for h in hashes {
            for (_, nodes) in self.blocks.values() {
                if let Some(b) = nodes.get(h) {
                    out.push(b.clone());
                    break;
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::keccak256;

    fn recs(n: u8) -> (Vec<B256>, BTreeMap<B256, Bytes>, B256) {
        let block = B256::repeat_byte(n);
        let body = Bytes::from(vec![n, n + 1, n + 2]);
        let h = keccak256(&body);
        let mut nodes = BTreeMap::new();
        nodes.insert(h, body);
        (vec![h], nodes, block)
    }

    /// #1630: requests from 5000 peer keys in different seconds keep `hits` bounded.
    #[test]
    fn hits_stay_bounded_across_windows() {
        let mut s = Server::new();
        let req = GetBlockWitnessHashes {
            id: 1,
            hash: B256::ZERO,
        };
        for p in 0..5000u64 {
            let _ = s.serve(p, p * 1000, &req);
            assert!(s.hits.len() <= MAX_HIT_PEERS, "{} at {p}", s.hits.len());
        }
    }

    #[test]
    fn request_ids_are_echoed() {
        let mut s = Server::new();
        let (hashes, nodes, block) = recs(1);
        s.insert(block, hashes, nodes);
        let a = s
            .serve(
                1,
                0,
                &GetBlockWitnessHashes {
                    id: 99,
                    hash: block,
                },
            )
            .unwrap();
        assert_eq!(a.id, 99);
        assert_eq!(a.hash, block);
        let m = Message::Answer(a.clone());
        let back = Message::decode(m.code(), &m.encode()).unwrap();
        assert_eq!(back, Message::Answer(a));
        assert_eq!(back.id(), 99);
    }

    #[test]
    fn hashes_are_deterministic() {
        let mut s = Server::new();
        let block = B256::repeat_byte(2);
        let a = keccak256(b"a");
        let b = keccak256(b"b");
        let mut nodes = BTreeMap::new();
        nodes.insert(b, Bytes::from_static(b"b"));
        nodes.insert(a, Bytes::from_static(b"a"));
        s.insert(block, vec![b, a], nodes);
        let first = s
            .serve(1, 0, &GetBlockWitnessHashes { id: 1, hash: block })
            .unwrap()
            .hashes;
        let second = s
            .serve(1, 10, &GetBlockWitnessHashes { id: 2, hash: block })
            .unwrap()
            .hashes;
        assert_eq!(first, second);
        let mut sorted = first.clone();
        sorted.sort();
        assert_eq!(first, sorted);
    }

    #[test]
    fn unknown_blocks_are_refused() {
        let mut s = Server::new();
        let h = B256::repeat_byte(9);
        match s.serve(1, 0, &GetBlockWitnessHashes { id: 1, hash: h }) {
            Err(Error::Unknown(x)) if x == h => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn oversized_node_requests_are_refused() {
        let s = Server::new();
        let too = vec![B256::ZERO; MAX_REQUEST_ITEMS + 1];
        match s.nodes(&too) {
            Err(Error::Oversized(n)) if n == MAX_REQUEST_ITEMS + 1 => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rate_limits_are_enforced() {
        let mut s = Server::new();
        let (hashes, nodes, block) = recs(3);
        s.insert(block, hashes, nodes);
        let req = GetBlockWitnessHashes { id: 1, hash: block };
        for i in 0..RATE {
            assert!(s.serve(7, 500, &req).is_ok(), "req {i}");
        }
        assert_eq!(s.serve(7, 999, &req), Err(Error::RateLimit));
        // a new window allows another request
        assert!(s.serve(7, 1000, &req).is_ok());
        // a different peer is not charged
        assert!(s.serve(8, 999, &req).is_ok());
    }

    #[test]
    fn advertised_node_data_is_retrieved_later() {
        let mut s = Server::new();
        let (hashes, nodes, block) = recs(4);
        let want = nodes[&hashes[0]].clone();
        s.insert(block, hashes.clone(), nodes);
        let a = s
            .serve(1, 0, &GetBlockWitnessHashes { id: 3, hash: block })
            .unwrap();
        assert_eq!(a.hashes, hashes);
        let got = s.nodes(&a.hashes).unwrap();
        assert_eq!(got, vec![want]);
    }
}
