//! LES/2 client and server for on-demand account and storage proofs (#1198).
//!
//! A proof that does not verify against the pinned root, or a history the peer does
//! not hold, is [`Outcome::Unavailable`]. A verified exclusion is [`Outcome::Empty`].
//! The two are never confused.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::{RlpDecodable, RlpEncodable};
use alloy_trie::{proof::verify_proof, Nibbles};
use xone_state::{
    trie::{account_proof, storage_proof},
    Account,
};

use crate::codec::{CodecError, MAX_MESSAGE};

/// Official `les/2` message count (geth `les/protocol.go` `ProtocolLengths`).
pub const LES_CODES: u64 = 22;
pub const VERSION: u64 = 2;
pub const GET_PROOFS: u64 = 0x0f;
pub const PROOFS: u64 = 0x10;
pub const MAX_PROOFS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct ProofReq {
    /// Block hash whose state is requested.
    pub block: B256,
    /// `keccak(address)` of the account.
    pub acc: B256,
    /// `keccak(slot)` when this is a storage proof; empty for an account proof.
    pub slot: Bytes,
}

impl ProofReq {
    pub fn account(block: B256, addr: Address) -> Self {
        Self {
            block,
            acc: keccak256(addr),
            slot: Bytes::new(),
        }
    }

    pub fn storage(block: B256, addr: Address, slot: B256) -> Self {
        Self {
            block,
            acc: keccak256(addr),
            slot: Bytes::from(keccak256(slot).as_slice().to_vec()),
        }
    }

    pub fn is_storage(&self) -> bool {
        !self.slot.is_empty()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct GetProofs {
    pub id: u64,
    pub proofs: Vec<ProofReq>,
}

/// One proof: `value` is the account RLP or storage value when present; `nodes` is the
/// Merkle path. Both empty means the history was unavailable (not an empty account).
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Proof {
    pub value: Bytes,
    pub nodes: Vec<Bytes>,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Proofs {
    pub id: u64,
    pub proofs: Vec<Proof>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    Get(GetProofs),
    Answer(Proofs),
}

impl Message {
    pub fn code(&self) -> u64 {
        match self {
            Self::Get(_) => GET_PROOFS,
            Self::Answer(_) => PROOFS,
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
            GET_PROOFS => {
                let m: GetProofs = alloy_rlp::decode_exact(body)?;
                if m.proofs.len() > MAX_PROOFS {
                    return Err(CodecError::TooMany {
                        what: "proofs",
                        len: m.proofs.len(),
                        max: MAX_PROOFS,
                    });
                }
                Self::Get(m)
            }
            PROOFS => Self::Answer(alloy_rlp::decode_exact(body)?),
            c => return Err(CodecError::UnknownCode(c)),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Verified absence of the account or slot.
    Empty,
    /// Verified account RLP (wide balance preserved) or storage value.
    Value(Bytes),
    /// The peer did not hold the history, or the nodes did not verify. Not empty.
    Unavailable,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("wrong state root")]
    BadRoot,
    #[error("request exceeds {MAX_PROOFS} proofs")]
    TooMany,
    #[error("unavailable history")]
    Unavailable,
}

/// State of one block the server can prove against (plain XDC addresses).
#[derive(Clone, Default)]
pub struct BlockState {
    pub root: B256,
    pub accounts: BTreeMap<Address, Account>,
    pub storage: BTreeMap<(Address, B256), U256>,
}

#[derive(Default)]
pub struct Server {
    blocks: BTreeMap<B256, BlockState>,
}

impl Server {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, block: B256, state: BlockState) {
        self.blocks.insert(block, state);
    }

    pub fn serve(&self, req: &GetProofs) -> Result<Proofs, Error> {
        if req.proofs.len() > MAX_PROOFS {
            return Err(Error::TooMany);
        }
        Ok(Proofs {
            id: req.id,
            proofs: req.proofs.iter().map(|p| self.one(p)).collect(),
        })
    }

    fn addr_of(st: &BlockState, acc: B256) -> Option<Address> {
        st.accounts.keys().copied().find(|a| keccak256(a) == acc)
    }

    fn one(&self, p: &ProofReq) -> Proof {
        let Some(st) = self.blocks.get(&p.block) else {
            return Proof {
                value: Bytes::new(),
                nodes: Vec::new(),
            };
        };
        let Some(addr) = Self::addr_of(st, p.acc) else {
            // no preimage: cannot prove this XDC address; not an empty account
            return Proof {
                value: Bytes::new(),
                nodes: Vec::new(),
            };
        };
        let leaves = st.accounts.iter().map(|(a, c)| (keccak256(a), c.clone()));
        if p.is_storage() {
            if p.slot.len() != 32 {
                return Proof {
                    value: Bytes::new(),
                    nodes: Vec::new(),
                };
            }
            let hashed_slot = B256::from_slice(&p.slot);
            let sroot = st
                .accounts
                .get(&addr)
                .map(|a| a.storage_root)
                .unwrap_or(alloy_trie::EMPTY_ROOT_HASH);
            // storage_proof wants a plain slot; we only have keccak(slot).
            let plain = st
                .storage
                .keys()
                .find_map(|(a, s)| (*a == addr && keccak256(s) == hashed_slot).then_some(*s));
            let Some(plain) = plain else {
                // unknown plain slot: unavailable, not empty
                return Proof {
                    value: Bytes::new(),
                    nodes: Vec::new(),
                };
            };
            let slots: Vec<(B256, U256)> = st
                .storage
                .iter()
                .filter(|((a, _), _)| *a == addr)
                .map(|((_, s), v)| (keccak256(s), *v))
                .collect();
            match storage_proof(slots, sroot, plain) {
                Ok((val, nodes)) => Proof {
                    value: if val.is_zero() {
                        Bytes::new()
                    } else {
                        Bytes::from(alloy_rlp::encode(val))
                    },
                    nodes,
                },
                Err(_) => Proof {
                    value: Bytes::new(),
                    nodes: Vec::new(),
                },
            }
        } else {
            match account_proof(leaves, st.root, addr) {
                Ok((acc, nodes)) => Proof {
                    value: acc.map_or_else(Bytes::new, |a| Bytes::from(a.rlp())),
                    nodes,
                },
                Err(_) => Proof {
                    value: Bytes::new(),
                    nodes: Vec::new(),
                },
            }
        }
    }
}

/// Verify a LES account proof against a pinned state root. Empty nodes are unavailable, never
/// empty. A storage proof is made of storage-trie nodes and needs the account's storage root, which
/// the state root alone does not give (#1612): use [`verify_all`] with the account request of the
/// same block and account before it, or [`verify_storage`]. Here it is [`Outcome::Unavailable`].
pub fn verify(root: B256, req: &ProofReq, proof: &Proof) -> Result<Outcome, Error> {
    if req.is_storage() {
        return Ok(Outcome::Unavailable);
    }
    check(root, Nibbles::unpack(req.acc), proof)
}

/// Verify a LES storage proof against the storage root of its account (from a verified account
/// proof) (#1612).
pub fn verify_storage(storage_root: B256, req: &ProofReq, proof: &Proof) -> Result<Outcome, Error> {
    if !req.is_storage() || req.slot.len() != 32 {
        return Ok(Outcome::Unavailable);
    }
    check(
        storage_root,
        Nibbles::unpack(B256::from_slice(&req.slot)),
        proof,
    )
}

fn check(root: B256, key: Nibbles, proof: &Proof) -> Result<Outcome, Error> {
    if proof.nodes.is_empty() {
        return Ok(Outcome::Unavailable);
    }
    let claimed = if proof.value.is_empty() {
        None
    } else {
        Some(proof.value.to_vec())
    };
    match verify_proof(root, key, claimed.clone(), &proof.nodes) {
        Ok(()) => {
            if let Some(v) = claimed {
                Ok(Outcome::Value(Bytes::from(v)))
            } else {
                Ok(Outcome::Empty)
            }
        }
        Err(_) => Err(Error::BadRoot),
    }
}

/// The storage root field of an account RLP `[nonce, balance, storageRoot, codeHash]`.
fn storage_root_of(account_rlp: &[u8]) -> Option<B256> {
    use alloy_rlp::Decodable;
    let mut buf = account_rlp;
    let h = alloy_rlp::Header::decode(&mut buf).ok()?;
    if !h.list {
        return None;
    }
    for _ in 0..2 {
        let item = alloy_rlp::Header::decode(&mut buf).ok()?;
        buf = buf.get(item.payload_length..)?;
    }
    B256::decode(&mut buf).ok()
}

/// Verify every answer of a batch. A storage request is checked against the storage root of a
/// verified account answer for the same block and account earlier in the batch; without one it
/// is [`Outcome::Unavailable`] (#1612).
pub fn verify_all(root: B256, req: &GetProofs, ans: &Proofs) -> Result<Vec<Outcome>, Error> {
    if req.proofs.len() > MAX_PROOFS {
        return Err(Error::TooMany);
    }
    if req.id != ans.id || req.proofs.len() != ans.proofs.len() {
        return Err(Error::Unavailable);
    }
    let mut storage_roots: BTreeMap<(B256, B256), B256> = BTreeMap::new();
    let mut out = Vec::with_capacity(req.proofs.len());
    for (q, p) in req.proofs.iter().zip(&ans.proofs) {
        let o = if q.is_storage() {
            match storage_roots.get(&(q.block, q.acc)) {
                Some(sr) => verify_storage(*sr, q, p)?,
                None => Outcome::Unavailable,
            }
        } else {
            let o = verify(root, q, p)?;
            let sr = match &o {
                Outcome::Value(v) => Some(storage_root_of(v).ok_or(Error::BadRoot)?),
                Outcome::Empty => Some(alloy_trie::EMPTY_ROOT_HASH),
                Outcome::Unavailable => None,
            };
            if let Some(sr) = sr {
                storage_roots.insert((q.block, q.acc), sr);
            }
            o
        };
        out.push(o);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::U256;
    use xone_state::trie::{account_proof, state_root_hashed};

    fn acc(n: u8, bal: u64) -> Account {
        Account {
            nonce: u64::from(n),
            balance: xone_primitives::WideBalance::from(U256::from(bal)),
            storage_root: alloy_trie::EMPTY_ROOT_HASH,
            code_hash: keccak256([]),
        }
    }

    #[test]
    fn negotiation_picks_les2() {
        // the cap is advertised as les/2 with the official code count
        assert_eq!(VERSION, 2);
        assert_eq!(LES_CODES, 22);
        assert_eq!(GET_PROOFS, 0x0f);
    }

    #[test]
    fn single_and_batched_proofs_verify() {
        let present = Address::repeat_byte(0x11);
        let other = Address::repeat_byte(0x33);
        let a = acc(1, 1_000);
        let b = acc(2, 2_000);
        let leaves = [
            (keccak256(present), a.clone()),
            (keccak256(other), b.clone()),
        ];
        let root = state_root_hashed(leaves.iter().map(|(k, v)| (*k, v.clone())));
        let block = B256::repeat_byte(1);
        let (pa, na) =
            account_proof(leaves.iter().map(|(k, v)| (*k, v.clone())), root, present).unwrap();
        assert_eq!(pa, Some(a.clone()));
        let (pb, nb) =
            account_proof(leaves.iter().map(|(k, v)| (*k, v.clone())), root, other).unwrap();
        assert_eq!(pb, Some(b.clone()));

        let req = GetProofs {
            id: 7,
            proofs: vec![
                ProofReq::account(block, present),
                ProofReq::account(block, other),
            ],
        };
        let ans = Proofs {
            id: 7,
            proofs: vec![
                Proof {
                    value: Bytes::from(a.rlp()),
                    nodes: na,
                },
                Proof {
                    value: Bytes::from(b.rlp()),
                    nodes: nb,
                },
            ],
        };
        let out = verify_all(root, &req, &ans).unwrap();
        assert_eq!(
            out,
            vec![
                Outcome::Value(Bytes::from(a.rlp())),
                Outcome::Value(Bytes::from(b.rlp()))
            ]
        );
        // codec round trip
        let m = Message::Get(req.clone());
        assert_eq!(Message::decode(m.code(), &m.encode()).unwrap(), m);
    }

    /// #1612: a storage answer verifies against the storage root of the proved account.
    #[test]
    fn storage_proofs_verify_through_the_account() {
        let addr = Address::repeat_byte(0x11);
        let (s1, s2) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let mut a = acc(1, 5);
        a.storage_root = xone_state::trie::storage_root([(s1, U256::from(42u64))]);
        let mut accounts = BTreeMap::new();
        accounts.insert(addr, a.clone());
        let root = xone_state::trie::state_root(accounts.clone());
        let mut storage = BTreeMap::new();
        storage.insert((addr, s1), U256::from(42u64));
        storage.insert((addr, s2), U256::ZERO);
        let block = B256::repeat_byte(7);
        let mut srv = Server::new();
        srv.insert(
            block,
            BlockState {
                root,
                accounts,
                storage,
            },
        );
        let req = GetProofs {
            id: 1,
            proofs: vec![
                ProofReq::account(block, addr),
                ProofReq::storage(block, addr, s1),
                ProofReq::storage(block, addr, s2),
            ],
        };
        let ans = srv.serve(&req).unwrap();
        assert_eq!(
            verify_all(root, &req, &ans).unwrap(),
            vec![
                Outcome::Value(Bytes::from(a.rlp())),
                Outcome::Value(Bytes::from(alloy_rlp::encode(U256::from(42u64)))),
                Outcome::Empty,
            ]
        );
        // a storage request alone has no storage root to check against
        let alone = GetProofs {
            id: 2,
            proofs: vec![req.proofs[1].clone()],
        };
        let alone_ans = Proofs {
            id: 2,
            proofs: vec![ans.proofs[1].clone()],
        };
        assert_eq!(
            verify_all(root, &alone, &alone_ans).unwrap(),
            vec![Outcome::Unavailable]
        );
        // a changed account proof fails
        let mut bad = ans.clone();
        bad.proofs[0].value = Bytes::from(acc(1, 6).rlp());
        assert!(verify_all(root, &req, &bad).is_err());
    }

    #[test]
    fn empty_account_is_not_unavailable() {
        let present = Address::repeat_byte(0x11);
        let ghost = Address::repeat_byte(0x22);
        let a = acc(1, 1);
        let leaves = [(keccak256(present), a.clone())];
        let root = state_root_hashed(leaves.iter().map(|(k, v)| (*k, v.clone())));
        let (got, nodes) =
            account_proof(leaves.iter().map(|(k, v)| (*k, v.clone())), root, ghost).unwrap();
        assert!(got.is_none());
        assert!(!nodes.is_empty());
        let req = ProofReq::account(B256::ZERO, ghost);
        let proof = Proof {
            value: Bytes::new(),
            nodes,
        };
        assert_eq!(verify(root, &req, &proof).unwrap(), Outcome::Empty);
    }

    #[test]
    fn unavailable_history_is_not_empty() {
        let req = ProofReq::account(B256::repeat_byte(9), Address::repeat_byte(1));
        let proof = Proof {
            value: Bytes::new(),
            nodes: Vec::new(),
        };
        assert_eq!(
            verify(B256::repeat_byte(2), &req, &proof).unwrap(),
            Outcome::Unavailable
        );
    }

    #[test]
    fn wrong_root_is_refused() {
        let present = Address::repeat_byte(0x11);
        let a = acc(1, 1);
        let leaves = [(keccak256(present), a.clone())];
        let root = state_root_hashed(leaves.iter().map(|(k, v)| (*k, v.clone())));
        let (_, nodes) =
            account_proof(leaves.iter().map(|(k, v)| (*k, v.clone())), root, present).unwrap();
        let req = ProofReq::account(B256::ZERO, present);
        let proof = Proof {
            value: Bytes::from(a.rlp()),
            nodes,
        };
        assert_eq!(
            verify(B256::repeat_byte(0xff), &req, &proof),
            Err(Error::BadRoot)
        );
    }

    #[test]
    fn request_bounds_are_enforced() {
        let req = GetProofs {
            id: 1,
            proofs: vec![ProofReq::account(B256::ZERO, Address::ZERO); MAX_PROOFS + 1],
        };
        assert!(Message::decode(GET_PROOFS, &alloy_rlp::encode(&req)).is_err());
        assert_eq!(
            verify_all(
                B256::ZERO,
                &req,
                &Proofs {
                    id: 1,
                    proofs: vec![]
                }
            ),
            Err(Error::TooMany)
        );
        let srv = Server::new();
        assert_eq!(srv.serve(&req), Err(Error::TooMany));
    }
}
