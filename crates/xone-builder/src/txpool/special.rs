//! XDC special transactions: a transaction to 0x89 (block signers) or 0x90 (randomize).
//!
//! * only a candidate may send one ([`Authority`], geth `IsAuthorisedAddress`, `consensus/XDPoS/xdpos_api.go:195-212`,
//!   wired at `eth/backend.go:475-484`): in V2 every candidate of the epoch's pool, penalised ones included,
//!   so a penalised node can sign its way back;
//! * it is exempt from the pool minimum tip and the tier floor ([`super::validate`]);
//! * with a known calldata shape ([`known_calldata`]) from such a sender at the pending nonce it goes
//!   straight to pending, whatever the pool fill ([`Pool::try_special_fast_path`], geth
//!   `promoteSpecialTx`, `legacypool.go:793-837`).

use super::{list::Tx, Error, Pool, PoolTx};
use alloy_primitives::Address;
use std::collections::BTreeSet;
use xone_evm::route::{BLOCK_SIGNERS, RANDOMIZE};
use xone_state::StateRead;

/// `common.HexSignMethod`, `common/types.go:66`: `sign(uint256,bytes32)`.
pub const SIGN_SELECTOR: [u8; 4] = [0xe3, 0x41, 0xea, 0xa4];
/// `common.HexSetSecret`, `common/types.go:67`.
pub const SET_SECRET_SELECTOR: [u8; 4] = [0x34, 0xd3, 0x86, 0x00];
/// `common.HexSetOpening`, `common/types.go:68`.
pub const SET_OPENING_SELECTOR: [u8; 4] = [0xe1, 0x1f, 0x5b, 0xa2];
/// Length of a sign transaction's calldata: selector, block number, block hash.
pub const SIGN_CALLDATA_LEN: usize = 68;

/// Who may send a special transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Authority {
    /// The node is syncing, or has no pool for the head: nobody is authorised (`eth/backend.go:479`).
    Syncing,
    /// The candidate pool of the head's epoch: V2 `SnapshotV2::candidates` (masternodes, standby and
    /// penalised), V1 the masternodes of the checkpoint.
    Candidates(BTreeSet<Address>),
}

impl Authority {
    pub fn candidates<I: IntoIterator<Item = Address>>(pool: I) -> Self {
        Self::Candidates(pool.into_iter().collect())
    }

    pub fn is_signer(&self, a: &Address) -> bool {
        matches!(self, Self::Candidates(s) if s.contains(a))
    }
}

/// `hasKnownSpecialCalldata`, `legacypool.go:924-939`. 0x89: exactly 68 bytes that start with the sign
/// selector. 0x90: at least 4 bytes that start with the setSecret or setOpening selector.
pub fn known_calldata(tx: &PoolTx) -> bool {
    let (Some(to), d) = (tx.tx.to, tx.tx.data.as_ref()) else {
        return false;
    };
    let Some(sel) = d.get(..4) else {
        return false;
    };
    if to == BLOCK_SIGNERS {
        d.len() == SIGN_CALLDATA_LEN && sel == SIGN_SELECTOR
    } else if to == RANDOMIZE {
        sel == SET_SECRET_SELECTOR || sel == SET_OPENING_SELECTOR
    } else {
        false
    }
}

/// `isSigningTxExpired`, `legacypool.go:860-891`: a sign transaction for block `b` is dead once the head
/// is past `b + 2 * epoch` (`BlockSigner.sol:21`). Anything else is not. A sign transaction whose calldata
/// is too short to name a block can never be mined (the producer skips it, `producer/build.rs`), so it counts
/// as expired: a valid sign transaction may replace it.
pub fn signing_tx_expired(tx: &PoolTx, head: u64, epoch: u64) -> bool {
    if tx.tx.to != Some(BLOCK_SIGNERS) || epoch == 0 {
        return false;
    }
    let d = tx.tx.data.as_ref();
    let Some(word) = d.get(4..36).filter(|_| d.len() >= SIGN_CALLDATA_LEN) else {
        return true;
    };
    // big.Int.Uint64 of the 32-byte block number: its low 64 bits.
    let target = word[24..32]
        .iter()
        .fold(0u64, |a, b| (a << 8) | u64::from(*b));
    let expiry = target.wrapping_add(epoch.wrapping_mul(2));
    if expiry < target {
        return false;
    }
    head > expiry
}

impl Pool {
    /// The fast path of `add` (`legacypool.go:960-1015`): `Some(result)` when the transaction is special,
    /// from an authorised sender and of a known calldata shape, and either sits at the pending nonce or
    /// replaces an expired sign transaction. `None`: take the ordinary path.
    pub(crate) fn try_special_fast_path<S: StateRead>(
        &mut self,
        state: &S,
        from: Address,
        tx: &Tx,
    ) -> Option<Result<bool, Error>> {
        if !(tx.is_special() && self.authority.is_signer(&from) && known_calldata(tx)) {
            return None;
        }
        let pending_n = self.nonces.get(state, from);
        if pending_n == tx.tx.nonce {
            return Some(self.promote_special_tx(state, from, tx));
        }
        if pending_n > tx.tx.nonce {
            let expired = self
                .pending
                .get(&from)
                .and_then(|l| l.get(tx.tx.nonce))
                .is_some_and(|old| {
                    signing_tx_expired(old, self.head.number, self.spec.xdpos.epoch)
                });
            if expired {
                return Some(self.promote_special_tx(state, from, tx));
            }
        }
        None
    }

    /// `promoteSpecialTx`, `legacypool.go:793-837`: put the transaction in pending at its nonce, past the
    /// fill limits and the price checks. A special transaction already at that nonce blocks it unless that
    /// one is an expired sign transaction (an XDC deviation).
    fn promote_special_tx<S: StateRead>(
        &mut self,
        state: &S,
        from: Address,
        tx: &Tx,
    ) -> Result<bool, Error> {
        let (epoch, head) = (self.spec.xdpos.epoch, self.head.number);
        let list = self
            .pending
            .entry(from)
            .or_insert_with(|| super::list::List::new(true));
        let old = list.get(tx.tx.nonce).cloned();
        if let Some(o) = &old {
            if o.is_special() && !signing_tx_expired(o, head, epoch) {
                if list.is_empty() {
                    self.pending.remove(&from);
                }
                return Err(Error::DuplicateSpecialTransaction);
            }
        }
        let old = list.put_special(tx);
        if let Some(o) = &old {
            self.all.remove(&o.hash);
            self.priced.removed(1, &self.all);
        }
        if self.all.get(&tx.hash).is_none() {
            self.all.add(tx);
            self.priced.put(tx);
        }
        self.nonces
            .set_if_higher(state, from, tx.tx.nonce.saturating_add(1));
        self.queue_tx_event(tx);
        Ok(true)
    }
}

/// Whether the consensus encoding `raw` is addressed to a special contract (0x89 block signers or
/// 0x90 randomize), read from the RLP without recovering the sender: a node that limits
/// remote transaction ingress still takes the validators' sign transactions. A malformed `raw` is
/// `false`.
pub fn raw_is_special(raw: &[u8]) -> bool {
    use alloy_rlp::Header;
    // fields before `to`: legacy nonce, gasPrice, gas; type 1 chainId first; types 2 to 4 have
    // two fee fields
    let (mut buf, before) = match raw.first() {
        Some(0xc0..) => (raw, 3),
        Some(1) => (&raw[1..], 4),
        Some(2..=4) => (&raw[1..], 5),
        _ => return false,
    };
    let Ok(list) = Header::decode(&mut buf) else {
        return false;
    };
    if !list.list {
        return false;
    }
    for _ in 0..before {
        match Header::decode(&mut buf) {
            Ok(h) if !h.list && h.payload_length <= buf.len() => buf = &buf[h.payload_length..],
            _ => return false,
        }
    }
    match Header::decode(&mut buf) {
        Ok(h) if !h.list && h.payload_length == 20 && buf.len() >= 20 => {
            let to = Address::from_slice(&buf[..20]);
            to == BLOCK_SIGNERS || to == RANDOMIZE
        }
        _ => false,
    }
}

#[cfg(test)]
mod raw_tests {
    use super::*;

    #[test]
    fn special_raws_are_found_without_recovery() {
        let legacy = |to: Address| {
            let mut out = Vec::new();
            let fields: Vec<Vec<u8>> = vec![
                alloy_rlp::encode(5u64),
                alloy_rlp::encode(250_000_000u64),
                alloy_rlp::encode(200_000u64),
                alloy_rlp::encode(to),
                alloy_rlp::encode(0u64),
                alloy_rlp::encode(alloy_primitives::Bytes::from(vec![1, 2])),
            ];
            let len: usize = fields.iter().map(Vec::len).sum();
            alloy_rlp::Header {
                list: true,
                payload_length: len,
            }
            .encode(&mut out);
            for f in fields {
                out.extend(f);
            }
            out
        };
        assert!(raw_is_special(&legacy(BLOCK_SIGNERS)));
        assert!(raw_is_special(&legacy(RANDOMIZE)));
        assert!(!raw_is_special(&legacy(Address::repeat_byte(7))));
        let mut typed = vec![2u8];
        let fields: Vec<Vec<u8>> = vec![
            alloy_rlp::encode(50u64),
            alloy_rlp::encode(1u64),
            alloy_rlp::encode(1u64),
            alloy_rlp::encode(2u64),
            alloy_rlp::encode(21_000u64),
            alloy_rlp::encode(BLOCK_SIGNERS),
        ];
        let len: usize = fields.iter().map(Vec::len).sum();
        alloy_rlp::Header {
            list: true,
            payload_length: len,
        }
        .encode(&mut typed);
        for f in fields {
            typed.extend(f);
        }
        assert!(raw_is_special(&typed));
        assert!(!raw_is_special(&[0xc0]) && !raw_is_special(&[]) && !raw_is_special(&[0x05]));
        let full = legacy(BLOCK_SIGNERS);
        assert!(!raw_is_special(&full[..10]), "truncated");
    }
}

#[cfg(test)]
mod expiry_tests {
    use super::*;
    use alloy_primitives::{Bytes, B256, U256};

    fn sign(data: Vec<u8>) -> PoolTx {
        PoolTx {
            hash: B256::ZERO,
            size: 100,
            tx: xone_executor::tx::Tx {
                ty: 0,
                chain_id: None,
                nonce: 0,
                gas_price: U256::from(1),
                priority_fee: None,
                gas: 200_000,
                to: Some(BLOCK_SIGNERS),
                value: U256::ZERO,
                data: Bytes::from(data),
                access_list: vec![],
                from: Address::repeat_byte(1),
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            },
            pq: None,
        }
    }

    #[test]
    fn short_sign_calldata_can_never_be_mined_so_it_is_expired() {
        assert!(signing_tx_expired(&sign(vec![0xe3, 0x41]), 10, 900));
        assert!(signing_tx_expired(&sign(vec![]), 10, 900));
        // a full-length one for block 50 is live at head 10
        let mut d = SIGN_SELECTOR.to_vec();
        d.extend([0u8; 64]);
        d[35] = 50;
        assert!(!signing_tx_expired(&sign(d), 10, 900));
    }
}
