//! Nethermind `proof_*`, served only when the API list names `proof`:
//! `proof_getTransactionByHash(hash, includeHeader)` is `eth_getTransactionByHash` plus `txProof`,
//! the Merkle-Patricia proof of the transaction in the block's `transactionsRoot`;
//! `proof_getTransactionReceipt(hash, includeHeader)` is `eth_getTransactionReceipt` plus `txProof`
//! and `receiptProof` (in `receiptsRoot`). Proof nodes are RLP, root first; with `includeHeader`
//! the RLP header is `blockHeader`. Both are null for a transaction not in a canonical block. A
//! trie rebuilt from the stored body or receipts that does not reach the header's root is an error,
//! never a wrong proof.

use crate::{
    json::{header_rlp, hex},
    server::{Cost, Ctx, Registry},
    types::{Params, RpcError, R},
};
use alloy_primitives::{Bytes, B256};
use serde_json::{Map, Value};
use xone_sync::bootstrap::retention::Class;

pub fn register(r: &mut Registry) {
    r.add("proof_getTransactionByHash", Cost::C2, |c, p| {
        with_proof(c, p, false)
    });
    r.add("proof_getTransactionReceipt", Cost::C2, |c, p| {
        with_proof(c, p, true)
    });
}

/// The root of the ordered trie of `items` (keys `rlp(index)`) and the proof of item `at`.
pub(crate) fn ordered_proof(items: &[Bytes], at: usize) -> (B256, Vec<Bytes>) {
    let (root, p) = crate::proof::prove(items, at);
    (root, p.into_iter().map(|(_, n)| n).collect())
}

fn proof_json(nodes: &[Bytes]) -> Value {
    Value::Array(nodes.iter().map(|n| hex(n)).collect())
}

fn with_proof(c: &Ctx, p: &Params, receipt: bool) -> R {
    let hash = p.hash(0)?;
    let include_header = p.bool_or(1, false)?;
    let Some((bh, i)) = c.be.chain.tx_location(hash) else {
        return Ok(Value::Null);
    };
    let Some(b) = c.be.chain.block(bh) else {
        return Ok(Value::Null);
    };
    c.be.chain.history(Class::Body, b.header.number)?;
    let i = usize::try_from(i).unwrap_or(usize::MAX);
    if i >= b.txs.len() {
        return Ok(Value::Null);
    }
    let (tx_root, tx_proof) = ordered_proof(&b.txs, i);
    if tx_root != b.header.tx_root {
        return Err(RpcError::internal(
            "rebuilt transactions root differs from the header",
        ));
    }
    let mut m = Map::new();
    if receipt {
        let r = crate::eth::receipt_of(c, hash)?;
        if r.is_null() {
            return Ok(Value::Null);
        }
        let raw = c.be.chain.receipts(bh).unwrap_or_else(Vec::new);
        if raw.len() != b.txs.len() {
            return Err(RpcError::new(4444, "Pruned history unavailable"));
        }
        let (rc_root, rc_proof) = ordered_proof(&raw, i);
        if rc_root != b.header.receipt_root {
            return Err(RpcError::internal(
                "rebuilt receipts root differs from the header",
            ));
        }
        m.insert("receipt".into(), r);
        m.insert("txProof".into(), proof_json(&tx_proof));
        m.insert("receiptProof".into(), proof_json(&rc_proof));
    } else {
        m.insert("transaction".into(), crate::eth::tx_object(c, hash)?);
        m.insert("txProof".into(), proof_json(&tx_proof));
    }
    if include_header {
        m.insert("blockHeader".into(), hex(&header_rlp(&b.header)));
    }
    Ok(Value::Object(m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_trie::EMPTY_ROOT_HASH;

    #[test]
    fn ordered_proof_root_matches_the_trie_root() {
        let items: Vec<Bytes> = (0..300u32)
            .map(|i| Bytes::from(i.to_be_bytes().to_vec()))
            .collect();
        let want = alloy_trie::root::ordered_trie_root_with_encoder(&items, |b, out| {
            out.extend_from_slice(b)
        });
        for at in [0, 1, 127, 128, 299] {
            let (root, proof) = ordered_proof(&items, at);
            assert_eq!(root, want);
            assert!(!proof.is_empty());
            assert_eq!(alloy_primitives::keccak256(&proof[0]), root);
        }
        assert_eq!(ordered_proof(&[], 0).0, EMPTY_ROOT_HASH);
    }

    /// The body `ordered_proof` had before it called `proof::prove`.
    fn old(items: &[Bytes], at: usize) -> (B256, Vec<Bytes>) {
        use alloy_trie::{proof::ProofRetainer, HashBuilder, Nibbles};
        if items.is_empty() {
            return (EMPTY_ROOT_HASH, Vec::new());
        }
        let key = |i: usize| alloy_rlp::encode(u64::try_from(i).unwrap_or(u64::MAX));
        let mut leaves: Vec<(Vec<u8>, &Bytes)> =
            items.iter().enumerate().map(|(i, v)| (key(i), v)).collect();
        leaves.sort_by(|a, b| a.0.cmp(&b.0));
        let target = Nibbles::unpack(key(at));
        let mut hb = HashBuilder::default().with_proof_retainer(ProofRetainer::new(vec![target]));
        for (k, v) in &leaves {
            hb.add_leaf(Nibbles::unpack(k), v);
        }
        let root = hb.root();
        let nodes: std::collections::BTreeMap<Nibbles, Bytes> =
            hb.take_proof_nodes().into_inner().into_iter().collect();
        let proof = (0..=target.len())
            .filter_map(|n| nodes.get(&target.slice(..n)).cloned())
            .collect();
        (root, proof)
    }

    #[test]
    fn ordered_proof_equals_the_old_algorithm_on_realistic_items() {
        for n in [1usize, 2, 3, 16, 17, 127, 128, 129, 300] {
            for len in [33usize, 100, 300] {
                let items: Vec<Bytes> = (0..n)
                    .map(|i| Bytes::from(vec![u8::try_from(i % 251).unwrap_or(0); len]))
                    .collect();
                for at in [0, 1, n / 2, n - 1].into_iter().filter(|a| *a < n) {
                    assert_eq!(
                        ordered_proof(&items, at),
                        old(&items, at),
                        "n={n} len={len} at={at}"
                    );
                }
            }
        }
    }
}
