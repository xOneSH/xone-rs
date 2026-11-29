//! Merkle proofs over the ordered tries of a block (`types.DeriveSha`): the transaction trie and
//! the receipt trie, keyed by `rlp(index)`. geth-XDC `GetTransactionAndReceiptProof`
//! (`internal/ethapi/api_xdc.go:469`) answers with the nodes of each proof as parallel hash and
//! value lists.
//!
//! `eth_getAccountWithProof` / `xdc_getAccountWithProof` (#1194) return account values together
//! with those proofs, from one pinned state view.

use crate::graphql::OrDefault;
use alloy_primitives::{keccak256, Bytes, B256, KECCAK256_EMPTY};
use alloy_trie::{proof::ProofRetainer, HashBuilder, Nibbles, EMPTY_ROOT_HASH};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use xone_state::trie::MAX_MULTI_PROOF_SLOTS;

use crate::{
    eth::{proof_slot_key, state_block},
    json::{addr, h256, hex, q},
    server::Ctx,
    types::{Params, RpcError, R},
};

/// Cap on account-proof plus storage-proof nodes in one answer (#1194).
pub const MAX_ACCOUNT_PROOF_NODES: usize = 128;

/// `eth_getAccountWithProof`: address, storage keys, optional block, optional includeCode.
pub fn get_account_with_proof(c: &Ctx, p: &Params) -> R {
    let a = p.address(0)?;
    let keys = p.opt(1).and_then(Value::as_array).ok_or_else(|| {
        RpcError::invalid_params("invalid argument 1: expected array of storage keys")
    })?;
    if keys.len() > MAX_MULTI_PROOF_SLOTS {
        return Err(RpcError::invalid_params(format!(
            "too many storage keys, want at most {MAX_MULTI_PROOF_SLOTS}"
        )));
    }
    let mut slots = Vec::with_capacity(keys.len());
    for (i, v) in keys.iter().enumerate() {
        let s = v
            .as_str()
            .ok_or_else(|| RpcError::invalid_params(format!("invalid storage key at {i}")))?;
        slots.push(proof_slot_key(s)?);
    }
    let include_code = p.bool_or(3, false)?;
    let (_, hash) = state_block(c, p, 2)?;
    let header =
        c.be.chain
            .header(hash)
            .ok_or_else(|| RpcError::server("no header for the selected block"))?;
    let proof = c.be.state.get_proof(hash, a, &slots)?;
    let nodes =
        proof.account_proof.len() + proof.storage.iter().map(|(_, _, n)| n.len()).sum::<usize>();
    if nodes > MAX_ACCOUNT_PROOF_NODES {
        return Err(RpcError::invalid_params(format!(
            "proof has {nodes} nodes, want at most {MAX_ACCOUNT_PROOF_NODES}"
        )));
    }
    let exists = proof.account.is_some();
    let acct = proof.account.clone().or_default_value();
    let storage = proof
        .storage
        .iter()
        .map(|(key, value, nodes)| {
            json!({
                "key": crate::json::qu(alloy_primitives::U256::from_be_bytes(key.0)),
                "value": crate::json::qu(*value),
                "proof": nodes.iter().map(|n| hex(n)).collect::<Vec<_>>(),
            })
        })
        .collect::<Vec<_>>();
    let mut out = json!({
        "address": addr(a),
        "accountProof": proof.account_proof.iter().map(|n| hex(n)).collect::<Vec<_>>(),
        "balance": crate::json::wide_q(&acct.balance),
        "codeHash": h256(acct.code_hash),
        "nonce": q(acct.nonce),
        "storageHash": h256(proof.storage_root),
        "storageProof": storage,
        "stateRoot": h256(header.state_root),
        "exists": exists,
    });
    if include_code {
        let code = if acct.code_hash == KECCAK256_EMPTY {
            Bytes::new()
        } else {
            c.be.state.code(acct.code_hash).ok_or_else(|| {
                RpcError::server(format!("missing bytecode {}", h256(acct.code_hash)))
            })?
        };
        out["code"] = json!(hex(&code));
    }
    Ok(out)
}

/// The root of the ordered trie of `items` (each the leaf value as `DeriveSha` stores it) and the
/// proof of item `index`: the nodes on its path, root first, as geth's `Trie.Prove` writes them (the
/// root always, then every node of 32 bytes or more; shorter nodes sit inside their parent).
pub fn prove(items: &[Bytes], index: usize) -> (B256, Vec<(B256, Bytes)>) {
    if items.is_empty() || index >= items.len() {
        return (EMPTY_ROOT_HASH, vec![]);
    }
    let key = |i: usize| Nibbles::unpack(alloy_rlp::encode(u64::try_from(i).unwrap_or(u64::MAX)));
    let mut leaves: Vec<(Nibbles, &Bytes)> =
        items.iter().enumerate().map(|(i, v)| (key(i), v)).collect();
    // the trie takes its leaves in key order; rlp(0) = 0x80 sorts after rlp(1..=127)
    leaves.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hb = HashBuilder::default().with_proof_retainer(ProofRetainer::new(vec![key(index)]));
    for (k, v) in &leaves {
        hb.add_leaf(*k, v);
    }
    let root = hb.root();
    let nodes = hb.take_proof_nodes().matching_nodes_sorted(&key(index));
    let proof = nodes
        .into_iter()
        .enumerate()
        .filter(|(i, (_, n))| *i == 0 || n.len() >= 32)
        .map(|(_, (_, n))| (keccak256(&n), n))
        .collect();
    (root, proof)
}

/// Inclusion proof of transaction and receipt `index` in a block (#1195).
/// Refuses a partial or mismatched trie rather than return an unverifiable proof.
#[allow(
    clippy::too_many_arguments,
    reason = "the block, the index and the chain readers of one inclusion proof; a struct would be a redesign of the proof API"
)]
pub fn receipt_inclusion_proof(
    block_hash: B256,
    block_number: u64,
    tx_hash: B256,
    txs: &[Bytes],
    receipts: &[Bytes],
    index: usize,
    header_tx_root: B256,
    header_receipt_root: B256,
) -> Result<Value, RpcError> {
    if index >= txs.len() || index >= receipts.len() || txs.len() != receipts.len() {
        return Err(proof_unavailable());
    }
    let (tx_root, tx_proof) = prove(txs, index);
    let (receipt_root, receipt_proof) = prove(receipts, index);
    if tx_proof.is_empty() || receipt_proof.is_empty() {
        return Err(proof_unavailable());
    }
    if !header_tx_root.is_zero() && header_tx_root != tx_root {
        return Err(proof_unavailable());
    }
    if !header_receipt_root.is_zero() && header_receipt_root != receipt_root {
        return Err(proof_unavailable());
    }
    let keys = |v: &[(B256, Bytes)]| v.iter().map(|(h, _)| h256(*h)).collect::<Vec<_>>();
    let vals = |v: &[(B256, Bytes)]| v.iter().map(|(_, n)| hex(n)).collect::<Vec<_>>();
    Ok(json!({
        "blockHash": h256(block_hash),
        "blockNumber": q(block_number),
        "transactionHash": h256(tx_hash),
        "transactionIndex": q(u64::try_from(index).unwrap_or(u64::MAX)),
        "txRoot": h256(tx_root),
        "receiptRoot": h256(receipt_root),
        "key": hex(&alloy_rlp::encode(u64::try_from(index).unwrap_or(u64::MAX))),
        "txProofKeys": keys(&tx_proof),
        "txProofValues": vals(&tx_proof),
        "receiptProofKeys": keys(&receipt_proof),
        "receiptProofValues": vals(&receipt_proof),
    }))
}

/// Attach a receipt inclusion proof to each distinct receipt referenced by `logs` (#1195).
pub fn logs_with_attached_proofs(c: &Ctx, logs: Value) -> R {
    let arr = logs.as_array().ok_or_else(proof_unavailable)?;
    let mut proofs = Vec::new();
    let mut proven: BTreeSet<(B256, usize)> = BTreeSet::new();
    for log in arr {
        let bh = log
            .get("blockHash")
            .and_then(Value::as_str)
            .ok_or_else(proof_unavailable)?;
        let bh = crate::types::parse_hash(bh)?;
        let idx = log
            .get("transactionIndex")
            .and_then(Value::as_str)
            .ok_or_else(proof_unavailable)?;
        let idx = crate::eth::parse_index(idx)?;
        if !proven.insert((bh, idx)) {
            continue;
        }
        let b = c.be.chain.block(bh).ok_or_else(proof_unavailable)?;
        let raw = c.be.chain.receipts(bh).ok_or_else(proof_unavailable)?;
        if raw.len() != b.txs.len() || idx >= b.txs.len() {
            return Err(proof_unavailable());
        }
        let tx = keccak256(&b.txs[idx]);
        proofs.push(receipt_inclusion_proof(
            bh,
            b.header.number,
            tx,
            &b.txs,
            &raw,
            idx,
            b.header.tx_root,
            b.header.receipt_root,
        )?);
    }
    Ok(json!({"logs": logs, "receiptProofs": proofs}))
}

fn proof_unavailable() -> RpcError {
    RpcError::server("complete proof data is unavailable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::hex;
    use serde_json::Value;

    /// Recorded from $XONE_ARCHIVE_SSH `eth_getTransactionAndReceiptProof` for the second transaction of block
    /// 838067 (geth-XDC 6fc8e8c2), with the raw transactions and receipts of that block.
    #[test]
    fn equals_the_oracle_proof() {
        let v: Value = serde_json::from_str(include_str!(
            "../../../conformance/vectors/rpc/eth_getTransactionAndReceiptProof_block_838067.json"
        ))
        .unwrap();
        let raw = |k: &str| -> Vec<Bytes> {
            v[k].as_array()
                .unwrap()
                .iter()
                .map(|x| Bytes::from(hex::decode(x.as_str().unwrap()).unwrap()))
                .collect()
        };
        let want = &v["expected"];
        for (items, root, keys, vals) in [
            (raw("txs"), "txRoot", "txProofKeys", "txProofValues"),
            (
                raw("receipts"),
                "receiptRoot",
                "receiptProofKeys",
                "receiptProofValues",
            ),
        ] {
            let (r, proof) = prove(&items, 1);
            assert_eq!(format!("{r:#x}"), want[root].as_str().unwrap());
            let k: Vec<String> = proof.iter().map(|(h, _)| format!("{h:#x}")).collect();
            let x: Vec<String> = proof.iter().map(|(_, n)| format!("{n:#x}")).collect();
            assert_eq!(serde_json::to_value(k).unwrap(), want[keys]);
            assert_eq!(serde_json::to_value(x).unwrap(), want[vals]);
        }
    }

    #[test]
    fn index_zero_and_a_large_block_prove_against_their_root() {
        let items: Vec<Bytes> = (0..200usize)
            .map(|i| Bytes::from(vec![7u8; 40 + (i % 5)]))
            .collect();
        let want = alloy_trie::root::ordered_trie_root_encoded(&items);
        for i in [0usize, 1, 127, 128, 199] {
            let (root, proof) = prove(&items, i);
            assert_eq!(root, want, "{i}");
            assert_eq!(proof[0].0, keccak256(&proof[0].1));
            assert!(proof.len() >= 2);
        }
        assert_eq!(prove(&[], 0).0, EMPTY_ROOT_HASH);
    }

    #[test]
    fn account_with_proof_matches_flat_root() {
        use alloy_primitives::{keccak256, Address, U256};
        use xone_state::{
            trie::{account_and_storage_proofs, state_root_hashed, storage_root_hashed},
            Account,
        };
        let addr = Address::repeat_byte(0x22);
        let missing = Address::repeat_byte(0x33);
        let slot = B256::from(U256::from(5u64).to_be_bytes());
        let mut wide = vec![1u8];
        wide.extend_from_slice(&[0u8; 32]);
        let hs = keccak256(slot);
        let ha = keccak256(addr);
        let acc = Account {
            nonce: 9,
            balance: xone_primitives::WideBalance::from_be_bytes(&wide),
            storage_root: storage_root_hashed([(hs, U256::from(7u64))]),
            ..Account::default()
        };
        let accounts = vec![(ha, acc)];
        let storage = vec![(ha, hs, U256::from(7u64))];
        let root = state_root_hashed(accounts.clone());
        let proof =
            account_and_storage_proofs(accounts.clone(), storage.clone(), root, addr, &[slot])
                .expect("proof");
        let acct = proof.account.expect("exists");
        assert_eq!(acct.nonce, 9);
        assert!(acct.balance.is_wide());
        assert_eq!(proof.storage[0].1, U256::from(7u64));
        assert!(!proof.account_proof.is_empty());
        let ghost =
            account_and_storage_proofs(accounts, storage, root, missing, &[]).expect("exclusion");
        assert!(ghost.account.is_none());
        assert!(!ghost.account_proof.is_empty());
    }

    #[test]
    fn receipt_inclusion_proof_covers_the_selected_index() {
        let txs = [
            Bytes::from_static(&[0xc9, 0x01, 0x02]),
            Bytes::from_static(&[0x02, 0xf8, 0xaa]),
        ];
        let receipts = [Bytes::from_static(&[0xc0]), Bytes::from_static(&[0xc0])];
        let (root, nodes) = prove(&txs, 1);
        let v = receipt_inclusion_proof(
            B256::repeat_byte(0x11),
            60,
            alloy_primitives::keccak256(&txs[1]),
            &txs,
            &receipts,
            1,
            root,
            B256::ZERO,
        )
        .expect("proof");
        assert_eq!(v["transactionIndex"], "0x1");
        assert_eq!(v["blockNumber"], "0x3c");
        assert_eq!(v["txRoot"], crate::json::h256(root));
        assert!(!v["txProofKeys"].as_array().expect("keys").is_empty());
        assert_eq!(
            v["txProofKeys"].as_array().expect("keys").len(),
            nodes.len()
        );
        assert!(receipt_inclusion_proof(
            B256::repeat_byte(0x11),
            60,
            B256::ZERO,
            &txs,
            &receipts,
            2,
            B256::ZERO,
            B256::ZERO,
        )
        .is_err());
        // a header root that does not match the trie is refused
        assert!(receipt_inclusion_proof(
            B256::repeat_byte(0x11),
            60,
            B256::ZERO,
            &txs,
            &receipts,
            1,
            B256::repeat_byte(0xff),
            B256::ZERO,
        )
        .is_err());
    }
}
