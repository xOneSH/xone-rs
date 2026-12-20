//! Merkle proofs over the ordered tries of a block (`types.DeriveSha`): the transaction trie and
//! the receipt trie, keyed by `rlp(index)`. geth-XDC `GetTransactionAndReceiptProof`
//! (`internal/ethapi/api_xdc.go:469`) answers with the nodes of each proof as parallel hash and
//! value lists.
//!
//! `eth_getAccountWithProof` / `xdc_getAccountWithProof` return account values together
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

/// Cap on account-proof plus storage-proof nodes in one answer.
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
    let proof = c.be.state.get_proof(hash, a, &slots, c.cancel)?;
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
    let (root, proofs) = prove_many(items, &[index]);
    (root, proofs.into_iter().flatten().collect())
}

/// [`prove`] for each of `indices` from one build of the trie (an empty proof for an index out of
/// range): the hits of one block share the build instead of one build each.
pub fn prove_many(items: &[Bytes], indices: &[usize]) -> (B256, Vec<Vec<(B256, Bytes)>>) {
    if items.is_empty() {
        return (EMPTY_ROOT_HASH, vec![Vec::new(); indices.len()]);
    }
    #[cfg(test)]
    tests::BUILDS.with(|b| b.set(b.get() + 1));
    let key = |i: usize| Nibbles::unpack(alloy_rlp::encode(u64::try_from(i).unwrap_or(u64::MAX)));
    let mut leaves: Vec<(Nibbles, &Bytes)> =
        items.iter().enumerate().map(|(i, v)| (key(i), v)).collect();
    // the trie takes its leaves in key order; rlp(0) = 0x80 sorts after rlp(1..=127)
    leaves.sort_by_key(|a| a.0);
    let targets = indices
        .iter()
        .filter(|&&i| i < items.len())
        .map(|&i| key(i))
        .collect();
    let mut hb = HashBuilder::default().with_proof_retainer(ProofRetainer::new(targets));
    for (k, v) in &leaves {
        hb.add_leaf(*k, v);
    }
    let root = hb.root();
    let nodes = hb.take_proof_nodes();
    let proofs = indices
        .iter()
        .map(|&i| {
            if i >= items.len() {
                return Vec::new();
            }
            nodes
                .matching_nodes_sorted(&key(i))
                .into_iter()
                .enumerate()
                .filter(|(i, (_, n))| *i == 0 || n.len() >= 32)
                .map(|(_, (_, n))| (keccak256(&n), n))
                .collect()
        })
        .collect();
    (root, proofs)
}

/// Inclusion proof of transaction and receipt `index` for each `(index, tx_hash)` of one block,
/// from one build of each trie (a block whose T receipts match costs two builds, not 2T).
pub fn receipt_inclusion_proofs(
    block_hash: B256,
    block_number: u64,
    txs: &[Bytes],
    receipts: &[Bytes],
    hits: &[(usize, B256)],
    header_tx_root: B256,
    header_receipt_root: B256,
) -> Result<Vec<Value>, RpcError> {
    if txs.len() != receipts.len() || hits.iter().any(|(i, _)| *i >= txs.len()) {
        return Err(proof_unavailable());
    }
    let indices: Vec<usize> = hits.iter().map(|(i, _)| *i).collect();
    let (tx_root, tx_proofs) = prove_many(txs, &indices);
    let (receipt_root, receipt_proofs) = prove_many(receipts, &indices);
    if !header_tx_root.is_zero() && header_tx_root != tx_root {
        return Err(proof_unavailable());
    }
    if !header_receipt_root.is_zero() && header_receipt_root != receipt_root {
        return Err(proof_unavailable());
    }
    let keys = |v: &[(B256, Bytes)]| v.iter().map(|(h, _)| h256(*h)).collect::<Vec<_>>();
    let vals = |v: &[(B256, Bytes)]| v.iter().map(|(_, n)| hex(n)).collect::<Vec<_>>();
    hits.iter()
        .zip(tx_proofs.iter().zip(&receipt_proofs))
        .map(|(&(index, tx_hash), (tx_proof, receipt_proof))| {
            if tx_proof.is_empty() || receipt_proof.is_empty() {
                return Err(proof_unavailable());
            }
            Ok(json!({
                "blockHash": h256(block_hash),
                "blockNumber": q(block_number),
                "transactionHash": h256(tx_hash),
                "transactionIndex": q(u64::try_from(index).unwrap_or(u64::MAX)),
                "txRoot": h256(tx_root),
                "receiptRoot": h256(receipt_root),
                "key": hex(&alloy_rlp::encode(u64::try_from(index).unwrap_or(u64::MAX))),
                "txProofKeys": keys(tx_proof),
                "txProofValues": vals(tx_proof),
                "receiptProofKeys": keys(receipt_proof),
                "receiptProofValues": vals(receipt_proof),
            }))
        })
        .collect()
}

/// Attach a receipt inclusion proof to each distinct receipt referenced by `logs`.
pub fn logs_with_attached_proofs(c: &Ctx, logs: Value) -> R {
    let arr = logs.as_array().ok_or_else(proof_unavailable)?;
    let mut proofs = Vec::new();
    let mut proven: BTreeSet<(B256, usize)> = BTreeSet::new();
    let mut want = Vec::new();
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
        if proven.insert((bh, idx)) {
            want.push((bh, idx));
        }
    }
    // one read of each block and one build of its tries for every receipt of it
    for run in want.chunk_by(|a, b| a.0 == b.0) {
        let bh = run[0].0;
        let b = c.be.chain.block(bh).ok_or_else(proof_unavailable)?;
        let raw = c.be.chain.receipts(bh).ok_or_else(proof_unavailable)?;
        if raw.len() != b.txs.len() || run.iter().any(|(_, i)| *i >= b.txs.len()) {
            return Err(proof_unavailable());
        }
        let hits: Vec<_> = run
            .iter()
            .map(|(_, i)| (*i, keccak256(&b.txs[*i])))
            .collect();
        proofs.extend(receipt_inclusion_proofs(
            bh,
            b.header.number,
            &b.txs,
            &raw,
            &hits,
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
    thread_local! {
        /// Trie builds by [`prove_many`] on this test thread.
        pub(super) static BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }
    use super::*;
    use alloy_primitives::hex;
    use serde_json::Value;

    /// One proof: [`receipt_inclusion_proofs`] with a one-element slice.
    #[allow(clippy::too_many_arguments)]
    fn receipt_inclusion_proof(
        block_hash: B256,
        block_number: u64,
        tx_hash: B256,
        txs: &[Bytes],
        receipts: &[Bytes],
        index: usize,
        header_tx_root: B256,
        header_receipt_root: B256,
    ) -> Result<Value, RpcError> {
        receipt_inclusion_proofs(
            block_hash,
            block_number,
            txs,
            receipts,
            &[(index, tx_hash)],
            header_tx_root,
            header_receipt_root,
        )?
        .pop()
        .ok_or_else(proof_unavailable)
    }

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

    /// Proofs of several indices from one trie build (the hits of one block) are
    /// the proofs each index gets from a build of its own, and the receipt proofs of a block
    /// equal the one-receipt answers.
    #[test]
    fn one_build_proves_every_hit_of_a_block() {
        let items: Vec<Bytes> = (0..300usize)
            .map(|i| Bytes::from(vec![u8::try_from(i % 251).unwrap(); 40 + (i % 7)]))
            .collect();
        let hits = [0usize, 1, 5, 127, 128, 200, 299, 300];
        let (root, many) = prove_many(&items, &hits);
        assert_eq!(root, alloy_trie::root::ordered_trie_root_encoded(&items));
        for (i, p) in hits.iter().zip(&many) {
            let (_, one) = prove_many(&items, &[*i]);
            assert_eq!(&one[0], p, "{i}");
            assert_eq!(p.is_empty(), *i >= items.len());
            if *i < items.len() {
                let key = Nibbles::unpack(alloy_rlp::encode(u64::try_from(*i).unwrap()));
                alloy_trie::proof::verify_proof(
                    root,
                    key,
                    Some(items[*i].to_vec()),
                    p.iter().map(|(_, n)| n),
                )
                .unwrap_or_else(|e| panic!("{i}: {e}"));
            }
        }
        let receipts: Vec<Bytes> = items.iter().rev().cloned().collect();
        let in_range: Vec<_> = hits[..7]
            .iter()
            .map(|i| (*i, keccak256(&items[*i])))
            .collect();
        let all = receipt_inclusion_proofs(
            B256::repeat_byte(1),
            9,
            &items,
            &receipts,
            &in_range,
            root,
            B256::ZERO,
        )
        .unwrap();
        for ((i, tx), v) in in_range.iter().zip(&all) {
            let one = receipt_inclusion_proof(
                B256::repeat_byte(1),
                9,
                *tx,
                &items,
                &receipts,
                *i,
                root,
                B256::ZERO,
            )
            .unwrap();
            assert_eq!(&one, v, "{i}");
        }
        // seven hits of one block: one build of each trie, not one per hit
        BUILDS.with(|b| b.set(0));
        receipt_inclusion_proofs(
            B256::repeat_byte(1),
            9,
            &items,
            &receipts,
            &in_range,
            root,
            B256::ZERO,
        )
        .unwrap();
        assert_eq!(BUILDS.with(std::cell::Cell::get), 2);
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

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(128))]

        /// For any block (1..=200 transactions and receipts of 32..80 bytes,
        /// so the root is a hashed node) and any set of hit indices, one call proves every hit
        /// from one build of each trie (two builds, not two per hit), and each proof equals the
        /// proof of that hit alone and verifies against the block's receipt root.
        #[test]
        fn one_build_of_each_trie_proves_any_set_of_hits(
            sizes in proptest::collection::vec(32usize..80, 1..=200),
            picks in proptest::collection::vec(proptest::prelude::any::<u16>(), 1..12),
        ) {
            let items: Vec<Bytes> = sizes
                .iter()
                .enumerate()
                .map(|(i, n)| Bytes::from(vec![u8::try_from(i % 251).unwrap(); *n]))
                .collect();
            let receipts: Vec<Bytes> = items.iter().rev().cloned().collect();
            let mut idx: Vec<usize> = picks.iter().map(|p| usize::from(*p) % items.len()).collect();
            idx.sort_unstable();
            idx.dedup();
            let hits: Vec<(usize, B256)> = idx.iter().map(|i| (*i, keccak256(&items[*i]))).collect();
            let tx_root = alloy_trie::root::ordered_trie_root_encoded(&items);
            let receipt_root = alloy_trie::root::ordered_trie_root_encoded(&receipts);
            BUILDS.with(|b| b.set(0));
            let all = receipt_inclusion_proofs(B256::repeat_byte(1), 9, &items, &receipts, &hits, tx_root, receipt_root)
                .unwrap();
            proptest::prop_assert_eq!(BUILDS.with(std::cell::Cell::get), 2, "{} hits", hits.len());
            proptest::prop_assert_eq!(all.len(), hits.len());
            for ((i, tx), v) in hits.iter().zip(&all) {
                let one = receipt_inclusion_proof(B256::repeat_byte(1), 9, *tx, &items, &receipts, *i, tx_root, receipt_root)
                    .unwrap();
                proptest::prop_assert_eq!(&one, v, "hit {}", i);
                let key = Nibbles::unpack(alloy_rlp::encode(u64::try_from(*i).unwrap()));
                let nodes: Vec<Bytes> = v["receiptProofValues"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|x| Bytes::from(hex::decode(x.as_str().unwrap()).unwrap()))
                    .collect();
                alloy_trie::proof::verify_proof(receipt_root, key, Some(receipts[*i].to_vec()), nodes.iter())
                    .map_err(|e| proptest::test_runner::TestCaseError::fail(format!("{i}: {e}")))?;
            }
        }
    }
}
