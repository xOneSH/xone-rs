//! Nethermind `proof_call` and `proof_getProofWithMeta` (opt-in `proof` namespace).
//!
//! `proof_call` runs the call as `eth_call` does on the post-state of the block (default `latest`)
//! and returns its output with the execution witness `{codes, state, keys, headers}`: the
//! state-trie and storage-trie nodes proving every account and slot the call read (against the
//! block's state root), the bytecode it loaded, the key preimages, and the RLP headers from the
//! lowest block whose hash it read (BLOCKHASH) up to the block itself, which is last. A revert or
//! halt is reported in `error` with the witness; an input error fails the request as `eth_call`.
//!
//! `proof_getProofWithMeta` is `eth_getProof` plus `meta {nodeLookups, cacheHits, maxDepth}`.
//! xone reads every node on the proof paths once and has no trie-node cache on this path, so
//! `nodeLookups` is the number of proof nodes, `cacheHits` is 0, and `maxDepth` is the deepest
//! nibble depth reached in the account or any storage trie.

use crate::{
    json::{hex, q},
    server::{Cost, Ctx, Registry},
    types::{Params, RpcError, R},
};
use alloy_primitives::{Address, Bytes};
use alloy_rlp::Header as RlpHeader;
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Nethermind `ErrorCodes.ExecutionError`.
const EXECUTION_ERROR: i64 = -32015;

fn proof_call(c: &Ctx, p: &Params) -> R {
    let obj = p
        .opt(0)
        .and_then(Value::as_object)
        .ok_or_else(|| RpcError::invalid_params("missing value for required argument 0"))?;
    let spec = c.be.chain.spec();
    let req = crate::call_args::parse(
        obj,
        c.limits.call_gas_cap,
        spec.chain_id,
        spec.ethereum_rules,
    )?;
    let (number, hash) = crate::eth::state_block(c, p, 1)?;
    if number == 0 {
        return Err(RpcError::server(
            "Cannot generate witness for genesis block",
        ));
    }
    let (res, reads) = c.be.state.call_witness(hash, &req, c.cancel)?;
    let targets: Vec<(Address, Vec<alloy_primitives::B256>)> = reads
        .accounts
        .iter()
        .map(|(a, s)| (*a, s.clone()))
        .collect();
    let proofs = if targets.is_empty() {
        Vec::new()
    } else {
        c.be.state.get_multi_proof(hash, &targets, c.cancel)?
    };
    let mut state = BTreeSet::new();
    for (_, pr) in &proofs {
        state.extend(pr.account_proof.iter().cloned());
        for (_, _, nodes) in &pr.storage {
            state.extend(nodes.iter().cloned());
        }
    }
    let codes: BTreeSet<Bytes> = reads.codes.values().cloned().collect();
    let mut keys = BTreeSet::new();
    for (a, slots) in &targets {
        keys.insert(Bytes::copy_from_slice(a.as_slice()));
        for s in slots {
            keys.insert(Bytes::copy_from_slice(s.as_slice()));
        }
    }
    // the block and its ancestors down to the lowest one read, oldest first
    let lowest = reads
        .ancestors
        .iter()
        .copied()
        .min()
        .unwrap_or(number)
        .min(number);
    let mut headers = Vec::new();
    let mut cur = hash;
    loop {
        let h =
            c.be.chain
                .header(cur)
                .ok_or_else(|| RpcError::server(format!("ancestor {cur:#x} not found")))?;
        headers.push(Bytes::from(alloy_rlp::encode(&h)));
        if h.number <= lowest {
            break;
        }
        cur = h.parent_hash;
    }
    headers.reverse();
    let mut out = json!({
        "witness": {
            "codes": codes.into_iter().collect::<Vec<_>>(),
            "state": state.into_iter().collect::<Vec<_>>(),
            "keys": keys.into_iter().collect::<Vec<_>>(),
            "headers": headers,
        },
    });
    match &res.status {
        xone_executor::call::CallStatus::Success => out["result"] = hex(&res.output),
        xone_executor::call::CallStatus::Revert => {
            out["result"] = Value::Null;
            out["error"] = json!({
                "code": 3,
                "message": xone_executor::call::revert_message(&res.output),
                "data": hex(&res.output),
            });
        }
        xone_executor::call::CallStatus::Halt(h) => {
            out["result"] = Value::Null;
            out["error"] = json!({"code": EXECUTION_ERROR, "message": h});
        }
    }
    Ok(out)
}

/// Nibbles one proof node moves down the trie: a branch 1, an extension its path, a leaf 0.
fn node_step(node: &[u8]) -> Option<(usize, bool)> {
    let mut buf = node;
    let list = RlpHeader::decode(&mut buf).ok()?;
    if !list.list {
        return None;
    }
    let mut items = 0usize;
    let mut first: Option<&[u8]> = None;
    let mut rest = &buf[..list.payload_length.min(buf.len())];
    while !rest.is_empty() {
        let h = RlpHeader::decode(&mut rest).ok()?;
        let n = h.payload_length.min(rest.len());
        if items == 0 && !h.list {
            first = Some(&rest[..n]);
        }
        rest = &rest[n..];
        items += 1;
    }
    match items {
        17 => Some((1, false)),
        2 => {
            let path = first?;
            let flag = path.first().map_or(0, |b| b >> 4);
            let odd = flag & 1 == 1;
            let n = (path.len() * 2).saturating_sub(if odd { 1 } else { 2 });
            let leaf = flag & 2 == 2;
            Some((if leaf { 0 } else { n }, leaf))
        }
        _ => None,
    }
}

/// The nibble depth of the deepest node on `nodes` (root first).
fn path_depth(nodes: &[Value]) -> u64 {
    let mut depth = 0usize;
    let len = nodes.len();
    for (i, n) in nodes.iter().enumerate() {
        if i + 1 == len {
            break;
        }
        let raw = n
            .as_str()
            .and_then(|s| alloy_primitives::hex::decode(s).ok())
            .unwrap_or_else(Vec::new);
        match node_step(&raw) {
            Some((step, false)) => depth += step,
            _ => break,
        }
    }
    u64::try_from(depth).unwrap_or(u64::MAX)
}

fn proof_with_meta(c: &Ctx, p: &Params) -> R {
    let proof = crate::eth::get_proof(c, p)?;
    let paths: Vec<&Vec<Value>> = std::iter::once(proof.get("accountProof"))
        .chain(
            proof
                .get("storageProof")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|s| s.get("proof")),
        )
        .flatten()
        .filter_map(Value::as_array)
        .collect();
    let lookups: usize = paths.iter().map(|n| n.len()).sum();
    let max_depth = paths.iter().map(|n| path_depth(n)).max().unwrap_or(0);
    Ok(json!({
        "proof": proof,
        "meta": {
            "nodeLookups": q(u64::try_from(lookups).unwrap_or(u64::MAX)),
            "cacheHits": q(0),
            "maxDepth": max_depth,
        },
    }))
}

pub fn register(r: &mut Registry) {
    r.add("proof_call", Cost::C3, proof_call);
    r.add("proof_getProofWithMeta", Cost::C2, proof_with_meta);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rlp_list(items: &[Vec<u8>]) -> Vec<u8> {
        let mut payload = Vec::new();
        for i in items {
            alloy_rlp::Encodable::encode(&i.as_slice(), &mut payload);
        }
        let mut out = Vec::new();
        RlpHeader {
            list: true,
            payload_length: payload.len(),
        }
        .encode(&mut out);
        out.extend(payload);
        out
    }

    #[test]
    fn node_steps_follow_the_compact_path() {
        let branch = rlp_list(&vec![vec![0xaa; 32]; 17]);
        assert_eq!(node_step(&branch), Some((1, false)));
        // extension, even path of 2 bytes = 4 nibbles
        let ext = rlp_list(&[vec![0x00, 0x12, 0x34], vec![0xbb; 32]]);
        assert_eq!(node_step(&ext), Some((4, false)));
        // extension, odd path: flag 1 + nibble, then 1 byte = 3 nibbles
        let odd = rlp_list(&[vec![0x15, 0x67], vec![0xbb; 32]]);
        assert_eq!(node_step(&odd), Some((3, false)));
        let leaf = rlp_list(&[vec![0x20, 0x12], vec![0x01]]);
        assert_eq!(node_step(&leaf), Some((0, true)));
        let h = |b: &[u8]| Value::String(format!("0x{}", alloy_primitives::hex::encode(b)));
        assert_eq!(path_depth(&[h(&branch), h(&ext), h(&branch), h(&leaf)]), 6);
        assert_eq!(path_depth(&[h(&leaf)]), 0);
    }
}
