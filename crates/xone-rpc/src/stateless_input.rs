//! `debug_getStatelessInput`: the EIP-8025 `StatelessInput` of one block as schema-prefixed SSZ.
//!
//! Spec: ethereum/EIPs `EIPS/eip-8025.md`, sections "Stateless input and output" (containers) and
//! "SSZ encoding" (`serialize_stateless_input`: 2-byte schema id `0x1501`, then the SSZ bytes).
//! The containers are progressive (EIP-7688), but progressive types serialize exactly as their
//! plain container/list forms (the shape only changes `hash_tree_root`), so a small hand encoder
//! is enough; no SSZ crate is in `Cargo.lock`.
//!
//! The input is built from the same witness `debug_executionWitness` serves: the block, its
//! re-executed requests and block access list, and the headers oldest first.

use crate::eth::block_of;
use crate::exec_witness::ExecutionWitness;
use crate::server::Ctx;
use crate::types::{BlockRef, RpcError};
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::Decodable;
use serde_json::Value;
use xone_primitives::Header;

/// Amsterdam (`0x15`) revision 1: the first two bytes of the serialized input.
pub const STATELESS_INPUT_SCHEMA_ID: u16 = 0x1501;

/// One field of an SSZ container: fixed-size bytes, or a variable-size body that the fixed part
/// points at with a 4-byte offset.
enum F {
    Fixed(Vec<u8>),
    Var(Vec<u8>),
}

fn container(fields: Vec<F>) -> Vec<u8> {
    let fixed: usize = fields
        .iter()
        .map(|f| match f {
            F::Fixed(b) => b.len(),
            F::Var(_) => 4,
        })
        .sum();
    let (mut head, mut tail) = (Vec::new(), Vec::new());
    for f in fields {
        match f {
            F::Fixed(b) => head.extend(b),
            F::Var(b) => {
                head.extend(off(fixed + tail.len()));
                tail.extend(b);
            }
        }
    }
    head.extend(tail);
    head
}

/// A 4-byte SSZ offset. A body past 4 GiB cannot be a block input; the saturated offset makes it
/// decode as malformed rather than wrap.
fn off(n: usize) -> [u8; 4] {
    u32::try_from(n).unwrap_or(u32::MAX).to_le_bytes()
}

/// A list of variable-size elements: offsets, then the elements.
fn var_list(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = items.len() * 4;
    for i in items {
        out.extend(off(at));
        at += i.len();
    }
    items.iter().for_each(|i| out.extend(i));
    out
}

fn bytes_list(items: &[Bytes]) -> Vec<u8> {
    var_list(&items.iter().map(|b| b.to_vec()).collect::<Vec<_>>())
}

fn u64f(v: u64) -> F {
    F::Fixed(v.to_le_bytes().to_vec())
}

fn fixed(v: &[u8]) -> F {
    F::Fixed(v.to_vec())
}

/// `blob_versioned_hashes` of an EIP-4844 transaction (`0x03 || rlp([.., hashes at 10, ..])`);
/// every other transaction type has none.
fn blob_hashes(tx: &[u8]) -> Result<Vec<B256>, String> {
    let bad = |_| "malformed blob transaction".to_string();
    let Some((&3, mut s)) = tx.split_first() else {
        return Ok(vec![]);
    };
    alloy_rlp::Header::decode(&mut s).map_err(bad)?;
    for _ in 0..10 {
        let it = alloy_rlp::Header::decode(&mut s).map_err(bad)?;
        s = s
            .get(it.payload_length..)
            .ok_or("malformed blob transaction")?;
    }
    let mut list = alloy_rlp::Header::decode_bytes(&mut s, true).map_err(bad)?;
    let mut out = vec![];
    while !list.is_empty() {
        out.push(B256::decode(&mut list).map_err(bad)?);
    }
    Ok(out)
}

/// EIP-7685 requests (`type || data`) into the five typed lists of `ExecutionRequests`. The
/// element sizes are the EIP-6110/7002/7251 request layouts.
fn requests(reqs: &[Bytes]) -> Result<Vec<u8>, String> {
    let mut lists: [Vec<u8>; 5] = Default::default();
    for r in reqs {
        let (&ty, data) = r.split_first().ok_or("empty execution request")?;
        let (slot, size) = match ty {
            0 => (0, 192),
            1 => (1, 76),
            2 => (2, 116),
            _ => return Err(format!("unsupported execution request type {ty}")),
        };
        if data.len() % size != 0 {
            return Err(format!("execution request type {ty} has a bad length"));
        }
        lists[slot].extend(data);
    }
    Ok(container(lists.into_iter().map(F::Var).collect()))
}

#[derive(alloy_rlp::RlpDecodable)]
struct W {
    index: u64,
    validator_index: u64,
    address: Address,
    amount: u64,
}

/// The schema-prefixed SSZ `StatelessInput` of a block. `headers` of the witness arrive parent
/// first and go out oldest first, as the spec orders them.
#[allow(clippy::too_many_arguments)]
pub fn encode(
    chain_id: u64,
    hash: B256,
    hd: &Header,
    txs: &[Bytes],
    withdrawals: &[Bytes],
    reqs: &[Bytes],
    bal: &[u8],
    w: &ExecutionWitness,
) -> Result<Vec<u8>, String> {
    let mut wds = vec![];
    for raw in withdrawals {
        let x = W::decode(&mut raw.as_ref()).map_err(|e| format!("withdrawal: {e}"))?;
        wds.push(container(vec![
            u64f(x.index),
            u64f(x.validator_index),
            fixed(x.address.as_slice()),
            u64f(x.amount),
        ]));
    }
    let payload = container(vec![
        fixed(hd.parent_hash.as_slice()),
        fixed(hd.coinbase.as_slice()),
        fixed(hd.state_root.as_slice()),
        fixed(hd.receipt_root.as_slice()),
        fixed(hd.bloom.as_slice()),
        fixed(hd.mix_digest.as_slice()),
        u64f(hd.number),
        u64f(hd.gas_limit),
        u64f(hd.gas_used),
        u64f(hd.timestamp),
        F::Var(hd.extra_data.to_vec()),
        F::Fixed(
            hd.base_fee
                .unwrap_or(U256::ZERO)
                .to_le_bytes::<32>()
                .to_vec(),
        ),
        fixed(hash.as_slice()),
        F::Var(bytes_list(txs)),
        F::Var(var_list(&wds)),
        u64f(hd.blob_gas_used.unwrap_or(0)),
        u64f(hd.excess_blob_gas.unwrap_or(0)),
        F::Var(bal.to_vec()),
        u64f(hd.slot_number.unwrap_or(0)),
    ]);
    let mut hashes = vec![];
    for t in txs {
        for x in blob_hashes(t)? {
            hashes.extend(x.as_slice());
        }
    }
    let request = container(vec![
        F::Var(payload),
        F::Var(hashes),
        fixed(hd.parent_beacon_root.unwrap_or(B256::ZERO).as_slice()),
        F::Var(requests(reqs)?),
    ]);
    let mut headers = w.headers.clone();
    headers.reverse();
    let witness = container(vec![
        F::Var(bytes_list(&w.state)),
        F::Var(bytes_list(&w.codes)),
        F::Var(bytes_list(&headers)),
    ]);
    let mut out = STATELESS_INPUT_SCHEMA_ID.to_be_bytes().to_vec();
    out.extend(container(vec![
        F::Var(request),
        F::Var(witness),
        u64f(chain_id),
    ]));
    Ok(out)
}

/// The RPC handler: hex of the schema-prefixed SSZ. Ethereum rules and Amsterdam blocks only,
/// the one schema the spec defines.
pub fn serve(c: &Ctx, r: BlockRef) -> Result<Value, RpcError> {
    let Some(b) = block_of(c, r)? else {
        return Err(RpcError::server("block not found"));
    };
    build(c.be, &b, c.cancel)
}

/// The hex input of the block `b`; the RPC and the `executionWitnesses` stream share it.
pub fn build(
    be: &crate::api::Backend,
    b: &crate::api::BlockView,
    cancel: &std::sync::atomic::AtomicBool,
) -> Result<Value, RpcError> {
    let spec = be.chain.spec();
    if !spec.ethereum_rules {
        return Err(RpcError::method_not_found("debug_getStatelessInput"));
    }
    if !spec.is_amsterdam_at(b.header.number, b.header.timestamp) {
        return Err(RpcError::server(
            "schema mismatch: StatelessInput schema 0x1501 covers Amsterdam blocks only",
        ));
    }
    let w = be
        .state
        .execution_witness(b.hash, cancel)
        .map_err(|_| RpcError::server("witness unavailable"))?;
    let reqs = be.state.block_requests(b.hash, cancel)?.unwrap_or(vec![]);
    let bal = be
        .state
        .raw_block_access_list(b.hash, cancel)?
        .ok_or_else(|| RpcError::server("block access list unavailable"))?;
    let out = encode(
        spec.chain_id,
        b.hash,
        &b.header,
        &b.txs,
        b.withdrawals.as_deref().unwrap_or(&[]),
        &reqs,
        &bal,
        &w,
    )
    .map_err(|e| RpcError::server(&e))?;
    Ok(Value::String(format!(
        "0x{}",
        alloy_primitives::hex::encode(out)
    )))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::as_conversions)]
mod tests {
    use super::*;

    fn le(b: &[u8], at: usize, n: usize) -> u64 {
        b[at..at + n]
            .iter()
            .rev()
            .fold(0, |a, x| (a << 8) | u64::from(*x))
    }

    /// Hand-checked: the payload fixed part is 540 bytes (field sizes from the spec), then
    /// `extra_data` (2), `transactions` (offset 4 + 3 bytes), no withdrawals, empty access list.
    #[test]
    fn small_input_matches_hand_computed_layout() {
        let hd = Header {
            number: 7,
            extra_data: Bytes::from_static(b"ab"),
            ..Default::default()
        };
        let w = ExecutionWitness {
            state: vec![Bytes::from_static(&[0xc0])],
            codes: vec![],
            headers: vec![Bytes::from_static(&[1]), Bytes::from_static(&[2])],
            ..Default::default()
        };
        let txs = [Bytes::from_static(&[1, 2, 3])];
        let out = encode(1, B256::ZERO, &hd, &txs, &[], &[], &[], &w).unwrap();
        assert_eq!(out[..2], [0x15, 0x01]);
        let s = &out[2..];
        // StatelessInput: [offset request][offset witness][chain_id]
        assert_eq!(le(s, 0, 4), 16);
        assert_eq!(le(s, 8, 8), 1);
        let req = &s[16..le(s, 4, 4) as usize];
        // NewPayloadRequest: [off payload][off hashes][root 32][off requests] = 44
        assert_eq!(le(req, 0, 4), 44);
        let pay = &req[44..le(req, 4, 4) as usize];
        assert_eq!(pay.len(), 540 + 2 + 7);
        assert_eq!(le(pay, 32 + 20 + 32 + 32 + 256 + 32, 8), 7); // block_number
        let off = |at| le(pay, at, 4) as usize;
        assert_eq!(off(436), 540); // extra_data
        assert_eq!(&pay[540..542], b"ab");
        assert_eq!(off(504), 542); // transactions
        assert_eq!(off(508), 549); // withdrawals
        assert_eq!(off(528), 549); // block_access_list
        assert_eq!(&pay[542..549], &[4, 0, 0, 0, 1, 2, 3]);
        // ExecutionRequests: five empty lists = five offsets of 20
        let reqs = &req[le(req, 40, 4) as usize..];
        assert_eq!(reqs.len(), 20);
        assert!(reqs.chunks(4).all(|o| o == [20, 0, 0, 0]));
        // witness headers go out oldest first
        let wit = &s[le(s, 4, 4) as usize..];
        let hdrs = &wit[le(wit, 8, 4) as usize..];
        assert_eq!(&hdrs[8..], &[2, 1]);
    }

    #[test]
    fn requests_and_blob_hashes_and_refusals() {
        let mut dep = vec![0u8];
        dep.extend([7u8; 192]);
        let r = requests(&[Bytes::from(dep)]).unwrap();
        assert_eq!(r.len(), 20 + 192);
        assert_eq!(le(&r, 0, 4), 20);
        assert_eq!(le(&r, 4, 4), 212);
        assert!(requests(&[Bytes::from_static(&[0, 1])]).is_err());
        assert!(requests(&[Bytes::from_static(&[9])]).is_err());
        // 0x03 tx with ten empty-string fields, then one hash
        let mut tx = vec![0x03, 0xc0 + 10 + 33 + 1];
        tx.extend([0x80; 10]);
        tx.extend([0xc0 + 33, 0xa0]);
        tx.extend([9u8; 32]);
        assert_eq!(blob_hashes(&tx).unwrap(), vec![B256::repeat_byte(9)]);
        assert!(blob_hashes(&[2, 0xc0]).unwrap().is_empty());
        assert!(blob_hashes(&[3, 0xc0]).is_err());
    }
}
