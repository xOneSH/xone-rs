//! `debug_executionWitness` and `debug_executionWitnessByBlockHash`: the geth/reth
//! `ExecutionWitness` shape `{state, codes, keys, headers}` of one block. The node re-executes the
//! block on its parent state ([`xone_executor::export_witness`]); this module turns the touched
//! accounts, slots and codes plus the parent-state proofs into the JSON-RPC answer.

use crate::eth::block_of;
use crate::server::Ctx;
use crate::types::{BlockRef, RpcError};
use alloy_primitives::{Address, Bytes, B256};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use xone_executor::witness::XdposInputs;
use xone_executor::Witness;
use xone_state::trie::AccountProof;
use xone_state::StateDiff;

/// geth `stateless.ExecutionWitness` as served over RPC.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecutionWitness {
    /// RLP trie nodes of the parent state that the block read (account and storage tries).
    pub state: Vec<Bytes>,
    /// Bytecode of every contract the block loaded.
    pub codes: Vec<Bytes>,
    /// Preimages of the hashed trie keys: 20-byte addresses and 32-byte storage slots.
    pub keys: Vec<Bytes>,
    /// RLP headers from the parent back to the lowest ancestor the block read (BLOCKHASH).
    pub headers: Vec<Bytes>,
    /// XDC chains only: the XDPoS inputs the geth fields cannot hold. `None` under
    /// Ethereum rules, so the geth answer stays byte-identical there.
    pub xdpos: Option<XdposInputs>,
}

/// The accounts and slots whose parent-state proofs the witness needs, sorted: those the block
/// read and those it wrote (`diff`), so the post-state root can be computed from the witness.
pub fn proof_targets(w: &Witness, diff: &StateDiff) -> Vec<(Address, Vec<B256>)> {
    let mut m: BTreeMap<Address, BTreeSet<B256>> = BTreeMap::new();
    for a in w.accounts.keys().chain(diff.accounts.keys()) {
        m.entry(*a).or_default();
    }
    for (a, s) in w.storage.keys().chain(diff.storage.keys()) {
        m.entry(*a).or_default().insert(*s);
    }
    m.into_iter()
        .map(|(a, s)| (a, s.into_iter().collect()))
        .collect()
}

/// Lowest ancestor number the block read, if any (the oldest header the witness must carry).
pub fn lowest_ancestor(w: &Witness) -> Option<u64> {
    w.ancestors.keys().next().copied()
}

/// Assemble the answer: the union of the proof nodes and the `collapse` nodes (what deletions
/// merge, [`xone_state::trie::Gone`]), the codes, and the key preimages. Each list is
/// de-duplicated and sorted so two runs over one block give the same bytes.
pub fn assemble(
    w: &Witness,
    diff: &StateDiff,
    proofs: &[(Address, AccountProof)],
    collapse: Vec<Bytes>,
    headers: Vec<Bytes>,
) -> ExecutionWitness {
    let mut state: BTreeSet<Bytes> = collapse.into_iter().collect();
    for (_, p) in proofs {
        state.extend(p.account_proof.iter().cloned());
        for (_, _, nodes) in &p.storage {
            state.extend(nodes.iter().cloned());
        }
    }
    let codes: BTreeSet<Bytes> = w.codes.values().cloned().collect();
    let mut keys = BTreeSet::new();
    for (a, slots) in proof_targets(w, diff) {
        keys.insert(Bytes::copy_from_slice(a.as_slice()));
        for s in slots {
            keys.insert(Bytes::copy_from_slice(s.as_slice()));
        }
    }
    ExecutionWitness {
        state: state.into_iter().collect(),
        codes: codes.into_iter().collect(),
        keys: keys.into_iter().collect(),
        headers,
        xdpos: None,
    }
}

pub fn to_json(w: &ExecutionWitness) -> Value {
    let mut v = json!({
        "state": w.state,
        "codes": w.codes,
        "keys": w.keys,
        "headers": w.headers,
    });
    if let Some(x) = &w.xdpos {
        v["xdpos"] = x.to_value();
    }
    v
}

/// The inverse of [`to_json`]: reads the answer back, `xdpos` included. A malformed answer is an
/// error, never a partly filled witness (a stored witness that does not decode is made again).
pub fn from_json(v: &Value) -> Result<ExecutionWitness, String> {
    let list = |k: &str| -> Result<Vec<Bytes>, String> {
        v.get(k)
            .and_then(Value::as_array)
            .ok_or_else(|| format!("witness: `{k}` is not a list"))?
            .iter()
            .map(|x| {
                let t = x
                    .as_str()
                    .ok_or_else(|| format!("witness: an entry of `{k}` is not a string"))?;
                alloy_primitives::hex::decode(t)
                    .map(Bytes::from)
                    .map_err(|e| format!("witness: `{k}`: {e}"))
            })
            .collect()
    };
    let xdpos = match v.get("xdpos") {
        None | Some(Value::Null) => None,
        Some(x) if !x.is_object() => return Err("witness: `xdpos` is not an object".into()),
        Some(x) => Some(XdposInputs::from_value(x).map_err(|e| format!("witness: xdpos: {e}"))?),
    };
    Ok(ExecutionWitness {
        state: list("state")?,
        codes: list("codes")?,
        keys: list("keys")?,
        headers: list("headers")?,
        xdpos,
    })
}

/// The RPC handler. On an XDC chain the answer also carries the `xdpos` object.
pub fn serve(c: &Ctx, r: BlockRef, _method: &str) -> Result<Value, RpcError> {
    let Some(b) = block_of(c, r)? else {
        return Err(RpcError::server("block not found"));
    };
    if b.header.number == 0 {
        return Err(RpcError::server("genesis has no execution witness"));
    }
    let w = c.be.state.execution_witness(b.hash, c.cancel)?;
    Ok(to_json(&w))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use alloy_primitives::{address, b256, U256};

    #[test]
    fn keys_cover_accounts_and_slots_and_lists_are_sorted_and_unique() {
        let a = address!("00000000000000000000000000000000000000aa");
        let b = address!("00000000000000000000000000000000000000bb");
        let s = b256!("0000000000000000000000000000000000000000000000000000000000000001");
        let mut w = empty();
        w.accounts.insert(b, None);
        w.accounts.insert(a, None);
        w.storage.insert((a, s), U256::from(7));
        w.codes
            .insert(B256::ZERO, Bytes::from_static(&[0x60, 0x00]));
        w.ancestors.insert(5, None);
        w.ancestors.insert(3, None);
        let d = StateDiff::default();
        assert_eq!(proof_targets(&w, &d), vec![(a, vec![s]), (b, vec![])]);
        assert_eq!(lowest_ancestor(&w), Some(3));
        let shared = Bytes::from_static(&[0xc0]);
        let proof = |extra: u8| AccountProof {
            account: None,
            account_proof: vec![shared.clone(), Bytes::from(vec![extra])],
            storage_root: B256::ZERO,
            storage: vec![(s, U256::ZERO, vec![Bytes::from(vec![extra, 1])])],
        };
        let out = assemble(&w, &d, &[(a, proof(2)), (b, proof(1))], vec![], vec![]);
        assert_eq!(out.state.len(), 5);
        assert!(out.state.windows(2).all(|p| p[0] < p[1]));
        assert_eq!(out.codes, vec![Bytes::from_static(&[0x60, 0x00])]);
        assert_eq!(
            out.keys,
            vec![
                Bytes::copy_from_slice(s.as_slice()),
                Bytes::copy_from_slice(a.as_slice()),
                Bytes::copy_from_slice(b.as_slice()),
            ]
        );
        let js = to_json(&out);
        for k in ["state", "codes", "keys", "headers"] {
            assert!(js[k].is_array(), "{k}");
        }
    }

    #[test]
    fn json_round_trips_with_and_without_xdpos() {
        let mut w = ExecutionWitness {
            state: vec![
                Bytes::from_static(&[0xc0]),
                Bytes::from_static(&[0x80, 0x01]),
            ],
            codes: vec![Bytes::from_static(&[0x60, 0x00])],
            keys: vec![Bytes::copy_from_slice(&[7u8; 20])],
            headers: vec![Bytes::from_static(&[0xc1, 0x00])],
            xdpos: None,
        };
        assert_eq!(from_json(&to_json(&w)).unwrap(), w);
        // through text, as the store keeps it
        let text = serde_json::to_vec(&to_json(&w)).unwrap();
        assert_eq!(
            from_json(&serde_json::from_slice(&text).unwrap()).unwrap(),
            w
        );
        let mut x = XdposInputs::default();
        x.masternodes.insert(
            5,
            Some(vec![Address::repeat_byte(1), Address::repeat_byte(2)]),
        );
        x.standbys.insert(5, None);
        x.burns.insert(5, Some(U256::from(9)));
        w.xdpos = Some(x);
        let back = from_json(&to_json(&w)).unwrap();
        assert_eq!(back, w);
    }

    #[test]
    fn a_malformed_answer_is_an_error() {
        let ok = to_json(&ExecutionWitness::default());
        assert!(from_json(&ok).is_ok());
        for bad in [
            json!({}),
            json!({"state": 1, "codes": [], "keys": [], "headers": []}),
            json!({"state": ["zz"], "codes": [], "keys": [], "headers": []}),
            json!({"state": [1], "codes": [], "keys": [], "headers": []}),
            json!({"state": [], "codes": [], "keys": [], "headers": [], "xdpos": 5}),
        ] {
            assert!(from_json(&bad).is_err(), "{bad}");
        }
    }

    fn empty() -> Witness {
        Witness {
            version: xone_executor::WITNESS_VERSION.into(),
            chain_id: 1,
            parent: xone_primitives::Header::default(),
            header: xone_primitives::Header::default(),
            author: Address::ZERO,
            transactions: vec![],
            ancestors: BTreeMap::new(),
            masternodes: BTreeMap::new(),
            standbys: BTreeMap::new(),
            burns: BTreeMap::new(),
            accounts: BTreeMap::new(),
            storage: BTreeMap::new(),
            codes: BTreeMap::new(),
            wide: BTreeMap::new(),
            headers: BTreeMap::new(),
            signs: BTreeMap::new(),
        }
    }
}
