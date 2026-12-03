//! `eth_getProof` answers as witness material (`--state proofs`).
//!
//! `xone verify stateless --state proofs` builds the witness of a block from the proofs of the
//! accounts and slots it accesses, for endpoints that serve no `debug_executionWitness` (geth-XDC).
//! The endpoint is not trusted: [`verify_account_proof`] checks every node chain against the
//! parent state root (accounts) or the account's storage root (slots), and the account fields in
//! the answer against the leaf, before a node is used. [`verify_code`] checks a contract's code
//! against its code hash. [`prestate_accesses`] reads the accounts and slots of a
//! `prestateTracer` trace, the first pass of the trace-then-batch plan.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{hex, keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use alloy_trie::{proof::verify_proof, Nibbles, EMPTY_ROOT_HASH};
use serde_json::Value;
use xone_primitives::WideBalance;
use xone_state::Account;

/// What a verified `eth_getProof` answer gives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub address: Address,
    /// `None`: the account is not in the trie (an exclusion proof was checked).
    pub account: Option<Account>,
    /// The slots asked for, with their proven values (zero for an absent slot).
    pub slots: Vec<(B256, U256)>,
    /// Every node of the account proof and of the slot proofs.
    pub nodes: Vec<Bytes>,
}

fn bytes_of(v: &Value, what: &str) -> Result<Vec<u8>, String> {
    let s = v.as_str().ok_or_else(|| format!("{what}: not a string"))?;
    let h = s.strip_prefix("0x").unwrap_or(s);
    let padded;
    let h = if h.len() % 2 == 1 {
        padded = format!("0{h}");
        &padded
    } else {
        h
    };
    hex::decode(h).map_err(|e| format!("{what}: {e}"))
}

fn hash_of(v: &Value, what: &str) -> Result<B256, String> {
    let b = bytes_of(v, what)?;
    (b.len() == 32)
        .then(|| B256::from_slice(&b))
        .ok_or_else(|| format!("{what}: not 32 bytes"))
}

fn nodes_of(v: &Value, what: &str) -> Result<Vec<Bytes>, String> {
    v.as_array()
        .ok_or_else(|| format!("{what}: not a list"))?
        .iter()
        .map(|n| bytes_of(n, what).map(Bytes::from))
        .collect()
}

/// Checks `value` (the RLP of the leaf, `None` for absence) at `key` against `root` over `nodes`.
fn check(root: B256, key: B256, value: Option<Vec<u8>>, nodes: &[Bytes]) -> bool {
    verify_proof(root, Nibbles::unpack(key), value, nodes).is_ok()
}

/// Verifies an `eth_getProof` answer for `address` against `state_root`. `asked` are the slots that
/// were requested: the answer must prove every one of them. Any mismatch is an error and none of
/// the answer's nodes is to be used.
pub fn verify_account_proof(
    state_root: B256,
    address: Address,
    answer: &Value,
    asked: &[B256],
) -> Result<Verified, String> {
    let bad = |m: String| format!("proof of {address:#x}: {m}");
    let get = |k: &str| answer.get(k).ok_or_else(|| bad(format!("no {k}")));
    let account_nodes = nodes_of(get("accountProof")?, "accountProof").map_err(bad)?;
    let nonce = {
        let b = bytes_of(get("nonce")?, "nonce").map_err(bad)?;
        if b.len() > 8 {
            return Err(bad("nonce wider than 64 bits".into()));
        }
        b.iter().fold(0u64, |n, x| (n << 8) | u64::from(*x))
    };
    let balance = WideBalance::from_be_bytes(&bytes_of(get("balance")?, "balance").map_err(bad)?);
    let code_hash = hash_of(get("codeHash")?, "codeHash").map_err(bad)?;
    let storage_hash = hash_of(get("storageHash")?, "storageHash").map_err(bad)?;
    let empty_fields = nonce == 0
        && balance == WideBalance::default()
        && (code_hash.is_zero() || code_hash == KECCAK256_EMPTY)
        && (storage_hash.is_zero() || storage_hash == EMPTY_ROOT_HASH);
    let leaf = Account {
        nonce,
        balance,
        storage_root: if storage_hash.is_zero() {
            EMPTY_ROOT_HASH
        } else {
            storage_hash
        },
        code_hash: if code_hash.is_zero() {
            KECCAK256_EMPTY
        } else {
            code_hash
        },
    };
    let key = keccak256(address);
    let account = if empty_fields && check(state_root, key, None, &account_nodes) {
        None
    } else if check(state_root, key, Some(leaf.rlp()), &account_nodes) {
        Some(leaf)
    } else {
        return Err(bad(format!(
            "the account proof does not prove these fields under state root {state_root:#x}"
        )));
    };
    let storage_root = account.as_ref().map_or(EMPTY_ROOT_HASH, |a| a.storage_root);
    let mut nodes = account_nodes;
    let mut slots = Vec::new();
    let proofs = get("storageProof")?
        .as_array()
        .ok_or_else(|| bad("storageProof: not a list".into()))?;
    for slot in asked {
        let item = proofs
            .iter()
            .find(|p| {
                p.get("key")
                    .and_then(|k| bytes_of(k, "key").ok())
                    .and_then(|k| U256::try_from_be_slice(&k))
                    .is_some_and(|k| k == U256::from_be_bytes(slot.0))
            })
            .ok_or_else(|| bad(format!("no proof of slot {slot:#x}")))?;
        let value = {
            let b = bytes_of(item.get("value").unwrap_or(&Value::Null), "value").map_err(bad)?;
            if b.len() > 32 {
                return Err(bad("slot value wider than 256 bits".into()));
            }
            U256::from_be_slice(&b)
        };
        let slot_nodes =
            nodes_of(item.get("proof").unwrap_or(&Value::Null), "storage proof").map_err(bad)?;
        let rlp = (!value.is_zero()).then(|| alloy_rlp::encode(value));
        if account.is_none() {
            if !value.is_zero() || !slot_nodes.is_empty() {
                return Err(bad(format!("slot {slot:#x} of an absent account")));
            }
        } else if !check(storage_root, keccak256(slot), rlp, &slot_nodes) {
            return Err(bad(format!(
                "the proof of slot {slot:#x} does not prove value {value:#x} under storage root {storage_root:#x}"
            )));
        }
        nodes.extend(slot_nodes);
        slots.push((*slot, value));
    }
    Ok(Verified {
        address,
        account,
        slots,
        nodes,
    })
}

/// A contract's code must hash to the code hash of its account.
pub fn verify_code(code_hash: B256, code: &[u8]) -> Result<(), String> {
    let got = keccak256(code);
    if got == code_hash {
        Ok(())
    } else {
        Err(format!(
            "code hashes to {got:#x}, the account has {code_hash:#x}"
        ))
    }
}

/// The accounts and slots of a `debug_traceBlockByNumber` answer made with the `prestateTracer`
/// (one result per transaction, an object of address to `{balance, nonce, code, storage}`). Both
/// the diff form (`pre` and `post`) and the plain form are read.
pub fn prestate_accesses(trace: &Value) -> Result<BTreeMap<Address, BTreeSet<B256>>, String> {
    let items = trace.as_array().ok_or("trace: not a list")?;
    let mut out: BTreeMap<Address, BTreeSet<B256>> = BTreeMap::new();
    let mut add = |state: &Value| -> Result<(), String> {
        let Some(m) = state.as_object() else {
            return Ok(());
        };
        for (a, acc) in m {
            let addr: Address = a.parse().map_err(|_| format!("trace: bad address {a}"))?;
            let slots = out.entry(addr).or_default();
            if let Some(st) = acc.get("storage").and_then(Value::as_object) {
                for k in st.keys() {
                    let b = hex::decode(k.strip_prefix("0x").unwrap_or(k))
                        .map_err(|e| format!("trace: bad slot {k}: {e}"))?;
                    if b.len() > 32 {
                        return Err(format!("trace: slot {k} is wider than 32 bytes"));
                    }
                    slots.insert(B256::from(U256::from_be_slice(&b)));
                }
            }
        }
        Ok(())
    };
    for item in items {
        let r = item.get("result").unwrap_or(item);
        if let Some(e) = item.get("error") {
            return Err(format!("trace: {e}"));
        }
        match (r.get("pre"), r.get("post")) {
            (Some(pre), post) => {
                add(pre)?;
                if let Some(p) = post {
                    add(p)?;
                }
            }
            _ => add(r)?,
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use xone_state::trie::{account_proof, state_root_hashed, storage_proof, storage_root_hashed};

    fn q(v: U256) -> Value {
        json!(format!("0x{v:x}"))
    }

    struct Fixture {
        root: B256,
        addr: Address,
        slot: B256,
        answer: Value,
    }

    /// Three accounts, one with two storage slots; the answer for it, as a node would give it.
    fn fixture() -> Fixture {
        let slots = [
            (keccak256(B256::from(U256::from(1u64))), U256::from(11u64)),
            (keccak256(B256::from(U256::from(2u64))), U256::from(22u64)),
        ];
        let storage_root = storage_root_hashed(slots);
        let addr = Address::repeat_byte(7);
        let mut accounts = BTreeMap::new();
        for (i, a) in (0u64..).zip([Address::repeat_byte(1), addr, Address::repeat_byte(9)]) {
            accounts.insert(
                keccak256(a),
                Account {
                    nonce: i,
                    balance: WideBalance::from(U256::from(1000 + i)),
                    storage_root: if a == addr {
                        storage_root
                    } else {
                        EMPTY_ROOT_HASH
                    },
                    ..Account::default()
                },
            );
        }
        let root = state_root_hashed(accounts.clone());
        let (acc, nodes) = account_proof(accounts, root, addr).unwrap();
        let acc = acc.unwrap();
        let hex_nodes = |n: &[Bytes]| {
            n.iter()
                .map(|b| json!(hex::encode_prefixed(b)))
                .collect::<Vec<_>>()
        };
        let slot = B256::from(U256::from(1u64));
        let (v1, p1) = storage_proof(slots, storage_root, slot).unwrap();
        let absent = B256::from(U256::from(5u64));
        let (v0, p0) = storage_proof(slots, storage_root, absent).unwrap();
        assert!(v0.is_zero());
        let answer = json!({
            "address": format!("{addr:#x}"),
            "accountProof": hex_nodes(&nodes),
            "nonce": format!("0x{:x}", acc.nonce),
            "balance": q(acc.balance.to_u256().unwrap()),
            "codeHash": format!("{:#x}", acc.code_hash),
            "storageHash": format!("{:#x}", acc.storage_root),
            "storageProof": [
                {"key": format!("{slot:#x}"), "value": q(v1), "proof": hex_nodes(&p1)},
                {"key": format!("{absent:#x}"), "value": "0x0", "proof": hex_nodes(&p0)},
            ],
        });
        Fixture {
            root,
            addr,
            slot,
            answer,
        }
    }

    #[test]
    fn a_good_answer_verifies_and_returns_its_nodes() {
        let f = fixture();
        let absent = B256::from(U256::from(5u64));
        let v = verify_account_proof(f.root, f.addr, &f.answer, &[f.slot, absent]).unwrap();
        assert_eq!(v.slots, [(f.slot, U256::from(11u64)), (absent, U256::ZERO)]);
        assert_eq!(v.account.unwrap().nonce, 1);
        assert!(!v.nodes.is_empty());
    }

    #[test]
    fn a_storage_key_wider_than_256_bits_is_no_match_not_a_panic() {
        let f = fixture();
        let mut a = f.answer.clone();
        let wide = format!("0x01{}", "00".repeat(32));
        a["storageProof"]
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"key": wide, "value": "0x0", "proof": []}));
        let v = verify_account_proof(f.root, f.addr, &a, &[f.slot]).unwrap();
        assert_eq!(v.slots, [(f.slot, U256::from(11u64))]);
    }

    #[test]
    fn a_changed_field_a_changed_node_or_another_root_is_refused() {
        let f = fixture();
        let asked = [f.slot];
        for (path, value) in [
            ("balance", json!("0x1")),
            ("nonce", json!("0x9")),
            ("codeHash", json!(format!("{:#x}", B256::repeat_byte(3)))),
            ("storageHash", json!(format!("{:#x}", B256::repeat_byte(4)))),
        ] {
            let mut a = f.answer.clone();
            a[path] = value;
            assert!(
                verify_account_proof(f.root, f.addr, &a, &asked).is_err(),
                "{path}"
            );
        }
        // a node of the account proof with one byte changed
        let mut a = f.answer.clone();
        let n = a["accountProof"][0].as_str().unwrap().to_owned();
        let flipped = format!(
            "{}{}",
            &n[..n.len() - 2],
            if n.ends_with("00") { "01" } else { "00" }
        );
        a["accountProof"][0] = json!(flipped);
        assert!(verify_account_proof(f.root, f.addr, &a, &asked).is_err());
        // the slot value changed
        let mut a = f.answer.clone();
        a["storageProof"][0]["value"] = json!("0x12");
        let e = verify_account_proof(f.root, f.addr, &a, &asked).unwrap_err();
        assert!(e.contains("does not prove value"), "{e}");
        // a slot proof taken for another slot
        let mut a = f.answer.clone();
        let p = a["storageProof"][1]["proof"].clone();
        a["storageProof"][0]["proof"] = p;
        assert!(verify_account_proof(f.root, f.addr, &a, &asked).is_err());
        // another state root
        assert!(verify_account_proof(B256::repeat_byte(1), f.addr, &f.answer, &asked).is_err());
        // a slot that was asked for but not answered
        let e = verify_account_proof(f.root, f.addr, &f.answer, &[B256::from(U256::from(99u64))])
            .unwrap_err();
        assert!(e.contains("no proof of slot"), "{e}");
    }

    #[test]
    fn an_absent_account_needs_an_exclusion_proof() {
        let f = fixture();
        let ghost = Address::repeat_byte(0x55);
        // the proof of another account does not show that `ghost` is absent
        let mut a = f.answer.clone();
        a["nonce"] = json!("0x0");
        a["balance"] = json!("0x0");
        a["codeHash"] = json!(format!("{:#x}", B256::ZERO));
        a["storageHash"] = json!(format!("{:#x}", B256::ZERO));
        a["storageProof"] = json!([]);
        let mut accounts = BTreeMap::new();
        for x in [Address::repeat_byte(1), f.addr, Address::repeat_byte(9)] {
            accounts.insert(keccak256(x), Account::default());
        }
        let root = state_root_hashed(accounts.clone());
        let (none, nodes) = account_proof(accounts, root, ghost).unwrap();
        assert!(none.is_none());
        a["accountProof"] = json!(nodes
            .iter()
            .map(|b| json!(hex::encode_prefixed(b)))
            .collect::<Vec<_>>());
        let v = verify_account_proof(root, ghost, &a, &[]).unwrap();
        assert!(v.account.is_none());
        // the same fields claimed for an account that is in the trie are refused
        assert!(verify_account_proof(f.root, f.addr, &a, &[]).is_err());
    }

    #[test]
    fn code_must_match_its_hash() {
        let code = [0x60u8, 0x01];
        assert!(verify_code(keccak256(code), &code).is_ok());
        assert!(verify_code(keccak256(code), &[0x60, 0x02]).is_err());
    }

    #[test]
    fn prestate_accesses_reads_plain_and_diff_traces() {
        let a = format!("{:#x}", Address::repeat_byte(1));
        let b = format!("{:#x}", Address::repeat_byte(2));
        let slot = format!("{:#x}", B256::from(U256::from(3u64)));
        let plain = json!([{"txHash": "0x00", "result": {&a: {"balance": "0x1", "storage": {&slot: "0x5"}}, &b: {"balance": "0x2"}}}]);
        let m = prestate_accesses(&plain).unwrap();
        assert_eq!(m.len(), 2);
        assert_eq!(m[&Address::repeat_byte(1)].len(), 1);
        let diff = json!([{"result": {"pre": {&a: {"storage": {&slot: "0x5"}}}, "post": {&b: {"balance": "0x2"}}}}]);
        assert_eq!(prestate_accesses(&diff).unwrap().len(), 2);
        assert!(prestate_accesses(&json!([{"error": "boom"}])).is_err());
        assert!(prestate_accesses(&json!({"a": 1})).is_err());
    }
}
