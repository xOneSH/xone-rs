//! Cases from any archive JSON-RPC endpoint that answers state at a past block
//! (`eth_getBalance`, `eth_getTransactionCount`, `eth_getCode`, `eth_getStorageAt`) and
//! `eth_createAccessList`, without `debug_*` methods.
//!
//! The access set comes from `eth_createAccessList` at the parent block, plus the sender, the
//! recipient, the block's creator, its fee owner and any created contract. Every account and slot
//! in that set is read at the parent block. `eth_createAccessList` runs on the parent header, so it
//! can return a short list; [`settle`] then replays the case and reads whatever the replay needs and
//! the case lacks. There is no oracle post-state, so `diff_pre` and
//! `diff_post` stay empty. A case is meant for the engine differential (`xone-sweep diff-dir`).
//! Its archive comparison (gas, status, logs) can be off for a transaction that is not the first of its
//! block, because the earlier transactions of the block are not applied to the parent state.

use crate::{
    case::{AcctIn, BlockIn, Case, LogIn, ReceiptIn, TxIn},
    db::Misses,
    fetch::{header_of, hex_u64, is_special, Excluded, Rpc},
    replay::{replay_recording, ReplayError},
};
use alloy_primitives::{keccak256, Address, B256, U256};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    str::FromStr,
};
use xone_chainspec::{ForkBlock, Network};

const VALIDATOR: &str = "0x0000000000000000000000000000000000000088";
const VALIDATORS_STATE_SLOT: u8 = 1;

fn s(v: &Value) -> String {
    v.as_str().unwrap_or_default().to_string()
}

fn ok<'a>(a: &'a Value, what: &str) -> Result<&'a Value, Excluded> {
    if !a["error"].is_null() || a["result"].is_null() {
        return Err(format!("{what}: {}", a["error"]));
    }
    Ok(&a["result"])
}

/// A balance as `AcctIn` holds it: the low 256 bits, plus the true value when it is wider.
fn balance(hex: &str) -> (String, Option<String>) {
    let digits = hex.trim_start_matches("0x").trim_start_matches('0');
    if digits.len() <= 64 {
        return (
            format!("0x{}", if digits.is_empty() { "0" } else { digits }),
            None,
        );
    }
    let low = &digits[digits.len() - 64..];
    let low = low.trim_start_matches('0');
    (
        format!("0x{}", if low.is_empty() { "0" } else { low }),
        // whole bytes: an odd digit count would not parse as `Bytes` and read as narrow
        Some(format!(
            "0x{}{digits}",
            if digits.len() % 2 == 1 { "0" } else { "" }
        )),
    )
}

/// The case of transaction `tx` of `block` (both as `eth_getBlockByNumber` returns them, with
/// full transactions), read from `rpc`.
pub fn fetch_rpc_case(
    rpc: &mut Rpc,
    net: Network,
    block: &Value,
    tx: &Value,
) -> Result<Result<Case, Excluded>, String> {
    let number = hex_u64(&block["number"]);
    let spec = net.spec();
    let at = format!("{:#x}", number.saturating_sub(1));
    let hash = s(&tx["hash"]);
    let ty = hex_u64(&tx["type"]) as u8;
    if ty == 3 || ty > 4 {
        return Ok(Err(format!("tx type {ty} is not covered by xone-evm")));
    }
    if ty >= 1 && !spec.is_eip1559(number) {
        return Ok(Err("typed tx before Eip1559Block".into()));
    }
    let miner = match xone_evm::fees::block_author(&spec, &header_of(block)?) {
        Ok(a) => a,
        Err(e) => return Ok(Err(format!("block author: {e}"))),
    };
    let fee_to_owner = matches!(spec.effective.tip_trc21_fee, ForkBlock::At(b) if number > b);
    let mut call = json!({
        "from": tx["from"], "gas": tx["gas"], "value": tx["value"], "data": tx["input"],
    });
    if let Some(to) = tx["to"].as_str() {
        call["to"] = json!(to);
    }
    if ty == 2 || ty == 4 {
        call["maxFeePerGas"] = tx["maxFeePerGas"].clone();
        call["maxPriorityFeePerGas"] = tx["maxPriorityFeePerGas"].clone();
    } else {
        call["gasPrice"] = tx["gasPrice"].clone();
    }
    if tx["accessList"].is_array() {
        call["accessList"] = tx["accessList"].clone();
    }
    let mut calls = vec![
        ("eth_getTransactionReceipt", json!([hash])),
        ("eth_createAccessList", json!([call, at])),
    ];
    if fee_to_owner {
        let mut key = [0u8; 64];
        key[12..32].copy_from_slice(miner.as_slice());
        key[63] = VALIDATORS_STATE_SLOT;
        calls.push((
            "eth_getStorageAt",
            json!([VALIDATOR, format!("{:#x}", keccak256(key)), at]),
        ));
    }
    let a = rpc.batch(calls)?;
    let rc = match ok(&a[0], "receipt") {
        Ok(r) => r.clone(),
        Err(e) => return Ok(Err(e)),
    };
    let acl = match ok(&a[1], "eth_createAccessList") {
        Ok(r) => r.clone(),
        Err(e) => return Ok(Err(e)),
    };
    let owner = a
        .get(2)
        .and_then(|x| x["result"].as_str())
        .map(|w| format!("0x{}", &w[w.len().saturating_sub(40)..]));
    // the access set
    let mut set: BTreeMap<Address, BTreeSet<String>> = BTreeMap::new();
    let mut add = |a: &str| {
        if let Ok(a) = Address::from_str(a) {
            set.entry(a).or_default();
        }
    };
    add(&s(&tx["from"]));
    if let Some(to) = tx["to"].as_str() {
        add(to);
    }
    add(&format!("{miner:#x}"));
    if let Some(o) = &owner {
        add(o);
    }
    if let Some(c) = rc["contractAddress"].as_str() {
        add(c);
    }
    for list in [&acl["accessList"], &tx["accessList"]] {
        for i in list.as_array().into_iter().flatten() {
            let Ok(a) = Address::from_str(&s(&i["address"])) else {
                continue;
            };
            let slots = set.entry(a).or_default();
            for k in i["storageKeys"].as_array().into_iter().flatten() {
                slots.insert(s(k).to_lowercase());
            }
        }
    }
    // the state of the set at the parent block
    let mut pre = BTreeMap::new();
    for (addr, slots) in &set {
        let ah = format!("{addr:#x}");
        let mut q = vec![
            ("eth_getBalance", json!([ah, at])),
            ("eth_getTransactionCount", json!([ah, at])),
            ("eth_getCode", json!([ah, at])),
        ];
        for k in slots {
            q.push(("eth_getStorageAt", json!([ah, k, at])));
        }
        let r = rpc.batch(q)?;
        for (i, x) in r.iter().enumerate() {
            if let Err(e) = ok(x, "state read") {
                return Ok(Err(format!("{ah} read {i}: {e}")));
            }
        }
        let (bal, wide) = balance(&s(&r[0]["result"]));
        let code = s(&r[2]["result"]);
        let storage = slots
            .iter()
            .zip(&r[3..])
            .map(|(k, v)| (k.clone(), s(&v["result"])))
            .collect();
        pre.insert(
            ah,
            AcctIn {
                balance: Some(bal),
                wide_balance: wide,
                nonce: Some(hex_u64(&r[1]["result"])),
                code: (code.len() > 2).then_some(code),
                storage,
            },
        );
    }
    let case = Case {
        name: format!(
            "{}-rpc-{number}-{}",
            net.name(),
            hex_u64(&tx["transactionIndex"])
        ),
        coupling: None,
        network: net.name().to_string(),
        block: BlockIn {
            number,
            timestamp: hex_u64(&block["timestamp"]),
            miner: format!("{miner:#x}"),
            gas_limit: hex_u64(&block["gasLimit"]),
            difficulty: s(&block["difficulty"]),
            base_fee: block["baseFeePerGas"].as_str().map(str::to_string),
        },
        owner,
        tx: TxIn {
            hash,
            index: hex_u64(&tx["transactionIndex"]),
            ty,
            from: s(&tx["from"]),
            to: tx["to"].as_str().map(str::to_string),
            input: s(&tx["input"]),
            value: s(&tx["value"]),
            gas: hex_u64(&tx["gas"]),
            nonce: hex_u64(&tx["nonce"]),
            gas_price: s(if ty == 2 || ty == 4 {
                &tx["maxFeePerGas"]
            } else {
                &tx["gasPrice"]
            }),
            max_priority_fee: tx["maxPriorityFeePerGas"].as_str().map(str::to_string),
            access_list: tx["accessList"]
                .as_array()
                .map(|l| {
                    l.iter()
                        .map(|i| {
                            (
                                s(&i["address"]),
                                i["storageKeys"]
                                    .as_array()
                                    .map(|k| k.iter().map(s).collect())
                                    .unwrap_or_default(),
                            )
                        })
                        .collect()
                })
                .unwrap_or_default(),
            authorization_list: Vec::new(),
        },
        receipt: ReceiptIn {
            status: hex_u64(&rc["status"]) as u8,
            gas_used: hex_u64(&rc["gasUsed"]),
            contract_address: rc["contractAddress"].as_str().map(str::to_string),
            logs: rc["logs"]
                .as_array()
                .map(|l| {
                    l.iter()
                        .map(|x| LogIn {
                            address: s(&x["address"]),
                            topics: x["topics"]
                                .as_array()
                                .map(|t| t.iter().map(s).collect())
                                .unwrap_or_default(),
                            data: s(&x["data"]),
                        })
                        .collect()
                })
                .unwrap_or_default(),
        },
        pre,
        diff_pre: BTreeMap::new(),
        diff_post: BTreeMap::new(),
        hashes: BTreeMap::new(),
        token_fee: None,
        execution_gas: None,
        state_gas: None,
    };
    if ty == 4 {
        return Ok(Err(
            "type-4 authorizations need the recovered authority".into()
        ));
    }
    let mut case = case;
    if let Err(e) = settle(&mut case, |c, need| fill(rpc, &at, c, need)) {
        return Ok(Err(format!("witness: {e}")));
    }
    Ok(Ok(case))
}

/// What a replay needs that the case does not hold.
pub enum Need {
    /// Accounts and slots the replay read; the case holds none of them.
    State(Misses),
    /// The hash of a block the transaction read with BLOCKHASH.
    Hash(u64),
}

/// Replay `case` until it reads nothing it does not hold, asking `fill` for each thing it lacks.
///
/// `eth_createAccessList` runs the call on the parent block's header, not on the block's own, so
/// it can revert or take another path (a time or number check) and return a short list. Slots the
/// real run reads but the list lacks would read as zero, and the replay would price them as zero
/// (xone-evm and revm agree on that, and both differ from the archive receipt). The replay itself
/// is the witness: what it reads and the case lacks is fetched, until a replay reads nothing new.
// ponytail: at most 300 rounds, as the block hash loop was; a transaction that reads thousands of
// slots in dependent order would need a batched trace instead.
pub fn settle(
    case: &mut Case,
    mut fill: impl FnMut(&mut Case, Need) -> Result<(), String>,
) -> Result<(), String> {
    for _ in 0..300 {
        let (r, misses) = replay_recording(case);
        if let Err(ReplayError::MissingBlockHash(n)) = r {
            fill(case, Need::Hash(n))?;
            continue;
        }
        if misses == Misses::default() {
            return Ok(());
        }
        fill(case, Need::State(misses))?;
    }
    Err("the replay still reads state it does not hold after 300 rounds".into())
}

fn fill(rpc: &mut Rpc, at: &str, c: &mut Case, need: Need) -> Result<(), String> {
    let key = |k: &U256| format!("{:#x}", B256::from(k.to_be_bytes::<32>()));
    match need {
        Need::Hash(n) => {
            let a = rpc.batch(vec![(
                "eth_getBlockByNumber",
                json!([format!("{n:#x}"), false]),
            )])?;
            c.hashes.insert(n, s(&a[0]["result"]["hash"]));
        }
        Need::State(m) => {
            let mut set: BTreeMap<Address, BTreeSet<String>> = BTreeMap::new();
            for a in &m.accounts {
                set.entry(*a).or_default();
            }
            for (a, k) in &m.slots {
                set.entry(*a).or_default().insert(key(k));
            }
            for (addr, slots) in set {
                let ah = format!("{addr:#x}");
                // an account the case holds needs only its slots
                let held = c.pre.contains_key(&ah);
                let mut q = Vec::new();
                if !held {
                    q.extend([
                        ("eth_getBalance", json!([ah, at])),
                        ("eth_getTransactionCount", json!([ah, at])),
                        ("eth_getCode", json!([ah, at])),
                    ]);
                }
                let first = q.len();
                for k in &slots {
                    q.push(("eth_getStorageAt", json!([ah, k, at])));
                }
                let r = rpc.batch(q)?;
                for (i, x) in r.iter().enumerate() {
                    ok(x, "state read").map_err(|e| format!("{ah} read {i}: {e}"))?;
                }
                let storage = slots
                    .iter()
                    .zip(&r[first..])
                    .map(|(k, v)| (k.clone(), s(&v["result"])));
                if held {
                    c.pre.get_mut(&ah).unwrap().storage.extend(storage);
                } else {
                    let (bal, wide) = balance(&s(&r[0]["result"]));
                    let code = s(&r[2]["result"]);
                    c.pre.insert(
                        ah,
                        AcctIn {
                            balance: Some(bal),
                            wide_balance: wide,
                            nonce: Some(hex_u64(&r[1]["result"])),
                            code: (code.len() > 2).then_some(code),
                            storage: storage.collect(),
                        },
                    );
                }
            }
        }
    }
    Ok(())
}

/// Whether a transaction of `block` goes to an engine at all (not a special or XDCx empty one).
pub fn wanted(tx: &Value) -> bool {
    tx["to"].as_str().is_none_or(|t| !is_special(t))
}

#[cfg(test)]
mod tests {
    use super::balance;
    use xone_primitives::WideBalance;

    #[test]
    fn a_wide_balance_reads_back_wide() {
        // Apothem 45,000,001: a fee owner holding 2^256 + 0x74b9...135f
        let (low, wide) =
            balance("0x100000000000000000000000000000000000000000074b9311cca723180bc135f");
        assert_eq!(low, "0x74b9311cca723180bc135f");
        let raw = crate::db::bytes(&wide.unwrap());
        assert!(WideBalance::from_be_bytes(&raw).is_wide());
        assert_eq!(balance("0x0"), ("0x0".into(), None));
    }
}
