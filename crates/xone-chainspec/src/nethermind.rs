//! Load a Nethermind `engine.XDPoSSubnet` chainspec (#2389).
//!
//! The public example (chain id 63473) is in Nethermind.Xdc/README.md at
//! `eeea280167c1`. This module translates that file into the official geth-style
//! genesis that [`ChainSpec::from_genesis_json`] already understands, then
//! leaves 50/51 refusal and subnet header layout on that path.

use serde_json::{json, Map, Value};

use crate::{ChainSpec, Error, Genesis};

/// Whether `json` is a Nethermind chainspec with `engine.XDPoSSubnet`.
pub fn is_nethermind_subnet(json: &str) -> bool {
    serde_json::from_str::<Value>(json)
        .ok()
        .and_then(|v| engine_subnet(&v).map(|_| ()))
        .is_some()
}

fn object_get_ci<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a Value> {
    obj.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn engine_subnet(v: &Value) -> Option<&Value> {
    let engine = v.get("engine")?.as_object()?;
    object_get_ci(engine, "XDPoSSubnet")
}

fn params_of(engine: &Value) -> &Value {
    engine
        .as_object()
        .and_then(|o| object_get_ci(o, "params"))
        .unwrap_or(engine)
}

fn field<'a>(obj: &'a Value, name: &str) -> Option<&'a Value> {
    obj.as_object().and_then(|o| object_get_ci(o, name))
}

fn as_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => {
            let s = s.trim();
            if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(hex, 16).ok()
            } else {
                s.parse().ok()
            }
        }
        _ => None,
    }
}

/// Translate a Nethermind `engine.XDPoSSubnet` chainspec into [`ChainSpec`] and
/// [`Genesis`]. Chain id 50 and 51 are refused by the official genesis path.
pub fn load_nethermind_subnet(json: &str) -> Result<(ChainSpec, Genesis), Error> {
    let v: Value = serde_json::from_str(json)?;
    let engine = engine_subnet(&v).ok_or(Error::MissingConfig("engine.XDPoSSubnet"))?;
    if let Some(obj) = v.get("engine").and_then(Value::as_object) {
        if obj.len() != 1 {
            return Err(Error::invalid(
                "engine",
                "XDPoSSubnet must be the only engine in the file",
            ));
        }
    }
    let geth = to_geth_genesis(&v, engine)?;
    let raw = geth.to_string();
    let spec = ChainSpec::from_genesis_json(&raw)?;
    let genesis = Genesis::from_json(&raw)?;
    Ok((spec, genesis))
}

fn to_geth_genesis(v: &Value, engine: &Value) -> Result<Value, Error> {
    let p = params_of(engine);
    let chain_id = field(&v["params"], "chainId")
        .and_then(as_u64)
        .or_else(|| {
            field(v, "params")
                .and_then(|p| field(p, "chainId"))
                .and_then(as_u64)
        })
        .ok_or(Error::MissingConfig("params.chainId"))?;

    let epoch = field(p, "epoch")
        .and_then(as_u64)
        .ok_or(Error::MissingConfig("engine.XDPoSSubnet.params.epoch"))?;
    let gap = field(p, "gap")
        .and_then(as_u64)
        .ok_or(Error::MissingConfig("engine.XDPoSSubnet.params.gap"))?;
    let reward = field(p, "reward").and_then(as_u64).unwrap_or(0);
    let switch_block = field(p, "switchBlock").and_then(as_u64).unwrap_or(0);
    let switch_epoch = field(p, "switchEpoch").and_then(as_u64).unwrap_or(0);
    let foundation = field(p, "foundationWalletAddr")
        .and_then(Value::as_str)
        .unwrap_or("0x0000000000000000000000000000000000000068");

    let v2_list = field(p, "v2Configs")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or(Vec::new());
    let mut all_configs = Map::new();
    let mut period = 2u64;
    if v2_list.is_empty() {
        all_configs.insert(
            "0".into(),
            json!({
                "switchRound": 0,
                "minePeriod": period,
                "timeoutSyncThreshold": 3,
                "timeoutPeriod": 10,
                "certificateThreshold": 0.667,
            }),
        );
    } else {
        for (i, row) in v2_list.iter().enumerate() {
            let round = field(row, "switchRound").and_then(as_u64).unwrap_or(0);
            if i == 0 {
                if let Some(m) = field(row, "minePeriod").and_then(as_u64) {
                    period = m;
                }
            }
            let mut cfg = Map::new();
            cfg.insert("switchRound".into(), json!(round));
            for src in [
                "minePeriod",
                "timeoutSyncThreshold",
                "timeoutPeriod",
                "certificateThreshold",
                "maxMasternodes",
                "maxProtectorNodes",
                "maxObserverNodes",
                "masternodeReward",
                "protectorReward",
                "observerReward",
                "minimumMinerBlockPerEpoch",
                "limitPenaltyEpoch",
                "minimumSigningTx",
            ] {
                if let Some(x) = field(row, src) {
                    cfg.insert(src.into(), x.clone());
                }
            }
            all_configs.insert(round.to_string(), Value::Object(cfg));
        }
    }

    let name = v
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("xdc-subnet");

    let gen = v.get("genesis").cloned().unwrap_or(json!({}));
    let extra = field(&gen, "extraData")
        .cloned()
        .ok_or(Error::MissingConfig("genesis.extraData"))?;
    let difficulty = field(&gen, "difficulty").cloned().unwrap_or(json!("0x1"));
    let gas_limit = field(&gen, "gasLimit")
        .cloned()
        .unwrap_or(json!("0x47b760"));
    let timestamp = field(&gen, "timestamp").cloned().unwrap_or(json!("0x0"));
    let parent = field(&gen, "parentHash").cloned().unwrap_or(json!(
        "0x0000000000000000000000000000000000000000000000000000000000000000"
    ));
    let coinbase = field(&gen, "author")
        .or_else(|| field(&gen, "coinbase"))
        .cloned()
        .unwrap_or(json!("0x0000000000000000000000000000000000000000"));
    let nonce = field(&gen, "nonce").cloned().unwrap_or(json!("0x0"));
    let mix = field(&gen, "mixHash")
        .or_else(|| field(&gen, "mixhash"))
        .cloned()
        .unwrap_or(json!(
            "0x0000000000000000000000000000000000000000000000000000000000000000"
        ));

    let mut alloc = Map::new();
    if let Some(accounts) = v.get("accounts").and_then(Value::as_object) {
        for (k, acc) in accounts {
            let addr = normalize_addr(k)?;
            let mut out = Map::new();
            if let Some(b) = field(acc, "balance") {
                out.insert("balance".into(), b.clone());
            }
            if let Some(c) = field(acc, "code") {
                out.insert("code".into(), c.clone());
            }
            if let Some(n) = field(acc, "nonce") {
                out.insert("nonce".into(), n.clone());
            }
            if let Some(s) = field(acc, "storage") {
                out.insert("storage".into(), s.clone());
            }
            alloc.insert(addr, Value::Object(out));
        }
    }

    Ok(json!({
        "config": {
            "chainId": chain_id,
            "XDPoS": {
                "networkName": name,
                "period": period,
                "epoch": epoch,
                "gap": gap,
                "reward": reward,
                "foudationWalletAddr": foundation,
                "v2": {
                    "switchBlock": switch_block,
                    "switchEpoch": switch_epoch,
                    "allConfigs": all_configs,
                }
            }
        },
        "nonce": nonce,
        "timestamp": timestamp,
        "extraData": extra,
        "gasLimit": gas_limit,
        "difficulty": difficulty,
        "mixHash": mix,
        "coinbase": coinbase,
        "parentHash": parent,
        "alloc": alloc,
    }))
}

fn normalize_addr(s: &str) -> Result<String, Error> {
    let t = s.trim().trim_start_matches("0x").trim_start_matches("0X");
    if t.len() > 40 || t.chars().any(|c| !c.is_ascii_hexdigit()) {
        return Err(Error::invalid("accounts", s));
    }
    Ok(format!("0x{t:0>40}"))
}
