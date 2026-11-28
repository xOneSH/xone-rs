//! `xone network init` (issue #223, first slice): the files of a private XDPoS network of `M`
//! masternodes on one host, from the devnet genesis (the layout of `ops/devnet/gen.py`, through
//! [`crate::dev::chain_with`]).
//!
//! `<out>/genesis.json`, `<out>/forks.json` (for `--override.genesis` and `--chainspec`), and per node
//! `k` (1-based) `<out>/node<k>/config.toml`, `<out>/node<k>/data/nodekey`,
//! `<out>/node<k>/data/static-nodes.json` (every other node) and `<out>/node<k>/validator.key` (the
//! masternode's secret key, hex, mode 0600; it signs nothing until the operator imports it into a
//! keystore). Every node listens on `127.0.0.1`, p2p port `base_port + k - 1`, HTTP `8545 + k - 1`.

use std::{
    io::Write as _,
    path::{Path, PathBuf},
};

use alloy_primitives::{keccak256, Address};
use secp256k1::{PublicKey, SecretKey, SECP256K1};

use crate::Config;

#[derive(Clone, Debug)]
pub struct Plan {
    pub masternodes: usize,
    pub period: u64,
    pub chain_id: u64,
    pub base_port: u16,
}

/// What was written, for the summary line.
pub struct Made {
    pub masternodes: Vec<Address>,
    pub enodes: Vec<String>,
    pub genesis_hash: String,
}

fn key() -> Result<SecretKey, String> {
    loop {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| e.to_string())?;
        if let Ok(k) = SecretKey::from_slice(&b) {
            return Ok(k);
        }
    }
}

/// The account address of a secp256k1 key.
pub fn address_of(k: &SecretKey) -> Address {
    let p = PublicKey::from_secret_key(SECP256K1, k).serialize_uncompressed();
    Address::from_slice(&keccak256(&p[1..])[12..])
}

/// Writes a new owner-only file; refuses to overwrite.
fn secret_file(path: &Path, body: &str) -> Result<(), String> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(body.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn write(path: &Path, body: &str) -> Result<(), String> {
    std::fs::write(path, body).map_err(|e| format!("{}: {e}", path.display()))
}

/// Writes the network of `plan` into `out`, which must not exist or be empty.
pub fn init(out: &Path, plan: &Plan) -> Result<Made, String> {
    init_with(out, plan, None)
}

/// What a shadow fork took from the source state.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The source block and its state root (the dump's first line).
    pub number: u64,
    pub root: String,
    pub accounts: usize,
    pub slots: usize,
    /// Accounts left to the new genesis (protocol contracts, the dev account, a local validator).
    pub replaced: usize,
}

/// #2587: reads a `xone db dump` JSONL (every account by address, every slot by key) into genesis
/// alloc entries, without the accounts in `reserved`.
pub fn state_from_dump(
    dump: impl std::io::BufRead,
    reserved: &std::collections::BTreeSet<Address>,
) -> Result<(crate::dev::Fixture, Taken), String> {
    use serde_json::{json, Map, Value};
    let mut t = Taken::default();
    let mut accounts = std::collections::BTreeMap::new();
    let mut first = true;
    for line in dump.lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(&line).map_err(|e| format!("dump: {e}"))?;
        if first {
            first = false;
            t.root = v["root"].as_str().unwrap_or_default().to_owned();
            t.number = v["number"].as_u64().unwrap_or(0);
            continue;
        }
        let a: Address = v["address"]
            .as_str()
            .ok_or("dump: an account without its address (a missing preimage)")?
            .parse()
            .map_err(|e| format!("dump: address: {e}"))?;
        if reserved.contains(&a) {
            t.replaced += 1;
            continue;
        }
        let bal = v["balance"].as_str().unwrap_or("0");
        let bal = if let Some(h) = bal.strip_prefix("0x") {
            alloy_primitives::U256::from_str_radix(h, 16)
        } else {
            alloy_primitives::U256::from_str_radix(bal, 10)
        }
        .map_err(|e| format!("dump: balance of {a}: {e}"))?;
        let mut e = Map::new();
        e.insert("balance".into(), json!(format!("{bal:#x}")));
        let nonce = v["nonce"].as_u64().unwrap_or(0);
        if nonce != 0 {
            e.insert("nonce".into(), json!(format!("{nonce:#x}")));
        }
        if let Some(c) = v["code"].as_str() {
            e.insert("code".into(), json!(c));
        }
        if let Some(st) = v["storage"].as_object() {
            t.slots += st.len();
            e.insert("storage".into(), Value::Object(st.clone()));
        }
        accounts.insert(a, Value::Object(e));
        t.accounts += 1;
    }
    if first {
        return Err("dump: empty".into());
    }
    Ok((
        crate::dev::Fixture {
            accounts,
            digest: None,
        },
        t,
    ))
}

/// [`init`], with the accounts of `state` in the genesis (a shadow fork, #2587).
pub fn init_with(
    out: &Path,
    plan: &Plan,
    state: Option<&crate::dev::Fixture>,
) -> Result<Made, String> {
    if !(1..=64).contains(&plan.masternodes) {
        return Err("--masternodes: 1 to 64".into());
    }
    if usize::from(u16::MAX - plan.base_port) < plan.masternodes {
        return Err("--base-port: too high for that many nodes".into());
    }
    if std::fs::read_dir(out).is_ok_and(|mut d| d.next().is_some()) {
        return Err(format!("{} is not empty", out.display()));
    }
    std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
    let out = out
        .canonicalize()
        .map_err(|e| format!("{}: {e}", out.display()))?;
    let mut validators = Vec::with_capacity(plan.masternodes);
    let mut node_keys = Vec::with_capacity(plan.masternodes);
    for _ in 0..plan.masternodes {
        validators.push(key()?);
        node_keys.push(key()?);
    }
    let addrs: Vec<Address> = validators.iter().map(address_of).collect();
    let (genesis, table) = match state {
        None => crate::dev::chain_with(&addrs, plan.period, plan.chain_id)?,
        Some(st) => {
            // a fresh local key that is also a source account keeps the source account out
            let mut st = st.clone();
            for a in &addrs {
                st.accounts.remove(a);
            }
            crate::dev::chain_with_state(&addrs, plan.period, plan.chain_id, &st)?
        }
    };
    let (gpath, tpath) = (out.join("genesis.json"), out.join("forks.json"));
    write(&gpath, &genesis)?;
    write(&tpath, &table)?;
    let ports: Vec<u16> = (0..plan.masternodes)
        .map(|i| plan.base_port + u16::try_from(i).unwrap_or(0))
        .collect();
    let enodes: Vec<String> = node_keys
        .iter()
        .zip(&ports)
        .map(|(k, p)| {
            let id = PublicKey::from_secret_key(SECP256K1, k).serialize_uncompressed();
            format!(
                "enode://{}@127.0.0.1:{p}",
                alloy_primitives::hex::encode(&id[1..])
            )
        })
        .collect();
    let json = |v: &[String]| serde_json::to_string_pretty(v).map_err(|e| e.to_string());
    write(&out.join("static-nodes.json"), &json(&enodes)?)?;
    for (i, (vk, nk)) in validators.iter().zip(&node_keys).enumerate() {
        let dir = out.join(format!("node{}", i + 1));
        let data = dir.join("data");
        std::fs::create_dir_all(&data).map_err(|e| format!("{}: {e}", data.display()))?;
        secret_file(
            &dir.join("validator.key"),
            &alloy_primitives::hex::encode(vk.secret_bytes()),
        )?;
        secret_file(
            &data.join("nodekey"),
            &alloy_primitives::hex::encode(nk.secret_bytes()),
        )?;
        let others: Vec<String> = enodes
            .iter()
            .enumerate()
            .filter(|(j, _)| *j != i)
            .map(|(_, e)| e.clone())
            .collect();
        write(&data.join("static-nodes.json"), &json(&others)?)?;
        let mut c = Config {
            datadir: data,
            override_genesis: Some(gpath.clone()),
            chainspec: Some(tpath.clone()),
            ..Config::default()
        };
        c.p2p.port = ports.get(i).copied().unwrap_or(plan.base_port);
        c.p2p.no_discover = true;
        c.http.enabled = true;
        c.http.port = 8545 + u16::try_from(i).unwrap_or(0);
        write(
            &dir.join("config.toml"),
            &c.to_toml().map_err(|e| e.to_string())?,
        )?;
    }
    let hash = serde_json::from_str::<serde_json::Value>(&table)
        .ok()
        .and_then(|t| {
            t["networks"]["dev"]["genesis"]["hash"]
                .as_str()
                .map(str::to_owned)
        })
        .ok_or("the fork table has no genesis hash")?;
    Ok(Made {
        masternodes: addrs,
        enodes,
        genesis_hash: hash,
    })
}

/// The node directory of node `k` (1-based) under `out`.
pub fn node_dir(out: &Path, k: usize) -> PathBuf {
    out.join(format!("node{k}"))
}
