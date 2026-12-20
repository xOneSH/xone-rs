//! `xone network init` (first slice): the files of a private XDPoS network of `M`
//! masternodes on one host, from the devnet genesis (the layout of `ops/devnet/gen.py`, through
//! [`crate::dev::chain_with`]).
//!
//! `<out>/genesis.json`, `<out>/forks.json` (for `--override.genesis` and `--chainspec`), and per node
//! `k` (1-based) `<out>/node<k>/config.toml`, `<out>/node<k>/data/nodekey`,
//! `<out>/node<k>/data/static-nodes.json` (every other node) and `<out>/node<k>/validator.key` (the
//! masternode's secret key, hex, mode 0600; it signs nothing until the operator imports it into a
//! keystore). Every node listens on `127.0.0.1`, every port from `--base-port` ([`node_ports`]).

use std::{
    io::Write as _,
    path::{Path, PathBuf},
};

use alloy_primitives::{keccak256, Address};
use secp256k1::{PublicKey, SecretKey};

use crate::Config;

#[derive(Clone, Debug)]
pub struct Plan {
    pub masternodes: usize,
    pub period: u64,
    pub chain_id: u64,
    pub base_port: u16,
    /// The V2 switch block (`--v2` is 0, `--switch-block` 0 or 900, [`crate::dev::SWITCH_BLOCKS`]); `None` keeps
    /// the devnet's 2700, where a V1 chain of more than one masternode stops after block 900 (M2 co-signature).
    pub switch_block: Option<u64>,
    /// Which upgrades the network runs ([`crate::dev::Upgrades`]).
    pub upgrades: crate::dev::Upgrades,
    /// `--pq` (`pq-devnet` build and `private-latest` only): the PQ rows, an ML-DSA-65 keystore per
    /// masternode and role under `<out>/pq` and the role-key registry prefilled with their public keys.
    pub pq: bool,
    /// `--pq-pair mldsa87` (with `--pq`): ML-DSA-87 role keys (id `0x0003`) instead of ML-DSA-65, and the
    /// chain PQ policy row with the `ecdsa+mldsa87` pair ([`MLDSA87_POLICY_ROW`]). Default off.
    pub pq_mldsa87: bool,
    /// `--keys DIR`: key sets made beforehand instead of fresh ones ([`given_validators`]; with `--pq`
    /// also `DIR/password` and `DIR/pq/<address>-<role>.json`).
    pub keys: Option<PathBuf>,
    /// `--faucet ADDR[:WEI]` (`private-latest` only): one more funded genesis account, at most
    /// [`crate::dev::TEST_ACCOUNT_CAP`] wei, carved from the treasury.
    pub faucet: Option<(Address, alloy_primitives::U256)>,
    /// `--treasury` (required, except for a shadow fork), `--foundation` and `--rewards`: who holds XDC
    /// mainnet's supply and which reward the chain pays ([`crate::dev::Supply`]).
    pub supply: crate::dev::Supply,
    /// `--pq-backup [BLOCK]` (with `--pq`): `pqBackupSwitchBlock` = BLOCK (5400 when no value is given)
    /// in the genesis `config`, an SLH-DSA-SHA2-128s backup keystore per masternode
    /// (`<out>/pq/<address>-backup.json`) and its commitment in the role-key registry. `None` keeps `--pq`
    /// as it is.
    pub pq_backup: Option<u64>,
    /// `--pq-v05` (with `--pq`): a v0.5 network. The genesis `config` keeps the canonical WP v0.5 rows
    /// (`pqVerifyBlock` and `pqV05Stage1Block` at [`crate::dev::PQ_BLOCK`]), the v0.5 `PQRegistry` at `0x...009b`
    /// is installed with each masternode's seal key as its candidate key, and the legacy role-key
    /// registry `0x...5051` is not installed. Default off: `--pq` alone is unchanged.
    pub pq_v05: bool,
}

/// `--faucet ADDR[:WEI]`: the address (`0x` or `xdc` prefix) and its balance, the per-account test cap
/// ([`crate::dev::TEST_ACCOUNT_CAP`], 1,000,000 XDC) when no amount is given. A larger amount is refused.
pub fn parse_faucet(s: &str) -> Result<(Address, alloy_primitives::U256), String> {
    let cap = crate::dev::TEST_ACCOUNT_CAP.to_string();
    let (a, w) = s.split_once(':').unwrap_or((s, &cap));
    let wei: alloy_primitives::U256 = w
        .trim()
        .parse()
        .map_err(|_| format!("--faucet {s}: not a wei amount"))?;
    check_faucet(wei)?;
    Ok((parse_address("--faucet", a)?, wei))
}

/// An address flag: `0x` or `xdc` prefix.
pub fn parse_address(flag: &str, a: &str) -> Result<Address, String> {
    let a = a.trim();
    a.strip_prefix("xdc")
        .map_or(a.to_owned(), |r| format!("0x{r}"))
        .parse()
        .map_err(|_| format!("{flag} {a}: not an address"))
}

fn check_faucet(wei: alloy_primitives::U256) -> Result<(), String> {
    if wei > alloy_primitives::U256::from(crate::dev::TEST_ACCOUNT_CAP) {
        return Err(format!(
            "--faucet: {wei} wei is above the cap of {} wei (1,000,000 XDC) per test account",
            crate::dev::TEST_ACCOUNT_CAP
        ));
    }
    Ok(())
}

/// The `--keys` validator keys: `DIR/v<i>/validator.key` (hex secp256k1 secret, `0x` optional) for `i` in
/// `0..masternodes`. A set past the last masternode is refused, so no key set is left out unseen.
fn given_validators(dir: &Path, masternodes: usize) -> Result<Vec<SecretKey>, String> {
    if dir.join(format!("v{masternodes}")).exists() {
        return Err(format!(
            "--keys {}: holds more key sets than --masternodes {masternodes}",
            dir.display()
        ));
    }
    (0..masternodes)
        .map(|i| {
            let f = dir.join(format!("v{i}")).join("validator.key");
            let text = std::fs::read_to_string(&f).map_err(|e| format!("{}: {e}", f.display()))?;
            let t = text.trim();
            alloy_primitives::hex::decode(t.strip_prefix("0x").unwrap_or(t))
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b.as_slice()).ok())
                .and_then(|b| SecretKey::from_secret_bytes(b).ok())
                .ok_or_else(|| format!("{}: not a hex secp256k1 secret key", f.display()))
        })
        .collect()
}

/// The genesis account of `--faucet`.
fn faucet_fixture(plan: &Plan) -> crate::dev::Fixture {
    let mut f = crate::dev::Fixture::default();
    if let Some((a, wei)) = plan.faucet {
        f.accounts
            .insert(a, serde_json::json!({ "balance": format!("{wei:#x}") }));
    }
    f
}

/// The listeners of one node, all from `--base-port` so the nodes of one host never collide: node `k`
/// (0-based) has p2p `base + k`, HTTP `base + 100 + k`, metrics `base + 200 + k` (as the PQ lab script),
/// WS `base + 300 + k`, authrpc `base + 400 + k` and pprof `base + 500 + k`. `--masternodes` is at most 100,
/// the spacing of the ranges, so they never overlap.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NodePorts {
    pub p2p: u16,
    pub http: u16,
    pub metrics: u16,
    pub ws: u16,
    pub authrpc: u16,
    pub pprof: u16,
}

/// The offset of the last port range of [`NodePorts`] above `--base-port`.
pub const PORT_SPAN: u16 = 500;

/// The ports of node `k` (0-based) for `base`; the caller checked `base + PORT_SPAN + k` fits.
pub fn node_ports(base: u16, k: usize) -> NodePorts {
    let at = |off: u16| {
        base.saturating_add(off)
            .saturating_add(u16::try_from(k).unwrap_or(u16::MAX))
    };
    NodePorts {
        p2p: at(0),
        http: at(100),
        metrics: at(200),
        ws: at(300),
        authrpc: at(400),
        pprof: at(500),
    }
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
        if let Ok(k) = SecretKey::from_secret_bytes(b) {
            return Ok(k);
        }
    }
}

/// The account address of a secp256k1 key.
pub fn address_of(k: &SecretKey) -> Address {
    let p = PublicKey::from_secret_key(k).serialize_uncompressed();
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

/// reads a `xone db dump` JSONL (every account by address, every slot by key) into genesis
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

/// [`init`], with the accounts of `state` in the genesis (a shadow fork).
pub fn init_with(
    out: &Path,
    plan: &Plan,
    state: Option<&crate::dev::Fixture>,
) -> Result<Made, String> {
    if !(1..=100).contains(&plan.masternodes) {
        return Err("--masternodes: 1 to 100".into());
    }
    if usize::from(u16::MAX - plan.base_port) < usize::from(PORT_SPAN) + plan.masternodes {
        return Err("--base-port: too high for that many nodes".into());
    }
    if std::fs::read_dir(out).is_ok_and(|mut d| d.next().is_some()) {
        return Err(format!("{} is not empty", out.display()));
    }
    // the supply inputs are checked before anything is written
    if state.is_none() && plan.supply.treasury.is_none() {
        return Err("--treasury ADDR: required, the account of this network's operator that holds XDC mainnet's supply less the stakes and test funds".into());
    }
    if state.is_none() {
        crate::dev::check_network_supply(&plan.supply, plan.upgrades, &faucet_fixture(plan))?;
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
    if let Some(dir) = &plan.keys {
        validators = given_validators(dir, plan.masternodes)?;
    }
    let addrs: Vec<Address> = validators.iter().map(address_of).collect();
    if plan.pq {
        return init_pq(&out, plan, state, &addrs, validators, node_keys);
    }
    if plan.pq_backup.is_some() {
        return Err("--pq-backup needs --pq".into());
    }
    let (genesis, table) = match state {
        None => {
            if plan.faucet.is_some()
                && (plan.upgrades != crate::dev::Upgrades::PrivateLatest
                    || plan.switch_block.is_some_and(|b| b != 900))
            {
                return Err("--faucet needs --upgrades private-latest".into());
            }
            crate::dev::chain_supplied(
                &addrs,
                plan.period,
                plan.chain_id,
                plan.upgrades,
                plan.switch_block,
                &faucet_fixture(plan),
                &plan.supply,
            )?
        }
        Some(_) if plan.switch_block.is_some() => {
            return Err("--v2 and --switch-block do not combine with a shadow fork".into())
        }
        Some(_) if plan.faucet.is_some() || plan.keys.is_some() => {
            return Err("--faucet and --keys do not combine with a shadow fork".into())
        }
        Some(st) => {
            // a fresh local key that is also a source account keeps the source account out
            let mut st = st.clone();
            for a in &addrs {
                st.accounts.remove(a);
            }
            crate::dev::chain_with_state(&addrs, plan.period, plan.chain_id, &st)?
        }
    };
    write_network(&out, plan, &genesis, &table, &validators, &node_keys, None)
}

/// Writes the genesis, the fork table and the node directories; `pq` is the PQ key directory and password file
/// of `--pq`, which every node's config names.
fn write_network(
    out: &Path,
    plan: &Plan,
    genesis: &str,
    table: &str,
    validators: &[SecretKey],
    node_keys: &[SecretKey],
    pq: Option<&(PathBuf, PathBuf)>,
) -> Result<Made, String> {
    let addrs: Vec<Address> = validators.iter().map(address_of).collect();
    let (gpath, tpath) = (out.join("genesis.json"), out.join("forks.json"));
    write(&gpath, genesis)?;
    write(&tpath, table)?;
    // Name a reward schedule gap before the genesis is published
    let spec = xone_chainspec::load_custom(table).map_err(|e| format!("forks.json: {e}"))?;
    crate::datadir::check_reward_schedule(&spec, false).map_err(|e| e.to_string())?;
    let ports: Vec<u16> = (0..plan.masternodes)
        .map(|i| node_ports(plan.base_port, i).p2p)
        .collect();
    let enodes: Vec<String> = node_keys
        .iter()
        .zip(&ports)
        .map(|(k, p)| {
            let id = PublicKey::from_secret_key(k).serialize_uncompressed();
            format!(
                "enode://{}@127.0.0.1:{p}",
                alloy_primitives::hex::encode(&id[1..])
            )
        })
        .collect();
    let json = |v: &[String]| serde_json::to_string_pretty(v).map_err(|e| e.to_string());
    write(&out.join("static-nodes.json"), &json(&enodes)?)?;
    for (i, (vk, nk)) in validators.iter().zip(node_keys).enumerate() {
        let dir = out.join(format!("node{}", i + 1));
        let data = dir.join("data");
        std::fs::create_dir_all(&data).map_err(|e| format!("{}: {e}", data.display()))?;
        secret_file(
            &dir.join("validator.key"),
            &alloy_primitives::hex::encode(vk.to_secret_bytes()),
        )?;
        secret_file(
            &data.join("nodekey"),
            &alloy_primitives::hex::encode(nk.to_secret_bytes()),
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
            // `--pq-pair mldsa87`: the genesis carries the policy row and stands alone
            chainspec: (!plan.pq_mldsa87).then(|| tpath.clone()),
            ..Config::default()
        };
        let p = node_ports(plan.base_port, i);
        c.p2p.port = p.p2p;
        c.p2p.no_discover = true;
        // a private network: a restart of every signer at once must not stall it (ADR-010 section 16)
        c.mining.cold_start = true;
        // the canonical ladder: dynamicGasLimitBlock 1, ceiling 420,000,000 (mainnet's plateau)
        if plan.upgrades == crate::dev::Upgrades::PrivateLatest {
            c.mining.gas_limit = Some(crate::dev::CANONICAL_GAS_CEIL);
        }
        c.http.enabled = true;
        c.http.port = p.http;
        c.ws.port = p.ws;
        c.authrpc.port = p.authrpc;
        c.metrics.port = p.metrics;
        c.pprof.port = p.pprof;
        if let (Some((dir, password)), Some(a)) = (pq, addrs.get(i)) {
            c.mining.pq_key = Some(dir.join(format!("{}-seal.json", pq_name(*a))));
            c.mining.password_file = Some(password.clone());
        }
        write(
            &dir.join("config.toml"),
            &c.to_toml().map_err(|e| e.to_string())?,
        )?;
    }
    let hash = serde_json::from_str::<serde_json::Value>(table)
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

/// The file name stem of a masternode's PQ keystores: its address in lower-case hex, no prefix.
fn pq_name(a: Address) -> String {
    alloy_primitives::hex::encode(a.as_slice())
}

/// `--pq`: the [`crate::dev::Upgrades::PrivateLatest`] network with the PQ rows `pqBlock`
/// ([`crate::dev::PQ_BLOCK`]) and `pqConsensusBlock` ([`crate::dev::PQ_CONSENSUS_BLOCK`]) in the genesis `config`,
/// a fresh ML-DSA-65 key per masternode and role (seal, vote, timeout) in `<out>/pq/<address>-<role>.json` (0600,
/// the password in `<out>/pq/password`), and the role-key registry predeploy (0x...5051) prefilled with their public
/// keys, valid from the epoch of `pqConsensusBlock`. Only in a `pq-devnet` build.
#[cfg(not(feature = "pq-devnet"))]
fn init_pq(
    _: &Path,
    _: &Plan,
    _: Option<&crate::dev::Fixture>,
    _: &[Address],
    _: Vec<SecretKey>,
    _: Vec<SecretKey>,
) -> Result<Made, String> {
    Err("--pq: this build has no pq-devnet feature".into())
}

/// The chain PQ policy row that `--pq-pair mldsa87` writes into the genesis `config`:
/// the `ecdsa+mldsa87` consensus pair, ML-DSA-87 accounts, minCategory 5, registration 1800 and hybrid 3600.
pub const MLDSA87_POLICY_ROW: &str = r#"{
  "version": 1,
  "consensus": { "pair": "ecdsa+mldsa87", "mode": "hybrid", "aggregate": "none" },
  "accounts": { "schemes": [3], "mode": "hybrid" },
  "minCategory": 5,
  "activation": { "registration": 1800, "hybrid": 3600, "pqOnly": null }
}"#;

/// The v0.5 `PQRegistry` predeploy (0x...009b) of `--pq --pq-v05`: the chain's epoch and gap in
/// slot 0 (freeze and deadline unset), and each `(masternode, seal public key)` as the active
/// candidate key (slot 3) from epoch 0, under PQ id `alg`.
#[cfg(feature = "pq-devnet")]
pub fn pq_v05_registry_account(
    alg: u16,
    keys: &[(Address, alloy_primitives::Bytes)],
) -> Result<serde_json::Value, String> {
    use serde_json::{json, Map, Value};
    use xone_consensus::v2::pq_registry_a1 as a1;
    let alloc = xone_consensus::v2::pq_v05_wiring::registry_genesis_alloc(&a1::RegistryConfig {
        epoch_len: 900,
        gap_len: 450,
        freeze_block: crate::dev::PQ_V05_STAGE3_BLOCK,
        deadline1_block: crate::dev::PQ_CONSENSUS_BLOCK,
    })
    .map_err(|e| format!("v0.5 PQRegistry genesis: {e:?}"))?;
    let word = |v: alloy_primitives::U256| {
        format!("0x{}", alloy_primitives::hex::encode(v.to_be_bytes::<32>()))
    };
    let mut storage = Map::new();
    for (slot, v) in alloc.storage {
        storage.insert(format!("{slot}"), json!(word(v)));
    }
    for (a, pk) in keys {
        for (slot, v) in a1::candidate_genesis_writes(*a, alg, 0, pk) {
            storage.insert(format!("{slot}"), json!(word(v)));
        }
    }
    Ok(json!({
        "balance": "0x0",
        "nonce": "0x1",
        "code": format!("0x{}", alloy_primitives::hex::encode(&alloc.code)),
        "storage": Value::Object(storage),
    }))
}

/// The role-key registry predeploy (0x...5051) of `--pq`: epoch 900, gap 450, and each `(masternode, role,
/// ML-DSA-65 public key)` registered from the epoch of [`crate::dev::PQ_CONSENSUS_BLOCK`].
#[cfg(feature = "pq-devnet")]
pub fn pq_registry_account(
    keys: &[(
        Address,
        xone_primitives::pq_registry::Role,
        alloy_primitives::Bytes,
    )],
) -> serde_json::Value {
    pq_registry_account_for(xone_consensus::v2::hybrid::ML_DSA_65, keys)
}

/// [`pq_registry_account`] with the keys registered under PQ id `alg` (ML-DSA-87 for `--pq-pair mldsa87`).
#[cfg(feature = "pq-devnet")]
pub fn pq_registry_account_for(
    alg: u16,
    keys: &[(
        Address,
        xone_primitives::pq_registry::Role,
        alloy_primitives::Bytes,
    )],
) -> serde_json::Value {
    use crate::dev::PQ_CONSENSUS_BLOCK;
    use serde_json::{json, Map, Value};
    use xone_primitives::pq_registry::{self as reg, RoleKey};
    let (epoch, gap) = (900u64, 450u64);
    let valid_from_epoch = reg::epoch_index(PQ_CONSENSUS_BLOCK, epoch);
    let word = |v: alloy_primitives::U256| {
        format!("0x{}", alloy_primitives::hex::encode(v.to_be_bytes::<32>()))
    };
    let mut storage = Map::new();
    storage.insert(
        word(alloy_primitives::U256::ZERO),
        json!(word(alloy_primitives::U256::from(epoch))),
    );
    storage.insert(
        word(alloy_primitives::U256::from(1)),
        json!(word(alloy_primitives::U256::from(gap))),
    );
    for (a, role, public_key) in keys {
        let rk = RoleKey {
            alg_id: alg,
            public_key: public_key.clone(),
            valid_from_epoch,
            valid_to_epoch: 0,
        };
        for (slot, v) in reg::writes(*a, *role, 0, &rk) {
            storage.insert(format!("{slot}"), json!(word(v)));
        }
    }
    json!({
        "balance": "0x0",
        "nonce": "0x1",
        "code": format!("0x{}", reg::PQ_ROLE_REGISTRY_RUNTIME_HEX.trim()),
        "storage": Value::Object(storage),
    })
}

#[cfg(feature = "pq-devnet")]
fn init_pq(
    out: &Path,
    plan: &Plan,
    state: Option<&crate::dev::Fixture>,
    addrs: &[Address],
    validators: Vec<SecretKey>,
    node_keys: Vec<SecretKey>,
) -> Result<Made, String> {
    use crate::dev::{PQ_BLOCK, PQ_CONSENSUS_BLOCK};
    use serde_json::{json, Value};
    use std::os::unix::fs::DirBuilderExt as _;
    use xone_consensus::v2::hybrid::{PqKey, ML_DSA_65, ML_DSA_87};
    use xone_primitives::pq_registry::{self as reg, Role};
    let alg = if plan.pq_mldsa87 {
        ML_DSA_87
    } else {
        ML_DSA_65
    };
    if plan.upgrades != crate::dev::Upgrades::PrivateLatest {
        return Err("--pq needs --upgrades private-latest".into());
    }
    if state.is_some() || plan.switch_block.is_some_and(|b| b != 900) {
        return Err("--pq runs V1 to block 900 and takes no shadow state".into());
    }
    let roles = [
        ("seal", Role::Seal),
        ("vote", Role::Vote),
        ("timeout", Role::Timeout),
    ];
    // `--keys DIR`: the password and keystores made beforehand, each opened as the node opens it
    let given = match &plan.keys {
        Some(dir) => {
            let pw_file = dir.join("password");
            let pass = xone_signer::local_keystore::read_password_file(&pw_file)
                .map_err(|e| format!("{}: {e}", pw_file.display()))?;
            let text = std::fs::read_to_string(&pw_file)
                .map_err(|e| format!("{}: {e}", pw_file.display()))?;
            Some((dir.join("pq"), pass, text))
        }
        None => None,
    };
    let mut files = vec![];
    let mut publics = vec![];
    for a in addrs {
        for (name, role) in roles {
            let (key, public_key) = match &given {
                Some((dir, pass, _)) => {
                    let hex = pq_name(*a);
                    let path = [format!("{hex}-{name}.json"), format!("0x{hex}-{name}.json")]
                        .into_iter()
                        .map(|n| dir.join(n))
                        .find(|p| p.is_file())
                        .ok_or_else(|| format!("--keys: no pq/{hex}-{name}.json"))?;
                    let k = PqKey::open(&path, pass)?;
                    if k.id() != alg {
                        return Err(format!(
                            "--keys: {} is PQ id {:#06x}, not the --pq-pair id {alg:#06x}",
                            path.display(),
                            k.id()
                        ));
                    }
                    let public_key = k.public_key();
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    (PqFile::Given(text), public_key)
                }
                None => {
                    let mut seed = [0u8; 32];
                    getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
                    let public_key = PqKey::from_seed_for(alg, &seed)
                        .ok_or("--pq: no key of this PQ id")?
                        .public_key();
                    (PqFile::Seed(seed), public_key)
                }
            };
            publics.push((*a, role, public_key.clone()));
            files.push((format!("{}-{name}.json", pq_name(*a)), key, public_key));
        }
    }
    let mut extra = faucet_fixture(plan);
    if plan.pq_v05 {
        if plan.pq_backup.is_some() {
            return Err("--pq-v05 and --pq-backup cannot be combined".into());
        }
        // v0.5: PQRegistry 0x...009b with each masternode's seal key as its candidate key;
        // the legacy role-key registry 0x...5051 is not installed
        let seal: Vec<(Address, alloy_primitives::Bytes)> = publics
            .iter()
            .filter(|(_, role, _)| *role == Role::Seal)
            .map(|(a, _, pk)| (*a, pk.clone()))
            .collect();
        extra.accounts.insert(
            xone_consensus::v2::pq_registry_a1::PQ_REGISTRY_A1_ADDRESS,
            pq_v05_registry_account(alg, &seal)?,
        );
    } else {
        let registry = pq_registry_account_for(alg, &publics);
        extra
            .accounts
            .insert(reg::PQ_ROLE_REGISTRY_ADDRESS, registry);
    }
    // `--pq-backup`: one SLH-DSA-SHA2-128s key per masternode, its commitment in the registry
    let mut backups = vec![];
    if let Some(switch) = plan.pq_backup {
        if switch <= PQ_CONSENSUS_BLOCK || !switch.is_multiple_of(900) {
            return Err(format!(
                "--pq-backup {switch}: must be a multiple of the epoch 900 after pqConsensusBlock {PQ_CONSENSUS_BLOCK}"
            ));
        }
        for a in addrs {
            // `--keys DIR`: `DIR/pq/<address>-backup.json`, opened as the node opens it and copied as it is
            let (key, text) = match &given {
                Some((dir, pass, _)) => {
                    let path = dir.join(format!("{}-backup.json", pq_name(*a)));
                    let key = xone_consensus::v2::hybrid::BackupKey::open(&path, pass)
                        .map_err(|e| format!("--keys: {e}"))?;
                    let text = std::fs::read_to_string(&path)
                        .map_err(|e| format!("{}: {e}", path.display()))?;
                    (key, Some(text))
                }
                None => {
                    let mut seeds = zeroize::Zeroizing::new([0u8; 48]);
                    getrandom::fill(seeds.as_mut_slice()).map_err(|e| e.to_string())?;
                    (
                        xone_consensus::v2::hybrid::BackupKey::from_secret(&seeds),
                        None,
                    )
                }
            };
            backups.push((*a, key, text));
        }
    }
    if let Some(registry) = extra.accounts.get_mut(&reg::PQ_ROLE_REGISTRY_ADDRESS) {
        for (a, key, _) in &backups {
            let c = reg::backup_commitment(reg::BACKUP_ALG, &key.public_key());
            for (slot, v) in reg::backup_writes(*a, reg::BACKUP_ALG, c, 0, 0) {
                registry["storage"][format!("{slot}")] = json!(format!(
                    "0x{}",
                    alloy_primitives::hex::encode(v.to_be_bytes::<32>())
                ));
            }
        }
    }
    let (genesis, table) = crate::dev::chain_supplied(
        addrs,
        plan.period,
        plan.chain_id,
        crate::dev::Upgrades::PrivateLatest,
        Some(900),
        &extra,
        &plan.supply,
    )?;
    // the rows are read from the genesis `config` (also with `--chainspec`); `config` is not hashed
    let mut g: Value = serde_json::from_str(&genesis).map_err(|e| e.to_string())?;
    if let Some(switch) = plan.pq_backup {
        g["config"][xone_chainspec::PQ_BACKUP_SWITCH_BLOCK_KEY] = json!(switch);
    }
    g["config"][xone_chainspec::PQ_BLOCK_KEY] = json!(PQ_BLOCK);
    g["config"][xone_chainspec::PQ_CONSENSUS_BLOCK_KEY] = json!(PQ_CONSENSUS_BLOCK);
    if plan.pq_v05 {
        // the canonical ladder already schedules pqVerifyBlock and Stage 1 at PQ_BLOCK (5400)
    }
    if plan.pq_mldsa87 {
        // a policy row is never read from a genesis paired with a --chainspec table, so this genesis
        // stands alone: the table's fork blocks go into its `config` and the nodes run without
        // `chainspec` (as labs/pq/signet does); `config` is not hashed, so the genesis hash is the table's
        let t: Value = serde_json::from_str(&table).map_err(|e| e.to_string())?;
        if let Some(blocks) = t["networks"]["dev"]["blocks"].as_object() {
            for (k, v) in blocks {
                let n = v
                    .as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse().ok()));
                if let Some(n) = n {
                    g["config"][k] = json!(n);
                }
            }
        }
        let row: Value = serde_json::from_str(MLDSA87_POLICY_ROW).map_err(|e| e.to_string())?;
        g["config"][xone_chainspec::PQ_POLICY_KEY] = row;
    }
    let genesis = serde_json::to_string_pretty(&g).map_err(|e| e.to_string())?;
    let dir = out.join("pq");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let pw = match &given {
        Some((_, _, text)) => text.clone(),
        None => {
            let mut pw = [0u8; 24];
            getrandom::fill(&mut pw).map_err(|e| e.to_string())?;
            alloy_primitives::hex::encode(pw)
        }
    };
    let password = dir.join("password");
    secret_file(&password, &pw)?;
    let pw = xone_signer::Password::new(pw.into_bytes());
    for (file, key, public_key) in files {
        let ks = match key {
            PqFile::Given(text) => text,
            PqFile::Seed(seed) => xone_signer::pq_keystore::encrypt(
                alg,
                seed.as_slice(),
                &public_key,
                &pw,
                xone_signer::keystore_dir::Kdf::Standard,
            )
            .map_err(|e| format!("{file}: {e}"))?,
        };
        secret_file(&dir.join(&file), &ks)?;
    }
    for (a, key, text) in backups {
        let file = format!("{}-backup.json", pq_name(a));
        let ks = match text {
            Some(text) => text,
            None => xone_signer::pq_keystore::encrypt(
                reg::BACKUP_ALG,
                key.secret_bytes().as_slice(),
                &key.public_key(),
                &pw,
                xone_signer::keystore_dir::Kdf::Standard,
            )
            .map_err(|e| format!("{file}: {e}"))?,
        };
        secret_file(&dir.join(&file), &ks)?;
    }
    write_network(
        out,
        plan,
        &genesis,
        &table,
        &validators,
        &node_keys,
        Some(&(dir, password)),
    )
}

/// A PQ keystore of `--pq`: a fresh seed to encrypt, or a `--keys` file copied as it is.
#[cfg(feature = "pq-devnet")]
enum PqFile {
    Seed([u8; 32]),
    Given(String),
}

/// The node directory of node `k` (1-based) under `out`.
pub fn node_dir(out: &Path, k: usize) -> PathBuf {
    out.join(format!("node{k}"))
}
