//! `--dev` (GAP-0015): a one-validator private XDPoS chain made at start, for dapp development.
//!
//! The chain is the pinned devnet genesis (`genesis/devnet.json`) and its fork table row, with chain id
//! [`CHAIN_ID`], ONE masternode (a key made in memory at start, never written) in the V1 checkpoint list and
//! as the only candidate of the 0x88 contract, as `ops/devnet/gen.py` makes it for the first local mint, and a
//! funded developer account with a well-known key. The XDPoS numbers of the devnet stay (epoch 900, gap 450,
//! V2 from block 2700): a V2 reward needs two epoch switches before it (`reward::v2::locate`) and the V1 double
//! validation needs checkpoints at multiples of 900, so a shorter V1 stops at the first V2 reward
//! (docs/ops/first-mint-local.md). The chain is V1 until block 2700, then V2.

use alloy_primitives::{keccak256, Address, B256, U256};
use serde_json::{json, Value};
use xone_chainspec::{Genesis, Network};
use xone_signer::LocalSigner;

use crate::Config;

/// The chain id of every `--dev` chain (geth `--dev`).
pub const CHAIN_ID: u64 = 1337;

/// The developer account: the first account of the `test test ... junk` mnemonic (Hardhat, Anvil). Its key is
/// public; it exists on dev chains only.
pub const DEV_ACCOUNT: Address =
    alloy_primitives::address!("f39fd6e51aad88f6f4ce6ab8827279cfffb92266");
pub const DEV_ACCOUNT_KEY: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
/// 1,000,000,000 XDC.
const DEV_BALANCE: u128 = 1_000_000_000 * 10u128.pow(18);
/// The Hardhat / Anvil test mnemonic: [`DEV_ACCOUNT`] is its account 0.
pub const DEV_MNEMONIC: &str = "test test test test test test test test test test test junk";
/// The most funded accounts `--dev.accounts` takes.
pub const MAX_DEV_ACCOUNTS: u32 = 1000;

/// The funded accounts of a dev chain (#544): `count` accounts of `mnemonic` at
/// `m/44'/60'/0'/0/i` (BIP-39 seed, BIP-32 path, as Hardhat and Anvil), each with `balance` wei.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Funding {
    pub mnemonic: String,
    pub count: u32,
    pub balance: U256,
}

impl Default for Funding {
    fn default() -> Self {
        Self {
            mnemonic: DEV_MNEMONIC.into(),
            count: 1,
            balance: U256::from(DEV_BALANCE),
        }
    }
}

impl Funding {
    /// The `--dev.*` funding settings of `cfg`, checked.
    pub fn of(cfg: &crate::config::Dev) -> Result<Self, String> {
        let mut f = Self::default();
        if let Some(m) = &cfg.mnemonic {
            f.mnemonic = m.clone();
        }
        f.count = cfg.accounts;
        if let Some(b) = &cfg.balance {
            f.balance = parse_wei(b)?;
        }
        if !(1..=MAX_DEV_ACCOUNTS).contains(&f.count) {
            return Err(format!("dev.accounts {}: 1 to {MAX_DEV_ACCOUNTS}", f.count));
        }
        let words = f.mnemonic.split_whitespace().count();
        if ![12, 15, 18, 21, 24].contains(&words) {
            return Err(format!(
                "dev.mnemonic has {words} words; a BIP-39 mnemonic has 12, 15, 18, 21 or 24"
            ));
        }
        Ok(f)
    }

    /// (address, private key) of each account, in index order.
    pub fn accounts(&self) -> Result<Vec<(Address, B256)>, String> {
        let seed = bip39_seed(&self.mnemonic, "");
        let root = bip32_master(&seed)?;
        let base = [44 | HARD, 60 | HARD, HARD, 0]
            .iter()
            .try_fold(root, |k, i| bip32_child(&k, *i))?;
        (0..self.count)
            .map(|i| {
                let (key, _) = bip32_child(&base, i)?;
                let sk =
                    secp256k1::SecretKey::from_slice(key.as_slice()).map_err(|e| e.to_string())?;
                let pk = secp256k1::PublicKey::from_secret_key_global(&sk).serialize_uncompressed();
                Ok((Address::from_slice(&keccak256(&pk[1..])[12..]), key))
            })
            .collect()
    }
}

/// A balance in wei: decimal or 0x hex.
pub fn parse_wei(v: &str) -> Result<U256, String> {
    let v = v.trim();
    let r = match v.strip_prefix("0x") {
        Some(h) => U256::from_str_radix(h, 16),
        None => U256::from_str_radix(v, 10),
    };
    r.map_err(|_| format!("dev.balance {v:?}: a wei amount, decimal or 0x hex"))
}

const HARD: u32 = 1 << 31;

/// BIP-39 seed: PBKDF2-HMAC-SHA512, 2048 rounds, salt "mnemonic" + passphrase, words NFKD (ASCII
/// mnemonics are their own NFKD form; words are joined by single spaces).
fn bip39_seed(mnemonic: &str, passphrase: &str) -> [u8; 64] {
    let words = mnemonic.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut seed = [0u8; 64];
    pbkdf2::pbkdf2_hmac::<sha2::Sha512>(
        words.as_bytes(),
        format!("mnemonic{passphrase}").as_bytes(),
        2048,
        &mut seed,
    );
    seed
}

fn hmac512(key: &[u8], data: &[u8]) -> [u8; 64] {
    use hmac::Mac;
    let mut m = <hmac::Hmac<sha2::Sha512> as hmac::Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC takes any key length"));
    m.update(data);
    m.finalize().into_bytes().into()
}

/// (private key, chain code)
type Xprv = (B256, B256);

fn bip32_master(seed: &[u8]) -> Result<Xprv, String> {
    let i = hmac512(b"Bitcoin seed", seed);
    secp256k1::SecretKey::from_slice(&i[..32]).map_err(|e| e.to_string())?;
    Ok((B256::from_slice(&i[..32]), B256::from_slice(&i[32..])))
}

/// BIP-32 CKDpriv.
fn bip32_child((key, chain): &Xprv, index: u32) -> Result<Xprv, String> {
    let sk = secp256k1::SecretKey::from_slice(key.as_slice()).map_err(|e| e.to_string())?;
    let mut data = Vec::with_capacity(37);
    if index & HARD != 0 {
        data.push(0);
        data.extend_from_slice(key.as_slice());
    } else {
        data.extend_from_slice(&secp256k1::PublicKey::from_secret_key_global(&sk).serialize());
    }
    data.extend_from_slice(&index.to_be_bytes());
    let i = hmac512(chain.as_slice(), &data);
    let mut t = [0u8; 32];
    t.copy_from_slice(&i[..32]);
    let tweak = secp256k1::Scalar::from_be_bytes(t)
        .map_err(|_| "BIP-32: tweak out of range".to_string())?;
    let child = sk.add_tweak(&tweak).map_err(|e| e.to_string())?;
    Ok((B256::from(child.secret_bytes()), B256::from_slice(&i[32..])))
}

fn slot(n: U256) -> String {
    format!("0x{}", hex32(n))
}
fn hex32(n: U256) -> String {
    alloy_primitives::hex::encode(n.to_be_bytes::<32>())
}
fn word(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

/// The genesis json and the fork table (the format of `generated/forks.json`, one network) of a dev chain
/// whose only masternode is `validator`, with a block every `period` seconds.
pub fn chain(validator: Address, period: u64) -> Result<(String, String), String> {
    chain_with(&[validator], period, CHAIN_ID)
}

/// [`chain`] with `funded` accounts and balances instead of the one developer account (#544).
pub fn chain_funded(
    validator: Address,
    period: u64,
    funded: &[(Address, U256)],
) -> Result<(String, String), String> {
    build(
        &[validator],
        period,
        CHAIN_ID,
        funded,
        &Fixture::default(),
        None,
    )
}

/// Bounds of a `--dev.alloc` fixture (#732), checked before anything is allocated or written.
pub const FIXTURE_MAX_BYTES: u64 = 4 << 20;
pub const FIXTURE_MAX_ACCOUNTS: usize = 1000;
pub const FIXTURE_MAX_CODE: usize = 49_152;
pub const FIXTURE_MAX_SLOTS: usize = 10_000;

/// A checked `--dev.alloc` fixture: canonical genesis `alloc` entries and the keccak digest of the
/// file bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Fixture {
    pub accounts: std::collections::BTreeMap<Address, Value>,
    pub digest: Option<B256>,
}

impl Fixture {
    /// Reads and checks a fixture file; any bad entry refuses the whole file.
    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        use std::io::Read;
        let name = path.display();
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(FIXTURE_MAX_BYTES + 1).read_to_end(&mut bytes))
            .map_err(|e| format!("dev.alloc {name}: {e}"))?;
        if bytes.len() as u64 > FIXTURE_MAX_BYTES {
            return Err(format!(
                "dev.alloc {name}: larger than {FIXTURE_MAX_BYTES} bytes"
            ));
        }
        let mut f = Self::parse(&bytes).map_err(|e| format!("dev.alloc {name}: {e}"))?;
        f.digest = Some(keccak256(&bytes));
        Ok(f)
    }

    fn parse(bytes: &[u8]) -> Result<Self, String> {
        let v: Value = serde_json::from_slice(bytes).map_err(|e| e.to_string())?;
        let obj = v
            .as_object()
            .ok_or("an object of address -> account".to_owned())?;
        if obj.len() > FIXTURE_MAX_ACCOUNTS {
            return Err(format!("more than {FIXTURE_MAX_ACCOUNTS} accounts"));
        }
        let mut accounts = std::collections::BTreeMap::new();
        for (k, a) in obj {
            let addr: Address = k
                .strip_prefix("xdc")
                .unwrap_or(k)
                .parse()
                .map_err(|_| format!("{k:?} is not an address"))?;
            let a = a.as_object().ok_or(format!("{k}: an account object"))?;
            if let Some(x) = a
                .keys()
                .find(|x| !["balance", "nonce", "code", "storage"].contains(&x.as_str()))
            {
                return Err(format!("{k}: unknown field {x:?}"));
            }
            let text = |f: &str| -> Result<Option<&str>, String> {
                a.get(f)
                    .map(|v| v.as_str().ok_or(format!("{k}.{f}: a string")))
                    .transpose()
            };
            let balance = text("balance")?
                .map(parse_wei)
                .transpose()
                .map_err(|e| format!("{k}.balance: {e}"))?
                .unwrap_or_default();
            let nonce = match text("nonce")? {
                None => 0,
                Some(n) => {
                    let n = U256::from_str_radix(
                        n.strip_prefix("0x").unwrap_or(n),
                        if n.starts_with("0x") { 16 } else { 10 },
                    )
                    .ok()
                    .and_then(|n| u64::try_from(n).ok())
                    .ok_or(format!("{k}.nonce {n:?}: a u64, decimal or 0x hex"))?;
                    n
                }
            };
            let code = match text("code")? {
                None => Vec::new(),
                Some(c) => alloy_primitives::hex::decode(c)
                    .map_err(|_| format!("{k}.code: 0x hex bytes"))?,
            };
            if code.len() > FIXTURE_MAX_CODE {
                return Err(format!("{k}.code: more than {FIXTURE_MAX_CODE} bytes"));
            }
            let mut storage = serde_json::Map::new();
            if let Some(st) = a.get("storage") {
                let st = st.as_object().ok_or(format!("{k}.storage: an object"))?;
                if st.len() > FIXTURE_MAX_SLOTS {
                    return Err(format!("{k}.storage: more than {FIXTURE_MAX_SLOTS} slots"));
                }
                let word = |w: &str| -> Result<B256, String> {
                    let h = w.strip_prefix("0x").unwrap_or(w);
                    (h.len() <= 64)
                        .then(|| U256::from_str_radix(h, 16).ok())
                        .flatten()
                        .map(|n| B256::from(n.to_be_bytes::<32>()))
                        .ok_or(format!("{k}.storage {w:?}: a 32-byte hex word"))
                };
                for (sk, sv) in st {
                    let sv = sv.as_str().ok_or(format!("{k}.storage.{sk}: a string"))?;
                    let (sk, sv) = (word(sk)?, word(sv)?);
                    if !sv.is_zero() {
                        storage.insert(sk.to_string(), json!(sv.to_string()));
                    }
                }
            }
            let mut e =
                json!({ "balance": format!("{balance:#x}"), "nonce": format!("{nonce:#x}") });
            if !code.is_empty() {
                e["code"] = json!(format!("0x{}", alloy_primitives::hex::encode(&code)));
            }
            if !storage.is_empty() {
                // serde_json maps are ordered by key here (no preserve_order), so the output is canonical
                e["storage"] = Value::Object(storage);
            }
            if accounts.insert(addr, e).is_some() {
                return Err(format!("{addr} is listed twice"));
            }
        }
        Ok(Self {
            accounts,
            digest: None,
        })
    }
}

/// [`chain_funded`] plus a `--dev.alloc` fixture (#732).
pub fn chain_fixture(
    validator: Address,
    period: u64,
    funded: &[(Address, U256)],
    fixture: &Fixture,
    hardfork: &str,
) -> Result<(String, String), String> {
    build(
        &[validator],
        period,
        CHAIN_ID,
        funded,
        fixture,
        Some(hardfork),
    )
}

/// [`chain`] for a private network (issue #223): `validators` are the masternodes, in order, in the
/// V1 checkpoint list (`extraData`) and the candidate list of the 0x88 contract (each its own owner,
/// 10,000,000 XDC cap), as `ops/devnet/gen.py` lays out one. The same inputs give the same bytes.
pub fn chain_with(
    validators: &[Address],
    period: u64,
    chain_id: u64,
) -> Result<(String, String), String> {
    build(
        validators,
        period,
        chain_id,
        &[(DEV_ACCOUNT, U256::from(DEV_BALANCE))],
        &Fixture::default(),
        None,
    )
}

/// [`chain_with`] with the accounts of `state` added to the genesis alloc (#2587 shadow fork). The
/// accounts must not be a protocol contract of the devnet genesis, a validator or the funded dev
/// account ([`shadow_reserved`] lists them).
pub fn chain_with_state(
    validators: &[Address],
    period: u64,
    chain_id: u64,
    state: &Fixture,
) -> Result<(String, String), String> {
    build(
        validators,
        period,
        chain_id,
        &[(DEV_ACCOUNT, U256::from(DEV_BALANCE))],
        state,
        None,
    )
}

/// The accounts a shadow fork does not take from the source state: the devnet genesis alloc (the
/// protocol contracts, whose 0x88 storage names the local masternodes) and the funded dev account.
pub fn shadow_reserved() -> Result<std::collections::BTreeSet<Address>, String> {
    let g: Value =
        serde_json::from_str(Network::Devnet.genesis_json()).map_err(|e| e.to_string())?;
    let mut out: std::collections::BTreeSet<Address> = g["alloc"]
        .as_object()
        .map(|m| m.keys().filter_map(|k| k.parse().ok()).collect())
        .unwrap_or_default();
    out.insert(DEV_ACCOUNT);
    Ok(out)
}

/// The `--dev.hardfork` names: two networks, then the EVM forks oldest first.
pub const HARDFORKS: [&str; 7] = [
    "mainnet", "apothem", "istanbul", "shanghai", "cancun", "prague", "osaka",
];

/// Rewrites the EVM fork rows of the devnet row `n` so the fork `name` and every older EVM fork
/// start at block 0 (Prague and Osaka: block 1) and every later one is off (#2599). The XDPoS object and the XDC `tip*` rows
/// are not touched. `t` is the whole fork table (the network names read their row from it).
fn set_hardfork(n: &mut Value, t: &Value, name: &str) -> Result<(), String> {
    const EVM: [&str; 5] = ["istanbul", "shanghai", "cancun", "prague", "osaka"];
    let level = match name {
        // the newest EVM fork the network has at a real block (not the 99999999999 placeholder)
        "mainnet" | "apothem" => {
            let b = &t["networks"][name]["blocks"];
            let on = |k: &str| b[k].as_str().is_some_and(|v| v != "99999999999");
            if on("osakaBlock") {
                4
            } else if on("pragueBlock") {
                3
            } else if on("cancunBlock") {
                2
            } else if on("eip1559Block") {
                1
            } else {
                0
            }
        }
        _ => EVM
            .iter()
            .position(|e| *e == name)
            .ok_or_else(|| format!("unknown hardfork `{name}`"))?,
    };
    let at = |on: bool| if on { json!("0") } else { Value::Null };
    n["blocks"]["berlinBlock"] = json!("0");
    n["blocks"]["londonBlock"] = json!("0");
    n["blocks"]["eip1559Block"] = at(level >= 1);
    n["effective"]["eip1559"] = at(level >= 1);
    n["blocks"]["shanghaiBlock"] = at(level >= 1);
    n["blocks"]["cancunBlock"] = at(level >= 2);
    // an XDC genesis header cannot carry Prague (`to_header` refuses it), so Prague and Osaka start at
    // block 1, the first block that runs a transaction
    let from1 = |on: bool| if on { json!("1") } else { Value::Null };
    n["blocks"]["pragueBlock"] = from1(level >= 3);
    n["blocks"]["osakaBlock"] = from1(level >= 4);
    Ok(())
}

fn build(
    validators: &[Address],
    period: u64,
    chain_id: u64,
    funded: &[(Address, U256)],
    fixture: &Fixture,
    hardfork: Option<&str>,
) -> Result<(String, String), String> {
    if validators.is_empty() {
        return Err("at least one masternode".into());
    }
    let period = period.max(1);
    let mut g: Value =
        serde_json::from_str(Network::Devnet.genesis_json()).map_err(|e| e.to_string())?;
    g["config"]["chainId"] = json!(chain_id);
    let x = &mut g["config"]["XDPoS"];
    x["period"] = json!(period);
    x["v2"]["config"]["minePeriod"] = json!(period);
    x["v2"]["allConfigs"]["0"]["minePeriod"] = json!(period);
    let signers: String = validators
        .iter()
        .map(|v| alloy_primitives::hex::encode(v.as_slice()))
        .collect();
    g["extraData"] = json!(format!("0x{}{signers}{}", "00".repeat(32), "00".repeat(65)));
    // 0x88: the candidate array (slot 8) holds `validators`; validatorsState[v] (slot 1 mapping) is
    // (owner = v, cap = 10,000,000 XDC). gen.py lines 44-51.
    let v = &mut g["alloc"]["0000000000000000000000000000000000000088"]["storage"];
    v[slot(U256::from(8))] = json!(slot(U256::from(validators.len())));
    let first = U256::from_be_bytes(keccak256(U256::from(8).to_be_bytes::<32>()).0);
    for (i, val) in validators.iter().enumerate() {
        v[slot(first + U256::from(i))] = json!(slot(word(*val)));
        let mut key = [0u8; 64];
        key[..32].copy_from_slice(&word(*val).to_be_bytes::<32>());
        key[32..].copy_from_slice(&U256::from(1).to_be_bytes::<32>());
        let owner = U256::from_be_bytes(keccak256(key).0);
        v[slot(owner)] = json!(slot(word(*val)));
        v[slot(owner + U256::from(1))] = json!(slot(U256::from(10_000_000u128 * 10u128.pow(18))));
    }
    for (a, b) in funded {
        g["alloc"][alloy_primitives::hex::encode(a.as_slice())] =
            json!({ "balance": format!("{b:#x}") });
    }
    for (a, e) in &fixture.accounts {
        let k = alloy_primitives::hex::encode(a.as_slice());
        if !g["alloc"][&k].is_null() || validators.contains(a) {
            return Err(format!(
                "dev.alloc: {a} is a protocol contract, validator or funded account and cannot be replaced"
            ));
        }
        g["alloc"][k] = e.clone();
    }
    let genesis_json = serde_json::to_string_pretty(&g).map_err(|e| e.to_string())?;

    let mut t: Value =
        serde_json::from_str(xone_chainspec::FORKS_JSON).map_err(|e| e.to_string())?;
    let mut n = t["networks"]["devnet"].take();
    n["chainId"] = json!(chain_id.to_string());
    n["xdpos"]["period"] = json!(period);
    n["xdpos"]["v2"]["allConfigs"]["0"]["minePeriod"] = json!(period);
    if let Some(h) = hardfork {
        set_hardfork(&mut n, &t, h)?;
    }
    let genesis = Genesis::from_json(&genesis_json).map_err(|e| e.to_string())?;
    let table = |n: &Value| json!({ "pin": t["pin"], "networks": { "dev": n } }).to_string();
    let spec = xone_chainspec::load_custom(&table(&n)).map_err(|e| e.to_string())?;
    let hash: B256 = genesis.hash(&spec).map_err(|e| e.to_string())?;
    n["genesis"] =
        json!({ "hash": hash.to_string(), "stateRoot": genesis.state_root().to_string() });
    Ok((genesis_json, table(&n)))
}

/// Why `--dev` is refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum DevError {
    #[error("--dev makes its own chain and key; it does not take --{0}")]
    Conflict(&'static str),
    #[error("--dev needs an empty datadir: {0} is not empty (set --dev.seed to resume a dev chain made with that seed; without a seed its validator key lived in memory only)")]
    NotEmpty(String),
    #[error("--dev: {0} holds another dev fixture ({1} differs); use the --dev.seed, --dev.period, --dev.hardfork, --dev.accounts, --dev.balance and --dev.alloc it was made with, or an empty datadir")]
    OtherFixture(String, &'static str),
    #[error("--dev: {0}")]
    Other(String),
}

/// What `--dev` set up: the validator key (memory only) and the lines to print.
pub struct Started {
    pub key: LocalSigner,
    pub banner: String,
    /// The datadir `prepare` created itself (no `--datadir`, #700): the caller removes it when
    /// the node stops. `None` for an operator's datadir, which is never removed.
    pub owned: Option<std::path::PathBuf>,
    /// The fixture part of the connection file (#703): chain, validator and funded accounts.
    pub connection: Value,
}

/// A fresh, unused temporary datadir: process id plus a clock and counter suffix, so a reused
/// process id never meets an old session's directory (#700).
fn fresh_temp_datadir() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    loop {
        let d = std::env::temp_dir().join(format!(
            "xone-dev-{}-{t:x}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        if !d.exists() {
            return d;
        }
    }
}

/// Checks `cfg` (a `--dev` config), makes the key and the chain, writes the public genesis and fork table
/// to `<datadir>/dev/`, and points `cfg` at them with `--mine`, `--http` and `--nodiscover` on.
/// `datadir_given`: the operator named the datadir; otherwise a new temp dir is used.
pub fn prepare(cfg: &mut Config, datadir_given: bool) -> Result<Started, DevError> {
    let conflicts = [
        ("network", cfg.profile.is_some()),
        ("networkid", cfg.network_id.is_some_and(|n| n != CHAIN_ID)),
        ("override.genesis", cfg.override_genesis.is_some()),
        ("chainspec", cfg.chainspec.is_some()),
        ("keystore", cfg.mining.keystore.is_some()),
        ("password", cfg.mining.password_file.is_some()),
        ("unlock", !cfg.mining.unlock.is_empty()),
        (
            "syncmode snap",
            cfg.sync.mode == crate::config::SyncMode::Snap,
        ),
    ];
    if let Some((name, _)) = conflicts.iter().find(|(_, c)| *c) {
        return Err(DevError::Conflict(name));
    }
    if !datadir_given {
        cfg.datadir = fresh_temp_datadir();
    }
    let dd = cfg.datadir.clone();
    // a datadir with chain data resumes only a seeded dev chain that already has its genesis files (#670):
    // the same seed gives the same validator, so the chain and its safety record continue
    let used = std::fs::read_dir(&dd).is_ok_and(|mut d| d.next().is_some());
    let resume = used && cfg.dev.seed.is_some() && dd.join("dev/genesis.json").is_file();
    if used && !resume {
        return Err(DevError::NotEmpty(dd.display().to_string()));
    }
    let owned = (!datadir_given).then(|| dd.clone());
    let r = prepare_in(cfg, &dd, resume);
    if r.is_err() {
        // a failed set-up leaves nothing of a directory it created itself
        if let Some(d) = &owned {
            let _ = std::fs::remove_dir_all(d);
        }
    }
    r.map(|(key, banner, connection)| Started {
        key,
        banner,
        owned,
        connection,
    })
}

fn prepare_in(
    cfg: &mut Config,
    dd: &std::path::Path,
    resume: bool,
) -> Result<(LocalSigner, String, Value), DevError> {
    let other = |e: &dyn std::fmt::Display| DevError::Other(e.to_string());
    let funding = Funding::of(&cfg.dev).map_err(|e| other(&e))?;
    let accounts = funding.accounts().map_err(|e| other(&e))?;
    let key = match &cfg.dev.seed {
        Some(s) => LocalSigner::from_dev_seed(s),
        None => LocalSigner::generate(),
    }
    .map_err(|e| other(&e))?;
    let funded: Vec<(Address, U256)> = accounts
        .iter()
        .map(|(a, _)| (*a, funding.balance))
        .collect();
    let fixture = match &cfg.dev.alloc {
        Some(p) => Fixture::load(p).map_err(|e| other(&e))?,
        None => Fixture::default(),
    };
    let (genesis, table) = chain_fixture(
        key.address(),
        cfg.dev.period,
        &funded,
        &fixture,
        &cfg.dev.hardfork,
    )
    .map_err(|e| other(&e))?;
    let dir = dd.join("dev");
    if resume {
        // an incompatible fixture is refused before anything is written (#670)
        for (name, now) in [("genesis.json", &genesis), ("forks.json", &table)] {
            if std::fs::read_to_string(dir.join(name)).ok().as_ref() != Some(now) {
                return Err(DevError::OtherFixture(dd.display().to_string(), name));
            }
        }
    } else {
        std::fs::create_dir_all(&dir).map_err(|e| other(&e))?;
        std::fs::write(dir.join("genesis.json"), genesis).map_err(|e| other(&e))?;
        std::fs::write(dir.join("forks.json"), &table).map_err(|e| other(&e))?;
    }
    cfg.override_genesis = Some(dir.join("genesis.json"));
    cfg.chainspec = Some(dir.join("forks.json"));
    cfg.mining.mine = true;
    cfg.http.enabled = true;
    cfg.p2p.no_discover = true;
    let spec = xone_chainspec::load_custom(&table).map_err(|e| other(&e.to_string()))?;
    let rules = xone_evm::spec::rules(&spec, 0).map_err(|e| other(&e.to_string()))?;
    let banner = format!(
        "dev chain {CHAIN_ID}, a block every {} s, datadir {}\n\
         rules: {:?} ({}) from block 1\n\
         validator {} ({})\n\
         {}\n\
         http on {}:{}",
        cfg.dev.period,
        dd.display(),
        rules.spec_id,
        cfg.dev.hardfork,
        key.address(),
        if cfg.dev.seed.is_some() {
            "from --dev.seed: the same seed gives the same validator and genesis"
        } else {
            "key in memory only; this chain cannot be restarted"
        },
        funded_lines(&funding, &accounts),
        cfg.http.addr,
        cfg.http.port,
    );
    let banner = match fixture.digest {
        Some(d) => format!(
            "{banner}\nfixture {} accounts, keccak {d}",
            fixture.accounts.len()
        ),
        None => banner,
    };
    let fork_pin = if let Some(url) = &cfg.dev.fork {
        Some(
            crate::fork::resolve_at(
                url,
                cfg.dev.fork_block.as_deref(),
                cfg.dev
                    .fork_tx
                    .as_deref()
                    .map(|h| (h, cfg.dev.fork_tx_after)),
                dd,
                resume,
            )
            .map_err(|e| DevError::Other(format!("--dev.fork: {e}")))?,
        )
    } else {
        None
    };
    let banner = if let Some(p) = &fork_pin {
        format!(
            "{banner}\nfork of {} at block {} ({:#x}), source chain {}, state root {:#x}\n\
             RPC reads and eth_call use the pin; mined blocks use the local --dev state; no transaction is sent to the source",
            p.url, p.block, p.hash, p.source_chain_id, p.state_root
        ) + &p.tx.as_ref().map_or(String::new(), |t| {
            format!(
                "\nreplaying {} transaction(s) of block {} up to {:#x} (index {}{}) at start",
                t.count(),
                t.block,
                t.hash,
                t.index,
                if t.after { ", included" } else { ", excluded" }
            )
        })
    } else {
        banner
    };
    let public = is_public(&funding);
    let mut connection = json!({
        "version": 1,
        "insecure": "development chain: test keys, never use them on a real network",
        "chainId": CHAIN_ID,
        "datadir": dd.display().to_string(),
        "validator": key.address().to_string(),
        "accounts": accounts.iter().map(|(a, k)| {
            let mut e = json!({ "address": a.to_string(), "balance": funding.balance.to_string() });
            if public {
                e["privateKey"] = json!(k.to_string());
            }
            e
        }).collect::<Vec<_>>(),
    });
    if let Some(d) = fixture.digest {
        connection["allocDigest"] = json!(d.to_string());
    }
    if let Some(p) = fork_pin {
        connection["fork"] = json!({
            "url": p.url,
            "block": p.block,
            "hash": format!("{:#x}", p.hash),
            "stateRoot": format!("{:#x}", p.state_root),
            "sourceChainId": p.source_chain_id,
        });
        if let Some(t) = &p.tx {
            connection["fork"]["tx"] = json!({
                "hash": format!("{:#x}", t.hash),
                "block": t.block,
                "index": t.index,
                "after": t.after,
            });
        }
    }
    Ok((key, banner, connection))
}

fn is_public(f: &Funding) -> bool {
    f.mnemonic.split_whitespace().collect::<Vec<_>>().join(" ") == DEV_MNEMONIC
}

/// Writes the connection file (#703) at `path`: the fixture from [`Started::connection`] plus the
/// genesis hash and the endpoints the services bound. Mode 0600 (it may hold test keys), written
/// to a temp file and renamed, so a reader never sees half a file.
pub fn write_connection(
    path: &std::path::Path,
    fixture: &Value,
    genesis_hash: &str,
    endpoints: &[(String, String)],
) -> std::io::Result<()> {
    use std::io::Write;
    let mut v = fixture.clone();
    v["genesisHash"] = json!(genesis_hash);
    let mut rpc = serde_json::Map::new();
    for (kind, at) in endpoints {
        let url = match kind.as_str() {
            "http" => format!("http://{at}"),
            "ws" => format!("ws://{at}"),
            _ => at.clone(),
        };
        rpc.entry(kind.clone()).or_insert(json!(url));
    }
    v["endpoints"] = Value::Object(rpc);
    let mut name = path.as_os_str().to_owned();
    name.push(".tmp");
    let tmp = std::path::PathBuf::from(name);
    // GAP-1339: a file already at the temp name keeps its own mode and owner, and a link there
    // is followed; remove it, then create a new 0600 file only if nothing is there.
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let mut f = o.open(&tmp)?;
    f.write_all(
        serde_json::to_string_pretty(&v)
            .unwrap_or_default()
            .as_bytes(),
    )?;
    f.write_all(b"\n")?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

/// The banner lines of the funded accounts: keys only for the public test mnemonic.
fn funded_lines(f: &Funding, accounts: &[(Address, B256)]) -> String {
    let public = is_public(f);
    let mut s = format!(
        "{} developer account(s) of {} at m/44'/60'/0'/0/i, {} wei each{}",
        accounts.len(),
        if public {
            "the public test mnemonic"
        } else {
            "the configured mnemonic"
        },
        f.balance,
        if public {
            " (public test keys: never use them on a real network)"
        } else {
            ""
        }
    );
    for (i, (a, k)) in accounts.iter().enumerate() {
        if public {
            s.push_str(&format!("\n  {i}: {a} key {k}"));
        } else {
            s.push_str(&format!("\n  {i}: {a}"));
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GAP-1339: an existing file or link at the temp name is replaced by a new 0600 file; the
    /// link target is not written.
    #[cfg(unix)]
    #[test]
    fn audit_gap1339_connection_temp_is_created_new_and_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("xone-gap1339-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("conn.json");
        let tmp = dir.join("conn.json.tmp");
        let victim = dir.join("victim");
        std::fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();
        write_connection(&p, &json!({"chainId": 1}), "0xabc", &[]).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"keep");
        std::fs::write(&tmp, b"old").unwrap();
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644)).unwrap();
        write_connection(&p, &json!({"chainId": 1}), "0xabc", &[]).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #703: the file names the real endpoint, carries keys only for the public mnemonic, is
    /// private to the user, and the option is refused without --dev.
    #[test]
    fn connection_file_has_endpoints_and_is_private() {
        let dir = std::env::temp_dir().join(format!("xone-conn703-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut c = Config::default();
        c.dev.enabled = true;
        c.datadir = dir.join("dd");
        let s = prepare(&mut c, true).unwrap_or_else(|e| panic!("{e}"));
        assert!(s.connection["accounts"][0]["privateKey"].is_string());
        let p = dir.join("conn.json");
        let bound = [("http".to_owned(), "127.0.0.1:41234".to_owned())];
        write_connection(&p, &s.connection, "0xabc", &bound).unwrap_or_else(|e| panic!("{e}"));
        let v: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_default())
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(v["endpoints"]["http"], "http://127.0.0.1:41234");
        assert_eq!(v["chainId"], CHAIN_ID);
        assert_eq!(v["genesisHash"], "0xabc");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p)
                .map(|m| m.permissions().mode())
                .unwrap_or(0);
            assert_eq!(mode & 0o777, 0o600);
        }
        let mut c = Config::default();
        c.set("dev.mnemonic", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").ok();
        c.dev.enabled = true;
        c.datadir = dir.join("dd2");
        let s = prepare(&mut c, true).unwrap_or_else(|e| panic!("{e}"));
        assert!(s.connection["accounts"][0].get("privateKey").is_none());
        let mut c = Config::default();
        c.set("dev.connection-file", "/tmp/x.json")
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(c.validate().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dev_chain_has_one_masternode_and_the_developer_funds() {
        let me = Address::repeat_byte(0x42);
        let (g, t) = chain(me, 1).unwrap_or_else(|e| panic!("{e}"));
        let spec = xone_chainspec::load_custom(&t).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(spec.chain_id, CHAIN_ID);
        assert_eq!(spec.xdpos.period, 1);
        let genesis = Genesis::from_json(&g).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(genesis.hash(&spec).ok(), Some(spec.genesis_hash));
        assert_eq!(genesis.state_root(), spec.genesis_state_root);
        let v: Value = serde_json::from_str(&g).unwrap_or_else(|e| panic!("{e}"));
        let extra = v["extraData"].as_str().unwrap_or_default();
        assert_eq!(extra.len(), 2 + 2 * (32 + 20 + 65));
        assert!(extra.contains(&"42".repeat(20)));
        let s = &v["alloc"]["0000000000000000000000000000000000000088"]["storage"];
        assert_eq!(s[slot(U256::from(8))], json!(slot(U256::from(1))));
        // same inputs, same chain; another validator, another chain
        assert_eq!(chain(me, 1).ok().map(|c| c.1), Some(t.clone()));
        assert_ne!(chain(Address::repeat_byte(1), 1).ok().map(|c| c.1), Some(t));
        assert!(v["alloc"]["f39fd6e51aad88f6f4ce6ab8827279cfffb92266"]["balance"].is_string());
    }

    /// #2599: the rules of the dev chain follow `--dev.hardfork` from block 0 (default: mainnet).
    #[test]
    fn hardfork_sets_the_evm_rules_from_block_zero() {
        let me = Address::repeat_byte(0x42);
        let id = |h: &str| {
            let (_, t) = chain_fixture(me, 1, &[], &Fixture::default(), h).unwrap();
            let spec = xone_chainspec::load_custom(&t).unwrap();
            let r = |n| format!("{:?}", xone_evm::spec::rules(&spec, n).unwrap().spec_id);
            assert_eq!(r(1), r(60_000), "{h}: no later fork");
            assert_eq!(spec.xdpos.epoch, 900, "{h}: XDPoS numbers kept");
            r(1)
        };
        assert_eq!(id("mainnet"), "CANCUN");
        assert_eq!(id("apothem"), "PRAGUE");
        assert_eq!(id("istanbul"), "ISTANBUL");
        assert_eq!(id("shanghai"), "SHANGHAI");
        assert_eq!(id("cancun"), "CANCUN");
        assert_eq!(id("prague"), "PRAGUE");
        assert_eq!(id("osaka"), "OSAKA");
        assert!(chain_fixture(me, 1, &[], &Fixture::default(), "london").is_err());
    }

    /// The developer key is the address it claims (the first account of the test-junk mnemonic).
    #[test]
    fn developer_key_matches_its_address() {
        let k = alloy_primitives::hex::decode(DEV_ACCOUNT_KEY).unwrap_or_default();
        let sk = k256::ecdsa::SigningKey::from_slice(&k).unwrap_or_else(|e| panic!("{e}"));
        let p = sk.verifying_key().to_encoded_point(false);
        assert_eq!(
            Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]),
            DEV_ACCOUNT
        );
    }

    #[test]
    fn prepare_refuses_conflicts_and_a_used_datadir() {
        for (k, v) in [
            ("networkid", "50"),
            ("networkid", "51"),
            ("keystore", "/k.json"),
            ("password", "/pw"),
            ("chainspec", "/f.json"),
            ("override.genesis", "/g.json"),
        ] {
            let mut c = Config::default();
            c.set(k, v).unwrap_or_else(|e| panic!("{e}"));
            assert!(
                matches!(prepare(&mut c, false), Err(DevError::Conflict(_))),
                "{k}"
            );
        }
        let mut c = Config {
            profile: Some(crate::Profile::Mainnet),
            ..Config::default()
        };
        assert_eq!(
            prepare(&mut c, false).err(),
            Some(DevError::Conflict("network"))
        );
        let d = std::env::temp_dir().join(format!("xone-dev-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
        std::fs::write(d.join("x"), "").unwrap_or_else(|e| panic!("{e}"));
        let mut c = Config {
            datadir: d.clone(),
            ..Config::default()
        };
        assert!(matches!(prepare(&mut c, true), Err(DevError::NotEmpty(_))));
        std::fs::remove_file(d.join("x")).unwrap_or_else(|e| panic!("{e}"));
        let s = prepare(&mut c, true).unwrap_or_else(|e| panic!("{e}"));
        assert!(c.mining.mine && c.http.enabled && c.p2p.no_discover);
        // the key is never on disk: only the public genesis and fork table are written
        let files: Vec<_> = std::fs::read_dir(d.join("dev"))
            .unwrap_or_else(|e| panic!("{e}"))
            .flatten()
            .map(|e| e.file_name())
            .collect();
        assert_eq!(files.len(), 2);
        assert!(s.banner.contains(&format!("{}", s.key.address())));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// #544: the test mnemonic gives the Hardhat accounts; the same mnemonic and count give the same
    /// genesis; the count sets exactly which accounts are funded.
    #[test]
    fn mnemonic_accounts_are_reproducible_and_counted() {
        let f = Funding {
            count: 3,
            ..Funding::default()
        };
        let a = f.accounts().unwrap();
        assert_eq!(a[0].0, DEV_ACCOUNT);
        assert_eq!(a[0].1.to_string(), DEV_ACCOUNT_KEY);
        assert_eq!(
            a[1].0,
            alloy_primitives::address!("70997970c51812dc3a010c7d01b50e0d17dc79c8")
        );
        assert_eq!(
            a[2].0,
            alloy_primitives::address!("3c44cdddb6a900fa2b585dd299e03d12fa4293bc")
        );
        assert_eq!(f.accounts().unwrap(), a);
        let v = Address::repeat_byte(7);
        let fund = |f: &Funding| -> Vec<(Address, U256)> {
            f.accounts()
                .unwrap()
                .iter()
                .map(|(a, _)| (*a, f.balance))
                .collect()
        };
        let g3 = chain_funded(v, 2, &fund(&f)).unwrap();
        assert_eq!(chain_funded(v, 2, &fund(&f)).unwrap(), g3);
        let g: Value = serde_json::from_str(&g3.0).unwrap();
        for (x, _) in &a {
            let k = alloy_primitives::hex::encode(x.as_slice());
            assert_eq!(g["alloc"][&k]["balance"], format!("{:#x}", f.balance));
        }
        let two = Funding {
            count: 2,
            ..f.clone()
        };
        let g2: Value = serde_json::from_str(&chain_funded(v, 2, &fund(&two)).unwrap().0).unwrap();
        assert!(g2["alloc"][alloy_primitives::hex::encode(a[2].0.as_slice())].is_null());
        // the default funding is the one developer account of `chain`
        assert_eq!(
            chain_funded(v, 2, &fund(&Funding::default())).unwrap(),
            chain(v, 2).unwrap()
        );
        // another mnemonic, other accounts
        let other = Funding {
            mnemonic: "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".into(),
            count: 1,
            ..Funding::default()
        };
        assert_eq!(
            other.accounts().unwrap()[0].0,
            alloy_primitives::address!("9858effd232b4033e47d90003d41ec34ecaeda94")
        );
    }

    #[test]
    fn funding_settings_are_checked() {
        let d = |accounts, m: Option<&str>, b: Option<&str>| crate::config::Dev {
            accounts,
            mnemonic: m.map(Into::into),
            balance: b.map(Into::into),
            ..crate::config::Dev::default()
        };
        assert_eq!(
            Funding::of(&d(5, None, Some("0x10"))).unwrap().balance,
            U256::from(16)
        );
        assert!(Funding::of(&d(0, None, None)).is_err());
        assert!(Funding::of(&d(MAX_DEV_ACCOUNTS + 1, None, None)).is_err());
        assert!(Funding::of(&d(1, Some("one two three"), None)).is_err());
        assert!(Funding::of(&d(1, None, Some("lots"))).is_err());
    }
}

#[cfg(test)]
mod seed_tests {
    use xone_signer::LocalSigner;

    #[test]
    fn the_same_dev_seed_gives_the_same_validator() {
        let a = |s: &str| {
            LocalSigner::from_dev_seed(s)
                .unwrap_or_else(|e| panic!("{e}"))
                .address()
        };
        assert_eq!(a("fixture-1"), a("fixture-1"));
        assert_ne!(a("fixture-1"), a("fixture-2"));
        let mut c = crate::Config::default();
        c.set("dev.seed", "x").unwrap_or_else(|e| panic!("{e}"));
        assert!(c.validate().is_err(), "dev.seed without --dev");
        c.dev.enabled = true;
        assert!(c.validate().is_ok());
    }
}

#[cfg(test)]
mod owned_dir_tests {
    use super::*;
    use xone_primitives::WideBalance;
    #[test]
    fn temp_datadirs_never_collide_and_only_they_are_owned() {
        let (a, b) = (super::fresh_temp_datadir(), super::fresh_temp_datadir());
        assert_ne!(a, b);
        let mut cfg = crate::Config::default();
        cfg.dev.enabled = true;
        let s = super::prepare(&mut cfg, false).unwrap_or_else(|e| panic!("{e}"));
        let d = s.owned.clone().unwrap_or_else(|| panic!("not owned"));
        assert!(d.join("dev/genesis.json").exists());
        let _ = std::fs::remove_dir_all(&d);
        let given = std::env::temp_dir().join(format!("xone-dev-given-{}", std::process::id()));
        let mut cfg = crate::Config {
            datadir: given.clone(),
            ..Default::default()
        };
        cfg.dev.enabled = true;
        assert!(super::prepare(&mut cfg, true)
            .unwrap_or_else(|e| panic!("{e}"))
            .owned
            .is_none());
        let _ = std::fs::remove_dir_all(&given);
    }

    /// #732: a fixture is canonical (same accounts, same genesis), lands in the alloc, and bad,
    /// oversized or protocol-replacing fixtures are refused whole.
    #[test]
    fn fixture_alloc_is_canonical_bounded_and_guarded() {
        let v = Address::repeat_byte(7);
        let a = r#"{"0x1111111111111111111111111111111111111111":{"balance":"42","nonce":"0x7","code":"0x6001","storage":{"0x1":"0x5","0x2":"0x0"}}}"#;
        let b = r#"{"0x1111111111111111111111111111111111111111":{"storage":{"0x0000000000000000000000000000000000000000000000000000000000000001":"0x05"},"code":"0x6001","nonce":"7","balance":"0x2a"}}"#;
        let (fa, fb) = (
            Fixture::parse(a.as_bytes()).unwrap(),
            Fixture::parse(b.as_bytes()).unwrap(),
        );
        assert_eq!(fa, fb);
        let fund = [(DEV_ACCOUNT, U256::from(1))];
        let ga = chain_fixture(v, 2, &fund, &fa, "mainnet").unwrap();
        assert_eq!(chain_fixture(v, 2, &fund, &fb, "mainnet").unwrap(), ga);
        assert_ne!(ga, chain_funded(v, 2, &fund).unwrap());
        let g = Genesis::from_json(&ga.0).unwrap();
        let acc = &g.alloc[&Address::repeat_byte(0x11)];
        assert_eq!(
            (acc.nonce, acc.balance.clone(), acc.code.len()),
            (7, WideBalance::from(U256::from(42)), 2)
        );
        assert_eq!(acc.storage.len(), 1);
        for bad in [
            "[]",
            r#"{"0xzz":{}}"#,
            r#"{"0x1111111111111111111111111111111111111111":{"bal":"1"}}"#,
            r#"{"0x1111111111111111111111111111111111111111":{"nonce":"-1"}}"#,
            r#"{"0x1111111111111111111111111111111111111111":{"storage":{"0x1":"0x1234567890123456789012345678901234567890123456789012345678901234567890"}}}"#,
        ] {
            assert!(Fixture::parse(bad.as_bytes()).is_err(), "{bad}");
        }
        let big = format!(
            r#"{{"0x1111111111111111111111111111111111111111":{{"code":"0x{}"}}}}"#,
            "00".repeat(FIXTURE_MAX_CODE + 1)
        );
        assert!(Fixture::parse(big.as_bytes()).is_err());
        for taken in [
            "0000000000000000000000000000000000000088",
            "f39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            "0707070707070707070707070707070707070707",
        ] {
            let f =
                Fixture::parse(format!(r#"{{"0x{taken}":{{"balance":"1"}}}}"#).as_bytes()).unwrap();
            assert!(
                chain_fixture(v, 2, &fund, &f, "mainnet").is_err(),
                "{taken}"
            );
        }
    }
}
