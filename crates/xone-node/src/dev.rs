//! `--dev`: a one-validator private XDPoS chain made at start, for dapp development.
//!
//! The chain is the pinned devnet genesis (`genesis/devnet.json`) and its fork table row, with chain id
//! [`CHAIN_ID`], ONE masternode (a key made in memory at start, never written) in the V1 checkpoint list and
//! as the only candidate of the 0x88 contract, as `ops/devnet/gen.py` makes it for the first local mint, and a
//! funded developer account with a well-known key. The XDPoS numbers of the devnet stay (epoch 900, gap 450,
//! V2 from block 2700): a V2 reward needs two epoch switches before it (`reward::v2::locate`) and the V1 double
//! validation needs checkpoints at multiples of 900, so a shorter V1 stops at the first V2 reward
//! (docs/ops/first-mint-local.md). The chain is V1 until block 2700, then V2.
//!
//! The balances, stake minimums and rewards are XDC mainnet's ([`Supply`]): the devnet genesis gives only the
//! system contracts' code and storage layout, test accounts get at most [`TEST_ACCOUNT_CAP`] each and
//! [`TEST_TOTAL_CAP`] together, and a treasury holds the rest of mainnet's supply.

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
/// The balance of a funded test account when none is given: the per-account cap, 1,000,000 XDC
/// ([`TEST_ACCOUNT_CAP`]).
const DEV_BALANCE: u128 = TEST_ACCOUNT_CAP;
pub use xone_chainspec::tokenomics::{TEST_ACCOUNT_CAP, TEST_TOTAL_CAP};
/// The Hardhat / Anvil test mnemonic: [`DEV_ACCOUNT`] is its account 0.
pub const DEV_MNEMONIC: &str = "test test test test test test test test test test test junk";
/// The most funded accounts `--dev.accounts` takes.
pub const MAX_DEV_ACCOUNTS: u32 = 1000;

/// The funded accounts of a dev chain: `count` accounts of `mnemonic` at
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
        if f.balance > U256::from(TEST_ACCOUNT_CAP) {
            return Err(format!(
                "dev.balance {}: above the cap of {TEST_ACCOUNT_CAP} wei (1,000,000 XDC) per test account",
                f.balance
            ));
        }
        let total = f.balance * U256::from(f.count);
        if total > U256::from(TEST_TOTAL_CAP) {
            return Err(format!(
                "dev.accounts {} x dev.balance {} = {total} wei: above the cap of {TEST_TOTAL_CAP} wei (10,000,000 XDC) for all test accounts together",
                f.count, f.balance
            ));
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
                    secp256k1::SecretKey::from_secret_bytes(key.0).map_err(|e| e.to_string())?;
                let pk = secp256k1::PublicKey::from_secret_key(&sk).serialize_uncompressed();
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
    let key = B256::from_slice(&i[..32]);
    secp256k1::SecretKey::from_secret_bytes(key.0).map_err(|e| e.to_string())?;
    Ok((key, B256::from_slice(&i[32..])))
}

/// BIP-32 CKDpriv.
fn bip32_child((key, chain): &Xprv, index: u32) -> Result<Xprv, String> {
    let sk = secp256k1::SecretKey::from_secret_bytes(key.0).map_err(|e| e.to_string())?;
    let mut data = Vec::with_capacity(37);
    if index & HARD != 0 {
        data.push(0);
        data.extend_from_slice(key.as_slice());
    } else {
        data.extend_from_slice(&secp256k1::PublicKey::from_secret_key(&sk).serialize());
    }
    data.extend_from_slice(&index.to_be_bytes());
    let i = hmac512(chain.as_slice(), &data);
    let mut t = [0u8; 32];
    t.copy_from_slice(&i[..32]);
    let tweak = secp256k1::Scalar::from_be_bytes(t)
        .map_err(|_| "BIP-32: tweak out of range".to_string())?;
    let child = sk.add_tweak(&tweak).map_err(|e| e.to_string())?;
    Ok((
        B256::from(child.to_secret_bytes()),
        B256::from_slice(&i[32..]),
    ))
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

/// Who holds the supply of a generated chain and which reward it pays. By default the chain has XDC mainnet's
/// tokenomics ([`xone_chainspec::tokenomics::Tokenomics::mainnet`]): mainnet's total supply, 0x88 holding the
/// minimum stake of each genesis candidate, the other system contracts holding nothing, mainnet's stake minimums,
/// epoch reward and V2 tier rewards, and the treasury holding the rest less the capped test funds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Supply {
    /// The account that holds the supply less the 0x88 stakes and the test funds. `None`: the first masternode
    /// (`xone --dev` and library callers; `xone network init` requires `--treasury`). Never zero, mainnet's
    /// supply holder or mainnet's foundation wallet.
    pub treasury: Option<Address>,
    /// The foundation wallet (`foudationWalletAddr`). `None`: the devnet genesis's. Never zero.
    pub foundation: Option<Address>,
    pub rewards: Rewards,
}

impl Supply {
    /// The default tokenomics with `treasury` holding the supply.
    pub fn treasury(treasury: Address) -> Self {
        Self {
            treasury: Some(treasury),
            ..Self::default()
        }
    }
}

/// The epoch reward and V2 tier rewards of a generated chain (`network init --rewards`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Rewards {
    /// XDC mainnet's: `reward` and `rewardCheckpoint` of mainnet, and every V2 tier reward as mainnet's newest
    /// V2 config. The default.
    #[default]
    Mainnet,
    /// Opt in, `--upgrades devnet` and `private-latest` only, for upgrade tests: the devnet fork table's reward
    /// (7125 per checkpoint) and V2 configs (tier rewards from round 50,000). Not mainnet-like: the fork table
    /// says so in its `tokenomics` note ([`REWARDS_DEVNET_NOTE`]).
    Devnet,
}

/// The `tokenomics` note of a fork table made with [`Rewards::Devnet`].
pub const REWARDS_DEVNET_NOTE: &str = "not mainnet-like: --rewards devnet keeps the devnet fork table's epoch reward and V2 tier rewards (opt-in, for upgrade tests)";

impl std::str::FromStr for Rewards {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "mainnet" => Ok(Self::Mainnet),
            "devnet" => Ok(Self::Devnet),
            _ => Err(format!("--rewards: mainnet or devnet, not `{s}`")),
        }
    }
}

/// The genesis json and the fork table (the format of `generated/forks.json`, one network) of a dev chain
/// whose only masternode is `validator`, with a block every `period` seconds.
pub fn chain(validator: Address, period: u64) -> Result<(String, String), String> {
    chain_with(&[validator], period, CHAIN_ID, Upgrades::Devnet)
}

/// [`chain`] with `funded` accounts and balances instead of the one developer account.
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
        None,
        Upgrades::Devnet,
        Some(&Supply::default()),
    )
}

/// Bounds of a `--dev.alloc` fixture, checked before anything is allocated or written.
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

/// [`chain_funded`] plus a `--dev.alloc` fixture.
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
        None,
        Upgrades::Devnet,
        Some(&Supply::default()),
    )
}

/// [`chain`] for a private network: `validators` are the masternodes, in order, in the
/// V1 checkpoint list (`extraData`) and the candidate list of the 0x88 contract (each its own owner,
/// 10,000,000 XDC cap), as `ops/devnet/gen.py` lays out one. The same inputs give the same bytes.
pub fn chain_with(
    validators: &[Address],
    period: u64,
    chain_id: u64,
    upgrades: Upgrades,
) -> Result<(String, String), String> {
    build(
        validators,
        period,
        chain_id,
        &[(DEV_ACCOUNT, U256::from(DEV_BALANCE))],
        &Fixture::default(),
        None,
        None,
        upgrades,
        Some(&Supply::default()),
    )
}

/// [`chain_with`] with the accounts of `state` added to the genesis alloc (shadow fork). The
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
        None,
        Upgrades::Devnet,
        // a shadow fork keeps the source chain's balances: no mainnet supply to carve them from
        None,
    )
}

/// [`chain_with`] for a chain that starts in XDPoS V2: `switchBlock` 0, so the genesis block is the
/// last V1 block and the first block already runs V2.
pub fn chain_with_v2(
    validators: &[Address],
    period: u64,
    chain_id: u64,
    upgrades: Upgrades,
) -> Result<(String, String), String> {
    chain_with_switch(validators, period, chain_id, upgrades, 0)
}

/// The V2 switch blocks a private network of more than one masternode can produce across: 0 (V2 from the
/// first block) or 900, the first checkpoint, so blocks 1 to 900 run V1 and need no M2 co-signature (the
/// first epoch has none, and block 900 is exempt). A later switch needs V1 blocks after the first epoch,
/// whose M2 co-signature the producer does not build.
pub const SWITCH_BLOCKS: [u64; 2] = [0, 900];

/// [`chain_with`] with the V2 switch at `switch_block`, one of [`SWITCH_BLOCKS`].
pub fn chain_with_switch(
    validators: &[Address],
    period: u64,
    chain_id: u64,
    upgrades: Upgrades,
    switch_block: u64,
) -> Result<(String, String), String> {
    if !SWITCH_BLOCKS.contains(&switch_block) {
        return Err(format!(
            "switchBlock {switch_block}: 0 or 900 (a V2 switch above 900 needs V1 blocks with an M2 co-signature, which the producer does not build)"
        ));
    }
    build(
        validators,
        period,
        chain_id,
        &[(DEV_ACCOUNT, U256::from(DEV_BALANCE))],
        &Fixture::default(),
        None,
        Some(switch_block),
        upgrades,
        Some(&Supply::default()),
    )
}

/// [`chain_with`] on the [`Upgrades::PrivateLatest`] profile (V2 switch 900) with the accounts of `extra` added
/// to the genesis alloc (the PQ role-key registry of `network init --pq`).
pub fn chain_private_latest(
    validators: &[Address],
    period: u64,
    chain_id: u64,
    extra: &Fixture,
) -> Result<(String, String), String> {
    chain_supplied(
        validators,
        period,
        chain_id,
        Upgrades::PrivateLatest,
        Some(900),
        extra,
        &Supply::default(),
    )
}

/// The chain of `network init`: [`chain_with_switch`] (`switch_block` `None` keeps the profile's switch) with
/// the accounts of `extra` (the `--faucet` account, the PQ role-key registry) and the supply of `supply`.
pub fn chain_supplied(
    validators: &[Address],
    period: u64,
    chain_id: u64,
    upgrades: Upgrades,
    switch_block: Option<u64>,
    extra: &Fixture,
    supply: &Supply,
) -> Result<(String, String), String> {
    if let Some(b) = switch_block.filter(|b| !SWITCH_BLOCKS.contains(b)) {
        return Err(format!(
            "switchBlock {b}: 0 or 900 (a V2 switch above 900 needs V1 blocks with an M2 co-signature, which the producer does not build)"
        ));
    }
    build(
        validators,
        period,
        chain_id,
        &[(DEV_ACCOUNT, U256::from(DEV_BALANCE))],
        extra,
        None,
        switch_block,
        upgrades,
        Some(supply),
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
/// start at block 0 (Prague and Osaka: block 1) and every later one is off. The XDPoS object and the XDC `tip*` rows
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

/// The `network init --upgrades` profiles: which upgrades the private network runs, and when.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Upgrades {
    /// The geth-XDC devnet schedule, as pinned (Cancun and EIP-1559 at 25,000, Prague at 50,000).
    Devnet,
    /// Every upgrade XDC mainnet has at a real block, in mainnet order, [`UPGRADE_STEP`] blocks
    /// apart, and none that mainnet does not have. XDPoS reward and V2 config from mainnet.
    Mainnet,
    /// [`Upgrades::Mainnet`], then Prague and Osaka, which mainnet does not run. The default.
    #[default]
    All,
    /// `private-latest`: every fork the client supports ([`PRIVATE_LATEST`]) at a staggered height in
    /// the first two epochs, V1 to block 900 and V2 from 901; with `--pq`, the PQ rows ([`PQ_BLOCK`],
    /// [`PQ_CONSENSUS_BLOCK`]). XDPoS keeps the devnet values of the fork table (`timeoutPeriod` 10, V2 configs
    /// at rounds 0 and 50,000), not mainnet's (`timeoutPeriod` 60), in both `forks.json` and the genesis; the
    /// reward and the V2 tier rewards are mainnet's unless [`Rewards::Devnet`] keeps the devnet's.
    PrivateLatest,
}

impl std::str::FromStr for Upgrades {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        match s {
            "devnet" => Ok(Self::Devnet),
            "mainnet" => Ok(Self::Mainnet),
            "all" => Ok(Self::All),
            "private-latest" => Ok(Self::PrivateLatest),
            _ => Err(format!(
                "--upgrades: devnet, mainnet, all or private-latest, not `{s}`"
            )),
        }
    }
}

/// Blocks between two upgrade steps of [`Upgrades::Mainnet`]: step `k` (1-based) starts at `k * 100`.
pub const UPGRADE_STEP: u64 = 100;

/// The fork rows a devnet genesis sets to 0 (mainnet: blocks 1 to 4); only [`Upgrades::PrivateLatest`] moves
/// them (to mainnet's blocks 1 to 4).
pub const GENESIS_FORKS: [&str; 5] = [
    "homesteadBlock",
    "eip150Block",
    "eip155Block",
    "eip158Block",
    "byzantiumBlock",
];

/// Rewrites the fork rows of the devnet row `n` for `u` (not [`Upgrades::Devnet`]). The steps are the
/// distinct blocks of the mainnet row `m` below geth's 99999999999 placeholder, oldest first, so the
/// upgrades of one mainnet block start together and mainnet's order is kept. Every other row is off.
/// The `effective` rows follow the blocks as `xone_chainspec` derives them for a geth genesis.
fn set_upgrades(n: &mut Value, m: &Value, u: Upgrades) {
    let mut steps: std::collections::BTreeMap<u64, Vec<String>> = Default::default();
    for (k, v) in m["blocks"].as_object().into_iter().flatten() {
        let b = v.as_str().and_then(|v| v.parse::<u64>().ok());
        if let Some(b) = b.filter(|b| *b < 99_999_999_999) {
            if !GENESIS_FORKS.contains(&k.as_str()) {
                steps.entry(b).or_default().push(k.clone());
            }
        }
    }
    let mut steps: Vec<Vec<String>> = steps.into_values().collect();
    if u == Upgrades::All {
        steps.push(vec!["pragueBlock".into()]);
        steps.push(vec!["osakaBlock".into()]);
    }
    let blocks = n["blocks"].as_object_mut().expect("devnet blocks");
    for (k, v) in blocks.iter_mut() {
        if !GENESIS_FORKS.contains(&k.as_str()) {
            *v = Value::Null;
        }
    }
    for (i, keys) in steps.iter().enumerate() {
        for k in keys {
            blocks.insert(
                k.clone(),
                json!((UPGRADE_STEP * (i as u64 + 1)).to_string()),
            );
        }
    }
    set_effective(n);
}

/// The `effective` rows of the devnet row `n` from its `blocks`, as `xone_chainspec` derives them for a geth
/// genesis.
fn set_effective(n: &mut Value) {
    let blocks = n["blocks"].as_object().cloned().unwrap_or_default();
    let num = |k: &str| {
        blocks
            .get(k)
            .and_then(Value::as_str)
            .and_then(|v| v.parse::<u64>().ok())
    };
    let first = |a: Option<u64>, b: Option<u64>| [a, b].into_iter().flatten().min();
    let cancel = num("tipXDCXCancellationFeeBlock");
    let mut e = serde_json::Map::new();
    for k in n["effective"]
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, _)| k)
    {
        let at = match k.as_str() {
            // geth `IsIstanbul` / `IsPetersburg` also fire at TIPXDCXCancellationFee
            "istanbul" => first(num("istanbulBlock"), cancel),
            "petersburg" => first(
                cancel,
                num("petersburgBlock").or(num("constantinopleBlock")),
            ),
            _ => num(&format!("{k}Block")),
        };
        e.insert(k.clone(), at.map_or(Value::Null, |b| json!(b.to_string())));
    }
    n["effective"] = Value::Object(e);
}

/// The fork rows of [`Upgrades::PrivateLatest`], the canonical default of every generated private network
/// (epoch 900, gap 450, V2 switch 900): the WP v0.5 ladder on 900-block epochs through block 10,800.
/// Homestead to Byzantium start at blocks 1 to 4 and `dynamicGasLimitBlock` at 1, as on mainnet, so the gas
/// limit climbs from the genesis 4,700,000 toward 420,000,000. gas50x and tipXDCXMinerDisable start at the V2
/// switch block 900. Mainnet parity (EIP-1559, Cancun) is at 1800, Prague and the Apothem tiered rewards at
/// 2700, Apothem parity (tipProportionalReward) at 3150, Osaka at 3600 and Amsterdam at 4500. Raw Istanbul and
/// Petersburg start with Constantinople at 600 and take effect at 400 through tipXDCXCancellationFee.
pub const PRIVATE_LATEST: [(&str, u64); 35] = [
    ("homesteadBlock", 1),
    ("eip150Block", 2),
    ("eip155Block", 3),
    ("eip158Block", 3),
    ("byzantiumBlock", 4),
    ("tip2019Block", 1),
    ("tipSigningBlock", 100),
    ("tipRandomizeBlock", 200),
    ("tipIncreaseMasternodesBlock", 300),
    ("denylistBlock", 400),
    ("tipNoHalvingMNRewardBlock", 400),
    ("tipTRC21FeeBlock", 400),
    ("tipXDCXBlock", 400),
    ("tipXDCXCancellationFeeBlock", 400),
    ("tipXDCXLendingBlock", 400),
    ("constantinopleBlock", 600),
    ("petersburgBlock", 600),
    ("istanbulBlock", 600),
    ("berlinBlock", 600),
    ("londonBlock", 600),
    ("mergeBlock", 600),
    ("shanghaiBlock", 600),
    ("gas50xBlock", 900),
    ("tipXDCXMinerDisableBlock", 900),
    ("tipXDCXReceiverDisableBlock", 1350),
    ("eip1559Block", 1800),
    ("cancunBlock", 1800),
    ("dynamicGasLimitBlock", 1),
    ("gas2500xBlock", 2700),
    ("tipFixedRewardBlock", 2700),
    ("tipUpgradePenaltyBlock", 2700),
    ("pragueBlock", 2700),
    ("tipProportionalRewardBlock", 3150),
    ("osakaBlock", 3600),
    ("amsterdamBlock", 4500),
];

/// The rows of [`PRIVATE_LATEST`] that are mainnet's genesis `config` rows (blocks 1 to 4). The generated genesis
/// carries every row of [`PRIVATE_LATEST`], so a node reads the same schedule from the genesis file alone.
pub const PRIVATE_LATEST_GENESIS: [&str; 5] = GENESIS_FORKS;

/// The rows of [`PRIVATE_LATEST`] on the V2 switch block, as mainnet activates them at its V2 switch.
pub const PRIVATE_LATEST_AT_SWITCH: [&str; 2] = ["gas50xBlock", "tipXDCXMinerDisableBlock"];

/// The fork rows [`Upgrades::PrivateLatest`] leaves off, each with its reason. Every other row of
/// `ChainSpec::FORK_KEYS` must be in [`PRIVATE_LATEST`].
pub const PRIVATE_LATEST_OFF: [(&str, &str); 4] = [
    (
        "paroleDedupBlock",
        "placeholder row, unscheduled on mainnet and Apothem",
    ),
    (
        "signingTxBoundBlock",
        "placeholder row, unscheduled on mainnet and Apothem",
    ),
    (
        "validatorOrderBlock",
        "placeholder row, unscheduled on mainnet and Apothem",
    ),
    (
        "tipEpochHalvingBlock",
        "placeholder row, unscheduled on mainnet and Apothem",
    ),
];

/// `pqBlock` of the canonical ladder (`private-latest --pq`): the PQ verify precompiles, with Bogota and
/// WP v0.5 Stage 1, at epoch 6.
pub const PQ_BLOCK: u64 = 5400;
/// `pqConsensusBlock` of the canonical ladder (`private-latest --pq`): hybrid QCs and WP v0.5 Stage 2 at
/// epoch 7.
pub const PQ_CONSENSUS_BLOCK: u64 = 6300;
/// WP v0.5 Stage 3 (ECDSA freeze, `PQOwnerVault`) of the canonical ladder: epoch 8.
pub const PQ_V05_STAGE3_BLOCK: u64 = 7200;
/// WP v0.5 Stage 4 (pure PQ consensus) of the canonical ladder: epoch 9, verified to epoch 12 (block 10,800).
pub const PQ_V05_STAGE4_BLOCK: u64 = 8100;
/// The producer's gas ceiling (`miner.gaslimit`) of a generated canonical private network: mainnet's
/// 420,000,000 plateau, reached from the genesis 4,700,000 with `dynamicGasLimitBlock` 1.
pub const CANONICAL_GAS_CEIL: u64 = 420_000_000;
/// Seconds from the genesis timestamp to `bogotaTime` of the canonical ladder: block 5400 at 2 s.
pub const BOGOTA_DELAY_SECS: u64 = 10_800;
/// The V2 round at which the Apothem tiered rewards start: block 2700 less the V2 switch 900.
pub const TIERED_REWARD_ROUND: u64 = 1800;

/// Rewrites the fork rows of the devnet row `n` to [`PRIVATE_LATEST`]; every other row is off. The `effective`
/// rows follow as [`set_upgrades`] derives them.
fn set_private_latest(n: &mut Value) {
    let blocks = n["blocks"].as_object_mut().expect("devnet blocks");
    for (_, v) in blocks.iter_mut() {
        *v = Value::Null;
    }
    for (k, b) in PRIVATE_LATEST {
        blocks.insert(k.into(), json!(b.to_string()));
    }
    set_effective(n);
}

/// The XDPoS V2 config of the newest mainnet round, with this network's block period.
fn mainnet_v2_config(m: &Value, period: u64) -> Value {
    let all = &m["xdpos"]["v2"]["allConfigs"];
    let newest = all
        .as_object()
        .and_then(|a| a.keys().max_by_key(|k| k.parse::<u64>().unwrap_or(0)))
        .map_or(Value::Null, |k| all[k].clone());
    let mut c = newest;
    c["switchRound"] = json!(0);
    c["minePeriod"] = json!(period);
    c
}

/// Writes the XDPoS settings of the fork table row `t` (`xdpos`) into the genesis `config.XDPoS` `g`: period,
/// epoch, gap, reward, reward checkpoint, the foundation wallet and the V2 switch and configs (`config` is the
/// round-0 entry of `allConfigs`).
fn set_genesis_xdpos(g: &mut Value, t: &Value) {
    for k in [
        "period",
        "epoch",
        "gap",
        "reward",
        "rewardCheckpoint",
        "foudationWalletAddr",
    ] {
        g[k] = t[k].clone();
    }
    let v = &t["v2"];
    let num = |v: &Value| {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
    };
    g["v2"]["switchBlock"] = json!(num(&v["switchBlock"]));
    g["v2"]["SwitchEpoch"] = json!(num(&v["switchEpoch"]));
    g["v2"]["config"] = v["allConfigs"]["0"].clone();
    g["v2"]["allConfigs"] = v["allConfigs"].clone();
}

#[allow(clippy::too_many_arguments)]
fn build(
    validators: &[Address],
    period: u64,
    chain_id: u64,
    funded: &[(Address, U256)],
    fixture: &Fixture,
    hardfork: Option<&str>,
    switch_block: Option<u64>,
    upgrades: Upgrades,
    supply: Option<&Supply>,
) -> Result<(String, String), String> {
    if validators.is_empty() {
        return Err("at least one masternode".into());
    }
    let tk = xone_chainspec::tokenomics::Tokenomics::mainnet().map_err(|e| e.to_string())?;
    if let Some(s) = supply {
        check_supply(s, &tk, upgrades, funded, fixture)?;
    }
    let period = period.max(1);
    // the profile is laid out around V1 to block 900 and V2 from 901
    let switch_block = match (upgrades, switch_block) {
        (Upgrades::PrivateLatest, None | Some(900)) => Some(900),
        (Upgrades::PrivateLatest, Some(b)) => {
            return Err(format!(
                "--upgrades private-latest runs V1 to block 900: switch block {b} does not fit it"
            ))
        }
        (_, b) => b,
    };
    let mut t: Value =
        serde_json::from_str(xone_chainspec::FORKS_JSON).map_err(|e| e.to_string())?;
    let mainnet = t["networks"]["mainnet"].clone();
    let mut g: Value =
        serde_json::from_str(Network::Devnet.genesis_json()).map_err(|e| e.to_string())?;
    g["config"]["chainId"] = json!(chain_id);
    if upgrades == Upgrades::PrivateLatest {
        // every row, so the genesis file alone gives the schedule of forks.json; the rows the profile
        // leaves off are absent (a nil row in geth), as an Ethereum-only key would turn the file Ethereum
        let c = g["config"].as_object_mut().ok_or("devnet genesis config")?;
        for k in xone_chainspec::ChainSpec::FORK_KEYS {
            match PRIVATE_LATEST.iter().find(|(r, _)| r == k) {
                Some((_, b)) => c.insert((*k).to_owned(), json!(b)),
                None => c.remove(*k),
            };
        }
    }
    let x = &mut g["config"]["XDPoS"];
    x["period"] = json!(period);
    // the devnet epoch is 900
    if let Some(b) = switch_block {
        x["v2"]["switchBlock"] = json!(b);
        x["v2"]["SwitchEpoch"] = json!(b / 900);
    }
    x["v2"]["config"]["minePeriod"] = json!(period);
    x["v2"]["allConfigs"]["0"]["minePeriod"] = json!(period);
    if upgrades != Upgrades::Devnet && upgrades != Upgrades::PrivateLatest {
        let c = mainnet_v2_config(&mainnet, period);
        x["reward"] = mainnet["xdpos"]["reward"].clone();
        x["v2"]["config"] = c.clone();
        x["v2"]["allConfigs"] = json!({ "0": c });
    }
    let signers: String = validators
        .iter()
        .map(|v| alloy_primitives::hex::encode(v.as_slice()))
        .collect();
    g["extraData"] = json!(format!("0x{}{signers}{}", "00".repeat(32), "00".repeat(65)));
    // 0x88: the candidate array (slot 8) holds `validators`; validatorsState[v] (slot 1 mapping) is
    // (owner = v, cap = mainnet's minimum stake, 10,000,000 XDC). gen.py lines 44-51.
    let cap = if supply.is_some() {
        tk.candidate_cap
    } else {
        U256::from(10_000_000u128 * 10u128.pow(18))
    };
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
        v[slot(owner + U256::from(1))] = json!(slot(cap));
    }
    if supply.is_some() {
        v[slot(U256::from(
            xone_chainspec::tokenomics::MIN_CANDIDATE_CAP_SLOT,
        ))] = json!(slot(tk.candidate_cap));
        v[slot(U256::from(xone_chainspec::tokenomics::MIN_VOTER_CAP_SLOT))] =
            json!(slot(tk.voter_cap));
        mainnet_balances(&mut g["alloc"], validators.len(), &tk)?;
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
    if let Some(s) = supply {
        // the treasury holds what the stakes and the test funds leave of mainnet's supply
        let treasury = s.treasury.unwrap_or(validators[0]);
        let k = alloy_primitives::hex::encode(treasury.as_slice());
        if !g["alloc"][&k].is_null() {
            return Err(format!(
                "--treasury {treasury}: a protocol contract or a funded account of the genesis"
            ));
        }
        let held = alloc_sum(&g["alloc"])?;
        let rest = tk
            .supply
            .checked_sub(held)
            .ok_or("the stakes and test funds exceed mainnet's supply")?;
        g["alloc"][k] = json!({ "balance": format!("{rest:#x}") });
    }
    let mut n = t["networks"]["devnet"].take();
    n["chainId"] = json!(chain_id.to_string());
    n["xdpos"]["period"] = json!(period);
    n["xdpos"]["v2"]["allConfigs"]["0"]["minePeriod"] = json!(period);
    if let Some(b) = switch_block {
        n["xdpos"]["v2"]["switchBlock"] = json!(b.to_string());
        n["xdpos"]["v2"]["switchEpoch"] = json!(b / 900);
    }
    if let Some(h) = hardfork {
        set_hardfork(&mut n, &t, h)?;
    }
    if upgrades == Upgrades::PrivateLatest {
        set_private_latest(&mut n);
    } else if upgrades != Upgrades::Devnet {
        set_upgrades(&mut n, &mainnet, upgrades);
        n["xdpos"]["reward"] = mainnet["xdpos"]["reward"].clone();
        n["xdpos"]["v2"]["allConfigs"] = json!({ "0": mainnet_v2_config(&mainnet, period) });
    }
    if upgrades == Upgrades::PrivateLatest {
        // one source for XDPoS: the fork table's devnet section (timeoutPeriod 10, V2 configs at rounds 0 and
        // 50000; not mainnet's 60; the rewards are set to mainnet's below in both files), which a node started
        // with `--chainspec` reads
        // (`datadir.rs` `load_custom`), written into the genesis `config.XDPoS`, which a node started from
        // the genesis alone reads (`ChainSpec::from_genesis_json`)
        set_genesis_xdpos(&mut g["config"]["XDPoS"], &n["xdpos"]);
    }
    let mut note = None;
    if let Some(s) = supply {
        if let Some(f) = s.foundation {
            let f = json!(format!("0x{}", alloy_primitives::hex::encode(f.as_slice())));
            g["config"]["XDPoS"]["foudationWalletAddr"] = f.clone();
            n["xdpos"]["foudationWalletAddr"] = f;
        }
        match s.rewards {
            Rewards::Mainnet if upgrades == Upgrades::PrivateLatest => {
                canonical_rewards(&mut g["config"]["XDPoS"], &tk)?;
                canonical_rewards(&mut n["xdpos"], &tk)?;
            }
            Rewards::Mainnet => {
                mainnet_rewards(&mut g["config"]["XDPoS"], &tk);
                mainnet_rewards(&mut n["xdpos"], &tk);
            }
            Rewards::Devnet => note = Some(REWARDS_DEVNET_NOTE),
        }
    }
    if upgrades == Upgrades::PrivateLatest {
        // XDC mainnet's block 1 already carries 420,000,000: the canonical genesis starts there too
        g["gasLimit"] = json!(format!("{:#x}", CANONICAL_GAS_CEIL));
        canonical_pq_rows(&mut g, period)?;
    }
    let genesis_json = serde_json::to_string_pretty(&g).map_err(|e| e.to_string())?;
    let genesis = Genesis::from_json(&genesis_json).map_err(|e| e.to_string())?;
    let table = |n: &Value| {
        let mut f = json!({ "pin": t["pin"], "networks": { "dev": n } });
        if let Some(why) = note {
            f["tokenomics"] = json!(why);
        }
        f.to_string()
    };
    let spec = xone_chainspec::load_custom(&table(&n)).map_err(|e| e.to_string())?;
    let hash: B256 = genesis.hash(&spec).map_err(|e| e.to_string())?;
    n["genesis"] =
        json!({ "hash": hash.to_string(), "stateRoot": genesis.state_root().to_string() });
    Ok((genesis_json, table(&n)))
}

/// Refuses a [`Supply`] that breaks the mainnet tokenomics: a zero, mainnet or missing address, test funds
/// above [`TEST_ACCOUNT_CAP`] per account or [`TEST_TOTAL_CAP`] together, or `--rewards devnet` on a profile
/// without the devnet rewards. `funded` and the balances of `fixture` are the test funds.
fn check_supply(
    s: &Supply,
    tk: &xone_chainspec::tokenomics::Tokenomics,
    upgrades: Upgrades,
    funded: &[(Address, U256)],
    fixture: &Fixture,
) -> Result<(), String> {
    if let Some(t) = s.treasury {
        if t.is_zero() || t == tk.holder || t == tk.foundation {
            return Err(format!(
                "--treasury {t}: the zero address or XDC mainnet's supply holder or foundation wallet; give an address of this chain's operator"
            ));
        }
    }
    if s.foundation.is_some_and(|f| f.is_zero()) {
        return Err("--foundation: the zero address".into());
    }
    if s.rewards == Rewards::Devnet
        && !matches!(upgrades, Upgrades::Devnet | Upgrades::PrivateLatest)
    {
        return Err("--rewards devnet needs --upgrades devnet or private-latest".into());
    }
    let mut total = U256::ZERO;
    let fixture_funds = fixture.accounts.iter().map(|(a, e)| {
        let b = e["balance"].as_str().map_or(Ok(U256::ZERO), parse_wei);
        (a, b)
    });
    let funds = funded.iter().map(|(a, b)| (a, Ok(*b))).chain(fixture_funds);
    for (a, b) in funds {
        let b = b?;
        if b > U256::from(TEST_ACCOUNT_CAP) {
            return Err(format!(
                "{a}: {b} wei is above the cap of {TEST_ACCOUNT_CAP} wei (1,000,000 XDC) per test account"
            ));
        }
        total += b;
    }
    if total > U256::from(TEST_TOTAL_CAP) {
        return Err(format!(
            "the test accounts hold {total} wei together, above the cap of {TEST_TOTAL_CAP} wei (10,000,000 XDC)"
        ));
    }
    Ok(())
}

/// [`check_supply`] for [`chain_supplied`], before anything is written: the funded dev account and `extra`
/// are the test funds.
pub fn check_network_supply(s: &Supply, upgrades: Upgrades, extra: &Fixture) -> Result<(), String> {
    let tk = xone_chainspec::tokenomics::Tokenomics::mainnet().map_err(|e| e.to_string())?;
    check_supply(
        s,
        &tk,
        upgrades,
        &[(DEV_ACCOUNT, U256::from(DEV_BALANCE))],
        extra,
    )
}

/// The balances of the devnet genesis `alloc` as on mainnet: 0x88 holds the minimum stake of each of the
/// `candidates`, every other protocol contract nothing, and the devnet's funded accounts are dropped.
fn mainnet_balances(
    alloc: &mut Value,
    candidates: usize,
    tk: &xone_chainspec::tokenomics::Tokenomics,
) -> Result<(), String> {
    let a = alloc.as_object_mut().ok_or("devnet genesis alloc")?;
    // an account without code that holds a balance is a devnet test account
    a.retain(|_, e| {
        e.get("code").is_some()
            || e["balance"]
                .as_str()
                .is_none_or(|b| parse_wei(b).is_ok_and(|b| b.is_zero()))
    });
    for e in a.values_mut().filter(|e| e.get("code").is_some()) {
        e["balance"] = json!("0x0");
    }
    let stake = tk.candidate_cap * U256::from(candidates);
    a.entry(alloy_primitives::hex::encode(
        xone_chainspec::tokenomics::VALIDATOR_CONTRACT.as_slice(),
    ))
    .or_insert_with(|| json!({}))["balance"] = json!(format!("{stake:#x}"));
    Ok(())
}

/// The sum of the balances of a genesis `alloc`.
fn alloc_sum(alloc: &Value) -> Result<U256, String> {
    alloc
        .as_object()
        .into_iter()
        .flatten()
        .map(|(k, e)| {
            e["balance"]
                .as_str()
                .map_or(Ok(U256::ZERO), parse_wei)
                .map_err(|e| format!("alloc {k}: {e}"))
        })
        .sum()
}

/// Mainnet's epoch reward, reward checkpoint and V2 tier rewards in an XDPoS section `x` (the genesis
/// `config.XDPoS` or the fork table's `xdpos`): every V2 config, and the genesis's current `v2.config`.
fn mainnet_rewards(x: &mut Value, tk: &xone_chainspec::tokenomics::Tokenomics) {
    x["reward"] = json!(tk.reward);
    x["rewardCheckpoint"] = json!(tk.reward_checkpoint);
    let tiers = |c: &mut Value| {
        if c.is_object() {
            c["masternodeReward"] = json!(tk.masternode_reward);
            c["protectorReward"] = json!(tk.protector_reward);
            c["observerReward"] = json!(tk.observer_reward);
        }
    };
    if let Some(all) = x["v2"]["allConfigs"].as_object_mut() {
        all.values_mut().for_each(tiers);
    }
    if x["v2"].get("config").is_some() {
        tiers(&mut x["v2"]["config"]);
    }
}

/// The canonical reward model of a generated private network: mainnet's flat `reward` (5,000 XDC per
/// 900-block checkpoint) until block 2,700 (`tipFixedRewardBlock`), then the Apothem tiered V2 rewards
/// (63.4196 / 50.7357 / 25.3678, `minimumMinerBlockPerEpoch` 5, `limitPenaltyEpoch` 5, `minimumSigningTx` 30)
/// in a V2 config that starts at round [`TIERED_REWARD_ROUND`] (block 2700). The round-0 config keeps tier
/// rewards 0. `x` is the genesis `config.XDPoS` or the fork table's `xdpos`.
fn canonical_rewards(
    x: &mut Value,
    tk: &xone_chainspec::tokenomics::Tokenomics,
) -> Result<(), String> {
    let tiers = apothem_tiers()?;
    x["reward"] = json!(tk.reward);
    x["rewardCheckpoint"] = json!(tk.reward_checkpoint);
    let zero = |c: &mut Value| {
        if c.is_object() {
            for k in ["masternodeReward", "protectorReward", "observerReward"] {
                c[k] = json!(0);
            }
        }
    };
    if let Some(all) = x["v2"]["allConfigs"].as_object_mut() {
        all.retain(|round, _| round == "0");
        all.values_mut().for_each(zero);
        let mut tiered = all.get("0").cloned().ok_or("no round-0 V2 config")?;
        for (k, v) in tiers {
            tiered[k] = v;
        }
        tiered["switchRound"] = json!(TIERED_REWARD_ROUND);
        all.insert(TIERED_REWARD_ROUND.to_string(), tiered);
    }
    if x["v2"].get("config").is_some() {
        x["v2"]["config"] = x["v2"]["allConfigs"]["0"].clone();
    }
    Ok(())
}

/// The WP v0.5 rows of the canonical ladder in the genesis `config` (read from the genesis file, also with
/// `--chainspec`): Bogota at `max(genesis.timestamp, now) + period * 5400` (10,800 s at 2 s blocks, so it
/// activates after Amsterdam at block 4500 rather than prematurely at block 1) with the `burn` frame fee
/// rule, the PQ rows at 5400 (Stage 1), `pqConsensusBlock` and Stage 2 at 6300, Stage 3 at 7200, Stage 4
/// at 8100, the `0x009b` `PQRegistry` v2 runtime from block 5400 and the `exclude` equivocation policy
/// from 6300. `pqBackupSwitchBlock` stays unscheduled. Only a `pq-devnet` build reads these rows.
#[cfg(feature = "pq-devnet")]
fn canonical_pq_rows(g: &mut Value, period: u64) -> Result<(), String> {
    let ts = g["timestamp"]
        .as_str()
        .and_then(|t| u64::from_str_radix(t.trim_start_matches("0x"), 16).ok())
        .ok_or("genesis timestamp")?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let base_ts = ts.max(now);
    let bogota_delay = period.saturating_mul(PQ_BLOCK);
    let c = g["config"].as_object_mut().ok_or("genesis config")?;
    c.insert(
        "bogotaTime".into(),
        json!(base_ts.saturating_add(bogota_delay)),
    );
    c.insert("xdcFrameFeeRule".into(), json!("burn"));
    for k in [
        xone_chainspec::PQ_BLOCK_KEY,
        xone_chainspec::PQ_VERIFY_BLOCK_KEY,
        xone_chainspec::PQ_VERIFY_EXTENDED_BLOCK_KEY,
        xone_chainspec::PQ_FIXED_VERIFY_BLOCK_KEY,
        xone_chainspec::PQ_REGISTRY_UPGRADE_BLOCK_KEY,
        xone_chainspec::PQ_REGISTRY_V2_UPGRADE_BLOCK_KEY,
        xone_chainspec::PQ_V05_STAGE1_BLOCK_KEY,
    ] {
        c.insert(k.into(), json!(PQ_BLOCK));
    }
    c.insert(
        xone_chainspec::PQ_CONSENSUS_BLOCK_KEY.into(),
        json!(PQ_CONSENSUS_BLOCK),
    );
    c.insert(
        xone_chainspec::PQ_V05_STAGE2_BLOCK_KEY.into(),
        json!(PQ_CONSENSUS_BLOCK),
    );
    c.insert(
        xone_chainspec::PQ_V05_STAGE3_BLOCK_KEY.into(),
        json!(PQ_V05_STAGE3_BLOCK),
    );
    c.insert(
        xone_chainspec::PQ_V05_STAGE4_BLOCK_KEY.into(),
        json!(PQ_V05_STAGE4_BLOCK),
    );
    c.insert(
        xone_chainspec::PQ_V05_EQUIVOCATION_POLICY_KEY.into(),
        json!({ "activationBlock": PQ_CONSENSUS_BLOCK, "penalty": "exclude" }),
    );
    // the v0.5 `PQRegistry` at 0x...009b, unless `--pq-v05` installs it with the masternode keys
    let reg = "000000000000000000000000000000000000009b";
    if g["alloc"][reg].is_null() {
        let alloc = xone_consensus::v2::pq_v05_wiring::registry_genesis_alloc(
            &xone_consensus::v2::pq_registry_a1::RegistryConfig {
                epoch_len: 900,
                gap_len: 450,
                freeze_block: PQ_V05_STAGE3_BLOCK,
                deadline1_block: PQ_CONSENSUS_BLOCK,
            },
        )
        .map_err(|e| format!("v0.5 PQRegistry genesis: {e:?}"))?;
        let mut storage = serde_json::Map::new();
        for (slot, v) in alloc.storage {
            storage.insert(
                format!("{slot}"),
                json!(format!(
                    "0x{}",
                    alloy_primitives::hex::encode(v.to_be_bytes::<32>())
                )),
            );
        }
        g["alloc"][reg] = json!({
            "balance": "0x0",
            "nonce": "0x1",
            "code": format!("0x{}", alloy_primitives::hex::encode(&alloc.code)),
            "storage": Value::Object(storage),
        });
    }
    Ok(())
}

#[cfg(not(feature = "pq-devnet"))]
fn canonical_pq_rows(_: &mut Value, _: u64) -> Result<(), String> {
    Ok(())
}

/// The tier fields of the newest Apothem V2 config.
fn apothem_tiers() -> Result<Vec<(String, Value)>, String> {
    let t: Value = serde_json::from_str(xone_chainspec::FORKS_JSON).map_err(|e| e.to_string())?;
    let all = t["networks"]["apothem"]["xdpos"]["v2"]["allConfigs"]
        .as_object()
        .ok_or("apothem allConfigs")?;
    let newest = all
        .keys()
        .max_by_key(|k| k.parse::<u64>().unwrap_or(0))
        .ok_or("apothem V2 config")?;
    let c = &all[newest];
    Ok([
        "maxProtectorNodes",
        "maxObserverNodes",
        "masternodeReward",
        "protectorReward",
        "observerReward",
        "minimumMinerBlockPerEpoch",
        "limitPenaltyEpoch",
        "minimumSigningTx",
    ]
    .iter()
    .map(|k| ((*k).to_owned(), c[*k].clone()))
    .collect())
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
    /// The datadir `prepare` created itself (no `--datadir`): the caller removes it when
    /// the node stops. `None` for an operator's datadir, which is never removed.
    pub owned: Option<std::path::PathBuf>,
    /// The fixture part of the connection file: chain, validator and funded accounts.
    pub connection: Value,
}

/// A fresh, unused temporary datadir: process id plus a clock and counter suffix, so a reused
/// process id never meets an old session's directory.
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
    // a datadir with chain data resumes only a seeded dev chain that already has its genesis files:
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
        // an incompatible fixture is refused before anything is written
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
         treasury: the validator holds XDC mainnet's supply less its stake and the test funds\n\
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

/// Writes the connection file at `path`: the fixture from [`Started::connection`] plus the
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
    // a file already at the temp name keeps its own mode and owner, and a link there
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

    /// What is wrong with the `private-latest` rows of `spec`: a supported row that is unset (outside
    /// [`PRIVATE_LATEST_OFF`]) or set while listed off, the Ethereum fork order, XDC mainnet's activation order
    /// (Apothem's for a row mainnet has not scheduled), and Prague, Osaka or
    /// Amsterdam at block 0.
    fn private_latest_problems(spec: &xone_chainspec::ChainSpec) -> Vec<String> {
        use xone_chainspec::{ChainSpec, ForkBlock, Network};
        let rows = |s: &ChainSpec| -> std::collections::BTreeMap<&'static str, ForkBlock> {
            ChainSpec::FORK_KEYS
                .iter()
                .copied()
                .zip(s.fork_rows().into_iter().map(|(_, f)| f))
                .collect()
        };
        let at = |f: ForkBlock| match f {
            ForkBlock::At(n) => Some(n),
            _ => None,
        };
        let (mine, main, apothem) = (
            rows(spec),
            rows(&Network::Mainnet.spec()),
            rows(&Network::Apothem.spec()),
        );
        let off: Vec<&str> = PRIVATE_LATEST_OFF.iter().map(|(k, _)| *k).collect();
        let mut out = vec![];
        for (k, f) in &mine {
            match (off.contains(k), at(*f)) {
                (false, None) => out.push(format!("{k} is unset")),
                (true, Some(n)) => out.push(format!("{k} is listed off but set at {n}")),
                // the canonical ladder puts later forks on epoch and gap blocks on purpose
                (false, Some(900)) if PRIVATE_LATEST_AT_SWITCH.contains(k) => {}
                _ => {}
            }
        }
        const ETHEREUM: [&str; 15] = [
            "homesteadBlock",
            "eip150Block",
            "eip155Block",
            "eip158Block",
            "byzantiumBlock",
            "constantinopleBlock",
            "petersburgBlock",
            "istanbulBlock",
            "berlinBlock",
            "londonBlock",
            "shanghaiBlock",
            "cancunBlock",
            "pragueBlock",
            "osakaBlock",
            "amsterdamBlock",
        ];
        for w in ETHEREUM.windows(2) {
            if let (Some(a), Some(b)) = (at(mine[w[0]]), at(mine[w[1]])) {
                if a > b {
                    out.push(format!("{} ({a}) after {} ({b})", w[0], w[1]));
                }
            }
        }
        // a pair a network activates in one order keeps it; mainnet decides, Apothem where mainnet has none
        let real = |f: ForkBlock| at(f).filter(|n| *n < xone_chainspec::UNSCHEDULED_BLOCK);
        // the genesis forks are at blocks 1 to 4 (as on mainnet), ahead of every other row
        // dynamicGasLimitBlock is at 1 by design (the gas limit climbs from genesis toward 420,000,000)
        let ordered = || {
            mine.iter()
                .filter(|(k, _)| !GENESIS_FORKS.contains(*k) && **k != "dynamicGasLimitBlock")
        };
        for (a, fa) in ordered() {
            for (b, fb) in ordered() {
                let (Some(x), Some(y)) = (at(*fa), at(*fb)) else {
                    continue;
                };
                let reference = match (real(main[a]), real(main[b])) {
                    (Some(p), Some(q)) => Some((p, q)),
                    _ => real(apothem[a]).zip(real(apothem[b])),
                };
                if reference.is_some_and(|(p, q)| p < q) && x > y {
                    out.push(format!(
                        "{a} ({x}) after {b} ({y}), against the reference order"
                    ));
                }
            }
        }
        for k in ["pragueBlock", "osakaBlock", "amsterdamBlock"] {
            if at(mine[k]).is_none_or(|n| n == 0) {
                out.push(format!("{k} must start at block 1 or later"));
            }
        }
        out
    }

    /// The CI schedule check of `network init --upgrades private-latest`: no problem on the profile, and
    /// each kind of break is found.
    #[test]
    fn the_private_latest_profile_sets_every_fork_in_order_off_switch_and_gap_blocks() {
        let v = [Address::repeat_byte(1), Address::repeat_byte(2)];
        let (_, t) = chain_with(&v, 2, 777, Upgrades::PrivateLatest).unwrap();
        let spec = xone_chainspec::load_custom(&t).unwrap();
        assert_eq!(spec.xdpos.v2.as_ref().map(|v| v.switch_block), Some(900));
        assert_eq!((spec.xdpos.epoch, spec.xdpos.gap), (900, 450));
        assert_eq!(private_latest_problems(&spec), Vec::<String>::new());
        // the PQ rows: precompiles off the switch blocks, hybrid from an epoch switch, as the chain spec requires
        assert!(PQ_BLOCK.is_multiple_of(900) && PQ_BLOCK <= PQ_CONSENSUS_BLOCK);
        assert!(PQ_CONSENSUS_BLOCK.is_multiple_of(900) && PQ_CONSENSUS_BLOCK > 900);
        // each kind of break is caught
        let mut unset = spec.clone();
        unset.cancun = xone_chainspec::ForkBlock::Never;
        assert!(private_latest_problems(&unset)
            .iter()
            .any(|p| p.contains("cancunBlock is unset")));
        let mut order = spec.clone();
        order.osaka = xone_chainspec::ForkBlock::At(1450);
        assert!(!private_latest_problems(&order).is_empty());
        let mut gap = spec.clone();
        gap.osaka = xone_chainspec::ForkBlock::Never;
        assert!(private_latest_problems(&gap)
            .iter()
            .any(|p| p.contains("osakaBlock is unset")));
        let mut zero = spec.clone();
        zero.prague = xone_chainspec::ForkBlock::At(0);
        assert!(!private_latest_problems(&zero).is_empty());
        // V1 to block 900 only
        assert!(chain_with_switch(&v, 2, 777, Upgrades::PrivateLatest, 0).is_err());
        assert!(chain_with_switch(&v, 2, 777, Upgrades::PrivateLatest, 900).is_ok());
    }

    /// The whole `private-latest` schedule, row by row, with the effective Istanbul and Petersburg, the
    /// genesis `config` rows and the PQ rows.
    #[test]
    fn the_private_latest_schedule_is_exactly_the_agreed_one() {
        use xone_chainspec::{ChainSpec, ForkBlock};
        let v = [Address::repeat_byte(1), Address::repeat_byte(2)];
        let (g, t) = chain_with(&v, 2, 777, Upgrades::PrivateLatest).unwrap();
        let spec = xone_chainspec::load_custom(&t).unwrap();
        let want: std::collections::BTreeMap<&str, u64> = [
            ("homesteadBlock", 1),
            ("eip150Block", 2),
            ("eip155Block", 3),
            ("eip158Block", 3),
            ("byzantiumBlock", 4),
            ("tip2019Block", 1),
            ("tipSigningBlock", 100),
            ("tipRandomizeBlock", 200),
            ("tipIncreaseMasternodesBlock", 300),
            ("denylistBlock", 400),
            ("tipNoHalvingMNRewardBlock", 400),
            ("tipXDCXBlock", 400),
            ("tipXDCXLendingBlock", 400),
            ("tipXDCXCancellationFeeBlock", 400),
            ("tipTRC21FeeBlock", 400),
            ("constantinopleBlock", 600),
            ("petersburgBlock", 600),
            ("istanbulBlock", 600),
            ("berlinBlock", 600),
            ("londonBlock", 600),
            ("mergeBlock", 600),
            ("shanghaiBlock", 600),
            ("gas50xBlock", 900),
            ("tipXDCXMinerDisableBlock", 900),
            ("tipXDCXReceiverDisableBlock", 1350),
            ("eip1559Block", 1800),
            ("cancunBlock", 1800),
            ("dynamicGasLimitBlock", 1),
            ("gas2500xBlock", 2700),
            ("tipFixedRewardBlock", 2700),
            ("tipUpgradePenaltyBlock", 2700),
            ("pragueBlock", 2700),
            ("osakaBlock", 3600),
            ("amsterdamBlock", 4500),
            ("tipProportionalRewardBlock", 3150),
        ]
        .into();
        let got: std::collections::BTreeMap<&str, u64> = ChainSpec::FORK_KEYS
            .iter()
            .copied()
            .zip(spec.fork_rows().into_iter().map(|(_, f)| f))
            .filter_map(|(k, f)| match f {
                ForkBlock::At(n) => Some((k, n)),
                _ => None,
            })
            .collect();
        assert_eq!(got, want);
        // Istanbul and Petersburg take effect with tipXDCXCancellationFee, as on mainnet
        let tbl: Value = serde_json::from_str(&t).unwrap();
        let eff = &tbl["networks"]["dev"]["effective"];
        assert_eq!(eff["istanbul"], json!("400"));
        assert_eq!(eff["petersburg"], json!("400"));
        assert!(spec.is_istanbul(400) && !spec.is_istanbul(399));
        assert!(spec.is_petersburg(400) && !spec.is_petersburg(399));
        // V1 to 900, V2 from 901; epoch 900, gap 450
        assert_eq!(spec.xdpos.v2.as_ref().map(|v| v.switch_block), Some(900));
        assert_eq!((spec.xdpos.epoch, spec.xdpos.gap), (900, 450));
        // the genesis `config` carries the mainnet ladder rows of the table
        let g: Value = serde_json::from_str(&g).unwrap();
        for (k, b) in [
            ("homesteadBlock", 1),
            ("eip150Block", 2),
            ("eip155Block", 3),
            ("eip158Block", 3),
            ("byzantiumBlock", 4),
        ] {
            assert_eq!(g["config"][k], json!(b), "{k}");
        }
        // the PQ rows of `--pq`
        assert_eq!((PQ_BLOCK, PQ_CONSENSUS_BLOCK), (5400, 6300));
    }

    /// The generator's V2 switch is 0 or 900; 900 gives a V1 first epoch (`SwitchEpoch` 1) in both
    /// files, and any later or unaligned block is refused.
    #[test]
    fn the_generator_switch_block_is_0_or_900() {
        let v = [Address::repeat_byte(1), Address::repeat_byte(2)];
        for b in [0u64, 900] {
            let (g, t) = chain_with_switch(&v, 2, 777, Upgrades::Devnet, b).unwrap();
            let spec = xone_chainspec::load_custom(&t).unwrap();
            assert_eq!(spec.xdpos.v2.as_ref().map(|v| v.switch_block), Some(b));
            let g: Value = serde_json::from_str(&g).unwrap();
            assert_eq!(g["config"]["XDPoS"]["v2"]["switchBlock"], json!(b));
            assert_eq!(g["config"]["XDPoS"]["v2"]["SwitchEpoch"], json!(b / 900));
        }
        for b in [450u64, 901, 1800, 2700] {
            assert!(
                chain_with_switch(&v, 2, 777, Upgrades::Devnet, b).is_err(),
                "{b}"
            );
        }
    }

    /// an existing file or link at the temp name is replaced by a new 0600 file; the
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

    /// the file names the real endpoint, carries keys only for the public mnemonic, is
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

    /// the rules of the dev chain follow `--dev.hardfork` from block 0 (default: mainnet).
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

    /// the test mnemonic gives the Hardhat accounts; the same mnemonic and count give the same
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

    /// a fixture is canonical (same accounts, same genesis), lands in the alloc, and bad,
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

    /// The canonical default private network: mainnet consensus numbers and tokenomics, the reward
    /// model (flat 5,000 XDC until block 2700, then the Apothem tiers), dynamicGasLimitBlock 1, and in a
    /// `pq-devnet` build the WP v0.5 rows of the 12-epoch ladder through block 10,800.
    #[test]
    fn the_canonical_default_private_network_matches_issue_6423() {
        let v = [Address::repeat_byte(1), Address::repeat_byte(2)];
        let supply = Supply {
            treasury: Some(Address::repeat_byte(0x77)),
            ..Supply::default()
        };
        let (g, t) = chain_supplied(
            &v,
            2,
            5151,
            Upgrades::PrivateLatest,
            None,
            &Fixture::default(),
            &supply,
        )
        .unwrap();
        let spec = xone_chainspec::load_custom(&t).unwrap();
        let x = &spec.xdpos;
        assert_eq!(
            (x.epoch, x.gap, x.period, x.reward_checkpoint),
            (900, 450, 2, 900)
        );
        assert_eq!(x.reward, 5000);
        assert_eq!(x.v2.as_ref().map(|v| v.switch_block), Some(900));
        assert_eq!(spec.dynamic_gas_limit, xone_chainspec::ForkBlock::At(1));
        assert_eq!(spec.tip_fixed_reward, xone_chainspec::ForkBlock::At(2700));
        assert_eq!(
            spec.tip_proportional_reward,
            xone_chainspec::ForkBlock::At(3150)
        );
        let v2 = x.v2.as_ref().unwrap();
        let r0 = v2.config_at_round(1799).unwrap();
        assert_eq!(r0.masternode_reward, 0.0);
        let t2700 = v2.config_at_round(TIERED_REWARD_ROUND).unwrap();
        assert_eq!(
            (
                t2700.masternode_reward,
                t2700.protector_reward,
                t2700.observer_reward,
                t2700.minimum_miner_block_per_epoch,
                t2700.limit_penalty_epoch,
                t2700.minimum_signing_tx
            ),
            (63.4196, 50.7357, 25.3678, 5, 5, 30)
        );
        assert_eq!(xone_chainspec::reward_schedule_gaps(&spec), vec![]);
        // tokenomics: 37.5B XDC, 10,000,000 / 25,000 XDC stake minimums
        let g: Value = serde_json::from_str(&g).unwrap();
        let supply: U256 = g["alloc"]
            .as_object()
            .unwrap()
            .values()
            .map(|a| parse_wei(a["balance"].as_str().unwrap()).unwrap())
            .sum();
        let unit = U256::from(10u64).pow(U256::from(18u64));
        assert_eq!(supply, U256::from(37_500_000_000u64) * unit);
        let tk = xone_chainspec::tokenomics::Tokenomics::mainnet().unwrap();
        assert_eq!(tk.candidate_cap, U256::from(10_000_000u64) * unit);
        assert_eq!(tk.voter_cap, U256::from(25_000u64) * unit);
        assert_eq!(g["gasLimit"], json!(format!("{:#x}", CANONICAL_GAS_CEIL)));
        if cfg!(feature = "pq-devnet") {
            let c = &g["config"];
            for (k, b) in [
                ("pqBlock", 5400),
                ("pqVerifyBlock", 5400),
                ("pqVerifyExtendedBlock", 5400),
                ("pqFixedVerifyBlock", 5400),
                ("pqRegistryV2UpgradeBlock", 5400),
                ("pqV05Stage1Block", 5400),
                ("pqConsensusBlock", 6300),
                ("pqV05Stage2Block", 6300),
                ("pqV05Stage3Block", 7200),
                ("pqV05Stage4Block", 8100),
            ] {
                assert_eq!(c[k], json!(b), "{k}");
            }
            let ts = u64::from_str_radix(
                g["timestamp"].as_str().unwrap().trim_start_matches("0x"),
                16,
            )
            .unwrap();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let bt = c["bogotaTime"].as_u64().unwrap();
            assert!(bt >= ts + BOGOTA_DELAY_SECS, "bogotaTime {bt} < ts + 10800");
            assert!(
                bt >= now.saturating_sub(60) + BOGOTA_DELAY_SECS
                    && bt <= now + 60 + BOGOTA_DELAY_SECS,
                "bogotaTime {bt} should track now ({now}) + {BOGOTA_DELAY_SECS}s so Bogota activates at block 5400"
            );
            assert_eq!(c["xdcFrameFeeRule"], json!("burn"));
            assert_eq!(c["pqV05EquivocationPolicy"]["penalty"], json!("exclude"));
            assert!(c["pqBackupSwitchBlock"].is_null());
            assert!(!g["alloc"]["000000000000000000000000000000000000009b"].is_null());
            for b in [5400u64, 6300, 7200, 8100, 10_800] {
                assert!(b.is_multiple_of(900), "{b}");
            }
        }
    }
}
