//! Export a selected historical state as a reusable XDC genesis document (#1203).

use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use serde_json::{json, Value};
use xone_chainspec::{ChainSpec, Genesis, Network};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;
use xone_sync::store::Store;

/// Default cap on accounts written into one genesis document.
pub const DEFAULT_MAX_ACCOUNTS: u64 = 1_000_000;

/// One alloc row, including a true (possibly wide) balance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllocAccount {
    pub nonce: u64,
    pub balance: WideBalance,
    pub code: Bytes,
    pub storage: BTreeMap<B256, B256>,
}

/// Required operator choices for a new private chain.
#[derive(Clone, Debug)]
pub struct Request {
    pub chain_id: u64,
    pub validators: Vec<Address>,
    pub period: u64,
    pub max_accounts: u64,
}

/// Written genesis and fork table, plus the checked roots.
#[derive(Clone, Debug)]
pub struct Document {
    pub genesis_json: String,
    pub forks_json: String,
    pub accounts: usize,
    pub source_root: B256,
    pub genesis_root: B256,
    pub genesis_hash: B256,
}

/// Refuse a missing chain id, a reused source id, no validators, or a zero period.
pub fn check_request(req: &Request, source_chain_id: u64) -> Result<(), String> {
    if req.chain_id == 0 {
        return Err("--chain-id: must be a positive chain id".into());
    }
    if req.chain_id == source_chain_id {
        return Err("--chain-id: must differ from the source chain id".into());
    }
    if req.validators.is_empty() {
        return Err("--validators: at least one masternode address".into());
    }
    if req.validators.contains(&Address::ZERO) {
        return Err("--validators: the zero address is not a masternode".into());
    }
    if req.period == 0 {
        return Err("--period: must be at least 1".into());
    }
    if req.max_accounts == 0 {
        return Err("--max-accounts: must be at least 1".into());
    }
    Ok(())
}

/// Secure-MPT root over `alloc`, including wide balances.
pub fn root_of(alloc: &BTreeMap<Address, AllocAccount>) -> B256 {
    let mut g = empty_header_genesis();
    g.alloc = alloc
        .iter()
        .map(|(a, acc)| {
            (
                *a,
                xone_chainspec::GenesisAccount {
                    nonce: acc.nonce,
                    balance: acc.balance.clone(),
                    code: acc.code.clone(),
                    storage: acc.storage.clone(),
                },
            )
        })
        .collect();
    g.state_root()
}

/// Walk the state at `hash` into genesis alloc rows. Address and slot
/// preimages are required so the document uses plain keys. `code_of` supplies
/// bytecode for a non-empty code hash.
pub fn collect(
    store: &impl Store,
    hash: B256,
    mut code_of: impl FnMut(B256) -> Option<Bytes>,
    max_accounts: u64,
) -> Result<BTreeMap<Address, AllocAccount>, String> {
    let mut hashed: BTreeMap<B256, (AllocAccount, B256)> = BTreeMap::new();
    store
        .walk_hashed_accounts(hash, &mut |h, acc: Account| {
            hashed.insert(
                h,
                (
                    AllocAccount {
                        nonce: acc.nonce,
                        balance: acc.balance,
                        code: Bytes::new(),
                        storage: BTreeMap::new(),
                    },
                    acc.code_hash,
                ),
            );
        })
        .map_err(|e| format!("state at {hash}: {e}"))?;
    if hashed.len() as u64 > max_accounts {
        return Err(format!(
            "state has {} accounts; raise --max-accounts or pick a smaller state",
            hashed.len()
        ));
    }
    store
        .walk_hashed_slots(hash, &mut |ah, sh, v| {
            if let Some((acc, _)) = hashed.get_mut(&ah) {
                acc.storage.insert(sh, B256::from(v.to_be_bytes()));
            }
        })
        .map_err(|e| format!("storage at {hash}: {e}"))?;

    let mut alloc = BTreeMap::new();
    for (h, (mut acc, code_hash)) in hashed {
        let raw = store
            .preimage(h)
            .ok_or_else(|| format!("missing address preimage for account {h}"))?;
        if raw.len() != 20 {
            return Err(format!(
                "address preimage for {h} is {} bytes, not 20",
                raw.len()
            ));
        }
        let addr = Address::from_slice(&raw);
        if !acc.storage.is_empty() {
            let mut plain = BTreeMap::new();
            for (sh, val) in acc.storage {
                let raw = store
                    .preimage(sh)
                    .ok_or_else(|| format!("missing slot preimage for {sh} on account {addr}"))?;
                if raw.len() != 32 {
                    return Err(format!(
                        "slot preimage for {sh} is {} bytes, not 32",
                        raw.len()
                    ));
                }
                let mut key = [0u8; 32];
                key.copy_from_slice(&raw);
                plain.insert(B256::from(key), val);
            }
            acc.storage = plain;
        }
        if code_hash != KECCAK256_EMPTY {
            acc.code = code_of(code_hash)
                .ok_or_else(|| format!("missing bytecode {code_hash} for {addr}"))?;
            if keccak256(&acc.code) != code_hash {
                return Err(format!("bytecode for {addr} does not hash to {code_hash}"));
            }
        }
        alloc.insert(addr, acc);
    }
    Ok(alloc)
}

/// Confirm `alloc` recomputes to `expected` (the source block state root), then
/// attach a new chain id, fork schedule, and validator set, and serialize.
pub fn document(
    mut alloc: BTreeMap<Address, AllocAccount>,
    template: &Genesis,
    at: &Header,
    source_spec: &ChainSpec,
    req: &Request,
) -> Result<Document, String> {
    check_request(req, source_spec.chain_id)?;
    if alloc.len() as u64 > req.max_accounts {
        return Err(format!(
            "state has {} accounts; raise --max-accounts or pick a smaller state",
            alloc.len()
        ));
    }
    let source_root = root_of(&alloc);
    if source_root != at.state_root {
        return Err(format!(
            "recomputed state root {source_root} does not match block {} ({})",
            at.number, at.state_root
        ));
    }
    apply_validators(&mut alloc, &req.validators);
    let genesis_json = write_genesis_json(&alloc, template, at, req)?;
    let genesis = Genesis::from_json(&genesis_json).map_err(|e| e.to_string())?;
    let genesis_root = genesis.state_root();
    let (forks_json, genesis_hash) = forks_table(&genesis_json, &genesis, req)?;
    let _ = source_spec;
    Ok(Document {
        genesis_json,
        forks_json,
        accounts: alloc.len(),
        source_root,
        genesis_root,
        genesis_hash,
    })
}

fn empty_header_genesis() -> Genesis {
    Genesis {
        nonce: 0,
        timestamp: 0,
        extra_data: Bytes::new(),
        gas_limit: 0,
        difficulty: U256::ZERO,
        mix_hash: B256::ZERO,
        coinbase: Address::ZERO,
        number: 0,
        gas_used: 0,
        parent_hash: B256::ZERO,
        base_fee: None,
        slot_number: None,
        excess_blob_gas: None,
        blob_gas_used: None,
        alloc: BTreeMap::new(),
        next_validators: Vec::new(),
    }
}

fn write_genesis_json(
    alloc: &BTreeMap<Address, AllocAccount>,
    template: &Genesis,
    at: &Header,
    req: &Request,
) -> Result<String, String> {
    let mut g: Value =
        serde_json::from_str(Network::Devnet.genesis_json()).map_err(|e| e.to_string())?;
    g["config"]["chainId"] = json!(req.chain_id);
    let x = &mut g["config"]["XDPoS"];
    x["period"] = json!(req.period);
    x["v2"]["config"]["minePeriod"] = json!(req.period);
    x["v2"]["allConfigs"]["0"]["minePeriod"] = json!(req.period);
    g["extraData"] = json!(extra_data(&req.validators));
    g["nonce"] = json!(qty_u64(template.nonce));
    g["timestamp"] = json!(qty_u64(at.timestamp));
    g["gasLimit"] = json!(qty_u64(if template.gas_limit == 0 {
        at.gas_limit
    } else {
        template.gas_limit
    }));
    g["difficulty"] = json!(qty_u256(&template.difficulty));
    g["mixHash"] = json!(format!("{:#x}", template.mix_hash));
    g["coinbase"] = json!(format!("{:#x}", template.coinbase));
    g["number"] = json!("0x0");
    g["gasUsed"] = json!("0x0");
    g["parentHash"] = json!(format!("{:#x}", B256::ZERO));
    if let Some(fee) = template.base_fee {
        g["baseFeePerGas"] = json!(qty_u256(&fee));
    }
    let mut out = serde_json::Map::new();
    for (addr, acc) in alloc {
        let mut row = serde_json::Map::new();
        row.insert("balance".into(), json!(qty_wide(&acc.balance)));
        if acc.nonce != 0 {
            row.insert("nonce".into(), json!(qty_u64(acc.nonce)));
        }
        if !acc.code.is_empty() {
            row.insert(
                "code".into(),
                json!(format!("0x{}", alloy_primitives::hex::encode(&acc.code))),
            );
        }
        if !acc.storage.is_empty() {
            let mut slots = serde_json::Map::new();
            for (k, v) in &acc.storage {
                slots.insert(format!("{k:#x}"), json!(format!("{v:#x}")));
            }
            row.insert("storage".into(), Value::Object(slots));
        }
        out.insert(format!("{addr:x}"), Value::Object(row));
    }
    g["alloc"] = Value::Object(out);
    serde_json::to_string_pretty(&g).map_err(|e| e.to_string())
}

fn forks_table(
    genesis_json: &str,
    genesis: &Genesis,
    req: &Request,
) -> Result<(String, B256), String> {
    let mut t: Value =
        serde_json::from_str(xone_chainspec::FORKS_JSON).map_err(|e| e.to_string())?;
    let mut n = t["networks"]["devnet"].take();
    n["chainId"] = json!(req.chain_id.to_string());
    n["xdpos"]["period"] = json!(req.period);
    n["xdpos"]["v2"]["allConfigs"]["0"]["minePeriod"] = json!(req.period);
    let table = |n: &Value| json!({ "pin": t["pin"], "networks": { "dev": n } }).to_string();
    let spec = xone_chainspec::load_custom(&table(&n)).map_err(|e| e.to_string())?;
    let hash = genesis.hash(&spec).map_err(|e| e.to_string())?;
    n["genesis"] = json!({
        "hash": hash.to_string(),
        "stateRoot": genesis.state_root().to_string(),
    });
    let _ = genesis_json;
    Ok((table(&n), hash))
}

/// extraData = 32 zero bytes || validator addresses || 65 zero bytes (geth-XDC).
fn extra_data(validators: &[Address]) -> String {
    let signers: String = validators
        .iter()
        .map(|v| alloy_primitives::hex::encode(v.as_slice()))
        .collect();
    format!("0x{}{signers}{}", "00".repeat(32), "00".repeat(65))
}

/// Patch the masternode candidate contract (0x88) when it is already in the alloc.
fn apply_validators(alloc: &mut BTreeMap<Address, AllocAccount>, validators: &[Address]) {
    let addr = Address::from_slice(&{
        let mut b = [0u8; 20];
        b[19] = 0x88;
        b
    });
    let Some(acc) = alloc.get_mut(&addr) else {
        return;
    };
    let v = &mut acc.storage;
    v.insert(slot(U256::from(8)), slot_val(U256::from(validators.len())));
    let first = U256::from_be_bytes(keccak256(U256::from(8).to_be_bytes::<32>()).0);
    for (i, val) in validators.iter().enumerate() {
        v.insert(slot(first + U256::from(i)), slot_val(word(*val)));
        let mut key = [0u8; 64];
        key[..32].copy_from_slice(&word(*val).to_be_bytes::<32>());
        key[32..].copy_from_slice(&U256::from(1).to_be_bytes::<32>());
        let owner = U256::from_be_bytes(keccak256(key).0);
        v.insert(slot(owner), slot_val(word(*val)));
        v.insert(
            slot(owner + U256::from(1)),
            slot_val(U256::from(10_000_000u128 * 10u128.pow(18))),
        );
    }
}

fn slot(v: U256) -> B256 {
    B256::from(v.to_be_bytes())
}

fn slot_val(v: U256) -> B256 {
    B256::from(v.to_be_bytes())
}

fn word(a: Address) -> U256 {
    U256::from_be_slice(a.as_slice())
}

fn qty_u64(n: u64) -> String {
    if n == 0 {
        "0x0".into()
    } else {
        format!("{n:#x}")
    }
}

fn qty_u256(n: &U256) -> String {
    if n.is_zero() {
        "0x0".into()
    } else {
        format!("{n:#x}")
    }
}

fn qty_wide(n: &WideBalance) -> String {
    let b = n.to_be_bytes();
    if b.is_empty() {
        "0x0".into()
    } else {
        format!("0x{}", alloy_primitives::hex::encode(b))
    }
}

/// Open the datadir, collect the state at `at` (or the head), check the source
/// root, and build the genesis document. Nothing is written here.
pub fn export_datadir(
    spec: &ChainSpec,
    genesis: &Genesis,
    datadir: &Path,
    at: Option<u64>,
    req: &Request,
) -> Result<Document, String> {
    use crate::snapshot::open_core;
    use xone_sync::chain::ChainRead;
    check_request(req, spec.chain_id)?;
    let core = open_core(spec, genesis, &datadir.join("xone"))?;
    let (head, _) = core.chain.head();
    let at = at.unwrap_or(head);
    let reader = core.chain.reader();
    let hash = reader
        .canonical_hash(at)
        .ok_or_else(|| format!("no canonical hash for block {at}"))?;
    let header = reader
        .header(hash)
        .ok_or_else(|| format!("no header for block {at}"))?;
    let codes = core.hist.read().codes.clone();
    let alloc = core.chain.with_store(|s| {
        collect(
            s,
            hash,
            |h| codes.get(&h).cloned().or_else(|| s.code(h)),
            req.max_accounts,
        )
    })?;
    document(alloc, genesis, &header, spec, req)
}

/// Parse a comma-separated list of 0x-addresses.
pub fn parse_validators(s: &str) -> Result<Vec<Address>, String> {
    let mut out = Vec::new();
    for part in s.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        let a =
            Address::from_str(part).map_err(|_| format!("--validators: not an address: {part}"))?;
        out.push(a);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::address;

    fn acc(
        balance: WideBalance,
        nonce: u64,
        code: Bytes,
        storage: BTreeMap<B256, B256>,
    ) -> AllocAccount {
        AllocAccount {
            nonce,
            balance,
            code,
            storage,
        }
    }

    fn one_validator() -> Address {
        address!("0x1111111111111111111111111111111111111111")
    }

    fn req(chain_id: u64) -> Request {
        Request {
            chain_id,
            validators: vec![one_validator()],
            period: 2,
            max_accounts: DEFAULT_MAX_ACCOUNTS,
        }
    }

    fn header(root: B256) -> Header {
        Header {
            number: 7,
            state_root: root,
            timestamp: 1_700_000_000,
            gas_limit: 8_000_000,
            ..Default::default()
        }
    }

    fn template() -> Genesis {
        let mut g = empty_header_genesis();
        g.gas_limit = 8_000_000;
        g.difficulty = U256::from(1u64);
        g
    }

    fn spec() -> ChainSpec {
        Network::Devnet.spec()
    }

    #[test]
    fn requires_new_chain_id_and_validators() {
        let mut r = req(5551);
        assert!(check_request(&r, 5551).unwrap_err().contains("differ"));
        r.chain_id = 0;
        assert!(check_request(&r, 51).unwrap_err().contains("positive"));
        r.chain_id = 99;
        r.validators.clear();
        assert!(check_request(&r, 51).unwrap_err().contains("at least one"));
        r.validators = vec![Address::ZERO];
        assert!(check_request(&r, 51).unwrap_err().contains("zero address"));
    }

    #[test]
    fn exact_accounts_slots_code_wide_balance_and_root() {
        let addr = address!("0x2222222222222222222222222222222222222222");
        let slot = B256::from(U256::from(3u64).to_be_bytes());
        let val = B256::from(U256::from(9u64).to_be_bytes());
        let mut storage = BTreeMap::new();
        storage.insert(slot, val);
        let code = Bytes::from_static(&[0x60, 0x00, 0x60, 0x00, 0xfd]);
        let mut wide_bytes = vec![1u8];
        wide_bytes.extend_from_slice(&[0u8; 32]);
        let wide = WideBalance::from_be_bytes(&wide_bytes);
        assert!(wide.is_wide());
        let mut alloc = BTreeMap::new();
        alloc.insert(addr, acc(wide.clone(), 4, code.clone(), storage));
        // a second ordinary account
        let other = address!("0x3333333333333333333333333333333333333333");
        alloc.insert(
            other,
            acc(
                WideBalance::from(U256::from(42u64)),
                0,
                Bytes::new(),
                BTreeMap::new(),
            ),
        );
        let root = root_of(&alloc);
        let doc = document(
            alloc.clone(),
            &template(),
            &header(root),
            &spec(),
            &req(9_999),
        )
        .unwrap();
        assert_eq!(doc.source_root, root);
        assert_ne!(doc.genesis_root, B256::ZERO);
        let parsed = Genesis::from_json(&doc.genesis_json).unwrap();
        assert_eq!(parsed.alloc[&addr].nonce, 4);
        assert_eq!(parsed.alloc[&addr].balance, wide);
        assert!(parsed.alloc[&addr].balance.is_wide());
        assert_eq!(parsed.alloc[&addr].code, code);
        assert_eq!(parsed.alloc[&addr].storage[&slot], val);
        assert_eq!(
            parsed.alloc[&other].balance,
            WideBalance::from(U256::from(42u64))
        );
        assert_eq!(parsed.state_root(), doc.genesis_root);
        // new chain id is in the document
        let v: Value = serde_json::from_str(&doc.genesis_json).unwrap();
        assert_eq!(v["config"]["chainId"], 9999);
        assert!(doc.forks_json.contains("9999"));
        // output is bounded: two accounts, pretty JSON of modest size
        assert!(doc.genesis_json.len() < 200_000);
        assert_eq!(doc.accounts, 2);
    }

    #[test]
    fn wrong_root_or_validators_is_refused() {
        let addr = address!("0x2222222222222222222222222222222222222222");
        let mut alloc = BTreeMap::new();
        alloc.insert(
            addr,
            acc(
                WideBalance::from(U256::from(1u64)),
                0,
                Bytes::new(),
                BTreeMap::new(),
            ),
        );
        let err = document(
            alloc.clone(),
            &template(),
            &header(B256::repeat_byte(1)),
            &spec(),
            &req(9_999),
        )
        .unwrap_err();
        assert!(err.contains("does not match"), "{err}");
        let root = root_of(&alloc);
        let mut bad = req(9_999);
        bad.validators.clear();
        let err = document(alloc, &template(), &header(root), &spec(), &bad).unwrap_err();
        assert!(err.contains("at least one"), "{err}");
    }

    #[test]
    fn parse_validators_rejects_junk() {
        assert!(parse_validators("not-an-address").is_err());
        let v = parse_validators(
            "0x1111111111111111111111111111111111111111,0x2222222222222222222222222222222222222222",
        )
        .unwrap();
        assert_eq!(v.len(), 2);
    }
}
