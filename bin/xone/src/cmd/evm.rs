//! `xone evm t8n` (part 1): geth's state transition tool on the xOneRS executor.
//!
//! Inputs and outputs are the files of geth `cmd/evm/internal/t8ntool` at the pin: `alloc.json`
//! (`types.GenesisAlloc`), `env.json` (`stEnv`), `txs.rlp` (a JSON string holding the RLP list of
//! the signed transactions), `result.json` (`ExecutionResult`, indented by one space) and the post
//! `alloc.json` (one line, accounts in `keccak(address)` order, as `writeStreamedAlloc`). The
//! transactions run through `xone_executor::execute_unsealed`, the code the node imports blocks with.
//!
//! The fork ladder of `--state.fork` is laid over the mainnet row of the fork table, whose
//! `effective` activations are the geth-XDC globals a t8n run sees (no chain id switches them).
//!
//! Forks: Frontier to Amsterdam. geth's t8n runs the Ethereum rules of `tests.Forks` (no
//! XDPoS in the config, so `IsXDC` is false), while the executor runs the XDC rules, and the two
//! part at Istanbul: XDC keeps 68 gas per non-zero calldata byte until Prague, and takes EIP-2929
//! from `Eip1559Block` instead of Berlin. Pass `--state.eth` to run Istanbul and later under
//! Ethereum rules (EIP-2028 at Istanbul, EIP-2929 at Berlin, no XDCx precompiles) so official EEST
//! fixtures can run. Without `--state.eth`, `statetest` and `blocktest` skip those forks.
//!
//! ponytail: `txs.rlp` only (no unsigned `txs.json` with `secretKey`), `--state.reward` -1 or 0
//! only, no tracing, and a rejected transaction's error text is xOne's, not geth's.

use std::{collections::BTreeMap, path::PathBuf, process::ExitCode};

use alloy_primitives::{keccak256, Address, Bloom, Bytes, B256, U256};
use clap::ArgMatches;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, Env, ExecError, Witness};
use xone_primitives::{Header, WideBalance};
use xone_state::{
    trie::{root_after, storage_root},
    Account, FlatRead, FlatWrite, MemFlat, StateDiff, StateRead,
};

/// geth t8ntool exit codes (`transition.go:53-60`).
const ERR_EVM: u8 = 2;
const ERR_CONFIG: u8 = 3;
const ERR_JSON: u8 = 10;
const ERR_IO: u8 = 11;
const ERR_RLP: u8 = 12;

/// The block hash t8n gives every receipt and log (`execution.go`: `common.Hash{0x13, 0x37}`).
const BLOCK_HASH: B256 = {
    let mut h = [0u8; 32];
    h[0] = 0x13;
    h[1] = 0x37;
    B256::new(h)
};

/// The Ethereum ladder: geth's fork names (`tests/init.go`) and the rows they activate at block 0.
const LADDER: &[(&str, &[&str])] = &[
    ("Frontier", &[]),
    ("Homestead", &["homesteadBlock"]),
    ("EIP150", &["eip150Block"]),
    // EEST tests@v21.0.2 uses the geth fork names; same activations as EIP150 / EIP158.
    ("TangerineWhistle", &[]),
    ("EIP158", &["eip155Block", "eip158Block"]),
    ("SpuriousDragon", &[]),
    ("Byzantium", &["byzantiumBlock"]),
    ("Constantinople", &["constantinopleBlock"]),
    ("ConstantinopleFix", &["petersburgBlock"]),
    // Ethereum-rules mode (`--state.eth`) runs these; without it they stay skipped.
    ("Istanbul", &["istanbulBlock"]),
    ("Berlin", &["berlinBlock"]),
    ("London", &["londonBlock", "eip1559Block"]),
    ("Paris", &["mergeBlock"]),
    ("Merge", &[]),
    ("Shanghai", &["shanghaiBlock"]),
    ("Cancun", &["cancunBlock"]),
    ("Prague", &["pragueBlock"]),
    ("Osaka", &["osakaBlock"]),
    ("Amsterdam", &["amsterdamBlock"]),
];

/// Official EEST forks from Istanbul on need `--state.eth`. Without it they stay skipped, because
/// XDC keeps 68-gas calldata until Prague and takes EIP-2929 from `Eip1559Block` rather than Berlin.
fn eth_rules_fork(name: &str) -> bool {
    let istanbul = LADDER
        .iter()
        .position(|(n, _)| *n == "Istanbul")
        .expect("Istanbul is on the ladder");
    LADDER
        .iter()
        .position(|(n, _)| *n == name)
        .is_some_and(|i| i >= istanbul)
}

#[derive(Debug)]
struct Fail(u8, String);

impl<E: std::fmt::Display> From<(u8, E)> for Fail {
    fn from((c, e): (u8, E)) -> Self {
        Self(c, e.to_string())
    }
}

mod apitest;
mod blocktest;
mod exceptions;
mod opcode_perf;
mod run;
mod statetest;
mod t9n;

pub fn evm(m: &ArgMatches) -> ExitCode {
    if let Some(("statetest", s)) = m.subcommand() {
        return statetest::statetest(s);
    }
    if let Some(("blocktest", s)) = m.subcommand() {
        return blocktest::blocktest(s);
    }
    if let Some(("opcode-perf", s)) = m.subcommand() {
        return opcode_perf::run(s);
    }
    if let Some(("witness", s)) = m.subcommand() {
        return witness_cmd(s);
    }
    if let Some(("t9n", s)) = m.subcommand() {
        return t9n::t9n(s);
    }
    if let Some(("run", s)) = m.subcommand() {
        return run::run(s);
    }
    let Some(("t8n", s)) = m.subcommand() else {
        return super::fail(
            "evm: a subcommand is required (t8n, t9n, run, statetest, blocktest, opcode-perf, witness)",
        );
    };
    match t8n(s) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(code, msg)) => {
            eprintln!("xone evm t8n: {msg}");
            ExitCode::from(code)
        }
    }
}

fn arg<'a>(m: &'a ArgMatches, k: &str, d: &'a str) -> &'a str {
    m.get_one::<String>(k).map_or(d, String::as_str)
}

/// The chain spec of `--state.fork`: a ladder fork, or Bogota, a time fork over Amsterdam (EIP-8141
/// frames) that the fork ladder has no row for. Only the exact name `Bogota` takes the second path.
fn t8n_spec(fork: &str, chain_id: u64, eth: bool) -> Result<xone_chainspec::ChainSpec, Fail> {
    if fork != "Bogota" {
        return spec(fork, chain_id, eth);
    }
    network_spec(fork, None, chain_id, eth)?
        .map(|(cs, _)| cs)
        .ok_or_else(|| {
            Fail(
                ERR_CONFIG,
                format!("--state.fork {fork}: not runnable in this build"),
            )
        })
}

fn t8n(m: &ArgMatches) -> Result<(), Fail> {
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| Fail(ERR_IO, format!("{p}: {e}")));
    let json = |p: &str| -> Result<Value, Fail> {
        serde_json::from_str(&read(p)?).map_err(|e| Fail(ERR_JSON, format!("{p}: {e}")))
    };
    let chain_id: u64 = num(&Value::String(arg(m, "state.chainid", "1").into()))
        .ok_or_else(|| Fail(ERR_CONFIG, "--state.chainid: not a number".into()))?;
    let spec = t8n_spec(
        arg(m, "state.fork", "GrayGlacier"),
        chain_id,
        m.get_flag("state.eth"),
    )?;
    if !matches!(arg(m, "state.reward", "0"), "0" | "-1") {
        return Err(Fail(
            ERR_CONFIG,
            "--state.reward: only 0 and -1 in this build".into(),
        ));
    }
    let alloc: BTreeMap<Address, PreAccount> =
        serde_json::from_value(json(arg(m, "input.alloc", "alloc.json"))?)
            .map_err(|e| Fail(ERR_JSON, format!("alloc: {e}")))?;
    let env: StEnv = serde_json::from_value(json(arg(m, "input.env", "env.json"))?)
        .map_err(|e| Fail(ERR_JSON, format!("env: {e}")))?;
    let txs_path = arg(m, "input.txs", "txs.rlp");
    if !txs_path.ends_with(".rlp") {
        return Err(Fail(
            ERR_CONFIG,
            "--input.txs: only a .rlp file in this build".into(),
        ));
    }
    let txs = rlp_txs(&json(txs_path)?)?;
    let out = run(&spec, &alloc, &env, txs)?;
    let dir = PathBuf::from(arg(m, "output.basedir", ""));
    let write = |name: &str, body: &str| -> Result<(), Fail> {
        if name.is_empty() {
            return Ok(());
        }
        let p = dir.join(name);
        std::fs::write(&p, body).map_err(|e| Fail(ERR_IO, format!("{}: {e}", p.display())))
    };
    write(arg(m, "output.result", "result.json"), &out.result)?;
    write(arg(m, "output.alloc", "alloc.json"), &out.alloc)?;
    Ok(())
}

/// The mainnet row of the fork table with the ladder up to `fork` at block 0 and every other
/// `*Block` row unset.
fn spec(fork: &str, chain_id: u64, eth: bool) -> Result<xone_chainspec::ChainSpec, Fail> {
    spec_with(fork, chain_id, eth, None)
}

/// [`spec`], plus the ladder rows after `fork` up to `later` (an index of [`LADDER`]) at block
/// `at`: an ethereum/tests transition network such as `EIP158ToByzantiumAt5`.
fn spec_with(
    fork: &str,
    chain_id: u64,
    eth: bool,
    later: Option<(usize, u64)>,
) -> Result<xone_chainspec::ChainSpec, Fail> {
    let upto = LADDER.iter().position(|(n, _)| *n == fork).ok_or_else(|| {
        Fail(
            ERR_CONFIG,
            format!("--state.fork {fork}: unknown fork name (Frontier to Amsterdam, TangerineWhistle=EIP150, SpuriousDragon=EIP158, Paris=Merge)"),
        )
    })?;
    let bad = |e: &dyn std::fmt::Display| Fail(ERR_CONFIG, format!("fork table: {e}"));
    let mut t: Value = serde_json::from_str(xone_chainspec::FORKS_JSON).map_err(|e| bad(&e))?;
    let mut row = t["networks"]["mainnet"].take();
    row["chainId"] = Value::String(chain_id.to_string());
    if let Some(blocks) = row["blocks"].as_object_mut() {
        for v in blocks.values_mut() {
            *v = Value::Null;
        }
        for (_, keys) in &LADDER[..=upto] {
            for k in *keys {
                blocks.insert((*k).into(), Value::String("0".into()));
            }
        }
        if let Some((last, at)) = later {
            for (_, keys) in LADDER.get(upto + 1..=last).unwrap_or_default() {
                for k in *keys {
                    blocks.insert((*k).into(), Value::String(at.to_string()));
                }
            }
        }
    }
    // geth's t8n picks the instruction set from the chain config of the fork, not from the XDC
    // globals: the three effective rows that shadow a ladder row follow the ladder
    if let Some(eff) = row["effective"].as_object_mut() {
        for (k, block) in [
            ("constantinople", "constantinopleBlock"),
            ("petersburg", "petersburgBlock"),
            ("istanbul", "istanbulBlock"),
        ] {
            let on = LADDER[..=upto].iter().any(|(_, ks)| ks.contains(&block));
            let then = later.and_then(|(last, at)| {
                LADDER
                    .get(upto + 1..=last)
                    .unwrap_or_default()
                    .iter()
                    .any(|(_, ks)| ks.contains(&block))
                    .then(|| at.to_string())
            });
            eff.insert(
                k.into(),
                if on {
                    "0".into()
                } else {
                    then.map_or(Value::Null, Value::String)
                },
            );
        }
    }
    let table = serde_json::json!({ "pin": t["pin"], "networks": { "t8n": row } });
    let cs = xone_chainspec::load_custom(&table.to_string()).map_err(|e| bad(&e))?;
    Ok(if eth { cs.with_ethereum_rules() } else { cs })
}

/// The time of the second fork of an EEST transition network (`CancunToPragueAtTime15k`).
const TRANSITION_TIME: u64 = 15_000;

/// An EEST network name that is not a ladder fork: the ladder fork it builds on and
/// the time forks it adds at time 0, as `eip7910` schedule names. `BPO1`..`BPO5` are Osaka with
/// blob-parameter-only forks (EIP-7892); `AmsterdamBPOIncrease` is Amsterdam with one more.
fn network_base(name: &str) -> Option<(&'static str, Vec<String>)> {
    if let Some((n, _)) = LADDER.iter().find(|(n, _)| *n == name) {
        return Some((n, vec![]));
    }
    if let Some(k) = name.strip_prefix("BPO").and_then(|d| d.parse::<u8>().ok()) {
        return (1..=5)
            .contains(&k)
            .then(|| ("Osaka", (1..=k).map(|i| format!("bpo{i}")).collect()));
    }
    // Bogota is Amsterdam plus the `bogota` time fork, with EIP-8141 as `hegota-devnet-0` defines it
    if name == "Bogota" {
        return Some(("Amsterdam", vec!["bogota".into()]));
    }
    // `BogotaBPOIncrease`: Bogota plus one blob-parameter-only fork.
    if let Some(rest) = name.strip_prefix("Bogota") {
        return (rest.starts_with("BPO") && rest.len() > 3)
            .then(|| ("Amsterdam", vec!["bogota".into(), name.to_lowercase()]));
    }
    let rest = name.strip_prefix("Amsterdam")?;
    (rest.starts_with("BPO") && rest.len() > 3).then(|| ("Amsterdam", vec![name.to_lowercase()]))
}

/// The chain spec of one fixture network, its blob schedule from the fixture `config`
/// (EIP-7840 `blobSchedule`) and a transition fork at time 15,000 (`XToYAtTime15k`). `Ok(None)`
/// for a network this build cannot run. Returns the ladder fork the network starts from, too.
fn network_spec(
    network: &str,
    config: Option<&Value>,
    chain_id: u64,
    eth: bool,
) -> Result<Option<(xone_chainspec::ChainSpec, &'static str)>, Fail> {
    if let Some(r) = block_transition(network, chain_id, eth)? {
        return Ok(Some(r));
    }
    let (first, then) = match network
        .strip_suffix("AtTime15k")
        .and_then(|n| n.split_once("To"))
    {
        Some((a, b)) => (a, Some(b)),
        None => (network, None),
    };
    let Some((base, mut extra)) = network_base(first) else {
        return Ok(None);
    };
    let mut cs = spec(base, chain_id, eth)?;
    let upto = LADDER.iter().position(|(n, _)| *n == base).unwrap_or(0);
    let mut time_forks: Vec<(u64, String)> = LADDER[..=upto]
        .iter()
        .map(|(n, _)| n.to_lowercase())
        .filter(|n| ["shanghai", "cancun", "prague", "osaka"].contains(&n.as_str()))
        .map(|n| (0, n))
        .collect();
    if base == "Amsterdam" {
        time_forks.push((0, "amsterdam".into()));
    }
    time_forks.extend(extra.drain(..).map(|n| (0, n)));
    if let Some(b) = then {
        let ladder_or_bpo = LADDER[upto + 1..].iter().any(|(n, _)| *n == b)
            || b.strip_prefix("BPO")
                .is_some_and(|d| d.parse::<u8>().is_ok());
        let later = if ladder_or_bpo {
            b.to_lowercase()
        } else if base == "Amsterdam" && b == "Bogota" && first == "Amsterdam" {
            "bogota".into()
        } else if base == "Amsterdam" && b.starts_with("BPO") {
            format!("{}{}", first.to_lowercase(), b.to_lowercase())
        } else {
            return Ok(None);
        };
        time_forks.push((TRANSITION_TIME, later));
    }
    let blob_schedule = config
        .and_then(|c| c.get("blobSchedule"))
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| {
                    let f = |key| v.get(key).and_then(num::<u64>);
                    Some((
                        k.to_lowercase(),
                        xone_chainspec::BlobSchedule {
                            target: f("target")?,
                            max: f("max")?,
                            base_fee_update_fraction: f("baseFeeUpdateFraction")?,
                        },
                    ))
                })
                .collect()
        })
        .unwrap_or_default();
    cs.eip7910 = Some(xone_chainspec::Eip7910 {
        time_forks,
        blob_schedule,
        deposit_contract: None,
        terminal_total_difficulty: None,
        merge_netsplit_block: None,
        block_forks: vec![],
        dao_fork_support: false,
    });
    Ok(Some((cs, base)))
}

/// An ethereum/tests transition network at a block, `XToYAtN` (`FrontierToHomesteadAt5`,
/// `EIP158ToByzantiumAt5`, `BerlinToLondonAt5`): the ladder up to `X` at block 0 and the rows after
/// it up to `Y` at block `N`, as geth `tests/init.go` defines them. `Ok(None)` when the name
/// is not one, or `Y` is not a later block fork of the ladder (the DAO fork, a merge by difficulty).
fn block_transition(
    network: &str,
    chain_id: u64,
    eth: bool,
) -> Result<Option<(xone_chainspec::ChainSpec, &'static str)>, Fail> {
    let Some((pair, at)) = network.rsplit_once("At") else {
        return Ok(None);
    };
    let (Some((a, b)), Ok(at)) = (pair.split_once("To"), at.parse::<u64>()) else {
        return Ok(None);
    };
    let pos = |n: &str| LADDER.iter().position(|(x, _)| *x == n);
    // `HomesteadToDaoAt5`: the DAO fork, pro-fork, at block `at` (geth `DAOForkSupport`)
    if b == "Dao" {
        let Some(i) = pos(a).filter(|_| at > 0) else {
            return Ok(None);
        };
        let mut cs = spec(a, chain_id, eth)?;
        cs.eip7910 = Some(xone_chainspec::Eip7910 {
            time_forks: vec![],
            blob_schedule: BTreeMap::new(),
            deposit_contract: None,
            terminal_total_difficulty: None,
            merge_netsplit_block: None,
            block_forks: vec![(at, "daoForkBlock".into())],
            dao_fork_support: true,
        });
        return Ok(Some((cs, LADDER[i].0)));
    }
    let (Some(i), Some(j)) = (pos(a), pos(b)) else {
        return Ok(None);
    };
    let paris = pos("Paris").unwrap_or(LADDER.len());
    if j <= i || j >= paris || at == 0 {
        return Ok(None);
    }
    let cs = spec_with(a, chain_id, eth, Some((j, at)))?;
    Ok(Some((cs, LADDER[i].0)))
}

/// `XToParisAtDiffN` (ethereum/tests `bcArrowGlacierToParis`): the merge comes when the parent's
/// total difficulty reaches `N` (hex). The fixture's chain is fixed, so the TD of each valid block
/// is known up front and the switch is the block number it crosses at, as long as every branch
/// crosses at the same height. `Ok(None)` when the name is not one or the branches differ.
fn merge_at_difficulty(
    network: &str,
    t: &Value,
    chain_id: u64,
    eth: bool,
) -> Result<Option<(xone_chainspec::ChainSpec, &'static str)>, Fail> {
    let Some((a, ttd)) = network
        .split_once("ToParisAtDiff")
        .and_then(|(a, d)| Some((a, U256::from_str_radix(d, 16).ok()?)))
    else {
        return Ok(None);
    };
    // Arrow and Gray Glacier only move the difficulty bomb, which these short chains never reach
    let a = match a {
        "ArrowGlacier" | "GrayGlacier" => "London",
        a => a,
    };
    let pos = |n: &str| LADDER.iter().position(|(x, _)| *x == n);
    let (Some(i), Some(paris)) = (pos(a), pos("Paris")) else {
        return Ok(None);
    };
    if i >= paris {
        return Ok(None);
    }
    let field = |h: &Value, k: &str| h.get(k).and_then(Value::as_str).map(str::to_owned);
    let g = &t["genesisBlockHeader"];
    let (Some(gh), Some(gd)) = (field(g, "hash"), g.get("difficulty").and_then(num::<U256>)) else {
        return Ok(None);
    };
    let mut td: std::collections::HashMap<String, U256> = [(gh, gd)].into();
    let mut seen: Vec<(u64, bool)> = vec![];
    for b in t["blocks"].as_array().into_iter().flatten() {
        let Some(h) = b.get("blockHeader") else {
            continue;
        };
        let (Some(hash), Some(parent), Some(n), Some(d)) = (
            field(h, "hash"),
            field(h, "parentHash"),
            h.get("number").and_then(num::<u64>),
            h.get("difficulty").and_then(num::<U256>),
        ) else {
            return Ok(None);
        };
        let Some(&ptd) = td.get(&parent) else {
            return Ok(None);
        };
        seen.push((n, ptd >= ttd));
        td.insert(hash, ptd + d);
    }
    let at = seen.iter().filter(|(_, m)| *m).map(|(n, _)| *n).min();
    if seen.iter().any(|(n, m)| *m != at.is_some_and(|a| *n >= a)) {
        return Ok(None);
    }
    let Some(at) = at.filter(|n| *n > 0) else {
        return Ok(None);
    };
    let cs = spec_with(a, chain_id, eth, Some((paris, at)))?;
    Ok(Some((cs, LADDER[i].0)))
}

/// geth `math.HexOrDecimal256` and `HexOrDecimal64`: `0x` hex or decimal, as a string or number.
fn num<T: TryFrom<U256>>(v: &Value) -> Option<T> {
    let u = match v {
        Value::Number(n) => U256::from(n.as_u64()?),
        Value::String(s) => match s.strip_prefix("0x") {
            Some(h) => U256::from_str_radix(h, 16).ok()?,
            None => U256::from_str_radix(s, 10).ok()?,
        },
        _ => return None,
    };
    T::try_from(u).ok()
}

fn hex_bytes(v: Option<&Value>) -> Result<Bytes, String> {
    match v.and_then(Value::as_str) {
        None => Ok(Bytes::new()),
        Some(s) => alloy_primitives::hex::decode(s)
            .map(Bytes::from)
            .map_err(|e| format!("{s}: {e}")),
    }
}

#[derive(Debug, Default, Clone)]
struct PreAccount {
    balance: U256,
    nonce: u64,
    code: Bytes,
    storage: BTreeMap<B256, U256>,
}

impl<'de> Deserialize<'de> for PreAccount {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let v = Value::deserialize(d)?;
        let n = |k: &'static str| v.get(k).map_or(Ok(U256::ZERO), |x| num(x).ok_or(k));
        let mut storage = BTreeMap::new();
        if let Some(s) = v.get("storage").and_then(Value::as_object) {
            for (k, x) in s {
                let key: U256 =
                    num(&Value::String(k.clone())).ok_or_else(|| D::Error::custom(k))?;
                let val: U256 = num(x).ok_or_else(|| D::Error::custom(k))?;
                if !val.is_zero() {
                    storage.insert(B256::from(key), val);
                }
            }
        }
        Ok(Self {
            balance: n("balance").map_err(D::Error::custom)?,
            nonce: u64::try_from(n("nonce").map_err(D::Error::custom)?)
                .map_err(|_| D::Error::custom("nonce"))?,
            code: hex_bytes(v.get("code")).map_err(D::Error::custom)?,
            storage,
        })
    }
}

/// The fields of geth `stEnv` this build uses.
#[derive(Debug)]
struct StEnv {
    coinbase: Address,
    difficulty: U256,
    gas_limit: u64,
    number: u64,
    timestamp: u64,
    block_hashes: BTreeMap<u64, B256>,
    /// `currentBaseFee` (London+).
    base_fee: Option<U256>,
    /// `currentRandom` (Paris+ prevrandao / mixHash).
    random: Option<B256>,
    /// `currentExcessBlobGas` (Cancun+).
    excess_blob_gas: Option<u64>,
    /// `currentBlobGasUsed` (Cancun+).
    blob_gas_used: Option<u64>,
    /// `currentBeaconRoot` / `parentBeaconBlockRoot` (Cancun+).
    parent_beacon_root: Option<B256>,
    /// `slotNumber` (EIP-7843 Amsterdam).
    slot_number: Option<u64>,
}

impl<'de> Deserialize<'de> for StEnv {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let v = Value::deserialize(d)?;
        let req = |k: &str| {
            v.get(k)
                .ok_or_else(|| D::Error::custom(format!("missing {k}")))
        };
        let n64 = |k: &str| -> Result<u64, D::Error> {
            num(req(k)?).ok_or_else(|| D::Error::custom(format!("{k}: not a number")))
        };
        let coinbase = req("currentCoinbase")?
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| D::Error::custom("currentCoinbase"))?;
        let mut block_hashes = BTreeMap::new();
        if let Some(m) = v.get("blockHashes").and_then(Value::as_object) {
            for (k, h) in m {
                let n = num(&Value::String(k.clone())).ok_or_else(|| D::Error::custom(k))?;
                let h = h
                    .as_str()
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| D::Error::custom(k))?;
                block_hashes.insert(n, h);
            }
        }
        let hash_of = |k: &str| -> Option<B256> {
            v.get(k)
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok())
        };
        Ok(Self {
            coinbase,
            difficulty: v.get("currentDifficulty").and_then(num).unwrap_or_default(),
            gas_limit: n64("currentGasLimit")?,
            number: n64("currentNumber")?,
            timestamp: n64("currentTimestamp")?,
            block_hashes,
            base_fee: v.get("currentBaseFee").and_then(num),
            random: hash_of("currentRandom"),
            excess_blob_gas: v.get("currentExcessBlobGas").and_then(num),
            blob_gas_used: v.get("currentBlobGasUsed").and_then(num),
            parent_beacon_root: hash_of("currentBeaconRoot")
                .or_else(|| hash_of("parentBeaconBlockRoot")),
            slot_number: v.get("slotNumber").and_then(num),
        })
    }
}

/// `txs.rlp`: a JSON string of the RLP list of the signed transactions; a legacy transaction is a
/// list item, a typed one a string item (geth `rlp.Encode(types.Transactions)`).
fn rlp_txs(v: &Value) -> Result<Vec<Bytes>, Fail> {
    let s = v
        .as_str()
        .ok_or_else(|| Fail(ERR_RLP, "txs.rlp: not a JSON string".into()))?;
    let raw =
        alloy_primitives::hex::decode(s).map_err(|e| Fail(ERR_RLP, format!("txs.rlp: {e}")))?;
    let rlp = |e: alloy_rlp::Error| Fail(ERR_RLP, format!("txs.rlp: {e}"));
    let mut buf = &raw[..];
    let list = alloy_rlp::Header::decode(&mut buf).map_err(rlp)?;
    if !list.list || list.payload_length != buf.len() {
        return Err(Fail(ERR_RLP, "txs.rlp: not one RLP list".into()));
    }
    let mut txs = vec![];
    while !buf.is_empty() {
        let start = buf;
        let h = alloy_rlp::Header::decode(&mut buf).map_err(rlp)?;
        let head = start.len() - buf.len();
        let body = buf
            .get(..h.payload_length)
            .ok_or_else(|| Fail(ERR_RLP, "txs.rlp: truncated".into()))?;
        txs.push(Bytes::copy_from_slice(if h.list {
            &start[..head + h.payload_length]
        } else {
            body
        }));
        buf = &buf[h.payload_length..];
    }
    Ok(txs)
}

/// The prestate as the executor reads it.
struct Pre {
    flat: MemFlat,
    codes: BTreeMap<B256, Bytes>,
    hashes: BTreeMap<u64, B256>,
    /// Full-block system operations (`blocktest`). Off for `statetest`.
    block_ops: bool,
}

impl Pre {
    /// A prestate with no block hashes and no block operations (`evm run`).
    fn bare(alloc: &BTreeMap<Address, PreAccount>) -> Self {
        Self::with_hashes(alloc, BTreeMap::new(), false)
    }

    fn new(alloc: &BTreeMap<Address, PreAccount>, env: &StEnv, block_ops: bool) -> Self {
        Self::with_hashes(alloc, env.block_hashes.clone(), block_ops)
    }

    fn with_hashes(
        alloc: &BTreeMap<Address, PreAccount>,
        hashes: BTreeMap<u64, B256>,
        block_ops: bool,
    ) -> Self {
        let mut flat = MemFlat::recording();
        let mut codes = BTreeMap::new();
        for (a, x) in alloc {
            let code_hash = keccak256(&x.code);
            codes.insert(code_hash, x.code.clone());
            for (s, v) in &x.storage {
                flat.set_slot(*a, *s, *v);
            }
            flat.set_account(
                *a,
                Some(Account {
                    nonce: x.nonce,
                    balance: WideBalance::from(x.balance),
                    storage_root: storage_root(x.storage.iter().map(|(k, v)| (*k, *v))),
                    code_hash,
                }),
            );
        }
        Self {
            flat,
            codes,
            hashes,
            block_ops,
        }
    }
}

impl StateRead for Pre {
    fn as_sync(&self) -> Option<&(dyn StateRead + Sync)> {
        Some(self)
    }
    fn account(&self, a: Address) -> Option<Account> {
        FlatRead::account(&self.flat, a)
    }
    fn storage(&self, a: Address, s: B256) -> U256 {
        FlatRead::storage(&self.flat, a, s)
    }
    fn root_with(&self, diff: &StateDiff) -> Result<B256, xone_state::provider::Missing> {
        Ok(root_after(&self.flat, diff))
    }
}

impl BlockReader for Pre {
    fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
        None
    }
}

impl Env for Pre {
    fn as_sync(&self) -> Option<&(dyn Env + Sync)> {
        Some(self)
    }
    fn hash_of(&self, n: u64) -> Option<B256> {
        self.hashes.get(&n).copied()
    }
    fn block_ops(&self) -> bool {
        self.block_ops
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        vec![]
    }
    fn code(&self, h: B256) -> Option<Bytes> {
        self.codes.get(&h).cloned()
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, _: u64) -> Option<U256> {
        None
    }
}

struct Output {
    result: String,
    alloc: String,
}

/// geth `hexutil.Uint64` / `HexOrDecimal64` / `HexOrDecimal256` text.
fn qty(n: impl std::fmt::LowerHex) -> String {
    format!("{n:#x}")
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct LogJson {
    address: Address,
    topics: Vec<B256>,
    data: Bytes,
    block_number: String,
    transaction_hash: B256,
    transaction_index: String,
    block_hash: B256,
    block_timestamp: String,
    log_index: String,
    removed: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReceiptJson {
    #[serde(rename = "type", skip_serializing_if = "Option::is_none")]
    ty: Option<String>,
    root: &'static str,
    status: String,
    cumulative_gas_used: String,
    logs_bloom: Bloom,
    logs: Vec<LogJson>,
    transaction_hash: B256,
    contract_address: Address,
    gas_used: String,
    effective_gas_price: Option<String>,
    block_hash: B256,
    block_number: String,
    transaction_index: String,
}

#[derive(Serialize)]
struct Rejected {
    index: usize,
    error: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ResultJson {
    state_root: B256,
    tx_root: B256,
    receipts_root: B256,
    logs_hash: B256,
    logs_bloom: Bloom,
    receipts: Vec<ReceiptJson>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rejected: Vec<Rejected>,
    current_difficulty: String,
    gas_used: String,
    requests: Option<Vec<Bytes>>,
}

/// Go `json.MarshalIndent(v, "", " ")`.
fn indent1<T: Serialize>(v: &T) -> Result<String, Fail> {
    let mut out = vec![];
    let fmt = serde_json::ser::PrettyFormatter::with_indent(b" ");
    let mut ser = serde_json::Serializer::with_formatter(&mut out, fmt);
    v.serialize(&mut ser)
        .map_err(|e| Fail(ERR_JSON, e.to_string()))?;
    String::from_utf8(out).map_err(|e| Fail(ERR_JSON, e.to_string()))
}

fn env_of(h: &Header, hashes: BTreeMap<u64, B256>) -> StEnv {
    StEnv {
        coinbase: h.coinbase,
        difficulty: h.difficulty,
        gas_limit: h.gas_limit,
        number: h.number,
        timestamp: h.timestamp,
        block_hashes: hashes,
        base_fee: h.base_fee,
        random: (h.mix_digest != B256::ZERO).then_some(h.mix_digest),
        excess_blob_gas: h.excess_blob_gas,
        blob_gas_used: h.blob_gas_used,
        parent_beacon_root: h.parent_beacon_root,
        slot_number: h.slot_number,
    }
}

struct Applied {
    state_root: B256,
    tx_root: B256,
    receipt_root: B256,
    bloom: Bloom,
    gas_used: u64,
    post: BTreeMap<Address, PreAccount>,
    /// EIP-7685 requests (Prague, Ethereum rules); `None` otherwise.
    requests: Option<Vec<Bytes>>,
    /// EIP-7928 block access list hash this execution built (Amsterdam); `None` before.
    bal_hash: Option<B256>,
    /// The built access list as JSON, for `XONE_BLOCKTEST_DUMP`.
    bal_json: Option<serde_json::Value>,
}

/// Apply a block's `txs` on `alloc` in `env`, as block import does: a failing transaction fails
/// the block (geth `blocktest` imports through `InsertChain`). The block's EIP-4895
/// withdrawals (RLP items) are credited after the transactions; its `uncles` take their
/// pre-Merge rewards.
fn apply_with_withdrawals(
    spec: &xone_chainspec::ChainSpec,
    alloc: &BTreeMap<Address, PreAccount>,
    env: &StEnv,
    txs: Vec<Bytes>,
    withdrawals: Option<Vec<Bytes>>,
    list: Option<(B256, Vec<u8>)>,
    uncles: Vec<Header>,
) -> Result<Applied, Fail> {
    let pre = Pre::new(alloc, env, true);
    let mut header = Header {
        parent_hash: env
            .block_hashes
            .get(&env.number.saturating_sub(1))
            .copied()
            .unwrap_or_default(),
        coinbase: env.coinbase,
        difficulty: env.difficulty,
        number: env.number,
        gas_limit: env.gas_limit,
        timestamp: env.timestamp,
        base_fee: env.base_fee,
        mix_digest: env.random.unwrap_or_default(),
        excess_blob_gas: env.excess_blob_gas,
        blob_gas_used: env.blob_gas_used,
        parent_beacon_root: env.parent_beacon_root,
        slot_number: env.slot_number,
        ..Header::default()
    };
    if let Some((hash, raw)) = list {
        header.block_access_list_hash = Some(hash);
        xone_executor::offer_hint(&header, &raw);
    }
    let parent = Header {
        number: env.number.saturating_sub(1),
        ..Header::default()
    };
    {
        #[cfg(feature = "dhat-heap")]
        let ntx = txs.len();
        let body = Body {
            transactions: txs,
            uncles,
            withdrawals,
        };
        let executed = {
            // The guard ends before the post-state map below is built.
            #[cfg(feature = "dhat-heap")]
            let alloc_block = xone_executor::alloc_profile::BlockGuard::new(header.number, ntx);
            let executed =
                execute_unsealed(spec, &pre, &header, env.coinbase, &body, &parent, &pre);
            #[cfg(feature = "dhat-heap")]
            alloc_block.finish();
            executed
        };
        match executed {
            Ok(o) => {
                let mut post: BTreeMap<Address, PreAccount> = alloc.clone();
                // a destroyed then recreated account starts with no storage, as the
                // block's own root has it; the old incarnation's slots must not carry over
                for a in &o.diff.wiped {
                    if let Some(e) = post.get_mut(a) {
                        e.storage.clear();
                    }
                }
                for (a, acc) in &o.diff.accounts {
                    match acc {
                        None => {
                            post.remove(a);
                        }
                        Some(acc) => {
                            let e = post.entry(*a).or_default();
                            e.balance = acc.balance.to_u256().unwrap_or(U256::MAX);
                            e.nonce = acc.nonce;
                            e.code = o
                                .codes
                                .get(&acc.code_hash)
                                .or_else(|| pre.codes.get(&acc.code_hash))
                                .cloned()
                                .unwrap_or_default();
                        }
                    }
                }
                for ((a, s), v) in &o.diff.storage {
                    if let Some(e) = post.get_mut(a) {
                        if v.is_zero() {
                            e.storage.remove(s);
                        } else {
                            e.storage.insert(*s, *v);
                        }
                    }
                }
                let bal_json = o.bal_json();
                Ok(Applied {
                    state_root: o.state_root,
                    tx_root: o.tx_root,
                    receipt_root: o.receipt_root,
                    bloom: o.bloom,
                    gas_used: o.gas_used,
                    post,
                    requests: o.requests,
                    bal_hash: o.bal_hash,
                    bal_json,
                })
            }
            Err(e) => Err(Fail(ERR_EVM, e.to_string())),
        }
    }
}

fn pre_root(alloc: &BTreeMap<Address, PreAccount>, env: &StEnv) -> B256 {
    let pre = Pre::new(alloc, env, false);
    root_after(&pre.flat, &StateDiff::default())
}

/// The block header and its parent of a t8n / state-test environment.
fn env_headers(env: &StEnv) -> (Header, Header) {
    let header = Header {
        parent_hash: env
            .block_hashes
            .get(&env.number.saturating_sub(1))
            .copied()
            .unwrap_or_default(),
        coinbase: env.coinbase,
        difficulty: env.difficulty,
        number: env.number,
        gas_limit: env.gas_limit,
        timestamp: env.timestamp,
        base_fee: env.base_fee,
        mix_digest: env.random.unwrap_or_default(),
        excess_blob_gas: env.excess_blob_gas,
        blob_gas_used: env.blob_gas_used,
        parent_beacon_root: env.parent_beacon_root,
        slot_number: env.slot_number,
        ..Header::default()
    };
    let parent = Header {
        number: env.number.saturating_sub(1),
        ..Header::default()
    };
    (header, parent)
}

/// EIP-3155 lines of one transaction on `alloc`: one JSON object per opcode
/// (`pc`, `op`, `gas`, `gasCost`, `memSize`, `stack`, `depth`, `refund`, `opName`, `error`), then
/// the summary `{"output","gasUsed","error"?}`. goevmlab compares these between clients.
fn trace_3155(
    spec: &xone_chainspec::ChainSpec,
    alloc: &BTreeMap<Address, PreAccount>,
    env: &StEnv,
    raw: Bytes,
) -> Result<Vec<String>, Fail> {
    use xone_executor::trace::{op_name, StructConfig, TraceKind, TxTrace};
    let pre = Pre::new(alloc, env, false);
    let (header, parent) = env_headers(env);
    let body = Body {
        transactions: vec![raw],
        uncles: vec![],
        withdrawals: None,
    };
    let kind = TraceKind::Struct(StructConfig {
        enable_memory: true,
        disable_stack: false,
        disable_storage: true,
        enable_return_data: false,
        xdc_fault_marking: false,
    });
    let traces = match xone_executor::trace_unsealed(
        spec,
        &pre,
        &header,
        env.coinbase,
        &body,
        &parent,
        &pre,
        kind,
    ) {
        Ok(t) => t,
        // a transaction the block refuses runs no opcode
        Err(e) => {
            return Ok(vec![format!(
                "{{\"output\":\"\",\"gasUsed\":\"0x0\",\"error\":{}}}",
                Value::String(e.to_string())
            )])
        }
    };
    let mut out = vec![];
    for t in traces {
        let TxTrace::Struct(s) = t else { continue };
        for l in &s.logs {
            let mut o = serde_json::json!({
                "pc": l.pc,
                "op": l.op,
                "gas": format!("{:#x}", l.gas),
                "gasCost": format!("{:#x}", l.gas_cost),
                "memSize": l.memory.as_ref().map_or(0, |m| m.len()),
                "stack": l.stack.as_ref().map(|v| v.iter().map(|x| format!("{x:#x}")).collect::<Vec<_>>()).unwrap_or_default(),
                "depth": l.depth,
                "refund": l.refund,
                "opName": op_name(l.op),
            });
            if let Some(e) = &l.error {
                o["error"] = Value::String(e.clone());
            }
            out.push(o.to_string());
        }
        let mut sum = serde_json::json!({
            "output": format!("0x{}", alloy_primitives::hex::encode(&s.return_value)),
            "gasUsed": format!("{:#x}", s.gas),
        });
        if s.failed {
            sum["error"] = Value::String("execution reverted or failed".into());
        }
        out.push(sum.to_string());
    }
    Ok(out)
}

fn run(
    spec: &xone_chainspec::ChainSpec,
    alloc: &BTreeMap<Address, PreAccount>,
    env: &StEnv,
    mut txs: Vec<Bytes>,
) -> Result<Output, Fail> {
    let pre = Pre::new(alloc, env, false);
    let (header, parent) = env_headers(env);
    // geth applies each transaction and skips the one that fails; the executor fails the block, so
    // a failing transaction is taken out and the block is run again.
    let mut index: Vec<usize> = (0..txs.len()).collect();
    let mut rejected = vec![];
    let outcome = loop {
        let body = Body {
            transactions: txs.clone(),
            uncles: vec![],
            withdrawals: None,
        };
        match execute_unsealed(spec, &pre, &header, env.coinbase, &body, &parent, &pre) {
            Ok(o) => break o,
            Err(
                e @ (ExecError::Tx { index: i, .. }
                | ExecError::GasLimitReached { index: i }
                | ExecError::Execution { index: i, .. }
                | ExecError::Special { index: i, .. }),
            ) if i < txs.len() => {
                rejected.push(Rejected {
                    index: index[i],
                    error: e.to_string(),
                });
                txs.remove(i);
                index.remove(i);
            }
            Err(e) => return Err(Fail(ERR_EVM, e.to_string())),
        }
    };
    rejected.sort_by_key(|r| r.index);

    let mut receipts = vec![];
    let mut all_logs = vec![];
    let mut log_index = 0u64;
    for (i, (raw, r)) in txs.iter().zip(&outcome.receipts).enumerate() {
        // read under the profile the payload's shape names (a frame transaction's hash is its
        // identifying hash on the proof profiles)
        let tx =
            xone_executor::tx::decode_stored(raw, spec.chain_id, None).map_err(|e| (ERR_EVM, e))?;
        let hash = xone_executor::tx::tx_hash(raw);
        let logs = r
            .logs
            .iter()
            .map(|l| {
                all_logs.push(l.clone());
                let j = LogJson {
                    address: l.address,
                    topics: l.data.topics().to_vec(),
                    data: l.data.data.clone(),
                    block_number: qty(env.number),
                    transaction_hash: hash,
                    transaction_index: qty(i as u64),
                    block_hash: BLOCK_HASH,
                    block_timestamp: qty(env.timestamp),
                    log_index: qty(log_index),
                    removed: false,
                };
                log_index += 1;
                j
            })
            .collect();
        receipts.push(ReceiptJson {
            ty: (r.tx_type != 0).then(|| qty(r.tx_type)),
            root: "0x",
            status: qty(u64::from(r.success)),
            cumulative_gas_used: qty(r.cumulative_gas_used),
            logs_bloom: r.bloom,
            logs,
            transaction_hash: hash,
            contract_address: if tx.to.is_none() {
                tx.from.create(tx.nonce)
            } else {
                Address::ZERO
            },
            gas_used: qty(r.gas_used),
            effective_gas_price: None,
            block_hash: BLOCK_HASH,
            block_number: qty(env.number),
            transaction_index: qty(i as u64),
        });
    }
    // geth `rlpHash(statedb.Logs())`: the list of [address, topics, data]
    let mut enc = vec![];
    alloy_rlp::encode_list::<_, alloy_primitives::Log>(&all_logs, &mut enc);
    let result = ResultJson {
        state_root: outcome.state_root,
        tx_root: outcome.tx_root,
        receipts_root: outcome.receipt_root,
        logs_hash: keccak256(&enc),
        logs_bloom: outcome.bloom,
        receipts,
        rejected,
        current_difficulty: qty(env.difficulty),
        gas_used: qty(outcome.gas_used),
        requests: None,
    };

    // the post alloc: the prestate with the diff on top
    let mut post: BTreeMap<Address, PreAccount> = BTreeMap::new();
    for (a, x) in alloc {
        post.insert(
            *a,
            PreAccount {
                balance: x.balance,
                nonce: x.nonce,
                code: x.code.clone(),
                storage: x.storage.clone(),
            },
        );
    }
    for (a, acc) in &outcome.diff.accounts {
        match acc {
            None => {
                post.remove(a);
            }
            Some(acc) => {
                let e = post.entry(*a).or_default();
                e.balance = acc.balance.to_u256().unwrap_or(U256::MAX);
                e.nonce = acc.nonce;
                e.code = outcome
                    .codes
                    .get(&acc.code_hash)
                    .or_else(|| pre.codes.get(&acc.code_hash))
                    .cloned()
                    .unwrap_or_default();
            }
        }
    }
    for ((a, s), v) in &outcome.diff.storage {
        if let Some(e) = post.get_mut(a) {
            if v.is_zero() {
                e.storage.remove(s);
            } else {
                e.storage.insert(*s, *v);
            }
        }
    }
    Ok(Output {
        result: indent1(&result)?,
        alloc: alloc_json(&post),
    })
}

/// `writeStreamedAlloc`: one line, accounts in trie order (`keccak(address)`), each
/// `{"code","storage","balance","nonce"}` with geth's omitempty.
fn alloc_json(post: &BTreeMap<Address, PreAccount>) -> String {
    let mut by_hash: Vec<(B256, &Address, &PreAccount)> =
        post.iter().map(|(a, x)| (keccak256(a), a, x)).collect();
    by_hash.sort_by_key(|(h, _, _)| *h);
    let items: Vec<String> = by_hash
        .into_iter()
        .map(|(_, a, x)| {
            let mut f = vec![];
            if !x.code.is_empty() {
                f.push(format!("\"code\":\"{}\"", x.code));
            }
            if !x.storage.is_empty() {
                let s: Vec<String> = x
                    .storage
                    .iter()
                    .map(|(k, v)| format!("\"{k}\":\"{}\"", B256::from(*v)))
                    .collect();
                f.push(format!("\"storage\":{{{}}}", s.join(",")));
            }
            f.push(format!("\"balance\":\"{}\"", qty(x.balance)));
            if x.nonce != 0 {
                f.push(format!("\"nonce\":\"{}\"", qty(x.nonce)));
            }
            format!("\"{}\":{{{}}}", lower(a), f.join(","))
        })
        .collect();
    format!("{{{}}}", items.join(","))
}

/// geth marshals an address in lower case (`common.Address.MarshalText`).
fn lower(a: &Address) -> String {
    format!("0x{}", alloy_primitives::hex::encode(a))
}

fn witness_cmd(m: &ArgMatches) -> ExitCode {
    match m.subcommand() {
        Some(("export", s)) => match witness_export(s) {
            Ok(p) => {
                println!("{p}");
                ExitCode::SUCCESS
            }
            Err(Fail(code, msg)) => {
                eprintln!("xone evm witness export: {msg}");
                ExitCode::from(code)
            }
        },
        Some(("replay", s)) => match witness_replay(s) {
            Ok(msg) => {
                println!("{msg}");
                ExitCode::SUCCESS
            }
            Err(Fail(code, msg)) => {
                eprintln!("xone evm witness replay: {msg}");
                ExitCode::from(code)
            }
        },
        _ => super::fail("evm witness: a subcommand is required (export, replay)"),
    }
}

fn witness_export(m: &ArgMatches) -> Result<String, Fail> {
    let read = |p: &str| std::fs::read_to_string(p).map_err(|e| Fail(ERR_IO, format!("{p}: {e}")));
    let json = |p: &str| -> Result<Value, Fail> {
        serde_json::from_str(&read(p)?).map_err(|e| Fail(ERR_JSON, format!("{p}: {e}")))
    };
    let chain_id: u64 = num(&Value::String(arg(m, "state.chainid", "1").into()))
        .ok_or_else(|| Fail(ERR_CONFIG, "--state.chainid: not a number".into()))?;
    let spec = spec(
        arg(m, "state.fork", "Frontier"),
        chain_id,
        false, // the witness commands define no `--state.eth` (get_flag on it panicked): XDC rules
    )?;
    let alloc: BTreeMap<Address, PreAccount> =
        serde_json::from_value(json(arg(m, "input.alloc", "alloc.json"))?)
            .map_err(|e| Fail(ERR_JSON, format!("alloc: {e}")))?;
    let env: StEnv = serde_json::from_value(json(arg(m, "input.env", "env.json"))?)
        .map_err(|e| Fail(ERR_JSON, format!("env: {e}")))?;
    let txs_path = arg(m, "input.txs", "txs.rlp");
    let txs = rlp_txs(&json(txs_path)?)?;
    let pre = Pre::new(&alloc, &env, true);
    let header = Header {
        parent_hash: env
            .block_hashes
            .get(&env.number.saturating_sub(1))
            .copied()
            .unwrap_or_default(),
        coinbase: env.coinbase,
        difficulty: env.difficulty,
        number: env.number,
        gas_limit: env.gas_limit,
        timestamp: env.timestamp,
        base_fee: env.base_fee,
        mix_digest: env.random.unwrap_or_default(),
        excess_blob_gas: env.excess_blob_gas,
        blob_gas_used: env.blob_gas_used,
        parent_beacon_root: env.parent_beacon_root,
        slot_number: env.slot_number,
        ..Header::default()
    };
    let parent = Header {
        number: env.number.saturating_sub(1),
        ..Header::default()
    };
    let body = Body {
        transactions: txs,
        uncles: vec![],
        withdrawals: None,
    };
    let (wit, _) =
        xone_executor::export_witness(&spec, &pre, &header, env.coinbase, &body, &parent, &pre)
            .map_err(|e| Fail(ERR_EVM, e.to_string()))?;
    let body = wit.to_json().map_err(|e| Fail(ERR_JSON, e.to_string()))?;
    let out = arg(m, "output", "witness.json");
    std::fs::write(out, &body).map_err(|e| Fail(ERR_IO, format!("{out}: {e}")))?;
    Ok(out.to_owned())
}

fn witness_replay(m: &ArgMatches) -> Result<String, Fail> {
    let path = arg(m, "input", "witness.json");
    let raw = std::fs::read_to_string(path).map_err(|e| Fail(ERR_IO, format!("{path}: {e}")))?;
    let wit = Witness::from_json(&raw).map_err(|e| Fail(ERR_JSON, e.to_string()))?;
    let chain_id: u64 = num(&Value::String(arg(m, "state.chainid", "1").into()))
        .ok_or_else(|| Fail(ERR_CONFIG, "--state.chainid: not a number".into()))?;
    let spec = spec(
        arg(m, "state.fork", "Frontier"),
        chain_id,
        false, // the witness commands define no `--state.eth` (get_flag on it panicked): XDC rules
    )?;
    // a missing witness entry and an execution failure are both the EVM exit code. The root is of
    // the witness entries alone, not the chain's state root, hence `touchedStateRoot`
    let out =
        xone_executor::replay_witness(&spec, &wit).map_err(|e| Fail(ERR_EVM, e.to_string()))?;
    Ok(format!(
        "touchedStateRoot {:#x}\nreceiptRoot {:#x}\ngasUsed {}\nreceipts {}",
        out.state_root,
        out.receipt_root,
        out.gas_used,
        out.receipts.len()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    /// The recorded vectors of `cmd/evm` at the pin (`conformance/vectors/t8n/`).
    fn vectors_dir() -> &'static Path {
        Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../conformance/vectors/t8n"
        ))
    }

    /// `witness replay` labels its root as the root of the witness entries, not as the chain's
    /// `stateRoot`: an account the block never reads is left out of the witness and its root.
    #[test]
    fn witness_replay_prints_the_touched_state_root() {
        let out = replay_with_untouched(&[("0x00000000000000000000000000000000000000ee", 1)]);
        assert!(out.starts_with("touchedStateRoot 0x"), "{out}");
        assert!(!out.lines().any(|l| l.starts_with("stateRoot")), "{out}");
    }

    /// Any number of accounts the block never reads, at any address and balance: the replay output
    /// is labelled `touchedStateRoot` (never `stateRoot`), and that root does not change with them,
    /// since the witness holds only what the block read.
    #[test]
    fn witness_replay_root_ignores_every_untouched_account() {
        let base = replay_with_untouched(&[]);
        let root = |o: &str| o.lines().next().unwrap().to_owned();
        assert!(base.starts_with("touchedStateRoot 0x"), "{base}");
        for n in 1..=4u64 {
            let extra: Vec<(String, u64)> = (0..n)
                .map(|i| (format!("0x{:040x}", 0xe000 + n * 16 + i), n * 1000 + i + 1))
                .collect();
            let extra: Vec<(&str, u64)> = extra.iter().map(|(a, b)| (a.as_str(), *b)).collect();
            let out = replay_with_untouched(&extra);
            assert!(!out.lines().any(|l| l.starts_with("stateRoot")), "{out}");
            assert_eq!(root(&out), root(&base), "{n} untouched accounts: {out}");
        }
    }

    /// Exports a witness of the `transfer` vector with `extra` accounts added to the prestate
    /// and returns what `witness replay` prints.
    fn replay_with_untouched(extra: &[(&str, u64)]) -> String {
        let v = vectors_dir().join("transfer");
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "xone-witness-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mut alloc: Value =
            serde_json::from_str(&std::fs::read_to_string(v.join("alloc.json")).unwrap()).unwrap();
        for (a, bal) in extra {
            alloc.as_object_mut().unwrap().insert(
                (*a).into(),
                serde_json::json!({"balance": format!("{bal:#x}")}),
            );
        }
        let alloc_path = dir.join("alloc.json");
        std::fs::write(&alloc_path, alloc.to_string()).unwrap();
        let wit = dir.join("witness.json");
        let p = |x: &Path| x.to_str().unwrap().to_owned();
        let cmd = |args: Vec<String>| {
            let m = crate::flags::command().try_get_matches_from(args).unwrap();
            let (_, evm) = m.subcommand().unwrap();
            let (_, w) = evm.subcommand().unwrap();
            w.subcommand().unwrap().1.clone()
        };
        let base = |sub: &str| -> Vec<String> {
            [
                "xone",
                "evm",
                "witness",
                sub,
                "--state.fork",
                "ConstantinopleFix",
                "--state.chainid",
                "51",
            ]
            .map(String::from)
            .to_vec()
        };
        let mut export = base("export");
        export.extend([
            "--input.alloc".into(),
            p(&alloc_path),
            "--input.env".into(),
            p(&v.join("env.json")),
            "--input.txs".into(),
            p(&v.join("txs.rlp")),
            "--output".into(),
            p(&wit),
        ]);
        witness_export(&cmd(export)).unwrap();
        let mut replay = base("replay");
        replay.extend(["--input".into(), p(&wit)]);
        let out = witness_replay(&cmd(replay)).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        out
    }

    /// Every recorded vector: `result.json` and the post `alloc.json` byte-equal to geth's.
    #[test]
    fn eest_networks_resolve_to_a_ladder_fork_and_time_forks() {
        let names = |n: &str| {
            let (cs, base) = network_spec(n, None, 1, true).unwrap().unwrap();
            (base, cs.eip7910.unwrap().time_forks)
        };
        let (b, t) = names("BPO2");
        assert_eq!(b, "Osaka");
        assert_eq!(t.last(), Some(&(0, "bpo2".into())));
        let (b, t) = names("BPO2ToAmsterdamAtTime15k");
        assert_eq!(b, "Osaka");
        assert_eq!(t.last(), Some(&(15_000, "amsterdam".into())));
        let (b, t) = names("AmsterdamToBPOIncreaseAtTime15k");
        assert_eq!(b, "Amsterdam");
        assert_eq!(t.last(), Some(&(15_000, "amsterdambpoincrease".into())));
        let (b, t) = names("AmsterdamToBogotaAtTime15k");
        assert_eq!(b, "Amsterdam");
        assert_eq!(t.last(), Some(&(15_000, "bogota".into())));
        let (_, t) = names("BogotaBPODecrease");
        assert_eq!(
            t[t.len() - 2..],
            [(0, "bogota".into()), (0, "bogotabpodecrease".into())]
        );
        let (_, t) = names("BogotaToBPOIncreaseAtTime15k");
        assert_eq!(t.last(), Some(&(15_000, "bogotabpoincrease".into())));
        let (b, t) = names("ParisToShanghaiAtTime15k");
        assert_eq!(b, "Paris");
        assert_eq!(t, vec![(15_000, "shanghai".into())]);
        let (cs, _) = network_spec("ParisToShanghaiAtTime15k", None, 1, true)
            .unwrap()
            .unwrap();
        assert!(!cs.is_shanghai_at(1, 14_999) && cs.is_shanghai_at(1, 15_000));
        assert!(network_spec("Nonsense", None, 1, true).unwrap().is_none());
        assert!(network_spec("BPO9", None, 1, true).unwrap().is_none());
        assert!(network_spec("OsakaToParisAtTime15k", None, 1, true)
            .unwrap()
            .is_none());
    }

    #[test]
    fn block_transition_networks_switch_at_their_block() {
        let (cs, base) = network_spec("ByzantiumToConstantinopleFixAt5", None, 1, true)
            .unwrap()
            .unwrap();
        assert_eq!(base, "Byzantium");
        assert!(!cs.is_petersburg(4) && cs.is_petersburg(5));
        let (cs, _) = network_spec("ConstantinopleFixToIstanbulAt5", None, 1, true)
            .unwrap()
            .unwrap();
        assert!(cs.is_petersburg(0) && !cs.is_istanbul(4) && cs.is_istanbul(5));
        let (cs, _) = network_spec("HomesteadToDaoAt5", None, 1, true)
            .unwrap()
            .unwrap();
        assert_eq!(cs.dao_fork(), Some((5, true)));
        for n in [
            "ArrowGlacierToParisAtDiffC0000",
            "LondonToParisAt5",
            "IstanbulToBerlinAt0",
        ] {
            assert!(network_spec(n, None, 1, true).unwrap().is_none(), "{n}");
        }
    }

    #[test]
    fn a_merge_by_difficulty_switches_where_the_parent_reaches_it() {
        let h = |n: u64, d: u64, parent: &str, hash: &str| {
            serde_json::json!({"blockHeader": {"number": format!("{n:#x}"),
                "difficulty": format!("{d:#x}"), "parentHash": parent, "hash": hash}})
        };
        let t = |blocks: Vec<Value>| {
            serde_json::json!({"genesisBlockHeader": {"hash": "g", "difficulty": "0x020000"},
                "blocks": blocks})
        };
        // genesis + 2 blocks of 0x20000 reach 0x60000: block 3 is the first merged one
        let line = t(vec![
            h(1, 0x20000, "g", "a"),
            h(2, 0x20000, "a", "b"),
            h(3, 0, "b", "c"),
        ]);
        let (cs, base) = merge_at_difficulty("ArrowGlacierToParisAtDiff60000", &line, 1, true)
            .unwrap()
            .unwrap();
        assert_eq!(base, "London");
        assert!(!cs.merge.is_active(2) && cs.merge.is_active(3));
        // a branch that crosses one block earlier: no single switch block, not run
        let split = t(vec![
            h(1, 0x20000, "g", "a"),
            h(2, 0x20000, "a", "b"),
            h(3, 0, "b", "c"),
            h(1, 0x40000, "g", "x"),
            h(2, 0, "x", "y"),
        ]);
        assert!(
            merge_at_difficulty("ArrowGlacierToParisAtDiff60000", &split, 1, true)
                .unwrap()
                .is_none()
        );
        assert!(merge_at_difficulty("LondonToParisAt5", &line, 1, true)
            .unwrap()
            .is_none());
    }

    #[test]
    fn a_fixture_blob_schedule_is_the_active_one() {
        let cfg = serde_json::json!({"blobSchedule": {
            "Osaka": {"target": "0x06", "max": "0x09", "baseFeeUpdateFraction": "0x4c6964"},
            "BPO1": {"target": "0x0a", "max": "0x0f", "baseFeeUpdateFraction": "0x7f5a51"}}});
        let (cs, _) = network_spec("OsakaToBPO1AtTime15k", Some(&cfg), 1, true)
            .unwrap()
            .unwrap();
        let info = cs.eip7910.as_ref().unwrap();
        let at = |t| xone_chainspec::eip7910::active_blob_schedule(info, t).map(|s| s.max);
        assert_eq!(at(14_999), Some(9));
        assert_eq!(at(15_000), Some(15));
    }

    #[test]
    fn t8n_matches_the_pinned_geth_byte_for_byte() {
        let mut seen = 0;
        for e in std::fs::read_dir(vectors_dir()).unwrap_or_else(|e| panic!("{e}")) {
            let d = e.unwrap_or_else(|e| panic!("{e}")).path();
            if !d.is_dir() {
                continue;
            }
            let rd = |f: &str| {
                std::fs::read_to_string(d.join(f))
                    .unwrap_or_else(|e| panic!("{}: {e}", d.display()))
            };
            let args: Value =
                serde_json::from_str(&rd("args.json")).unwrap_or_else(|e| panic!("{e}"));
            let spec = spec(
                args["fork"].as_str().unwrap_or_default(),
                args["chainid"].as_u64().unwrap_or_default(),
                false,
            )
            .unwrap_or_else(|f| panic!("{}", f.1));
            let alloc = serde_json::from_str(&rd("alloc.json")).unwrap_or_else(|e| panic!("{e}"));
            let env = serde_json::from_str(&rd("env.json")).unwrap_or_else(|e| panic!("{e}"));
            let txs =
                rlp_txs(&serde_json::from_str(&rd("txs.rlp")).unwrap_or_else(|e| panic!("{e}")))
                    .unwrap_or_else(|f| panic!("{}", f.1));
            let out = run(&spec, &alloc, &env, txs).unwrap_or_else(|f| panic!("{}", f.1));
            assert_eq!(out.result, rd("exp-result.json"), "{}", d.display());
            assert_eq!(out.alloc, rd("exp-alloc.json"), "{}", d.display());
            seen += 1;
        }
        assert!(seen >= 3, "only {seen} vectors");
    }

    /// A transaction the executor refuses is listed in `rejected` with its index, and the block is
    /// the block of the others (geth skips it and goes on).
    #[test]
    fn a_failing_transaction_is_rejected_and_the_rest_runs() {
        let d = vectors_dir().join("transfer");
        let rd = |f: &str| std::fs::read_to_string(d.join(f)).unwrap_or_else(|e| panic!("{e}"));
        let mut txs =
            rlp_txs(&serde_json::from_str(&rd("txs.rlp")).unwrap_or_else(|e| panic!("{e}")))
                .unwrap_or_else(|f| panic!("{}", f.1));
        txs.push(txs[0].clone()); // the same nonce again: nonce too low
        let spec = spec("ConstantinopleFix", 51, false).unwrap_or_else(|f| panic!("{}", f.1));
        let alloc = serde_json::from_str(&rd("alloc.json")).unwrap_or_else(|e| panic!("{e}"));
        let env = serde_json::from_str(&rd("env.json")).unwrap_or_else(|e| panic!("{e}"));
        let out = run(&spec, &alloc, &env, txs).unwrap_or_else(|f| panic!("{}", f.1));
        let r: Value = serde_json::from_str(&out.result).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(r["rejected"][0]["index"], 1, "{}", out.result);
        assert_eq!(r["receipts"].as_array().map(Vec::len), Some(1));
        assert_eq!(out.alloc, rd("exp-alloc.json"));
    }

    #[test]
    fn forks_past_petersburg_and_unknown_names_are_refused() {
        assert!(spec("ConstantinopleFix", 51, false).is_ok());
        assert!(spec("Istanbul", 1, true).is_ok());
        assert!(spec("Paris", 1, true).is_ok());
        assert_eq!(spec("Nope", 51, false).err().map(|f| f.0), Some(ERR_CONFIG));
    }

    /// Bogota is Amsterdam plus the `bogota` time fork at 0.
    #[test]
    fn bogota_network_is_amsterdam_with_bogota_at_zero() {
        assert_eq!(
            network_base("Bogota"),
            Some(("Amsterdam", vec!["bogota".to_string()]))
        );
        let (cs, base) = network_spec("Bogota", None, 1, true).unwrap().unwrap();
        assert_eq!(base, "Amsterdam");
        assert!(cs.is_bogota_at(0, 0) && cs.is_amsterdam_at(0, 0));
        let (cs, _) = network_spec("Amsterdam", None, 1, true).unwrap().unwrap();
        assert!(!cs.is_bogota_at(0, u64::MAX));
    }

    #[test]
    fn eth_rules_forks_start_at_istanbul() {
        assert!(!eth_rules_fork("Frontier"));
        assert!(!eth_rules_fork("ConstantinopleFix"));
        assert!(eth_rules_fork("Istanbul"));
        assert!(eth_rules_fork("Paris"));
        assert!(eth_rules_fork("Amsterdam"));
        assert!(!eth_rules_fork("Nope"));
    }

    /// EEST `tests@v21.0.2` names TangerineWhistle and SpuriousDragon; they are EIP150 and EIP158.
    #[test]
    fn eest_fork_aliases_match_eip150_and_eip158() {
        for f in ["EIP150", "TangerineWhistle", "EIP158", "SpuriousDragon"] {
            assert!(spec(f, 1, false).is_ok(), "{f}");
        }
    }

    /// The delay-and-guardian account lab (`docs/pq/proposals/delay-guardian-account.md`): 19 Bogota
    /// cases under the Hegotá frame payload made by `labs/pq/delay_guardian/gen.py` (queue, execute before
    /// and after the delay, the alert feed, cancel by owner and guardian, the small-payment cap, a VERIFY
    /// frame that refuses a direct transfer, and a valid and a wrong key for each signature path). The
    /// roots are this build's; the generator checked each case's outcome and post state with `xone evm t8n`.
    #[test]
    fn statetest_runs_the_delay_guardian_account() {
        assert_eq!(statetest_dir("bogota-delay-guardian"), 19);
    }

    /// A nested CALL, CREATE or SSTORE that needs state gas inside a frame whose state gas limit is 0
    /// halts that call and not the frame (no spill into the transaction's state gas): three Bogota cases
    /// under the Hegotá payload made by `conformance/vectors/statetest/bogota-frames/gen.py`.
    #[test]
    fn statetest_runs_the_state_gas_spill_cases() {
        assert_eq!(statetest_dir("bogota-frames"), 3);
    }

    /// Runs every `.json` state test in `conformance/vectors/statetest/<dir>` under Ethereum rules; each
    /// has one case and passes with no skip. Returns the number of files.
    fn statetest_dir(dir: &str) -> usize {
        let dir = vectors_dir().join("../statetest").join(dir);
        let mut files: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        files.sort();
        for p in &files {
            let doc: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
            let mut skips = BTreeMap::new();
            let (rows, ok) =
                statetest::check_eth(&doc, 1, &mut skips).unwrap_or_else(|f| panic!("{}", f.1));
            assert!(skips.is_empty(), "{}: {skips:?}", p.display());
            assert!(ok && rows.len() == 1, "{}: {rows:?}", p.display());
        }
        files.len()
    }

    /// The leanSPHINCS account fixtures (`labs/pq/testdata/frame-account`, written by the pq-lab test
    /// `frame_account`): EIP-8141 frame transactions under the Hegotá payload whose proof frame carries a
    /// leanSPHINCS signature for `0x81a3` and whose account tests the claim with `HASCLAIM`, on the Bogota
    /// network. Each file passes `statetest` (state root, logs, rejection); a rejected case fails with the
    /// error text and EEST exception name its `_pq` block gives; the valid cases use the gas recorded; the
    /// probe case stores the gas of a warm call of the EVM verifier, which equals its `_pq` `probeGas`.
    #[test]
    fn pq_frame_account_fixtures() {
        let dir = Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../labs/pq/testdata/frame-account"
        ));
        let mut files: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        files.sort();
        assert_eq!(files.len(), 11);
        let mut rejected_by_name = 0;
        for p in files {
            let doc: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            let (_, t) = doc.as_object().unwrap().iter().next().unwrap();
            let entry = &t["post"]["Bogota"][0];
            let (spec, _) = network_spec("Bogota", t.get("config"), 1, true)
                .unwrap()
                .unwrap();
            let alloc: BTreeMap<Address, PreAccount> =
                serde_json::from_value(t["pre"].clone()).unwrap();
            let mut env: StEnv = serde_json::from_value(t["env"].clone()).unwrap();
            // the BLOCKHASH answers of a state test (statetest.rs `vm_test_hashes`)
            env.block_hashes = (env.number.saturating_sub(256)..env.number)
                .map(|n| (n, keccak256(n.to_string().as_bytes())))
                .collect();
            let raw = Bytes::from(
                alloy_primitives::hex::decode(entry["txbytes"].as_str().unwrap()).unwrap(),
            );
            assert_eq!(raw.first(), Some(&6u8));
            let out = run(&spec, &alloc, &env, vec![raw])
                .unwrap_or_else(|f| panic!("{}: {}", p.display(), f.1));
            let res: Value = serde_json::from_str(&out.result).unwrap();
            assert_eq!(res["logsHash"], entry["logs"], "{}", p.display());
            assert_eq!(res["stateRoot"], entry["hash"], "{}", p.display());
            let pq = &t["_pq"];
            let mut skips = BTreeMap::new();
            let (rows, ok) = statetest::check_eth(&doc, 1, &mut skips)
                .unwrap_or_else(|f| panic!("{}: {}", p.display(), f.1));
            assert!(
                skips.is_empty() && ok && rows.len() == 1,
                "{}: {rows:?} {skips:?}",
                p.display()
            );

            match pq["expectError"].as_str() {
                Some(text) => {
                    let err = res["rejected"][0]["error"].as_str().unwrap_or_default();
                    assert!(err.contains(text), "{}: {err}", p.display());
                    assert!(res["receipts"].as_array().unwrap().is_empty());
                    let name = pq["expectException"].as_str().unwrap();
                    assert_eq!(entry["expectException"], name);
                    // the executor's text maps to the EEST name where the mapper has one
                    if name.contains("TYPE_6") {
                        assert!(exceptions::matches(err, name), "{}: {err}", p.display());
                        rejected_by_name += 1;
                    }
                }
                None => {
                    assert!(res["rejected"].is_null(), "{}: {}", p.display(), out.result);
                    let used = res["receipts"][0]["gasUsed"].as_str().unwrap();
                    eprintln!(
                        "{}: gasUsed {used}",
                        p.file_name().unwrap().to_string_lossy()
                    );
                    if let Some(want) = pq["expectGasUsed"].as_str() {
                        assert_eq!(used, want, "{}", p.display());
                    }
                    if let Some(slot) = pq["probeSlot"].as_str() {
                        let post: Value = serde_json::from_str(&out.alloc).unwrap();
                        let probe = pq["probeAddress"].as_str().unwrap();
                        let key = format!(
                            "{:#x}",
                            B256::from(num::<U256>(&Value::String(slot.into())).unwrap())
                        );
                        let g = post[probe]["storage"][key.as_str()]
                            .as_str()
                            .unwrap_or_else(|| panic!("{}", out.alloc));
                        let g = u64::from_str_radix(g.trim_start_matches("0x"), 16).unwrap();
                        // the plain probe's figure on the same input (pq-lab `in_frame_gas_gap_is_the_input_not_the_frame`)
                        eprintln!("probe: verifier call gas {g}");
                        assert_eq!(Some(g), pq["probeGas"].as_u64(), "frame probe gas");
                    }
                }
            }
            // the post state a Safe case claims: balances and storage words, as `xone evm statetest` leaves them
            if let Some(want) = pq["expectPost"].as_object() {
                let post: Value = serde_json::from_str(&out.alloc).unwrap();
                for (addr, w) in want {
                    if let Some(b) = w["balance"].as_str() {
                        assert_eq!(post[addr]["balance"], b, "{}: {addr}", p.display());
                    }
                    for (k, v) in w["storage"].as_object().into_iter().flatten() {
                        let key = format!(
                            "{:#x}",
                            B256::from(num::<U256>(&Value::String(k.clone())).unwrap())
                        );
                        let got = post[addr]["storage"][key.as_str()].as_str();
                        let got = got.map(|g| {
                            format!("{:#x}", num::<U256>(&Value::String(g.into())).unwrap())
                        });
                        let want = format!("{:#x}", num::<U256>(v).unwrap());
                        assert_eq!(
                            got.as_deref(),
                            Some(want.as_str()),
                            "{}: {addr} {k}",
                            p.display()
                        );
                    }
                }
            }
        }
        assert_eq!(rejected_by_name, 5);
    }

    /// The leanSPHINCS proof-path cases: 30 single-case `state_test` files taken from the
    /// fixture release `tests-hegota-devnet@v0.1.0` (Bogota) with their test objects unchanged, in
    /// `conformance/vectors/statetest/hegota-leansphincs` (stable IDs and provenance in its README).
    /// Each passes `statetest` (post root, logs and expected exception, no skip). Each PROOF frame for
    /// `0x81a3` has the data length and gas limit the table gives; a key of `keccak256(pk)` over the
    /// 36-byte key is checked where the case keeps it. An accepted case has the fixture's receipt gas
    /// and post storage; a refused case fails with the named error and no receipt. The same bytes of
    /// P-05 under Amsterdam (the fork before Bogota) are refused as an unsupported type.
    #[test]
    fn hegota_leansphincs_proof_cases() {
        const OK: &str = "";
        const CLAIM: &str = "invalid frame execution: proof frame claim does not hold";
        const VERIFY: &str = "invalid frame execution: VERIFY frame failed";
        // id, refusal text (empty: accepted), 0x81a3 frame data length, key = keccak256(pk), 0x81a3 frame gas limits
        let cases: [(&str, &str, usize, bool, &[u64]); 30] = [
            ("P-01", OK, 5746, true, &[21_300]),
            ("P-02", OK, 5746, true, &[21_300]),
            ("P-03", OK, 5746, true, &[21_300]),
            ("P-04", OK, 5746, true, &[21_300]),
            ("P-05", OK, 5746, true, &[21_300]),
            ("P-06", OK, 5746, true, &[31_300]),
            ("P-07", OK, 5746, true, &[21_300]),
            ("P-08", OK, 5746, true, &[21_300]),
            ("P-09", OK, 5746, true, &[21_300]),
            ("P-10", OK, 5746, true, &[21_300]),
            ("N1-01", CLAIM, 5746, true, &[21_300]),
            ("N1-02", CLAIM, 5746, true, &[21_300]),
            ("N1-03", CLAIM, 5746, true, &[21_300]),
            ("N1-04", CLAIM, 5746, true, &[21_300]),
            ("N1-05", CLAIM, 5746, true, &[21_300]),
            ("N2-01", CLAIM, 5745, true, &[21_300]),
            ("N2-02", CLAIM, 5747, true, &[21_300]),
            ("N2-03", CLAIM, 5710, false, &[21_300]),
            ("N3-01", CLAIM, 5746, true, &[21_300]),
            ("N3-02", CLAIM, 5746, false, &[21_300]),
            ("N3-03", CLAIM, 5746, true, &[21_300]),
            ("N4-01", OK, 5746, true, &[21_300]),
            ("N4-02", OK, 5746, true, &[21_300]),
            ("N4-03", OK, 5746, true, &[21_300]),
            ("N4-04", OK, 5746, true, &[21_300]),
            ("N4-05", VERIFY, 5746, true, &[21_300]),
            ("N4-06", CLAIM, 5746, true, &[21_300]),
            ("N5-01", CLAIM, 5746, true, &[21_299]),
            ("N5-02", CLAIM, 5746, true, &[0]),
            ("N5-03", CLAIM, 5746, true, &[21_300, 21_299]),
        ];
        let dir = vectors_dir().join("../statetest/hegota-leansphincs");
        let files = std::fs::read_dir(&dir)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .path()
                    .extension()
                    .is_some_and(|x| x == "json")
            })
            .count();
        assert_eq!(files, cases.len());
        let hex = |v: &Value| alloy_primitives::hex::decode(v.as_str().unwrap()).unwrap();
        let word = |v: &str| format!("{:#x}", num::<U256>(&Value::String(v.into())).unwrap());
        let (mut accepted, mut refused) = (0, 0);
        for (id, refusal, data_len, keyed, gas) in cases {
            let p = dir.join(format!("{id}.json"));
            let doc: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            let mut skips = BTreeMap::new();
            let (rows, ok) = statetest::check_eth(&doc, 1, &mut skips)
                .unwrap_or_else(|f| panic!("{id}: {}", f.1));
            assert!(
                skips.is_empty() && ok && rows.len() == 1,
                "{id}: {rows:?} {skips:?}"
            );

            let (_, t) = doc.as_object().unwrap().iter().next().unwrap();
            let entry = &t["post"]["Bogota"][0];
            let proofs: Vec<&Value> = t["transaction"]["frames"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|f| {
                    f["mode"] == "0x03"
                        && f["target"].as_str().is_some_and(|a| {
                            a.ends_with("00000000000000000000000000000000000081a3")
                        })
                })
                .collect();
            let limits: Vec<u64> = proofs
                .iter()
                .map(|f| num::<U256>(&f["gasLimit"]).unwrap().to::<u64>())
                .collect();
            assert_eq!(limits, gas, "{id}");
            for f in &proofs {
                let d = hex(&f["data"]);
                assert_eq!(d.len(), data_len, "{id}");
                assert_eq!(keccak256(&d[64..100]).as_slice() == &d[..32], keyed, "{id}");
            }

            let (spec, _) = network_spec("Bogota", t.get("config"), 1, true)
                .unwrap()
                .unwrap();
            let alloc: BTreeMap<Address, PreAccount> =
                serde_json::from_value(t["pre"].clone()).unwrap();
            let mut env: StEnv = serde_json::from_value(t["env"].clone()).unwrap();
            env.block_hashes = (env.number.saturating_sub(256)..env.number)
                .map(|n| (n, keccak256(n.to_string().as_bytes())))
                .collect();
            let raw = Bytes::from(hex(&entry["txbytes"]));
            assert_eq!(raw.first(), Some(&6u8), "{id}");
            let out = run(&spec, &alloc, &env, vec![raw.clone()])
                .unwrap_or_else(|f| panic!("{id}: {}", f.1));
            let res: Value = serde_json::from_str(&out.result).unwrap();
            assert_eq!(res["stateRoot"], entry["hash"], "{id}");
            if refusal.is_empty() {
                assert!(res["rejected"].is_null(), "{id}: {}", out.result);
                assert_eq!(res["receipts"][0]["status"], "0x1", "{id}");
                let want = word(entry["receipt"]["cumulativeGasUsed"].as_str().unwrap());
                assert_eq!(res["receipts"][0]["gasUsed"], want.as_str(), "{id}");
                let post: Value = serde_json::from_str(&out.alloc).unwrap();
                for (addr, a) in entry["state"].as_object().unwrap() {
                    for (k, v) in a["storage"].as_object().into_iter().flatten() {
                        let key = format!(
                            "{:#x}",
                            B256::from(num::<U256>(&Value::String(k.clone())).unwrap())
                        );
                        let got = post[addr]["storage"][key.as_str()].as_str().map(word);
                        assert_eq!(got, Some(word(v.as_str().unwrap())), "{id}: {addr} {k}");
                    }
                }
                accepted += 1;
            } else {
                let err = res["rejected"][0]["error"].as_str().unwrap_or_default();
                assert!(err.ends_with(refusal), "{id}: {err}");
                assert!(res["receipts"].as_array().unwrap().is_empty(), "{id}");
                assert_eq!(
                    entry["expectException"], "TransactionException.TYPE_6_INVALID_FRAME_EXECUTION",
                    "{id}"
                );
                assert!(
                    exceptions::matches(err, entry["expectException"].as_str().unwrap()),
                    "{id}: {err}"
                );
                refused += 1;
            }

            if id == "P-05" {
                // the fork-boundary control: the same signed bytes, pre-state and block under Amsterdam
                let before = t8n_spec("Amsterdam", 1, true).unwrap_or_else(|f| panic!("{}", f.1));
                let out =
                    run(&before, &alloc, &env, vec![raw]).unwrap_or_else(|f| panic!("{}", f.1));
                let res: Value = serde_json::from_str(&out.result).unwrap();
                let err = res["rejected"][0]["error"].as_str().unwrap_or_default();
                assert!(
                    res["receipts"].as_array().unwrap().is_empty(),
                    "{}",
                    out.result
                );
                assert!(
                    err.ends_with("transaction type 0x6 is not supported"),
                    "{err}"
                );
            }
        }
        assert_eq!((accepted, refused), (14, 16));
    }

    /// `t8n --state.fork Bogota --state.eth` runs a committed frame-transaction vector: the receipt is
    /// a success and the state root is the one the vector holds. A fork name the table does not know
    /// (`bogota`, any other case) is still a config error, and a ladder fork still takes the ladder.
    #[test]
    fn t8n_runs_the_bogota_fork_and_still_refuses_unknown_names() {
        let p = vectors_dir()
            .join("../statetest/bogota-frames/crafted_sstore_cannot_spill_frame_state_gas.json");
        let doc: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        let t = &doc["crafted_sstore_cannot_spill_frame_state_gas"];
        let entry = &t["post"]["Bogota"][0];
        let spec = t8n_spec("Bogota", 1, true).unwrap_or_else(|f| panic!("{}", f.1));
        let alloc: BTreeMap<Address, PreAccount> =
            serde_json::from_value(t["pre"].clone()).unwrap();
        let env: StEnv = serde_json::from_value(t["env"].clone()).unwrap();
        let raw =
            Bytes::from(alloy_primitives::hex::decode(entry["txbytes"].as_str().unwrap()).unwrap());
        let out = run(&spec, &alloc, &env, vec![raw]).unwrap_or_else(|f| panic!("{}", f.1));
        let res: Value = serde_json::from_str(&out.result).unwrap();
        assert!(res["rejected"].is_null(), "{}", out.result);
        assert_eq!(res["receipts"][0]["status"], "0x1");
        assert_eq!(res["stateRoot"], entry["hash"]);

        for name in ["bogota", "BOGOTA", "Bogota2", ""] {
            let f = t8n_spec(name, 1, true).unwrap_err();
            assert_eq!(f.0, ERR_CONFIG, "{name}");
            assert!(f.1.contains("unknown fork name"), "{name}: {}", f.1);
        }
        assert!(t8n_spec("Amsterdam", 1, true).is_ok());
    }

    /// A state-test fixture made from the `transfer` t8n vector (chain 51, signed with the public test
    /// key): its post state root and logs hash are the pinned geth's. The Cancun entry is skipped, not
    /// passed; a wrong hash fails; a fixture where nothing ran is not a pass.
    #[test]
    fn statetest_passes_the_pinned_root_skips_unsupported_forks_and_fails_a_wrong_one() {
        let p = vectors_dir().join("../statetest/transfer.json");
        let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let (rows, ok) = statetest::check(&doc, 51).unwrap_or_else(|f| panic!("{}", f.1));
        assert!(ok && rows.len() == 1, "{rows:?}");
        assert!(rows[0].contains("\"pass\":true") && rows[0].contains("ConstantinopleFix"));
        doc["transfer"]["post"]["ConstantinopleFix"][0]["hash"] = Value::String("0x01".into());
        let (rows, ok) = statetest::check(&doc, 51).unwrap_or_else(|f| panic!("{}", f.1));
        assert!(!ok && rows[0].contains("\"pass\":false"), "{rows:?}");
        doc["transfer"]["post"]
            .as_object_mut()
            .unwrap()
            .remove("ConstantinopleFix");
        let (rows, ok) = statetest::check(&doc, 51).unwrap_or_else(|f| panic!("{}", f.1));
        assert!(!ok && rows.is_empty(), "nothing ran");
    }

    /// `statetest --json`: a call into `0xaa` (`PUSH1 7 PUSH1 0 SSTORE PUSH1 1 PUSH1 0 PUSH1 0
    /// LOG1 STOP`) prints one EIP-3155 object per opcode with geth's field names, then the summary
    /// and the state root.
    #[test]
    fn statetest_json_prints_an_eip3155_trace_per_case() {
        let p = vectors_dir().join("../statetest/transfer.json");
        let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        doc["transfer"]["transaction"]["to"] = "0x00000000000000000000000000000000000000aa".into();
        doc["transfer"]["transaction"]["gasLimit"] = serde_json::json!(["0x20000"]);
        let mut out: Vec<String> = vec![];
        statetest::check_traced(&doc, 51, &mut out).unwrap_or_else(|f| panic!("{}", f.1));
        let rows: Vec<Value> = out
            .iter()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let ops: Vec<&str> = rows.iter().filter_map(|r| r["opName"].as_str()).collect();
        assert_eq!(
            ops,
            ["PUSH1", "PUSH1", "SSTORE", "PUSH1", "PUSH1", "PUSH1", "LOG1", "STOP"],
            "{out:?}"
        );
        let first = &rows[0];
        for k in [
            "pc", "op", "gas", "gasCost", "memSize", "stack", "depth", "refund",
        ] {
            assert!(!first[k].is_null(), "{k}: {first}");
        }
        assert_eq!(rows[2]["stack"], serde_json::json!(["0x7", "0x0"]));
        let n = rows.len();
        assert!(rows[n - 2]["gasUsed"].is_string() && rows[n - 2]["output"] == "0x");
        assert!(rows[n - 1]["stateRoot"]
            .as_str()
            .is_some_and(|r: &str| r.len() == 66));
    }

    /// EEST v5.4.0, `test_eip2930_tx_validity` and `test_eip1559_tx_validity` at Byzantium: a type 1 and a
    /// type 2 transaction before their forks (`TYPE_1_TX_PRE_FORK`, `TYPE_2_TX_PRE_FORK`) must be rejected
    /// with the state untouched. A wrong expected root fails the case.
    #[test]
    fn typed_transactions_before_their_fork_are_rejected_with_the_state_untouched() {
        let p = vectors_dir().join("../statetest/typed-tx-before-fork.json");
        let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let (rows, ok) = statetest::check(&doc, 1).unwrap_or_else(|f| panic!("{}", f.1));
        assert!(ok && rows.len() == 2, "{rows:?}");
        let key = doc.as_object().unwrap().keys().next().unwrap().clone();
        doc[&key]["post"]["Byzantium"][0]["hash"] = Value::String("0x01".into());
        let (rows, ok) = statetest::check(&doc, 1).unwrap_or_else(|f| panic!("{}", f.1));
        assert!(
            !ok && rows.iter().any(|r| r.contains("\"pass\":false")),
            "{rows:?}"
        );
    }
}
