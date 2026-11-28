//! `xone evm t9n <file|dir>` (#2632, geth `evm transaction` / `t9n`): runs EEST `transaction_tests`
//! fixtures. For each fixture and fork the bytes are decoded, the sender recovered, the hash and
//! the intrinsic gas computed and the fork's validity rules applied; the result must match the
//! fixture's `hash`, `sender` and `intrinsicGas`, or the fixture's `exception` must be raised.
//! Prints one JSON row per case on stdout and `N case(s) run, P passed, F failed` on stderr.

use std::collections::BTreeMap;
use std::process::ExitCode;

use alloy_primitives::{keccak256, Address, B256};
use clap::ArgMatches;
use serde_json::{json, Value};

use super::{arg, num, spec, Fail, ERR_CONFIG, ERR_IO, LADDER};

pub fn t9n(m: &ArgMatches) -> ExitCode {
    match go(m) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(Fail(code, msg)) => {
            eprintln!("xone evm t9n: {msg}");
            ExitCode::from(code)
        }
    }
}

/// What this build says about one transaction under one fork.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Valid {
        hash: B256,
        sender: Address,
        intrinsic: u64,
    },
    Invalid(String),
}

/// The ladder index of `fork`, or of the ladder fork a network builds on (#2977: Bogota is
/// Amsterdam plus the `bogota` time fork).
fn at(fork: &str) -> Option<usize> {
    let base = super::network_base(fork).map_or(fork, |(b, _)| b);
    LADDER.iter().position(|(n, _)| *n == base)
}

fn since(fork: &str, first: &str) -> bool {
    matches!((at(fork), at(first)), (Some(a), Some(b)) if a >= b)
}

/// EIP-7825 (Osaka): the most gas one transaction may ask for.
const TX_GAS_CAP: u64 = 1 << 24;
/// EIP-3860 (Shanghai): the largest init code.
const MAX_INITCODE: usize = 2 * 24_576;

/// Decode, recover and check `raw` as `fork` (Ethereum rules) with chain id `chain_id`.
pub fn check(raw: &[u8], fork: &str, chain_id: u64) -> Result<Verdict, Fail> {
    let cs = if LADDER.iter().any(|(n, _)| *n == fork) {
        spec(fork, chain_id, true)?
    } else {
        super::network_spec(fork, None, chain_id, true)?
            .ok_or_else(|| Fail(ERR_CONFIG, format!("fork {fork} not in this build")))?
            .0
    };
    let bad = |s: &str| Ok(Verdict::Invalid(s.to_owned()));
    let t = match xone_executor::tx::decode(raw, chain_id) {
        Ok(t) => t,
        Err(e) => return Ok(Verdict::Invalid(e.to_string())),
    };
    let need = match t.ty {
        0 => "Frontier",
        1 => "Berlin",
        2 => "London",
        3 => "Cancun",
        4 => "Prague",
        6 if cs.is_bogota_at(0, 0) => "Amsterdam",
        6 => return bad("transaction type not supported by the fork"),
        _ => return bad("unknown transaction type"),
    };
    if !since(fork, need) {
        return bad("transaction type not supported by the fork");
    }
    // EIP-8141: the frame transaction's own static checks (fees, gas, frames) and intrinsic cost;
    // the sender is the transaction's own field. The reported intrinsic gas leaves out the EIP-8250
    // nonce keys (their access cost and their bytes), as the fixtures do; the gas cap counts them.
    if let Some(f) = &t.frame {
        if let Err(e) = xone_evm::frame::validate(f) {
            return Ok(Verdict::Invalid(e.to_string()));
        }
        let unkeyed = xone_evm::frame::FrameTx {
            nonce_keys: vec![],
            ..(**f).clone()
        };
        return Ok(Verdict::Valid {
            hash: keccak256(raw),
            sender: f.sender,
            intrinsic: xone_evm::frame::intrinsic(&unkeyed).execution,
        });
    }
    if t.ty == 0 && t.chain_id.is_some() && !since(fork, "EIP158") {
        return bad("EIP-155 signature before Spurious Dragon");
    }
    if t.priority_fee.is_some_and(|p| p > t.gas_price) {
        return bad("max priority fee per gas higher than max fee per gas");
    }
    let create = t.to.is_none();
    if create && since(fork, "Shanghai") && t.data.len() > MAX_INITCODE {
        return bad("max initcode size exceeded");
    }
    if since(fork, "Osaka") && t.gas > TX_GAS_CAP {
        return bad("transaction gas limit too high");
    }
    if t.ty == 3 && t.blob_hashes.is_empty() {
        return bad("blob transaction without blobs");
    }
    if t.ty == 4 && t.authorizations.is_empty() {
        return bad("set code transaction without authorizations");
    }
    let rules = xone_evm::spec::rules_at(&cs, 1, 1, alloy_primitives::U256::ZERO)
        .map_err(|e| Fail(ERR_CONFIG, format!("{fork}: {e}")))?;
    let storages: usize = t.access_list.iter().map(|i| i.keys.len()).sum();
    let n = |x: usize| u64::try_from(x).unwrap_or(u64::MAX);
    let info = xone_evm::gas::eip2780(&rules, t.value, t.to == Some(t.from));
    let (intrinsic, floor) = xone_evm::gas::IntrinsicTables::new(&rules).of_auth(
        &t.data,
        create,
        n(t.access_list.len()),
        n(storages),
        n(t.authorizations.len()),
        info,
    );
    if t.gas < intrinsic {
        return bad("intrinsic gas too low");
    }
    if since(fork, "Prague") && t.gas < floor {
        return bad("insufficient gas for floor data gas cost");
    }
    Ok(Verdict::Valid {
        hash: keccak256(raw),
        sender: t.from,
        intrinsic,
    })
}

/// One fixture document: `(name, fork, pass, why)` per case; forks this build does not name are skipped.
pub fn run_doc(
    doc: &Value,
    chain_id: u64,
    skips: &mut BTreeMap<String, usize>,
) -> Vec<(String, String, bool, String)> {
    let mut rows = vec![];
    let Some(cases) = doc.as_object() else {
        return rows;
    };
    for (name, case) in cases {
        let raw = case["txbytes"]
            .as_str()
            .and_then(|s| alloy_primitives::hex::decode(s).ok());
        let Some(raw) = raw else {
            *skips.entry("txbytes is not hex".into()).or_default() += 1;
            continue;
        };
        let Some(results) = case["result"].as_object() else {
            continue;
        };
        for (fork, want) in results {
            if at(fork).is_none() {
                *skips
                    .entry(format!("fork {fork} not in this build"))
                    .or_default() += 1;
                continue;
            }
            let got = match check(&raw, fork, chain_id) {
                Ok(v) => v,
                Err(Fail(_, why)) => {
                    *skips.entry(why).or_default() += 1;
                    continue;
                }
            };
            let expect_err = want.get("exception").and_then(Value::as_str);
            let (pass, why) = match (&got, expect_err) {
                (Verdict::Invalid(_), Some(_)) => (true, String::new()),
                (Verdict::Invalid(e), None) => (false, format!("refused: {e}")),
                (Verdict::Valid { .. }, Some(x)) => (false, format!("accepted, want {x}")),
                (
                    Verdict::Valid {
                        hash,
                        sender,
                        intrinsic,
                    },
                    None,
                ) => {
                    let wh = want["hash"].as_str().and_then(|s| s.parse::<B256>().ok());
                    let ws = want["sender"]
                        .as_str()
                        .and_then(|s| s.parse::<Address>().ok());
                    let wg: Option<u64> = want.get("intrinsicGas").and_then(num);
                    let mut why = vec![];
                    if wh.is_some_and(|w| w != *hash) {
                        why.push(format!("hash {hash:#x}"));
                    }
                    if ws.is_some_and(|w| w != *sender) {
                        why.push(format!("sender {sender:#x}"));
                    }
                    if wg.is_some_and(|w| w != *intrinsic) {
                        why.push(format!(
                            "intrinsic gas {intrinsic}, want {}",
                            wg.unwrap_or_default()
                        ));
                    }
                    (why.is_empty(), why.join("; "))
                }
            };
            rows.push((name.clone(), fork.clone(), pass, why));
        }
    }
    rows
}

fn go(m: &ArgMatches) -> Result<bool, Fail> {
    let path = arg(m, "file", "");
    let chain_id: u64 = num(&Value::String(arg(m, "state.chainid", "1").into()))
        .ok_or_else(|| Fail(ERR_CONFIG, "--state.chainid: not a number".into()))?;
    let mut files = vec![];
    super::statetest::collect(std::path::Path::new(path), &mut files)
        .map_err(|e| Fail(ERR_IO, format!("{path}: {e}")))?;
    files.sort();
    let (mut skips, mut out) = (BTreeMap::new(), vec![]);
    let (mut ran, mut failed) = (0usize, 0usize);
    for f in &files {
        let doc: Value = match std::fs::read_to_string(f)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
        {
            Some(d) => d,
            None => {
                *skips.entry("unreadable fixture file".into()).or_default() += 1;
                continue;
            }
        };
        for (name, fork, pass, why) in run_doc(&doc, chain_id, &mut skips) {
            ran += 1;
            failed += usize::from(!pass);
            out.push(json!({"name": format!("{name}[{fork}]"), "pass": pass, "error": why}));
        }
    }
    println!("{}", Value::Array(out));
    for (why, n) in &skips {
        eprintln!("skipped {n}: {why}");
    }
    eprintln!(
        "{ran} case(s) run, {} passed, {failed} failed",
        ran - failed
    );
    Ok(failed == 0 && ran > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// GAP-1312: a type 0x06 frame transaction (from `tests-bogota-devnet@v2.0.0`
    /// `eip8141_frame_transactions/frame_transactions/approve_inside_staticcall`) is valid under
    /// Bogota with its own sender field, and not a known type before it.
    #[test]
    fn frame_transactions_need_bogota() {
        let raw = alloy_primitives::hex::decode("06f84901c001947667a9226d3e3a3e32e569167bffa76692b3bbbde3e28003947667a9226d3e3a3e32e569167bffa76692b3bbbdc883061a8083061a808001c0ca880de0b6b3a764000080c0").unwrap();
        let sender: Address = "0x7667a9226d3e3a3e32e569167bffa76692b3bbbd"
            .parse()
            .unwrap();
        match check(&raw, "Bogota", 1).unwrap_or_else(|f| panic!("{}", f.1)) {
            Verdict::Valid { sender: s, .. } => assert_eq!(s, sender),
            v => panic!("{v:?}"),
        }
        assert!(matches!(
            check(&raw, "Amsterdam", 1),
            Ok(Verdict::Invalid(_))
        ));
    }

    /// `test_gas_limit_cap_counts_keyed_nonce_access[at_cap-standard]` (tests-bogota-devnet@v2.0.0):
    /// 16 nonce keys; the reported intrinsic gas (0x30db) leaves them out.
    #[test]
    fn frame_intrinsic_leaves_out_nonce_keys() {
        let raw = alloy_primitives::hex::decode("06f84501d00102030405060708090a0b0c0d0e0f1080942129976602d58c0b4bd97278eb25aeeec63a7e17cfce010380c883fcd9e58317e8008080c0ca880de0b6b3a764000080c0").unwrap();
        match check(&raw, "Bogota", 1).unwrap_or_else(|f| panic!("{}", f.1)) {
            Verdict::Valid { intrinsic, .. } => assert_eq!(intrinsic, 0x30db),
            v => panic!("{v:?}"),
        }
    }

    /// A legacy EIP-155 transfer signed for chain 1 (EIP-155 example), on several forks.
    const RAW: &str = "f86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83";

    #[test]
    fn eip155_example_per_fork() {
        let raw = alloy_primitives::hex::decode(RAW).unwrap();
        let Verdict::Valid {
            sender,
            intrinsic,
            hash,
        } = check(&raw, "Prague", 1).unwrap()
        else {
            panic!("refused")
        };
        assert_eq!(
            sender,
            "0x9d8a62f656a8d1615c1294fd71e9cfb3e4855a4f"
                .parse::<Address>()
                .unwrap()
        );
        assert_eq!(intrinsic, 21_000);
        assert_eq!(hash, keccak256(&raw));
        assert!(matches!(
            check(&raw, "Homestead", 1).unwrap(),
            Verdict::Invalid(_)
        ));
        let doc = json!({"t": {"txbytes": format!("0x{RAW}"), "result": {
            "Prague": {"hash": format!("{hash:#x}"), "sender": format!("{sender:#x}"), "intrinsicGas": "0x5208"},
            "Homestead": {"exception": "TransactionException.TYPE_NOT_SUPPORTED"},
            "Nope": {"exception": "x"}}}});
        let mut skips = BTreeMap::new();
        let rows = run_doc(&doc, 1, &mut skips);
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.2), "{rows:?}");
        assert_eq!(skips.len(), 1);
    }
}
