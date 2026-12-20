//! Compare an own-state replay against a public JSON-RPC endpoint.
//!
//! Public XDC archives may serve historical `eth_getBlockByNumber` and
//! `eth_getBalance` while refusing `eth_getProof`, `debug_getRawBlock` and
//! `debug_traceBlockByNumber`. This module uses only the methods those
//! endpoints have been seen to answer. A match is not a substitute for the
//! K11 archive gate: it cannot reconstruct raw blocks, seed a mid-chain
//! pivot, or cover net2040 (no public RPC).

use crate::{
    cache::{self, Block},
    replay::{self, Opts, Report},
};
use alloy_primitives::{Address, U256};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
use xone_chainspec::Network;
use xone_primitives::Header;
use xone_state::{system_contracts::validator_0x88, FlatRead};
use xone_sweep::fetch::Rpc;

/// One sampled block: the cache header (already checked by the own-state
/// replay) versus the public node's `eth_getBlockByNumber` and, when asked,
/// `eth_getBalance` of an account against the runner's state after that block.
#[derive(Debug, Clone, Default)]
pub struct Sample {
    pub number: u64,
    pub header_mismatches: Vec<String>,
    pub balance_mismatches: Vec<String>,
    pub rpc_error: Option<String>,
}

#[derive(Debug)]
pub struct CompareReport {
    pub client_version: String,
    pub chain_id: String,
    pub head: u64,
    pub replay: Report,
    pub samples: Vec<Sample>,
    pub requests: u64,
}

impl CompareReport {
    pub fn header_mismatches(&self) -> u64 {
        self.samples
            .iter()
            .map(|s| s.header_mismatches.len() as u64)
            .sum()
    }

    pub fn balance_mismatches(&self) -> u64 {
        self.samples
            .iter()
            .map(|s| s.balance_mismatches.len() as u64)
            .sum()
    }

    pub fn rpc_errors(&self) -> u64 {
        self.samples
            .iter()
            .filter(|s| s.rpc_error.is_some())
            .count() as u64
    }
}

/// Blocks to query: `0`, `1`, `16` (the first Apothem sign transaction), every
/// `every`th block, and `to`. `every == 0` means only the fixed set plus `to`.
pub fn sample_numbers(to: u64, every: u64) -> Vec<u64> {
    let mut s = BTreeSet::from([0, 1, 16.min(to), to]);
    if every != 0 {
        let mut n = every;
        while n < to {
            s.insert(n);
            n = n.saturating_add(every);
            if n == 0 {
                break;
            }
        }
    }
    s.into_iter().filter(|n| *n <= to).collect()
}

/// Replay `1..=to` on own state from `source`, then compare the sampled headers
/// and the validator-contract (`0x88`) balance with `rpc`.
pub fn compare(
    net: Network,
    source: &Path,
    to: u64,
    every: u64,
    account: Address,
    rpc: &mut Rpc,
) -> Result<CompareReport, String> {
    let blocks = cache::decode_limit(
        source,
        usize::try_from(to).map_err(|e| e.to_string())? + 1,
        0,
    )?;
    if blocks.first().map(|b| b.n) != Some(0) {
        return Err("the cache must start at block 0".into());
    }
    if blocks.last().map(|b| b.n) != Some(to) {
        return Err(format!(
            "the cache ends at {:?}, need block {to}",
            blocks.last().map(|b| b.n)
        ));
    }

    let ident = rpc.batch(vec![
        ("web3_clientVersion", json!([])),
        ("eth_chainId", json!([])),
        ("eth_blockNumber", json!([])),
    ])?;
    rpc_ok(&ident[0], "web3_clientVersion")?;
    rpc_ok(&ident[1], "eth_chainId")?;
    rpc_ok(&ident[2], "eth_blockNumber")?;
    let client_version = ident[0]["result"].as_str().unwrap_or("").to_string();
    let chain_id = ident[1]["result"].as_str().unwrap_or("").to_string();
    let head = xone_sweep::fetch::hex_u64(&ident[2]["result"]);
    let want = format!("{:#x}", net.spec().chain_id);
    if !chain_id.is_empty() && !same_qty(&chain_id, &want) {
        return Err(format!(
            "the endpoint chain id is {chain_id}, {} is {want}",
            net.name()
        ));
    }

    let spec = net.spec();
    let opts = Opts {
        to,
        state_dir: None,
        every: 0,
        resume: false,
        keep: true,
        progress: 0,
        gap_offset: 0,
        dump_state: None,
        exec_diff: false,
        exec_trace: false,
    };
    let replay = replay::run(net, &spec, &blocks, &opts)?;

    let numbers = sample_numbers(to, every);
    let local = local_balances(&spec, net, &blocks, &replay, account, &numbers)?;
    let mut samples = Vec::new();
    for n in numbers {
        samples.push(sample_one(
            rpc,
            at(&blocks, n)?,
            n,
            account,
            local.get(&n).copied(),
        ));
    }
    Ok(CompareReport {
        client_version,
        chain_id,
        head,
        replay,
        samples,
        requests: rpc.requests,
    })
}

fn at(blocks: &[Block], n: u64) -> Result<&Block, String> {
    blocks
        .iter()
        .find(|b| b.n == n)
        .ok_or_else(|| format!("block {n} is not in the cache"))
}

/// Post-state balance of `account` at each sampled block, from the runner's
/// own diffs (genesis, then each executed block).
fn local_balances(
    spec: &xone_chainspec::ChainSpec,
    net: Network,
    blocks: &[Block],
    report: &Report,
    account: Address,
    numbers: &[u64],
) -> Result<BTreeMap<u64, U256>, String> {
    let want: BTreeSet<u64> = numbers.iter().copied().collect();
    let (mut flat, _codes, _g) = replay::genesis(net, spec)?;
    let mut out = BTreeMap::new();
    let read = |flat: &xone_state::MemFlat, n: u64, out: &mut BTreeMap<u64, U256>| {
        if want.contains(&n) {
            let v = flat
                .account(account)
                .and_then(|a| a.balance.to_u256())
                .unwrap_or(U256::ZERO);
            out.insert(n, v);
        }
    };
    read(&flat, 0, &mut out);
    for x in &report.executed {
        x.diff.apply(&mut flat).map_err(|e| e.to_string())?;
        read(&flat, x.number, &mut out);
    }
    let _ = blocks;
    Ok(out)
}

fn sample_one(
    rpc: &mut Rpc,
    block: &Block,
    n: u64,
    account: Address,
    local: Option<U256>,
) -> Sample {
    let mut s = Sample {
        number: n,
        ..Sample::default()
    };
    let tag = format!("{n:#x}");
    let answers = match rpc.batch(vec![
        ("eth_getBlockByNumber", json!([tag, false])),
        ("eth_getBalance", json!([format!("{account:#x}"), tag])),
    ]) {
        Ok(a) => a,
        Err(e) => {
            s.rpc_error = Some(e);
            return s;
        }
    };
    match rpc_ok(&answers[0], "eth_getBlockByNumber") {
        Ok(()) => match &answers[0]["result"] {
            Value::Null => s.header_mismatches.push("block: null result".into()),
            Value::Object(_) => {
                s.header_mismatches =
                    header_diffs(&block.header, block.archive_hash, &answers[0]["result"]);
            }
            other => s
                .header_mismatches
                .push(format!("block: unexpected result {other}")),
        },
        Err(e) => s.rpc_error = Some(e),
    }
    match rpc_ok(&answers[1], "eth_getBalance") {
        Ok(()) => {
            let remote = match answers[1]["result"].as_str() {
                Some(h) => match parse_qty(h) {
                    Ok(v) => v,
                    Err(e) => {
                        s.balance_mismatches.push(e);
                        return s;
                    }
                },
                None => {
                    s.balance_mismatches
                        .push("balance: result is not a hex string".into());
                    return s;
                }
            };
            if let Some(local) = local {
                if local != remote {
                    s.balance_mismatches.push(format!(
                        "eth_getBalance {account:#x}: local {local:#x}, rpc {remote:#x}"
                    ));
                }
            }
        }
        Err(e) => {
            // Keep a header comparison even when historical state is missing.
            if s.rpc_error.is_none() {
                s.balance_mismatches.push(e);
            }
        }
    }
    s
}

/// Fields the public node is expected to match: hash, parent, stateRoot,
/// receiptsRoot, transactionsRoot, gasUsed, logsBloom.
pub fn header_diffs(
    header: &Header,
    archive_hash: Option<alloy_primitives::B256>,
    rpc: &Value,
) -> Vec<String> {
    let mut out = Vec::new();
    let hash = header.hash();
    check_hex(&mut out, "hash", &format!("{hash:#x}"), &rpc["hash"]);
    if let Some(h) = archive_hash {
        // The cache's archive hash, when present, must also equal the public hash.
        if !rpc["hash"]
            .as_str()
            .is_some_and(|r| rpc_hex_eq(&format!("{h:#x}"), r))
        {
            out.push(format!("archive_hash: cache {h:#x}, rpc {}", rpc["hash"]));
        }
    }
    check_hex(
        &mut out,
        "parentHash",
        &format!("{:#x}", header.parent_hash),
        &rpc["parentHash"],
    );
    check_hex(
        &mut out,
        "stateRoot",
        &format!("{:#x}", header.state_root),
        &rpc["stateRoot"],
    );
    check_hex(
        &mut out,
        "receiptsRoot",
        &format!("{:#x}", header.receipt_root),
        &rpc["receiptsRoot"],
    );
    check_hex(
        &mut out,
        "transactionsRoot",
        &format!("{:#x}", header.tx_root),
        &rpc["transactionsRoot"],
    );
    check_qty(&mut out, "gasUsed", header.gas_used, &rpc["gasUsed"]);
    check_hex(
        &mut out,
        "logsBloom",
        &format!("{:#x}", header.bloom),
        &rpc["logsBloom"],
    );
    out
}

fn rpc_ok(ans: &Value, method: &str) -> Result<(), String> {
    if let Some(err) = ans.get("error") {
        if !err.is_null() {
            return Err(format!("{method}: {err}"));
        }
    }
    Ok(())
}

fn check_hex(out: &mut Vec<String>, field: &str, local: &str, rpc: &Value) {
    match rpc.as_str() {
        Some(r) if rpc_hex_eq(local, r) => {}
        Some(r) => out.push(format!("{field}: local {local}, rpc {r}")),
        None => out.push(format!("{field}: missing on the rpc")),
    }
}

fn check_qty(out: &mut Vec<String>, field: &str, local: u64, rpc: &Value) {
    match rpc.as_str() {
        Some(r) => match parse_qty(r) {
            Ok(v) if v == U256::from(local) => {}
            Ok(v) => out.push(format!("{field}: local {local:#x}, rpc {v:#x}")),
            Err(e) => out.push(format!("{field}: {e}")),
        },
        None => out.push(format!("{field}: missing on the rpc")),
    }
}

fn rpc_hex_eq(a: &str, b: &str) -> bool {
    let na = a.trim().trim_start_matches("0x").trim_start_matches("0X");
    let nb = b.trim().trim_start_matches("0x").trim_start_matches("0X");
    na.eq_ignore_ascii_case(nb)
}

fn same_qty(a: &str, b: &str) -> bool {
    match (parse_qty(a), parse_qty(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => rpc_hex_eq(a, b),
    }
}

fn parse_qty(s: &str) -> Result<U256, String> {
    let s = s.trim();
    if s.is_empty() || s == "0x" || s == "0X" {
        return Ok(U256::ZERO);
    }
    s.parse::<U256>()
        .map_err(|e| format!("not a quantity {s}: {e}"))
}

/// Default account compared with `eth_getBalance`: the validator contract.
pub fn default_account() -> Address {
    validator_0x88::ADDRESS
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Bloom, Bytes, B256, B64, U256};
    use xone_primitives::{BlockNonce, Header};

    fn header() -> Header {
        Header {
            parent_hash: B256::from([1u8; 32]),
            state_root: B256::from([2u8; 32]),
            tx_root: B256::from([3u8; 32]),
            receipt_root: B256::from([4u8; 32]),
            bloom: Bloom::ZERO,
            gas_used: 0x1a426,
            number: 16,
            nonce: BlockNonce(B64::ZERO),
            extra_data: Bytes::new(),
            ..Header::default()
        }
    }

    fn rpc_of(h: &Header) -> Value {
        json!({
            "hash": format!("{:#x}", h.hash()),
            "parentHash": format!("{:#x}", h.parent_hash),
            "stateRoot": format!("{:#x}", h.state_root),
            "transactionsRoot": format!("{:#X}", h.tx_root), // mixed case must still match
            "receiptsRoot": format!("{:#x}", h.receipt_root),
            "gasUsed": "0x1a426",
            "logsBloom": format!("{:#x}", h.bloom),
        })
    }

    #[test]
    fn a_matching_header_has_no_diff() {
        let h = header();
        assert!(header_diffs(&h, None, &rpc_of(&h)).is_empty());
    }

    #[test]
    fn a_gas_used_quantity_matches_without_leading_zeros() {
        let h = header();
        let mut v = rpc_of(&h);
        v["gasUsed"] = json!("0x0001a426");
        assert!(header_diffs(&h, None, &v).is_empty());
    }

    #[test]
    fn a_wrong_state_root_is_a_diff() {
        let h = header();
        let mut v = rpc_of(&h);
        v["stateRoot"] = json!(format!("{:#x}", B256::from([9u8; 32])));
        let d = header_diffs(&h, None, &v);
        assert_eq!(d.len(), 1, "{d:?}");
        assert!(d[0].starts_with("stateRoot:"), "{d:?}");
    }

    #[test]
    fn sample_numbers_include_the_sign_block_and_the_tip() {
        assert_eq!(sample_numbers(1800, 100), {
            let mut v = vec![0, 1, 16];
            v.extend((100..=1800).step_by(100));
            v
        });
        assert_eq!(sample_numbers(10, 0), vec![0, 1, 10]);
        assert_eq!(sample_numbers(16, 0), vec![0, 1, 16]);
    }

    #[test]
    fn quantities_compare_numerically() {
        assert!(same_qty("0x33", "0x0033"));
        assert!(same_qty("0x0", "0x0"));
        assert_eq!(parse_qty("0x").unwrap(), U256::ZERO);
        assert_eq!(
            parse_qty("0x18d0bf423c03d8de000000").unwrap(),
            "0x18d0bf423c03d8de000000".parse::<U256>().unwrap()
        );
    }
}
