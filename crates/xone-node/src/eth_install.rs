//! An Ethereum-rules datadir anchored at a pivot block from state rows (#1496, #1509): the one
//! install of `--syncmode snap --snap.beacon` (rows from snap/1) and of `xone init-state` (rows
//! from a JSONL state dump). The rows go through `snapshot::install`, so the store checks
//! their root against the pivot header before it writes anything.

use std::{collections::BTreeMap, io::BufRead, path::Path};

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use xone_chainspec::ChainSpec;
use xone_primitives::Header;
use xone_state::Account;
use xone_sync::{
    bootstrap::{manifest::Side, Anchor, Provenance, FORMAT_VERSION},
    store::{Install, Record, StateRows},
};

use crate::{
    services::{core::RETENTION, store},
    snapshot::InstallError,
};

/// A pivot block of an Ethereum network with its state.
pub struct EthPivot {
    /// The pivot block, its body and receipts (checked against its header by the caller).
    pub record: Record,
    /// Consecutive headers that end at the pivot (at least the pivot header).
    pub window: Vec<Header>,
    pub rows: StateRows,
    /// Preimages of hashed keys in `rows` (kept only when they hash to their key).
    pub preimages: Vec<(B256, Bytes)>,
    pub codes: BTreeMap<B256, Bytes>,
    /// The total difficulty at the pivot when known, else zero.
    pub td: U256,
}

/// The anchor of an Ethereum pivot: no XDPoS provenance, the pivot named by the source that
/// trusted it (a consensus client's finalized block, or the operator's state dump).
pub fn eth_anchor(spec: &ChainSpec, top: &Header, now: u64) -> Anchor {
    Anchor {
        version: FORMAT_VERSION,
        chain_id: spec.chain_id,
        genesis_hash: spec.genesis_hash,
        number: top.number,
        hash: top.hash(),
        state_root: top.state_root,
        created_at: now,
        max_age: 0,
        provenance: Provenance {
            switch_number: 0,
            switch_hash: B256::ZERO,
            validators: vec![],
        },
        headers: vec![],
    }
}

fn io(e: impl std::fmt::Display) -> InstallError {
    InstallError::Io(e.to_string())
}

/// Writes `p` into the empty store directory `dir` (`<datadir>/xone`). Every code an account
/// names must be in `p.codes`, and every code must hash to its key.
pub fn install_eth(
    dir: &Path,
    spec: &ChainSpec,
    disk_state: bool,
    p: EthPivot,
    now: u64,
) -> Result<(), InstallError> {
    if !spec.ethereum_rules {
        return Err(io("an Ethereum pivot needs an Ethereum network (--chain)"));
    }
    if let Some((h, _)) = p.codes.iter().find(|(h, c)| keccak256(c) != **h) {
        return Err(io(format!("code {h} does not hash to its key")));
    }
    if let Some((a, x)) = p
        .rows
        .accounts
        .iter()
        .find(|(_, x)| x.code_hash != KECCAK256_EMPTY && !p.codes.contains_key(&x.code_hash))
    {
        return Err(io(format!(
            "account {a} names code {} that the state does not hold",
            x.code_hash
        )));
    }
    let top = p.record.block.header.clone();
    std::fs::create_dir_all(dir).map_err(io)?;
    let mut st = store::open(dir, RETENTION, None, disk_state).map_err(io)?;
    let side = Side {
        codes: p.codes,
        ..Side::default()
    };
    let install = Install {
        anchor: Bytes::from(eth_anchor(spec, &top, now).encode()),
        headers: p.window,
        records: vec![p.record],
        state: p.rows,
        preimages: p.preimages,
        retention: RETENTION,
        rows_in_tables: false,
    };
    crate::snapshot::install(dir, &mut st, top.number, top.hash(), p.td, &side, install)
}

/// A state dump in JSONL (geth `dump --iterative`, reth `init-state`): a first line
/// `{"root": "0x…"}`, then one account per line with `balance` (decimal or 0x hex), `nonce`,
/// `code` (optional hex) and `storage` (optional, plain slot to value, both hex), named by
/// `address`, or by `key` (the keccak of the address) when the dump has no preimage.
pub struct StateDump {
    pub root: B256,
    pub rows: StateRows,
    pub preimages: Vec<(B256, Bytes)>,
    pub codes: BTreeMap<B256, Bytes>,
}

fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    alloy_primitives::hex::decode(s).map_err(|e| format!("{s}: {e}"))
}

fn word(s: &str) -> Result<U256, String> {
    let b = hex_bytes(s)?;
    if b.len() > 32 {
        return Err(format!("{s}: longer than 32 bytes"));
    }
    Ok(U256::from_be_slice(&b))
}

fn quantity(v: &serde_json::Value, what: &str) -> Result<U256, String> {
    match v {
        serde_json::Value::Number(n) => n
            .as_u64()
            .map(U256::from)
            .ok_or_else(|| format!("{what}: {n} is not a whole number")),
        serde_json::Value::String(s) if s.starts_with("0x") => {
            U256::from_str_radix(&s[2..], 16).map_err(|e| format!("{what}: {s}: {e}"))
        }
        serde_json::Value::String(s) => {
            U256::from_str_radix(s, 10).map_err(|e| format!("{what}: {s}: {e}"))
        }
        serde_json::Value::Null => Ok(U256::ZERO),
        other => Err(format!("{what}: {other} is not a quantity")),
    }
}

/// Reads a [`StateDump`]. A repeated account or a line that does not parse is an error, with
/// its line number.
pub fn read_state_dump(r: impl BufRead) -> Result<StateDump, String> {
    let mut lines = r.lines().enumerate();
    let root = loop {
        let Some((i, l)) = lines.next() else {
            return Err("empty state dump".into());
        };
        let l = l.map_err(|e| e.to_string())?;
        if l.trim().is_empty() {
            continue;
        }
        let v: serde_json::Value =
            serde_json::from_str(&l).map_err(|e| format!("line {}: {e}", i + 1))?;
        let r = v
            .get("root")
            .and_then(|r| r.as_str())
            .ok_or_else(|| format!("line {}: the first line is not {{\"root\": …}}", i + 1))?;
        break r
            .parse::<B256>()
            .map_err(|e| format!("line {}: root: {e}", i + 1))?;
    };
    let mut d = StateDump {
        root,
        rows: StateRows::default(),
        preimages: vec![],
        codes: BTreeMap::new(),
    };
    let mut seen = std::collections::HashSet::new();
    for (i, l) in lines {
        let l = l.map_err(|e| e.to_string())?;
        if l.trim().is_empty() {
            continue;
        }
        let at = |e: String| format!("line {}: {e}", i + 1);
        let v: serde_json::Value = serde_json::from_str(&l).map_err(|e| at(e.to_string()))?;
        let hashed = match (v.get("address"), v.get("key")) {
            (Some(a), _) => {
                let a: Address = a
                    .as_str()
                    .ok_or_else(|| at("address is not a string".into()))?
                    .parse()
                    .map_err(|e| at(format!("address: {e}")))?;
                let h = keccak256(a);
                d.preimages.push((h, Bytes::copy_from_slice(a.as_slice())));
                h
            }
            (None, Some(k)) => k
                .as_str()
                .ok_or_else(|| at("key is not a string".into()))?
                .parse()
                .map_err(|e| at(format!("key: {e}")))?,
            (None, None) => return Err(at("no address and no key".into())),
        };
        if !seen.insert(hashed) {
            return Err(at(format!("account {hashed} is repeated")));
        }
        let balance = quantity(
            v.get("balance").unwrap_or(&serde_json::Value::Null),
            "balance",
        )
        .map_err(at)?;
        let nonce =
            quantity(v.get("nonce").unwrap_or(&serde_json::Value::Null), "nonce").map_err(at)?;
        let nonce = u64::try_from(nonce).map_err(|_| at("nonce above 2^64".into()))?;
        let code = match v.get("code").and_then(|c| c.as_str()) {
            Some(c) => hex_bytes(c).map_err(at)?,
            None => vec![],
        };
        let code_hash = if code.is_empty() {
            KECCAK256_EMPTY
        } else {
            let h = keccak256(&code);
            d.codes.insert(h, Bytes::from(code));
            h
        };
        let mut slots = Vec::new();
        if let Some(s) = v.get("storage").and_then(|s| s.as_object()) {
            for (k, val) in s {
                let k = word(k).map_err(at)?;
                let val = word(
                    val.as_str()
                        .ok_or_else(|| at("a slot value is not a string".into()))?,
                )
                .map_err(at)?;
                let slot = B256::from(k.to_be_bytes::<32>());
                let hk = keccak256(slot);
                d.preimages
                    .push((hk, Bytes::copy_from_slice(slot.as_slice())));
                slots.push((hk, val));
            }
        }
        slots.sort_unstable_by_key(|(k, _)| *k);
        let storage_root =
            xone_state::trie::storage_root_sorted(slots.iter().map(|(k, v)| (*k, *v)));
        d.rows
            .storage
            .extend(slots.into_iter().map(|(k, v)| (hashed, k, v)));
        d.rows.accounts.push((
            hashed,
            Account {
                nonce,
                balance: balance.into(),
                storage_root,
                code_hash,
            },
        ));
    }
    Ok(d)
}

/// The pivot of `xone init-state`: the block (RLP `[header, txs, uncles, withdrawals?]`) and its
/// receipts (an RLP list, typed receipts as strings), checked against the header's roots, and the
/// state dump, whose root must be the block's state root.
pub fn init_state_pivot(
    spec: &ChainSpec,
    dump: StateDump,
    block_rlp: &[u8],
    receipts_rlp: Option<&[u8]>,
) -> Result<EthPivot, String> {
    let (header, body) = xone_sync::import::decode_block(block_rlp).map_err(|e| e.to_string())?;
    if header.number == 0 {
        return Err("block 0 is the genesis: `xone init` writes its state".into());
    }
    if dump.root != header.state_root {
        return Err(format!(
            "the dump's root {} is not the state root {} of block {}",
            dump.root, header.state_root, header.number
        ));
    }
    let receipts = match receipts_rlp {
        Some(r) => {
            crate::services::snapsync::receipts_of(&xone_net::eth::Raw(Bytes::copy_from_slice(r)))
                .map_err(|e| format!("receipts: {e}"))?
        }
        None if body.transactions.is_empty() => vec![],
        None => return Err("the block has transactions: give --receipts".into()),
    };
    let verifier = xone_consensus::verify::BodyVerifier::new(spec);
    verifier
        .verify_body(&header, &body)
        .map_err(|e| format!("body: {e}"))?;
    verifier
        .verify_receipts(&header, body.transactions.len(), &receipts)
        .map_err(|e| format!("receipts: {e}"))?;
    Ok(EthPivot {
        window: vec![header.clone()],
        record: Record {
            block: xone_sync::store::Block::new(header, body),
            receipts,
            diff: Default::default(),
            aux: Bytes::new(),
        },
        rows: dump.rows,
        preimages: dump.preimages,
        codes: dump.codes,
        td: U256::ZERO,
    })
}
