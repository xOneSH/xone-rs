//! `xone pq register`: register the three ML-DSA-65 role keys (seal, vote, timeout) of a
//! validator in the PQ role-key registry 0x...5051 of a running PQ chain. Reads `targetEpoch()`,
//! signs each proof of possession ([`role_message`]), sends `register(role, key, pop)` from the
//! validator's ECDSA key as an EIP-155 legacy transaction, waits for each receipt, then reads the
//! stored records back. A role already holding our key is skipped, so a rerun finishes the rest.
//!
//! `xone pq revoke`: the key-specific revocation of one role key (`validators-qc-tc.md` section
//! 3.1.1). The current key signs, the ECDSA key sends `revoke(role, auth)`, and the key stops
//! counting from `targetEpoch()`. The candidate and the other roles are unchanged.
//!
//! `xone pq signer`: the reference remote signer of a PQ devnet. One process holds the validator's
//! ECDSA key and its three ML-DSA-65 role keys and serves the signing envelope of
//! `--signer.remote` on a Unix socket (`xone_signer::custody`), so the node holds no key.
//!
//! `xone pq account-keygen` and `xone pq send`: a type `0x50` account key of any scheme the PQ
//! keystore stores, and one type `0x50` transaction signed with it (mode 0 registers the key, mode
//! 1 after that), on a pq-devnet chain (`xone_node::pq_account`).
//!
//! `xone pq status`: read-only, in every build. For each candidate of 0x88 (or each --address),
//! the vote-role key state in one registry epoch, and the count against the proposed readiness
//! minimum. A devnet chain that sets `pqReadinessBlock` applies the gate at each epoch switch
//! (`xone_consensus::v2::readiness`); the report is for operators before it starts.

use std::process::ExitCode;

use alloy_primitives::{Address, Bytes, B256, U256};
#[cfg(any(feature = "pq-devnet", test))]
use alloy_rlp::Encodable;
use clap::ArgMatches;
use xone_primitives::pq_registry::{try_read, KeyState, Role};

/// The v0.5 `PQRegistry` (Option A1). A chain that has code there is a v0.5 chain: `xone pq`
/// reads and writes it, and never the legacy role-key registry 0x...5051.
const V05_REG: Address = xone_consensus::v2::pq_registry_a1::PQ_REGISTRY_A1_ADDRESS;

#[cfg(any(feature = "pq-devnet", test))]
/// An EIP-155 legacy transaction: the signing payload with `chain_id, 0, 0`, the signed one with
/// `v, r, s`.
fn legacy_rlp(fields: &[&dyn Encodable], tail: &[&dyn Encodable]) -> Vec<u8> {
    let all: Vec<&dyn Encodable> = fields.iter().chain(tail).copied().collect();
    let len: usize = all.iter().map(|f| f.length()).sum();
    let mut out = Vec::with_capacity(len + 9);
    alloy_rlp::Header {
        list: true,
        payload_length: len,
    }
    .encode(&mut out);
    for f in all {
        f.encode(&mut out);
    }
    out
}

#[cfg(any(feature = "pq-devnet", test))]
/// The signed raw transaction `to` with `data`, signed by `sign` (65 bytes `r || s || recid`).
#[allow(clippy::too_many_arguments)]
fn signed_legacy(
    chain_id: u64,
    nonce: u64,
    gas_price: U256,
    gas: u64,
    to: Address,
    data: &Bytes,
    sign: impl Fn(&B256) -> Result<[u8; 65], String>,
) -> Result<Vec<u8>, String> {
    let value = U256::ZERO;
    let fields: [&dyn Encodable; 6] = [&nonce, &gas_price, &gas, &to, &value, data];
    let digest = alloy_primitives::keccak256(legacy_rlp(&fields, &[&chain_id, &0u8, &0u8]));
    let sig = sign(&digest)?;
    let v = chain_id * 2 + 35 + u64::from(sig[64]);
    let (r, s) = (
        U256::from_be_slice(&sig[..32]),
        U256::from_be_slice(&sig[32..64]),
    );
    Ok(legacy_rlp(&fields, &[&v, &r, &s]))
}

pub fn pq(m: &ArgMatches) -> ExitCode {
    match m.subcommand() {
        Some(("register", s)) => match register(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("xone pq register: {e}");
                ExitCode::FAILURE
            }
        },
        Some(("revoke", s)) => match revoke(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("xone pq revoke: {e}");
                ExitCode::FAILURE
            }
        },
        #[cfg(feature = "pq-profiles-lab")]
        Some(("profile-keygen", s)) => match super::pq_profile_keygen::profile_keygen(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("xone pq profile-keygen: {e}");
                ExitCode::FAILURE
            }
        },
        #[cfg(feature = "pq-profiles-lab")]
        Some(("profile-leaf-audit", s)) => match super::pq_profile_audit::profile_leaf_audit(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("xone pq profile-leaf-audit: {e}");
                ExitCode::FAILURE
            }
        },
        #[cfg(feature = "pq-profiles-lab")]
        Some(("profile-leaf-restore", s)) => {
            match super::pq_profile_restore::profile_leaf_restore(s) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("xone pq profile-leaf-restore: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Some(("keygen", s)) => match keygen(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("xone pq keygen: {e}");
                ExitCode::FAILURE
            }
        },
        Some(("account-keygen", s)) => match account_keygen(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("xone pq account-keygen: {e}");
                ExitCode::FAILURE
            }
        },
        Some(("send", s)) => match send(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("xone pq send: {e}");
                ExitCode::FAILURE
            }
        },
        Some(("signer", s)) => match signer(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("xone pq signer: {e}");
                ExitCode::FAILURE
            }
        },
        Some(("convert", s)) => match convert(s) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("xone pq convert: {e}");
                ExitCode::FAILURE
            }
        },
        Some(("policy-check", s)) => match policy_check(s) {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("xone pq policy-check: {e}");
                ExitCode::FAILURE
            }
        },
        Some(("migration-check", s)) => match migration_check(s) {
            Ok(report) => {
                println!("{report}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("xone pq migration-check: {e}");
                ExitCode::FAILURE
            }
        },
        Some(("derive-seed", s)) => match derive_seed_cmd(s) {
            Ok(report) => {
                println!("{report}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("xone pq derive-seed: {e}");
                ExitCode::FAILURE
            }
        },
        Some(("status", s)) => match status(s) {
            Ok(report) => {
                print!("{report}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("xone pq status: {e}");
                ExitCode::from(2)
            }
        },
        Some((name @ ("v05" | "exit-path2" | "vault"), s)) => super::pq_v05::dispatch(name, s),
        _ => ExitCode::from(2),
    }
}

/// The proposed readiness-gate minimum (option A of docs/pq/apothem-activation.md section 3.1, not
/// chosen by the owner): `max(4, ceil(2/3 x previous set))`.
fn proposed_minimum(previous_set: usize) -> usize {
    (previous_set * 2).div_ceil(3).max(4)
}

/// The vote-role key state of each of `candidates` in `epoch`, read through `sload`.
fn status_rows<E>(
    candidates: &[Address],
    epoch: u64,
    sload: impl Fn(B256) -> Result<U256, E>,
) -> Result<Vec<(Address, KeyState)>, E> {
    candidates
        .iter()
        .map(|&c| try_read(c, Role::Vote, epoch, &sload).map(|s| (c, s)))
        .collect()
}

/// The candidate-key state of each of `candidates` in `epoch`, read from slot 3 of the v0.5
/// `PQRegistry` through `sload`. The same key answers for the seal, vote and timeout roles.
fn v05_status_rows<E>(
    candidates: &[Address],
    epoch: u64,
    sload: impl Fn(B256) -> Result<U256, E>,
) -> Result<Vec<(Address, KeyState)>, E> {
    use xone_consensus::v2::pq_registry_a1::read_candidate_record;
    candidates
        .iter()
        .map(|&c| {
            // the reader takes infallible loads; carry an RPC error out instead
            let err = std::cell::RefCell::new(None);
            let rec = read_candidate_record(c, |slot| match sload(slot) {
                Ok(v) => v,
                Err(e) => {
                    err.borrow_mut().get_or_insert(e);
                    U256::ZERO
                }
            });
            if let Some(e) = err.into_inner() {
                return Err(e);
            }
            let st = if rec.retired {
                KeyState::Revoked
            } else if let Some(k) = rec.effective_at(epoch) {
                KeyState::Active(xone_primitives::pq_registry::RoleKey {
                    alg_id: k.scheme_id,
                    public_key: k.public_key.clone(),
                    valid_from_epoch: k.activation_epoch,
                    valid_to_epoch: 0,
                })
            } else {
                KeyState::Unregistered
            };
            Ok((c, st))
        })
        .collect()
}

/// The `xone pq status` report: one line per candidate, then the count against the proposed
/// minimum for a current set of `previous_set`. The count is judged only for the whole set of 0x88
/// candidates (`whole_set`); for an `--address` query it is the count of the queried validators
/// only, with no verdict, because a subset says nothing about the network.
fn render_status(
    rows: &[(Address, KeyState)],
    epoch: u64,
    previous_set: usize,
    whole_set: bool,
) -> String {
    use std::fmt::Write as _;
    let mut s = format!("vote-role keys for registry epoch {epoch}\n");
    let _ = writeln!(
        s,
        "{:<42}  {:<10}  {:<6}  valid_from_epoch",
        "candidate", "registered", "alg"
    );
    for (a, st) in rows {
        let (reg, alg, from) = match st {
            KeyState::Active(k) => (
                "yes",
                format!("{:#06x}", k.alg_id),
                k.valid_from_epoch.to_string(),
            ),
            KeyState::Revoked => ("revoked", "-".into(), "-".into()),
            KeyState::Unregistered => ("no", "-".into(), "-".into()),
        };
        let _ = writeln!(s, "{a:#x}  {reg:<10}  {alg:<6}  {from}");
    }
    let registered = rows
        .iter()
        .filter(|(_, st)| matches!(st, KeyState::Active(_)))
        .count();
    let min = proposed_minimum(previous_set);
    if whole_set {
        let outcome = if registered >= min {
            "meets the proposed minimum"
        } else {
            "below the proposed minimum"
        };
        let _ = writeln!(
            s,
            "minimum: {min} needed (proposed, owner to pick; current set {previous_set}), {registered} of {} registered -> {outcome}",
            rows.len()
        );
    } else {
        let _ = writeln!(
            s,
            "minimum: {min} needed for the whole set (proposed, owner to pick; current set {previous_set}); not judged for an --address query, {registered} of {} queried registered",
            rows.len()
        );
    }
    s
}

/// The addresses of `list` without repeats, in the order first given.
fn dedup(list: Vec<Address>) -> Vec<Address> {
    let mut seen = std::collections::BTreeSet::new();
    list.into_iter().filter(|a| seen.insert(*a)).collect()
}

/// The size of the current set from an `XDPoS_getMasternodesByNumber` reply. A reply with an
/// `Error` (the node has no header at that number), or without `Masternodes`, is an error.
fn masternode_count(reply: &serde_json::Value) -> Result<usize, String> {
    if let Some(e) = reply.get("Error").filter(|e| !e.is_null()) {
        return Err(format!("XDPoS_getMasternodesByNumber: {e}"));
    }
    reply
        .get("Masternodes")
        .and_then(serde_json::Value::as_array)
        .map(Vec::len)
        .ok_or_else(|| format!("XDPoS_getMasternodesByNumber: no Masternodes in {reply}"))
}

fn format_block_tag(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if matches!(s, "latest" | "earliest" | "safe" | "finalized") || s.starts_with("0x") {
        return Ok(s.to_string());
    }
    let n: u64 = s
        .parse()
        .map_err(|_| format!("--block {s}: expected decimal number, 0x hex, or block tag"))?;
    Ok(format!("{n:#x}"))
}

fn evaluate_migration_check(
    status: &serde_json::Value,
    code_hex: &str,
    nonce_hex: &str,
    require_closed: bool,
) -> Result<String, String> {
    let verdict = status["verdict"]
        .as_str()
        .ok_or_else(|| "xone_pqAccountStatus: missing verdict".to_string())?;
    let exposed = status["publicKeyExposed"].as_bool().unwrap_or(false);
    let code_kind = status["code"]["kind"].as_str().unwrap_or("unknown");
    let reported_nonce = status["nonce"].as_str().unwrap_or("0x0");
    if reported_nonce != nonce_hex {
        return Err(format!(
            "state drift: xone_pqAccountStatus nonce {reported_nonce} != eth_getTransactionCount {nonce_hex}"
        ));
    }
    let code_bytes = alloy_primitives::hex::decode(code_hex.trim_start_matches("0x"))
        .map_err(|e| format!("eth_getCode invalid hex: {e}"))?;
    let actual_kind = if code_bytes.is_empty() {
        "none"
    } else if code_bytes.len() == 23 && code_bytes.starts_with(&[0xef, 0x01, 0x00]) {
        "delegation"
    } else if code_bytes.len() == 23 && code_bytes.starts_with(&[0xef, 0x01, 0x01]) {
        "retired"
    } else {
        "contract"
    };
    if actual_kind != code_kind {
        return Err(format!(
            "state drift: xone_pqAccountStatus code.kind {code_kind} != eth_getCode {actual_kind}"
        ));
    }
    let classical = status["paths"]["classicalTransaction"]["status"]
        .as_str()
        .unwrap_or("unknown");
    let auth7702 = status["paths"]["eip7702Authorization"]["status"]
        .as_str()
        .unwrap_or("unknown");
    let ecrecover = status["paths"]["ecrecover"]["status"]
        .as_str()
        .unwrap_or("unknown");

    let all_closed = classical == "closed" && auth7702 == "closed" && ecrecover == "closed";
    if verdict == "old-path-closed" && !all_closed {
        return Err(format!(
            "inconsistent verdict old-path-closed with open path(s): classical={classical}, eip7702={auth7702}, ecrecover={ecrecover}"
        ));
    }

    let report = format!(
        "address: {}\nblock: {}\npublicKeyExposed: {exposed}\ncodeKind: {code_kind} (verified against eth_getCode)\nclassicalTransaction: {classical} ({})\neip7702Authorization: {auth7702} ({})\necrecover: {ecrecover} ({})\nverdict: {verdict}",
        status["address"].as_str().unwrap_or("?"),
        status["blockNumber"].as_str().unwrap_or("?"),
        status["paths"]["classicalTransaction"]["rule"].as_str().unwrap_or("?"),
        status["paths"]["eip7702Authorization"]["rule"].as_str().unwrap_or("?"),
        status["paths"]["ecrecover"]["rule"].as_str().unwrap_or("?"),
    );

    if require_closed && verdict != "old-path-closed" {
        return Err(format!(
            "old ECDSA path still open (verdict={verdict})\n{report}"
        ));
    }
    Ok(report)
}

/// `xone pq migration-check`: read-only dry-run migration check against a node RPC. Never sends
/// any transaction to the network.
fn migration_check(m: &ArgMatches) -> Result<String, String> {
    let url = m
        .get_one::<String>("rpc")
        .map_or("http://127.0.0.1:8545", String::as_str);
    let addr_raw = m
        .get_one::<String>("address")
        .ok_or_else(|| "--address is required".to_string())?;
    let addr: Address = addr_raw
        .parse()
        .map_err(|_| format!("--address {addr_raw}: invalid address"))?;
    let block_raw = m
        .get_one::<String>("block")
        .map_or("latest", String::as_str);
    let block_tag = format_block_tag(block_raw)?;
    let require_closed = m.get_flag("require-closed");

    let rpc = xone_rpc_client::Client::new(url).map_err(|e| format!("--rpc {url}: {e}"))?;
    let addr_hex = format!("{addr:#x}");
    let status = rpc
        .raw(
            "xone_pqAccountStatus",
            serde_json::json!([addr_hex, block_tag]),
        )
        .map_err(|e| format!("xone_pqAccountStatus: {e}"))?;
    let pinned_block = status["blockNumber"]
        .as_str()
        .unwrap_or(&block_tag)
        .to_string();
    let code_hex = rpc
        .raw("eth_getCode", serde_json::json!([addr_hex, pinned_block]))
        .map_err(|e| format!("eth_getCode: {e}"))?;
    let nonce_hex = rpc
        .raw(
            "eth_getTransactionCount",
            serde_json::json!([addr_hex, pinned_block]),
        )
        .map_err(|e| format!("eth_getTransactionCount: {e}"))?;
    let code_str = code_hex
        .as_str()
        .ok_or_else(|| "eth_getCode: expected hex string".to_string())?;
    let nonce_str = nonce_hex
        .as_str()
        .ok_or_else(|| "eth_getTransactionCount: expected hex string".to_string())?;
    evaluate_migration_check(&status, code_str, nonce_str, require_closed)
}

fn derive_seed_cmd(m: &ArgMatches) -> Result<String, String> {
    let seed_path = m
        .get_one::<String>("seed-file")
        .ok_or_else(|| "--seed-file is required".to_string())?;
    let raw = std::fs::read(seed_path).map_err(|e| format!("{seed_path}: {e}"))?;
    let trimmed = std::str::from_utf8(&raw).ok().map(str::trim);
    let seed_bytes: Vec<u8> = if let Some(s) = trimmed.and_then(|t| t.strip_prefix("0x")) {
        alloy_primitives::hex::decode(s).map_err(|e| format!("{seed_path}: invalid hex: {e}"))?
    } else {
        raw
    };
    let scheme_str = m
        .get_one::<String>("scheme")
        .map_or("ml-dsa-65", String::as_str);
    let scheme = xone_signer::pq_hkdf::PqScheme::parse(scheme_str).map_err(|e| e.to_string())?;
    let index: u32 = m
        .get_one::<String>("index")
        .map_or("0", String::as_str)
        .parse()
        .map_err(|_| "--index must be a u32".to_string())?;
    let interchange = match m.get_one::<String>("interchange") {
        Some(p) => Some(std::fs::read_to_string(p).map_err(|e| format!("{p}: {e}"))?),
        None => None,
    };
    let derived = xone_signer::pq_hkdf::derive_for_restore(
        &seed_bytes,
        scheme,
        index,
        interchange.as_deref(),
    )
    .map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "scheme": derived.scheme.name(),
        "algorithmId": format!("{:#06x}", derived.scheme.algorithm_id()),
        "path": derived.path,
        "fingerprint": format!("0x{}", alloy_primitives::hex::encode(derived.fingerprint)),
        "seedBytes": derived.seed.len(),
        "stateful": derived.scheme.is_stateful(),
    })
    .to_string())
}

/// `xone pq status`: read-only. Exit 0 with the report, 2 when the node cannot be read, answers
/// with an error, or the chain has no registry.
fn status(m: &ArgMatches) -> Result<String, String> {
    let url = m
        .get_one::<String>("rpc")
        .map_or("http://127.0.0.1:8545", String::as_str);
    let rpc = xone_rpc_client::Client::new(url).map_err(|e| format!("--rpc {url}: {e}"))?;
    let call = |method: &str, params: serde_json::Value| {
        rpc.raw(method, params)
            .map_err(|e| format!("{method}: {e}"))
    };
    let only: Option<Vec<&str>> = m
        .get_many::<String>("address")
        .map(|l| l.map(String::as_str).collect());
    status_report(
        &call,
        m.get_one::<String>("epoch").map(String::as_str),
        only,
    )
}

/// The report of `xone pq status` over any JSON-RPC `call`. `only` is the `--address` list.
fn status_report(
    call: &dyn Fn(&str, serde_json::Value) -> Result<serde_json::Value, String>,
    epoch: Option<&str>,
    only: Option<Vec<&str>>,
) -> Result<String, String> {
    use super::invariants::{addresses, sel, with_addr, word, VALIDATOR};
    use serde_json::{json, Value};
    use xone_primitives::pq_registry::PQ_ROLE_REGISTRY_ADDRESS as REG;

    let qty = |v: &Value| -> Result<U256, String> {
        v.as_str()
            .and_then(|s| U256::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .ok_or_else(|| format!("not a quantity: {v}"))
    };
    // every read is pinned to one block
    let head = qty(&call("eth_blockNumber", json!([]))?)?;
    let block = format!("{head:#x}");
    let hex = |v: Value| -> Result<Vec<u8>, String> {
        let s = v.as_str().ok_or_else(|| format!("not hex: {v}"))?;
        alloy_primitives::hex::decode(s).map_err(|e| e.to_string())
    };
    let view = |to: Address, data: Vec<u8>| -> Result<Vec<u8>, String> {
        hex(call(
            "eth_call",
            json!([{"to": to, "data": Bytes::from(data)}, block]),
        )?)
    };
    // A chain with the v0.5 PQRegistry at 0x...009b reads it only (no legacy fallback).
    let v05 = !hex(call("eth_getCode", json!([V05_REG, block]))?)?.is_empty();
    let reg = if v05 { V05_REG } else { REG };
    if !v05 && hex(call("eth_getCode", json!([REG, block]))?)?.is_empty() {
        return Err(format!("no PQ role-key registry at {REG} at block {head}"));
    }
    let epoch = match epoch {
        Some(e) => e.parse::<u64>().map_err(|e| format!("--epoch: {e}"))?,
        None => u64::try_from(word(&view(reg, sel("targetEpoch()"))?, 0)?)
            .map_err(|e| format!("targetEpoch(): {e}"))?,
    };
    let whole_set = only.is_none();
    let candidates: Vec<Address> = match only {
        Some(list) => dedup(
            list.into_iter()
                .map(|a| {
                    a.parse::<Address>()
                        .map_err(|e| format!("--address {a}: {e}"))
                })
                .collect::<Result<_, _>>()?,
        ),
        None => {
            if hex(call("eth_getCode", json!([VALIDATOR, block]))?)?.is_empty() {
                return Err(format!(
                    "no validator contract at {VALIDATOR} at block {head}"
                ));
            }
            let mut out = Vec::new();
            for c in dedup(addresses(&view(VALIDATOR, sel("getCandidates()"))?)?) {
                if !c.is_zero()
                    && !word(
                        &view(VALIDATOR, with_addr("isCandidate(address)", &[c]))?,
                        0,
                    )?
                    .is_zero()
                {
                    out.push(c);
                }
            }
            out
        }
    };
    let sload =
        |slot: B256| call("eth_getStorageAt", json!([reg, slot, block])).and_then(|v| qty(&v));
    let rows = if v05 {
        v05_status_rows(&candidates, epoch, sload)?
    } else {
        status_rows(&candidates, epoch, sload)?
    };
    let previous_set = masternode_count(&call("XDPoS_getMasternodesByNumber", json!([block]))?)?;
    let registry_line = if v05 {
        format!(
            "registry {V05_REG} (v0.5 PQRegistry; the legacy role-key registry 0x...5051 is not read)\n"
        )
    } else {
        String::new()
    };
    Ok(format!(
        "{registry_line}block {head}\n{}\n{}",
        policy_line(&call("xdc_pqPolicy", json!([]))),
        render_status(&rows, epoch, previous_set, whole_set)
    ))
}

/// The chain PQ policy line of `xone pq status` from an `xdc_pqPolicy` answer: the hash, the
/// account schemes and the heights; `none` for null; a node that does not serve the method (an
/// older build) is reported, not an error.
fn policy_line(answer: &Result<serde_json::Value, String>) -> String {
    match answer {
        Ok(serde_json::Value::Null) => "chain PQ policy: none".into(),
        Ok(v) => format!(
            "chain PQ policy: version {} policyHash {} consensus {} accounts {} minCategory {} registration {} hybrid {}",
            v["version"],
            v["policyHash"].as_str().unwrap_or("?"),
            v["consensus"]["pair"].as_str().unwrap_or("?"),
            v["accounts"]["schemes"],
            v["minCategory"],
            v["activation"]["registration"],
            v["activation"]["hybrid"],
        ),
        Err(e) => format!("chain PQ policy: not reported ({e})"),
    }
}

/// `xone pq policy-check <genesis>`: the policy row of a genesis file checked against this build's
/// scheme table by the function the node runs at start.
fn policy_check(m: &ArgMatches) -> Result<String, String> {
    let path = m.get_one::<String>("genesis").cloned().unwrap_or_default();
    let json = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    policy_report(&json)
}

/// The report of `xone pq policy-check` for the genesis `json`; an error for a genesis without
/// the row or with a row the node would refuse at start.
fn policy_report(json: &str) -> Result<String, String> {
    use std::fmt::Write as _;
    use xone_chainspec::{ChainSpec, PQ_POLICY_KEY};
    use xone_primitives::pq_scheme::{scheme, SCHEMES};
    let p = ChainSpec::check_pq_policy_json(json)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("the genesis has no {PQ_POLICY_KEY} row"))?;
    let short = |id: u16| {
        scheme(id).map_or("?".to_owned(), |s| {
            let name = s.name.split(" (").next().unwrap_or(s.name);
            match s.category {
                Some(c) => format!("{id:#06x} {name} (category {c})"),
                None => format!("{id:#06x} {name} (no category)"),
            }
        })
    };
    let mut s = String::new();
    let _ = writeln!(
        s,
        "{PQ_POLICY_KEY}: valid against this build's scheme table ({} schemes)",
        SCHEMES.len()
    );
    let _ = writeln!(s, "policyHash: {:?}", p.policy_hash());
    let _ = writeln!(
        s,
        "consensus: {} = ECDSA and {}, {}, aggregate {}",
        p.consensus.pair.name(),
        short(p.consensus.pair.scheme_id()),
        p.consensus.mode.name(),
        p.consensus.aggregate.name()
    );
    let ids: Vec<String> = p.accounts.schemes.iter().map(|&id| short(id)).collect();
    let _ = writeln!(
        s,
        "accounts ({}): {}",
        p.accounts.mode.name(),
        ids.join(", ")
    );
    let _ = writeln!(s, "minCategory: {}", p.min_category);
    let _ = writeln!(
        s,
        "activation: registration {}, hybrid {}, pqOnly none",
        p.activation.registration, p.activation.hybrid
    );
    let enforced = if cfg!(any(feature = "pq-devnet", feature = "pq-profiles-lab")) {
        "yes"
    } else {
        "no (this build refuses the row at start; run the chain with a pq-devnet or pq-profiles-lab build)"
    };
    let _ = writeln!(s, "this build starts with it: {enforced}");
    Ok(s)
}

#[cfg(not(feature = "pq-devnet"))]
fn keygen(_: &ArgMatches) -> Result<(), String> {
    Err("this build has no pq-devnet feature".into())
}

/// `xone pq keygen`: three new ML-DSA-65 role keys (seal, vote, timeout), each from its own
/// operating-system random seed, as `<prefix>-{seal,vote,timeout}.json` (`xone-pq-2`, mode 0600)
/// under one password. An existing file is never overwritten. Prints each file and the keccak256
/// of its public key, never a seed or the password.
#[cfg(feature = "pq-devnet")]
fn keygen(m: &ArgMatches) -> Result<(), String> {
    use std::path::Path;
    let arg = |k: &str| m.get_one::<String>(k).cloned().unwrap_or_default();
    let (prefix, password) = (arg("out"), arg("password"));
    let id = keygen_scheme(&arg("scheme"))?;
    let files = xone_node::keystore::pq_keygen_role_files_for(
        id,
        Path::new(&password),
        &prefix,
        m.get_flag("lightkdf"),
    )?;
    for ((path, hash), role) in files.iter().zip(xone_node::keystore::PQ_ROLE_NAMES) {
        println!("{role:<8} {} key-keccak256={hash}", path.display());
    }
    Ok(())
}

/// The PQ id of `xone pq keygen --scheme`: `mldsa65` (the default) or `mldsa87`.
#[cfg(feature = "pq-devnet")]
fn keygen_scheme(s: &str) -> Result<u16, String> {
    use xone_consensus::v2::hybrid::{ML_DSA_65, ML_DSA_87};
    match s {
        "" | "mldsa65" => Ok(ML_DSA_65),
        "mldsa87" => Ok(ML_DSA_87),
        other => Err(format!("--scheme {other}: mldsa65 or mldsa87")),
    }
}

/// The role-key registry `0x...5051` stores only 1,952-byte ML-DSA-65 keys
/// (`PqRoleRegistry.sol` `KEY_LEN`): a register or revoke with another key would only revert on
/// chain, after the fee. Refused here, before anything is sent, with where those keys go instead.
#[cfg(feature = "pq-devnet")]
fn registry_keys_only(keys: &[(Role, xone_consensus::v2::hybrid::PqKey)]) -> Result<(), String> {
    const REGISTRY_KEY_LEN: usize = 1_952;
    match keys
        .iter()
        .find(|(_, k)| k.public_key().len() != REGISTRY_KEY_LEN)
    {
        None => Ok(()),
        Some((r, k)) => Err(format!(
            "role {}: a {}-byte public key; the role-key registry 0x...5051 stores only 1,952-byte              ML-DSA-65 keys. ML-DSA-87 role keys (ecdsa+mldsa87) are placed in the genesis by              xone network init --pq --pq-pair mldsa87",
            u8::from(*r),
            k.public_key().len()
        )),
    }
}

#[cfg(not(feature = "pq-devnet"))]
fn signer(_: &ArgMatches) -> Result<(), String> {
    Err("this build has no pq-devnet feature".into())
}

/// The chain ids that the PQ devnet tools refuse: Ethereum mainnet and the two XDC networks.
#[cfg(feature = "pq-devnet")]
fn refuse_live_chain(chain_id: u64, why: &str) -> Result<(), String> {
    if matches!(chain_id, 1 | 50 | 51) {
        return Err(format!("refused on chain id {chain_id}: {why}"));
    }
    Ok(())
}

/// The ECDSA key of `xone pq signer`, from the validator's keystore file.
#[cfg(feature = "pq-devnet")]
struct Ecdsa(xone_signer::LocalSigner);

#[cfg(feature = "pq-devnet")]
impl xone_signer::custody::KeyBackend for Ecdsa {
    fn address(&self) -> Address {
        self.0.address()
    }
    fn sign_rs(&self, digest: &B256) -> Result<[u8; 64], xone_primitives::CryptoError> {
        let s = xone_primitives::Signer::sign(&self.0, xone_primitives::Domain::VoteV2, digest)?;
        let mut rs = [0u8; 64];
        rs.copy_from_slice(
            s.bytes
                .get(..64)
                .ok_or(xone_primitives::CryptoError::Sign)?,
        );
        Ok(rs)
    }
}

/// `xone pq signer`: serves the validator's ECDSA key and its three ML-DSA-65 role keys on a Unix
/// socket until the process stops. Refused on chain ids 1, 50 and 51 (software keys). A missing
/// fence file is refused unless `--init-fence`, as for the custody service.
#[cfg(feature = "pq-devnet")]
fn signer(m: &ArgMatches) -> Result<(), String> {
    use std::path::Path;
    use xone_signer::custody;
    let arg = |k: &str| m.get_one::<String>(k).cloned().unwrap_or_default();
    let chain_id: u64 = arg("chainid")
        .parse()
        .map_err(|_| format!("--chainid {}: not a number", arg("chainid")))?;
    refuse_live_chain(chain_id, "this signer holds software keys")?;
    let (keystore, password) = (arg("keystore"), arg("password"));
    let key = xone_signer::local_keystore::load(Path::new(&keystore), Path::new(&password))
        .map_err(|e| format!("--keystore {keystore}: {e}"))?;
    let me = key.address();
    let mut roles = role_keys(m)?.into_iter();
    let mut next = |role: Role| match roles.next() {
        Some((r, k)) if r == role => Ok(k),
        _ => Err("--pq.keyfile: the role keys are not in seal, vote, timeout order".to_string()),
    };
    let (seal, vote, timeout) = (next(Role::Seal)?, next(Role::Vote)?, next(Role::Timeout)?);
    let pq = xone_consensus::v2::hybrid::RoleKeys::new(vote, timeout, seal)?;
    let state = std::path::PathBuf::from(arg("state-dir"));
    custody::check_fence_file(&state, me, m.get_flag("init-fence"))
        .map_err(|e| format!("--state-dir {}: {e}", state.display()))?;
    let c = custody::Custody::open(Ecdsa(key), &state)
        .map_err(|e| format!("--state-dir {}: {e}", state.display()))?
        .with_pq(Box::new(pq));
    let sock = arg("socket");
    let listener = custody::bind_unix(Path::new(&sock))?;
    println!("validator {me}: ECDSA and ML-DSA-65 vote, timeout and seal keys on unix:{sock}");
    custody::serve_unix(std::sync::Arc::new(c), listener)
        .map_err(|e| format!("--socket {sock}: {e}"))
}

#[cfg(not(feature = "pq-devnet"))]
fn convert(_: &ArgMatches) -> Result<(), String> {
    Err("this build has no pq-devnet feature".into())
}

/// `xone pq convert`: rewrite an `xone-pq-1` key file (GP5 `geth account pq-keygen`) as
/// `xone-pq-2` under the same password, after the MAC and the ML-DSA-65 pair check. The output is
/// a new file at mode 0600; an existing file is never overwritten.
#[cfg(feature = "pq-devnet")]
fn convert(m: &ArgMatches) -> Result<(), String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    use std::path::Path;
    let arg = |k: &str| m.get_one::<String>(k).cloned().unwrap_or_default();
    let (inp, out, password) = (arg("in"), arg("out"), arg("password"));
    let v2 = xone_node::keystore::pq_convert_key_file(
        Path::new(&inp),
        Path::new(&password),
        m.get_flag("lightkdf"),
    )?;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&out)
        .map_err(|e| format!("--out {out}: {e}"))?;
    f.write_all(v2.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("--out {out}: {e}"))?;
    println!("{out}: xone-pq-2, the same key as {inp}");
    Ok(())
}

#[cfg(not(feature = "pq-devnet"))]
fn register(_: &ArgMatches) -> Result<(), String> {
    Err("this build has no pq-devnet feature".into())
}

#[cfg(not(feature = "pq-devnet"))]
fn revoke(_: &ArgMatches) -> Result<(), String> {
    Err("this build has no pq-devnet feature".into())
}

#[cfg(feature = "pq-devnet")]
fn qty(v: serde_json::Value) -> Result<U256, String> {
    v.as_str()
        .and_then(|s| U256::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .ok_or_else(|| format!("not a quantity: {v}"))
}

#[cfg(feature = "pq-devnet")]
fn u64q(v: serde_json::Value) -> Result<u64, String> {
    qty(v).and_then(|x| u64::try_from(x).map_err(|e| e.to_string()))
}

/// The PQ role-key registry of a running chain, written from the validator's ECDSA key
/// (`xone pq register`, `xone pq revoke`). `target` is `targetEpoch()` when connected: the epoch
/// a change sent now takes effect in.
#[cfg(feature = "pq-devnet")]
struct Registry<S> {
    rpc: xone_rpc_client::Client,
    me: Address,
    signer: S,
    chain_id: u64,
    target: u64,
}

/// Opens the ECDSA keystore and the node RPC, checks that the chain has the registry and reads
/// `targetEpoch()`.
#[cfg(feature = "pq-devnet")]
fn connect(m: &ArgMatches) -> Result<Registry<impl xone_primitives::Signer>, String> {
    use serde_json::json;
    use std::path::Path;
    use xone_primitives::pq_registry::PQ_ROLE_REGISTRY_ADDRESS as REG;

    let arg = |k: &str| m.get_one::<String>(k).cloned().unwrap_or_default();
    let (keystore, password, url) = (arg("keystore"), arg("password"), arg("rpc"));
    let (me, signer) =
        xone_node::keystore::local_signer(Path::new(&keystore), Path::new(&password))?;
    let rpc = xone_rpc_client::Client::new(&url).map_err(|e| format!("--rpc {url}: {e}"))?;
    let mut reg = Registry {
        rpc,
        me,
        signer,
        chain_id: 0,
        target: 0,
    };
    reg.chain_id = u64q(reg.call("eth_chainId", json!([]))?)?;
    if reg
        .call("eth_getCode", json!([REG, "latest"]))?
        .as_str()
        .unwrap_or("0x")
        .len()
        <= 2
    {
        return Err(format!(
            "chain {} has no PQ role-key registry at {REG}",
            reg.chain_id
        ));
    }
    let selector = &alloy_primitives::keccak256("targetEpoch()")[..4];
    reg.target = u64q(reg.call(
        "eth_call",
        json!([{"to": REG, "data": Bytes::copy_from_slice(selector)}, "latest"]),
    )?)?;
    println!(
        "validator {me}, chain {}, target epoch {}",
        reg.chain_id, reg.target
    );
    Ok(reg)
}

#[cfg(feature = "pq-devnet")]
impl<S: xone_primitives::Signer> Registry<S> {
    fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
        self.rpc
            .raw(method, params)
            .map_err(|e| format!("{method}: {e}"))
    }

    /// One registry slot at the head, retried on HTTP 429.
    fn sload(&self, slot: B256) -> Result<U256, String> {
        use xone_primitives::pq_registry::PQ_ROLE_REGISTRY_ADDRESS as REG;
        let load = || {
            self.rpc
                .raw("eth_getStorageAt", serde_json::json!([REG, slot, "latest"]))
        };
        let mut result = load();
        for delay_ms in [250, 500, 1000] {
            if !matches!(result, Err(xone_rpc_client::Error::Http { status: 429 })) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(delay_ms));
            result = load();
        }
        result
            .map_err(|err| format!("eth_getStorageAt {slot}: {err}"))
            .and_then(qty)
    }

    fn nonce(&self) -> Result<u64, String> {
        u64q(self.call(
            "eth_getTransactionCount",
            serde_json::json!([self.me, "pending"]),
        )?)
    }

    /// Sends `data` to the registry at `nonce` and `gas_price` with the gas estimate plus a fifth;
    /// returns the transaction hash and the gas limit.
    fn send(
        &self,
        nonce: u64,
        gas_price: U256,
        data: Bytes,
    ) -> Result<(serde_json::Value, u64), String> {
        use xone_primitives::pq_registry::PQ_ROLE_REGISTRY_ADDRESS as REG;
        use xone_primitives::Domain;
        let est = u64q(self.call(
            "eth_estimateGas",
            serde_json::json!([{"from": self.me, "to": REG, "data": data}]),
        )?)?;
        let gas = est + est / 5;
        let raw = signed_legacy(self.chain_id, nonce, gas_price, gas, REG, &data, |d| {
            let s = self
                .signer
                .sign(Domain::TxEip155, d)
                .map_err(|e| e.to_string())?;
            s.bytes[..]
                .try_into()
                .map_err(|_| "ECDSA signature is not 65 bytes".to_string())
        })?;
        let hash = self.call(
            "eth_sendRawTransaction",
            serde_json::json!([Bytes::from(raw)]),
        )?;
        Ok((hash, gas))
    }

    fn receipt(&self, hash: &serde_json::Value) -> Result<serde_json::Value, String> {
        wait_receipt(&self.rpc, hash)
    }
}

/// The receipt of `hash`, polled every 2 s for up to 180 s.
#[cfg(feature = "pq-devnet")]
fn wait_receipt(
    rpc: &xone_rpc_client::Client,
    hash: &serde_json::Value,
) -> Result<serde_json::Value, String> {
    (0..90)
        .find_map(
            |_| match rpc.raw("eth_getTransactionReceipt", serde_json::json!([hash])) {
                Ok(serde_json::Value::Null) | Err(_) => {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    None
                }
                Ok(v) => Some(v),
            },
        )
        .ok_or_else(|| format!("no receipt for {hash} after 180 s"))
}

#[cfg(not(feature = "pq-devnet"))]
fn account_keygen(_: &ArgMatches) -> Result<(), String> {
    Err("this build has no pq-devnet feature".into())
}

#[cfg(not(feature = "pq-devnet"))]
fn send(_: &ArgMatches) -> Result<(), String> {
    Err("this build has no pq-devnet feature".into())
}

/// `xone pq account-keygen`: one new type `0x50` account key of `--scheme` (any id the PQ keystore
/// stores) from the operating-system random source, written as an `xone-pq-2` file (mode 0600, never
/// over an existing file) and read back with the pair check. Prints the file, the scheme and the
/// keccak256 of the public key; never the secret or the password.
#[cfg(feature = "pq-devnet")]
fn account_keygen(m: &ArgMatches) -> Result<(), String> {
    use std::path::Path;
    let arg = |k: &str| m.get_one::<String>(k).cloned().unwrap_or_default();
    let id = xone_node::pq_account::scheme_id(&arg("scheme"))?;
    let out = arg("out");
    let (hash, len) = xone_node::pq_account::keygen_file(
        id,
        Path::new(&arg("password")),
        Path::new(&out),
        m.get_flag("lightkdf"),
    )?;
    let name = xone_signer::pq_keystore::algorithm_name(id).unwrap_or("?");
    println!("{out}: {name} ({id:#06x}), public key {len} bytes, key-keccak256={hash}");
    Ok(())
}

/// A JSON-RPC call of one node: the method and its parameters in, the result out.
#[cfg(feature = "pq-devnet")]
type RpcCall<'a> = &'a dyn Fn(&str, serde_json::Value) -> Result<serde_json::Value, String>;

/// The block tag of every state read that `xone pq send` makes before it signs. The registry
/// entry and the nonce come from the same view, the pending one: a second `--no-wait` send, made
/// before the registering transaction of the first is mined, then reads the entry that transaction
/// writes and sends mode 1, not a second mode 0 that the executor refuses.
#[cfg(feature = "pq-devnet")]
const SEND_VIEW: &str = "pending";

/// The chain id, the mode of the transaction and the nonce of `me`. The chain id comes first and
/// chain ids 1, 50 and 51 are refused before any state read. The registry entry of `me` at
/// `0x...5050` picks the mode ([`send_mode`]); it and the nonce are both read at [`SEND_VIEW`].
/// The first read error stops the send.
#[cfg(feature = "pq-devnet")]
fn send_view(
    call: RpcCall<'_>,
    me: Address,
    algorithm: u16,
    public_key: &[u8],
) -> Result<(u64, u8, u64), String> {
    use serde_json::json;
    use xone_primitives::pq_tx::{read_entry, PQ_REGISTRY_ADDRESS};
    let chain_id = u64q(call("eth_chainId", json!([]))?)?;
    refuse_live_chain(chain_id, "type 0x50 is a PQ devnet transaction")?;
    // `read_entry` takes an infallible reader: the first error is kept and zero is read after it
    let failed = std::cell::RefCell::new(None);
    let entry = read_entry(me, |slot| {
        call(
            "eth_getStorageAt",
            json!([PQ_REGISTRY_ADDRESS, slot, SEND_VIEW]),
        )
        .and_then(qty)
        .unwrap_or_else(|e| {
            let mut first = failed.borrow_mut();
            if first.is_none() {
                *first = Some(e);
            }
            U256::ZERO
        })
    });
    if let Some(e) = failed.into_inner() {
        return Err(e);
    }
    let mode = send_mode(me, entry, algorithm, public_key)?;
    let nonce = u64q(call("eth_getTransactionCount", json!([me, SEND_VIEW]))?)?;
    Ok((chain_id, mode, nonce))
}

/// No registry entry: mode 0, which registers the key. The same key: mode 1. Another key: an error.
#[cfg(feature = "pq-devnet")]
fn send_mode(
    me: Address,
    entry: Option<xone_primitives::pq_tx::RegistryEntry>,
    algorithm: u16,
    public_key: &[u8],
) -> Result<u8, String> {
    use xone_primitives::pq_tx::{MODE_HYBRID, MODE_REGISTER};
    match entry {
        None => Ok(MODE_REGISTER),
        Some(e) if e.pq_alg == algorithm && e.key[..] == *public_key => Ok(MODE_HYBRID),
        Some(e) => Err(format!(
            "{me} is registered with another PQ key (id {:#06x}); its type 0x50 transactions are signed by that key",
            e.pq_alg
        )),
    }
}

/// A sent transaction counts only with receipt status 0x1.
#[cfg(feature = "pq-devnet")]
fn check_receipt(hash: &serde_json::Value, receipt: &serde_json::Value) -> Result<(), String> {
    if receipt["status"] != "0x1" {
        return Err(format!(
            "{hash} failed in block {} (status {})",
            receipt["blockNumber"], receipt["status"]
        ));
    }
    Ok(())
}

/// `xone pq send`: one type `0x50` transaction from the account of the ECDSA `--keystore`, signed
/// with its PQ `--key`. The registry entry of the account at `0x...5050` decides the mode: none
/// sends mode 0, which registers the key in the same transaction; the same key sends mode 1;
/// another key is an error. The gas is `eth_estimateGas` of the `0x50` call plus a fifth unless
/// `--gas`; the fee cap is `eth_gasPrice` unless `--max-fee`, and the tip is the cap unless
/// `--priority-fee`. Both signatures are checked before the send (`pq_account::sign_tx`); the
/// receipt is waited for unless `--no-wait`. Refused on chain ids 1, 50 and 51.
#[cfg(feature = "pq-devnet")]
fn send(m: &ArgMatches) -> Result<(), String> {
    use alloy_primitives::TxKind;
    use serde_json::json;
    use std::path::Path;
    use xone_primitives::pq_tx::{PqTx, MODE_REGISTER};

    let arg = |k: &str| m.get_one::<String>(k).cloned().unwrap_or_default();
    let opt = |k: &str| m.get_one::<String>(k).cloned();
    let wei = |k: &str, v: &str| v.parse::<U256>().map_err(|e| format!("--{k} {v}: {e}"));
    let password = arg("password");
    let (me, ecdsa) =
        xone_node::keystore::local_signer(Path::new(&arg("keystore")), Path::new(&password))?;
    let key = xone_node::pq_account::open(Path::new(&arg("key")), Path::new(&password))?;
    if let Some(s) = opt("scheme") {
        let id = xone_node::pq_account::scheme_id(&s)?;
        if id != key.algorithm {
            return Err(format!(
                "--scheme {s} is {id:#06x}, the key file holds {:#06x}",
                key.algorithm
            ));
        }
    }
    let to: Address = arg("to")
        .parse()
        .map_err(|e| format!("--to {}: {e}", arg("to")))?;
    let value = opt("value").map_or(Ok(U256::ZERO), |v| wei("value", &v))?;
    let data: Bytes = opt("data").map_or(Ok(Bytes::new()), |d| {
        d.parse().map_err(|e| format!("--data: {e}"))
    })?;
    let url = arg("rpc");
    let rpc = xone_rpc_client::Client::new(&url).map_err(|e| format!("--rpc {url}: {e}"))?;
    let call = |method: &str, p: serde_json::Value| {
        rpc.raw(method, p).map_err(|e| format!("{method}: {e}"))
    };
    let (chain_id, mode, nonce) = send_view(&call, me, key.algorithm, &key.public_key)?;
    let max_fee = match opt("max-fee") {
        Some(v) => wei("max-fee", &v)?,
        None => qty(call("eth_gasPrice", json!([]))?)?,
    };
    let tip = opt("priority-fee").map_or(Ok(max_fee), |v| wei("priority-fee", &v))?;
    let gas = match opt("gas") {
        Some(g) => g.parse().map_err(|e| format!("--gas {g}: {e}"))?,
        None => {
            let est = u64q(call(
                "eth_estimateGas",
                json!([{
                    "from": me, "to": to, "value": value, "data": data,
                    "type": "0x50", "mode": format!("{mode:#x}"), "pqAlg": format!("{:#x}", key.algorithm),
                    "maxFeePerGas": max_fee, "maxPriorityFeePerGas": tip,
                }]),
            )?)?;
            est + est / 5
        }
    };
    let t = PqTx {
        chain_id,
        nonce,
        max_priority_fee: tip,
        max_fee,
        gas,
        to: TxKind::Call(to),
        value,
        data,
        access_list: vec![],
        mode,
        pq_alg: key.algorithm,
        pq_public_key: if mode == MODE_REGISTER {
            Bytes::copy_from_slice(&key.public_key)
        } else {
            Bytes::new()
        },
        auth: Bytes::new(),
    };
    let t = xone_node::pq_account::sign_tx(t, &ecdsa, me, &key)?;
    let raw = Bytes::from(t.encode());
    println!(
        "{me}: type 0x50 mode {mode}, scheme {:#06x}, nonce {nonce}, gas {gas}, {} bytes (PQ signature {} bytes)",
        key.algorithm,
        raw.len(),
        t.auth.len() - xone_primitives::CLASSICAL_SIG
    );
    let hash = call("eth_sendRawTransaction", json!([raw]))?;
    println!("sent {hash}");
    if m.get_flag("no-wait") {
        return Ok(());
    }
    let receipt = wait_receipt(&rpc, &hash)?;
    check_receipt(&hash, &receipt)?;
    println!(
        "included in block {}, status 0x1, gasUsed {}",
        receipt["blockNumber"], receipt["gasUsed"]
    );
    Ok(())
}

/// The three role keys named by `--pq.keyfile <prefix>-seal.json` under `--password`.
#[cfg(feature = "pq-devnet")]
fn role_keys(m: &ArgMatches) -> Result<Vec<(Role, xone_consensus::v2::hybrid::PqKey)>, String> {
    let arg = |k: &str| m.get_one::<String>(k).cloned().unwrap_or_default();
    let (password, seal) = (arg("password"), arg("pq.keyfile"));
    let prefix = seal
        .strip_suffix("-seal.json")
        .ok_or_else(|| format!("--pq.keyfile {seal}: not a <prefix>-seal.json file"))?;
    xone_node::keystore::pq_open_role_keys(std::path::Path::new(&password), prefix)
}

#[cfg(feature = "pq-devnet")]
fn register(m: &ArgMatches) -> Result<(), String> {
    use xone_primitives::pq_registry::{register_calldata, role_message, POP_TAG};
    let (v05reg, v05) = v05_connect(m)?;
    if v05 {
        return v05_register(m, &v05reg);
    }
    drop(v05reg);

    let keys = role_keys(m)?;
    registry_keys_only(&keys)?;
    let reg = connect(m)?;
    let (me, target) = (reg.me, reg.target);
    let mut nonce = reg.nonce()?;
    let gas_price = qty(reg.call("eth_gasPrice", serde_json::json!([]))?)?;
    let mut sent = Vec::new();
    for (role, key) in &keys {
        let pk = key.public_key();
        let r = u8::from(*role);
        // record 0 is the first registration; any record means the role was registered before
        let head = reg
            .sload(xone_primitives::pq_registry::record_slot(me, *role, 0))
            .map_err(|err| format!("role {r}: ERROR (rpc: {err})"))?;
        if !head.is_zero() {
            println!("role {r}: already registered, skipped");
            continue;
        }
        let msg = role_message(
            POP_TAG,
            reg.chain_id,
            me,
            r,
            0,
            target,
            B256::ZERO,
            alloy_primitives::keccak256(&pk),
        );
        let data = Bytes::from(register_calldata(r, &pk, &key.sign(&msg)?));
        let (hash, gas) = reg.send(nonce, gas_price, data)?;
        println!("role {r}: register sent, tx {hash}, gas {gas}");
        sent.push((r, hash));
        nonce += 1;
    }
    for (r, hash) in &sent {
        let receipt = reg.receipt(hash).map_err(|e| format!("role {r}: {e}"))?;
        check_receipt(hash, &receipt).map_err(|e| {
            format!("role {r}: register {e} (the target epoch may have moved; run again)")
        })?;
        println!("role {r}: included in block {}", receipt["blockNumber"]);
    }
    let mut mismatches = 0;
    let mut read_errors = 0;
    for (role, key) in &keys {
        let r = u8::from(*role);
        match try_read(me, *role, target, |s| reg.sload(s)) {
            Ok(KeyState::Active(k)) if k.public_key == key.public_key() => {
                println!("role {r}: MATCH from epoch {target}");
            }
            Ok(_) => {
                println!("role {r}: MISMATCH from epoch {target}");
                mismatches += 1;
            }
            Err(err) => {
                println!("role {r}: ERROR (rpc: {err})");
                read_errors += 1;
            }
        }
    }
    if mismatches + read_errors > 0 {
        return Err(format!(
            "{mismatches} role key mismatch(es), {read_errors} RPC read error(s)"
        ));
    }
    Ok(())
}

/// The role of `xone pq revoke --role`.
#[cfg(any(feature = "pq-devnet", test))]
fn revoke_role(name: &str) -> Result<Role, String> {
    match name {
        "seal" => Ok(Role::Seal),
        "vote" => Ok(Role::Vote),
        "timeout" => Ok(Role::Timeout),
        other => Err(format!("--role {other}: not seal, vote or timeout")),
    }
}

/// What `xone pq revoke` does with the role's state in epoch `t`: `Ok(true)` sends the revocation,
/// `Ok(false)` means the role is already revoked, and an error names why nothing can be sent.
#[cfg(any(feature = "pq-devnet", test))]
fn revoke_precheck(state: &KeyState, pk: &[u8], r: u8, t: u64) -> Result<bool, String> {
    match state {
        KeyState::Revoked => Ok(false),
        KeyState::Active(k) if k.public_key[..] == *pk && k.valid_to_epoch == 0 => Ok(true),
        KeyState::Active(k) if k.public_key[..] == *pk => Err(format!(
            "role {r}: the key already has a change scheduled at epoch {}",
            k.valid_to_epoch
        )),
        KeyState::Active(_) => Err(format!(
            "role {r}: the open key in epoch {t} is not the key of --pq.keyfile"
        )),
        KeyState::Unregistered => Err(format!("role {r}: no key registered by epoch {t}")),
    }
}

/// `xone pq revoke`: the key-specific revocation of one role key. The current key of the role
/// signs the change (op 2, no new-key proof) and the validator's ECDSA key sends it. The key stops
/// counting from `targetEpoch()`; the other roles and the 0x88 candidate are unchanged. A role
/// already revoked by that epoch is reported and nothing is sent, so a rerun is safe.
#[cfg(feature = "pq-devnet")]
fn revoke(m: &ArgMatches) -> Result<(), String> {
    use xone_primitives::pq_registry::{revoke_calldata, revoke_message};
    let (v05reg, v05) = v05_connect(m)?;
    if v05 {
        return v05_revoke(m, &v05reg);
    }
    drop(v05reg);

    let role = revoke_role(m.get_one::<String>("role").map_or("", String::as_str))?;
    let keys = role_keys(m)?;
    registry_keys_only(&keys)?;
    let reg = connect(m)?;
    let key = keys
        .iter()
        .find(|(r, _)| *r == role)
        .map(|(_, k)| k)
        .ok_or("--pq.keyfile: no key file for the role")?;
    let (me, t, r, pk) = (reg.me, reg.target, u8::from(role), key.public_key());
    if !revoke_precheck(&try_read(me, role, t, |s| reg.sload(s))?, &pk, r, t)? {
        println!("role {r}: already revoked by epoch {t}, nothing sent");
        return Ok(());
    }
    let msg = revoke_message(reg.chain_id, me, r, t, &pk);
    let data = Bytes::from(revoke_calldata(r, &key.sign(&msg)?));
    let gas_price = qty(reg.call("eth_gasPrice", serde_json::json!([]))?)?;
    let (hash, gas) = reg.send(reg.nonce()?, gas_price, data)?;
    println!("role {r}: revoke sent, tx {hash}, gas {gas}");
    let receipt = reg.receipt(&hash).map_err(|e| format!("role {r}: {e}"))?;
    check_receipt(&hash, &receipt).map_err(|e| {
        format!("role {r}: revoke {e} (the target epoch may have moved, or the role already has a change for it; run again)")
    })?;
    println!("role {r}: included in block {}", receipt["blockNumber"]);
    match try_read(me, role, t, |s| reg.sload(s))? {
        KeyState::Revoked => {
            println!("role {r}: REVOKED from epoch {t}");
            Ok(())
        }
        _ => Err(format!("role {r}: not revoked from epoch {t}")),
    }
}

// ---------------------------------------------------------------------------
// v0.5 PQRegistry (0x...009b): register and revoke
// ---------------------------------------------------------------------------

/// ABI encoding of one dynamic `bytes` argument body: length word then data padded to 32.
#[cfg(feature = "pq-devnet")]
fn abi_bytes(b: &[u8]) -> Vec<u8> {
    let mut out = U256::from(b.len()).to_be_bytes::<32>().to_vec();
    out.extend_from_slice(b);
    out.resize(out.len().next_multiple_of(32), 0);
    out
}

#[cfg(feature = "pq-devnet")]
fn selector(sig: &str) -> Vec<u8> {
    alloy_primitives::keccak256(sig)[..4].to_vec()
}

/// Calldata of `registerOwnerPQ(uint16 schemeId, bytes pk, bytes popSig)` or
/// `registerVoterPQ(...)`, which share the argument layout.
#[cfg(feature = "pq-devnet")]
fn v05_register_owner_calldata(voter: bool, scheme: u16, pk: &[u8], pop: &[u8]) -> Vec<u8> {
    let sig = if voter {
        "registerVoterPQ(uint16,bytes,bytes)"
    } else {
        "registerOwnerPQ(uint16,bytes,bytes)"
    };
    let pk_e = abi_bytes(pk);
    let mut out = selector(sig);
    out.extend_from_slice(&U256::from(scheme).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(96u64).to_be_bytes::<32>());
    out.extend_from_slice(&U256::from(96 + pk_e.len()).to_be_bytes::<32>());
    out.extend(pk_e);
    out.extend(abi_bytes(pop));
    out
}

/// Calldata of `registerCandidatePQ(RegisterCandidateArgs)`, a single dynamic tuple:
/// `(address candidate, uint16 candSchemeId, bytes candPk, bytes candPopSig, uint8 candEcdsaV,
/// bytes32 candEcdsaR, bytes32 candEcdsaS, uint16 ownerSchemeId, bytes ownerPk, bytes ownerPqSig)`.
#[cfg(feature = "pq-devnet")]
#[allow(clippy::too_many_arguments)]
fn v05_register_candidate_calldata(
    candidate: Address,
    cand_scheme: u16,
    cand_pk: &[u8],
    cand_pop: &[u8],
    v: u8,
    r: B256,
    s: B256,
    owner_scheme: u16,
    owner_pk: &[u8],
    owner_sig: &[u8],
) -> Vec<u8> {
    let parts = [
        abi_bytes(cand_pk),
        abi_bytes(cand_pop),
        abi_bytes(owner_pk),
        abi_bytes(owner_sig),
    ];
    // tuple head: 10 words; dynamic offsets are relative to the start of the tuple
    let o1 = 320 + parts[0].len();
    let o2 = o1 + parts[1].len();
    let o3 = o2 + parts[2].len();
    let w = |x: U256| x.to_be_bytes::<32>().to_vec();
    let mut body = candidate.into_word().to_vec();
    body.extend(w(U256::from(cand_scheme)));
    body.extend(w(U256::from(320u64)));
    body.extend(w(U256::from(o1)));
    let mut vw = [0u8; 32];
    vw[31] = v;
    body.extend_from_slice(&vw);
    body.extend_from_slice(r.as_slice());
    body.extend_from_slice(s.as_slice());
    body.extend(w(U256::from(owner_scheme)));
    body.extend(w(U256::from(o2)));
    body.extend(w(U256::from(o3)));
    for p in &parts {
        body.extend_from_slice(p);
    }
    let mut out = selector(
        "registerCandidatePQ((address,uint16,bytes,bytes,uint8,bytes32,bytes32,uint16,bytes,bytes))",
    );
    out.extend(w(U256::from(32u64)));
    out.extend(body);
    out
}

/// Calldata of `revokeCandidatePQ(address candidate, uint16 ownerSchemeId, bytes ownerPk, bytes ownerPqSig)`.
#[cfg(feature = "pq-devnet")]
fn v05_revoke_candidate_calldata(
    candidate: Address,
    owner_scheme: u16,
    owner_pk: &[u8],
    owner_sig: &[u8],
) -> Vec<u8> {
    let pk_e = abi_bytes(owner_pk);
    let w = |x: U256| x.to_be_bytes::<32>().to_vec();
    let mut out = selector("revokeCandidatePQ(address,uint16,bytes,bytes)");
    out.extend_from_slice(candidate.into_word().as_slice());
    out.extend(w(U256::from(owner_scheme)));
    out.extend(w(U256::from(128u64)));
    out.extend(w(U256::from(128 + pk_e.len())));
    out.extend(pk_e);
    out.extend(abi_bytes(owner_sig));
    out
}

/// The payload of a v0.5 registration digest: `abi.encode(schemeId, keyHash)`.
#[cfg(feature = "pq-devnet")]
fn v05_payload(scheme: u16, pk: &[u8]) -> Vec<u8> {
    let mut p = U256::from(scheme).to_be_bytes::<32>().to_vec();
    p.extend_from_slice(xone_consensus::v2::pq_registry_a1::key_hash(scheme, pk).as_slice());
    p
}

/// Whether the connected chain has the v0.5 `PQRegistry` at `latest`.
#[cfg(feature = "pq-devnet")]
fn v05_chain(rpc: &xone_rpc_client::Client) -> Result<bool, String> {
    Ok(rpc
        .raw("eth_getCode", serde_json::json!([V05_REG, "latest"]))
        .map_err(|e| format!("eth_getCode {V05_REG}: {e}"))?
        .as_str()
        .unwrap_or("0x")
        .len()
        > 2)
}

#[cfg(feature = "pq-devnet")]
impl<S: xone_primitives::Signer> Registry<S> {
    /// `eth_call` of `data` to `to` at `latest`; the returned bytes.
    fn view(&self, to: Address, data: Vec<u8>) -> Result<Vec<u8>, String> {
        let v = self.call(
            "eth_call",
            serde_json::json!([{"to": to, "data": Bytes::from(data)}, "latest"]),
        )?;
        alloy_primitives::hex::decode(v.as_str().unwrap_or("0x")).map_err(|e| e.to_string())
    }

    /// One storage slot of the v0.5 registry at `latest`.
    fn v05_slot(&self, slot: B256) -> Result<U256, String> {
        self.call(
            "eth_getStorageAt",
            serde_json::json!([V05_REG, slot, "latest"]),
        )
        .and_then(qty)
    }

    /// Sends `data` to the v0.5 registry and waits for a successful receipt.
    fn v05_send(&self, what: &str, data: Bytes) -> Result<(), String> {
        use xone_primitives::Domain;
        let est = u64q(self.call(
            "eth_estimateGas",
            serde_json::json!([{"from": self.me, "to": V05_REG, "data": data}]),
        )?)
        .map_err(|e| format!("{what}: {e} (the call would fail; nothing sent)"))?;
        let gas = est + est / 5;
        let gas_price = qty(self.call("eth_gasPrice", serde_json::json!([]))?)?;
        let raw = signed_legacy(
            self.chain_id,
            self.nonce()?,
            gas_price,
            gas,
            V05_REG,
            &data,
            |d| {
                let s = self
                    .signer
                    .sign(Domain::TxEip155, d)
                    .map_err(|e| e.to_string())?;
                s.bytes[..]
                    .try_into()
                    .map_err(|_| "ECDSA signature is not 65 bytes".to_string())
            },
        )?;
        let hash = self.call(
            "eth_sendRawTransaction",
            serde_json::json!([Bytes::from(raw)]),
        )?;
        println!("{what}: sent, tx {hash}, gas {gas}");
        let receipt = self.receipt(&hash).map_err(|e| format!("{what}: {e}"))?;
        check_receipt(&hash, &receipt).map_err(|e| format!("{what}: {e}"))?;
        println!("{what}: included in block {}", receipt["blockNumber"]);
        Ok(())
    }

    /// The recoverable ECDSA signature `(v = 27 + recid, r, s)` of this validator's key over `digest`.
    fn ecdsa(&self, digest: &B256) -> Result<(u8, B256, B256), String> {
        let s = self
            .signer
            .sign(xone_primitives::Domain::TxEip155, digest)
            .map_err(|e| e.to_string())?;
        let b = &s.bytes[..];
        if b.len() != 65 || b[64] > 1 {
            return Err("ECDSA signature is not 65 bytes with recovery id 0 or 1".into());
        }
        Ok((
            27 + b[64],
            B256::from_slice(&b[..32]),
            B256::from_slice(&b[32..64]),
        ))
    }
}

/// Opens the ECDSA keystore and the node RPC for the v0.5 registry.
#[cfg(feature = "pq-devnet")]
fn v05_connect(m: &ArgMatches) -> Result<(Registry<impl xone_primitives::Signer>, bool), String> {
    use serde_json::json;
    use std::path::Path;
    let arg = |k: &str| m.get_one::<String>(k).cloned().unwrap_or_default();
    let (keystore, password, url) = (arg("keystore"), arg("password"), arg("rpc"));
    let rpc = xone_rpc_client::Client::new(&url).map_err(|e| format!("--rpc {url}: {e}"))?;
    let v05 = v05_chain(&rpc)?;
    let (me, signer) =
        xone_node::keystore::local_signer(Path::new(&keystore), Path::new(&password))?;
    let mut reg = Registry {
        rpc,
        me,
        signer,
        chain_id: 0,
        target: 0,
    };
    if !v05 {
        return Ok((reg, false));
    }
    reg.chain_id = u64q(reg.call("eth_chainId", json!([]))?)?;
    let sel = &alloy_primitives::keccak256("targetEpoch()")[..4];
    reg.target = u64q(reg.call(
        "eth_call",
        json!([{"to": V05_REG, "data": Bytes::copy_from_slice(sel)}, "latest"]),
    )?)?;
    println!(
        "validator {me}, chain {}, registry {V05_REG} (v0.5 PQRegistry), target epoch {}",
        reg.chain_id, reg.target
    );
    Ok((reg, true))
}

/// The 0x88 owner of `candidate`.
#[cfg(feature = "pq-devnet")]
fn v05_owner<S: xone_primitives::Signer>(
    reg: &Registry<S>,
    candidate: Address,
) -> Result<Address, String> {
    let mut data = selector("getCandidateOwner(address)");
    data.extend_from_slice(candidate.into_word().as_slice());
    let out = reg.view(
        alloy_primitives::address!("0000000000000000000000000000000000000088"),
        data,
    )?;
    if out.len() != 32 {
        return Err(format!("0x88 getCandidateOwner({candidate}): bad answer"));
    }
    let owner = Address::from_slice(&out[12..]);
    if owner.is_zero() {
        return Err(format!("{candidate} has no owner in 0x88"));
    }
    Ok(owner)
}

/// `xone pq register` on a v0.5 chain: `registerOwnerPQ` (when this validator is its own 0x88
/// owner and the owner key is not registered yet), then the 3-signature `registerCandidatePQ`
/// with the seal key as the candidate key. Both keys land in `PQRegistry` 0x...009b, which the
/// BFT key reader, `xone pq status` and `eth_getPqRoleKey` read.
///
/// Side-channel note: the PQ secret keys stay inside the keystore objects that sign; only public
/// keys, signatures and public chain data are sent or printed.
#[cfg(feature = "pq-devnet")]
/// The seal key used as the v0.5 candidate and owner key must have the public-key length of its
/// scheme id; the v0.5 registry itself checks the scheme.
#[cfg(feature = "pq-devnet")]
fn v05_seal_scheme(seal: &xone_consensus::v2::hybrid::PqKey) -> Result<u16, String> {
    let id = seal.id();
    match xone_primitives::pq_sizes(id) {
        Some(sz) if sz.public_key == seal.public_key().len() => Ok(id),
        _ => Err(format!(
            "seal key: PQ id {id:#06x} is unknown or its public key length does not match"
        )),
    }
}

#[cfg(feature = "pq-devnet")]
fn v05_register(
    m: &ArgMatches,
    reg: &Registry<impl xone_primitives::Signer>,
) -> Result<(), String> {
    use xone_consensus::v2::pq_registry_a1::{
        framed_digest, key_hash, read_candidate_record, read_nonce, read_owner_pq_hash,
    };
    let keys = role_keys(m)?;
    let seal = keys
        .iter()
        .find(|(r, _)| *r == Role::Seal)
        .map(|(_, k)| k)
        .ok_or("--pq.keyfile: no seal key")?;
    let scheme = v05_seal_scheme(seal)?;
    let pk = seal.public_key();
    let me = reg.me;
    let owner = v05_owner(reg, me)?;
    if owner != me {
        return Err(format!(
            "the 0x88 owner of {me} is {owner}, not the validator itself; registerOwnerPQ must be sent by the owner and xone pq register cannot sign the owner consent for another owner"
        ));
    }
    let load = |s: B256| reg.v05_slot(s).unwrap_or(U256::ZERO);
    let kh = key_hash(scheme, &pk);
    // 1. owner key
    match read_owner_pq_hash(me, load) {
        Some(h) if h == kh => println!("owner: already registered, skipped"),
        Some(_) => return Err("owner: a different owner PQ key is registered".into()),
        None => {
            let nonce = read_nonce(me, load);
            let d = framed_digest(
                "XDC-PQ-V05-REG-OWNER",
                reg.chain_id,
                V05_REG,
                me,
                nonce,
                &v05_payload(scheme, &pk),
            )
            .ok_or("digest")?;
            let pop = seal.sign(d.as_slice())?;
            reg.v05_send(
                "owner",
                Bytes::from(v05_register_owner_calldata(false, scheme, &pk, &pop)),
            )?;
        }
    }
    // 2. candidate key
    let rec = read_candidate_record(me, load);
    if rec.retired {
        return Err("candidate: retired".into());
    }
    if let Some(a) = &rec.active {
        if a.key_hash == kh {
            println!("candidate: already registered, skipped");
            return Ok(());
        }
        return Err("candidate: a different candidate PQ key is registered".into());
    }
    let nonce = read_nonce(me, load);
    let payload = v05_payload(scheme, &pk);
    let digest = |tag: &str| {
        framed_digest(tag, reg.chain_id, V05_REG, me, nonce, &payload).ok_or("digest".to_string())
    };
    let (v, r, s) = reg.ecdsa(&digest("XDC-PQ-V05-REG-CAND-ECDSA")?)?;
    let pop = seal.sign(digest("XDC-PQ-V05-REG-CAND-POP")?.as_slice())?;
    let owner_sig = seal.sign(digest("XDC-PQ-V05-REG-CAND-OWNER")?.as_slice())?;
    reg.v05_send(
        "candidate",
        Bytes::from(v05_register_candidate_calldata(
            me, scheme, &pk, &pop, v, r, s, scheme, &pk, &owner_sig,
        )),
    )?;
    let rec = read_candidate_record(me, load);
    match &rec.active {
        Some(a) if a.key_hash == kh && a.public_key == pk => {
            println!(
                "candidate: MATCH scheme {:#06x} from epoch {}",
                a.scheme_id, a.activation_epoch
            );
            Ok(())
        }
        _ => Err("candidate: MISMATCH after registration".into()),
    }
}

/// `xone pq revoke` on a v0.5 chain: `revokeCandidatePQ`, signed by the owner's PQ key (the seal
/// key when the validator is its own owner). One candidate key serves every role, so `--role`
/// selects nothing different and the candidate key is retired for all roles.
///
/// The revoke payload is `abi.encode(activeKeyHash)`.
#[cfg(feature = "pq-devnet")]
fn v05_revoke(m: &ArgMatches, reg: &Registry<impl xone_primitives::Signer>) -> Result<(), String> {
    use xone_consensus::v2::pq_registry_a1::{framed_digest, read_candidate_record, read_nonce};
    let keys = role_keys(m)?;
    let seal = keys
        .iter()
        .find(|(r, _)| *r == Role::Seal)
        .map(|(_, k)| k)
        .ok_or("--pq.keyfile: no seal key")?;
    v05_seal_scheme(seal)?;
    let me = reg.me;
    let owner = v05_owner(reg, me)?;
    if owner != me {
        return Err(format!(
            "the 0x88 owner of {me} is {owner}; revokeCandidatePQ needs the owner's PQ signature"
        ));
    }
    let load = |s: B256| reg.v05_slot(s).unwrap_or(U256::ZERO);
    let rec = read_candidate_record(me, load);
    let Some(active) = rec.active.as_ref().filter(|_| !rec.retired) else {
        println!("candidate: not registered or already revoked, nothing sent");
        return Ok(());
    };
    let nonce = read_nonce(me, load);
    let d = framed_digest(
        "XDC-PQ-V05-REVOKE-CAND",
        reg.chain_id,
        V05_REG,
        me,
        nonce,
        active.key_hash.as_slice(),
    )
    .ok_or("digest")?;
    let sig = seal.sign(d.as_slice())?;
    reg.v05_send(
        "candidate",
        Bytes::from(v05_revoke_candidate_calldata(
            me,
            seal.id(),
            &seal.public_key(),
            &sig,
        )),
    )?;
    let rec = read_candidate_record(me, load);
    if rec.retired {
        println!("candidate: REVOKED");
        Ok(())
    } else {
        Err("candidate: not revoked".into())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// `xone pq keygen --scheme` takes mldsa65 (default) and mldsa87 only; register and revoke
    /// refuse ML-DSA-87 role keys before connecting, since the registry stores only 1,952-byte keys.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn keygen_scheme_and_registry_key_length() {
        use xone_consensus::v2::hybrid::{PqKey, ML_DSA_65, ML_DSA_87};
        assert_eq!(keygen_scheme("").unwrap(), ML_DSA_65);
        assert_eq!(keygen_scheme("mldsa65").unwrap(), ML_DSA_65);
        assert_eq!(keygen_scheme("mldsa87").unwrap(), ML_DSA_87);
        assert!(keygen_scheme("mldsa44").is_err());
        let k65 = |b| {
            (
                Role::Seal,
                PqKey::from_seed_for(ML_DSA_65, &[b; 32]).unwrap(),
            )
        };
        assert!(registry_keys_only(&[k65(1), k65(2)]).is_ok());
        let k87 = (
            Role::Vote,
            PqKey::from_seed_for(ML_DSA_87, &[3; 32]).unwrap(),
        );
        let e = registry_keys_only(&[k65(1), k87]).unwrap_err();
        assert!(e.starts_with("role 1: a 2592-byte public key"), "{e}");
        assert!(e.contains("--pq-pair mldsa87"), "{e}");
    }

    /// `xone pq signer` refuses chain ids 1, 50 and 51 before it reads a keystore; another id
    /// gets past the chain check and stops at the keystore.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn signer_refuses_chain_ids_1_50_and_51() {
        let cmd = ["chainid", "keystore", "password"]
            .into_iter()
            .fold(clap::Command::new("signer"), |c, a| {
                c.arg(clap::Arg::new(a).long(a))
            });
        let run = |id: &str| signer(&cmd.clone().get_matches_from(["signer", "--chainid", id]));
        for id in ["1", "50", "51"] {
            assert_eq!(
                run(id).unwrap_err(),
                format!("refused on chain id {id}: this signer holds software keys")
            );
        }
        for id in ["5051", "777"] {
            let e = run(id).unwrap_err();
            assert!(e.starts_with("--keystore"), "chain {id}: {e}");
        }
        assert!(run("x").unwrap_err().contains("not a number"));
    }

    #[cfg(feature = "pq-devnet")]
    #[test]
    fn the_pq_tools_refuse_exactly_the_live_chains() {
        for id in [1u64, 50, 51] {
            let e = refuse_live_chain(id, "why").unwrap_err();
            assert_eq!(e, format!("refused on chain id {id}: why"));
        }
        for id in [0u64, 2, 49, 52, 551, 2040, 5051, 5059, u64::MAX] {
            assert_eq!(refuse_live_chain(id, "why"), Ok(()), "{id}");
        }
    }

    /// A node mock for the reads of `send_view`: the registry of `me` holds `registered` at the
    /// pending view only (the entry of a transaction in the pool) and nothing at `latest`. Every
    /// call is logged with its block tag.
    #[cfg(feature = "pq-devnet")]
    struct Node {
        chain_id: u64,
        me: Address,
        registered: Option<(u16, Vec<u8>)>,
        log: std::cell::RefCell<Vec<(String, String)>>,
    }

    #[cfg(feature = "pq-devnet")]
    impl Node {
        fn call(&self, method: &str, p: serde_json::Value) -> Result<serde_json::Value, String> {
            use serde_json::json;
            let tag = p.as_array().and_then(|a| a.last()).and_then(|v| v.as_str());
            self.log
                .borrow_mut()
                .push((method.to_owned(), tag.unwrap_or_default().to_owned()));
            match method {
                "eth_chainId" => Ok(json!(format!("{:#x}", self.chain_id))),
                "eth_getStorageAt" => {
                    let slot: B256 = p[1].as_str().unwrap().parse().unwrap();
                    let words = match (&self.registered, tag) {
                        (Some((alg, key)), Some("pending")) => {
                            xone_primitives::pq_tx::registry_writes(self.me, *alg, key)
                        }
                        _ => Vec::new(),
                    };
                    let w = words.iter().find(|(s, _)| *s == slot).map(|(_, v)| *v);
                    Ok(json!(format!("{:#x}", w.unwrap_or_default())))
                }
                "eth_getTransactionCount" => {
                    Ok(json!(if tag == Some("pending") { "0x7" } else { "0x3" }))
                }
                other => Err(format!("{other}: unexpected")),
            }
        }

        fn view(&self, alg: u16, key: &[u8]) -> Result<(u8, u64), String> {
            send_view(&|m, p| self.call(m, p), self.me, alg, key)
                .map(|(_, mode, nonce)| (mode, nonce))
        }
    }

    #[cfg(feature = "pq-devnet")]
    fn node(registered: Option<(u16, Vec<u8>)>) -> Node {
        Node {
            chain_id: 5051,
            me: Address::repeat_byte(0x11),
            registered,
            log: Default::default(),
        }
    }

    #[cfg(feature = "pq-devnet")]
    fn pk(alg: u16, fill: u8) -> Vec<u8> {
        vec![fill; xone_primitives::pq_sizes(alg).unwrap().public_key]
    }

    /// No entry registers the key (mode 0), the same key sends mode 1, another key (of the same
    /// scheme or of another one) is refused and names the registered scheme.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn send_picks_the_mode_from_the_registry_entry() {
        use xone_primitives::pq_tx::{MODE_HYBRID, MODE_REGISTER};
        let (mine, other) = (pk(2, 1), pk(2, 2));
        assert_eq!(node(None).view(2, &mine), Ok((MODE_REGISTER, 7)));
        assert_eq!(
            node(Some((2, mine.clone()))).view(2, &mine),
            Ok((MODE_HYBRID, 7))
        );
        let e = node(Some((2, other))).view(2, &mine).unwrap_err();
        assert!(e.contains("another PQ key (id 0x0002)"), "{e}");
        let e = node(Some((3, pk(3, 1)))).view(2, &mine).unwrap_err();
        assert!(e.contains("another PQ key (id 0x0003)"), "{e}");
        // the same bytes under another scheme id are another key
        let e = node(Some((3, mine.clone()))).view(2, &mine);
        assert!(e.is_err());
        // so are the same bytes under the id of another scheme of the same key size
        let (first, second) = (0x0004u16, 0x000bu16);
        let size = |id| xone_primitives::pq_sizes(id).unwrap().public_key;
        assert_eq!(size(first), size(second));
        let same = pk(first, 9);
        let e = node(Some((first, same.clone())))
            .view(second, &same)
            .unwrap_err();
        assert!(e.contains("another PQ key (id 0x0004)"), "{e}");
    }

    /// The entry and the nonce are read at the same block tag, "pending". A registration that
    /// is only in the pool (a first `--no-wait` send) is seen, so the second send is mode 1 and
    /// does not build a second registration.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn send_reads_the_registry_and_the_nonce_at_pending() {
        let mine = pk(2, 1);
        let n = node(Some((2, mine.clone())));
        assert_eq!(
            n.view(2, &mine),
            Ok((xone_primitives::pq_tx::MODE_HYBRID, 7))
        );
        let log = n.log.borrow();
        let reads = |m: &str| log.iter().filter(|(x, _)| x == m).collect::<Vec<_>>();
        assert!(!reads("eth_getStorageAt").is_empty());
        assert_eq!(reads("eth_getTransactionCount").len(), 1);
        for (m, tag) in reads("eth_getStorageAt")
            .into_iter()
            .chain(reads("eth_getTransactionCount"))
        {
            assert_eq!(tag, "pending", "{m}");
        }
    }

    /// `xone pq send` refuses chain ids 1, 50 and 51 on the first read: no registry slot, nonce or
    /// fee is read, and the error names the chain. Another chain id goes on and returns its id.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn send_refuses_the_live_chains_before_any_state_read() {
        let mine = pk(2, 1);
        for id in [1u64, 50, 51] {
            let mut n = node(None);
            n.chain_id = id;
            let e = n.view(2, &mine).unwrap_err();
            assert_eq!(
                e,
                format!("refused on chain id {id}: type 0x50 is a PQ devnet transaction")
            );
            let log = n.log.borrow();
            assert_eq!(log.len(), 1, "chain {id}: {log:?}");
            assert_eq!(log[0].0, "eth_chainId");
        }
        let mut n = node(None);
        n.chain_id = 5051;
        let (chain, ..) = send_view(&|m, p| n.call(m, p), n.me, 2, &mine).unwrap();
        assert_eq!(chain, 5051);
    }

    /// A read error stops the send, whichever read fails.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn send_stops_on_a_read_error() {
        let all_fail = |m: &str, _: serde_json::Value| -> Result<serde_json::Value, String> {
            Err(format!("{m}: HTTP 500"))
        };
        let e = send_view(&all_fail, Address::ZERO, 2, &pk(2, 1)).unwrap_err();
        assert_eq!(e, "eth_chainId: HTTP 500");
        let bad_storage = |m: &str, _: serde_json::Value| match m {
            "eth_chainId" => Ok(serde_json::json!("0x309")),
            _ => Err(format!("{m}: HTTP 500")),
        };
        let e = send_view(&bad_storage, Address::ZERO, 2, &pk(2, 1)).unwrap_err();
        assert_eq!(e, "eth_getStorageAt: HTTP 500");
        let bad_nonce = |m: &str, _: serde_json::Value| match m {
            "eth_chainId" => Ok(serde_json::json!("0x309")),
            "eth_getStorageAt" => Ok(serde_json::json!("0x0")),
            _ => Err(format!("{m}: HTTP 500")),
        };
        let e = send_view(&bad_nonce, Address::ZERO, 2, &pk(2, 1)).unwrap_err();
        assert_eq!(e, "eth_getTransactionCount: HTTP 500");
    }

    /// A mined transaction that reverted (status 0x0, or no status) is an error that names the
    /// hash and the block.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn send_fails_unless_the_receipt_status_is_one() {
        use serde_json::json;
        let hash = json!("0xabc");
        assert_eq!(
            check_receipt(&hash, &json!({"status": "0x1", "blockNumber": "0x9"})),
            Ok(())
        );
        for status in [json!("0x0"), json!(null), json!("0x01"), json!(1)] {
            let e =
                check_receipt(&hash, &json!({"status": status, "blockNumber": "0x9"})).unwrap_err();
            assert!(e.starts_with("\"0xabc\" failed in block \"0x9\""), "{e}");
        }
    }

    #[test]
    fn revoke_takes_one_role_by_name() {
        assert_eq!(revoke_role("seal"), Ok(Role::Seal));
        assert_eq!(revoke_role("vote"), Ok(Role::Vote));
        assert_eq!(revoke_role("timeout"), Ok(Role::Timeout));
        assert!(revoke_role("sign-tx").is_err());
    }

    fn open_key(pk: &[u8], to: u64) -> KeyState {
        KeyState::Active(xone_primitives::pq_registry::RoleKey {
            alg_id: 0x0002,
            public_key: pk.to_vec().into(),
            valid_from_epoch: 1,
            valid_to_epoch: to,
        })
    }

    #[test]
    fn revoke_precheck_names_why_nothing_is_sent() {
        let (pk, other) = ([1u8; 4], [2u8; 4]);
        assert_eq!(revoke_precheck(&open_key(&pk, 0), &pk, 2, 5), Ok(true));
        assert_eq!(revoke_precheck(&KeyState::Revoked, &pk, 2, 5), Ok(false));
        let scheduled = revoke_precheck(&open_key(&pk, 9), &pk, 2, 5).unwrap_err();
        assert_eq!(
            scheduled,
            "role 2: the key already has a change scheduled at epoch 9"
        );
        let wrong = revoke_precheck(&open_key(&other, 0), &pk, 2, 5).unwrap_err();
        assert!(wrong.contains("not the key of --pq.keyfile"), "{wrong}");
        let wrong = revoke_precheck(&open_key(&other, 9), &pk, 2, 5).unwrap_err();
        assert!(wrong.contains("not the key of --pq.keyfile"), "{wrong}");
        let none = revoke_precheck(&KeyState::Unregistered, &pk, 2, 5).unwrap_err();
        assert_eq!(none, "role 2: no key registered by epoch 5");
    }

    #[test]
    fn registry_read_failure_propagates() {
        let result = try_read(Address::ZERO, Role::Seal, 0, |_| Err("HTTP 429"));
        assert!(matches!(result, Err("HTTP 429")));
    }

    fn sign_with(key: &secp256k1::SecretKey, d: &B256) -> Result<[u8; 65], String> {
        let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
            secp256k1::Message::from_digest(d.0),
            key,
        );
        let (id, rs) = sig.serialize_compact();
        let mut out = [0u8; 65];
        out[..64].copy_from_slice(&rs);
        out[64] = u8::from(id);
        Ok(out)
    }

    /// The signing hash of the EIP-155 example (nonce 9, 20 gwei, 21000 gas, 1 ether to 0x3535..35,
    /// chain 1).
    #[test]
    fn legacy_signing_hash_matches_the_eip155_example() {
        let to: Address = "0x3535353535353535353535353535353535353535"
            .parse()
            .unwrap();
        let value = U256::from(10u64).pow(U256::from(18));
        let gp = U256::from(20_000_000_000u64);
        let fields: [&dyn Encodable; 6] = [&9u64, &gp, &21000u64, &to, &value, &Bytes::new()];
        assert_eq!(
            alloy_primitives::keccak256(legacy_rlp(&fields, &[&1u64, &0u8, &0u8])).to_string(),
            "0xdaf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53"
        );
    }

    /// A register transaction decodes with the node's own decoder: chain 5051, the sender is the
    /// signing key, the call goes to 0x...5051 with the calldata, at 625 gwei.
    #[test]
    fn a_signed_register_decodes_to_the_registry_call() {
        let key = secp256k1::SecretKey::from_secret_bytes([0x46; 32]).unwrap();
        let me = xone_node::netgen::address_of(&key);
        let reg = xone_primitives::pq_registry::PQ_ROLE_REGISTRY_ADDRESS;
        let data = Bytes::from(xone_primitives::pq_registry::register_calldata(
            1, &[7; 1952], &[9; 3309],
        ));
        let gp = U256::from(625_000_000_000u64);
        let raw =
            signed_legacy(5051, 3, gp, 7_140_000, reg, &data, |d| sign_with(&key, d)).unwrap();
        let t = xone_executor::tx::decode_stored(&raw, 5051, None).unwrap();
        assert_eq!(
            (t.from, t.to, t.nonce, t.gas, t.gas_price),
            (me, Some(reg), 3, 7_140_000, gp)
        );
        assert_eq!((t.chain_id, &t.data), (Some(5051), &data));
    }

    fn reg_key(from: u64, to: u64) -> xone_primitives::pq_registry::RoleKey {
        xone_primitives::pq_registry::RoleKey {
            alg_id: 2,
            public_key: Bytes::from(vec![7u8; 1952]),
            valid_from_epoch: from,
            valid_to_epoch: to,
        }
    }

    /// Registered, not registered, registered for a later epoch, and revoked candidates, read from
    /// registry storage, and the count against the proposed minimum.
    #[test]
    fn status_reports_each_candidate_and_the_proposed_minimum() {
        use std::collections::HashMap;
        use xone_primitives::pq_registry::{writes, Role};
        let [a, b, c, d] = [1u8, 2, 3, 4].map(Address::repeat_byte);
        let mut store: HashMap<B256, U256> = HashMap::new();
        store.extend(writes(a, Role::Vote, 0, &reg_key(10, 0)));
        store.extend(writes(c, Role::Vote, 0, &reg_key(13, 0)));
        store.extend(writes(d, Role::Vote, 0, &reg_key(5, 11)));
        // a seal key alone does not count
        store.extend(writes(b, Role::Seal, 0, &reg_key(10, 0)));
        let sload = |s: B256| Ok::<_, String>(store.get(&s).copied().unwrap_or_default());
        let rows = status_rows(&[a, b, c, d], 12, sload).unwrap();
        let states: Vec<&str> = rows
            .iter()
            .map(|(_, s)| match s {
                KeyState::Active(_) => "active",
                KeyState::Revoked => "revoked",
                KeyState::Unregistered => "no",
            })
            .collect();
        assert_eq!(states, ["active", "no", "no", "revoked"]);
        let out = render_status(&rows, 12, 6, true);
        assert!(
            out.starts_with("vote-role keys for registry epoch 12\n"),
            "{out}"
        );
        assert!(
            out.contains(&format!("{a:#x}  yes         0x0002  10\n")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{b:#x}  no          -       -\n")),
            "{out}"
        );
        assert!(
            out.contains(&format!("{d:#x}  revoked     -       -\n")),
            "{out}"
        );
        assert!(out.ends_with(
            "minimum: 4 needed (proposed, owner to pick; current set 6), 1 of 4 registered -> below the proposed minimum\n"
        ), "{out}");
        // from epoch 13 the later key counts too; four registered of a set of 3 meets the floor
        let mut more = store.clone();
        more.extend(writes(b, Role::Vote, 0, &reg_key(13, 0)));
        more.extend(writes(d, Role::Vote, 1, &reg_key(12, 0)));
        let sload = |s: B256| Ok::<_, String>(more.get(&s).copied().unwrap_or_default());
        let rows = status_rows(&[a, b, c, d], 13, sload).unwrap();
        let out = render_status(&rows, 13, 3, true);
        assert!(
            out.ends_with("4 of 4 registered -> meets the proposed minimum\n"),
            "{out}"
        );
    }

    #[test]
    fn proposed_minimum_is_two_thirds_with_a_floor_of_four() {
        let got: Vec<usize> = [0, 3, 6, 7, 21, 108].map(proposed_minimum).to_vec();
        assert_eq!(got, [4, 4, 4, 5, 14, 72]);
    }

    #[test]
    fn a_storage_read_error_stops_the_status() {
        let r = status_rows(&[Address::ZERO], 1, |_| Err::<U256, _>("HTTP 429"));
        assert_eq!(r, Err("HTTP 429"));
    }

    /// A fake chain for `status_report`: the registry and 0x88 have code, 0x88 lists
    /// `candidates` (all active), the registry holds `store`, and `set` is the reply of
    /// `XDPoS_getMasternodesByNumber`.
    struct Chain {
        code: Vec<Address>,
        candidates: Vec<Address>,
        store: std::collections::HashMap<B256, U256>,
        set: Result<serde_json::Value, String>,
    }

    impl Chain {
        fn new(candidates: &[Address], registered: &[Address], set_size: usize) -> Self {
            use xone_primitives::pq_registry::{writes, PQ_ROLE_REGISTRY_ADDRESS as REG};
            let mut store = std::collections::HashMap::new();
            for &a in registered {
                store.extend(writes(a, Role::Vote, 0, &reg_key(1, 0)));
            }
            let masternodes = vec![Address::ZERO; set_size];
            Chain {
                code: vec![REG, super::super::invariants::VALIDATOR],
                candidates: candidates.to_vec(),
                store,
                set: Ok(serde_json::json!({"Masternodes": masternodes, "Error": null})),
            }
        }

        fn call(&self, method: &str, p: serde_json::Value) -> Result<serde_json::Value, String> {
            use super::super::invariants::sel;
            use serde_json::json;
            let word =
                |v: U256| format!("0x{}", alloy_primitives::hex::encode(v.to_be_bytes::<32>()));
            match method {
                "eth_blockNumber" => Ok(json!("0x64")),
                "eth_getCode" => {
                    let a: Address = p[0].as_str().unwrap().parse().unwrap();
                    Ok(json!(if self.code.contains(&a) { "0x60" } else { "0x" }))
                }
                "eth_call" => {
                    let data =
                        alloy_primitives::hex::decode(p[0]["data"].as_str().unwrap()).unwrap();
                    if data[..4] == sel("targetEpoch()")[..] {
                        Ok(json!(word(U256::from(12))))
                    } else if data[..4] == sel("getCandidates()")[..] {
                        let mut out =
                            word(U256::from(32)) + &word(U256::from(self.candidates.len()))[2..];
                        for c in &self.candidates {
                            out += &word(U256::from_be_slice(c.as_slice()))[2..];
                        }
                        Ok(json!(out))
                    } else {
                        Ok(json!(word(U256::from(1))))
                    }
                }
                "eth_getStorageAt" => {
                    let slot: B256 = p[1].as_str().unwrap().parse().unwrap();
                    Ok(json!(format!(
                        "{:#x}",
                        self.store.get(&slot).copied().unwrap_or_default()
                    )))
                }
                "XDPoS_getMasternodesByNumber" => self.set.clone(),
                other => Err(format!("{other}: unexpected")),
            }
        }

        fn status(&self, only: Option<Vec<&str>>) -> Result<String, String> {
            status_report(&|m, p| self.call(m, p), None, only)
        }
    }

    /// A repeated `--address` is read and counted once, and rows keep the order first given.
    #[test]
    fn a_repeated_address_is_counted_once_in_order() {
        let [a, b] = [Address::repeat_byte(1), Address::repeat_byte(2)];
        let chain = Chain::new(&[a, b], &[a], 6);
        let (sa, sb) = (format!("{a:#x}"), format!("{b:#x}"));
        let out = chain.status(Some(vec![&sb, &sa, &sb, &sa])).unwrap();
        assert_eq!(out.matches(&sa).count(), 1, "{out}");
        assert_eq!(out.matches(&sb).count(), 1, "{out}");
        assert!(out.find(&sb).unwrap() < out.find(&sa).unwrap(), "{out}");
        assert!(out.contains("1 of 2 queried registered"), "{out}");
        assert_eq!(dedup(vec![b, a, b, a, b]), [b, a]);
    }

    /// An `--address` query prints the count of the queried validators and no verdict on the network;
    /// the run over all candidates of 0x88 judges the whole set.
    #[test]
    fn an_address_query_is_not_judged_against_the_network_minimum() {
        let cands: Vec<Address> = (1..=6).map(Address::repeat_byte).collect();
        let chain = Chain::new(&cands, &cands[..5], 6);
        let one = format!("{:#x}", cands[0]);
        let subset = chain.status(Some(vec![&one])).unwrap();
        assert!(
            subset.ends_with("minimum: 4 needed for the whole set (proposed, owner to pick; current set 6); not judged for an --address query, 1 of 1 queried registered
"),
            "{subset}"
        );
        assert!(!subset.contains("->"), "{subset}");
        let full = chain.status(None).unwrap();
        assert!(
            full.contains(
                "registry epoch 12
"
            ),
            "{full}"
        );
        assert!(
            full.ends_with("minimum: 4 needed (proposed, owner to pick; current set 6), 5 of 6 registered -> meets the proposed minimum
"),
            "{full}"
        );
        let few = Chain::new(&cands, &cands[..2], 6).status(None).unwrap();
        assert!(
            few.ends_with(
                "2 of 6 registered -> below the proposed minimum
"
            ),
            "{few}"
        );
    }

    /// The status line of the chain PQ policy: the row with its hash, `none`, or a node without
    /// the method; the status report carries it under the block line.
    #[test]
    fn the_status_shows_the_chain_pq_policy() {
        let v = serde_json::json!({
            "version": 1,
            "consensus": {"pair": "ecdsa+mldsa65"},
            "accounts": {"schemes": [2, 3]},
            "minCategory": 3,
            "activation": {"registration": 1800, "hybrid": 3600},
            "policyHash": "0xabcd",
        });
        assert_eq!(
            policy_line(&Ok(v)),
            "chain PQ policy: version 1 policyHash 0xabcd consensus ecdsa+mldsa65 accounts [2,3] minCategory 3 registration 1800 hybrid 3600"
        );
        assert_eq!(
            policy_line(&Ok(serde_json::Value::Null)),
            "chain PQ policy: none"
        );
        assert_eq!(
            policy_line(&Err("xdc_pqPolicy: method not found".into())),
            "chain PQ policy: not reported (xdc_pqPolicy: method not found)"
        );
        let a = Address::repeat_byte(1);
        let out = Chain::new(&[a], &[a], 6).status(None).unwrap();
        assert!(
            out.starts_with("block 100\nchain PQ policy: not reported (xdc_pqPolicy: unexpected)\nvote-role keys"),
            "{out}"
        );
    }

    /// `policy-check` prints the hash the node computes at start, and refuses what the node refuses.
    #[test]
    fn policy_check_reports_the_hash_and_refuses_what_start_refuses() {
        let mut g: serde_json::Value =
            serde_json::from_str(xone_chainspec::Network::Net2040.genesis_json()).unwrap();
        g["config"]["chainId"] = 9933.into();
        assert!(policy_report(&g.to_string())
            .unwrap_err()
            .contains("no xonePqPolicy row"));
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&g.to_string()).unwrap();
        let e = spec.xdpos.epoch;
        let r = (spec.xdpos.v2.as_ref().unwrap().switch_block / e + 1) * e;
        let row = |ids: &[u16]| {
            serde_json::json!({
                "version": 1,
                "consensus": { "pair": "ecdsa+mldsa65", "mode": "hybrid", "aggregate": "none" },
                "accounts": { "schemes": ids, "mode": "hybrid" },
                "minCategory": 3,
                "activation": { "registration": r, "hybrid": r + 2 * e }
            })
        };
        g["config"][xone_chainspec::PQ_POLICY_KEY] = row(&[2, 3]);
        let p = xone_chainspec::ChainSpec::check_pq_policy_json(&g.to_string())
            .unwrap()
            .unwrap();
        let out = policy_report(&g.to_string()).unwrap();
        assert!(
            out.contains(&format!("policyHash: {:?}\n", p.policy_hash())),
            "{out}"
        );
        assert!(
            out.contains(
                "accounts (hybrid): 0x0002 ML-DSA-65 (category 3), 0x0003 ML-DSA-87 (category 5)"
            ),
            "{out}"
        );
        assert!(out.contains("consensus: ecdsa+mldsa65 = ECDSA and 0x0002 ML-DSA-65 (category 3), hybrid, aggregate none"), "{out}");
        g["config"][xone_chainspec::PQ_POLICY_KEY] = row(&[2, 0x16]);
        let err = policy_report(&g.to_string()).unwrap_err();
        assert!(err.contains("0x0016") && err.contains("stateful"), "{err}");
        g["config"][xone_chainspec::PQ_POLICY_KEY] = row(&[9]);
        let err = policy_report(&g.to_string()).unwrap_err();
        assert!(err.contains("below minCategory 3"), "{err}");
    }

    /// A transport error, an `Error` reply, or a reply without `Masternodes` fails the report; an
    /// `Error` of null (the success reply) does not.
    #[test]
    fn a_masternode_set_error_fails_the_status() {
        let a = Address::repeat_byte(1);
        let only = || Some(vec!["0x0101010101010101010101010101010101010101"]);
        let mut chain = Chain::new(&[a], &[a], 6);
        chain.set = Err("XDPoS_getMasternodesByNumber: HTTP 500".into());
        assert_eq!(
            chain.status(only()).unwrap_err(),
            "XDPoS_getMasternodesByNumber: HTTP 500"
        );
        chain.set = Ok(serde_json::json!({"Error": "can not get header by number 100"}));
        let e = chain.status(only()).unwrap_err();
        assert_eq!(
            e,
            "XDPoS_getMasternodesByNumber: \"can not get header by number 100\""
        );
        assert!(chain.status(None).is_err());
        // an Error beside a Masternodes list still fails
        chain.set = Ok(serde_json::json!({"Masternodes": [1], "Error": "stale"}));
        let e = chain.status(only()).unwrap_err();
        assert_eq!(e, "XDPoS_getMasternodesByNumber: \"stale\"");
        chain.set = Ok(serde_json::json!({"Round": 3}));
        let e = chain.status(only()).unwrap_err();
        assert!(e.contains("no Masternodes"), "{e}");
        assert_eq!(
            masternode_count(&serde_json::json!({"Masternodes": [1, 2], "Error": null})),
            Ok(2)
        );
    }

    /// A chain without the 0x88 contract fails the default run with a clear message; an `--address`
    /// run does not read 0x88.
    #[test]
    fn a_missing_validator_contract_is_named() {
        let a = Address::repeat_byte(1);
        let mut chain = Chain::new(&[a], &[a], 6);
        chain
            .code
            .retain(|c| *c != super::super::invariants::VALIDATOR);
        let e = chain.status(None).unwrap_err();
        assert!(e.starts_with("no validator contract at "), "{e}");
        assert!(chain
            .status(Some(vec!["0x0101010101010101010101010101010101010101"]))
            .is_ok());
    }
    /// The v0.5 calldata encoders of `xone pq register` / `xone pq revoke` match the ABI:
    /// selectors, head offsets and dynamic `bytes` bodies.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn v05_calldata_matches_the_registry_abi() {
        let sel = |s: &str| alloy_primitives::keccak256(s)[..4].to_vec();
        let word = |n: usize| U256::from(n).to_be_bytes::<32>().to_vec();
        let pk = vec![0xa5u8; 1_952];
        let pop = vec![0x5au8; 3_309];
        let owner = v05_register_owner_calldata(false, 2, &pk, &pop);
        assert_eq!(owner[..4], sel("registerOwnerPQ(uint16,bytes,bytes)")[..]);
        assert_eq!(owner[4 + 32..4 + 64], word(96)[..]);
        assert_eq!(owner[4 + 64..4 + 96], word(96 + 32 + 1_952 + 32 - 32)[..]);
        assert_eq!(owner.len(), 4 + 96 + 32 + 1_952 + 32 + 3_328);
        assert_eq!(
            v05_register_owner_calldata(true, 2, &pk, &pop)[..4],
            sel("registerVoterPQ(uint16,bytes,bytes)")[..]
        );

        let c = Address::repeat_byte(0x42);
        let cand = v05_register_candidate_calldata(
            c,
            2,
            &pk,
            &pop,
            28,
            B256::repeat_byte(1),
            B256::repeat_byte(2),
            2,
            &pk,
            &pop,
        );
        assert_eq!(
            cand[..4],
            sel("registerCandidatePQ((address,uint16,bytes,bytes,uint8,bytes32,bytes32,uint16,bytes,bytes))")[..]
        );
        let body = &cand[4 + 32..];
        assert_eq!(cand[4..4 + 32], word(32)[..]);
        assert_eq!(&body[12..32], c.as_slice());
        let at = |i: usize| U256::from_be_slice(&body[32 * i..32 * i + 32]);
        assert_eq!(at(2), U256::from(320));
        assert_eq!(at(3), U256::from(320 + 32 + 1_952));
        assert_eq!(at(4), U256::from(28));
        assert_eq!(at(8), U256::from(320 + 32 + 1_952 + 32 + 3_328));
        assert_eq!(at(9), U256::from(320 + 2 * (32 + 1_952) + 32 + 3_328));
        assert_eq!(body.len(), 320 + 2 * (32 + 1_952) + 2 * (32 + 3_328));
        // the first dynamic part starts at tuple offset 320 and carries its length
        assert_eq!(&body[320..352], &word(1_952)[..]);

        let rev = v05_revoke_candidate_calldata(c, 2, &pk, &pop);
        assert_eq!(
            rev[..4],
            sel("revokeCandidatePQ(address,uint16,bytes,bytes)")[..]
        );
        assert_eq!(rev[4 + 64..4 + 96], word(128)[..]);
        assert_eq!(rev[4 + 96..4 + 128], word(128 + 32 + 1_952)[..]);
    }

    /// `xone pq status` on a chain that has the v0.5 `PQRegistry` 0x...009b reports the
    /// candidate keys of 0x...009b and names that registry; a key only in 0x...5051 is not shown.
    #[test]
    fn v05_status_reads_009b_candidate_keys() {
        use xone_consensus::v2::pq_registry_a1::candidate_genesis_writes;
        let (a, b) = (Address::repeat_byte(0x51), Address::repeat_byte(0x52));
        let mut chain = Chain::new(&[a, b], &[b], 6);
        chain.code.push(V05_REG);
        let pk = vec![0x77u8; 1_952];
        chain
            .store
            .extend(candidate_genesis_writes(a, 0x0002, 3, &pk));
        let out = chain.status(None).unwrap();
        assert!(
            out.starts_with("registry 0x000000000000000000000000000000000000009b (v0.5 PQRegistry")
        );
        let line = |x: Address| {
            out.lines()
                .find(|l| l.starts_with(&format!("{x:#x}")))
                .unwrap()
                .to_string()
        };
        assert!(line(a).contains("yes"), "{}", line(a));
        assert!(line(a).contains("0x0002"), "{}", line(a));
        // b is registered only in the legacy registry
        assert!(line(b).contains(" no "), "{}", line(b));
        // an explicit --epoch before activation
        let early = status_report(&|m, p| chain.call(m, p), Some("2"), None).unwrap();
        let la = early
            .lines()
            .find(|l| l.starts_with(&format!("{a:#x}")))
            .unwrap()
            .to_string();
        assert!(la.contains(" no "), "{la}");
    }

    #[test]
    fn migration_check_verifies_verdicts_and_catches_open_paths() {
        let closed = serde_json::json!({
            "address": "0x1111111111111111111111111111111111111111",
            "blockNumber": "0x14",
            "nonce": "0x1",
            "publicKeyExposed": true,
            "code": { "kind": "retired", "delegate": "0x2222222222222222222222222222222222222222" },
            "paths": {
                "classicalTransaction": { "status": "closed", "rule": "setSelfDelegateBlock" },
                "eip7702Authorization": { "status": "closed", "rule": "setSelfDelegateBlock" },
                "ecrecover": { "status": "closed", "rule": "restrictedEcrecoverBlock" }
            },
            "verdict": "old-path-closed"
        });
        let retired_code = "0xef01012222222222222222222222222222222222222222";
        let report = evaluate_migration_check(&closed, retired_code, "0x1", true).unwrap();
        assert!(report.contains("verdict: old-path-closed"));

        let open = serde_json::json!({
            "address": "0x1111111111111111111111111111111111111111",
            "blockNumber": "0xf",
            "nonce": "0x1",
            "publicKeyExposed": true,
            "code": { "kind": "delegation", "delegate": "0x2222222222222222222222222222222222222222" },
            "paths": {
                "classicalTransaction": { "status": "open", "rule": "ecdsa" },
                "eip7702Authorization": { "status": "open", "rule": "eip7702" },
                "ecrecover": { "status": "open", "rule": "ecrecover" }
            },
            "verdict": "pq-key-added-old-path-open"
        });
        let del_code = "0xef01002222222222222222222222222222222222222222";
        assert!(evaluate_migration_check(&open, del_code, "0x1", false).is_ok());
        assert!(evaluate_migration_check(&open, del_code, "0x1", true).is_err());
    }
}
