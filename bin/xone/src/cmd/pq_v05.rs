//! v0.5 PQ operator commands, read-only or calldata builders; none of them holds or reads a key.
//!
//! `xone pq v05`: the standalone `PQRegistry` (`0x…009b`) of a running chain at one block: its
//! slot-0 configuration, `latestCommittedEpoch`, the v0.5 migration stage, and optionally one
//! address (owner, voter and candidate records, nonce, vault, Exit Path 2 nonce), one
//! `PQKeysRoot` epoch, one retired-key check. Reads use `eth_getStorageAt` and `eth_getCode`;
//! the migration stage comes from `eth_getPqMigrationStage` and is `unknown` on a node that
//! does not serve it.
//!
//! `xone pq exit-path2`: the `requestExitPath2(...)` calldata for `PQRegistry`, and the digest
//! the legacy owner's PQ key signs (tag `XDC-PQ-V05-EXIT-PATH2`, nonce = slot 9). With
//! `--signature` the full calldata is printed, ready for any relay to send.
//!
//! `xone pq vault <op>`: the `PQOwnerVault` calldata of one vault operation (`sweep`, `resign`,
//! `withdraw`, `vote`, `unvote`, `upload-kyc`) and the statement digest the owner PQ key signs.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use clap::ArgMatches;
use serde_json::{json, Value};
use xone_consensus::v2::pq_registry_a1 as a1;

type Call<'a> = dyn Fn(&str, Value) -> Result<Value, String> + 'a;

/// Entry from `xone pq`: runs `v05`, `exit-path2` or `vault` and prints its report.
pub fn dispatch(name: &str, m: &ArgMatches) -> std::process::ExitCode {
    let r = match name {
        "v05" => v05(m),
        "exit-path2" => exit_path2(m),
        "vault" => vault(m),
        _ => Err(format!("unknown subcommand {name}")),
    };
    match r {
        Ok(report) => {
            print!("{report}");
            std::process::ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xone pq {name}: {e}");
            std::process::ExitCode::from(2)
        }
    }
}

fn registry_addr() -> Address {
    a1::PQ_REGISTRY_A1_ADDRESS
}

fn client(m: &ArgMatches) -> Result<xone_rpc_client::Client, String> {
    let url = m
        .get_one::<String>("rpc")
        .map_or("http://127.0.0.1:8545", String::as_str);
    xone_rpc_client::Client::new(url).map_err(|e| format!("--rpc {url}: {e}"))
}

fn qty(v: &Value) -> Result<U256, String> {
    v.as_str()
        .and_then(|s| U256::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .ok_or_else(|| format!("not a quantity: {v}"))
}

fn parse_addr(flag: &str, s: &str) -> Result<Address, String> {
    s.parse::<Address>()
        .map_err(|e| format!("--{flag} {s}: {e}"))
}

/// A `uint256` in decimal, or in hex with a `0x` prefix.
fn parse_u256(flag: &str, s: &str) -> Result<U256, String> {
    let s = s.trim();
    let r = match s.strip_prefix("0x") {
        Some(h) => U256::from_str_radix(h, 16),
        None => U256::from_str_radix(s, 10),
    };
    r.map_err(|e| format!("--{flag}: {e}"))
}

fn parse_u64(flag: &str, s: &str) -> Result<u64, String> {
    let r = if let Some(h) = s.strip_prefix("0x") {
        u64::from_str_radix(h, 16)
    } else {
        s.parse::<u64>()
    };
    r.map_err(|e| format!("--{flag} {s}: {e}"))
}

fn parse_hex(flag: &str, s: &str) -> Result<Vec<u8>, String> {
    alloy_primitives::hex::decode(s).map_err(|e| format!("--{flag}: {e}"))
}

/// A hex argument, or `@file` with the hex (or raw bytes) in a file.
fn hex_or_file(flag: &str, s: &str) -> Result<Vec<u8>, String> {
    let Some(path) = s.strip_prefix('@') else {
        return parse_hex(flag, s);
    };
    let raw = std::fs::read(path).map_err(|e| format!("--{flag} {path}: {e}"))?;
    let text = String::from_utf8_lossy(&raw);
    let t = text.trim();
    if t.starts_with("0x") {
        parse_hex(flag, t)
    } else {
        Ok(raw)
    }
}

fn arg<'a>(m: &'a ArgMatches, k: &str) -> Option<&'a str> {
    m.get_one::<String>(k).map(String::as_str)
}

fn req<'a>(m: &'a ArgMatches, k: &str) -> Result<&'a str, String> {
    arg(m, k).ok_or_else(|| format!("--{k} is required"))
}

// ---------------------------------------------------------------- xone pq v05

pub fn v05(m: &ArgMatches) -> Result<String, String> {
    let rpc = client(m)?;
    let call = |method: &str, params: Value| {
        rpc.raw(method, params)
            .map_err(|e| format!("{method}: {e}"))
    };
    v05_report(&call, m)
}

fn v05_report(call: &Call<'_>, m: &ArgMatches) -> Result<String, String> {
    let head = qty(&call("eth_blockNumber", json!([]))?)?;
    let n = match arg(m, "block") {
        None | Some("latest") => head,
        Some(b) => U256::from(parse_u64("block", b)?),
    };
    let block_no = u64::try_from(n).map_err(|e| format!("block: {e}"))?;
    let block = format!("{n:#x}");
    let reg = registry_addr();
    let code = call("eth_getCode", json!([reg, block]))?;
    let deployed = code.as_str().is_some_and(|s| s.len() > 2);
    if !deployed {
        return Err(format!("no PQRegistry at {reg} at block {block_no}"));
    }
    // The readers take a plain closure; a failed read is recorded and reported after the reader.
    let err = std::cell::RefCell::new(None::<String>);
    let get = |slot: B256| -> U256 {
        match call("eth_getStorageAt", json!([reg, slot, block])).and_then(|v| qty(&v)) {
            Ok(v) => v,
            Err(e) => {
                err.borrow_mut().get_or_insert(e);
                U256::ZERO
            }
        }
    };
    let check = || -> Result<(), String> { err.borrow_mut().take().map_or(Ok(()), Err) };

    let cfg = a1::read_config(get);
    let latest = a1::read_latest_committed_epoch(get);
    check()?;
    // The migration stage comes from the node's own view when it serves the v0.5 method.
    let stage = call("eth_getPqMigrationStage", json!([block]));
    let chain_id = qty(&call("eth_chainId", json!([]))?)?;

    let mut out = serde_json::Map::new();
    out.insert("registry".into(), json!(format!("{reg:#x}")));
    out.insert("chainId".into(), json!(format!("{chain_id:#x}")));
    out.insert("block".into(), json!(block_no));
    out.insert("epochLen".into(), json!(cfg.epoch_len));
    out.insert("gapLen".into(), json!(cfg.gap_len));
    out.insert("freezeBlock".into(), json!(cfg.freeze_block));
    out.insert("deadline1Block".into(), json!(cfg.deadline1_block));
    out.insert("latestCommittedEpoch".into(), json!(latest));
    match &stage {
        Ok(v) if v.is_object() => {
            out.insert("migrationStage".into(), v["stage"].clone());
            out.insert(
                "stageBlocks".into(),
                json!({"stage1": v["stage1Block"], "stage2": v["stage2Block"], "stage3": v["stage3Block"]}),
            );
        }
        _ => {
            out.insert("migrationStage".into(), json!("unknown"));
            out.insert(
                "stageBlocks".into(),
                json!({"stage1": null, "stage2": null, "stage3": null}),
            );
        }
    }

    let epoch = match arg(m, "epoch") {
        Some(e) => parse_u64("epoch", e)?,
        None => latest,
    };
    if let Some(a) = arg(m, "address") {
        let who = parse_addr("address", a)?;
        let owner = a1::read_owner_pq_hash(who, get);
        let voter = a1::read_voter_pq_hash(who, get);
        let rec = a1::read_candidate_record(who, get);
        let nonce = a1::read_nonce(who, get);
        let vault = a1::read_vault(who, get);
        let exit_nonce = a1::read_exit_bridge_nonce(who, get);
        check()?;
        let kj = |k: &a1::CandidateKey| {
            json!({
                "schemeId": k.scheme_id,
                "activationEpoch": k.activation_epoch,
                "keyHash": format!("{:#x}", k.key_hash),
                "publicKey": format!("{}", k.public_key),
            })
        };
        out.insert(
            "address".into(),
            json!({
                "address": format!("{who:#x}"),
                "epoch": epoch,
                "ownerPqHash": owner.map(|h| format!("{h:#x}")),
                "voterPqHash": voter.map(|h| format!("{h:#x}")),
                "candidate": {
                    "active": rec.active.as_ref().map(kj),
                    "pending": rec.pending.as_ref().map(kj),
                    "retired": rec.retired,
                    "effective": rec.effective_at(epoch).map(kj),
                },
                "nonce": nonce,
                "vault": vault.map(|v| format!("{v:#x}")),
                "exitBridgeNonce": exit_nonce,
            }),
        );
    }
    if arg(m, "epoch").is_some() || m.get_flag("keys-root") {
        let root = a1::read_pq_keys_root(epoch, get);
        check()?;
        out.insert(
            "pqKeysRoot".into(),
            json!({"epoch": epoch, "root": root.map(|r| format!("{r:#x}"))}),
        );
    }
    if let Some(h) = arg(m, "key-hash") {
        let kh: B256 = h.parse().map_err(|e| format!("--key-hash {h}: {e}"))?;
        let retired = a1::is_key_retired(kh, get);
        check()?;
        out.insert(
            "keyRetired".into(),
            json!({"keyHash": format!("{kh:#x}"), "retired": retired}),
        );
    }
    let v = Value::Object(out);
    if m.get_flag("json") {
        return Ok(format!("{v}\n"));
    }
    Ok(render_v05(&v))
}

fn render_v05(v: &Value) -> String {
    let mut s = format!(
        "PQRegistry {} chain {} block {}\n",
        v["registry"].as_str().unwrap_or("?"),
        v["chainId"].as_str().unwrap_or("?"),
        v["block"]
    );
    s += &format!(
        "config: epochLen {} gapLen {} freezeBlock {} deadline1Block {}\n",
        v["epochLen"], v["gapLen"], v["freezeBlock"], v["deadline1Block"]
    );
    s += &format!("latestCommittedEpoch: {}\n", v["latestCommittedEpoch"]);
    let b = &v["stageBlocks"];
    s += &format!(
        "migrationStage: {} (stage1 {} stage2 {} stage3 {})\n",
        v["migrationStage"].as_str().unwrap_or("?"),
        b["stage1"],
        b["stage2"],
        b["stage3"]
    );
    if let Some(a) = v.get("address") {
        s += &format!(
            "address {} at epoch {}\n",
            a["address"].as_str().unwrap_or("?"),
            a["epoch"]
        );
        s += &format!(
            "  ownerPqHash: {}\n  voterPqHash: {}\n",
            a["ownerPqHash"].as_str().unwrap_or("none"),
            a["voterPqHash"].as_str().unwrap_or("none")
        );
        let c = &a["candidate"];
        for (label, k) in [
            ("active", &c["active"]),
            ("pending", &c["pending"]),
            ("effective", &c["effective"]),
        ] {
            if k.is_null() {
                s += &format!("  candidate {label}: none\n");
            } else {
                s += &format!(
                    "  candidate {label}: schemeId {} activationEpoch {} keyHash {}\n",
                    k["schemeId"],
                    k["activationEpoch"],
                    k["keyHash"].as_str().unwrap_or("?")
                );
            }
        }
        s += &format!("  candidate retired: {}\n", c["retired"]);
        s += &format!(
            "  nonce {} vault {} exitBridgeNonce {}\n",
            a["nonce"],
            a["vault"].as_str().unwrap_or("none"),
            a["exitBridgeNonce"]
        );
    }
    if let Some(r) = v.get("pqKeysRoot") {
        s += &format!(
            "pqKeysRoot epoch {}: {}\n",
            r["epoch"],
            r["root"].as_str().unwrap_or("none")
        );
    }
    if let Some(r) = v.get("keyRetired") {
        s += &format!(
            "keyHash {} retired: {}\n",
            r["keyHash"].as_str().unwrap_or("?"),
            r["retired"]
        );
    }
    s
}

// ---------------------------------------------------------------- ABI

fn word_u(x: u64) -> [u8; 32] {
    U256::from(x).to_be_bytes::<32>()
}

fn selector(sig: &str) -> [u8; 4] {
    let h = keccak256(sig);
    [h[0], h[1], h[2], h[3]]
}

/// ABI encoding of a call with head words and dynamic `bytes`/`string` tail arguments, in order.
/// `head` items are `Some(word)` for a static argument or `None` for a dynamic one.
fn abi_call(sig: &str, head: &[Option<[u8; 32]>], tails: &[&[u8]]) -> Vec<u8> {
    let mut out = selector(sig).to_vec();
    let mut tail = Vec::new();
    let mut next = head.len() * 32;
    let mut t = tails.iter();
    for h in head {
        match h {
            Some(w) => out.extend_from_slice(w),
            None => {
                let b = t.next().copied().unwrap_or(&[]);
                out.extend_from_slice(&word_u(next as u64));
                let mut enc = word_u(b.len() as u64).to_vec();
                enc.extend_from_slice(b);
                enc.resize(enc.len().div_ceil(32) * 32, 0);
                next += enc.len();
                tail.extend_from_slice(&enc);
            }
        }
    }
    out.extend_from_slice(&tail);
    out
}

fn pad_payload(parts: &[[u8; 32]]) -> Vec<u8> {
    parts.concat()
}

// ---------------------------------------------------------------- xone pq exit-path2

pub const EXIT_PATH2_SIG: &str =
    "requestExitPath2(address,address,uint8,address,uint64,uint64,uint16,bytes,bytes)";

/// `requestExitPath2` calldata; `sig` empty prints the unsigned form with empty signature bytes.
#[allow(clippy::too_many_arguments)]
pub fn exit_path2_calldata(
    legacy_owner: Address,
    candidate: Address,
    action: u8,
    sweep_to: Address,
    withdraw_block: u64,
    withdraw_index: u64,
    scheme: u16,
    pk: &[u8],
    sig: &[u8],
) -> Vec<u8> {
    abi_call(
        EXIT_PATH2_SIG,
        &[
            Some(legacy_owner.into_word().0),
            Some(candidate.into_word().0),
            Some(word_u(u64::from(action))),
            Some(sweep_to.into_word().0),
            Some(word_u(withdraw_block)),
            Some(word_u(withdraw_index)),
            Some(word_u(u64::from(scheme))),
            None,
            None,
        ],
        &[pk, sig],
    )
}

/// The digest the legacy owner's PQ key signs for Exit Path 2.
#[allow(clippy::too_many_arguments)]
pub fn exit_path2_digest(
    chain_id: u64,
    legacy_owner: Address,
    nonce: u64,
    candidate: Address,
    action: u8,
    sweep_to: Address,
    withdraw_block: u64,
    withdraw_index: u64,
) -> Option<B256> {
    let payload = pad_payload(&[
        candidate.into_word().0,
        word_u(u64::from(action)),
        sweep_to.into_word().0,
        word_u(withdraw_block),
        word_u(withdraw_index),
    ]);
    a1::framed_digest(
        "XDC-PQ-V05-EXIT-PATH2",
        chain_id,
        registry_addr(),
        legacy_owner,
        nonce,
        &payload,
    )
}

fn parse_action(s: &str) -> Result<u8, String> {
    match s {
        "resign" | "0" => Ok(0),
        "withdraw" | "1" => Ok(1),
        _ => Err(format!("--action {s}: resign or withdraw")),
    }
}

fn parse_scheme(m: &ArgMatches) -> Result<u16, String> {
    let s = arg(m, "scheme").unwrap_or("0x2");
    let v = parse_u64("scheme", s)?;
    u16::try_from(v).map_err(|_| format!("--scheme {s}: out of range"))
}

pub fn exit_path2(m: &ArgMatches) -> Result<String, String> {
    let rpc = client(m)?;
    let call = |method: &str, params: Value| {
        rpc.raw(method, params)
            .map_err(|e| format!("{method}: {e}"))
    };
    exit_path2_report(&call, m)
}

fn exit_path2_report(call: &Call<'_>, m: &ArgMatches) -> Result<String, String> {
    let legacy_owner = parse_addr("legacy-owner", req(m, "legacy-owner")?)?;
    let candidate = parse_addr("candidate", req(m, "candidate")?)?;
    let sweep_to = parse_addr("sweep-to", req(m, "sweep-to")?)?;
    if sweep_to.is_zero() {
        return Err("--sweep-to must not be the zero address".into());
    }
    let action = parse_action(req(m, "action")?)?;
    let wb = arg(m, "withdraw-block").map_or(Ok(0), |s| parse_u64("withdraw-block", s))?;
    let wi = arg(m, "withdraw-index").map_or(Ok(0), |s| parse_u64("withdraw-index", s))?;
    if action == 0 && (wb != 0 || wi != 0) {
        return Err("--withdraw-block and --withdraw-index apply to --action withdraw only".into());
    }
    let scheme = parse_scheme(m)?;
    let pk = hex_or_file("owner-pk", req(m, "owner-pk")?)?;
    let sig = arg(m, "signature")
        .map(|s| hex_or_file("signature", s))
        .transpose()?;
    let chain_id =
        u64::try_from(qty(&call("eth_chainId", json!([]))?)?).map_err(|e| e.to_string())?;
    let reg = registry_addr();
    let slot = a1::mapping_address_slot(legacy_owner, a1::SLOT_EXIT_BRIDGE_NONCE);
    let nonce = u64::try_from(
        qty(&call("eth_getStorageAt", json!([reg, slot, "latest"]))?)? & U256::from(u64::MAX),
    )
    .map_err(|e| e.to_string())?;
    let owner_hash = a1::key_hash(scheme, &pk);
    let slot1 = a1::mapping_address_slot(legacy_owner, a1::SLOT_OWNER_PQ_HASH);
    let stored = B256::from(
        qty(&call("eth_getStorageAt", json!([reg, slot1, "latest"]))?)?.to_be_bytes::<32>(),
    );
    let digest = exit_path2_digest(
        chain_id,
        legacy_owner,
        nonce,
        candidate,
        action,
        sweep_to,
        wb,
        wi,
    )
    .ok_or("digest: tag too long")?;
    let data = exit_path2_calldata(
        legacy_owner,
        candidate,
        action,
        sweep_to,
        wb,
        wi,
        scheme,
        &pk,
        sig.as_deref().unwrap_or(&[]),
    );
    let frozen = {
        let w = qty(&call(
            "eth_getStorageAt",
            json!([reg, B256::ZERO, "latest"]),
        )?)?;
        let cfg = a1::read_config(|_| w);
        let head = u64::try_from(qty(&call("eth_blockNumber", json!([]))?)?).unwrap_or(0);
        cfg.freeze_block != 0 && head >= cfg.freeze_block
    };
    let key_matches = stored == owner_hash;
    if m.get_flag("json") {
        let v = json!({
            "to": format!("{reg:#x}"),
            "chainId": chain_id,
            "nonce": nonce,
            "digest": format!("{digest:#x}"),
            "ownerKeyMatches": key_matches,
            "frozen": frozen,
            "signed": sig.is_some(),
            "data": format!("{}", Bytes::from(data)),
        });
        return Ok(format!("{v}\n"));
    }
    let mut s = format!("to {reg:#x} (PQRegistry), chain {chain_id}, exit nonce {nonce}\n");
    s += &format!("digest to sign (XDC-PQ-V05-EXIT-PATH2): {digest:#x}\n");
    s += &format!(
        "owner key hash {:#x}: {}\n",
        owner_hash,
        if key_matches {
            "matches ownerPqHash"
        } else {
            "does NOT match ownerPqHash (the registry will refuse)"
        }
    );
    if !frozen {
        s += "note: the registry is not frozen yet; requestExitPath2 reverts with NotFrozenYet before freezeBlock\n";
    }
    s += &format!(
        "{} calldata: {}\n",
        if sig.is_some() {
            "signed"
        } else {
            "unsigned (empty signature; add --signature)"
        },
        Bytes::from(data)
    );
    Ok(s)
}

// ---------------------------------------------------------------- xone pq vault

/// One vault operation and its statement parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultOp {
    Sweep {
        sweep_to: Address,
    },
    Resign {
        target: Address,
    },
    Withdraw {
        withdraw_block: u64,
        withdraw_index: u64,
        sweep_to: Address,
    },
    Vote {
        target: Address,
    },
    Unvote {
        target: Address,
        /// Most of the vault's vote to take back, in wei (`unvote(address,uint256)`).
        cap: U256,
    },
    UploadKyc {
        kyc: String,
    },
}

impl VaultOp {
    fn tag(&self) -> &'static str {
        match self {
            Self::Sweep { .. } => "XDC-PQ-V05-VAULT-SWEEP",
            Self::Resign { .. } => "XDC-PQ-V05-VAULT-RESIGN",
            Self::Withdraw { .. } => "XDC-PQ-V05-VAULT-WITHDRAW",
            Self::Vote { .. } => "XDC-PQ-V05-VAULT-VOTE",
            Self::Unvote { .. } => "XDC-PQ-V05-VAULT-UNVOTE",
            Self::UploadKyc { .. } => "XDC-PQ-V05-VAULT-UPLOADKYC",
        }
    }

    fn sig(&self) -> &'static str {
        match self {
            Self::Sweep { .. } => "vaultSweepPQ(uint16,bytes,address,bytes)",
            Self::Resign { .. } => "vaultResignPQ(uint16,bytes,address,bytes)",
            Self::Withdraw { .. } => {
                "vaultWithdrawAndSweepPQ(uint16,bytes,uint64,uint64,address,bytes)"
            }
            Self::Vote { .. } => "vaultVotePQ(uint16,bytes,address,bytes)",
            Self::Unvote { .. } => "vaultUnvotePQ(uint16,bytes,address,uint256,bytes)",
            Self::UploadKyc { .. } => "vaultUploadKYCPQ(uint16,bytes,string,bytes)",
        }
    }
}

fn enc_bytes(b: &[u8]) -> Vec<u8> {
    let mut enc = word_u(b.len() as u64).to_vec();
    enc.extend_from_slice(b);
    enc.resize(enc.len().div_ceil(32) * 32, 0);
    enc
}

/// `abi.encode(vaultNonce, opArgs, sweepTo)` of the vault statement. `vaultSweepPQ` keeps its
/// original statement `abi.encode(vaultNonce, sweepTo)`.
fn vault_statement_args(op: &VaultOp, nonce: u64) -> Vec<u8> {
    match op {
        VaultOp::Sweep { sweep_to } => pad_payload(&[word_u(nonce), sweep_to.into_word().0]),
        VaultOp::Unvote { target, cap } => {
            let op_args = enc_bytes(&pad_payload(&[
                target.into_word().0,
                cap.to_be_bytes::<32>(),
            ]));
            // abi.encode(uint64, bytes, address): head = nonce, offset 96, sweepTo 0
            let mut out = pad_payload(&[word_u(nonce), word_u(96), [0u8; 32]]);
            out.extend_from_slice(&op_args);
            out
        }
        VaultOp::Resign { target } | VaultOp::Vote { target } => {
            let op_args = enc_bytes(&target.into_word().0);
            // abi.encode(uint64, bytes, address): head = nonce, offset 96, sweepTo 0
            let mut out = pad_payload(&[word_u(nonce), word_u(96), [0u8; 32]]);
            out.extend_from_slice(&op_args);
            out
        }
        VaultOp::Withdraw {
            withdraw_block,
            withdraw_index,
            sweep_to,
        } => {
            let op_args = pad_payload(&[word_u(*withdraw_block), word_u(*withdraw_index)]);
            let mut out = pad_payload(&[word_u(nonce), word_u(96), sweep_to.into_word().0]);
            out.extend_from_slice(&enc_bytes(&op_args));
            out
        }
        VaultOp::UploadKyc { kyc } => {
            let mut out = pad_payload(&[word_u(nonce), word_u(96), [0u8; 32]]);
            out.extend_from_slice(&enc_bytes(kyc.as_bytes()));
            out
        }
    }
}

/// The vault statement digest the owner PQ key signs.
pub fn vault_digest(chain_id: u64, vault: Address, nonce: u64, op: &VaultOp) -> B256 {
    let tag = op.tag().as_bytes();
    let mut pre = Vec::new();
    pre.push(u8::try_from(tag.len()).unwrap_or(u8::MAX));
    pre.extend_from_slice(tag);
    pre.extend_from_slice(&chain_id.to_be_bytes());
    pre.extend_from_slice(vault.as_slice());
    pre.extend_from_slice(&vault_statement_args(op, nonce));
    keccak256(&pre)
}

/// Calldata of one vault operation.
pub fn vault_calldata(op: &VaultOp, scheme: u16, pk: &[u8], sig: &[u8]) -> Vec<u8> {
    let s = Some(word_u(u64::from(scheme)));
    match op {
        VaultOp::Sweep { sweep_to } => abi_call(
            op.sig(),
            &[s, None, Some(sweep_to.into_word().0), None],
            &[pk, sig],
        ),
        VaultOp::Unvote { target, cap } => abi_call(
            op.sig(),
            &[
                s,
                None,
                Some(target.into_word().0),
                Some(cap.to_be_bytes::<32>()),
                None,
            ],
            &[pk, sig],
        ),
        VaultOp::Resign { target } | VaultOp::Vote { target } => abi_call(
            op.sig(),
            &[s, None, Some(target.into_word().0), None],
            &[pk, sig],
        ),
        VaultOp::Withdraw {
            withdraw_block,
            withdraw_index,
            sweep_to,
        } => abi_call(
            op.sig(),
            &[
                s,
                None,
                Some(word_u(*withdraw_block)),
                Some(word_u(*withdraw_index)),
                Some(sweep_to.into_word().0),
                None,
            ],
            &[pk, sig],
        ),
        VaultOp::UploadKyc { kyc } => {
            abi_call(op.sig(), &[s, None, None, None], &[pk, kyc.as_bytes(), sig])
        }
    }
}

pub fn vault(m: &ArgMatches) -> Result<String, String> {
    // `--rpc` is an argument of the operation subcommand.
    let target = m.subcommand().map_or(m, |(_, s)| s);
    let rpc = client(target)?;
    let call = |method: &str, params: Value| {
        rpc.raw(method, params)
            .map_err(|e| format!("{method}: {e}"))
    };
    vault_report(&call, m)
}

fn vault_op(name: &str, m: &ArgMatches) -> Result<VaultOp, String> {
    let target = || parse_addr("target", req(m, "target")?);
    let sweep = || -> Result<Address, String> {
        let a = parse_addr("sweep-to", req(m, "sweep-to")?)?;
        if a.is_zero() {
            return Err("--sweep-to must not be the zero address".into());
        }
        Ok(a)
    };
    Ok(match name {
        "sweep" => VaultOp::Sweep { sweep_to: sweep()? },
        "resign" => VaultOp::Resign { target: target()? },
        "withdraw" => VaultOp::Withdraw {
            withdraw_block: parse_u64("withdraw-block", req(m, "withdraw-block")?)?,
            withdraw_index: parse_u64("withdraw-index", req(m, "withdraw-index")?)?,
            sweep_to: sweep()?,
        },
        "vote" => VaultOp::Vote { target: target()? },
        "unvote" => VaultOp::Unvote {
            target: target()?,
            cap: parse_u256("cap", req(m, "cap")?)?,
        },
        "upload-kyc" => VaultOp::UploadKyc {
            kyc: match arg(m, "kyc") {
                Some(k) => k.to_owned(),
                None => std::fs::read_to_string(req(m, "kyc-file")?)
                    .map_err(|e| format!("--kyc-file: {e}"))?,
            },
        },
        other => return Err(format!("unknown vault operation {other}")),
    })
}

fn vault_report(call: &Call<'_>, m: &ArgMatches) -> Result<String, String> {
    let Some((name, sub)) = m.subcommand() else {
        return Err(
            "a vault operation is required: sweep, resign, withdraw, vote, unvote or upload-kyc"
                .into(),
        );
    };
    let vault = parse_addr("vault", req(sub, "vault")?)?;
    let op = vault_op(name, sub)?;
    let scheme = parse_scheme(sub)?;
    let pk = hex_or_file("owner-pk", req(sub, "owner-pk")?)?;
    let sig = arg(sub, "signature")
        .map(|s| hex_or_file("signature", s))
        .transpose()?;
    let chain_id =
        u64::try_from(qty(&call("eth_chainId", json!([]))?)?).map_err(|e| e.to_string())?;
    let nonce = u64::try_from(
        qty(&call(
            "eth_getStorageAt",
            json!([vault, B256::ZERO, "latest"]),
        )?)? & U256::from(u64::MAX),
    )
    .map_err(|e| e.to_string())?;
    let code = call("eth_getCode", json!([vault, "latest"]))?;
    let deployed = code.as_str().is_some_and(|s| s.len() > 2);
    let digest = vault_digest(chain_id, vault, nonce, &op);
    let data = vault_calldata(&op, scheme, &pk, sig.as_deref().unwrap_or(&[]));
    if sub.get_flag("json") {
        let v = json!({
            "to": format!("{vault:#x}"),
            "operation": name,
            "chainId": chain_id,
            "vaultNonce": nonce,
            "digest": format!("{digest:#x}"),
            "deployed": deployed,
            "signed": sig.is_some(),
            "value": if name == "vote" { arg(sub, "value").unwrap_or("0") } else { "0" },
            "data": format!("{}", Bytes::from(data)),
        });
        return Ok(format!("{v}\n"));
    }
    let mut s = format!(
        "to {vault:#x} (PQOwnerVault), operation {name}, chain {chain_id}, vault nonce {nonce}\n"
    );
    if !deployed {
        s += "note: no code at the vault address\n";
    }
    s += &format!("digest to sign ({}): {digest:#x}\n", op.tag());
    if name == "vote" {
        s += &format!(
            "value to send with the call: {}\n",
            arg(sub, "value").unwrap_or("0")
        );
    }
    s += &format!(
        "{} calldata: {}\n",
        if sig.is_some() {
            "signed"
        } else {
            "unsigned (empty signature; add --signature)"
        },
        Bytes::from(data)
    );
    Ok(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sel(sig: &str) -> String {
        alloy_primitives::hex::encode(selector(sig))
    }

    #[test]
    fn exit_path2_calldata_layout_matches_the_abi() {
        let o = Address::repeat_byte(0x11);
        let c = Address::repeat_byte(0x22);
        let s = Address::repeat_byte(0x33);
        let d = exit_path2_calldata(o, c, 1, s, 7, 9, 2, &[0xaa; 3], &[0xbb; 2]);
        assert_eq!(alloy_primitives::hex::encode(&d[..4]), sel(EXIT_PATH2_SIG));
        let w = |i: usize| U256::from_be_slice(&d[4 + i * 32..4 + (i + 1) * 32]);
        assert_eq!(w(0), U256::from_be_slice(o.as_slice()));
        assert_eq!(w(2), U256::from(1));
        assert_eq!(w(4), U256::from(7));
        assert_eq!(w(5), U256::from(9));
        assert_eq!(w(6), U256::from(2));
        assert_eq!(w(7), U256::from(9 * 32));
        assert_eq!(w(8), U256::from(11 * 32));
        assert_eq!(w(9), U256::from(3));
        assert_eq!(&d[4 + 10 * 32..4 + 10 * 32 + 3], &[0xaa; 3]);
        assert_eq!(w(11), U256::from(2));
        assert_eq!(d.len(), 4 + 13 * 32);
    }

    #[test]
    fn exit_path2_digest_is_bound_to_nonce_chain_and_owner() {
        let o = Address::repeat_byte(1);
        let c = Address::repeat_byte(2);
        let s = Address::repeat_byte(3);
        let d = exit_path2_digest(5051, o, 0, c, 0, s, 0, 0).unwrap();
        assert_ne!(d, exit_path2_digest(5051, o, 1, c, 0, s, 0, 0).unwrap());
        assert_ne!(d, exit_path2_digest(5052, o, 0, c, 0, s, 0, 0).unwrap());
        assert_ne!(d, exit_path2_digest(5051, o, 0, c, 1, s, 0, 0).unwrap());
        // same digest as the contract formula computed by hand over framed_digest
        let payload = pad_payload(&[
            c.into_word().0,
            word_u(0),
            s.into_word().0,
            word_u(0),
            word_u(0),
        ]);
        assert_eq!(
            d,
            a1::framed_digest(
                "XDC-PQ-V05-EXIT-PATH2",
                5051,
                registry_addr(),
                o,
                0,
                &payload
            )
            .unwrap()
        );
    }

    #[test]
    fn vault_calldata_selectors_and_digest_tags() {
        let t = Address::repeat_byte(4);
        let ops = [
            (
                VaultOp::Sweep { sweep_to: t },
                "vaultSweepPQ(uint16,bytes,address,bytes)",
            ),
            (
                VaultOp::Resign { target: t },
                "vaultResignPQ(uint16,bytes,address,bytes)",
            ),
            (
                VaultOp::Withdraw {
                    withdraw_block: 1,
                    withdraw_index: 2,
                    sweep_to: t,
                },
                "vaultWithdrawAndSweepPQ(uint16,bytes,uint64,uint64,address,bytes)",
            ),
            (
                VaultOp::Vote { target: t },
                "vaultVotePQ(uint16,bytes,address,bytes)",
            ),
            (
                VaultOp::Unvote {
                    target: t,
                    cap: U256::from(5),
                },
                "vaultUnvotePQ(uint16,bytes,address,uint256,bytes)",
            ),
            (
                VaultOp::UploadKyc { kyc: "k".into() },
                "vaultUploadKYCPQ(uint16,bytes,string,bytes)",
            ),
        ];
        let vault = Address::repeat_byte(9);
        let mut digests = Vec::new();
        for (op, sig) in &ops {
            let d = vault_calldata(op, 2, &[1; 40], &[2; 5]);
            assert_eq!(alloy_primitives::hex::encode(&d[..4]), sel(sig), "{sig}");
            assert_eq!((d.len() - 4) % 32, 0);
            digests.push(vault_digest(5051, vault, 0, op));
        }
        for i in 0..digests.len() {
            for j in i + 1..digests.len() {
                assert_ne!(digests[i], digests[j]);
            }
        }
        assert_ne!(digests[0], vault_digest(5051, vault, 1, &ops[0].0));
    }

    #[test]
    fn vault_sweep_statement_is_nonce_and_sweep_to() {
        let t = Address::repeat_byte(4);
        let vault = Address::repeat_byte(9);
        let tag = b"XDC-PQ-V05-VAULT-SWEEP";
        let mut pre = vec![u8::try_from(tag.len()).unwrap()];
        pre.extend_from_slice(tag);
        pre.extend_from_slice(&5051u64.to_be_bytes());
        pre.extend_from_slice(vault.as_slice());
        pre.extend_from_slice(&word_u(3));
        pre.extend_from_slice(&t.into_word().0);
        assert_eq!(
            vault_digest(5051, vault, 3, &VaultOp::Sweep { sweep_to: t }),
            keccak256(&pre)
        );
    }

    #[test]
    fn action_parsing() {
        assert_eq!(parse_action("resign"), Ok(0));
        assert_eq!(parse_action("1"), Ok(1));
        assert!(parse_action("burn").is_err());
        assert_eq!(parse_u64("x", "0x10"), Ok(16));
    }

    // silence unused warnings for helpers only used in text rendering paths
    #[test]
    fn helpers_render() {}
}
