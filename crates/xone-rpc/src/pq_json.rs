//! The PQ transaction type `0x50` in the RPC, in one place: the JSON names of its fields,
//! its payload id, the call-object fields that price a call as a `0x50`, and the PQ views
//! (`XDPoS_getPqSchedule`, and `eth_getPqAccount` in a `pq-devnet` build).
//!
//! The field names are the reference client's (`pq-tx-type.md` section 2.1). They are not final
//! until the JSON spec is published, so every answer takes them from [`field`]: a rename
//! is an edit there. A `0x50` is in a block only from `pqTxBlock` of a `pq-devnet` build, so before
//! the row no answer has these fields.

use crate::{
    json::{h256, hex, q},
    server::{Cost, Registry},
    types::RpcError,
};
use alloy_primitives::{keccak256, Address, B256};
use serde_json::{json, Map, Value};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_primitives::pq_tx::PqTx;

/// The type byte of a native PQ transaction.
pub const PQ_TX_TYPE: u8 = xone_primitives::pq_tx::PQ_TX_TYPE;

/// ML-DSA-65, the algorithm a call object without `pqAlg` is priced for.
pub const DEFAULT_PQ_ALG: u16 = 0x0002;

/// The JSON names of the fields only a type `0x50` has, in transaction objects, receipts and call
/// objects (`mode` and `pqAlg`).
pub mod field {
    /// `0` registers a key, `1` is a hybrid transaction of a registered account.
    pub const MODE: &str = "mode";
    /// The account signature id of the PQ part (`0x2` is ML-DSA-65).
    pub const PQ_ALG: &str = "pqAlg";
    /// The key a mode 0 registers; empty (`0x`) in mode 1.
    pub const PQ_PUBLIC_KEY: &str = "pqPublicKey";
    /// The secp256k1 signature (65 bytes) and then the PQ signature. It stands where `v`, `r`
    /// and `s` stand for the other types, which a `0x50` does not have.
    pub const AUTH: &str = "auth";
    /// [`super::payload_id`]: the same for every `auth` of one payload of one sender.
    pub const PAYLOAD_ID: &str = "payloadId";
}

/// Whether the price of type `ty` is EIP-1559's: once mined with a base fee the effective gas
/// price is `min(tip + baseFee, feeCap)`. A `0x50` has the fee fields of type 2.
pub fn dynamic_fee(ty: u8) -> bool {
    matches!(ty, 2..=4 | PQ_TX_TYPE)
}

/// Whether a transaction object of type `ty` has `v`, `r`, `s` (and, typed, `yParity`): the last
/// three RLP items. A `0x50` ends with `pq_alg`, `pq_public_key` and `auth`; its signature is
/// [`field::AUTH`].
pub fn has_vrs(ty: u8) -> bool {
    ty != PQ_TX_TYPE
}

/// The payload id of `t` from `sender`: `keccak256(sender || signing_digest)`, the signing digest
/// over every field but `auth` (`pq-tx-type.md` section 2.1). Re-signing the same payload (a hedged
/// ML-DSA signer, a relay) gives a new `auth` and a new hash, but the same payload id; two senders
/// of the same fields get two ids.
pub fn payload_id(t: &PqTx, sender: Address) -> B256 {
    let mut m = [0u8; 52];
    m[..20].copy_from_slice(sender.as_slice());
    m[20..].copy_from_slice(t.signing_hash().as_slice());
    keccak256(m)
}

fn decode(raw: &[u8]) -> Result<PqTx, RpcError> {
    PqTx::decode(raw).map_err(|e| RpcError::internal(format!("type 0x50 transaction: {e}")))
}

/// The fields of the `0x50` `raw` (consensus bytes) from `sender` that a transaction object adds
/// to the type 2 ones.
pub fn tx_fields(raw: &[u8], sender: Address) -> Result<Vec<(&'static str, Value)>, RpcError> {
    let t = decode(raw)?;
    Ok(vec![
        (field::MODE, q(u64::from(t.mode))),
        (field::PQ_ALG, q(u64::from(t.pq_alg))),
        (field::PQ_PUBLIC_KEY, hex(&t.pq_public_key)),
        (field::AUTH, hex(&t.auth)),
        (field::PAYLOAD_ID, h256(payload_id(&t, sender))),
    ])
}

/// The fields of the receipt of the `0x50` `raw` from `sender` beyond the common ones.
pub fn receipt_fields(raw: &[u8], sender: Address) -> Result<Vec<(&'static str, Value)>, RpcError> {
    let t = decode(raw)?;
    Ok(vec![(field::PAYLOAD_ID, h256(payload_id(&t, sender)))])
}

/// The `0x50` fields of an `eth_call` / `eth_estimateGas` object: with [`field::MODE`] the call
/// is priced as a `0x50` of that mode and of [`field::PQ_ALG`] (default ML-DSA-65). `type` `0x50`
/// without a mode is refused, as is a `0x50` with `gasPrice` (it has the fee fields of type 2).
pub fn call_fields(
    o: &Map<String, Value>,
) -> Result<Option<xone_executor::call::PqCall>, RpcError> {
    let num = |k: &str| -> Result<Option<u64>, RpcError> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(s)) => s
                .strip_prefix("0x")
                .and_then(crate::types::hex_u64)
                .map(Some)
                .ok_or_else(|| {
                    RpcError::invalid_params(format!(
                        "invalid argument 0: {k} is not a hex quantity"
                    ))
                }),
            Some(_) => Err(RpcError::invalid_params(format!(
                "invalid argument 0: {k} is not a hex quantity"
            ))),
        }
    };
    let ty = num("type")?;
    let mode = num(field::MODE)?;
    let alg = num(field::PQ_ALG)?;
    let pq = ty == Some(u64::from(PQ_TX_TYPE));
    if mode.is_none() && alg.is_none() && !pq {
        return Ok(None);
    }
    if ty.is_some() && !pq {
        return Err(RpcError::invalid_params(format!(
            "invalid argument 0: {} and {} are fields of a type 0x50 call",
            field::MODE,
            field::PQ_ALG
        )));
    }
    let mode = mode.ok_or_else(|| {
        RpcError::invalid_params(format!(
            "invalid argument 0: a type 0x50 call needs {} (0 or 1)",
            field::MODE
        ))
    })?;
    if o.get("gasPrice").is_some_and(|v| !v.is_null()) {
        return Err(RpcError::invalid_params(
            "invalid argument 0: a type 0x50 call takes maxFeePerGas and maxPriorityFeePerGas, not gasPrice",
        ));
    }
    let bad = |k: &str| RpcError::invalid_params(format!("invalid argument 0: {k} out of range"));
    Ok(Some(xone_executor::call::PqCall {
        mode: u8::try_from(mode).map_err(|_| bad(field::MODE))?,
        pq_alg: alg
            .map_or(Ok(DEFAULT_PQ_ALG), u16::try_from)
            .map_err(|_| bad(field::PQ_ALG))?,
    }))
}

/// `xone_pqAccountStatus` (in every build) and `eth_getPqAccount`/`eth_getPqPrecompiles`
/// (in a `pq-devnet` build), registered with the `eth` namespace.
pub fn register_eth(r: &mut Registry) {
    r.add("xone_pqAccountStatus", Cost::C1, pq_account_status);
    #[cfg(feature = "pq-devnet")]
    {
        r.add("eth_getPqAccount", Cost::C1, pq_account);
        r.add("eth_getPqPrecompiles", Cost::C0, pq_precompiles);
    }
    #[cfg(feature = "pq-devnet")]
    crate::pq_v05::register(r);
}

/// `XDPoS_getPqSchedule`, in the `XDPoS` namespace of every build.
pub fn register_xdpos(r: &mut Registry) {
    r.add("XDPoS_getPqSchedule", Cost::C0, |c, _| {
        Ok(schedule(c.be.chain.spec(), c.be.chain.head().0))
    });
}

fn row(f: ForkBlock) -> Value {
    match f {
        ForkBlock::At(n) => q(n),
        ForkBlock::Unscheduled | ForkBlock::Never => Value::Null,
    }
}

/// `XDPoS_getPqSchedule`: the PQ rows of the chain config this node runs, whether the build honours
/// them, and whether the next block is at `pqTxBlock`. An SRE asks every node and compares: a node
/// without the row, or a build without `pq-devnet`, would refuse every `0x50` block (`null` is a
/// row that is not scheduled).
pub fn schedule(spec: &ChainSpec, head: u64) -> Value {
    let build = cfg!(feature = "pq-devnet");
    let next = head.saturating_add(1);
    json!({
        "chainId": q(spec.chain_id),
        "pqBlock": row(spec.pq_block),
        "pqConsensusBlock": row(spec.pq_consensus_block),
        "pqStrictBlock": row(spec.pq_strict_block),
        "pqTxBlock": row(spec.pq_tx_block),
        "pqFixedVerifyBlock": row(spec.pq_fixed_verify_block),
        "pqBackupSwitchBlock": row(spec.pq_backup_switch_block),
        "pqDevnetBuild": build,
        "head": q(head),
        "pqTxActiveNext": build && xone_evm::spec::pq_tx_at(spec, next),
    })
}

/// `eth_getPqAccount(address, block?)`: the registry entry of `address` at `0x5050` in the state of
/// `block` (default `latest`): `classical` (no entry; it sends a mode 0 to register) or `hybrid`
/// with its algorithm and key (it sends mode 1).
#[cfg(feature = "pq-devnet")]
fn pq_account(c: &crate::server::Ctx, p: &crate::types::Params) -> crate::types::R {
    use crate::json::addr;
    use xone_primitives::pq_tx::{read_entry, PQ_REGISTRY_ADDRESS};
    let who = p.address(0)?;
    let entry = crate::eth::query_at(c, p, 1, |s| {
        read_entry(who, |slot| s.storage(PQ_REGISTRY_ADDRESS, slot))
    })?;
    Ok(match entry {
        None => json!({"address": addr(who), "state": "classical"}),
        Some(e) => json!({
            "address": addr(who),
            "state": "hybrid",
            (field::PQ_ALG): q(u64::from(e.pq_alg)),
            (field::PQ_PUBLIC_KEY): hex(&e.key),
        }),
    })
}

/// `eth_getPqPrecompiles(block?)`: the PQ verify precompiles a call finds at `block` (default
/// `latest`), read from the precompile row of the executor. An empty list means none is active.
/// Each entry: `name`, `address`, `algId`, `publicKeyBytes`, `signatureBytes`, `input` (the
/// layout), `baseGas`, `perWordGas` and `gasIsPlaceholder`.
#[cfg(feature = "pq-devnet")]
fn pq_precompiles(c: &crate::server::Ctx, p: &crate::types::Params) -> crate::types::R {
    use crate::json::addr;
    let row = crate::debug::precompile_row(c, p.number_or_latest(0)?)?;
    Ok(Value::Array(
        row.pq_verify_precompiles()
            .into_iter()
            .map(|v| {
                json!({
                    "name": v.name,
                    "address": addr(v.address),
                    "algId": q(u64::from(v.scheme_id)),
                    "publicKeyBytes": q(u64::try_from(v.public_key).unwrap_or(u64::MAX)),
                    "signatureBytes": q(u64::try_from(v.signature).unwrap_or(u64::MAX)),
                    "input": v.input,
                    "baseGas": q(v.base_gas),
                    "perWordGas": q(v.word_gas),
                    "gasIsPlaceholder": v.gas_is_placeholder,
                })
            })
            .collect(),
    ))
}

fn rule_schedule(f: ForkBlock) -> Value {
    match f {
        ForkBlock::At(n) => json!({ "status": "scheduled", "block": q(n) }),
        ForkBlock::Unscheduled | ForkBlock::Never => json!({ "status": "not scheduled" }),
    }
}

fn time_schedule(t: Option<u64>) -> Value {
    match t {
        Some(ts) => json!({ "status": "scheduled", "time": q(ts) }),
        None => json!({ "status": "not scheduled" }),
    }
}

/// Chain-spec view of every PQ and ECDSA-closure rule: either `scheduled` (with its block or
/// timestamp from the chain spec) or `not scheduled`. No target dates are reported.
pub fn pq_schedule_view(spec: &ChainSpec) -> Value {
    json!({
        "chainId": q(spec.chain_id),
        "pqBlock": rule_schedule(spec.pq_block),
        "pqConsensusBlock": rule_schedule(spec.pq_consensus_block),
        "pqVerifyBlock": rule_schedule(spec.pq_verify_block),
        "pqTxBlock": rule_schedule(spec.pq_tx_block),
        "pqStrictBlock": rule_schedule(spec.pq_strict_block),
        "setSelfDelegateBlock": rule_schedule(spec.set_self_delegate),
        "restrictedEcrecoverBlock": rule_schedule(spec.restricted_ecrecover),
        "bogotaTime": time_schedule(spec.time_fork("bogota")),
        "pqV05Stage1Block": rule_schedule(spec.pq_v05_stage1_block),
        "pqV05Stage2Block": rule_schedule(spec.pq_v05_stage2_block),
        "pqV05Stage3Block": rule_schedule(spec.pq_v05_stage3_block),
        "pqV05Stage4Block": rule_schedule(spec.pq_v05_stage4_block),
    })
}

/// Pure evaluation of `xone_pqAccountStatus(address, block?)` against chain spec and account state
/// at `(block, block_time)`. Works in every build (not only `pq-devnet`).
pub fn pq_account_status_eval(
    spec: &ChainSpec,
    block: u64,
    block_time: u64,
    who: Address,
    nonce: u64,
    code: &[u8],
    pq_key: Option<(u16, &[u8])>,
) -> Value {
    use crate::json::addr;

    let (code_kind, delegate) = if code.is_empty() {
        ("none", None)
    } else if code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x00]) {
        ("delegation", Some(Address::from_slice(&code[3..23])))
    } else if code.len() == 23 && code.starts_with(&[0xef, 0x01, 0x01]) {
        ("retired", Some(Address::from_slice(&code[3..23])))
    } else {
        ("contract", None)
    };

    let public_key_exposed = nonce > 0 || matches!(code_kind, "delegation" | "retired");
    let bogota_active = spec.is_bogota_at(block, block_time);
    let set_self_delegate_active = spec.set_self_delegate.is_active(block) || bogota_active;
    let restricted_ecrecover_active = spec.restricted_ecrecover.is_active(block) || bogota_active;
    let prague_active =
        spec.prague.is_active(block) || spec.time_fork("prague").is_some_and(|t| block_time >= t);
    let pq_tx_active = cfg!(feature = "pq-devnet") && spec.pq_tx_block.is_active(block);

    let (classical_status, classical_rule) = if code_kind == "retired" && set_self_delegate_active {
        (
            "closed",
            if bogota_active {
                "bogotaTime (EIP-7851 0xef0101)"
            } else {
                "setSelfDelegateBlock (EIP-7851 0xef0101)"
            },
        )
    } else if code_kind == "contract" {
        ("closed", "eip3607 (contract code)")
    } else if pq_key.is_some() && pq_tx_active {
        ("closed", "pqTxBlock (registered PQ account)")
    } else {
        ("open", "ecdsa (classical EOA allowed)")
    };

    let (auth7702_status, auth7702_rule) = if code_kind == "retired" && set_self_delegate_active {
        (
            "closed",
            if bogota_active {
                "bogotaTime (EIP-7851 0xef0101)"
            } else {
                "setSelfDelegateBlock (EIP-7851 0xef0101)"
            },
        )
    } else if code_kind == "contract" {
        ("closed", "eip7702 (contract code)")
    } else if pq_key.is_some() && pq_tx_active {
        ("closed", "pqTxBlock (registered PQ account)")
    } else if !prague_active {
        ("closed", "prague (not active at block)")
    } else {
        ("open", "eip7702 (prague active)")
    };

    let (ecrecover_status, ecrecover_rule) =
        if matches!(code_kind, "retired" | "contract") && restricted_ecrecover_active {
            (
                "closed",
                if bogota_active {
                    "bogotaTime (EIP-8151 restricted ECRECOVER)"
                } else {
                    "restrictedEcrecoverBlock (EIP-8151 restricted ECRECOVER)"
                },
            )
        } else {
            ("open", "ecrecover (unrestricted)")
        };

    let all_closed =
        classical_status == "closed" && auth7702_status == "closed" && ecrecover_status == "closed";
    let verdict = if all_closed {
        "old-path-closed"
    } else if pq_key.is_some() || matches!(code_kind, "delegation" | "retired") {
        "pq-key-added-old-path-open"
    } else {
        "classical"
    };

    let pq_key_json = match pq_key {
        None => Value::Null,
        Some((alg, key)) => json!({
            "state": "hybrid",
            (field::PQ_ALG): q(u64::from(alg)),
            (field::PQ_PUBLIC_KEY): hex(key),
        }),
    };

    json!({
        "address": addr(who),
        "blockNumber": q(block),
        "nonce": q(nonce),
        "publicKeyExposed": public_key_exposed,
        "publicKeyExposedNote": "seen on chain (nonce > 0 or EIP-7702/7851 delegation indicator); false does not prove a key was never exposed off-chain",
        "code": {
            "kind": code_kind,
            "delegate": delegate.map(addr),
        },
        "pqKey": pq_key_json,
        "paths": {
            "classicalTransaction": { "status": classical_status, "rule": classical_rule },
            "eip7702Authorization": { "status": auth7702_status, "rule": auth7702_rule },
            "ecrecover": { "status": ecrecover_status, "rule": ecrecover_rule },
        },
        "verdict": verdict,
        "undoNotes": {
            "delegate": "EIP-7702 (0xef0100) is reversible via a new authorization to the zero address while the ECDSA key is not retired",
            "retire": "EIP-7851 (0xef0101) is irreversible once setSelfDelegateBlock or bogotaTime is active",
            "register": "PQ key registration does not close classical ECDSA paths until the chain's closure rules activate",
        },
        "chainSchedule": pq_schedule_view(spec),
    })
}

/// `xone_pqAccountStatus(address, block?)`: per-address post-quantum exposure and ECDSA-closure
/// status at `block` (default `latest`), available in every build.
fn pq_account_status(c: &crate::server::Ctx, p: &crate::types::Params) -> crate::types::R {
    let who = p.address(0)?;
    let (block_num, block_hash) = crate::eth::state_block(c, p, 1)?;
    let block_time = c.be.chain.header(block_hash).map_or(0, |h| h.timestamp);
    let spec = c.be.chain.spec();
    let (nonce, code_hash, pq_entry) = c.be.state.query(block_hash, |s| {
        let acc = s.account(who);
        let nonce = acc.as_ref().map_or(0, |a| a.nonce);
        let code_hash = acc
            .as_ref()
            .map(|a| a.code_hash)
            .filter(|h| *h != alloy_primitives::KECCAK256_EMPTY);
        #[cfg(feature = "pq-devnet")]
        let pq_entry = xone_primitives::pq_tx::read_entry(who, |slot| {
            s.storage(xone_primitives::pq_tx::PQ_REGISTRY_ADDRESS, slot)
        })
        .map(|e| (e.pq_alg, e.key.to_vec()));
        #[cfg(not(feature = "pq-devnet"))]
        let pq_entry: Option<(u16, Vec<u8>)> = None;
        (nonce, code_hash, pq_entry)
    })?;
    let code = match code_hash {
        Some(h) => {
            c.be.state
                .code(h)
                .ok_or_else(|| RpcError::internal("missing account bytecode"))?
                .to_vec()
        }
        None => Vec::new(),
    };
    let pq_ref = pq_entry.as_ref().map(|(a, k)| (*a, k.as_slice()));
    Ok(pq_account_status_eval(
        spec, block_num, block_time, who, nonce, &code, pq_ref,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{Bytes, TxKind, U256};
    use xone_executor::call::PqCall;

    fn obj(v: Value) -> Map<String, Value> {
        v.as_object().cloned().expect("a JSON object")
    }

    #[test]
    fn only_a_0x50_drops_v_r_s_and_it_is_priced_as_type_2() {
        for ty in [0u8, 1, 2, 3, 4, 6] {
            assert!(has_vrs(ty));
        }
        assert!(!has_vrs(PQ_TX_TYPE));
        assert!(dynamic_fee(2) && dynamic_fee(PQ_TX_TYPE) && !dynamic_fee(0) && !dynamic_fee(1));
    }

    #[test]
    fn a_call_object_is_a_0x50_only_with_a_mode() {
        let parse = |v: Value| call_fields(&obj(v));
        assert_eq!(parse(json!({"to": "0x01"})).ok(), Some(None));
        assert_eq!(
            parse(json!({"mode": "0x1"})).ok(),
            Some(Some(PqCall {
                mode: 1,
                pq_alg: DEFAULT_PQ_ALG
            }))
        );
        assert_eq!(
            parse(json!({"type": "0x50", "mode": "0x0", "pqAlg": "0x4"})).ok(),
            Some(Some(PqCall { mode: 0, pq_alg: 4 }))
        );
        let msg = |v: Value| parse(v).err().map(|e| e.message);
        assert_eq!(
            msg(json!({"type": "0x50"})).as_deref(),
            Some("invalid argument 0: a type 0x50 call needs mode (0 or 1)")
        );
        assert_eq!(
            msg(json!({"type": "0x2", "mode": "0x1"})).as_deref(),
            Some("invalid argument 0: mode and pqAlg are fields of a type 0x50 call")
        );
        assert!(msg(json!({"mode": "0x1", "gasPrice": "0x1"}))
            .is_some_and(|m| m.contains("not gasPrice")));
        assert!(msg(json!({"mode": "0x100"})).is_some_and(|m| m.contains("mode out of range")));
        assert!(msg(json!({"mode": 1})).is_some_and(|m| m.contains("not a hex quantity")));
    }

    #[test]
    fn the_payload_id_binds_the_sender_and_skips_auth() {
        let t = PqTx {
            chain_id: 551,
            nonce: 3,
            max_priority_fee: U256::from(1),
            max_fee: U256::from(9),
            gas: 400_000,
            to: TxKind::Call(Address::repeat_byte(7)),
            value: U256::from(5),
            data: Bytes::new(),
            access_list: vec![],
            mode: 1,
            pq_alg: 2,
            pq_public_key: Bytes::new(),
            auth: Bytes::from_static(&[1; 8]),
        };
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let mut m = a.to_vec();
        m.extend_from_slice(keccak256(t.preimage()).as_slice());
        assert_eq!(payload_id(&t, a), keccak256(m));
        let resigned = PqTx {
            auth: Bytes::from_static(&[2; 8]),
            ..t.clone()
        };
        assert_eq!(payload_id(&resigned, a), payload_id(&t, a));
        assert_ne!(payload_id(&t, b), payload_id(&t, a));
    }

    #[test]
    fn the_schedule_shows_each_row_and_the_build() {
        let mut spec = xone_chainspec::devnet();
        spec.pq_block = ForkBlock::At(1);
        spec.pq_tx_block = ForkBlock::At(5);
        let at = |head| schedule(&spec, head);
        let build = cfg!(feature = "pq-devnet");
        assert_eq!(at(3)["pqTxBlock"], "0x5");
        assert_eq!(at(3)["pqFixedVerifyBlock"], Value::Null);
        let mut fixed = spec.clone();
        fixed.pq_fixed_verify_block = ForkBlock::At(7);
        assert_eq!(schedule(&fixed, 3)["pqFixedVerifyBlock"], "0x7");
        assert_eq!(at(3)["pqBlock"], "0x1");
        assert_eq!(at(3)["pqConsensusBlock"], Value::Null);
        assert_eq!(at(3)["pqBackupSwitchBlock"], Value::Null);
        assert_eq!(at(3)["pqDevnetBuild"], build);
        assert_eq!(at(3)["pqTxActiveNext"], false);
        assert_eq!(at(4)["pqTxActiveNext"], build);
        let named = schedule(&xone_chainspec::apothem(), 100);
        assert_eq!(named["pqTxBlock"], Value::Null);
        assert_eq!(named["pqFixedVerifyBlock"], Value::Null);
        assert_eq!(named["pqBackupSwitchBlock"], Value::Null);
        assert_eq!(named["pqTxActiveNext"], false);
    }

    #[test]
    fn pq_account_status_covers_all_three_verdicts_and_rules() {
        let mut spec = xone_chainspec::devnet();
        spec.prague = ForkBlock::At(1);
        spec.set_self_delegate = ForkBlock::At(10);
        spec.restricted_ecrecover = ForkBlock::At(20);
        let who = Address::repeat_byte(0x11);
        let delegate = Address::repeat_byte(0x22);

        // 1. Fresh EOA: classical, not exposed
        let s0 = pq_account_status_eval(&spec, 5, 0, who, 0, &[], None);
        assert_eq!(s0["publicKeyExposed"], false);
        assert_eq!(s0["code"]["kind"], "none");
        assert_eq!(s0["verdict"], "classical");
        assert_eq!(s0["paths"]["classicalTransaction"]["status"], "open");
        assert_eq!(s0["paths"]["eip7702Authorization"]["status"], "open");
        assert_eq!(s0["paths"]["ecrecover"]["status"], "open");

        // 2. Active EOA with nonce > 0: classical, exposed
        let s1 = pq_account_status_eval(&spec, 5, 0, who, 3, &[], None);
        assert_eq!(s1["publicKeyExposed"], true);
        assert_eq!(s1["verdict"], "classical");

        // 3. EIP-7702 delegation (0xef0100): pq-key-added-old-path-open
        let mut d7702 = vec![0xef, 0x01, 0x00];
        d7702.extend_from_slice(delegate.as_slice());
        let s2 = pq_account_status_eval(&spec, 15, 0, who, 1, &d7702, None);
        assert_eq!(s2["code"]["kind"], "delegation");
        assert_eq!(s2["verdict"], "pq-key-added-old-path-open");
        assert_eq!(s2["paths"]["classicalTransaction"]["status"], "open");
        assert_eq!(s2["paths"]["ecrecover"]["status"], "open");

        // 4. EIP-7851 retired (0xef0101) at block 15 (setSelfDelegate active, restrictedEcrecover NOT yet active)
        let mut d7851 = vec![0xef, 0x01, 0x01];
        d7851.extend_from_slice(delegate.as_slice());
        let s3 = pq_account_status_eval(&spec, 15, 0, who, 1, &d7851, None);
        assert_eq!(s3["code"]["kind"], "retired");
        assert_eq!(s3["paths"]["classicalTransaction"]["status"], "closed");
        assert_eq!(s3["paths"]["eip7702Authorization"]["status"], "closed");
        assert_eq!(s3["paths"]["ecrecover"]["status"], "open");
        assert_eq!(s3["verdict"], "pq-key-added-old-path-open");

        // 5. EIP-7851 retired (0xef0101) at block 20 (both setSelfDelegate and restrictedEcrecover active): old-path-closed
        let s4 = pq_account_status_eval(&spec, 20, 0, who, 1, &d7851, None);
        assert_eq!(s4["paths"]["classicalTransaction"]["status"], "closed");
        assert_eq!(s4["paths"]["eip7702Authorization"]["status"], "closed");
        assert_eq!(s4["paths"]["ecrecover"]["status"], "closed");
        assert_eq!(s4["verdict"], "old-path-closed");

        // 6. Schedule view reports scheduled vs not scheduled with no target dates
        assert_eq!(
            s4["chainSchedule"]["setSelfDelegateBlock"]["status"],
            "scheduled"
        );
        assert_eq!(
            s4["chainSchedule"]["restrictedEcrecoverBlock"]["status"],
            "scheduled"
        );
        assert_eq!(
            s4["chainSchedule"]["pqV05Stage4Block"]["status"],
            "not scheduled"
        );
    }
}
