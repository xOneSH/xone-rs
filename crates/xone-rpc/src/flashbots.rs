//! Relay block validation: Reth's `flashbots_validateBuilderSubmissionV1`..`V6`, and
//! Nethermind's `V3`. A relay calls it with a builder's signed bid submission; the answer is
//! `null` when the block is valid and pays the proposer, else Reth's error. Nothing is stored.
//!
//! The request is beacon-API JSON (snake_case, quoted decimals), as alloy's
//! `BuilderBlockValidationRequestV*`. Checks run in Reth's order (`crates/rpc/rpc/src/validation.rs`):
//! the bid against the payload, the blobs bundle, the block hash, then the read-only run
//! ([`crate::api::StateApi::validate_block`]: parent, window, gas limit, header, execution, roots)
//! and last the proposer payment. `--builder.disallow` is Reth's disallow list: a JSON array of
//! addresses; a block whose fee recipient, sender or recipient is listed is refused.

use crate::api::{BlockCheckArgs, BlockChecked};
use crate::engine::{decode_bloom, decode_bytes, encode_withdrawal, tx_root, withdrawals_root};
use crate::server::{Cost, Ctx, Registry};
use crate::types::{parse_hash, Params, RpcError};
use alloy_primitives::{Address, Bytes, B256, U256};
use serde_json::{Map, Value};
use std::collections::HashSet;
use xone_primitives::Header;

type R = Result<Value, RpcError>;

/// Reth `ValidationApiConfig::DEFAULT_VALIDATION_WINDOW`.
pub const VALIDATION_WINDOW: u64 = 3;
/// geth `params.GasLimitBoundDivisor` / `MinGasLimit`.
const GAS_LIMIT_BOUND_DIVISOR: u64 = 1024;
const MIN_GAS_LIMIT: u64 = 5000;
/// A Fulu (`BlobsBundleV2`) blob carries one proof per cell.
const CELLS: usize = xone_evm::kzg::CELLS_PER_EXT_BLOB;

/// Reth `--builder.disallow` file: a JSON array of address strings.
pub fn parse_disallow(text: &str) -> Result<HashSet<Address>, String> {
    let list: Vec<Address> = serde_json::from_str(text).map_err(|e| e.to_string())?;
    Ok(list.into_iter().collect())
}

pub fn load_disallow(path: &std::path::Path) -> Result<HashSet<Address>, String> {
    parse_disallow(&std::fs::read_to_string(path).map_err(|e| e.to_string())?)
}

/// Reth `ValidationApiError::Blacklist` (`crates/rpc/rpc/src/validation.rs`): refuse a listed
/// beneficiary, proposer fee recipient, sender or `to`, in that order, and after execution any
/// account in the post-state changes. Reth also scans accounts read; our executor does not expose
/// those.
fn check_disallow<'a>(
    list: &HashSet<Address>,
    addrs: impl IntoIterator<Item = &'a Address>,
) -> Result<(), RpcError> {
    match addrs.into_iter().find(|a| list.contains(*a)) {
        Some(a) => Err(RpcError::invalid_params(format!(
            "block accesses blacklisted address: {a}"
        ))),
        None => Ok(()),
    }
}

pub fn register(r: &mut Registry) {
    for v in [1u8, 2] {
        let name = if v == 1 {
            "flashbots_validateBuilderSubmissionV1"
        } else {
            "flashbots_validateBuilderSubmissionV2"
        };
        // Reth: "Method `flashbots_validateBuilderSubmissionV1` is not supported" -> unimplemented
        r.add(name, Cost::C0, |_, _| {
            Err(RpcError::internal("unimplemented"))
        });
    }
    r.add("flashbots_validateBuilderSubmissionV3", Cost::C3, |c, p| {
        validate(c, p, 3)
    });
    r.add("flashbots_validateBuilderSubmissionV4", Cost::C3, |c, p| {
        validate(c, p, 4)
    });
    r.add("flashbots_validateBuilderSubmissionV5", Cost::C3, |c, p| {
        validate(c, p, 5)
    });
    r.add("flashbots_validateBuilderSubmissionV6", Cost::C0, |_, _| {
        Err(RpcError::internal(
            "flashbots_validateBuilderSubmissionV6 is not served: the Gloas builder deposit and exit \
             requests of ExecutionRequestsV5 have no final encoding yet",
        ))
    });
}

/// geth `core.CalcGasLimit`: the gas limit of a child of `parent` that moves toward `desired` by
/// less than `parent / 1024`. Reth refuses a block whose gas limit is not this.
pub fn expected_gas_limit(parent: u64, desired: u64) -> u64 {
    let delta = (parent / GAS_LIMIT_BOUND_DIVISOR).saturating_sub(1);
    let desired = desired.max(MIN_GAS_LIMIT);
    if parent < desired {
        parent.saturating_add(delta).min(desired)
    } else if parent > desired {
        parent.saturating_sub(delta).max(desired)
    } else {
        parent
    }
}

/// `GotExpected` display: `got {got}, expected {expected}`.
fn mismatch(what: &str, got: impl std::fmt::Display, expected: impl std::fmt::Display) -> RpcError {
    RpcError::invalid_params(format!("{what} mismatch: got {got}, expected {expected}"))
}

/// A Beacon-API decimal: a quoted string (a bare JSON number is taken too).
fn dec_u256(o: &Map<String, Value>, k: &str) -> Result<U256, RpcError> {
    let bad = || RpcError::invalid_params(format!("invalid {k}: expected a decimal string"));
    match o.get(k) {
        Some(Value::String(s)) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            U256::from_str_radix(s, 10).map_err(|_| bad())
        }
        Some(Value::Number(n)) => n.as_u64().map(U256::from).ok_or_else(bad),
        _ => Err(bad()),
    }
}

fn dec(o: &Map<String, Value>, k: &str) -> Result<u64, RpcError> {
    u64::try_from(dec_u256(o, k)?)
        .map_err(|_| RpcError::invalid_params(format!("invalid {k}: above 2^64")))
}

fn obj<'a>(o: &'a Map<String, Value>, k: &str) -> Result<&'a Map<String, Value>, RpcError> {
    o.get(k)
        .and_then(Value::as_object)
        .ok_or_else(|| RpcError::invalid_params(format!("missing {k}")))
}

fn arr<'a>(o: &'a Map<String, Value>, k: &str) -> Result<&'a Vec<Value>, RpcError> {
    o.get(k)
        .and_then(Value::as_array)
        .ok_or_else(|| RpcError::invalid_params(format!("missing {k}")))
}

fn st<'a>(o: &'a Map<String, Value>, k: &str) -> Result<&'a str, RpcError> {
    o.get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params(format!("missing {k}")))
}

fn hash(o: &Map<String, Value>, k: &str) -> Result<B256, RpcError> {
    parse_hash(st(o, k)?)
}

fn addr(o: &Map<String, Value>, k: &str) -> Result<Address, RpcError> {
    st(o, k)?
        .parse()
        .map_err(|_| RpcError::invalid_params(format!("invalid {k}")))
}

/// Hex items of fixed length (`len` 0: any).
fn hex_list(o: &Map<String, Value>, k: &str, len: usize) -> Result<Vec<Bytes>, RpcError> {
    arr(o, k)?
        .iter()
        .map(|v| {
            let b = decode_bytes(
                v.as_str()
                    .ok_or_else(|| RpcError::invalid_params(format!("{k}: expected hex")))?,
            )?;
            if len != 0 && b.len() != len {
                return Err(RpcError::invalid_params(format!(
                    "{k}: expected {len} bytes, got {}",
                    b.len()
                )));
            }
            Ok(b)
        })
        .collect()
}

fn fixed(o: &Map<String, Value>, k: &str, len: usize) -> Result<Bytes, RpcError> {
    let b = decode_bytes(st(o, k)?)?;
    if b.len() != len {
        return Err(RpcError::invalid_params(format!(
            "{k}: expected {len} bytes, got {}",
            b.len()
        )));
    }
    Ok(b)
}

/// The `BidTrace` fields the checks use.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bid {
    pub parent_hash: B256,
    pub block_hash: B256,
    pub fee_recipient: Address,
    pub gas_limit: u64,
    pub gas_used: u64,
    pub value: U256,
}

pub fn parse_bid(m: &Map<String, Value>) -> Result<Bid, RpcError> {
    Ok(Bid {
        parent_hash: hash(m, "parent_hash")?,
        block_hash: hash(m, "block_hash")?,
        fee_recipient: addr(m, "proposer_fee_recipient")?,
        gas_limit: dec(m, "gas_limit")?,
        gas_used: dec(m, "gas_used")?,
        value: dec_u256(m, "value")?,
    })
}

/// A beacon-JSON `ExecutionPayloadV3` as a header and body; the header's `requests_hash` and
/// `parent_beacon_root` are the caller's. Returns the payload's claimed `block_hash` and the
/// withdrawals as `(address, wei)`.
pub struct Payload {
    pub header: Header,
    pub body: xone_consensus::verify::Body,
    pub claimed: B256,
    pub withdrawn: Vec<(Address, U256)>,
}

pub fn parse_payload(
    o: &Map<String, Value>,
    parent_beacon_root: B256,
    requests: Option<&[Bytes]>,
) -> Result<Payload, RpcError> {
    let transactions = hex_list(o, "transactions", 0)?;
    let mut withdrawals = Vec::new();
    let mut withdrawn = Vec::new();
    for w in arr(o, "withdrawals")? {
        let w = w
            .as_object()
            .ok_or_else(|| RpcError::invalid_params("withdrawal: expected an object"))?;
        let (a, amount) = (addr(w, "address")?, dec(w, "amount")?);
        withdrawals.push(encode_withdrawal(
            dec(w, "index")?,
            dec(w, "validator_index")?,
            a,
            amount,
        ));
        withdrawn.push((a, U256::from(amount) * U256::from(1_000_000_000u64)));
    }
    let header = Header {
        parent_hash: hash(o, "parent_hash")?,
        uncle_hash: xone_executor::simulate::EMPTY_UNCLE_HASH,
        coinbase: addr(o, "fee_recipient")?,
        state_root: hash(o, "state_root")?,
        tx_root: tx_root(&transactions),
        receipt_root: hash(o, "receipts_root")?,
        bloom: decode_bloom(st(o, "logs_bloom")?)?,
        difficulty: U256::ZERO,
        number: dec(o, "block_number")?,
        gas_limit: dec(o, "gas_limit")?,
        gas_used: dec(o, "gas_used")?,
        timestamp: dec(o, "timestamp")?,
        extra_data: decode_bytes(st(o, "extra_data")?)?,
        mix_digest: hash(o, "prev_randao")?,
        nonce: Default::default(),
        validators: Bytes::new(),
        validator: Bytes::new(),
        penalties: Bytes::new(),
        ethereum_layout: true,
        base_fee: Some(dec_u256(o, "base_fee_per_gas")?),
        withdrawals_hash: Some(withdrawals_root(&withdrawals)),
        blob_gas_used: Some(dec(o, "blob_gas_used")?),
        excess_blob_gas: Some(dec(o, "excess_blob_gas")?),
        parent_beacon_root: Some(parent_beacon_root),
        requests_hash: requests.map(xone_executor::requests::requests_hash),
        block_access_list_hash: None,
        slot_number: None,
        next_validators: Bytes::new(),
        subnet_layout: false,
    };
    Ok(Payload {
        header,
        body: xone_consensus::verify::Body {
            transactions,
            uncles: vec![],
            withdrawals: Some(withdrawals),
        },
        claimed: hash(o, "block_hash")?,
        withdrawn,
    })
}

/// Electra `ExecutionRequestsV4` as EIP-7685 requests: each non-empty list is its type byte and
/// the concatenated SSZ containers (deposit 192 bytes, withdrawal 76, consolidation 116).
pub fn encode_requests(o: &Map<String, Value>) -> Result<Vec<Bytes>, RpcError> {
    let list = |k: &str| -> Result<Vec<&Map<String, Value>>, RpcError> {
        match o.get(k) {
            None | Some(Value::Null) => Ok(vec![]),
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| {
                    v.as_object()
                        .ok_or_else(|| RpcError::invalid_params(format!("{k}: expected objects")))
                })
                .collect(),
            Some(_) => Err(RpcError::invalid_params(format!("{k}: expected an array"))),
        }
    };
    if let Some(k) = o
        .keys()
        .find(|k| !["deposits", "withdrawals", "consolidations"].contains(&k.as_str()))
    {
        return Err(RpcError::invalid_params(format!(
            "unknown field `{k}` in execution_requests"
        )));
    }
    let mut out = Vec::new();
    let mut push = |ty: u8, items: Vec<Vec<u8>>| {
        if !items.is_empty() {
            let mut b = vec![ty];
            for i in items {
                b.extend(i);
            }
            out.push(Bytes::from(b));
        }
    };
    let mut deposits = Vec::new();
    for d in list("deposits")? {
        let mut b = fixed(d, "pubkey", 48)?.to_vec();
        b.extend_from_slice(&fixed(d, "withdrawal_credentials", 32)?);
        b.extend_from_slice(&dec(d, "amount")?.to_le_bytes());
        b.extend_from_slice(&fixed(d, "signature", 96)?);
        b.extend_from_slice(&dec(d, "index")?.to_le_bytes());
        deposits.push(b);
    }
    push(0, deposits);
    let mut withdrawals = Vec::new();
    for w in list("withdrawals")? {
        let mut b = addr(w, "source_address")?.to_vec();
        b.extend_from_slice(&fixed(w, "validator_pubkey", 48)?);
        b.extend_from_slice(&dec(w, "amount")?.to_le_bytes());
        withdrawals.push(b);
    }
    push(1, withdrawals);
    let mut consolidations = Vec::new();
    for c in list("consolidations")? {
        let mut b = addr(c, "source_address")?.to_vec();
        b.extend_from_slice(&fixed(c, "source_pubkey", 48)?);
        b.extend_from_slice(&fixed(c, "target_pubkey", 48)?);
        consolidations.push(b);
    }
    push(2, consolidations);
    Ok(out)
}

/// The blobs bundle's KZG proofs (one per blob before Fulu, one per cell from V5), and its
/// versioned hashes.
fn blobs_bundle(o: &Map<String, Value>, cell_proofs: bool) -> Result<Vec<B256>, RpcError> {
    let commitments = hex_list(o, "commitments", 48)?;
    let proofs = hex_list(o, "proofs", 48)?;
    let blobs = hex_list(o, "blobs", 0)?;
    let per = if cell_proofs { CELLS } else { 1 };
    if commitments.len() != blobs.len() || proofs.len() != blobs.len().saturating_mul(per) {
        return Err(RpcError::invalid_params("invalid blobs bundle"));
    }
    let hashes: Vec<B256> = commitments
        .iter()
        .map(|c| xone_evm::kzg::versioned_hash(c))
        .collect();
    if !blobs.is_empty() {
        let v = |x: &[Bytes]| x.iter().map(|b| b.to_vec()).collect::<Vec<_>>();
        xone_evm::kzg::verify_blobs(&v(&blobs), &v(&commitments), &v(&proofs), &hashes)
            .map_err(|e| RpcError::invalid_params(e.to_string()))?;
    }
    Ok(hashes)
}

/// Reth `ensure_payment`: the fee recipient's balance grows by `value` (withdrawals to it do not
/// count), or else the last transaction is a plain transfer of exactly `value` to it that
/// succeeded and tips nothing.
pub fn ensure_payment(
    bid: &Bid,
    run: &BlockChecked,
    withdrawn: &[(Address, U256)],
    last_tx: Option<&xone_executor::Tx>,
    base_fee: U256,
) -> Result<(), RpcError> {
    if bid.value.is_zero() {
        return Ok(());
    }
    let refused = || RpcError::invalid_params("could not verify proposer payment");
    let mut before = run.recipient_before;
    for (a, amount) in withdrawn {
        if *a == bid.fee_recipient {
            before = before.saturating_add(*amount);
        }
    }
    if run.recipient_after >= before.saturating_add(bid.value) {
        return Ok(());
    }
    let (Some(ok), Some(tx)) = (run.statuses.last(), last_tx) else {
        return Err(refused());
    };
    let tip = {
        let fee = tx.gas_price.saturating_sub(base_fee);
        match tx.priority_fee {
            Some(p) => fee.min(p),
            None => fee,
        }
    };
    if !*ok
        || tx.to != Some(bid.fee_recipient)
        || tx.value != bid.value
        || !tx.data.is_empty()
        || !tip.is_zero()
    {
        return Err(refused());
    }
    Ok(())
}

fn validate(c: &Ctx, p: &Params, version: u8) -> R {
    let spec = c.be.chain.spec();
    if !spec.ethereum_rules {
        return Err(RpcError::method_not_found(&format!(
            "flashbots_validateBuilderSubmissionV{version}"
        )));
    }
    let req = p.obj(0)?;
    let bid = parse_bid(obj(req, "message")?)?;
    let registered_gas_limit = dec(req, "registered_gas_limit")?;
    let beacon_root = hash(req, "parent_beacon_block_root")?;
    let requests = if version >= 4 {
        Some(encode_requests(obj(req, "execution_requests")?)?)
    } else {
        None
    };
    let ep = obj(req, "execution_payload")?;
    let payload = parse_payload(ep, beacon_root, requests.as_deref())?;
    let h = &payload.header;
    // V5: Reth `validate_message_against_payload`, before anything is decoded further
    let against = |claimed: B256| -> Result<(), RpcError> {
        if claimed != bid.block_hash {
            return Err(mismatch("block hash", bid.block_hash, claimed));
        }
        if h.parent_hash != bid.parent_hash {
            return Err(mismatch(
                "block parent hash",
                bid.parent_hash,
                h.parent_hash,
            ));
        }
        if h.gas_limit != bid.gas_limit {
            return Err(mismatch("block gas limit", bid.gas_limit, h.gas_limit));
        }
        if h.gas_used != bid.gas_used {
            return Err(mismatch("block gas used", bid.gas_used, h.gas_used));
        }
        Ok(())
    };
    if version >= 5 {
        against(payload.claimed)?;
    }
    let hashes = blobs_bundle(obj(req, "blobs_bundle")?, version >= 5)?;
    let computed = h.hash();
    if computed != payload.claimed {
        // alloy `PayloadError::BlockHash`
        return Err(RpcError::invalid_params(format!(
            "block hash mismatch: want {}, got {computed}",
            payload.claimed
        )));
    }
    let chain_id = spec.chain_id;
    let decoded: Vec<_> = payload
        .body
        .transactions
        .iter()
        .map(|raw| xone_executor::tx::decode(raw, chain_id))
        .collect::<Result<_, _>>()
        .map_err(|e| RpcError::invalid_params(format!("invalid transaction: {e}")))?;
    let in_block: Vec<B256> = decoded
        .iter()
        .flat_map(|t| t.blob_hashes.iter().copied())
        .collect();
    if in_block != hashes {
        return Err(RpcError::invalid_params("invalid versioned hashes"));
    }
    if version < 5 {
        against(computed)?;
    }
    let list = &c.limits.builder_disallow;
    if !list.is_empty() {
        check_disallow(
            list,
            [&h.coinbase, &bid.fee_recipient].into_iter().chain(
                decoded
                    .iter()
                    .flat_map(|t| std::iter::once(&t.from).chain(&t.to)),
            ),
        )?;
    }
    let run = c.be.state.validate_block(
        h,
        &payload.body,
        &BlockCheckArgs {
            registered_gas_limit,
            window: VALIDATION_WINDOW,
            fee_recipient: bid.fee_recipient,
        },
        c.cancel,
    )?;
    check_disallow(list, &run.changed)?;
    ensure_payment(
        &bid,
        &run,
        &payload.withdrawn,
        decoded.last(),
        h.base_fee
            .ok_or_else(|| RpcError::internal("payload without a base fee"))?,
    )?;
    Ok(Value::Null)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn gas_limit_moves_toward_the_registered_limit_within_the_bound() {
        let p = 30_000_000;
        assert_eq!(expected_gas_limit(p, p), p);
        // up by at most parent/1024 - 1
        assert_eq!(expected_gas_limit(p, 36_000_000), p + p / 1024 - 1);
        assert_eq!(expected_gas_limit(p, p + 10), p + 10);
        assert_eq!(expected_gas_limit(p, 1), p - (p / 1024 - 1));
        assert_eq!(expected_gas_limit(5000, 1), 5000);
    }

    #[test]
    fn requests_encode_as_eip7685_ssz() {
        let pk = format!("0x{}", "aa".repeat(48));
        let o = json!({
            "deposits": [{"pubkey": pk, "withdrawal_credentials": format!("0x{}", "bb".repeat(32)),
                "amount": "32000000000", "signature": format!("0x{}", "cc".repeat(96)), "index": "7"}],
            "withdrawals": [],
            "consolidations": [{"source_address": format!("0x{}", "11".repeat(20)),
                "source_pubkey": pk, "target_pubkey": pk}],
        });
        let r = encode_requests(o.as_object().unwrap()).unwrap();
        assert_eq!(r.len(), 2, "the empty withdrawal list is left out");
        assert_eq!((r[0][0], r[0].len()), (0, 1 + 192));
        assert_eq!(&r[0][1 + 80..1 + 88], &32_000_000_000u64.to_le_bytes());
        assert_eq!(&r[0][1 + 184..], &7u64.to_le_bytes());
        assert_eq!((r[1][0], r[1].len()), (2, 1 + 116));
        let bad = json!({"deposits": [], "builder_exits": []});
        assert!(encode_requests(bad.as_object().unwrap()).is_err());
    }

    #[test]
    fn disallow_list_refuses_listed_addresses_and_passes_others() {
        let (a, b) = (Address::repeat_byte(1), Address::repeat_byte(2));
        let list = parse_disallow(&format!("[\"{a}\"]")).unwrap();
        assert_eq!(list.len(), 1);
        let err = check_disallow(&list, [&b, &a]).unwrap_err();
        assert_eq!(
            err.message,
            format!("block accesses blacklisted address: {a}")
        );
        assert!(check_disallow(&list, [&b]).is_ok());
        assert!(check_disallow(&list, &[b, a]).is_err());
        assert!(check_disallow(&HashSet::new(), [&a]).is_ok());
        assert!(parse_disallow("not json").is_err());
        assert!(parse_disallow("[\"0x12\"]").is_err());
    }

    fn bid(value: u64) -> Bid {
        Bid {
            parent_hash: B256::ZERO,
            block_hash: B256::ZERO,
            fee_recipient: Address::repeat_byte(0xfe),
            gas_limit: 0,
            gas_used: 0,
            value: U256::from(value),
        }
    }

    fn transfer(to: Address, value: u64, tip: u128) -> xone_executor::Tx {
        xone_executor::Tx {
            ty: 2,
            chain_id: Some(1),
            nonce: 0,
            gas_price: U256::from(10 + tip),
            priority_fee: Some(U256::from(tip)),
            gas: 21000,
            to: Some(to),
            value: U256::from(value),
            data: Bytes::new(),
            access_list: vec![],
            from: Address::ZERO,
            blob_fee_cap: None,
            blob_hashes: vec![],
            authorizations: vec![],
            frame: None,
        }
    }

    #[test]
    fn payment_by_balance_or_by_the_last_transaction() {
        let b = bid(100);
        let fr = b.fee_recipient;
        let run = |before: u64, after: u64, ok: bool| BlockChecked {
            recipient_before: U256::from(before),
            recipient_after: U256::from(after),
            statuses: vec![ok],
            changed: vec![],
        };
        let base = U256::from(10);
        assert!(ensure_payment(&b, &run(5, 105, true), &[], None, base).is_ok());
        // a withdrawal to the recipient is not a payment
        assert!(
            ensure_payment(&b, &run(5, 105, true), &[(fr, U256::from(1))], None, base).is_err()
        );
        assert!(ensure_payment(&bid(0), &run(5, 5, true), &[], None, base).is_ok());
        let pay = transfer(fr, 100, 0);
        assert!(ensure_payment(&b, &run(5, 5, true), &[], Some(&pay), base).is_ok());
        assert!(ensure_payment(&b, &run(5, 5, false), &[], Some(&pay), base).is_err());
        assert!(
            ensure_payment(&b, &run(5, 5, true), &[], Some(&transfer(fr, 99, 0)), base).is_err()
        );
        assert!(
            ensure_payment(&b, &run(5, 5, true), &[], Some(&transfer(fr, 100, 1)), base).is_err()
        );
        let other = transfer(Address::repeat_byte(1), 100, 0);
        assert!(ensure_payment(&b, &run(5, 5, true), &[], Some(&other), base).is_err());
    }

    #[test]
    fn bid_and_payload_parse_from_beacon_json() {
        let z = format!("0x{}", "00".repeat(32));
        let m = json!({"slot": "1", "parent_hash": z, "block_hash": z, "builder_pubkey": "0x",
            "proposer_pubkey": "0x", "proposer_fee_recipient": format!("0x{}", "fe".repeat(20)),
            "gas_limit": "30000000", "gas_used": "21000", "value": "1000000000000000000"});
        let b = parse_bid(m.as_object().unwrap()).unwrap();
        assert_eq!(b.value, U256::from(10u64).pow(U256::from(18)));
        let ep = json!({"parent_hash": z, "fee_recipient": format!("0x{}", "fe".repeat(20)),
            "state_root": z, "receipts_root": z, "logs_bloom": format!("0x{}", "00".repeat(256)),
            "prev_randao": z, "block_number": "20", "gas_limit": "30000000", "gas_used": "0",
            "timestamp": "1700000000", "extra_data": "0x", "base_fee_per_gas": "7",
            "block_hash": z, "transactions": [], "blob_gas_used": "0", "excess_blob_gas": "0",
            "withdrawals": [{"index": "1", "validator_index": "2",
                "address": format!("0x{}", "fe".repeat(20)), "amount": "3"}]});
        let p = parse_payload(ep.as_object().unwrap(), B256::ZERO, Some(&[])).unwrap();
        assert_eq!(
            (p.header.number, p.header.base_fee),
            (20, Some(U256::from(7)))
        );
        assert_eq!(p.withdrawn[0].1, U256::from(3_000_000_000u64));
        assert_eq!(
            p.header.requests_hash,
            Some(xone_executor::requests::requests_hash(&[]))
        );
        let mut quoted = ep.clone();
        quoted["block_number"] = json!("0x14");
        assert!(parse_payload(quoted.as_object().unwrap(), B256::ZERO, None).is_err());
    }
}
