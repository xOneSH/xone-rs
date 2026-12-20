#![allow(clippy::unwrap_used, clippy::expect_used)] // test code: a panic is the failure report
//! ePBS (EIP-7732) relay validation, the execution side: `flashbots_validateBuilderSubmissionV6`
//! end to end over a relay backend that records what reaches block execution.
//!
//! The execution client sees a Gloas submission only as a request to validate a block on its
//! parent state. Of the ePBS cases, what it can observe is covered here: the Gloas payload fields
//! (`block_access_list`, `slot_number`) and their header commitments, an access list that differs
//! from execution, a payload whose parent it does not have or that is too old (how a withheld or
//! late payload reaches it), the proposer payment, and the EIP-8282 builder requests. Payload
//! timeliness, envelope deadlines and payment attestations are consensus-layer rules; see
//! docs/ops/ethereum.md, "ePBS scope".

mod common;
use common::{ask, req, Chain, Cons, Net, Pool};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use serde_json::{json, Map, Value};
use std::sync::{atomic::AtomicBool, Arc, Mutex};
use xone_chainspec::ChainSpec;
use xone_primitives::Header;
use xone_rpc::{
    api::{
        Backend, BlockCheckArgs, BlockChecked, CallOutput, CallRequest, StateApi, TraceOut, Tracer,
    },
    flashbots::{encode_requests, parse_payload_at, VALIDATION_WINDOW},
    server::{Limits, Rpc},
    types::RpcError,
};
use xone_state::StateRead;
use xone_sync::bootstrap::retention::Missing;

const V6: &str = "flashbots_validateBuilderSubmissionV6";
const FEE: Address = Address::repeat_byte(0xfe);
const PARENT: B256 = B256::repeat_byte(0x01);
const BEACON_ROOT: B256 = B256::repeat_byte(0x02);
/// An empty RLP list: the block access list of a block that touches nothing.
const EMPTY_BAL: &str = "0xc0";

type Check = dyn Fn(&Header, &BlockCheckArgs) -> Result<BlockChecked, RpcError> + Send + Sync;

/// A relay backend: `validate_block` records the header and arguments it gets and answers with
/// `check`, which stands in for the node's parent lookup, window and execution.
struct Relay {
    seen: Mutex<Vec<(Header, BlockCheckArgs)>>,
    check: Box<Check>,
}

impl StateApi for Relay {
    fn state(&self, _: B256, _: &mut dyn FnMut(&dyn StateRead)) -> Result<(), Missing> {
        unreachable!()
    }
    fn code(&self, _: B256) -> Option<Bytes> {
        None
    }
    fn call(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<CallOutput, RpcError> {
        unreachable!()
    }
    fn estimate_gas(&self, _: B256, _: &CallRequest, _: &AtomicBool) -> Result<u64, RpcError> {
        unreachable!()
    }
    fn trace(
        &self,
        _: B256,
        _: Option<usize>,
        _: &Tracer,
        _: &AtomicBool,
    ) -> Result<Vec<TraceOut>, RpcError> {
        unreachable!()
    }
    fn validate_block(
        &self,
        header: &Header,
        _: &xone_consensus::verify::Body,
        check: &BlockCheckArgs,
        _: &AtomicBool,
    ) -> Result<BlockChecked, RpcError> {
        self.seen
            .lock()
            .unwrap()
            .push((header.clone(), check.clone()));
        (self.check)(header, check)
    }
}

/// The fee recipient's balance grows by `paid`; one transaction, successful.
fn paid(paid: u64) -> Result<BlockChecked, RpcError> {
    Ok(BlockChecked {
        recipient_before: U256::from(1_000u64),
        recipient_after: U256::from(1_000 + paid),
        statuses: vec![],
        changed: vec![],
    })
}

fn ethereum() -> ChainSpec {
    xone_chainspec::EthereumNetwork::Mainnet
        .spec()
        .expect("mainnet spec")
}

fn rpc_with(spec: ChainSpec, check: Box<Check>) -> (Arc<Rpc>, Arc<Relay>) {
    let relay = Arc::new(Relay {
        seen: Mutex::new(vec![]),
        check,
    });
    let mut r = Rpc::new(
        Backend {
            chain: Arc::new(Chain::new(spec)),
            state: relay.clone(),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        Limits::default(),
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["flashbots".to_owned()]).expect("flashbots");
    (r, relay)
}

fn rpc(check: Box<Check>) -> (Arc<Rpc>, Arc<Relay>) {
    rpc_with(ethereum(), check)
}

/// A Gloas beacon-JSON payload with no transactions, on `PARENT`.
fn payload() -> Map<String, Value> {
    let z = format!("0x{}", "00".repeat(32));
    json!({"parent_hash": format!("{PARENT}"), "fee_recipient": format!("{FEE}"),
        "state_root": z, "receipts_root": z, "logs_bloom": format!("0x{}", "00".repeat(256)),
        "prev_randao": z, "block_number": "20", "gas_limit": "30000000", "gas_used": "0",
        "timestamp": "1800000000", "extra_data": "0x", "base_fee_per_gas": "7",
        "block_hash": z, "transactions": [], "blob_gas_used": "0", "excess_blob_gas": "0",
        "withdrawals": [], "block_access_list": EMPTY_BAL, "slot_number": "42"})
    .as_object()
    .unwrap()
    .clone()
}

fn no_requests() -> Value {
    json!({"deposits": [], "withdrawals": [], "consolidations": [],
        "builder_deposits": [], "builder_exits": []})
}

/// A V6 request whose bid and block hash match `ep` and `requests` (the hash is computed with
/// the Gloas fields), paying `value` wei.
fn submission(ep: Map<String, Value>, requests: Value, value: u64) -> Value {
    let enc = encode_requests(requests.as_object().unwrap(), true).unwrap();
    let mut ep = ep;
    let header = parse_payload_at(&ep, BEACON_ROOT, Some(&enc), true)
        .expect("payload parses")
        .header;
    let hash = format!("{}", header.hash());
    ep.insert("block_hash".into(), json!(hash));
    sealed(ep, requests, value, &hash)
}

/// A V6 request with `ep` as given (its `block_hash` is not recomputed).
fn sealed(ep: Map<String, Value>, requests: Value, value: u64, hash: &str) -> Value {
    json!([{
        "message": {"slot": "42", "parent_hash": ep["parent_hash"], "block_hash": hash,
            "builder_pubkey": "0x", "proposer_pubkey": "0x",
            "proposer_fee_recipient": format!("{FEE}"), "gas_limit": ep["gas_limit"],
            "gas_used": ep["gas_used"], "value": value.to_string()},
        "execution_payload": ep,
        "blobs_bundle": {"commitments": [], "proofs": [], "blobs": []},
        "execution_requests": requests,
        "parent_beacon_block_root": format!("{BEACON_ROOT}"),
        "registered_gas_limit": "30000000",
    }])
}

fn code(v: &Value) -> Value {
    v["error"]["code"].clone()
}

fn message(v: &Value) -> String {
    v["error"]["message"]
        .as_str()
        .expect("an error message")
        .to_owned()
}

#[test]
fn v6_accepts_a_gloas_submission_and_passes_the_commitments_on() {
    let (r, relay) = rpc(Box::new(|_, _| paid(100)));
    let pk = format!("0x{}", "aa".repeat(48));
    let requests = json!({
        "builder_deposits": [{"pubkey": pk,
            "withdrawal_credentials": format!("0xb0{}{}", "00".repeat(11), "22".repeat(20)),
            "amount": "1000000000", "signature": format!("0x{}", "cc".repeat(96))}],
        "builder_exits": [{"source_address": format!("0x{}", "11".repeat(20)), "pubkey": pk}],
    });
    let v = ask(&r, req(1, V6, submission(payload(), requests.clone(), 100)));
    assert_eq!(v["result"], Value::Null, "{v}");
    let seen = relay.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    let (h, check) = &seen[0];
    assert_eq!(h.block_access_list_hash, Some(keccak256([0xc0])));
    assert_eq!(h.slot_number, Some(42));
    assert_eq!(h.parent_beacon_root, Some(BEACON_ROOT));
    let enc = encode_requests(requests.as_object().unwrap(), true).unwrap();
    assert_eq!(
        enc.iter().map(|b| b[0]).collect::<Vec<_>>(),
        [3, 4],
        "EIP-8282 types"
    );
    assert_eq!(
        h.requests_hash,
        Some(xone_executor::requests::requests_hash(&enc))
    );
    assert_eq!(
        (
            check.window,
            check.fee_recipient,
            check.registered_gas_limit
        ),
        (VALIDATION_WINDOW, FEE, 30_000_000)
    );
}

#[test]
fn v6_refuses_missing_malformed_or_wrong_type_gloas_fields() {
    let (r, relay) = rpc(Box::new(|_, _| paid(0)));
    let cases: Vec<(&str, Option<Value>)> = vec![
        ("block_access_list", None),
        ("block_access_list", Some(Value::Null)),
        ("block_access_list", Some(json!(192))),
        ("block_access_list", Some(json!(["0xc0"]))),
        ("block_access_list", Some(json!("0xzz"))),
        ("block_access_list", Some(json!("0xc"))),
        ("block_access_list", Some(json!("c0"))),
        ("slot_number", None),
        ("slot_number", Some(Value::Null)),
        ("slot_number", Some(json!("0x2a"))),
        ("slot_number", Some(json!(""))),
        ("slot_number", Some(json!("-1"))),
        ("slot_number", Some(json!("4.2"))),
        ("slot_number", Some(json!("18446744073709551616"))),
        ("slot_number", Some(json!(true))),
        ("slot_number", Some(json!({"slot": "42"}))),
    ];
    for (k, val) in cases {
        let mut ep = payload();
        match &val {
            None => {
                ep.remove(k);
            }
            Some(x) => {
                ep.insert(k.into(), x.clone());
            }
        }
        let z = format!("0x{}", "00".repeat(32));
        let v = ask(&r, req(1, V6, sealed(ep, no_requests(), 0, &z)));
        assert_eq!(code(&v), json!(-32602), "{k} = {val:?}: {v}");
    }
    assert!(
        relay.seen.lock().unwrap().is_empty(),
        "nothing reached execution"
    );
    // the largest slot a Uint64 holds is taken
    let mut ep = payload();
    ep.insert("slot_number".into(), json!(u64::MAX.to_string()));
    let v = ask(&r, req(2, V6, submission(ep, no_requests(), 0)));
    assert_eq!(v["result"], Value::Null, "{v}");
    assert_eq!(relay.seen.lock().unwrap()[0].0.slot_number, Some(u64::MAX));
}

#[test]
fn v6_refuses_gloas_fields_that_do_not_match_the_block_hash() {
    let (r, relay) = rpc(Box::new(|_, _| paid(0)));
    let good = submission(payload(), no_requests(), 0);
    let hash = good[0]["execution_payload"]["block_hash"]
        .as_str()
        .unwrap()
        .to_owned();
    for (k, x) in [
        ("block_access_list", json!("0xc180")),
        ("slot_number", json!("43")),
    ] {
        let mut ep = payload();
        ep.insert(k.into(), x);
        ep.insert("block_hash".into(), json!(hash));
        let v = ask(&r, req(1, V6, sealed(ep, no_requests(), 0, &hash)));
        assert_eq!(code(&v), json!(-32602), "{k}: {v}");
        assert!(message(&v).starts_with("block hash mismatch"), "{k}: {v}");
    }
    assert!(relay.seen.lock().unwrap().is_empty());
}

/// The node compares the access list hash execution produces with the header's (Reth order:
/// after the state root and requests); its error reaches the relay unchanged.
#[test]
fn v6_refuses_an_access_list_that_differs_from_execution() {
    let executed = keccak256([0xc1, 0x80]);
    let (r, relay) = rpc(Box::new(move |h, _| {
        if h.block_access_list_hash != Some(executed) {
            return Err(RpcError::invalid_params(
                "mismatched block access list hash",
            ));
        }
        paid(0)
    }));
    let v = ask(&r, req(1, V6, submission(payload(), no_requests(), 0)));
    assert_eq!(code(&v), json!(-32602), "{v}");
    assert_eq!(message(&v), "mismatched block access list hash");
    let mut ep = payload();
    ep.insert("block_access_list".into(), json!("0xc180"));
    let v = ask(&r, req(2, V6, submission(ep, no_requests(), 0)));
    assert_eq!(v["result"], Value::Null, "{v}");
    assert_eq!(relay.seen.lock().unwrap().len(), 2);
}

/// A withheld payload, or one revealed after its slot, reaches the execution client as a
/// submission on a parent it does not have or that is more than the window below the head:
/// Reth's -32603, and nothing is executed.
#[test]
fn v6_withheld_or_late_payload_is_refused_on_its_parent() {
    let unknown = B256::repeat_byte(0x09);
    let (r, _) = rpc(Box::new(move |h, check| {
        if h.parent_hash == unknown {
            return Err(RpcError::internal("parent block not found"));
        }
        // the node's head is block 100; the payload's parent is block 19
        if 100 - (h.number - 1) > check.window {
            return Err(RpcError::internal(
                "block is too old, outside validation window",
            ));
        }
        paid(0)
    }));
    let mut ep = payload();
    ep.insert("parent_hash".into(), json!(format!("{unknown}")));
    let v = ask(&r, req(1, V6, submission(ep, no_requests(), 0)));
    assert_eq!(
        (code(&v), message(&v)),
        (json!(-32603), "parent block not found".to_owned())
    );
    let v = ask(&r, req(2, V6, submission(payload(), no_requests(), 0)));
    assert_eq!(
        (code(&v), message(&v)),
        (
            json!(-32603),
            "block is too old, outside validation window".to_owned()
        )
    );
}

#[test]
fn v6_proposer_payment_is_checked_as_v5() {
    let (r, _) = rpc(Box::new(|_, _| paid(100)));
    assert_eq!(
        ask(&r, req(1, V6, submission(payload(), no_requests(), 100)))["result"],
        Value::Null
    );
    // a bid above what the fee recipient receives, with no payment transaction
    let v = ask(&r, req(2, V6, submission(payload(), no_requests(), 101)));
    assert_eq!(
        (code(&v), message(&v)),
        (
            json!(-32602),
            "could not verify proposer payment".to_owned()
        )
    );
    // a zero bid needs no payment
    let (r, _) = rpc(Box::new(|_, _| paid(0)));
    assert_eq!(
        ask(&r, req(3, V6, submission(payload(), no_requests(), 0)))["result"],
        Value::Null
    );
}

#[test]
fn v6_builder_requests_order_unknown_types_and_empty_lists() {
    let (r, relay) = rpc(Box::new(|_, _| paid(0)));
    let pk = format!("0x{}", "aa".repeat(48));
    let exit = |b: &str| json!({"source_address": format!("0x{}", b.repeat(20)), "pubkey": pk});
    // JSON key order does not matter: requests are encoded by type, 0x03 before 0x04
    let mut m = Map::new();
    m.insert("builder_exits".into(), json!([exit("33"), exit("44")]));
    m.insert(
        "builder_deposits".into(),
        json!([{"pubkey": pk, "withdrawal_credentials": format!("0x{}", "bb".repeat(32)),
            "amount": "5", "signature": format!("0x{}", "cc".repeat(96))}]),
    );
    let enc = encode_requests(&m, true).unwrap();
    assert_eq!(enc.iter().map(|b| b[0]).collect::<Vec<_>>(), [3, 4]);
    // records keep their list order inside a type
    assert_eq!(&enc[1][1..21], &[0x33; 20][..]);
    assert_eq!(&enc[1][1 + 68..1 + 88], &[0x44; 20][..]);
    let v = ask(&r, req(1, V6, submission(payload(), Value::Object(m), 0)));
    assert_eq!(v["result"], Value::Null, "{v}");
    assert_eq!(
        relay.seen.lock().unwrap()[0].0.requests_hash,
        Some(xone_executor::requests::requests_hash(&enc))
    );

    // empty, null and absent lists add no request: the hash of an empty list
    for requests in [
        no_requests(),
        json!({}),
        json!({"builder_deposits": null, "builder_exits": []}),
    ] {
        assert!(encode_requests(requests.as_object().unwrap(), true)
            .unwrap()
            .is_empty());
        let v = ask(&r, req(2, V6, submission(payload(), requests.clone(), 0)));
        assert_eq!(v["result"], Value::Null, "{requests}: {v}");
        let seen = relay.seen.lock().unwrap();
        assert_eq!(
            seen.last().unwrap().0.requests_hash,
            Some(xone_executor::requests::requests_hash(&[])),
            "{requests}"
        );
    }

    // an unknown request list, or a list that is not an array, is a parameter error
    let z = format!("0x{}", "00".repeat(32));
    for requests in [
        json!({"builder_payments": []}),
        json!({"builder_deposits": {}}),
        json!({"builder_exits": [42]}),
        json!({"builder_exits": [{"source_address": format!("0x{}", "11".repeat(20))}]}),
    ] {
        let v = ask(&r, req(3, V6, sealed(payload(), requests.clone(), 0, &z)));
        assert_eq!(code(&v), json!(-32602), "{requests}: {v}");
    }
    let v = ask(
        &r,
        req(
            4,
            V6,
            sealed(payload(), json!({"builder_payments": []}), 0, &z),
        ),
    );
    assert_eq!(
        message(&v),
        "unknown field `builder_payments` in execution_requests"
    );
    // V5 still refuses the builder lists
    let v = ask(
        &r,
        req(
            5,
            "flashbots_validateBuilderSubmissionV5",
            sealed(payload(), json!({"builder_exits": []}), 0, &z),
        ),
    );
    assert_eq!(code(&v), json!(-32602), "{v}");
    assert_eq!(
        message(&v),
        "unknown field `builder_exits` in execution_requests"
    );
}

#[test]
fn v6_blobs_bundle_needs_one_proof_per_cell() {
    let (r, relay) = rpc(Box::new(|_, _| paid(0)));
    let mut s = submission(payload(), no_requests(), 0);
    // one blob with one proof (the Deneb-Electra shape) is not a Fulu or Gloas bundle
    s[0]["blobs_bundle"] = json!({
        "commitments": [format!("0x{}", "c0".repeat(48))],
        "proofs": [format!("0x{}", "c0".repeat(48))],
        "blobs": ["0x00"],
    });
    let v = ask(&r, req(1, V6, s));
    assert_eq!(
        (code(&v), message(&v)),
        (json!(-32602), "invalid blobs bundle".to_owned())
    );
    assert!(relay.seen.lock().unwrap().is_empty());
}

#[test]
fn v6_is_not_served_without_ethereum_rules() {
    let (r, relay) = rpc_with(
        xone_chainspec::Network::Mainnet.spec(),
        Box::new(|_, _| paid(0)),
    );
    let v = ask(&r, req(1, V6, submission(payload(), no_requests(), 0)));
    assert_eq!(code(&v), json!(-32601), "{v}");
    assert!(relay.seen.lock().unwrap().is_empty());
}
