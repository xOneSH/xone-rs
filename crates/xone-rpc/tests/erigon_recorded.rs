//! #2089: our `erigon_*` shapes against replies recorded from a public node (see
//! `tests/fixtures/erigon/README.md`). A header recorded from the network is read into our
//! [`Header`], its hash must be the recorded one, and our JSON of it must be the recorded JSON.
#![allow(clippy::unwrap_used)]

use alloy_primitives::{hex, LogData};
use alloy_primitives::{Address, Bloom, Bytes, B256, U256};
use serde_json::Value;
use xone_primitives::Header;
use xone_rpc::json::{header_json, log_json, Loc};

fn fixture(name: &str) -> Value {
    let p = format!(
        "{}/tests/fixtures/erigon/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn s<'a>(v: &'a Value, k: &str) -> Option<&'a str> {
    v.get(k).and_then(Value::as_str)
}

fn qty(v: &Value, k: &str) -> Option<u64> {
    s(v, k).map(|x| u64::from_str_radix(x.trim_start_matches("0x"), 16).unwrap())
}

fn h(v: &Value, k: &str) -> Option<B256> {
    s(v, k).map(|x| x.parse().unwrap())
}

/// A header as a node replies it.
fn header_of(v: &Value) -> Header {
    let bytes = |k: &str| Bytes::from(hex::decode(s(v, k).unwrap()).unwrap());
    Header {
        parent_hash: h(v, "parentHash").unwrap(),
        uncle_hash: h(v, "sha3Uncles").unwrap(),
        coinbase: s(v, "miner").unwrap().parse::<Address>().unwrap(),
        state_root: h(v, "stateRoot").unwrap(),
        tx_root: h(v, "transactionsRoot").unwrap(),
        receipt_root: h(v, "receiptsRoot").unwrap(),
        bloom: Bloom::from_slice(&bytes("logsBloom")),
        difficulty: U256::from(qty(v, "difficulty").unwrap()),
        number: qty(v, "number").unwrap(),
        gas_limit: qty(v, "gasLimit").unwrap(),
        gas_used: qty(v, "gasUsed").unwrap(),
        timestamp: qty(v, "timestamp").unwrap(),
        extra_data: bytes("extraData"),
        mix_digest: h(v, "mixHash").unwrap(),
        nonce: xone_primitives::BlockNonce(alloy_primitives::B64::from_slice(&bytes("nonce"))),
        validators: Bytes::new(),
        validator: Bytes::new(),
        penalties: Bytes::new(),
        ethereum_layout: true,
        subnet_layout: false,
        next_validators: Bytes::new(),
        base_fee: qty(v, "baseFeePerGas").map(U256::from),
        withdrawals_hash: h(v, "withdrawalsRoot"),
        blob_gas_used: qty(v, "blobGasUsed"),
        excess_blob_gas: qty(v, "excessBlobGas"),
        parent_beacon_root: h(v, "parentBeaconBlockRoot"),
        requests_hash: h(v, "requestsHash"),
        block_access_list_hash: h(v, "blockAccessListHash"),
        slot_number: qty(v, "slotNumber"),
    }
}

/// Our header JSON is the recorded one: same keys and values; the recorded `null`s (a field the
/// header does not have) are left out by us and nothing else is.
fn assert_header_shape(name: &str) {
    let rec = fixture(name);
    let hdr = header_of(&rec);
    let hash = h(&rec, "hash").unwrap();
    assert_eq!(
        hdr.hash(),
        hash,
        "{name}: the recorded hash is the hash of the header we read"
    );
    let ours = Value::Object(header_json(&hdr, hash));
    let want: serde_json::Map<String, Value> = rec
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    assert_eq!(ours, Value::Object(want), "{name}");
}

#[test]
fn recorded_headers_equal_ours() {
    for f in [
        "header-0x10.json",
        "header-0x3dc508.json",
        "header-by-hash-0x3dc508.json",
    ] {
        assert_header_shape(f);
    }
    // by number and by hash are one shape
    assert_eq!(
        fixture("header-0x3dc508.json"),
        fixture("header-by-hash-0x3dc508.json")
    );
}

#[test]
fn recorded_logs_by_hash_equal_ours() {
    let rec = fixture("logs-0x3dc508.json");
    let hdr = fixture("header-0x3dc508.json");
    let per_tx = rec.as_array().unwrap();
    let (block, number, time) = (
        h(&hdr, "hash").unwrap(),
        qty(&hdr, "number").unwrap(),
        qty(&hdr, "timestamp").unwrap(),
    );
    let mut seen = 0;
    let mut running = 0u64;
    for (i, logs) in per_tx.iter().enumerate() {
        for lg in logs.as_array().unwrap() {
            let topics: Vec<B256> = lg["topics"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| t.as_str().unwrap().parse().unwrap())
                .collect();
            let log = alloy_primitives::Log {
                address: s(lg, "address").unwrap().parse().unwrap(),
                data: LogData::new_unchecked(
                    topics,
                    Bytes::from(hex::decode(s(lg, "data").unwrap()).unwrap()),
                ),
            };
            let loc = Loc {
                block,
                number,
                time,
                index: u64::try_from(i).unwrap(),
                base_fee: None,
                blob_base_fee: None,
            };
            let tx = h(lg, "transactionHash").unwrap();
            assert_eq!(qty(lg, "transactionIndex"), Some(loc.index));
            // the log index counts the logs of the block before it
            assert_eq!(qty(lg, "logIndex"), Some(running));
            assert_eq!(log_json(&log, &loc, tx, loc.index, running, false), *lg);
            running += 1;
            seen += 1;
        }
    }
    assert!(seen >= 2, "the fixture holds logs");
}

#[test]
fn recorded_forks_have_our_shape() {
    let f = fixture("forks.json");
    let o = f.as_object().unwrap();
    let mut keys: Vec<_> = o.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["genesis", "heightForks", "timeForks"]);
    assert!(o["genesis"].as_str().is_some_and(|g| g.len() == 66));
    assert!(o["heightForks"].is_array());
    // times rise
    let t: Vec<u64> = o["timeForks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect();
    assert!(t.windows(2).all(|w| w[0] < w[1]));
}
