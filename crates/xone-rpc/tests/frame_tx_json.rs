#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test: a panic is the failure report
//! An EIP-8141 frame transaction (type 6) and its receipt as JSON-RPC objects, in the shapes of
//! the execution-apis `Transaction8141` and `ReceiptInfo` schemas (ethereum/execution-apis#907, open).
//! The transaction object is read back into the transaction and must re-encode to the same bytes, for
//! 1, 3 and 64 frames. The receipt carries the payer and the frame receipts, a status derived from the
//! frames (a skipped atomic batch gives 0) and block-wide log indexes.

use alloy_primitives::{keccak256, Address, Bytes, Log, LogData, B256, U256};
use serde_json::Value;
use xone_consensus::verify::Receipt;
use xone_evm::frame::{Frame, FrameTx, Mode};
use xone_evm::special::{self, FrameGasUsed, FrameReceipt, FrameTxReceipt};
use xone_rpc::json::{receipt_json, tx_json, Loc};

const CHAIN: u64 = 7_032_118_028;

fn spec() -> xone_chainspec::ChainSpec {
    let mut s = xone_chainspec::mainnet();
    s.chain_id = CHAIN;
    s
}

fn fee(x: u64) -> Bytes {
    let b = U256::from(x).to_be_bytes_trimmed_vec();
    Bytes::from(b)
}

fn frame_tx(frames: usize, keys: usize, blobs: usize) -> FrameTx {
    let modes = [Mode::Verify, Mode::Sender, Mode::Default, Mode::Proof];
    FrameTx {
        chain_id: CHAIN,
        profile: xone_evm::frame::Profile::Hegota0,
        nonce_keys: (0..keys).map(|k| U256::from(k * 3)).collect(),
        nonce_seq: 5,
        sender: Address::repeat_byte(0x11),
        frames: (0..frames)
            .map(|i| Frame {
                mode: modes[i % modes.len()],
                flags: [0u8, 1, 2, 3, 4][i % 5],
                to: (i % 2 == 1).then(|| Address::with_last_byte(i as u8)),
                execution_gas: 30_000 + i as u64,
                state_gas: (i as u64) * 7,
                value: if modes[i % modes.len()] == Mode::Sender {
                    U256::from(i)
                } else {
                    U256::ZERO
                },
                data: Bytes::from(vec![i as u8; i % 4]),
            })
            .collect(),
        max_fee: fee(9_000_000_000_000_000),
        max_priority_fee: fee(2),
        blob_hashes: (0..blobs)
            .map(|i| {
                let mut h = B256::repeat_byte(i as u8 + 1);
                h[0] = 1;
                h
            })
            .collect(),
    }
}

fn loc() -> Loc {
    Loc {
        block: B256::repeat_byte(0xbb),
        number: 54,
        time: 540,
        index: 1,
        base_fee: Some(U256::from(7u64)),
        blob_base_fee: Some(3),
    }
}

fn u(v: &Value) -> U256 {
    v.as_str().unwrap().parse().unwrap()
}

fn bytes(v: &Value) -> Bytes {
    match v {
        Value::Null => Bytes::new(),
        Value::String(s) => s.parse().unwrap(),
        _ => panic!("{v}"),
    }
}

/// The transaction a `Transaction8141` object describes.
fn from_json(v: &Value) -> FrameTx {
    let mode = |v: &Value| match u(v).to::<u8>() {
        0 => Mode::Default,
        1 => Mode::Verify,
        2 => Mode::Sender,
        3 => Mode::Proof,
        m => panic!("mode {m}"),
    };
    FrameTx {
        chain_id: u(&v["chainId"]).to(),
        profile: xone_evm::frame::Profile::Hegota0,
        nonce_keys: v
            .get("nonceKeys")
            .map_or(vec![], |k| k.as_array().unwrap().iter().map(u).collect()),
        nonce_seq: u(&v["nonce"]).to(),
        sender: v["from"].as_str().unwrap().parse().unwrap(),
        frames: v["frames"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| Frame {
                mode: mode(&f["mode"]),
                flags: u(&f["flags"]).to(),
                to: f["target"].as_str().map(|a| a.parse().unwrap()),
                execution_gas: u(&f["executionGas"]).to(),
                state_gas: u(&f["stateGas"]).to(),
                value: u(&f["value"]),
                data: bytes(&f["data"]),
            })
            .collect(),
        max_fee: Bytes::from(u(&v["maxFee"]).to_be_bytes_trimmed_vec()),
        max_priority_fee: Bytes::from(u(&v["maxPriorityFeePerGas"]).to_be_bytes_trimmed_vec()),
        blob_hashes: v["blobVersionedHashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| h.as_str().unwrap().parse().unwrap())
            .collect(),
    }
}

const ABSENT: [&str; 8] = ["gas", "gasPrice", "to", "value", "input", "v", "r", "s"];

#[test]
fn a_frame_transaction_object_reads_back_to_the_same_transaction() {
    for (frames, keys, blobs) in [(1, 0, 0), (3, 2, 1), (64, 16, 6)] {
        let tx = frame_tx(frames, keys, blobs);
        let raw = tx.encode();
        for at in [Some(loc()), None] {
            let v = tx_json(&raw, CHAIN, at.as_ref()).unwrap();
            assert_eq!(v["type"], "0x6");
            assert_eq!(v["hash"], format!("{:#x}", tx.identifying_hash()));
            assert_eq!(v["frames"].as_array().unwrap().len(), frames);
            assert_eq!(v.get("nonceKeys").is_some(), keys > 0, "{v}");
            for k in ABSENT {
                assert!(v.get(k).is_none(), "{frames} frames: {k} in {v}");
            }
            match &at {
                Some(l) => {
                    assert_eq!(v["blockNumber"], "0x36");
                    assert_eq!(v["blockTimestamp"], "0x21c");
                    assert_eq!(v["transactionIndex"], "0x1");
                    assert_eq!(v["blockHash"], format!("{:#x}", l.block));
                }
                None => {
                    for k in [
                        "blockHash",
                        "blockNumber",
                        "blockTimestamp",
                        "transactionIndex",
                    ] {
                        assert!(v[k].is_null(), "{k}");
                    }
                }
            }
            let back = from_json(&v);
            assert_eq!(back, tx, "{frames} frames");
            assert_eq!(back.encode(), raw, "{frames} frames");
        }
    }
}

#[test]
fn frame_fields_follow_the_schema() {
    let v = tx_json(&frame_tx(1, 0, 0).encode(), CHAIN, None).unwrap();
    assert!(v.get("signatures").is_none(), "there is no signature list");
    let f = &v["frames"][0];
    assert_eq!(f["mode"], "0x1");
    assert!(
        f["target"].is_null(),
        "a frame without a target calls the sender"
    );
}

fn log(n: u8) -> Log {
    Log {
        address: Address::with_last_byte(n),
        data: LogData::new_unchecked(vec![B256::with_last_byte(n)], Bytes::from(vec![n])),
    }
}

fn frame_receipt(status: u8, execution: u64, state: u64, logs: Vec<Log>) -> FrameReceipt {
    FrameReceipt {
        status,
        gas_used: FrameGasUsed { execution, state },
        logs,
    }
}

/// The block's receipts: a legacy receipt with two logs, then the frame transaction's.
fn receipts(frames: Vec<FrameReceipt>) -> Vec<Receipt> {
    let first = special::Receipt::new(2, true, 21_000, 21_000, vec![log(1), log(2)]);
    let payer = Address::repeat_byte(0x33);
    let frame = special::Receipt::frame(70_000, 49_000, FrameTxReceipt { payer, frames });
    vec![
        Receipt::decode(&first.encode()).unwrap(),
        Receipt::decode(&frame.encode()).unwrap(),
    ]
}

#[test]
fn a_frame_receipt_carries_payer_frames_and_a_derived_status() {
    let tx = frame_tx(4, 0, 1);
    let raw = tx.encode();
    let ok = vec![
        frame_receipt(1, 0x100, 0, vec![]),
        frame_receipt(1, 0x100, 0x200, vec![log(3)]),
        frame_receipt(1, 0x50, 0, vec![log(4), log(5)]),
    ];
    let rolled_back = vec![
        frame_receipt(1, 0x100, 0, vec![]),
        frame_receipt(0, 0x100, 0, vec![]),
        frame_receipt(2, 0, 0, vec![]),
        frame_receipt(1, 0x100, 0x200, vec![log(6)]),
    ];
    for (frames, status) in [(ok, "0x1"), (rolled_back, "0x0")] {
        let rs = receipts(frames.clone());
        let v = receipt_json(&raw, &rs, 1, &loc(), &spec()).unwrap();
        assert_eq!(v["type"], "0x6");
        assert_eq!(v["status"], status, "{v}");
        assert!(v["to"].is_null() && v["contractAddress"].is_null());
        assert_eq!(v["from"], format!("{:#x}", tx.sender));
        assert_eq!(v["payer"], format!("{:#x}", Address::repeat_byte(0x33)));
        assert_eq!(v["cumulativeGasUsed"], "0x11170");
        assert_eq!(v["gasUsed"], format!("{:#x}", 70_000 - 21_000));
        assert_eq!(v["blobGasUsed"], "0x20000");
        assert_eq!(v["blobGasPrice"], "0x3");
        let price = tx
            .fees(tx.max_gas(), U256::from(7u64), U256::from(3u64))
            .unwrap()
            .price;
        assert_eq!(u(&v["effectiveGasPrice"]), price);
        let fr = v["frameReceipts"].as_array().unwrap();
        assert_eq!(fr.len(), frames.len());
        let mut want_logs = Vec::new();
        for (j, (got, want)) in fr.iter().zip(&frames).enumerate() {
            assert_eq!(u(&got["status"]), U256::from(want.status), "frame {j}");
            assert_eq!(
                u(&got["executionGasUsed"]),
                U256::from(want.gas_used.execution)
            );
            assert_eq!(u(&got["stateGasUsed"]), U256::from(want.gas_used.state));
            assert_eq!(
                u(&got["gasUsed"]),
                U256::from(want.gas_used.execution + want.gas_used.state)
            );
            want_logs.extend(got["logs"].as_array().unwrap().iter().cloned());
        }
        // frame logs in frame order make the top-level logs; indexes continue after the two
        // logs of the first receipt
        assert_eq!(v["logs"].as_array().unwrap(), &want_logs);
        for (k, l) in want_logs.iter().enumerate() {
            assert_eq!(u(&l["logIndex"]), U256::from(2 + k));
            assert_eq!(l["transactionIndex"], "0x1");
        }
        // On the row the frame receipt's logs start at 0, not after the two logs before it.
        let mut on = spec();
        on.ethereum_rules = true;
        on.eip8116_time = Some(0);
        let indexed = receipt_json(&raw, &rs, 1, &loc(), &on).unwrap();
        for (k, l) in indexed["logs"].as_array().unwrap().iter().enumerate() {
            assert_eq!(u(&l["logIndex"]), U256::from(k), "{indexed}");
        }
        let all: Vec<Log> = frames.iter().flat_map(|f| f.logs.clone()).collect();
        assert_eq!(
            v["logsBloom"],
            format!(
                "0x{}",
                alloy_primitives::hex::encode(alloy_primitives::logs_bloom(all.iter()))
            )
        );
    }
}

#[test]
fn a_frame_receipt_without_blobs_has_no_blob_fields() {
    let tx = frame_tx(1, 0, 0);
    let rs = receipts(vec![frame_receipt(1, 1, 0, vec![])]);
    let v = receipt_json(&tx.encode(), &rs, 1, &loc(), &spec()).unwrap();
    assert!(
        v.get("blobGasUsed").is_none() && v.get("blobGasPrice").is_none(),
        "{v}"
    );
}

/// A hegota-devnet-0 transaction read back from a block: PROOF is wire byte 3, there is no ASSERT
/// mode and no signature list.
#[test]
fn a_hegota0_transaction_object() {
    let mut claim = vec![0u8; 64];
    claim[31] = 1;
    claim.extend_from_slice(&[9; 65]);
    let mk = |mode, data: Vec<u8>| Frame {
        mode,
        flags: 0,
        to: Some(Address::repeat_byte(0x81)),
        execution_gas: 5_000,
        state_gas: 0,
        value: U256::ZERO,
        data: Bytes::from(data),
    };
    let f = FrameTx {
        chain_id: CHAIN,
        profile: xone_evm::frame::Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: 2,
        sender: Address::repeat_byte(0x11),
        frames: vec![mk(Mode::Proof, claim), mk(Mode::Verify, vec![])],
        max_fee: fee(100),
        max_priority_fee: fee(1),
        blob_hashes: vec![],
    };
    let raw = f.encode();
    let v = tx_json(&raw, CHAIN, Some(&loc())).unwrap();
    assert_eq!(v["type"], "0x6");
    let modes: Vec<_> = v["frames"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["mode"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(modes, ["0x3", "0x1"]);
    assert!(v.get("signatures").is_none());
    assert_eq!(v["nonce"], "0x2");
    // EIP-8141 names a hegota-devnet-0 transaction by its identifying hash: the object, the receipt
    // and each log's `transactionHash`
    let id = format!("{:#x}", f.identifying_hash());
    assert_ne!(id, format!("{:#x}", keccak256(&raw)));
    assert_eq!(v["hash"], id);
    let rs = receipts(vec![
        frame_receipt(1, 5_000, 0, vec![]),
        frame_receipt(1, 100, 0, vec![log(3)]),
    ]);
    let r = receipt_json(&raw, &rs, 1, &loc(), &spec()).unwrap();
    assert_eq!(r["transactionHash"], id, "{r}");
    let logs = r["logs"].as_array().unwrap();
    assert!(!logs.is_empty(), "{r}");
    assert!(logs.iter().all(|l| l["transactionHash"] == id), "{r}");
}
