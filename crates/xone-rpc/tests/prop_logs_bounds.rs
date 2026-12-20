#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! P8 property (logs family): `eth_getLogs` over real receipts respects the existing
//! `logs_results` and `response_bytes` limits. For any chain shape and any limits the query is
//! refused when the matching logs pass `logs_results` (`0` is no limit), else refused with
//! `-32003` when the reply passes `response_bytes`, else answered; an answer never holds more
//! rows or bytes than the limits allow.

mod common;
use common::{ask, header, req, Cons, Net, Pool, St};

use alloy_primitives::{Address, Bytes, Log, LogData, B256};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::sync::Arc;
use xone_chainspec::ChainSpec;
use xone_consensus::verify::Receipt;
use xone_primitives::Header;
use xone_rpc::{
    api::{Backend, BlockView, ChainApi},
    server::{Limits, Rpc},
};
use xone_sync::bootstrap::retention::{Class, Missing};

struct Chain {
    spec: ChainSpec,
    /// Blocks `0..=blocks` carry `txs` transactions of `logs` logs each.
    blocks: u64,
    txs: usize,
    logs: usize,
}

impl ChainApi for Chain {
    fn spec(&self) -> &ChainSpec {
        &self.spec
    }
    fn head(&self) -> (u64, B256) {
        (self.blocks, header(self.blocks).hash())
    }
    fn hash_by_number(&self, n: u64) -> Option<B256> {
        (n <= self.blocks).then(|| header(n).hash())
    }
    fn block(&self, hash: B256) -> Option<BlockView> {
        let header = (0..=self.blocks).map(header).find(|h| h.hash() == hash)?;
        Some(BlockView {
            hash,
            header,
            txs: (0..self.txs)
                .map(|i| Bytes::from(vec![0xc1, u8::try_from(i).unwrap()]))
                .collect(),
            uncles: vec![],
            raw: Bytes::from_static(&[0xc0]),
            td: None,
            withdrawals: None,
        })
    }
    fn header(&self, hash: B256) -> Option<Header> {
        (0..=self.blocks).map(header).find(|h| h.hash() == hash)
    }
    fn receipts(&self, _: B256) -> Option<Vec<Bytes>> {
        let log = Log {
            address: Address::repeat_byte(0x33),
            data: LogData::new_unchecked(vec![B256::repeat_byte(0x44)], Bytes::from(vec![7u8; 8])),
        };
        let rc = Bytes::from(
            Receipt {
                tx_type: 0,
                post_state_or_status: Bytes::from_static(&[0x01]),
                cumulative_gas_used: 21_000,
                logs: vec![log; self.logs],
                frame: None,
            }
            .encode_consensus(),
        );
        Some(vec![rc; self.txs])
    }
    fn tx_location(&self, _: B256) -> Option<(B256, u64)> {
        None
    }
    fn history(&self, _: Class, _: u64) -> Result<(), Missing> {
        Ok(())
    }
    fn syncing(&self) -> Option<(u64, u64, u64)> {
        None
    }
    fn mining_as(&self) -> Option<Address> {
        None
    }
    fn finalized(&self) -> Option<u64> {
        None
    }
}

fn rpc_with(chain: Arc<Chain>, limits: Limits) -> Arc<Rpc> {
    let mut r = Rpc::new(
        Backend {
            chain,
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        limits,
    );
    Arc::get_mut(&mut r).expect("unshared").reg =
        xone_rpc::policy::registry(&["eth".to_owned(), "debug".to_owned(), "trace".to_owned()])
            .expect("known namespaces");
    r
}

fn run(chain: Chain, limits: Limits) -> Value {
    let r = rpc_with(Arc::new(chain), limits);
    let to = format!("{:#x}", r.be.chain.head().0);
    ask(
        &r,
        req(
            1,
            "eth_getLogs",
            json!([{"fromBlock": "0x0", "toBlock": to}]),
        ),
    )
}

fn chain(blocks: u64, txs: usize, logs: usize) -> Chain {
    Chain {
        spec: xone_chainspec::apothem(),
        blocks,
        txs,
        logs,
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Blocks are scanned in order and each is checked after it is read: first the rows against
    /// `logs_results`, then the bytes written so far against `response_bytes`. The closing `]` is not
    /// counted, so an answer may be `response_bytes + 1` bytes; no final size check runs on this
    /// path. The oracle replays that order, measuring the bytes after block `k`
    /// on a chain that ends at `k` with the limits off.
    #[test]
    fn get_logs_with_real_receipts_respects_result_and_byte_limits(
        blocks in 0u64..=4,
        txs in 0usize..=3,
        logs in 0usize..=4,
        max_rows in prop_oneof![Just(0usize), 1usize..=60],
        max_bytes in 100usize..=40_000,
    ) {
        let off = Limits { logs_blocks: 0, logs_results: 0, response_bytes: usize::MAX >> 1, ..Limits::default() };
        let mut expect: Option<Value> = None;
        for k in 0..=blocks {
            let rows = usize::try_from(k + 1).unwrap() * txs * logs;
            if max_rows != 0 && rows > max_rows {
                expect = Some(json!(format!("query returned more than {max_rows} results")));
                break;
            }
            let len = serde_json::to_vec(&run(chain(k, txs, logs), off.clone())["result"]).unwrap().len();
            if len - 1 > max_bytes {
                expect = Some(json!("response too large"));
                break;
            }
        }
        let o = run(chain(blocks, txs, logs), Limits { logs_blocks: 0, logs_results: max_rows, response_bytes: max_bytes, ..Limits::default() });
        match expect {
            Some(m) => prop_assert_eq!(&o["error"]["message"], &m, "{}", o),
            None => {
                let got = o["result"].as_array().expect("answered");
                prop_assert_eq!(got.len(), usize::try_from(blocks + 1).unwrap() * txs * logs, "{}", o);
                prop_assert!(serde_json::to_vec(&o["result"]).unwrap().len() <= max_bytes + 1);
            }
        }
    }
}

/// The byte check runs before the closing `]` is written: a reply of exactly `max_bytes + 1`
/// bytes is answered.
#[test]
fn get_logs_answers_when_only_the_closing_bracket_exceeds_the_limit() {
    let off = Limits {
        logs_blocks: 0,
        logs_results: 0,
        response_bytes: usize::MAX >> 1,
        ..Limits::default()
    };
    let len = serde_json::to_vec(&run(chain(2, 2, 2), off.clone())["result"])
        .unwrap()
        .len();
    let o = run(
        chain(2, 2, 2),
        Limits {
            logs_blocks: 0,
            logs_results: 0,
            response_bytes: len - 1,
            ..Limits::default()
        },
    );
    assert_eq!(
        o["result"].as_array().expect("answered").len(),
        3 * 2 * 2,
        "{o}"
    );
    let o = run(
        chain(2, 2, 2),
        Limits {
            logs_blocks: 0,
            logs_results: 0,
            response_bytes: len - 2,
            ..Limits::default()
        },
    );
    assert_eq!(o["error"]["message"], "response too large", "{o}");
}

fn run_with_proof(chain: Chain, limits: Limits) -> Value {
    let r = rpc_with(Arc::new(chain), limits);
    let to = format!("{:#x}", r.be.chain.head().0);
    ask(
        &r,
        req(
            1,
            "eth_getLogsWithProof",
            json!([{"fromBlock": "0x0", "toBlock": to}]),
        ),
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    /// `eth_getLogsWithProof` keeps a running size of its result instead of
    /// packing the whole result again after each block. The running size is exact: for any chain
    /// shape and a cap `delta` bytes around the packed size of the full result, the request is
    /// refused with `response too large` exactly when the packed result passes the cap.
    #[test]
    fn get_logs_with_proof_is_refused_exactly_when_its_packed_result_passes_the_cap(
        blocks in 0u64..=3,
        txs in 1usize..=3,
        logs in 1usize..=3,
        delta in -12i64..=12,
    ) {
        let off = Limits { logs_blocks: 0, logs_results: 0, response_bytes: usize::MAX >> 1, ..Limits::default() };
        let full = run_with_proof(chain(blocks, txs, logs), off.clone());
        prop_assert!(full.get("error").is_none(), "{}", full);
        let packed = serde_json::to_vec(&full["result"]).unwrap().len();
        let cap = usize::try_from(i64::try_from(packed).unwrap() + delta).unwrap();
        let o = run_with_proof(chain(blocks, txs, logs), Limits { response_bytes: cap, ..off });
        if delta < 0 {
            prop_assert_eq!(&o["error"]["message"], "response too large", "packed {} cap {}: {}", packed, cap, o);
        } else {
            prop_assert_eq!(&o["result"], &full["result"], "packed {} cap {}", packed, cap);
        }
    }
}
