#![allow(clippy::unwrap_used, clippy::expect_used)] // test: a panic is the failure report
//! `debug_accountRange`, `debug_dumpBlock` and `debug_storageRangeAt` hand the request's cancel
//! flag to the backend, so a cancelled request stops the page walk.

mod common;
use common::{header, Cons, Net, Pool, St};

use alloy_primitives::{Address, Bytes, B256};
use serde_json::json;
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use xone_chainspec::ChainSpec;
use xone_primitives::Header;
use xone_rpc::{
    api::{AccountPage, Backend, BlockView, ChainApi, StoragePage},
    server::{Limits, Rpc},
    types::RpcError,
};
use xone_sync::bootstrap::retention::{Class, Missing};

struct Chain {
    spec: ChainSpec,
    /// The row cap of the last page the backend was asked for.
    asked: AtomicUsize,
}

impl ChainApi for Chain {
    fn spec(&self) -> &ChainSpec {
        &self.spec
    }
    fn head(&self) -> (u64, B256) {
        (100, header(100).hash())
    }
    fn hash_by_number(&self, n: u64) -> Option<B256> {
        (n <= 100).then(|| header(n).hash())
    }
    fn block(&self, hash: B256) -> Option<BlockView> {
        let header = (0..=100).map(header).find(|h| h.hash() == hash)?;
        Some(BlockView {
            hash,
            header,
            txs: Vec::new(),
            uncles: vec![],
            raw: Bytes::from_static(&[0xc0]),
            td: None,
            withdrawals: None,
        })
    }
    fn header(&self, hash: B256) -> Option<Header> {
        self.block(hash).map(|b| b.header)
    }
    fn receipts(&self, _: B256) -> Option<Vec<Bytes>> {
        Some(Vec::new())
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
    fn account_page(
        &self,
        _block: B256,
        _start: B256,
        max: usize,
        _no_code: bool,
        _no_storage: bool,
        _incompletes: bool,
        cancel: &AtomicBool,
    ) -> Result<AccountPage, RpcError> {
        self.asked.store(max, Ordering::Relaxed);
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        Ok(AccountPage {
            root: B256::ZERO,
            accounts: Vec::new(),
            next: None,
        })
    }
    fn state_size(
        &self,
        _block: B256,
        cancel: &AtomicBool,
    ) -> Result<xone_sync::store::StateSize, RpcError> {
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        Ok(xone_sync::store::StateSize {
            accounts: 3,
            ..Default::default()
        })
    }
    fn storage_page(
        &self,
        _block: B256,
        _tx_index: u64,
        _address: Address,
        _start: B256,
        max: usize,
        cancel: &AtomicBool,
    ) -> Result<StoragePage, RpcError> {
        self.asked.store(max, Ordering::Relaxed);
        if cancel.load(Ordering::Relaxed) {
            return Err(RpcError::server("request cancelled"));
        }
        Ok(StoragePage {
            storage: Vec::new(),
            next: None,
        })
    }
}

fn rpc_with(limits: Limits) -> Arc<Rpc> {
    rpc_asked(limits).0
}

fn rpc_asked(limits: Limits) -> (Arc<Rpc>, Arc<Chain>) {
    let chain = Arc::new(Chain {
        spec: xone_chainspec::apothem(),
        asked: AtomicUsize::new(0),
    });
    let rpc = Rpc::new(
        Backend {
            chain: chain.clone(),
            state: Arc::new(St),
            pool: Arc::new(Pool),
            net: Arc::new(Net),
            consensus: Arc::new(Cons),
        },
        limits,
    );
    (rpc, chain)
}

/// A live request is answered; a cancelled one stops in the backend with the cancel error.
#[test]
fn debug_state_pages_pass_the_cancel_flag_to_the_backend() {
    let r = rpc_with(Limits::default());
    let addr = format!("{:#x}", Address::repeat_byte(0x11));
    let cases = [
        ("debug_accountRange", json!(["0x5", "0x", 16])),
        ("debug_dumpBlock", json!(["0x5"])),
        ("debug_stateSize", json!(["0x5"])),
        (
            "debug_storageRangeAt",
            json!([format!("{:#x}", header(5).hash()), 0, addr, "0x", 16]),
        ),
    ];
    for (method, params) in cases {
        let live = AtomicBool::new(false);
        let ok = r.call(method, Some(&params), &live);
        assert!(ok.is_ok(), "{method} on a live request: {ok:?}");
        let cancelled = AtomicBool::new(true);
        let e = r.call(method, Some(&params), &cancelled).unwrap_err();
        assert!(
            e.message.contains("cancelled"),
            "{method} on a cancelled request: {}",
            e.message
        );
    }
}

/// P8: whatever page size a request names (absent, zero, huge, hex, wrong type), the
/// backend is asked for between 1 and 256 rows, so one request reads at most one page of rows.
#[test]
fn debug_state_page_row_cap_holds_for_any_page_size() {
    use proptest::prelude::*;
    let (r, chain) = rpc_asked(Limits::default());
    let addr = format!("{:#x}", Address::repeat_byte(0x11));
    let block = format!("{:#x}", header(5).hash());
    let size = prop_oneof![
        Just(None),
        Just(Some(json!(0))),
        Just(Some(json!("0x0"))),
        any::<u64>().prop_map(|n| Some(json!(n))),
        (0u64..1000).prop_map(|n| Some(json!(n))),
        any::<u64>().prop_map(|n| Some(json!(format!("{n:#x}")))),
        Just(Some(json!("0xffffffffffffffffffffffff"))),
    ];
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(512));
    runner
        .run(&(size, 0usize..3), |(size, which)| {
            let live = AtomicBool::new(false);
            let (method, mut params) = match which {
                0 => ("debug_accountRange", vec![json!("0x5"), json!("0x")]),
                1 => (
                    "debug_storageRangeAt",
                    vec![json!(block), json!(0), json!(addr), json!("0x")],
                ),
                _ => ("debug_dumpBlock", vec![json!("0x5")]),
            };
            if which < 2 {
                // storageRangeAt takes the size as a required argument
                prop_assume!(which == 0 || size.is_some());
                params.extend(size);
            }
            chain.asked.store(usize::MAX, Ordering::Relaxed);
            let out = r.call(method, Some(&json!(params)), &live);
            let asked = chain.asked.load(Ordering::Relaxed);
            if out.is_err() {
                // a size that is not a u64 is refused before the backend reads a row
                prop_assert_eq!(asked, usize::MAX, "{} read rows for a refused size", method);
            } else {
                prop_assert!(
                    (1..=256).contains(&asked),
                    "{method} asked for {asked} rows"
                );
            }
            Ok(())
        })
        .unwrap();
}

/// For any state-page method, page size and cancel state, a cancelled request
/// ends with the cancel error and a live one is answered.
#[test]
fn debug_state_pages_end_exactly_when_cancelled() {
    use proptest::prelude::*;
    let r = rpc_with(Limits::default());
    let addr = format!("{:#x}", Address::repeat_byte(0x11));
    let block = format!("{:#x}", header(5).hash());
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(256));
    runner
        .run(
            &(0usize..3, 1u64..300, any::<bool>()),
            |(which, size, cancelled)| {
                let (method, params) = match which {
                    0 => ("debug_accountRange", json!(["0x5", "0x", size])),
                    1 => ("debug_storageRangeAt", json!([block, 0, addr, "0x", size])),
                    _ => ("debug_dumpBlock", json!(["0x5"])),
                };
                let out = r.call(method, Some(&params), &AtomicBool::new(cancelled));
                match (cancelled, out) {
                    (true, Err(e)) => {
                        prop_assert!(e.message.contains("cancelled"), "{}", e.message)
                    }
                    (false, Ok(_)) => {}
                    (c, o) => prop_assert!(false, "{method} cancelled={c}: {o:?}"),
                }
                Ok(())
            },
        )
        .unwrap();
}

#[test]
fn debug_state_size_reports_the_counts() {
    let r = rpc_with(Limits::default());
    let v = r
        .call(
            "debug_stateSize",
            Some(&json!(["0x5"])),
            &AtomicBool::new(false),
        )
        .unwrap();
    assert_eq!(v["accounts"], "0x3");
    assert_eq!(v["codes"], "0x0");
}
