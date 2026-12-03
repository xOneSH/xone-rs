//! Regression tests for JS tracer runtime limits, hook deadline/cancel checks,
//! and caps on `timeout` / `stepBudget`. These compile only with `--features js-tracer`.

#![cfg(feature = "js-tracer")]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use alloy_primitives::{address, keccak256, Address, Bytes, B256, U256};
use serde_json::Value;
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_executor::call::{call_traced_live, CallMsg};
use xone_executor::live::LiveHooks;
use xone_executor::Env;
use xone_primitives::{Header, WideBalance};
use xone_rpc::js_tracer::{with_request_cancel, JsLimits, JsTracer};
use xone_state::{Account, StateRead};

const STORE: Address = address!("00000000000000000000000000000000000000aa");
const RICH: Address = address!("00000000000000000000000000000000000000cc");

const LOOPING_RESULT: &str = r#"{
    result(){ while(true){} },
    fault(){}
}"#;

#[derive(Default)]
struct Mem {
    accounts: BTreeMap<Address, Account>,
    codes: BTreeMap<B256, Bytes>,
}

impl Mem {
    fn contract(&mut self, a: Address, code: &[u8]) {
        let h = keccak256(code);
        self.codes.insert(h, Bytes::copy_from_slice(code));
        self.accounts.insert(
            a,
            Account {
                code_hash: h,
                ..Account::default()
            },
        );
    }
}

impl StateRead for Mem {
    fn account(&self, a: Address) -> Option<Account> {
        self.accounts.get(&a).cloned()
    }
    fn storage(&self, _: Address, _: B256) -> U256 {
        U256::ZERO
    }
}
impl BlockReader for Mem {
    fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
        None
    }
}
impl Env for Mem {
    fn hash_of(&self, _: u64) -> Option<B256> {
        None
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        vec![]
    }
    fn code(&self, h: B256) -> Option<Bytes> {
        self.codes.get(&h).cloned()
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, _: u64) -> Option<U256> {
        None
    }
}

fn setup() -> (xone_chainspec::ChainSpec, Mem, Header) {
    let mut m = Mem::default();
    m.contract(
        STORE,
        &[
            0x60, 0x2a, 0x60, 0x00, 0x55, 0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60,
            0x00, 0xf3,
        ],
    );
    m.accounts.insert(
        RICH,
        Account {
            balance: WideBalance::from(U256::from(10u64).pow(U256::from(18u64))),
            ..Account::default()
        },
    );
    let header = Header {
        number: 1_000,
        gas_limit: 50_000_000,
        timestamp: 1_600_000_000,
        ..Header::default()
    };
    (xone_chainspec::apothem(), m, header)
}

fn msg() -> CallMsg {
    CallMsg {
        from: RICH,
        to: Some(STORE),
        gas: 50_000_000,
        ..CallMsg::default()
    }
}

/// Run `f` on a helper thread so a tight JS loop cannot stall the test process.
fn returns_within<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(limit)
        .unwrap_or_else(|_| panic!("JS work did not return within {limit:?}"))
}

fn is_limit_or_timeout(msg: &str) -> bool {
    let t = msg.to_ascii_lowercase();
    t.contains("limit")
        || t.contains("exceeded")
        || t.contains("timed out")
        || t.contains("timeout")
        || t.contains("iteration")
}

/// A `while (true)` in the tracer source must not hang `JsTracer::new`.
#[test]
fn a_top_level_loop_in_the_tracer_source_returns_an_error() {
    let err = returns_within(Duration::from_secs(8), || {
        JsTracer::new("while(true){}", None, BTreeSet::new(), JsLimits::default())
            .err()
            .expect("top-level loop must fail")
    });
    assert!(is_limit_or_timeout(&err), "{err}");
}

/// A `while (true)` in `setup` must not hang tracer construction.
#[test]
fn a_loop_in_setup_returns_an_error() {
    let err = returns_within(Duration::from_secs(8), || {
        JsTracer::new(
            "{ setup(){ while(true){} }, result(){ return 1; } }",
            None,
            BTreeSet::new(),
            JsLimits::default(),
        )
        .err()
        .expect("setup loop must fail")
    });
    assert!(is_limit_or_timeout(&err), "{err}");
}

/// `debug_traceCall` with a looping `result` hook must return an error promptly
/// (well inside a C3 class deadline), so the worker can drop its class permits.
#[test]
fn a_looping_result_hook_returns_an_error_instead_of_hanging() {
    let err = returns_within(Duration::from_secs(8), || {
        let (spec, mem, header) = setup();
        let js = JsTracer::new(
            LOOPING_RESULT,
            None,
            BTreeSet::new(),
            JsLimits::new(10_000_000, Some(Instant::now() + Duration::from_secs(30))),
        )
        .expect("tracer object must evaluate");
        let hook: std::rc::Rc<std::cell::RefCell<dyn LiveHooks>> =
            std::rc::Rc::new(std::cell::RefCell::new(js));
        let cancel = AtomicBool::new(false);
        call_traced_live(
            &spec,
            &mem,
            &header,
            &mem,
            &msg(),
            hook,
            10_000_000,
            Some(Instant::now() + Duration::from_secs(30)),
            &cancel,
        )
        .expect_err("looping result must fail")
        .to_string()
    });
    assert!(is_limit_or_timeout(&err), "{err}");
}

/// Runs `result` hooks of `src` under a 300 ms deadline and returns the error text.
fn result_hook_error(src: &'static str) -> String {
    returns_within(Duration::from_secs(5), move || {
        let (spec, mem, header) = setup();
        let deadline = Some(Instant::now() + Duration::from_millis(300));
        let js = JsTracer::new(
            src,
            None,
            BTreeSet::new(),
            JsLimits::new(10_000_000, deadline),
        )
        .expect("tracer object must evaluate");
        let hook: std::rc::Rc<std::cell::RefCell<dyn LiveHooks>> =
            std::rc::Rc::new(std::cell::RefCell::new(js));
        let cancel = AtomicBool::new(false);
        call_traced_live(
            &spec,
            &mem,
            &header,
            &mem,
            &msg(),
            hook,
            10_000_000,
            deadline,
            &cancel,
        )
        .expect_err("a hook past the deadline must fail")
        .to_string()
    })
}

/// Boa's loop limit is per call frame: a hook that calls a looping function from its own loop
/// stays under it in every frame. The deadline must stop it during evaluation.
#[test]
fn a_looping_function_called_from_a_hook_stops_at_the_deadline() {
    let err = result_hook_error(
        r#"{
            spin: function() { for (var i = 0; i < 900000; i++) {} },
            result: function() { for (var j = 0; j < 900000; j++) { this.spin(); } return 1; },
            fault: function() {}
        }"#,
    );
    assert!(err.contains("timed out"), "{err}");
}

/// A hook body with no loop, inside the recursion limit, that still runs for a long time
/// (2^40 calls) must stop at the deadline.
#[test]
fn a_long_running_hook_body_stops_at_the_deadline() {
    let err = result_hook_error(
        r#"{
            fan: function(n) { if (n > 0) { this.fan(n - 1); this.fan(n - 1); } },
            result: function() { this.fan(40); return 1; },
            fault: function() {}
        }"#,
    );
    assert!(err.contains("timed out"), "{err}");
}

/// An already-cancelled request is refused before the tracer source is evaluated.
#[test]
fn a_cancelled_request_is_refused_before_the_tracer_runs() {
    let cancel = AtomicBool::new(true);
    let err = with_request_cancel(&cancel, || {
        JsTracer::new(
            "{ result(){ return 1; } }",
            None,
            BTreeSet::new(),
            JsLimits::default(),
        )
        .err()
        .expect("cancelled construction must fail")
    });
    assert!(err.to_ascii_lowercase().contains("cancel"), "{err}");
}

/// An expired deadline is reported from construction and from every hook.
#[test]
fn an_expired_deadline_is_checked_on_every_hook() {
    let err = JsTracer::new(
        "{ result(){ return 1; }, fault(){} }",
        None,
        BTreeSet::new(),
        JsLimits::new(10_000_000, Some(Instant::now() - Duration::from_secs(1))),
    )
    .err()
    .expect("expired deadline must fail at construction");
    let t = err.to_ascii_lowercase();
    assert!(
        t.contains("timed out") || t.contains("timeout") || t.contains("deadline"),
        "{err}"
    );

    let (spec, mem, header) = setup();
    let js = JsTracer::new(
        "{ result(){ return 1; }, fault(){}, step(){} }",
        None,
        BTreeSet::new(),
        JsLimits::new(10_000_000, Some(Instant::now() + Duration::from_millis(20))),
    )
    .expect("construction is inside the deadline");
    std::thread::sleep(Duration::from_millis(40));
    let hook: std::rc::Rc<std::cell::RefCell<dyn LiveHooks>> =
        std::rc::Rc::new(std::cell::RefCell::new(js));
    let cancel = AtomicBool::new(false);
    let err = call_traced_live(
        &spec,
        &mem,
        &header,
        &mem,
        &msg(),
        hook,
        10_000_000,
        Some(Instant::now() - Duration::from_secs(1)),
        &cancel,
    )
    .expect_err("expired deadline must fail in a hook")
    .to_string();
    let t = err.to_ascii_lowercase();
    assert!(
        t.contains("timed out") || t.contains("timeout") || t.contains("deadline"),
        "{err}"
    );
}

/// A well-behaved tracer still produces a result under the new limits.
#[test]
fn a_simple_result_tracer_still_runs() {
    let (spec, mem, header) = setup();
    let js = JsTracer::new(
        "{ result(){ return {ok: true}; }, fault(){}, step(){} }",
        None,
        BTreeSet::new(),
        JsLimits::default(),
    )
    .unwrap();
    let hook: std::rc::Rc<std::cell::RefCell<dyn LiveHooks>> =
        std::rc::Rc::new(std::cell::RefCell::new(js));
    let cancel = AtomicBool::new(false);
    let (_, out) = call_traced_live(
        &spec,
        &mem,
        &header,
        &mem,
        &msg(),
        hook,
        1_000_000,
        Some(Instant::now() + Duration::from_secs(5)),
        &cancel,
    )
    .expect("simple tracer");
    assert_eq!(out.result["ok"], Value::from(true), "{}", out.result);
}
