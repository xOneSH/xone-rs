#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! debug_traceCall runs on evm2 when its tracer is on the neutral hooks, with the trace revm
//! gives. On an XDC chain before Istanbul a STATICCALL runs its child as another message kind
//! (`evm2_xdc_ops`); the call tracer still names the frame STATICCALL, as geth-XDC does.

use alloy_primitives::{Address, Bytes, U256};
use xone_evm::api::Engine;
use xone_executor::{
    call::{call_traced, CallMsg},
    evm2_counts, set_exec_backend,
    trace::{PrestateConfig, TraceKind, TxTrace},
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

/// The backend and the evm2 counts are process-wide: one test at a time.
static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Init code that STATICCALLs sha256 (0x02) and stops, at an early Apothem block, as the
/// rpc-parity vector `debug_traceCall` at block 0x385.
#[test]
fn a_traced_call_runs_on_evm2_and_names_an_xdc_staticcall_staticcall() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let spec = xone_chainspec::apothem();
    let w = World::default();
    let header = Header {
        number: 901,
        gas_limit: 420_000_000,
        timestamp: 1,
        ..Header::default()
    };
    let m = CallMsg {
        gas: 10_000_000,
        // PUSH1 0 x4, PUSH1 2, GAS, STATICCALL, POP, STOP
        data: Bytes::from_static(&[
            0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 2, 0x5a, 0xfa, 0x50, 0x00,
        ]),
        ..CallMsg::default()
    };
    let kinds = [
        TraceKind::Call {
            only_top_call: false,
            with_log: false,
        },
        TraceKind::Opcodes,
        TraceKind::Erc7562(Default::default()),
        TraceKind::Prestate(PrestateConfig::default()),
        TraceKind::Prestate(PrestateConfig {
            diff_mode: true,
            ..PrestateConfig::default()
        }),
    ];
    let run = |e: Engine, kind: TraceKind| {
        set_exec_backend(e).unwrap();
        call_traced(&spec, &w, &header, &w, &m, kind).unwrap()
    };
    for kind in kinds {
        let (r_revm, t_revm) = run(Engine::Revm, kind);
        let before = evm2_counts().evm2;
        let (r_evm2, t_evm2) = run(Engine::Evm2, kind);
        assert_eq!(
            evm2_counts().evm2,
            before + 1,
            "{kind:?}: {:?}",
            evm2_counts()
        );
        assert_eq!(format!("{r_evm2:?}"), format!("{r_revm:?}"), "{kind:?}");
        assert_eq!(format!("{t_evm2:?}"), format!("{t_revm:?}"), "{kind:?}");
        if let TxTrace::Call(f) = t_evm2 {
            assert_eq!(f.calls.len(), 1);
            assert_eq!(f.calls[0].kind, "STATICCALL");
            assert_eq!(f.calls[0].value, None);
        }
    }
    set_exec_backend(Engine::Revm).unwrap();
}

/// An XDC network with Amsterdam from block 10.
fn amsterdam() -> xone_chainspec::ChainSpec {
    let mut s = xone_chainspec::mainnet();
    s.prague = xone_chainspec::ForkBlock::At(2);
    s.osaka = xone_chainspec::ForkBlock::At(2);
    s.amsterdam = xone_chainspec::ForkBlock::At(10);
    s
}

/// geth `haltTopFrame`: a value transfer to a new account whose Amsterdam runtime charge runs out
/// of gas still has its top frame, halted out of gas, on both engines (revm enters none).
#[test]
fn an_amsterdam_runtime_charge_out_of_gas_reports_its_top_frame_on_both_engines() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let spec = amsterdam();
    let from = Address::repeat_byte(0x11);
    let mut w = World::default();
    w.accounts.insert(
        from,
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(18))),
            ..Account::default()
        },
    );
    let header = Header {
        number: 120_000_000,
        gas_limit: 30_000_000,
        timestamp: 20,
        difficulty: U256::from(1),
        ..Header::default()
    };
    let kind = TraceKind::Call {
        only_top_call: false,
        with_log: false,
    };
    for gas in [21_000u64, 30_000] {
        let m = CallMsg {
            from,
            to: Some(Address::repeat_byte(0x77)),
            value: U256::from(1),
            gas,
            ..CallMsg::default()
        };
        let run = |e: Engine| {
            set_exec_backend(e).unwrap();
            call_traced(&spec, &w, &header, &w, &m, kind)
        };
        let on_revm = run(Engine::Revm);
        let before = evm2_counts().evm2;
        let on_evm2 = run(Engine::Evm2);
        let (_, t_revm) = on_revm.unwrap();
        let (_, t_evm2) = on_evm2.unwrap();
        assert_eq!(evm2_counts().evm2, before + 1, "{:?}", evm2_counts());
        // the result names the halt per engine; the trace is the same
        assert_eq!(format!("{t_evm2:?}"), format!("{t_revm:?}"));
        let TxTrace::Call(f) = t_revm else {
            panic!("{t_revm:?}")
        };
        assert_eq!(f.error.as_deref(), Some("out of gas"));
        assert_eq!(f.gas_used, gas);
    }
    set_exec_backend(Engine::Revm).unwrap();
}

/// consoleTracer on evm2: a `log()` call to the console address is recorded at its depth, as on
/// revm.
#[test]
fn a_console_trace_runs_on_evm2_with_the_messages_revm_gives() {
    let _one = SERIAL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let spec = xone_chainspec::apothem();
    let w = World::default();
    let header = Header {
        number: 901,
        gas_limit: 420_000_000,
        timestamp: 1,
        ..Header::default()
    };
    // MSTORE(0, log() selector); CALL(GAS, console, 0, 28, 4, 0, 0); POP; STOP
    let mut data = vec![0x63, 0x51, 0x97, 0x3e, 0xc9, 0x60, 0, 0x52];
    data.extend([0x60, 0, 0x60, 0, 0x60, 4, 0x60, 28, 0x60, 0, 0x73]);
    data.extend(xone_executor::console::CONSOLE.as_slice());
    data.extend([0x5a, 0xf1, 0x50, 0x00]);
    let m = CallMsg {
        gas: 10_000_000,
        data: Bytes::from(data),
        ..CallMsg::default()
    };
    let run = |e: Engine| {
        set_exec_backend(e).unwrap();
        call_traced(&spec, &w, &header, &w, &m, TraceKind::Console).unwrap()
    };
    let (_, t_revm) = run(Engine::Revm);
    let before = evm2_counts().evm2;
    let (_, t_evm2) = run(Engine::Evm2);
    set_exec_backend(Engine::Revm).unwrap();
    assert_eq!(evm2_counts().evm2, before + 1, "{:?}", evm2_counts());
    assert_eq!(format!("{t_evm2:?}"), format!("{t_revm:?}"));
    let TxTrace::Console(c) = t_revm else {
        panic!("{t_revm:?}")
    };
    assert_eq!(c.messages.len(), 1, "{c:?}");
    assert_eq!(c.messages[0].depth, 2);
}
