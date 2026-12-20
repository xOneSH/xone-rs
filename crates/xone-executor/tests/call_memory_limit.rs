#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! `--rpc.evm-memory-limit`: a call that needs more EVM memory than the cap halts while gas
//! remains, and the same call runs with no cap. One test, so the process-wide cap has one writer.

mod support;

use alloy_primitives::{Bytes, U256};
use support::World;
use xone_executor::call::{call, set_call_memory_limit, CallMsg, CallStatus};
use xone_primitives::Header;

#[test]
fn a_call_over_the_memory_cap_halts_and_with_no_cap_it_runs() {
    let spec = xone_chainspec::mainnet();
    let w = World::default();
    let header = Header {
        number: 120_000_000,
        gas_limit: 420_000_000,
        timestamp: 1,
        difficulty: U256::from(1),
        ..Header::default()
    };
    // MSTORE(1 MiB, 1); STOP: about 2.1 M gas of memory
    let m = CallMsg {
        gas: 10_000_000,
        data: Bytes::from_static(&[0x60, 0x01, 0x62, 0x10, 0x00, 0x00, 0x52, 0x00]),
        ..CallMsg::default()
    };
    let run = |cap| {
        set_call_memory_limit(cap);
        call(&spec, &w, &header, &w, &m).unwrap()
    };
    assert!(matches!(run(0).status, CallStatus::Success));
    // N+1 bytes of memory fail, N pass
    assert!(matches!(run(1 << 20).status, CallStatus::Halt(_)));
    assert!(matches!(run((1 << 20) + 32).status, CallStatus::Success));
    set_call_memory_limit(0);
}
