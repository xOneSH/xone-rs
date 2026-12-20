#![cfg(feature = "evm2-backend")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)] // integration test: a panic is the failure report; PROPTEST_CASES sets the depth
//! Differential property: evm2 and revm agree on generated transactions (the `--exec.diff` rule).
//!
//! The generator builds two contracts from opcode snippets (arithmetic with edge operands, memory,
//! storage, transient storage, environment reads, logs, calls of every kind to the other contract,
//! to precompiles and to empty accounts, creates, SELFDESTRUCT, an EIP-7702 delegation) on a random
//! prestate, at a random height of the Apothem or mainnet history. Through `api::run_tx_routed`,
//! evm2 must either return exactly revm's result and state diff or refuse with an `Unsupported`
//! that names its issue; a second evm2 run on the same prestate (warm code and precompile caches)
//! must give the same answer again. With every balance far below 2^256 the wide-balance guard must
//! keep evm2's result: a hand-over to revm there is a false trigger.
//!
//! The bug class: evm2 port gaps that change a result (code cache, SELFDESTRUCT
//! burn in the wide-balance guard, precompile cache, unrecovered 7702 authority), and
//! revm-side gaps it exposes: a SELFDESTRUCT in a writable STATICCALL that revm lost (its
//! saved case is in `prop_revm_evm2.proptest-regressions`).
//! Cases: 64 by default; `PROPTEST_CASES` raises it (nightly profile: 5000).

#[path = "support/gen.rs"]
mod gen;
use gen::{case, key, prestate, run, run_routed};
use proptest::prelude::*;
use xone_evm::api::Engine;

fn cases() -> u32 {
    std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(64)
}

proptest! {
    #![proptest_config(ProptestConfig { cases: cases(), max_shrink_iters: 2_000, ..ProptestConfig::default() })]

    #[test]
    fn evm2_gives_revm_s_result_on_generated_transactions(c in case()) {
        prop_assume!(xone_evm::spec::rules(&c.network.spec(), c.n).is_ok());
        let revm = run(Engine::Revm, &c);
        let (evm2, fallback) = run_routed(Engine::Evm2, &c);
        // every balance here is far below 2^256, so no account can reach it: the guard must keep
        // evm2's result (a hand-over to revm here is a false trigger)
        prop_assert!(fallback.is_none(), "evm2 handed a narrow-balance transaction to revm: {:?}", fallback);
        let again = run(Engine::Evm2, &c);
        let pre = prestate(&c);
        prop_assert_eq!(key(&pre, &evm2), key(&pre, &again), "evm2 answered differently on a warm second run");
        match (&revm, &evm2) {
            (_, Err(m)) if m.starts_with("unsupported: ") => {
                prop_assert!(m.contains('#'), "an Unsupported names its issue: {}", m);
            }
            (Err(a), Err(b)) => {
                prop_assert!(a.starts_with("rejected") && b.starts_with("rejected"), "revm {} / evm2 {}", a, b);
            }
            _ => prop_assert_eq!(key(&pre, &revm), key(&pre, &evm2)),
        }
    }
}
