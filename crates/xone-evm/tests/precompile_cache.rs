#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! a pure precompile answered from the result cache charges the same gas and returns the
//! same output as a cold run, and a call whose gas does not fit still fails.

use alloy_primitives::{Address, Bytes, U256};
use revm::{
    context::TxEnv,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    precompile::u64_to_address,
    primitives::TxKind,
    state::AccountInfo,
};
use xone_chainspec::Network;
use xone_evm::{
    handler::{build_evm, XdcHandler},
    precompiles::result_cache,
    spec::{XdcBlock, BASEFEE_OPCODE_WITHOUT_HEADER_FEE},
};

fn call(to: Address, input: &[u8], gas: u64) -> (bool, u64, Bytes) {
    let sender = Address::repeat_byte(0x48);
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        sender,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(21)),
            ..Default::default()
        },
    );
    let spec = Network::Mainnet.spec();
    let block = XdcBlock {
        number: 80_000_000,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee: Some(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
        ..Default::default()
    };
    let mut evm = build_evm(db, &spec, &block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: sender,
        kind: TxKind::Call(to),
        data: Bytes::copy_from_slice(input),
        gas_limit: gas,
        gas_price: u128::from(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
        chain_id: None,
        ..Default::default()
    };
    let r = XdcHandler::default().run(&mut evm).unwrap();
    (
        r.is_success(),
        r.tx_gas_used(),
        r.output().cloned().unwrap_or_else(Bytes::new),
    )
}

#[test]
fn cached_precompile_results_match_the_cold_path() {
    let input = b"precompile cache sha256 input, unique to this test".repeat(3);
    let sha = u64_to_address(2);
    let (h0, _) = result_cache::stats();
    let cold = call(sha, &input, 100_000);
    assert!(cold.0);
    let warm = call(sha, &input, 100_000);
    assert_eq!(cold, warm);
    let (h1, _) = result_cache::stats();
    assert!(h1 > h0, "second run hit the cache");
    // just below what the cold run used: out of gas with and without the cached entry
    let tight = call(sha, &input, cold.1 - 1);
    assert!(!tight.0);
    assert_eq!(tight, call(sha, &input, cold.1 - 1));
    assert!(result_cache::is_pure(&sha));
    assert!(!result_cache::is_pure(&u64_to_address(4)));
    assert!(!result_cache::is_pure(&u64_to_address(0x29)));
}

/// The same check on the evm2 provider (`evm2-backend`), which shares the result cache under its
/// own engine key: a contract calls SHA256 with a fixed gas and stores the call's success and the
/// hash of its return data. The cold and the cached run end in the same result and state as revm's,
/// and one gas below SHA256's price fails the same way on both engines, cached or not.
#[cfg(feature = "evm2-backend")]
#[test]
fn cached_precompile_results_match_the_cold_path_on_evm2() {
    use alloy_primitives::{keccak256, B256, KECCAK256_EMPTY};
    use std::{collections::HashMap, convert::Infallible};
    use xone_evm::api::{run_tx_on, AccountView, Engine, ExecResult, State, StateDiff, TxInput};

    #[derive(Default, Clone)]
    struct Mem {
        accounts: HashMap<Address, AccountView>,
        code: HashMap<B256, Bytes>,
    }
    impl State for &mut Mem {
        type Error = Infallible;
        fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
            Ok(self.accounts.get(&a).cloned())
        }
        fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
            Ok(self.code.get(&h).cloned().unwrap_or_else(Bytes::new))
        }
        fn storage(&mut self, _: Address, _: U256) -> Result<U256, Infallible> {
            Ok(U256::ZERO)
        }
        fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
            Ok(B256::ZERO)
        }
    }

    const SENDER: Address = Address::with_last_byte(0xa1);
    const CONTRACT: Address = Address::with_last_byte(0xc1);
    let sha = u64_to_address(2);
    // CALLDATACOPY(0, 0, CALLDATASIZE); CALL(gas, sha, 0, 0, CALLDATASIZE, 0, 0);
    // SSTORE(0, success); RETURNDATACOPY(0, 0, RETURNDATASIZE);
    // SSTORE(1, KECCAK256(0, RETURNDATASIZE)); STOP
    let caller = |gas: u8| -> Bytes {
        let mut c = vec![0x36, 0x60, 0, 0x60, 0, 0x37];
        c.extend([0x60, 0, 0x60, 0, 0x36, 0x60, 0, 0x60, 0, 0x73]);
        c.extend(sha.0);
        c.extend([0x60, gas, 0xf1, 0x60, 0, 0x55]);
        c.extend([0x3d, 0x60, 0, 0x60, 0, 0x3e]);
        c.extend([0x3d, 0x60, 0, 0x20, 0x60, 1, 0x55, 0x00]);
        Bytes::from(c)
    };
    let pre = |code: Bytes| {
        let mut m = Mem::default();
        m.accounts.insert(
            SENDER,
            AccountView {
                balance: U256::from(10u64).pow(U256::from(21)),
                code_hash: KECCAK256_EMPTY,
                ..Default::default()
            },
        );
        m.accounts.insert(
            CONTRACT,
            AccountView {
                code_hash: keccak256(&code),
                ..Default::default()
            },
        );
        m.code.insert(keccak256(&code), code);
        m
    };
    let spec = Network::Mainnet.spec();
    let block = XdcBlock {
        number: 80_000_000,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee: Some(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
        ..Default::default()
    };
    let rules = xone_evm::spec::rules(&spec, block.number).unwrap();
    // 160 bytes, 5 words: SHA256 costs 60 + 5 x 12 = 120
    let input = b"evm2 precompile cache sha256 input, unique to this test.".repeat(3);
    let input = Bytes::copy_from_slice(&input[..160]);
    let tx = TxInput {
        caller: SENDER,
        to: Some(CONTRACT),
        data: input,
        gas_limit: 200_000,
        gas_price: u128::from(BASEFEE_OPCODE_WITHOUT_HEADER_FEE),
        ..Default::default()
    };
    let run = |e: Engine, gas: u8| -> (ExecResult, StateDiff) {
        run_tx_on(
            e,
            &mut pre(caller(gas)),
            &spec,
            rules.clone(),
            &block,
            None,
            [],
            &tx,
        )
        .unwrap()
    };
    let key = |r: &(ExecResult, StateDiff)| (r.0.gas_used, r.0.success, r.1.clone());
    let slot = |r: &(ExecResult, StateDiff), k: u64| {
        r.1.get(&CONTRACT)
            .and_then(|a| a.slots.get(&U256::from(k)).copied())
            .unwrap_or(U256::ZERO)
    };

    let revm = run(Engine::Revm, 120);
    let (h0, _) = result_cache::stats();
    let cold = run(Engine::Evm2, 120);
    let warm = run(Engine::Evm2, 120);
    let (h1, _) = result_cache::stats();
    assert!(h1 > h0, "the second evm2 run hit the cache");
    assert_eq!(key(&cold), key(&revm), "evm2 cold equals revm");
    assert_eq!(key(&warm), key(&cold), "evm2 cached equals cold");
    assert_eq!(slot(&cold, 0), U256::from(1), "the SHA256 call succeeded");
    assert_ne!(slot(&cold, 1), U256::ZERO, "its output hash is stored");

    // one gas below the price: the inner call fails on both engines, cached entry or not
    let tight_revm = run(Engine::Revm, 119);
    let tight = run(Engine::Evm2, 119);
    assert_eq!(
        slot(&tight, 0),
        U256::ZERO,
        "the SHA256 call ran out of gas"
    );
    assert_eq!(key(&tight), key(&tight_revm));
    assert_eq!(key(&tight), key(&run(Engine::Evm2, 119)));
}
