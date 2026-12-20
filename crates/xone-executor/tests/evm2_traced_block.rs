#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test code
//! A traced block transaction runs on evm2 when its tracer is on the neutral hooks, and its trace
//! is the one revm gives: callTracer (with logs), the struct logger, the opcode counter and the
//! keccak preimages, the prestateTracer (normal and diff mode) and the ERC-7562 tracer (its slot
//! values and code sizes read without touching the state). The XDC struct logger stays on revm.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use k256::ecdsa::SigningKey;
use xone_consensus::verify::Body;
use xone_evm::api::Engine;
use xone_executor::{
    erc7562::Erc7562Config,
    evm2_counts, set_exec_backend,
    trace::{PrestateConfig, StructConfig, TraceKind},
    trace_unsealed,
};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

fn key() -> SigningKey {
    SigningKey::from_slice(&[1u8; 32]).unwrap()
}

fn sender() -> Address {
    let pk = key().verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
}

fn signed(to: Address, nonce: u64, chain_id: u64) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct Sign {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        chain_id: u64,
        r: u8,
        s: u8,
    }
    #[derive(alloy_rlp::RlpEncodable)]
    struct Sent {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let hash = keccak256(alloy_rlp::encode(&Sign {
        nonce,
        gas_price: 1,
        gas: 100_000,
        to,
        value: U256::ZERO,
        data: Bytes::new(),
        chain_id,
        r: 0,
        s: 0,
    }));
    let (sig, rec) = key().sign_prehash_recoverable(hash.as_slice()).unwrap();
    let b = sig.to_bytes();
    Bytes::from(alloy_rlp::encode(&Sent {
        nonce,
        gas_price: 1,
        gas: 100_000,
        to,
        value: U256::ZERO,
        data: Bytes::new(),
        v: U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2),
        r: U256::from_be_slice(&b[..32]),
        s: U256::from_be_slice(&b[32..]),
    }))
}

/// A contract that loads, stores, hashes, sizes and calls a logger and stops, traced on both engines.
#[test]
fn a_traced_block_transaction_runs_on_evm2_with_the_trace_revm_gives() {
    let spec = xone_chainspec::devnet();
    let logger = Address::repeat_byte(0x11);
    let contract = Address::repeat_byte(0x22);
    // PUSH1 0 PUSH1 0 LOG0 STOP
    let log_code = Bytes::from_static(&[0x60, 0, 0x60, 0, 0xa0, 0x00]);
    // POP(SLOAD(1)); SSTORE(0, 42); POP(KECCAK256(0, 32)); POP(EXTCODESIZE(logger));
    // POP(CALL(GAS, logger, 0, 0, 0, 0, 0)); STOP
    let mut code = vec![0x60, 1, 0x54, 0x50];
    code.extend([
        0x60, 0x2a, 0x60, 0, 0x55, 0x60, 0x20, 0x60, 0, 0x20, 0x50, 0x73,
    ]);
    code.extend(logger.as_slice());
    code.extend([0x3b, 0x50]);
    code.extend([0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73]);
    code.extend(logger.as_slice());
    code.extend([0x5a, 0xf1, 0x50, 0x00]);
    let code = Bytes::from(code);
    let mut w = World {
        slot_one: U256::from(7),
        ..World::default()
    };
    w.accounts.insert(
        sender(),
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(18))),
            ..Account::default()
        },
    );
    for (a, c) in [(logger, &log_code), (contract, &code)] {
        w.accounts.insert(
            a,
            Account {
                nonce: 1,
                code_hash: keccak256(c),
                ..Account::default()
            },
        );
        w.codes.insert(keccak256(c), c.clone());
    }
    let author = Address::repeat_byte(0x42);
    let parent = Header {
        number: 0,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        coinbase: author,
        number: 1,
        gas_limit: 30_000_000,
        timestamp: 1,
        ..Header::default()
    };
    let body = Body {
        transactions: vec![signed(contract, 0, spec.chain_id)],
        uncles: vec![],
        withdrawals: None,
    };
    let kinds = [
        TraceKind::Call {
            only_top_call: false,
            with_log: true,
        },
        TraceKind::Struct(StructConfig {
            enable_memory: true,
            enable_return_data: true,
            ..StructConfig::default()
        }),
        TraceKind::Opcodes,
        TraceKind::Keccak,
        TraceKind::Prestate(PrestateConfig::default()),
        TraceKind::Prestate(PrestateConfig {
            diff_mode: true,
            ..PrestateConfig::default()
        }),
        TraceKind::Erc7562(Erc7562Config::default()),
        TraceKind::Erc7562(Erc7562Config::with_ignored(true, Some(&[]))),
    ];
    let run = |e: Engine, kind: TraceKind| {
        set_exec_backend(e).unwrap();
        let out = trace_unsealed(&spec, &w, &header, author, &body, &parent, &w, kind).unwrap();
        format!("{out:?}")
    };
    for kind in kinds {
        let on_revm = run(Engine::Revm, kind);
        let before = evm2_counts().evm2;
        let on_evm2 = run(Engine::Evm2, kind);
        assert_eq!(
            evm2_counts().evm2,
            before + 1,
            "{kind:?} ran on revm: {:?}",
            evm2_counts()
        );
        assert_eq!(on_evm2, on_revm, "{kind:?}");
        if let TraceKind::Erc7562(_) = kind {
            // the SLOAD read 7, and the logger's 6 bytes of code were sized at EXTCODESIZE
            let seven = format!("{:?}", B256::from(U256::from(7)));
            assert!(on_revm.contains(&seven), "{on_revm}");
            assert!(on_revm.contains(&format!("{logger}: (6, 59)")), "{on_revm}");
        }
    }
    set_exec_backend(Engine::Revm).unwrap();
}
