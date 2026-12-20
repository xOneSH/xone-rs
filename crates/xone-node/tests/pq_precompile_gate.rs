#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // integration test: a panic is the failure report
//! The PQ verify precompiles (ML-DSA-65 at 0x0113, SLH-DSA-SHA2-128s at 0x0115) are gated on the block's own
//! number: below `pqBlock` an address 0x0113 / 0x0115 is an empty account, at and after it the call verifies.
//! The spec is the one `network init --upgrades private-latest --pq` writes (`pqBlock` = `dev::PQ_BLOCK`), read as a node
//! reads it. Two paths run on it:
//!
//! - block execution (`execute_unsealed`): a contract calls 0x0113 with a real Bor signature and stores the
//!   call's success flag, its return-data size and the first return word;
//! - `eth_call` (`xone_rpc::exec::call`): the call is made against the header of a block below `pqBlock` and of
//!   one at or after it. The node picks that header from the requested block (`with_block`), never from its head.
//!
//! Block execution also runs on the evm2 engine when the build has it.
//!
//! In a build without `pq-devnet` the row is never honoured, so every block runs without the precompile.

use alloy_primitives::{hex, keccak256, Address, Bytes, TxKind, B256, U256};
use k256::ecdsa::SigningKey;
use std::sync::atomic::AtomicBool;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::{Body, BodyError, BodyVerifier};
use xone_evm::api::Engine;
use xone_executor::{execute_unsealed, test_env::MemEnv, BlockOutcome};
use xone_node::{
    dev::{Upgrades, PQ_BLOCK},
    netgen::{init, Plan},
};
use xone_primitives::{BlockInfo, ExtraFieldsV2, Header, QuorumCert, WideBalance};
use xone_rpc::api::CallRequest;
use xone_state::Account;

const MLDSA: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x13,
]);
const SLH: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x15,
]);
const MLDSA_TSV: &str = include_str!("../../../labs/pq/testdata/bor-2516/mldsa65.tsv");
const SLH_TSV: &str = include_str!("../../../labs/pq/testdata/bor-2516/slhdsa-sha2-128s.tsv");

/// Blocks that are not an epoch switch (900 and 1800 are) and sit either side of `PQ_BLOCK`.
const BELOW: [u64; 2] = [1798, 1799];
const FROM: [u64; 3] = [1801, 1802, 2701];

fn bor(tsv: &str, name: &str) -> Vec<u8> {
    tsv.lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .find(|l| l.split('\t').next() == Some(name))
        .map(|l| hex::decode(l.split('\t').nth(2).unwrap()).unwrap())
        .unwrap_or_else(|| panic!("no row {name}"))
}

/// (address, valid input, the same with the last byte of the message changed)
fn vectors() -> [(Address, Vec<u8>, Vec<u8>); 2] {
    let case = |addr: Address, ok: Vec<u8>| {
        let mut bad = ok.clone();
        *bad.last_mut().unwrap() ^= 1;
        (addr, ok, bad)
    };
    [
        case(MLDSA, bor(MLDSA_TSV, "apple-se-hello_world")),
        case(SLH, bor(SLH_TSV, "selfgen-circl-00033_0")),
    ]
}

/// The private-latest `--pq` network's spec, as a node reads it. Without `pq-devnet` a genesis may not
/// schedule the rows, so the row is set on the private-latest spec by hand; the build then ignores it.
fn spec() -> ChainSpec {
    static SPEC: std::sync::OnceLock<ChainSpec> = std::sync::OnceLock::new();
    SPEC.get_or_init(build_spec).clone()
}

fn build_spec() -> ChainSpec {
    let out = std::env::temp_dir().join(format!("xone-pqgate-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&out);
    let plan = Plan {
        masternodes: 2,
        period: 2,
        chain_id: 5052,
        base_port: 31600,
        switch_block: None,
        upgrades: Upgrades::PrivateLatest,
        pq: cfg!(feature = "pq-devnet"),
        pq_mldsa87: false,
        pq_backup: None,
        pq_v05: false,
        keys: None,
        faucet: None,
        supply: xone_node::dev::Supply::treasury(alloy_primitives::Address::repeat_byte(0x7e)),
    };
    init(&out, &plan).unwrap();
    let json = std::fs::read_to_string(out.join("genesis.json")).unwrap();
    let table = std::fs::read_to_string(out.join("forks.json")).unwrap();
    let _ = std::fs::remove_dir_all(&out);
    let mut spec = xone_chainspec::load_custom(&table).unwrap();
    if cfg!(feature = "pq-devnet") {
        spec.read_pq_rows_from_genesis(&json, &xone_chainspec::Genesis::from_json(&json).unwrap())
            .unwrap();
    } else {
        spec.pq_block = ForkBlock::At(PQ_BLOCK);
    }
    assert_eq!(spec.pq_block, ForkBlock::At(PQ_BLOCK));
    assert_eq!(PQ_BLOCK, 1801);
    spec
}

fn key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}

fn address_of(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

/// A signed legacy EIP-155 transaction.
fn signed(nonce: u64, to: Address, data: &[u8], chain_id: u64) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct Sign {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: TxKind,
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
        to: TxKind,
        value: U256,
        data: Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let (gas_price, gas) = (1_000_000_000_000u128, 3_000_000u64);
    let to = TxKind::Call(to);
    let data = Bytes::copy_from_slice(data);
    let hash = keccak256(alloy_rlp::encode(&Sign {
        nonce,
        gas_price,
        gas,
        to,
        value: U256::ZERO,
        data: data.clone(),
        chain_id,
        r: 0,
        s: 0,
    }));
    let (sig, rec) = key().sign_prehash_recoverable(hash.as_slice()).unwrap();
    let b = sig.to_bytes();
    Bytes::from(alloy_rlp::encode(&Sent {
        nonce,
        gas_price,
        gas,
        to,
        value: U256::ZERO,
        data,
        v: U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2),
        r: U256::from_be_slice(&b[..32]),
        s: U256::from_be_slice(&b[32..]),
    }))
}

/// Copies its calldata to memory, STATICCALLs `precompile` with all of it and all gas (return buffer: 32 bytes at
/// 0x10000), stores the success flag in slot 0, RETURNDATASIZE in slot 1 and the buffer's word in slot 2.
fn prober(precompile: Address) -> Bytes {
    let mut c = vec![0x36, 0x5f, 0x5f, 0x37]; // CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY
    c.extend([0x60, 0x20, 0x62, 0x01, 0x00, 0x00]); // retSize 32, retOffset 0x10000
    c.extend([0x36, 0x5f]); // argsSize argsOffset
    c.push(0x73); // PUSH20 precompile
    c.extend(precompile.as_slice());
    c.extend([0x5a, 0xfa]); // GAS STATICCALL
    c.extend([0x5f, 0x55]); // slot 0 = success
    c.extend([0x3d, 0x60, 0x01, 0x55]); // slot 1 = returndatasize
    c.extend([0x62, 0x01, 0x00, 0x00, 0x51, 0x60, 0x02, 0x55, 0x00]); // slot 2 = mload(0x10000); STOP
    Bytes::from(c)
}

/// The floor of the private-latest base fee (`want` of the executor's base-fee check).
const BASE_FEE: u64 = 625_000_000_000;

const PROBE: Address = Address::new([0xc0; 20]);

/// What a block holding one transaction to the prober of `precompile` with `input` left in the prober's slots.
#[derive(Debug, PartialEq, Eq)]
struct Probe {
    success: bool,
    return_size: U256,
    word: U256,
}

fn exec(spec: &ChainSpec, number: u64, precompile: Address, input: &[u8]) -> Probe {
    let (_, out) = run(spec, number, precompile, input);
    let slot = |i: u8| {
        out.diff
            .storage
            .get(&(PROBE, B256::with_last_byte(i)))
            .copied()
            .unwrap_or(U256::ZERO)
    };
    Probe {
        success: slot(0) == U256::from(1),
        return_size: slot(1),
        word: slot(2),
    }
}

/// The unsealed header and the outcome of a block holding one transaction to the prober of
/// `precompile` with `input`.
fn run(spec: &ChainSpec, number: u64, precompile: Address, input: &[u8]) -> (Header, BlockOutcome) {
    let k = key();
    let code = prober(precompile);
    let mut env = MemEnv::default();
    env.accounts.insert(
        address_of(&k),
        Account {
            balance: WideBalance::from(U256::from(10u128).pow(U256::from(30))),
            ..Account::default()
        },
    );
    env.accounts.insert(
        PROBE,
        Account {
            code_hash: keccak256(&code),
            ..Account::default()
        },
    );
    env.codes.insert(keccak256(&code), code);
    // a V2 header: the extra field has the round and the QC of its parent (a block that is no epoch switch)
    let v2 = |n: u64| {
        let info = BlockInfo {
            hash: B256::ZERO,
            round: n - 1,
            number: n - 1,
        };
        let fields = ExtraFieldsV2 {
            round: n,
            quorum_cert: QuorumCert {
                proposed_block_info: info,
                signatures: vec![],
                gap_number: 450,
            },
        };
        let mut extra = vec![2u8];
        extra.extend(alloy_rlp::encode(&fields));
        Bytes::from(extra)
    };
    let parent = Header {
        extra_data: v2(number - 1),
        number: number - 1,
        gas_limit: 30_000_000,
        timestamp: number - 1,
        base_fee: Some(U256::from(BASE_FEE)),
        ..Header::default()
    };
    let header = Header {
        extra_data: v2(number),
        parent_hash: parent.hash(),
        number,
        gas_limit: 30_000_000,
        timestamp: number,
        base_fee: Some(U256::from(BASE_FEE)),
        ..Header::default()
    };
    let body = Body {
        transactions: vec![signed(0, PROBE, input, spec.chain_id)],
        uncles: vec![],
        withdrawals: None,
    };
    let out = execute_unsealed(
        spec,
        &env,
        &header,
        Address::repeat_byte(0x55),
        &body,
        &parent,
        &env,
    )
    .unwrap_or_else(|e| panic!("block {number}: {e}"));
    assert_eq!(out.receipts.len(), 1, "block {number}");
    (header, out)
}

/// A STATICCALL to an address with no code and no precompile: it succeeds and returns nothing.
fn empty_account() -> Probe {
    Probe {
        success: true,
        return_size: U256::ZERO,
        word: U256::ZERO,
    }
}

/// Below `pqBlock` the call has no precompile behind it; at and after it, a valid signature verifies to 1 and a
/// tampered one to 0, each with a 32-byte answer. (In a build without `pq-devnet` every block is "below".)
#[test]
fn block_execution_gates_the_pq_precompiles_on_the_block_number() {
    check_blocks(&spec());
}

/// The same blocks on the evm2 engine, in a build that has it (`--features xone-executor/evm2-backend`); the
/// engine choice is process-wide, so revm is put back before the asserts can fail the test.
#[test]
fn evm2_block_execution_gates_the_pq_precompiles_on_the_block_number() {
    use xone_executor::{evm2_counts, set_exec_backend};
    if set_exec_backend(Engine::Evm2).is_err() {
        eprintln!("skipped: this build has no evm2 backend");
        return;
    }
    let before = evm2_counts();
    let run = std::panic::catch_unwind(|| check_blocks(&spec()));
    set_exec_backend(Engine::Revm).unwrap();
    let after = evm2_counts();
    if let Err(e) = run {
        std::panic::resume_unwind(e);
    }
    assert!(after.evm2 > before.evm2, "the probes ran on evm2: {after}");
    assert_eq!(after.diverged.len(), before.diverged.len(), "{after}");
}

/// A node that does not honour `pqBlock` (a build without `pq-devnet`, or a spec whose genesis has no PQ row)
/// runs a block that calls 0x0113 or 0x0115 at or after the row as a call to an empty account. The header an
/// upgraded producer sealed then disagrees with that node's receipts, which block import checks first
/// (`xone-sync` `Chain::insert`, `check_receipts`, before gas used and the state root): the block is refused
/// with `ReceiptRootMismatch`: the transaction's gas in the receipt differs. In a build without `pq-devnet` the row is ignored, so the two runs are the
/// same block and nothing differs.
#[test]
fn a_node_without_the_pq_row_refuses_a_block_that_calls_a_pq_precompile() {
    let upgraded = spec();
    let mut without = upgraded.clone();
    without.pq_block = ForkBlock::Never;
    without.pq_consensus_block = ForkBlock::Never;
    for (addr, ok, _) in vectors() {
        let n = FROM[0];
        let (header, up) = run(&upgraded, n, addr, &ok);
        let (_, down) = run(&without, n, addr, &ok);
        let gas = |o: &BlockOutcome| o.receipts[0].cumulative_gas_used;
        let sealed = Header {
            receipt_root: up.receipt_root,
            bloom: up.bloom,
            gas_used: up.gas_used,
            ..header
        };
        assert_eq!(
            BodyVerifier::new(&upgraded).verify_receipts(&sealed, 1, &up.receipt_encodings),
            Ok(()),
            "{addr}: the producer's own import"
        );
        let verdict =
            BodyVerifier::new(&without).verify_receipts(&sealed, 1, &down.receipt_encodings);
        if xone_evm::PQ_DEVNET_BUILD {
            assert!(
                matches!(verdict, Err(BodyError::ReceiptRootMismatch { .. })),
                "{addr}: {verdict:?}"
            );
            assert_ne!(gas(&down), gas(&up), "{addr}");
        } else {
            assert_eq!(verdict, Ok(()), "{addr}, build without pq-devnet");
            assert_eq!(gas(&down), gas(&up), "{addr}, build without pq-devnet");
        }
    }
}

fn check_blocks(spec: &ChainSpec) {
    let spec = spec.clone();
    for (addr, ok, bad) in vectors() {
        for n in BELOW {
            assert_eq!(
                exec(&spec, n, addr, &ok),
                empty_account(),
                "{addr} at block {n}"
            );
        }
        for n in FROM {
            let (good, tampered) = (exec(&spec, n, addr, &ok), exec(&spec, n, addr, &bad));
            if xone_evm::PQ_DEVNET_BUILD {
                assert_eq!(
                    good,
                    Probe {
                        success: true,
                        return_size: U256::from(32),
                        word: U256::from(1)
                    },
                    "{addr} valid at block {n}"
                );
                assert_eq!(
                    tampered,
                    Probe {
                        success: true,
                        return_size: U256::from(32),
                        word: U256::ZERO
                    },
                    "{addr} tampered at block {n}"
                );
            } else {
                assert_eq!(
                    good,
                    empty_account(),
                    "{addr} at block {n}, build without pq-devnet"
                );
            }
        }
    }
}

/// `eth_call` runs on the header of the block it is asked about. The same call on a block below `pqBlock` has
/// no precompile (empty answer) while one at or after it verifies.
#[test]
fn eth_call_below_pq_block_sees_no_precompile() {
    let spec = spec();
    let env = MemEnv::default();
    let cancel = AtomicBool::new(false);
    let call = |number: u64, to: Address, input: &[u8]| {
        let header = Header {
            number,
            gas_limit: 30_000_000,
            timestamp: number,
            base_fee: Some(U256::from(BASE_FEE)),
            ..Header::default()
        };
        let req = CallRequest {
            from: Some(Address::repeat_byte(0xaa)),
            to: Some(to),
            gas: Some(5_000_000),
            data: Bytes::copy_from_slice(input),
            ..CallRequest::default()
        };
        xone_rpc::exec::call(&spec, &env, &header, &env, &req, &cancel).unwrap()
    };
    for (addr, ok, bad) in vectors() {
        for n in BELOW {
            let out = call(n, addr, &ok);
            assert!(
                out.output.is_empty() && out.error.is_none(),
                "{addr} at {n}: {out:?}"
            );
        }
        for n in FROM {
            let (good, tampered) = (call(n, addr, &ok), call(n, addr, &bad));
            if xone_evm::PQ_DEVNET_BUILD {
                assert_eq!(
                    good.output.as_ref(),
                    B256::with_last_byte(1).as_slice(),
                    "{addr} valid at {n}"
                );
                assert_eq!(
                    tampered.output.as_ref(),
                    B256::ZERO.as_slice(),
                    "{addr} tampered at {n}"
                );
            } else {
                assert!(
                    good.output.is_empty(),
                    "{addr} at {n}, build without pq-devnet"
                );
            }
        }
    }
}
