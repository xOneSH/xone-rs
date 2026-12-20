#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! On an XDC Amsterdam chain a transaction whose
//! max(regular intrinsic, calldata floor) is above the EIP-7825 cap (2^24) must make the block
//! invalid, as canonical XDPoSChain and XDC geth refuse it.

use alloy_primitives::{keccak256, Address, Bytes, U256};
use k256::ecdsa::SigningKey;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_executor::{execute_unsealed, BlockOutcome, ExecError};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

const FEE: u128 = 1_000_000_000_000;
const CAP: u64 = 1 << 24;

fn xdc_amsterdam() -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.chain_id = 551;
    s.eip1559 = ForkBlock::At(0);
    s.prague = ForkBlock::At(0);
    s.amsterdam = ForkBlock::At(0);
    s
}

fn legacy_data(ec: &SigningKey, chain_id: u64, gas: u64, data: &[u8]) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct L {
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
    let mut l = L {
        nonce: 0,
        gas_price: FEE,
        gas,
        to: Address::with_last_byte(0x77),
        value: U256::ZERO,
        data: Bytes::copy_from_slice(data),
        v: U256::from(chain_id),
        r: U256::ZERO,
        s: U256::ZERO,
    };
    let (sig, rec) = ec
        .sign_prehash_recoverable(keccak256(alloy_rlp::encode(&l)).as_slice())
        .unwrap();
    let b = sig.to_bytes();
    l.v = U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2);
    l.r = U256::from_be_slice(&b[..32]);
    l.s = U256::from_be_slice(&b[32..]);
    alloy_rlp::encode(&l).into()
}

fn run(spec: &ChainSpec, tx: Bytes) -> Result<BlockOutcome, ExecError> {
    let ec = SigningKey::from_slice(&[61; 32]).unwrap();
    let p = ec.verifying_key().to_encoded_point(false);
    let from = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
    let mut w = World::default();
    w.accounts.insert(
        from,
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(24))),
            ..Account::default()
        },
    );
    let number = 5;
    let base_fee = xone_evm::basefee::base_fee_for_block(spec, number).map(U256::from);
    let parent = Header {
        number: number - 1,
        gas_limit: 60_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number,
        gas_limit: 60_000_000,
        timestamp: number,
        base_fee,
        ..Header::default()
    };
    let body = Body {
        transactions: vec![tx],
        uncles: vec![],
        withdrawals: None,
    };
    execute_unsealed(spec, &w, &header, Address::ZERO, &body, &parent, &w)
}

fn signed(spec: &ChainSpec, gas: u64, data: &[u8]) -> Bytes {
    let ec = SigningKey::from_slice(&[61; 32]).unwrap();
    legacy_data(&ec, spec.chain_id, gas, data)
}

/// 420,000 non-zero calldata bytes: floor 21,000 + 420,000 * 64 = 26,901,000 > 2^24.
#[test]
fn xdc_amsterdam_refuses_a_calldata_floor_above_2_pow_24() {
    let spec = xdc_amsterdam();
    assert!(!spec.ethereum_rules);
    let data = vec![0xffu8; 420_000];
    let r = run(&spec, signed(&spec, 29_000_000, &data));
    assert!(
        r.is_err(),
        "xOneRS executed a tx with max(regular intrinsic, floor) > 2^24 under XDC Amsterdam: {:?}",
        r.as_ref().map(|o| (o.gas_used, o.receipts[0].success))
    );
}

/// Control: the same large calldata with a floor at or below 2^24 still executes.
#[test]
fn xdc_amsterdam_keeps_a_calldata_floor_at_or_below_2_pow_24() {
    let spec = xdc_amsterdam();
    // floor = 21,000 + n * 64 <= 2^24  =>  n <= 261,815
    let data = vec![0xffu8; 200_000];
    let out = run(&spec, signed(&spec, 29_000_000, &data)).unwrap();
    assert!(out.receipts[0].success);
    let _ = CAP;
}

/// Control: under Ethereum rules the same refusal already applies.
#[test]
fn ethereum_amsterdam_refuses_a_calldata_floor_above_2_pow_24() {
    let spec = xdc_amsterdam().with_ethereum_rules();
    let data = vec![0xffu8; 420_000];
    let r = run(&spec, signed(&spec, 29_000_000, &data));
    assert!(
        r.is_err(),
        "ethereum rules must refuse the floor above 2^24"
    );
}
