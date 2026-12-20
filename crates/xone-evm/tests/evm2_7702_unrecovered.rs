#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::disallowed_methods)] // integration test: a panic is the failure report
//! An EIP-7702 authorization whose signer does not recover: `api::Auth::authority` is
//! `None`, and both engines skip only that authorization, as the EIP says; the transaction and its
//! other authorizations still apply. Before, the case could not be expressed and went to revm.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use std::{collections::BTreeMap, convert::Infallible};
use xone_evm::{
    api::{run_tx_routed, AccountView, Auth, Engine, State, TxInput},
    spec::XdcBlock,
};

const SENDER: Address = Address::repeat_byte(0x51);
const SIGNER: Address = Address::repeat_byte(0x5a);
const TARGET: Address = Address::repeat_byte(0x7a);
const PRAGUE: u64 = 22_500_000;
const PRAGUE_TIME: u64 = 1_746_612_400;

#[derive(Default)]
struct World(BTreeMap<Address, (U256, u64, Bytes)>);

impl State for &World {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.0.get(&a).map(|(balance, nonce, code)| AccountView {
            balance: *balance,
            nonce: *nonce,
            code_hash: keccak256(code),
            code: Some(code.clone()),
        }))
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self
            .0
            .values()
            .find(|(_, _, c)| keccak256(c) == h)
            .map(|(_, _, c)| c.clone())
            .unwrap_or_default())
    }
    fn storage(&mut self, _: Address, _: U256) -> Result<U256, Infallible> {
        Ok(U256::ZERO)
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

#[test]
fn an_unrecovered_authorization_is_skipped_alone_on_both_engines() {
    let spec = xone_chainspec::EthereumNetwork::Mainnet
        .spec()
        .expect("mainnet spec");
    let mut w = World::default();
    w.0.insert(SENDER, (U256::from(10u128.pow(18)), 0, Bytes::new()));
    w.0.insert(SIGNER, (U256::ZERO, 0, Bytes::new()));
    w.0.insert(TARGET, (U256::ZERO, 1, Bytes::from_static(&[0x00])));
    let block = XdcBlock {
        number: PRAGUE,
        timestamp: PRAGUE_TIME,
        gas_limit: 30_000_000,
        difficulty: U256::ZERO,
        prevrandao: Some(B256::ZERO),
        excess_blob_gas: Some(0),
        base_fee: Some(7),
        beneficiary: Address::repeat_byte(0xfe),
        ..Default::default()
    };
    let auth = |authority| Auth {
        chain_id: U256::from(spec.chain_id),
        address: TARGET,
        nonce: 0,
        authority,
    };
    let tx = TxInput {
        ty: 4,
        caller: SENDER,
        to: Some(TARGET),
        gas_limit: 200_000,
        gas_price: 10,
        priority_fee: Some(1),
        chain_id: Some(spec.chain_id),
        authorizations: vec![auth(None), auth(Some(SIGNER))],
        ..Default::default()
    };
    let go = |e| {
        let rules = xone_evm::spec::rules_at(&spec, PRAGUE, PRAGUE_TIME, U256::ZERO).unwrap();
        run_tx_routed(e, &w, &spec, rules, &block, None, vec![], &tx)
    };
    let (on_revm, on_evm2) = (go(Engine::Revm), go(Engine::Evm2));
    assert_eq!(on_evm2.fallback, None);
    assert_eq!(
        format!("{:?}", on_revm.result),
        format!("{:?}", on_evm2.result)
    );
    let (r, diff) = on_evm2.result.expect("the transaction runs");
    assert!(r.success);
    // the recovered authorization applied: the signer delegates to TARGET and its nonce moved
    let signer = diff.get(&SIGNER).expect("the signer changed");
    assert_eq!(signer.nonce, 1);
    let mut designator = vec![0xef, 0x01, 0x00];
    designator.extend_from_slice(TARGET.as_slice());
    assert_eq!(signer.code_hash, keccak256(&designator));
}
