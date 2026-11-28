//! EIP-7610 (#2890): under Ethereum rules a create into an address that holds storage is a
//! collision, as in geth `evm.create` (`GetStorageRoot(address) != EmptyRootHash`). The create
//! fails, takes all its gas, and the sender's nonce stays bumped. XDC rules keep revm's check.
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report

use alloy_primitives::{Address, Bytes, B256, U256};
use revm::{
    context::TxEnv,
    context_interface::JournalTr,
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::TxKind,
    state::{AccountInfo, Bytecode},
    Database,
};
use std::{convert::Infallible, str::FromStr};
use xone_chainspec::Network;
use xone_evm::{
    handler::{build_evm, XdcHandler},
    journal::StorageProbe,
    spec::XdcBlock,
};

/// A test database where one address holds storage.
struct Probed {
    db: CacheDB<EmptyDB>,
    stored: Address,
}

impl StorageProbe for Probed {
    fn has_storage(&mut self, a: Address) -> bool {
        a == self.stored
    }
}

impl Database for Probed {
    type Error = Infallible;
    fn basic(&mut self, a: Address) -> Result<Option<AccountInfo>, Infallible> {
        self.db.basic(a)
    }
    fn code_by_hash(&mut self, h: B256) -> Result<Bytecode, Infallible> {
        self.db.code_by_hash(h)
    }
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
        self.db.storage(a, k)
    }
    fn block_hash(&mut self, n: u64) -> Result<B256, Infallible> {
        self.db.block_hash(n)
    }
}

/// Runs a create transaction from a fresh sender; returns (success, gas used, sender nonce after).
fn create(eth: bool, stored: bool) -> (bool, u64, u64) {
    let sender = Address::repeat_byte(0x5e);
    let target = sender.create(0);
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        sender,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(21)),
            ..Default::default()
        },
    );
    let probed = Probed {
        db,
        stored: if stored { target } else { Address::ZERO },
    };
    let spec = Network::from_str("mainnet").unwrap().spec();
    let spec = if eth {
        spec.with_ethereum_rules()
    } else {
        spec
    };
    let block = XdcBlock {
        number: 1,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        ..Default::default()
    };
    let mut evm = build_evm(probed, &spec, &block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: sender,
        kind: TxKind::Create,
        // init code: STOP
        data: Bytes::from_static(&[0x00]),
        gas_limit: 100_000,
        gas_price: 0,
        chain_id: None,
        ..Default::default()
    };
    let res = XdcHandler::default().run(&mut evm).unwrap();
    let state = evm.ctx.journaled_state.finalize();
    let nonce = state.get(&sender).map_or(0, |a| a.info.nonce);
    (res.is_success(), res.tx_gas_used(), nonce)
}

#[test]
fn a_create_into_an_address_with_storage_collides_under_ethereum_rules() {
    let (ok, gas, nonce) = create(true, true);
    assert!(!ok, "EIP-7610 collision");
    assert_eq!(gas, 100_000, "a collision takes all the gas");
    assert_eq!(nonce, 1, "the sender's nonce stays bumped");
    assert!(create(true, false).0, "no storage: the create succeeds");
    assert!(create(false, true).0, "XDC rules: no EIP-7610 check");
}
