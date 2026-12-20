#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test
//! Scheduled fork upgrade for standalone `PQRegistry` (`0x009b`) on QNet (chain 5051):
//!
//! 1. Block 0 genesis hash stays compatible with live 5051 (`0xe643d6e6...`) with the original
//!    17,788-byte `0x009b` runtime code.
//! 2. Before `pq_registry_upgrade_block`, `0x009b` keeps its pre-fork bytecode and state.
//! 3. At the exact `pq_registry_upgrade_block`, `0x009b` is upgraded in place to the pinned
//!    18,938-byte `PQRegistry.bin-runtime` while preserving all storage slots and other contracts,
//!    and post-fork calls (including `ownerNonces(address)` added in the upgraded bytecode) succeed.

use std::sync::atomic::AtomicBool;

use alloy_primitives::{address, b256, keccak256, Address, Bytes, B256, U256};
use xone_chainspec::{
    ForkBlock, Network, QNET_PQ_REGISTRY_UPGRADE_BLOCK, QNET_PQ_REGISTRY_V2_UPGRADE_BLOCK,
};
use xone_consensus::{v2::pq_registry_a1::PQ_REGISTRY_A1_ADDRESS, verify::Body};
use xone_executor::{
    call::{call_cancellable, CallMsg, CallStatus},
    execute_unsealed, pq_registry_upgrade_code, pq_registry_v1_upgrade_code, BlockOutcome, Env,
};
use xone_primitives::{Header, WideBalance};
use xone_state::{Account, StateRead};

mod support;
use support::World;

const OTHER_CONTRACT: Address = address!("1111111111111111111111111111111111111111");

fn header_at(number: u64, parent_hash: B256, timestamp: u64) -> Header {
    Header {
        parent_hash,
        number,
        gas_limit: 30_000_000,
        timestamp,
        base_fee: Some(U256::from(625_000_000_000u64)),
        ..Header::default()
    }
}

fn apply_outcome(world: &mut World, out: &BlockOutcome) {
    for (addr, acc) in &out.diff.accounts {
        match acc {
            Some(a) => {
                world.accounts.insert(*addr, a.clone());
            }
            None => {
                world.accounts.remove(addr);
            }
        }
    }
    for ((addr, slot), val) in &out.diff.storage {
        world.slots.insert((*addr, *slot), *val);
    }
    for (hash, code) in &out.codes {
        world.codes.insert(*hash, code.clone());
    }
}

#[test]
fn qnet_5051_scheduled_fork_upgrades_pq_registry_in_place_and_preserves_state() {
    let genesis = Network::Qnet.genesis().unwrap();
    let mut spec = Network::Qnet.spec();
    assert_eq!(
        genesis.hash(&spec).unwrap(),
        b256!("e643d6e60b45c61f5ccfa496b0f42ecf4bafe5d3b3dec01dd3d684137e633580")
    );
    if cfg!(feature = "pq-devnet") {
        assert_eq!(
            spec.pq_registry_upgrade_block,
            ForkBlock::At(QNET_PQ_REGISTRY_UPGRADE_BLOCK)
        );
        assert_eq!(
            spec.pq_registry_v2_upgrade_block,
            ForkBlock::At(QNET_PQ_REGISTRY_V2_UPGRADE_BLOCK)
        );
    }

    // Use small fork blocks in-memory (without V2 QC headers) to exercise pre-fork, v1 fork
    // (18,938 bytes, matching live 5051 at 46,500), and v2 fork (19,102 bytes, voterNonces slot 13).
    let fork_block = 2000u64;
    let v2_fork_block = 2001u64;
    spec.pq_registry_upgrade_block = ForkBlock::At(fork_block);
    spec.pq_registry_v2_upgrade_block = ForkBlock::At(v2_fork_block);
    spec.xdpos.v2 = None;

    let old_code = genesis
        .alloc
        .get(&PQ_REGISTRY_A1_ADDRESS)
        .expect("0x009b in qnet genesis")
        .code
        .clone();
    assert_eq!(old_code.len(), 17_788);
    let old_hash = keccak256(&old_code);

    let v1_code = pq_registry_v1_upgrade_code().unwrap();
    assert_eq!(v1_code.len(), 18_938);
    let v1_hash = keccak256(&v1_code);
    assert_ne!(old_hash, v1_hash);

    let new_code = pq_registry_upgrade_code().unwrap();
    assert_eq!(new_code.len(), 19_102);
    let new_hash = keccak256(&new_code);
    assert_eq!(
        new_hash,
        b256!("eca256fd298e5f67bf718b914477cc3bb6e9a6acb440ed768e69a9bce928e263")
    );
    assert_ne!(v1_hash, new_hash);

    let mut world = World::default();
    let slot0_val: U256 = genesis
        .alloc
        .get(&PQ_REGISTRY_A1_ADDRESS)
        .unwrap()
        .storage
        .get(&B256::ZERO)
        .copied()
        .unwrap_or(B256::ZERO)
        .into();
    let sentinel_slot = B256::from(U256::from(77u64));
    let sentinel_val: U256 =
        b256!("abcdef0000000000000000000000000000000000000000000000000000001234").into();

    world.accounts.insert(
        PQ_REGISTRY_A1_ADDRESS,
        Account {
            nonce: 1,
            balance: WideBalance::from(U256::from(42u64)),
            storage_root: B256::ZERO,
            code_hash: old_hash,
        },
    );
    world.codes.insert(old_hash, old_code.clone());
    world
        .slots
        .insert((PQ_REGISTRY_A1_ADDRESS, B256::ZERO), slot0_val);
    world
        .slots
        .insert((PQ_REGISTRY_A1_ADDRESS, sentinel_slot), sentinel_val);

    // Seed an unrelated contract to prove existing contracts and storage are untouched.
    let other_code =
        Bytes::from_static(&[0x60, 0x2a, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    let other_hash = keccak256(&other_code);
    world.accounts.insert(
        OTHER_CONTRACT,
        Account {
            nonce: 5,
            balance: WideBalance::from(U256::from(999u64)),
            storage_root: B256::ZERO,
            code_hash: other_hash,
        },
    );
    world.codes.insert(other_hash, other_code.clone());
    world
        .slots
        .insert((OTHER_CONTRACT, B256::ZERO), sentinel_val);

    let parent = header_at(fork_block - 2, B256::ZERO, 1_797_700_000);
    let parent_hash = parent.hash();

    // 1. Pre-fork block (fork_block - 1): 0x009b keeps old bytecode and untouched storage.
    let pre_hdr = header_at(fork_block - 1, parent_hash, 1_797_700_002);
    let pre_out = execute_unsealed(
        &spec,
        &world,
        &pre_hdr,
        Address::ZERO,
        &Body::default(),
        &parent,
        &world,
    )
    .expect("pre-fork execute");
    apply_outcome(&mut world, &pre_out);

    assert_eq!(
        world.account(PQ_REGISTRY_A1_ADDRESS).unwrap().code_hash,
        old_hash
    );
    assert_eq!(
        world.storage(PQ_REGISTRY_A1_ADDRESS, sentinel_slot),
        sentinel_val
    );

    // 2. Fork block (fork_block): 0x009b is upgraded in place; storage, balance, nonce, and other contracts stay.
    let fork_hdr = header_at(fork_block, pre_hdr.hash(), 1_797_700_004);
    let fork_out = execute_unsealed(
        &spec,
        &world,
        &fork_hdr,
        Address::ZERO,
        &Body::default(),
        &pre_hdr,
        &world,
    )
    .expect("fork execute");
    apply_outcome(&mut world, &fork_out);

    let upgraded_v1 = world.account(PQ_REGISTRY_A1_ADDRESS).unwrap();
    assert_eq!(upgraded_v1.code_hash, v1_hash);
    assert_eq!(upgraded_v1.nonce, 1);
    assert_eq!(upgraded_v1.balance, WideBalance::from(U256::from(42u64)));
    assert_eq!(world.code(v1_hash).unwrap().len(), 18_938);
    assert_eq!(world.storage(PQ_REGISTRY_A1_ADDRESS, B256::ZERO), slot0_val);
    assert_eq!(
        world.storage(PQ_REGISTRY_A1_ADDRESS, sentinel_slot),
        sentinel_val
    );

    // 3. V2 fork block (v2_fork_block): 0x009b upgrades in place to 19,102-byte v2 runtime while
    //    preserving all storage slots, balance, nonce, and unrelated contracts.
    let v2_hdr = header_at(v2_fork_block, fork_hdr.hash(), 1_797_700_006);
    let v2_out = execute_unsealed(
        &spec,
        &world,
        &v2_hdr,
        Address::ZERO,
        &Body::default(),
        &fork_hdr,
        &world,
    )
    .expect("v2 fork execute");
    apply_outcome(&mut world, &v2_out);

    let upgraded = world.account(PQ_REGISTRY_A1_ADDRESS).unwrap();
    assert_eq!(upgraded.code_hash, new_hash);
    assert_eq!(upgraded.nonce, 1);
    assert_eq!(upgraded.balance, WideBalance::from(U256::from(42u64)));
    assert_eq!(world.code(new_hash).unwrap().len(), 19_102);
    assert_eq!(world.storage(PQ_REGISTRY_A1_ADDRESS, B256::ZERO), slot0_val);
    assert_eq!(
        world.storage(PQ_REGISTRY_A1_ADDRESS, sentinel_slot),
        sentinel_val
    );

    // Other contract untouched.
    let other_acc = world.account(OTHER_CONTRACT).unwrap();
    assert_eq!(other_acc.code_hash, other_hash);
    assert_eq!(other_acc.nonce, 5);
    assert_eq!(other_acc.balance, WideBalance::from(U256::from(999u64)));
    assert_eq!(world.storage(OTHER_CONTRACT, B256::ZERO), sentinel_val);

    // 4. Post-v2-fork calls to ownerNonces(address) and voterNonces(address) (slot 13) succeed.
    let cancel = AtomicBool::new(false);
    for sig in [
        b"ownerNonces(address)".as_slice(),
        b"voterNonces(address)".as_slice(),
    ] {
        let selector = &keccak256(sig)[..4];
        let mut calldata = Vec::with_capacity(36);
        calldata.extend_from_slice(selector);
        calldata.extend_from_slice(&[0u8; 32]);
        let msg = CallMsg {
            to: Some(PQ_REGISTRY_A1_ADDRESS),
            data: Bytes::from(calldata),
            gas: 500_000,
            ..CallMsg::default()
        };
        let res = call_cancellable(&spec, &world, &v2_hdr, &world, &msg, &cancel)
            .expect("post-v2-fork nonce call");
        assert_eq!(res.status, CallStatus::Success);
        assert_eq!(res.output.as_ref(), &[0u8; 32]);
    }
}
