#![allow(clippy::unwrap_used, clippy::expect_used)]

//! import one locally sealed official-layout subnet block in-process.

mod common;

use std::time::{Duration, Instant};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_rlp::Decodable;
use common::{call, free_port, scratch};
use k256::ecdsa::SigningKey;
use serde_json::json;
use serde_json::Value;
use tokio::runtime::Runtime;
use xone_builder::producer::build::{assemble, Roots, EMPTY_UNCLE_HASH};
use xone_chainspec::{ChainSpec, Genesis, Network};
use xone_consensus::{
    v2::{cert::vote_digest, subnet_snapshot},
    verify::Body,
};
use xone_net::eth::{self, Framing, Message, NewBlock};
use xone_node::{
    datadir,
    services::{
        self,
        core::{now, Core},
    },
    Config,
};
use xone_primitives::{BlockInfo, ExtraFieldsV2, Header, QuorumCert};
use xone_sync::chain::Outcome;

struct Key(SigningKey);

impl Key {
    fn new(n: u8) -> Self {
        Self(SigningKey::from_slice(&keccak256([b's', n])[..]).unwrap())
    }
    fn address(&self) -> Address {
        let point = self.0.verifying_key().to_encoded_point(false);
        Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..])
    }
    fn sign(&self, digest: &B256) -> Bytes {
        let (sig, id) = self.0.sign_prehash_recoverable(digest.as_slice()).unwrap();
        let mut b = sig.to_bytes().to_vec();
        b.push(id.to_byte());
        b.into()
    }
}

fn extra(masters: &[Address]) -> String {
    let mut e = vec![0u8; 32];
    for a in masters {
        e.extend_from_slice(a.as_slice());
    }
    e.extend_from_slice(&[0u8; 65]);
    format!("0x{}", alloy_primitives::hex::encode(e))
}

fn subnet_genesis(keys: &[Key]) -> (ChainSpec, Genesis, Header, Vec<Address>, String) {
    subnet_genesis_at(keys, None)
}

/// `amsterdam`: the `amsterdamBlock` of the devnet, none when it is unscheduled.
fn subnet_genesis_at(
    keys: &[Key],
    amsterdam: Option<u64>,
) -> (ChainSpec, Genesis, Header, Vec<Address>, String) {
    let masters: Vec<Address> = keys.iter().map(Key::address).collect();
    let mut g: Value = serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
    g["config"]["chainId"] = 63473.into();
    g["config"]["XDPoS"]["networkName"] = "xdc-subnet".into();
    g["config"]["XDPoS"]["epoch"] = 10.into();
    g["config"]["XDPoS"]["gap"] = 5.into();
    g["config"]["XDPoS"]["period"] = 2.into();
    g["config"]["XDPoS"]["reward"] = 10.into();
    g["config"]["XDPoS"]["foudationWalletAddr"] =
        format!("{}", Address::with_last_byte(0x68)).into();
    g["config"]["XDPoS"]["v2"]["switchBlock"] = 0.into();
    g["config"]["XDPoS"]["v2"]["allConfigs"]["0"]["minePeriod"] = 2.into();
    let cfg = g["config"].as_object_mut().unwrap();
    for key in [
        "istanbulBlock",
        "berlinBlock",
        "londonBlock",
        "cancunBlock",
        "shanghaiBlock",
        "pragueBlock",
        "osakaBlock",
        "amsterdamBlock",
        "mergeBlock",
    ] {
        cfg.remove(key);
    }
    if let Some(n) = amsterdam {
        cfg.insert("amsterdamBlock".into(), n.into());
    }
    g["extraData"] = extra(&masters).into();
    let raw = g.to_string();
    let spec = ChainSpec::from_genesis_json(&raw).unwrap();
    let genesis = Genesis::from_json(&raw).unwrap();
    let header = genesis.to_header(&spec).unwrap();
    assert!(spec.xdpos.subnet);
    assert!(header.is_subnet_layout());
    assert_eq!(spec.chain_id, 63473);
    (spec, genesis, header, masters, raw)
}

fn genesis_qc(genesis: &Header, keys: &[Key]) -> QuorumCert {
    let info = BlockInfo {
        hash: genesis.hash(),
        round: 0,
        number: 0,
    };
    let digest = vote_digest(&info, 0);
    QuorumCert {
        proposed_block_info: info,
        signatures: keys.iter().map(|k| k.sign(&digest)).collect(),
        gap_number: 0,
    }
}

fn seal_block1(spec: &ChainSpec, genesis: &Header, keys: &[Key], masters: &[Address]) -> Header {
    let qc = genesis_qc(genesis, keys);
    let round = 1u64;
    let leader = xone_consensus::v2::masternodes::leader(round, spec.xdpos.epoch, masters).unwrap();
    let signer = keys.iter().find(|k| k.address() == leader).unwrap();
    let lists = subnet_snapshot::lists_for(
        1,
        spec.xdpos.epoch,
        spec.xdpos.gap,
        Some(&subnet_snapshot::SubnetSnapshot::new(
            0,
            genesis.hash(),
            masters.to_vec(),
            Vec::new(),
        )),
    );
    let mut h = Header {
        parent_hash: genesis.hash(),
        uncle_hash: EMPTY_UNCLE_HASH,
        coinbase: leader,
        state_root: genesis.state_root,
        tx_root: genesis.tx_root,
        receipt_root: genesis.receipt_root,
        number: 1,
        gas_limit: genesis.gas_limit,
        difficulty: U256::from(1),
        timestamp: genesis.timestamp.saturating_add(2),
        extra_data: ExtraFieldsV2 {
            round,
            quorum_cert: qc,
        }
        .encode_extra()
        .into(),
        layout: xone_primitives::HeaderLayout::XdcSubnet,
        next_validators: subnet_snapshot::pack(&lists.next_validators),
        penalties: subnet_snapshot::pack(&lists.penalties),
        ..Header::default()
    };
    h.validator = signer.sign(&h.v2_sig_hash());
    assemble(
        h,
        &Roots {
            state_root: genesis.state_root,
            tx_root: genesis.tx_root,
            receipt_root: genesis.receipt_root,
            bloom: Default::default(),
            gas_used: 0,
        },
    )
}

#[test]
fn a_sealed_subnet_header_round_trips_and_mainnet_decode_refuses_it() {
    let keys: Vec<Key> = (1..=3).map(Key::new).collect();
    let (spec, _, genesis, masters, _) = subnet_genesis(&keys);
    let h = seal_block1(&spec, &genesis, &keys, &masters);
    assert!(h.is_subnet_layout());
    let raw = alloy_rlp::encode(&h);
    assert!(Header::decode(&mut raw.as_slice()).is_err());
    let back = Header::decode_spec(&mut raw.as_slice(), true).unwrap();
    assert_eq!(back.hash(), h.hash());
    assert_eq!(spec.v2_signer(&h).unwrap(), h.coinbase);
}

#[test]
fn built_in_mainnet_and_apothem_hashes_are_unchanged() {
    for net in [Network::Mainnet, Network::Apothem] {
        let spec = net.spec();
        let g = net.genesis().unwrap();
        let h = g.to_header(&spec).unwrap();
        assert!(!h.is_subnet_layout(), "{}", net.name());
        assert_eq!(h.hash(), spec.genesis_hash, "{}", net.name());
        let raw = alloy_rlp::encode(&h);
        let back = Header::decode(&mut raw.as_slice()).unwrap();
        assert_eq!(back.hash(), spec.genesis_hash, "{}", net.name());
    }
}

#[test]
fn p2p_decode_uses_the_subnet_layout_only_when_asked() {
    let keys: Vec<Key> = (1..=3).map(Key::new).collect();
    let (spec, _, genesis, masters, _) = subnet_genesis(&keys);
    let h = seal_block1(&spec, &genesis, &keys, &masters);
    let block = xone_net::eth::Block {
        header: h,
        transactions: vec![],
        uncles: vec![],
        withdrawals: None,
    };
    let pkt = NewBlock {
        block,
        td: U256::from(2),
    };
    let body = alloy_rlp::encode(&pkt);
    assert!(eth::decode_for(Framing::Bare, 100, eth::codes::NEW_BLOCK, &body).is_err());
    match eth::decode_for_layout(Framing::Bare, 100, eth::codes::NEW_BLOCK, &body, true).unwrap() {
        Message::NewBlock(got) => {
            assert_eq!(got.block.header.hash(), pkt.block.header.hash());
            assert_eq!(got.td, pkt.td);
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_locally_sealed_subnet_block_imports_on_a_single_node() {
    let keys: Vec<Key> = (1..=3).map(Key::new).collect();
    let (spec, genesis_file, genesis, masters, _) = subnet_genesis(&keys);
    let h = seal_block1(&spec, &genesis, &keys, &masters);
    let dir = scratch("subnet-import-2387");
    let core = Core::open(spec, &genesis_file, &dir.join("xone"), 0)
        .expect("Core::open for a subnet datadir");
    let body = Body::empty_for(&h);
    let out = core
        .import(h.clone(), body, now())
        .expect("import of a locally sealed subnet block");
    assert_eq!(out, Outcome::Extended);
    assert_eq!(core.head(), (1, h.hash()));
}

/// On XDC rules an Amsterdam block has geth-XDC's header field set (v3.0.0-testnet-2: only
/// `BaseFee` is optional). The producer's header for a block above a low `amsterdamBlock` carries
/// no BAL hash, withdrawals root, blob, beacon-root or requests field, and the node imports it.
#[test]
fn a_block_above_a_low_amsterdam_block_is_built_without_amsterdam_fields_and_imports() {
    let keys: Vec<Key> = (1..=3).map(Key::new).collect();
    let (spec, genesis_file, genesis, masters, _) = subnet_genesis_at(&keys, Some(1));
    assert!(spec.is_amsterdam_at(1, 0));
    let h = seal_block1(&spec, &genesis, &keys, &masters);
    assert!(h.block_access_list_hash.is_none() && h.withdrawals_hash.is_none());
    assert!(h.blob_gas_used.is_none() && h.excess_blob_gas.is_none());
    assert!(h.parent_beacon_root.is_none() && h.requests_hash.is_none() && h.slot_number.is_none());
    let dir = scratch("subnet-amsterdam-3907");
    let core = Core::open(spec, &genesis_file, &dir.join("xone"), 0).unwrap();
    let out = core.import(h.clone(), Body::empty_for(&h), now()).unwrap();
    assert_eq!(out, Outcome::Extended);
    assert_eq!(core.head(), (1, h.hash()));
    // the pending block above it follows the same rules: no withdrawals list (xone#3907)
    let core = std::sync::Arc::new(core);
    let pool = services::pool::PoolShared::new(core.clone()).unwrap();
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let (pending, _) = services::pending::snapshot(&core, &pool, &cancel).unwrap();
    assert_eq!(pending.header.number, 2);
    assert!(pending.withdrawals.is_none() && pending.header.withdrawals_hash.is_none());
}

const STAMP: &str = "xone/v0.0.0-test/linux-x86_64/rustc1";

fn start_subnet_node(
    tag: &str,
    genesis_path: &std::path::Path,
    http: u16,
) -> (services::Built, std::path::PathBuf) {
    let dir = scratch(tag);
    let mut cfg = Config {
        override_genesis: Some(genesis_path.to_path_buf()),
        datadir: dir.clone(),
        ..Config::default()
    };
    cfg.p2p.port = 0;
    cfg.p2p.no_discover = true;
    cfg.http.enabled = true;
    cfg.http.port = http;
    cfg.http.api = vec!["eth".into()];
    cfg.ipc.disabled = true;
    let (marker, spec, genesis) = datadir::prepare_chain(&cfg).unwrap();
    assert_ne!(spec.chain_id, 50);
    assert_ne!(spec.chain_id, 51);
    assert!(spec.xdpos.subnet, "{}", marker.genesis_hash);
    let built = services::build(&cfg, &marker, spec, &genesis, STAMP).unwrap();
    (built, dir)
}

fn wait_head(built: &services::Built, n: u64, within: Duration) {
    let t = Instant::now();
    while built.core.head().0 < n {
        assert!(
            t.elapsed() < within,
            "head {:?} after {:?}, want {n}",
            built.core.head(),
            t.elapsed()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn rpc_head(port: u16) -> (u64, B256) {
    let n = call(port, "eth_blockNumber", json!([]));
    let number = u64::from_str_radix(n.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let block = call(port, "eth_getBlockByNumber", json!([n, false]));
    let hash: B256 = block["hash"].as_str().unwrap().parse().unwrap();
    (number, hash)
}

#[test]
fn two_local_nodes_follow_a_produced_subnet_block() {
    let keys: Vec<Key> = (1..=3).map(Key::new).collect();
    let (spec, _genesis_file, genesis, masters, raw) = subnet_genesis(&keys);
    let h = seal_block1(&spec, &genesis, &keys, &masters);
    assert!(h.is_subnet_layout());
    assert_eq!(spec.chain_id, 63473);

    let root = scratch("subnet-two-node-2388");
    std::fs::create_dir_all(&root).unwrap();
    let genesis_path = root.join("genesis.json");
    std::fs::write(&genesis_path, &raw).unwrap();

    let port_a = free_port();
    let port_b = free_port();
    let (built_a, dir_a) = start_subnet_node("subnet-a", &genesis_path, port_a);
    let (built_b, dir_b) = start_subnet_node("subnet-b", &genesis_path, port_b);

    let body = Body::empty_for(&h);
    let out = built_a
        .core
        .import(h.clone(), body, now())
        .expect("producer node imports its sealed subnet block");
    assert_eq!(out, Outcome::Extended);
    assert_eq!(built_a.core.head(), (1, h.hash()));

    let mut built_a = built_a;
    let mut built_b = built_b;
    built_a.node.start().unwrap();
    built_b.node.start().unwrap();

    let rt = Runtime::new().unwrap();
    let (pipe_a, pipe_b) = tokio::io::duplex(1 << 20);
    let (id_a, _id_b) = (built_a.net.id, built_b.net.id);
    let (r1, r2) = rt.block_on(async {
        tokio::join!(
            built_a.net.peers.attach(pipe_a, None),
            built_b.net.peers.attach(pipe_b, Some(id_a)),
        )
    });
    r1.unwrap();
    r2.unwrap();

    wait_head(&built_b, 1, Duration::from_secs(20));
    assert_eq!(built_b.core.head(), (1, h.hash()));
    // core.head() moves before the history window is pushed, so wait for the window.
    let t = Instant::now();
    while built_b.core.hist.read().header_at(1).is_none() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "history window never reached block 1"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(built_b
        .core
        .hist
        .read()
        .header_at(1)
        .unwrap()
        .is_subnet_layout());
    assert_eq!(rpc_head(port_a), (1, h.hash()));
    assert_eq!(rpc_head(port_b), (1, h.hash()));

    built_a.node.stop().unwrap();
    built_b.node.stop().unwrap();
    drop(rt);
    let _ = std::fs::remove_dir_all(&dir_a);
    let _ = std::fs::remove_dir_all(&dir_b);
    let _ = std::fs::remove_dir_all(&root);
}
