//! the Engine API payload builder on a Cancun devnet genesis.
#![allow(clippy::unwrap_used)]

use super::*;
use alloy_rlp::Encodable;
use secp256k1::{Message, SecretKey};
use xone_db::Segment;
use xone_rpc::api::PoolApi;

const CHAIN: u64 = 1337;
const GWEI: u64 = 1_000_000_000;
const FEE_TO: Address = Address::repeat_byte(0xfe);

fn key(i: u8) -> (SecretKey, Address) {
    let k = SecretKey::from_secret_bytes([i; 32]).unwrap();
    let pk = k.public_key().serialize_uncompressed();
    (k, Address::from_slice(&keccak256(&pk[1..])[12..]))
}

fn list(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![];
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(&mut out);
    out.extend_from_slice(payload);
    out
}

fn sign(k: &SecretKey, digest: B256) -> (u8, U256, U256) {
    let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
        Message::from_digest(digest.0),
        k,
    );
    let (id, rs) = sig.serialize_compact();
    let id = u8::from(id);
    (
        id,
        U256::from_be_slice(&rs[..32]),
        U256::from_be_slice(&rs[32..]),
    )
}

/// An EIP-155 transfer at 2 gwei; `signed: false` carries a signature that recovers no funded sender.
fn legacy(k: &SecretKey, nonce: u64, signed: bool) -> Vec<u8> {
    legacy_gas(k, nonce, signed, 21_000)
}

fn legacy_gas(k: &SecretKey, nonce: u64, signed: bool, gas: u64) -> Vec<u8> {
    legacy_priced(k, nonce, signed, gas, 2 * GWEI)
}

fn legacy_priced(k: &SecretKey, nonce: u64, signed: bool, gas: u64, price: u64) -> Vec<u8> {
    legacy_tx(
        k,
        nonce,
        signed,
        gas,
        price,
        Some(Address::repeat_byte(1)),
        U256::from(1),
        &[],
    )
}

/// A signed EIP-155 transaction at 2 gwei with no value: `to: None` creates a contract from `data`.
fn legacy_call(k: &SecretKey, nonce: u64, gas: u64, to: Option<Address>, data: &[u8]) -> Vec<u8> {
    legacy_tx(k, nonce, true, gas, 2 * GWEI, to, U256::ZERO, data)
}

#[allow(clippy::too_many_arguments, reason = "every field of the transaction")]
fn legacy_tx(
    k: &SecretKey,
    nonce: u64,
    signed: bool,
    gas: u64,
    price: u64,
    to: Option<Address>,
    value: U256,
    data: &[u8],
) -> Vec<u8> {
    let fields = |v: u64, r: U256, s: U256| {
        let mut p = vec![];
        nonce.encode(&mut p);
        price.encode(&mut p);
        gas.encode(&mut p);
        match to {
            Some(a) => a.encode(&mut p),
            None => p.push(0x80),
        }
        value.encode(&mut p);
        Bytes::copy_from_slice(data).encode(&mut p);
        v.encode(&mut p);
        r.encode(&mut p);
        s.encode(&mut p);
        list(&p)
    };
    if !signed {
        return fields(35 + 2 * CHAIN, U256::from(1), U256::from(1));
    }
    let (id, r, s) = sign(k, keccak256(fields(CHAIN, U256::ZERO, U256::ZERO)));
    fields(35 + 2 * CHAIN + u64::from(id), r, s)
}

/// A type-3 transaction with one zero blob in the v0 network wrapper (its commitment and proof
/// are the point at infinity).
fn blob_tx(k: &SecretKey) -> Vec<u8> {
    let mut inf = vec![0u8; 48];
    inf[0] = 0xc0;
    let vh = xone_evm::kzg::versioned_hash(&inf);
    let body = |sig: Option<(u8, U256, U256)>| {
        let mut p = vec![];
        CHAIN.encode(&mut p);
        0u64.encode(&mut p);
        (2 * GWEI).encode(&mut p);
        (3 * GWEI).encode(&mut p);
        21_000u64.encode(&mut p);
        Address::repeat_byte(1).encode(&mut p);
        U256::ZERO.encode(&mut p);
        Bytes::new().encode(&mut p);
        p.push(0xc0); // empty access list
        10u64.encode(&mut p);
        vec![vh].encode(&mut p);
        if let Some((y, r, s)) = sig {
            y.encode(&mut p);
            r.encode(&mut p);
            s.encode(&mut p);
        }
        list(&p)
    };
    let mut pre = vec![3u8];
    pre.extend(body(None));
    let payload = body(Some(sign(k, keccak256(&pre))));
    let mut w = payload;
    vec![Bytes::from(vec![0u8; 131_072])].encode(&mut w);
    vec![Bytes::from(inf.clone())].encode(&mut w);
    vec![Bytes::from(inf)].encode(&mut w);
    let mut out = vec![3u8];
    out.extend(list(&w));
    out
}

fn genesis(funded: &[Address], max_blobs: u64) -> String {
    let alloc: Vec<String> = funded
        .iter()
        .map(|a| format!("\"{a:?}\": {{\"balance\": \"0x3635c9adc5dea00000\"}}"))
        .collect();
    format!(
        r#"{{"config": {{"chainId": {CHAIN}, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
        "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
        "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0, "mergeNetsplitBlock": 0,
        "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": true, "shanghaiTime": 0,
        "cancunTime": 0, "blobSchedule": {{"cancun": {{"target": 1, "max": {max_blobs},
        "baseFeeUpdateFraction": 3338477}}}}}},
        "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0", "nonce": "0x0",
        "baseFeePerGas": "0x3b9aca00",
        "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "coinbase": "0x0000000000000000000000000000000000000000",
        "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "extraData": "0x", "alloc": {{{}}}}}"#,
        alloc.join(",")
    )
}

fn rpc_chain(
    tag: &str,
    spec: xone_chainspec::ChainSpec,
    g: &xone_chainspec::Genesis,
) -> EngineBuilder {
    let dir = std::env::temp_dir().join(format!("xone-builder-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let core = Arc::new(Core::open(spec, g, &dir.join("xone"), 0).unwrap());
    EngineBuilder::new(
        core.clone(),
        Arc::new(PoolShared::new(core).unwrap()),
        super::super::producer::GasTargets::new(60_000_000, None),
        Bytes::from_static(b"xone-test"),
    )
}

fn eth_chain(tag: &str, funded: &[Address], max_blobs: u64) -> EngineBuilder {
    let json = genesis(funded, max_blobs);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    assert!(spec.ethereum_rules);
    rpc_chain(
        tag,
        spec,
        &xone_chainspec::Genesis::from_json(&json).unwrap(),
    )
}

fn attrs() -> EngineAttrs {
    attrs_at(12)
}

/// A chain whose store cuts a chunk at every block (`chunk_bytes` 1), so each block below the head is a
/// closed chunk of each segment, as on a long chain. The directory lives as long as the `TempDir`.
fn chunked_chain(tag: &str) -> (EngineBuilder, tempfile::TempDir) {
    let json = genesis(&[], 6);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let dir = tempfile::Builder::new().prefix(tag).tempdir().unwrap();
    let opts = super::super::core::Opts {
        chunk_bytes: 1,
        ..Default::default()
    };
    let core = Arc::new(Core::open_opts(spec, &g, &dir.path().join("xone"), 0, opts).unwrap());
    let st = EngineBuilder::new(
        core.clone(),
        Arc::new(PoolShared::new(core).unwrap()),
        super::super::producer::GasTargets::new(60_000_000, None),
        Bytes::from_static(b"xone-test"),
    );
    (st, dir)
}

/// The chunk files of a datadir: (v1 `.seg`, v2 `.seg.v2`, v2 tmp) over the three segments.
fn chunk_files(dir: &std::path::Path) -> (usize, usize, usize) {
    let mut n = (0, 0, 0);
    for seg in ["headers", "bodies", "receipts"] {
        let Ok(rd) = std::fs::read_dir(dir.join("xone/static").join(seg)) else {
            continue;
        };
        for name in rd.map(|e| e.unwrap().file_name().into_string().unwrap()) {
            match name {
                n_ if n_.ends_with(".seg") => n.0 += 1,
                n_ if n_.ends_with(".seg.v2") => n.1 += 1,
                n_ if n_.ends_with(".tmp") => n.2 += 1,
                _ => {}
            }
        }
    }
    n
}

/// Rounds of the freeze up to the head, each after the running build finished, until a round changes nothing.
fn settle_freeze(core: &Core, dir: &std::path::Path) {
    let floor = core.head().0;
    let mut last = (0, 0, 0);
    let mut calm = 0;
    for _ in 0..400 {
        core.finish_freeze_build();
        core.freeze_round(floor);
        let now = chunk_files(dir);
        calm = if now == last && core.freeze_state().built.is_none() {
            calm + 1
        } else {
            0
        };
        last = now;
        if calm == 3 {
            return;
        }
    }
    panic!("the freeze did not settle: {last:?}");
}

/// One more block on the head, later than the ones of `extend`.
fn import_later(st: &EngineBuilder) {
    let (_, b) = engine_build_payload(st, st.core.head().1, attrs_at(100)).unwrap();
    let h = store(st, &b);
    st.core
        .engine_set_canonical(h, super::super::core::now())
        .unwrap();
}

/// Rounds until a build has finished and waits for the store lock: its chunk.
fn finished_build(core: &Core, floor: u64) -> (Segment, u64) {
    for _ in 0..50 {
        core.finish_freeze_build();
        if let Some(chunk) = core.freeze_state().built {
            return chunk;
        }
        core.freeze_round(floor);
    }
    panic!("no build finished");
}

fn attrs_at(timestamp: u64) -> EngineAttrs {
    let mut p = vec![];
    7u64.encode(&mut p);
    9u64.encode(&mut p);
    Address::repeat_byte(0x77).encode(&mut p);
    5u64.encode(&mut p);
    let w = list(&p);
    EngineAttrs {
        timestamp,
        prev_randao: B256::repeat_byte(2),
        suggested_fee_recipient: FEE_TO,
        withdrawals: Some(vec![Bytes::from(w)]),
        parent_beacon_root: Some(B256::repeat_byte(3)),
        slot_number: None,
        target_gas_limit: None,
        inclusion_list: None,
    }
}

/// Fails on main: the unsigned transaction made `forkchoiceUpdated` return a server error.
/// The node side of builder block validation after the run: a payload built here validates on its
/// parent with the fee recipient's balances and statuses, and the same block with another state
/// root, or a block access list hash it does not have (before Amsterdam and from it), is refused.
#[test]
fn validate_block_checks_the_state_root_and_the_access_list_hash_after_the_run() {
    let (k, a) = key(1);
    let st = eth_chain("validate-block", &[a], 6);
    st.pool.add_raws(&[&legacy(&k, 0, true)])[0]
        .as_ref()
        .unwrap();
    let genesis = st.core.head().1;
    let (_, b) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(b.transactions.len(), 1);
    let rpc = RpcState::new(st.core.clone());
    let body = body_of(&b);
    let check = xone_rpc::api::BlockCheckArgs {
        registered_gas_limit: 60_000_000,
        window: 0,
        fee_recipient: FEE_TO,
    };
    let go = AtomicBool::new(false);
    let ok = rpc.validate_block(&b.header, &body, &check, &go).unwrap();
    assert_eq!(ok.statuses, vec![true]);
    assert!(ok.recipient_after > ok.recipient_before);
    assert_eq!(
        ok.recipient_after - ok.recipient_before,
        b.block_value,
        "the recipient gains the block value"
    );

    let mut root = b.header.clone();
    root.state_root = B256::repeat_byte(0x11);
    let e = format!(
        "{:?}",
        rpc.validate_block(&root, &body, &check, &go).unwrap_err()
    );
    assert!(e.contains("mismatched block state root"), "{e}");

    // before Amsterdam a block access list hash is refused outright
    let mut bal = b.header.clone();
    bal.block_access_list_hash = Some(B256::repeat_byte(0x22));
    let e = format!(
        "{:?}",
        rpc.validate_block(&bal, &body, &check, &go).unwrap_err()
    );
    assert!(
        e.contains("block access list hash set before Amsterdam"),
        "{e}"
    );

    // from Amsterdam the built block carries its hash, and another hash is refused after the run
    let gas_limit = 30_000_000;
    let json = bogota_genesis(&[a], gas_limit);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let st = rpc_chain(
        "validate-block-bal",
        spec,
        &xone_chainspec::Genesis::from_json(&json).unwrap(),
    );
    st.pool
        .add_raws(&[&legacy_call(&k, 0, 1_000_000, Some(READER_A), &[])])[0]
        .as_ref()
        .unwrap();
    let mut at = attrs();
    at.target_gas_limit = Some(gas_limit);
    at.slot_number = Some(1);
    let genesis = st.core.head().1;
    let (_, b) = engine_build_payload(&st, genesis, at).unwrap();
    assert!(b.header.block_access_list_hash.is_some());
    let rpc = RpcState::new(st.core.clone());
    let body = body_of(&b);
    let check = xone_rpc::api::BlockCheckArgs {
        registered_gas_limit: gas_limit,
        window: 0,
        fee_recipient: FEE_TO,
    };
    let ok = rpc.validate_block(&b.header, &body, &check, &go).unwrap();
    assert_eq!(ok.statuses, vec![true]);
    let mut bal = b.header.clone();
    bal.block_access_list_hash = Some(B256::repeat_byte(0x22));
    let e = format!(
        "{:?}",
        rpc.validate_block(&bal, &body, &check, &go).unwrap_err()
    );
    assert!(e.contains("mismatched block access list hash"), "{e}");
}

#[test]
fn one_bad_pool_tx_is_skipped_and_the_payload_is_valid() {
    let (good, a) = key(1);
    let (_, c) = key(3);
    let st = eth_chain("bad-tx", &[a, c], 6);
    let imp = Arc::new(crate::impersonate::Impersonation::new());
    imp.start(c).unwrap();
    st.pool.set_impersonation(imp);
    let ok = legacy(&good, 0, true);
    st.pool.add_raws(&[&ok])[0].as_ref().unwrap();
    let bad = legacy(&good, 0, false);
    st.pool.add_impersonated(c, &bad).unwrap();
    // an impersonated transaction executes as its sender; point this one at an
    // unfunded account, so the execution refuses it as a bad pool transaction
    xone_executor::dev_patch::impersonate(
        xone_executor::tx::legacy_sighash(&bad).unwrap(),
        Address::repeat_byte(0xee),
    );
    assert_eq!(st.pool.pending_count(), 2);

    let genesis = st.core.head().1;
    let (_, b) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(b.transactions, vec![Bytes::from(ok)]);
    let h = &b.header;
    assert_eq!(h.coinbase, FEE_TO);
    assert_eq!(h.extra_data, Bytes::from_static(b"xone-test"));
    assert_eq!(h.gas_used, 21_000);
    // one parent/1024 step toward --miner.gaslimit (60M) from 30M
    assert_eq!(h.gas_limit, 30_000_000 + 30_000_000 / 1024 - 1);
    assert_eq!(b.withdrawals, attrs().withdrawals);
    assert_eq!(
        h.withdrawals_hash,
        Some(alloy_trie::root::ordered_trie_root_encoded(
            &attrs().withdrawals.unwrap()
        ))
    );
    // blockValue: the tip over the base fee times the gas used
    let base = h.base_fee.unwrap();
    assert_eq!(
        b.block_value,
        (U256::from(2 * GWEI) - base) * U256::from(21_000)
    );
    assert!(b.blobs_bundle.blobs.is_empty());
}

/// Inclusion lists phase 2 (EIP-7805): a listed transaction that is valid after the body is in the payload;
/// one that is not (wrong nonce, unfunded sender, more gas than the block has, junk bytes, a
/// transaction the body has already) is not, and the payload stays valid.
#[test]
fn the_payload_includes_the_listed_transactions_that_are_valid_after_it() {
    let (ka, a) = key(1);
    let (kb, b) = key(2);
    let (kc, _unfunded) = key(3);
    let (kd, d) = key(4);
    let st = eth_chain("il", &[a, b, d], 6);
    let pooled = legacy(&ka, 0, true);
    st.pool.add_raws(&[&pooled])[0].as_ref().unwrap();
    let want = legacy(&kb, 0, true);
    let list = vec![
        Bytes::from(want.clone()),
        Bytes::from(pooled.clone()),
        Bytes::from(legacy(&kc, 0, true)),
        Bytes::from(legacy(&kd, 5, true)),
        Bytes::from(legacy_gas(&kd, 0, true, 40_000_000)),
        Bytes::from_static(&[0xde, 0xad]),
        Bytes::new(),
    ];
    let genesis = st.core.head().1;
    let mut at = attrs();
    at.inclusion_list = Some(list);
    let (_, built) = engine_build_payload(&st, genesis, at).unwrap();
    assert_eq!(
        built.transactions,
        vec![Bytes::from(pooled), Bytes::from(want)]
    );
    assert_eq!(built.header.gas_used, 42_000);
    // without a list the body is the pool's
    let (_, plain) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(plain.transactions.len(), 1);
}

/// A listed transaction of a sender whose earlier transaction the body holds is valid after it
/// when its nonce follows, and so is the next listed one once that is in, whatever the list order;
/// a gap in the nonces stops the chain.
#[test]
fn listed_transactions_of_one_sender_follow_the_nonce() {
    let (ka, a) = key(1);
    let st = eth_chain("il-nonce", &[a], 6);
    let pooled = legacy(&ka, 0, true);
    st.pool.add_raws(&[&pooled])[0].as_ref().unwrap();
    let tx = |n| Bytes::from(legacy(&ka, n, true));
    let mut at = attrs();
    at.inclusion_list = Some(vec![tx(4), tx(2), tx(1)]);
    let genesis = st.core.head().1;
    let (_, built) = engine_build_payload(&st, genesis, at).unwrap();
    assert_eq!(built.transactions, vec![Bytes::from(pooled), tx(1), tx(2)]);
}

/// Fails on main: the third blob went over the fork's max and the bundle was always empty.
#[test]
fn blob_txs_fill_the_bundle_up_to_the_fork_schedule_max() {
    let keys: Vec<(SecretKey, Address)> = (11..14).map(key).collect();
    let st = eth_chain("blobs", &keys.iter().map(|k| k.1).collect::<Vec<_>>(), 2);
    for (k, _) in &keys {
        st.pool.add_raws(&[&blob_tx(k)])[0].as_ref().unwrap();
    }
    let genesis = st.core.head().1;
    let (_, b) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(b.transactions.len(), 2);
    assert_eq!(b.header.blob_gas_used, Some(2 * 131_072));
    let bb = &b.blobs_bundle;
    assert_eq!(
        (bb.blobs.len(), bb.commitments.len(), bb.proofs.len()),
        (2, 2, 2)
    );
    assert_eq!(bb.blobs[0].len(), 131_072);
}

/// A pool of `blobs` one-blob transactions (one sender each) and one plain transfer, on a chain
/// whose fork allows `fork_max` blobs, with `--builder.max-blobs` set to `cap`.
fn capped_chain(tag: &str, blobs: u8, fork_max: u64, cap: Option<u64>) -> (EngineBuilder, Bytes) {
    let keys: Vec<(SecretKey, Address)> = (20..20 + blobs + 1).map(key).collect();
    let st =
        eth_chain(tag, &keys.iter().map(|k| k.1).collect::<Vec<_>>(), fork_max).with_max_blobs(cap);
    let (plain_key, blob_keys) = keys.split_first().unwrap();
    let plain = legacy(&plain_key.0, 0, true);
    st.pool.add_raws(&[&plain])[0].as_ref().unwrap();
    for (k, _) in blob_keys {
        st.pool.add_raws(&[&blob_tx(k)])[0].as_ref().unwrap();
    }
    assert_eq!(st.pool.pending_count(), usize::from(blobs) + 1);
    (st, Bytes::from(plain))
}

fn blob_count(b: &EngineBuilt) -> usize {
    assert_eq!(
        b.header.blob_gas_used,
        Some(b.blobs_bundle.blobs.len() as u64 * 131_072)
    );
    b.blobs_bundle.blobs.len()
}

/// Fails on main: `--builder.max-blobs` did not exist and the payload took the fork's 6 blobs.
#[test]
fn the_blob_cap_limits_the_payload_and_leaves_the_rest_in_the_pool() {
    let (st, plain) = capped_chain("blob-cap", 4, 6, Some(2));
    let genesis = st.core.head().1;
    let (_, b) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(blob_count(&b), 2);
    assert_eq!(b.transactions.len(), 3);
    assert!(
        b.transactions.contains(&plain),
        "the plain transfer still fills the block"
    );
    // the two left out stay in the pool: an uncapped build of the same pool takes all four
    assert_eq!(st.pool.pending_count(), 5);
    let uncapped = st.clone().with_max_blobs(None);
    let (_, all) = engine_build_payload(&uncapped, genesis, attrs_at(13)).unwrap();
    assert_eq!(blob_count(&all), 4);
    assert_eq!(all.transactions.len(), 5);
}

/// Fails on main: a cap of 0 was not read and the payload carried blobs.
#[test]
fn a_blob_cap_of_zero_builds_a_payload_without_blobs() {
    let (st, plain) = capped_chain("blob-cap-0", 3, 6, Some(0));
    let genesis = st.core.head().1;
    let (_, b) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(blob_count(&b), 0);
    assert_eq!(b.transactions, vec![plain]);
    assert_eq!(st.pool.pending_count(), 4);
}

/// Fails without the clamp: a cap above the fork's maximum built an invalid payload.
#[test]
fn a_blob_cap_above_the_fork_maximum_is_clamped_to_it() {
    let (st, _) = capped_chain("blob-cap-high", 4, 2, Some(9));
    let genesis = st.core.head().1;
    let (_, b) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(blob_count(&b), 2);
    assert_eq!(b.transactions.len(), 3);
    assert_eq!(
        st.clamped_to.load(std::sync::atomic::Ordering::Relaxed),
        2,
        "the clamp is logged for this maximum"
    );
    assert_eq!(st.blob_budget(2), 2);
    assert_eq!(st.blob_budget(9), 9);
    assert_eq!(st.blob_budget(12), 9);
}

/// Unset is today's rule: the fork's maximum, the same payload as a cap equal to it.
#[test]
fn an_unset_blob_cap_builds_up_to_the_fork_maximum() {
    let (st, _) = capped_chain("blob-cap-unset", 4, 3, None);
    let genesis = st.core.head().1;
    let (_, unset) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(blob_count(&unset), 3);
    assert_eq!(unset.transactions.len(), 4);
    let at_max = st.clone().with_max_blobs(Some(3));
    let (_, same) = engine_build_payload(&at_max, genesis, attrs()).unwrap();
    assert_eq!(same.transactions, unset.transactions);
    assert_eq!(st.blob_budget(5), 5);
    assert_eq!(
        st.clamped_to.load(std::sync::atomic::Ordering::Relaxed),
        u64::MAX,
        "nothing to clamp, nothing logged"
    );
}

/// on an Ethereum-rules chain (epoch 0) the XDPoS masternode list is an error.
#[test]
fn masternodes_on_an_ethereum_chain_is_an_error_not_a_panic() {
    let st = eth_chain("masternodes", &[], 1);
    let c = RpcConsensus {
        core: st.core.clone(),
        bft_pool: Default::default(),
    };
    let head = st.core.head().1;
    assert_eq!(
        c.masternodes(head).unwrap_err().message,
        "not an XDPoS chain"
    );
}

/// An XDC pending block has no withdrawals list; an Ethereum one has an empty list from Shanghai.
#[test]
fn pending_withdrawals_follow_the_rules() {
    use super::super::pending::pending_withdrawals;
    let xdc = xone_chainspec::Network::Apothem.spec();
    assert_eq!(pending_withdrawals(&xdc, 1_000_000_000, u64::MAX), None);
    let eth = eth_chain("pending-wd", &[], 6).core.spec.clone();
    assert!(eth.is_shanghai_at(1, 12));
    assert_eq!(pending_withdrawals(&eth, 1, 12), Some(vec![]));
}

/// XDC is unchanged: an XDC-rules chain builds no Engine API payload.
#[test]
fn xdc_rules_build_no_engine_payload() {
    let net = xone_chainspec::Network::Apothem;
    let st = rpc_chain("xdc", net.spec(), &net.genesis().unwrap());
    let genesis = st.core.head().1;
    let e = engine_build_payload(&st, genesis, attrs()).unwrap_err();
    assert_eq!(e.code, -32601);
}

/// Fails before the #485-style refill: three 14M-gas declarations fill a 30M block after two,
/// though each uses 21000.
#[test]
fn the_gas_the_txs_did_not_use_is_filled() {
    let keys: Vec<(SecretKey, Address)> = (21..24).map(key).collect();
    let st = eth_chain("refill", &keys.iter().map(|k| k.1).collect::<Vec<_>>(), 6);
    for (k, _) in &keys {
        st.pool.add_raws(&[&legacy_gas(k, 0, true, 14_000_000)])[0]
            .as_ref()
            .unwrap();
    }
    let genesis = st.core.head().1;
    let (_, b) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(b.transactions.len(), 3);
    assert_eq!(b.header.gas_used, 3 * 21_000);
}

/// A tx that arrives after `forkchoiceUpdated` is in the payload `getPayload` returns; the
/// delivered payload is not changed after; the same attributes give the same id.
#[test]
fn the_payload_is_rebuilt_until_get_payload() {
    let (k, a) = key(31);
    let st = eth_chain("rebuild", &[a], 6);
    let genesis = st.core.head().1;
    let id = st.start(genesis, attrs()).unwrap();
    assert!(st.jobs()[&id].built.transactions.is_empty());
    st.pool.add_raws(&[&legacy(&k, 0, true)])[0]
        .as_ref()
        .unwrap();
    std::thread::sleep(REBUILD_EVERY * 3);
    assert_eq!(st.start(genesis, attrs()).unwrap(), id);
    let got = st.get(id).unwrap();
    assert_eq!(got.transactions.len(), 1);
    assert!(got.block_value > U256::ZERO);
    st.pool.add_raws(&[&legacy(&k, 1, true)])[0]
        .as_ref()
        .unwrap();
    std::thread::sleep(REBUILD_EVERY * 2);
    assert_eq!(st.get(id).unwrap().transactions.len(), 1);
}

/// `targetGasLimit` of `PayloadAttributesV4` replaces the ceiling of the gas limit step.
#[test]
fn target_gas_limit_moves_the_built_gas_limit() {
    let st = eth_chain("target-gas", &[], 6);
    let genesis = st.core.head().1;
    let parent = st.core.engine_header(genesis).unwrap().gas_limit;
    let mut a = attrs();
    a.target_gas_limit = Some(parent.saturating_mul(4));
    let up = engine_build_payload(&st, genesis, a.clone()).unwrap().1;
    assert!(up.header.gas_limit > parent);
    a.target_gas_limit = Some(parent / 4);
    let down = engine_build_payload(&st, genesis, a).unwrap().1;
    assert!(down.header.gas_limit < parent);
    // before Amsterdam the build carries no access list
    assert!(up.block_access_list.is_none());
}

/// The payload map keeps at most PAYLOADS_KEPT payloads, the oldest out first.
#[test]
fn old_payloads_are_evicted() {
    let st = eth_chain("evict", &[], 6);
    let genesis = st.core.head().1;
    let ids: Vec<[u8; 8]> = (0..=PAYLOADS_KEPT as u64)
        .map(|i| st.start(genesis, attrs_at(12 + i)).unwrap())
        .collect();
    assert_eq!(st.jobs().len(), PAYLOADS_KEPT);
    assert_eq!(st.get(ids[0]).unwrap_err().code, -38001);
    assert!(st.get(ids[PAYLOADS_KEPT]).is_ok());
}

fn store(st: &EngineBuilder, b: &EngineBuilt) -> B256 {
    let body = xone_consensus::verify::Body {
        transactions: b.transactions.clone(),
        uncles: vec![],
        withdrawals: b.withdrawals.clone(),
    };
    st.core
        .engine_store_payload(b.header.clone(), body, super::super::core::now())
        .unwrap();
    b.header.hash()
}

/// a forkchoice switch away from a block gives its transactions back to the pool (the
/// same `BranchDelta` as `Core::adopt`); before, they were in neither the pool nor the chain.
#[test]
fn a_forkchoice_reorg_offers_the_dropped_transactions_again() {
    let (k, a) = key(41);
    let st = eth_chain("fcu-reorg", &[a], 6);
    let genesis = st.core.head().1;
    // the other branch first, while the pool is empty
    let (_, other) = engine_build_payload(&st, genesis, attrs_at(13)).unwrap();
    assert!(other.transactions.is_empty());
    let other = store(&st, &other);
    let tx = legacy(&k, 0, true);
    st.pool.add_raws(&[&tx])[0].as_ref().unwrap();
    let (_, ours) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(ours.transactions, vec![Bytes::from(tx.clone())]);
    let ours = store(&st, &ours);
    st.core
        .engine_set_canonical(ours, super::super::core::now())
        .unwrap();
    assert_eq!(st.core.head().1, ours);
    let _ = st.core.take_branch();

    st.core
        .engine_set_canonical(other, super::super::core::now())
        .unwrap();
    assert_eq!(st.core.head().1, other);
    let delta = st.core.take_branch().expect("a branch delta for the pool");
    assert_eq!(delta.discarded, vec![Bytes::from(tx)]);
    assert!(delta.included.is_empty());
    assert_eq!(delta.head, other);
    assert_eq!(delta.depth, 0);
}

/// Block 1 includes nonce 0 and is made canonical without a pool reset. Nonces 1 and 2 are
/// then admitted, so the pending list still starts at the included nonce. The payload on
/// block 1 must hold both later transactions. Before the included nonces are skipped, the
/// execution refuses the stale one and every later nonce of that sender is dropped with it,
/// so the payload is empty.
#[test]
fn a_payload_on_a_head_the_pool_has_not_reset_to_skips_the_included_nonces() {
    let (k, a) = key(51);
    let st = eth_chain("stale-nonce", &[a], 6);
    let genesis = st.core.head().1;
    let n0 = legacy(&k, 0, true);
    st.pool.add_raws(&[&n0])[0].as_ref().unwrap();
    let (_, block1) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(block1.transactions, vec![Bytes::from(n0.clone())]);
    let head = store(&st, &block1);
    st.core
        .engine_set_canonical(head, super::super::core::now())
        .unwrap();
    assert_eq!(st.core.head().1, head);
    // the pool follows a new head on its own task; this build does not reset it
    assert_eq!(st.pool.pending_count(), 1);

    let n1 = legacy(&k, 1, true);
    let n2 = legacy(&k, 2, true);
    st.pool.add_raws(&[&n1])[0].as_ref().unwrap();
    st.pool.add_raws(&[&n2])[0].as_ref().unwrap();
    assert_eq!(
        st.pool.pending_count(),
        3,
        "nonce 0 is still pending: the pool has not reset to the new head"
    );

    let (_, next) = engine_build_payload(&st, head, attrs_at(13)).unwrap();
    assert_eq!(next.transactions, vec![Bytes::from(n1), Bytes::from(n2)]);
    assert_eq!(next.header.gas_used, 42_000);
}

/// the pool at a clean stop and the pool of the node started again on the same datadir.
fn restart(tag: &str, funded: &[Address]) -> impl Fn() -> (Arc<Core>, PoolShared) {
    let dir = std::env::temp_dir().join(format!("xone-restart-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let json = genesis(funded, 6);
    move || {
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
        let g = xone_chainspec::Genesis::from_json(&json).unwrap();
        let core = Arc::new(Core::open(spec, &g, &dir.join("xone"), 0).unwrap());
        let pool = PoolShared::new(core.clone()).unwrap();
        (core, pool)
    }
}

/// Fails on main: the pool starts empty after a stop (RPC-submitted funded tx is lost).
#[test]
fn an_rpc_submitted_tx_is_pending_again_after_a_restart() {
    let (k, a) = key(1);
    let open = restart("rpc", &[a]);
    let raw = legacy(&k, 0, true);
    let hash = {
        let (_c, pool) = open();
        let h = pool.add_raw(&raw).unwrap(); // the eth_sendRawTransaction path
        assert_eq!(pool.pending_count(), 1);
        assert_eq!(pool.backup().unwrap().unwrap(), 1);
        h
    }; // stop: the node and its store are dropped
    let (_c, pool) = open();
    assert_eq!(pool.pending_count(), 0, "a fresh pool is empty");
    assert_eq!(pool.restore().unwrap().unwrap(), (1, 1));
    assert_eq!(pool.pending_count(), 1);
    assert_eq!(
        pool.pending_raws(0, false).1.get(&hash),
        Some(&Bytes::from(raw))
    );
}

fn locals_cfg(dir: &std::path::Path) -> crate::services::pool::LocalCfg {
    crate::services::pool::LocalCfg {
        senders: vec![],
        journal: Some(dir.join("txpool-locals.bin")),
        rejournal_secs: 3600,
    }
}

/// a local RPC submission is offered again when the pool loses it, and comes back from the
/// journal after a restart.
#[test]
fn a_local_submission_comes_back_after_a_drop_and_from_the_journal() {
    let (k, a) = key(1);
    let open = restart("locals", &[a]);
    let raw = legacy(&k, 0, true);
    let hash = {
        let (c, pool) = open();
        pool.set_locals(locals_cfg(&c.dir));
        let h = pool.add_raw(&raw).unwrap();
        assert_eq!(pool.locals_tracked(), 1);
        // the pool loses it (a reorg or an eviction): the next head adds it back
        assert!(pool.remove_pending(h).unwrap());
        assert_eq!(pool.pending_count(), 0);
        assert_eq!(pool.resubmit_locals(), 1);
        assert_eq!(pool.pending_count(), 1);
        assert_eq!(pool.resubmit_locals(), 0, "held: nothing to do");
        h
    };
    let (c, pool) = open();
    pool.set_locals(locals_cfg(&c.dir));
    assert_eq!(pool.load_journal().unwrap().unwrap(), (1, 1));
    assert_eq!(pool.pending_count(), 1);
    assert!(pool.pending_raws(0, false).1.contains_key(&hash));
    assert_eq!(pool.locals_tracked(), 1);
}

/// A local submission appends to the journal without a device sync on the RPC path; the
/// appends of a block are synced once, on the next head. The records read back before any sync.
#[test]
fn local_submissions_sync_the_journal_once_per_head_not_per_transaction() {
    use super::super::pool_backup::SYNCS;
    let (k, a) = key(1);
    let open = restart("locals-sync", &[a]);
    let (c, pool) = open();
    pool.set_locals(locals_cfg(&c.dir));
    let before = SYNCS.with(|s| s.get());
    for n in 0..16 {
        pool.add_raw(&legacy(&k, n, true)).unwrap();
    }
    assert_eq!(pool.locals_tracked(), 16);
    assert_eq!(
        SYNCS.with(|s| s.get()),
        before,
        "no sync on the submission path"
    );
    let (_, raws) = super::super::pool_backup::load(&c.dir.join("txpool-locals.bin")).unwrap();
    assert_eq!(raws.len(), 16, "every record is in the journal");
    assert!(matches!(pool.sync_journal(), Some(Ok(()))));
    assert_eq!(
        SYNCS.with(|s| s.get()),
        before + 1,
        "one sync for the 16 appends"
    );
    assert!(pool.sync_journal().is_none(), "nothing new: no sync");
    assert_eq!(SYNCS.with(|s| s.get()), before + 1);
}

/// `--txpool.nolocals` (no `set_locals`) keeps the behaviour before it.
#[test]
fn without_locals_nothing_is_tracked_or_journaled() {
    let (k, a) = key(1);
    let open = restart("nolocals", &[a]);
    let (c, pool) = open();
    pool.add_raw(&legacy(&k, 0, true)).unwrap();
    assert_eq!(pool.locals_tracked(), 0);
    assert_eq!(pool.resubmit_locals(), 0);
    assert!(pool.load_journal().is_none() && pool.rejournal().is_none());
    assert!(!c.dir.join("txpool-locals.bin").exists());
}

#[test]
fn a_backup_older_than_the_pool_lifetime_is_not_restored() {
    let (k, a) = key(1);
    let open = restart("expired", &[a]);
    {
        let (_c, pool) = open();
        pool.add_raw(&legacy(&k, 0, true)).unwrap();
        pool.backup().unwrap().unwrap();
    }
    // age the file: the write time is bytes 4..12
    let f = open().0.dir.join(super::super::pool_backup::FILE);
    let mut b = std::fs::read(&f).unwrap();
    b[4..12].copy_from_slice(&(crate::services::core::now() - 3 * 60 * 60 - 1).to_be_bytes());
    std::fs::write(&f, b).unwrap();
    let (_c, pool) = open();
    assert_eq!(pool.restore().unwrap().unwrap(), (1, 0));
    assert_eq!(pool.pending_count(), 0);
}

#[test]
fn a_size_capped_backup_keeps_the_highest_tip() {
    let ((k1, a), (k2, b)) = (key(1), key(2));
    let open = restart("cap", &[a, b]);
    let (core, pool) = open();
    let (lo, hi) = (
        legacy_priced(&k1, 0, true, 21_000, 2 * GWEI),
        legacy_priced(&k2, 0, true, 21_000, 9 * GWEI),
    );
    pool.add_raws(&[&lo, &hi]);
    assert_eq!(pool.pending_count(), 2);
    let one = 12 + 4 + hi.len();
    assert_eq!(pool.backup_capped(one).unwrap().unwrap(), 1);
    let (_, raws) =
        super::super::pool_backup::load(&core.dir.join(super::super::pool_backup::FILE)).unwrap();
    assert_eq!(raws, vec![Bytes::from(hi)]);
}

/// `xone_txpool_dropped_total`: an admission refusal counts as `rejected` ("already known"
/// does not), and a replacement by a higher price counts as `replaced`.
#[test]
fn pool_drops_are_counted_per_reason() {
    let (k, a) = key(43);
    let st = eth_chain("pool-drops", &[a], 6);
    let first = legacy_priced(&k, 0, true, 21_000, 2 * GWEI);
    st.pool.add_raws(&[&first])[0].as_ref().unwrap();
    assert_eq!(st.pool.drops.get(), [0, 0, 0, 0]);
    assert!(st.pool.add_raws(&[&first])[0].is_err(), "already known");
    assert_eq!(
        st.pool.drops.get(),
        [0, 0, 0, 0],
        "already known is not a drop"
    );
    assert!(st.pool.add_raws(&[&[0x01u8, 0x02][..]])[0].is_err());
    assert_eq!(st.pool.drops.get()[0], 1, "rejected");
    let bump = legacy_priced(&k, 0, true, 21_000, 4 * GWEI);
    st.pool.add_raws(&[&bump])[0].as_ref().unwrap();
    assert_eq!(st.pool.drops.get()[1], 1, "replaced");
}

/// an extension attached to the node gets the import of a block as a range, and a
/// forkchoice switch as the undo and redo of that height; its finished height persists.
#[test]
fn an_extension_follows_imports_and_forkchoice_switches() {
    use crate::exex::Notification;
    let st = eth_chain("exex", &[], 6);
    let genesis = st.core.head().1;
    let x = st.core.exex_register("idx").unwrap();
    let (_, a) = engine_build_payload(&st, genesis, attrs_at(13)).unwrap();
    let (_, b) = engine_build_payload(&st, genesis, attrs()).unwrap();
    let (a, b) = (store(&st, &a), store(&st, &b));
    st.core
        .engine_set_canonical(a, super::super::core::now())
        .unwrap();
    assert_eq!(
        x.rx.try_recv().unwrap(),
        Notification::Committed {
            from: 1,
            to: 1,
            tip: a
        }
    );
    x.finish(1, a).unwrap();
    st.core
        .engine_set_canonical(b, super::super::core::now())
        .unwrap();
    let got: Vec<Notification> = x.rx.try_iter().collect();
    assert_eq!(
        got,
        vec![
            Notification::Reverted { from: 1, to: 1 },
            Notification::Committed {
                from: 1,
                to: 1,
                tip: b
            },
        ]
    );
    // the switch pulled the finished height back below block 1
    assert_eq!(st.core.exex.prune_limit(), Some(0));
    let ledger = std::fs::read_to_string(st.core.dir.join("exex-finished")).unwrap();
    assert!(ledger.starts_with("idx 0 "), "{ledger}");
}

/// (Hive "Inconsistent Head/Safe/Finalized in ForkchoiceState"): a payload on a side parent
/// is kept (VALID or ACCEPTED), so its own child finds it and is not answered SYNCING.
#[test]
fn a_payload_on_a_side_parent_is_kept_for_its_child() {
    let st = eth_chain("side-child", &[], 6);
    let genesis = st.core.head().1;
    let (_, ours) = engine_build_payload(&st, genesis, attrs()).unwrap();
    let ours = store(&st, &ours);
    st.core
        .engine_set_canonical(ours, super::super::core::now())
        .unwrap();
    let (_, side1) = engine_build_payload(&st, genesis, attrs_at(13)).unwrap();
    let side1 = store(&st, &side1);
    assert_eq!(st.core.head().1, ours);
    // the builder runs on the head's branch only: build block 2 on `ours` and re-parent it on
    // `side1` (both parents are empty block 1s with the same gas limit, so the same base fee)
    let (_, mut side2) = engine_build_payload(&st, ours, attrs_at(14)).unwrap();
    side2.header.parent_hash = side1;
    let side2_hash = side2.header.hash();
    let body = xone_consensus::verify::Body {
        transactions: side2.transactions.clone(),
        uncles: vec![],
        withdrawals: side2.withdrawals.clone(),
    };
    let out = st
        .core
        .engine_store_payload(side2.header.clone(), body, super::super::core::now());
    assert!(out.is_ok(), "{out:?}");
    assert!(st.core.engine_has_block(side2_hash));
    assert_eq!(st.core.head().1, ours);
}

/// (Hive `Fork ID ... BlocksBeforePeering=1`): after `forkchoiceUpdated` moves the head,
/// the Status a new peer receives names that head, not genesis.
#[test]
fn forkchoice_moves_the_head_the_status_names() {
    let st = eth_chain("fcu-status", &[], 6);
    let core = st.core.clone();
    let genesis = core.head().1;
    let (_, built) = engine_build_payload(&st, genesis, attrs()).unwrap();
    let block1 = store(&st, &built);
    let rpc = RpcChain {
        core: core.clone(),
        progress: Arc::new(Progress::default()),
        peers: xone_net::peers::Peers::new(
            xone_net::peers::Config::new("fcu-status", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0,
        pool: Arc::new(PoolShared::new(core.clone()).unwrap()),
        mining: super::super::producer::MiningCtl::new(None, Default::default()),
        engine_choice: Mutex::new((None, None)),
        engine_invalid: Mutex::new(InvalidTips::default()),
        last_state_size: Mutex::new(None),
        builder: st,
    };
    assert_ne!(rpc.peers.local_head().0, block1);
    let (status, _) = rpc
        .forkchoice_status(block1, B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert!(matches!(status, EngineStatus::Valid { .. }), "{status:?}");
    assert_eq!(rpc.peers.local_head().0, block1);
}

/// (Hive `In-Order Consecutive Payload Execution`, `NewPayload with Missing
/// ForkchoiceUpdated`): payloads 1 and 2 sent with no `forkchoiceUpdated` between them are both
/// executed; 2's parent is the side block 1, and its root comes through 1's diff, not ACCEPTED.
#[test]
fn consecutive_payloads_without_forkchoice_are_all_executed() {
    let producer = eth_chain("in-order-a", &[], 6);
    let genesis = producer.core.head().1;
    let (_, b1) = engine_build_payload(&producer, genesis, attrs()).unwrap();
    let h1 = store(&producer, &b1);
    producer
        .core
        .engine_set_canonical(h1, super::super::core::now())
        .unwrap();
    let (_, b2) = engine_build_payload(&producer, h1, attrs_at(13)).unwrap();
    let h2 = store(&producer, &b2);
    producer
        .core
        .engine_set_canonical(h2, super::super::core::now())
        .unwrap();
    let (_, b3) = engine_build_payload(&producer, h2, attrs_at(14)).unwrap();

    let follower = eth_chain("in-order-b", &[], 6);
    assert_eq!(follower.core.head().1, genesis);
    let body = |b: &EngineBuilt| xone_consensus::verify::Body {
        transactions: b.transactions.clone(),
        uncles: vec![],
        withdrawals: b.withdrawals.clone(),
    };
    for b in [&b1, &b2, &b3] {
        let out = follower
            .core
            .engine_store_payload(b.header.clone(), body(b), super::super::core::now())
            .unwrap();
        assert!(
            !matches!(out, xone_sync::chain::insert::Outcome::Stateless),
            "block {} kept without execution",
            b.header.number
        );
    }
    assert_eq!(
        follower.core.head().1,
        genesis,
        "newPayload does not move the head"
    );
    // Hive `In-Order`: forkchoice to 2, then to its child 3 (one step at a time, as the
    // CL does); the second step was refused with "no V1 snapshot of block 2 in memory"
    follower
        .core
        .engine_set_canonical(h2, super::super::core::now())
        .unwrap();
    assert_eq!(follower.core.head().1, h2);
    follower
        .core
        .engine_set_canonical(b3.header.hash(), super::super::core::now())
        .unwrap();
    assert_eq!(follower.core.head().1, b3.header.hash());
    // and back to 1 (a re-org under Ethereum rules needs no XDPoS V1 snapshot)
    follower
        .core
        .engine_set_canonical(h1, super::super::core::now())
        .unwrap();
    assert_eq!(follower.core.head().1, h1);
    // and forward again to the blocks that re-org took off: they are still stored
    follower
        .core
        .engine_set_canonical(b3.header.hash(), super::super::core::now())
        .unwrap();
    assert_eq!(follower.core.head().1, b3.header.hash());
}

/// pq-devnet-2 blocks 265-267: a payload that deploys a contract, then its child that calls it,
/// with no `forkchoiceUpdated` between them. The child runs on the held side parent, whose code
/// was only in the parent's execution record: it failed with "the code .. is not in the code
/// store" (evm2 and revm alike).
#[test]
fn a_child_payload_runs_code_its_side_parent_deployed() {
    let (k, a) = key(1);
    let (kb, b) = key(2);
    let producer = eth_chain("code-side-a", &[a, b], 6);
    let genesis = producer.core.head().1;
    // initcode: store 0x00 (STOP) at memory 0 and return that one byte as the runtime code
    let init = [0x60, 0x00, 0x60, 0x00, 0x53, 0x60, 0x01, 0x60, 0x00, 0xf3];
    producer
        .pool
        .add_raws(&[&legacy_call(&k, 0, 100_000, None, &init)])[0]
        .as_ref()
        .unwrap();
    let (_, b1) = engine_build_payload(&producer, genesis, attrs()).unwrap();
    assert_eq!(b1.transactions.len(), 1);
    let h1 = store(&producer, &b1);
    producer
        .core
        .engine_set_canonical(h1, super::super::core::now())
        .unwrap();
    // another sender: the producer's pool still lists the creation after the forkchoice
    let call = legacy_call(&kb, 0, 50_000, Some(a.create(0)), &[]);
    producer.pool.add_raws(&[&call])[0].as_ref().unwrap();
    let (_, b2) = engine_build_payload(&producer, h1, attrs_at(13)).unwrap();
    assert_eq!(b2.transactions.len(), 1);

    let follower = eth_chain("code-side-b", &[a, b], 6);
    for b in [&b1, &b2] {
        follower
            .core
            .engine_store_new_payload(b.header.clone(), body_of(b), super::super::core::now())
            .unwrap();
    }
    follower
        .core
        .engine_set_canonical(b2.header.hash(), super::super::core::now())
        .unwrap();
    assert_eq!(follower.core.head(), (2, b2.header.hash()));
}

#[test]
fn engine_payload_bytecode_survives_eviction_and_restart() {
    let (key, sender) = key(1);
    let json = genesis(&[sender], 6);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let genesis = xone_chainspec::Genesis::from_json(&json).unwrap();
    let dir = std::env::temp_dir().join(format!("xone-evicted-code-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open = || Core::open_full(spec.clone(), &genesis, &dir, 2, false, false, true).unwrap();

    let producer = eth_chain("evicted-code-producer", &[sender], 6);
    let follower = open();
    let genesis_hash = follower.head().1;
    let init = [0x60, 0x00, 0x60, 0x00, 0x53, 0x60, 0x01, 0x60, 0x00, 0xf3];
    producer
        .pool
        .add_raws(&[&legacy_call(&key, 0, 100_000, None, &init)])[0]
        .as_ref()
        .unwrap();
    let mut parent = genesis_hash;
    for offset in 0..17 {
        let (_, payload) = engine_build_payload(&producer, parent, attrs_at(12 + offset)).unwrap();
        if offset == 0 {
            assert_eq!(payload.transactions.len(), 1);
        }
        parent = store(&producer, &payload);
        producer
            .core
            .engine_set_canonical(parent, super::super::core::now())
            .unwrap();
        follower
            .engine_store_new_payload(
                payload.header.clone(),
                body_of(&payload),
                super::super::core::now(),
            )
            .unwrap();
    }
    assert_eq!(follower.head(), (0, genesis_hash));
    follower
        .engine_set_canonical(parent, super::super::core::now())
        .unwrap();
    drop(follower);

    let reopened = open();
    assert_eq!(reopened.head(), (17, parent));
    let code = Bytes::from_static(&[0x00]);
    assert_eq!(
        reopened.code(alloy_primitives::keccak256(&code)),
        Some(code)
    );
    drop(reopened);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// (Hive `Invalid NewPayload, Number, Syncing=False`): a payload whose parent is known but
/// whose number does not follow it is INVALID with the parent as latest valid, not SYNCING.
#[test]
fn a_wrong_number_on_a_known_parent_is_invalid() {
    let st = eth_chain("bad-number", &[], 6);
    let genesis = st.core.head().1;
    let (_, mut b1) = engine_build_payload(&st, genesis, attrs()).unwrap();
    b1.header.number = 2;
    let body = xone_consensus::verify::Body {
        transactions: b1.transactions.clone(),
        uncles: vec![],
        withdrawals: b1.withdrawals.clone(),
    };
    let err = st
        .core
        .engine_store_payload(b1.header.clone(), body, super::super::core::now())
        .unwrap_err();
    match engine_insert_status(&st.core, genesis, &err).unwrap() {
        EngineStatus::Invalid { latest_valid, .. } => assert_eq!(latest_valid, Some(genesis)),
        other => panic!("{other:?}"),
    }
    // an unknown parent is still SYNCING
    let (_, mut b2) = engine_build_payload(&st, genesis, attrs_at(13)).unwrap();
    b2.header.parent_hash = B256::repeat_byte(5);
    let body = xone_consensus::verify::Body {
        transactions: b2.transactions.clone(),
        uncles: vec![],
        withdrawals: b2.withdrawals.clone(),
    };
    let err = st
        .core
        .engine_store_payload(b2.header.clone(), body, super::super::core::now())
        .unwrap_err();
    assert!(matches!(
        engine_insert_status(&st.core, B256::repeat_byte(5), &err),
        Ok(EngineStatus::Syncing)
    ));
}

/// era1 (an era1 import of mainnet 0..=40959, then `export-era`): a disk-state datadir of an
/// Ethereum chain reopens its head from the tables. It asked for an XDPoS V1 signer snapshot
/// first ("V1 snapshot of block N: the epoch is zero") and replayed the blocks instead.
#[test]
fn an_ethereum_disk_datadir_reopens_its_head_without_replay() {
    let json = genesis(&[], 6);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let dir = std::env::temp_dir().join(format!("xone-eth-reopen-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let open =
        || Core::open_full(spec.clone(), &g, &dir.join("xone"), 2, false, false, true).unwrap();
    let head = {
        let core = Arc::new(open());
        let st = EngineBuilder::new(
            core.clone(),
            Arc::new(PoolShared::new(core.clone()).unwrap()),
            super::super::producer::GasTargets::new(60_000_000, None),
            Bytes::from_static(b"xone-test"),
        );
        let mut parent = core.head().1;
        for i in 0..5u64 {
            let (_, b) = engine_build_payload(&st, parent, attrs_at(12 + i)).unwrap();
            parent = store(&st, &b);
            core.engine_set_canonical(parent, super::super::core::now())
                .unwrap();
        }
        core.head()
    };
    let core = open();
    assert_eq!(core.head(), head);
    assert_eq!(core.evm_replayed, 0, "the head reopened from the tables");
    drop(core);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A contract in the genesis alloc with two slots, so the anchored state carries storage and code.
const STORE_AT: Address = Address::repeat_byte(0x5a);

fn genesis_with_storage(funded: &[Address]) -> String {
    let json = genesis(funded, 6);
    let contract = format!(
        "\"{STORE_AT:?}\": {{\"balance\": \"0x1\", \"code\": \"0x600160005500\", \"storage\": {{\"0x01\": \"0x2a\", \"0x02\": \"0x0100\"}}}}"
    );
    let at = json.rfind("\"alloc\": {").unwrap() + "\"alloc\": {".len();
    let sep = if funded.is_empty() { "" } else { "," };
    format!("{}{contract}{sep}{}", &json[..at], &json[at..])
}

/// the shared fixture: an Ethereum chain of `n` blocks built through the Engine API
/// (a transfer in the first). Memory state: a disk-state store copies no rows out.
fn eth_disk_chain(tag: &str, n: u64) -> (Arc<Core>, String, Vec<EngineBuilt>) {
    let (k, a) = key(1);
    let json = genesis_with_storage(&[a]);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let dir = std::env::temp_dir().join(format!("xone-anchor-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let core =
        Arc::new(Core::open_full(spec, &g, &dir.join("xone"), 2, false, false, false).unwrap());
    let st = EngineBuilder::new(
        core.clone(),
        Arc::new(PoolShared::new(core.clone()).unwrap()),
        super::super::producer::GasTargets::new(60_000_000, None),
        Bytes::from_static(b"xone-test"),
    );
    let mut parent = core.head().1;
    let mut built = vec![];
    for i in 0..n {
        if i == 0 {
            st.pool.add_raws(&[&legacy(&k, 0, true)])[0]
                .as_ref()
                .unwrap();
        }
        let (_, b) = engine_build_payload(&st, parent, attrs_at(12 + i)).unwrap();
        assert_eq!(b.transactions.len(), usize::from(i == 0));
        parent = store(&st, &b);
        core.engine_set_canonical(parent, super::super::core::now())
            .unwrap();
        built.push(b);
    }
    (core, json, built)
}

/// the shared step: a fresh Ethereum datadir anchored at `pivot` of `src`, from the
/// state rows, codes, block and receipts `src` holds there (what snap/1 or a state dump gives).
/// It opens as a minimal datadir, as after `--syncmode snap`: nothing below the pivot.
fn anchored_copy(src: &Core, json: &str, pivot: B256, tag: &str) -> (Core, std::path::PathBuf) {
    let spec = xone_chainspec::ChainSpec::from_genesis_json(json).unwrap();
    let g = xone_chainspec::Genesis::from_json(json).unwrap();
    let header = src.engine_header(pivot).unwrap();
    let rows = src.chain.with_store(|s| s.state_rows(pivot)).unwrap();
    let codes = rows
        .accounts
        .iter()
        .filter(|(_, x)| x.code_hash != alloy_primitives::KECCAK256_EMPTY)
        .map(|(_, x)| (x.code_hash, src.code(x.code_hash).unwrap()))
        .collect();
    let (body, receipts) = src.records(header.number, pivot).unwrap();
    let p = crate::eth_install::EthPivot {
        window: vec![header.clone()],
        record: xone_sync::store::Record {
            block: xone_sync::store::Block::new(header, body),
            receipts,
            diff: Default::default(),
            aux: Bytes::new(),
        },
        rows,
        preimages: vec![],
        codes,
        td: U256::ZERO,
    };
    let dir = std::env::temp_dir().join(format!("xone-anchored-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    crate::eth_install::install_eth(&dir.join("xone"), &spec, true, p, super::super::core::now())
        .unwrap();
    let core = Core::open_full(spec, &g, &dir.join("xone"), 2, true, false, true).unwrap();
    (core, dir)
}

fn body_of(b: &EngineBuilt) -> xone_consensus::verify::Body {
    xone_consensus::verify::Body {
        transactions: b.transactions.clone(),
        uncles: vec![],
        withdrawals: b.withdrawals.clone(),
    }
}

/// Ethereum snap sync (4a): the hand-off from an anchored Ethereum datadir to the Engine API. The datadir
/// opens at the pivot with no replay, and the next payloads execute on the installed state and
/// become canonical with the same hashes (so the same state roots) as on the source chain.
#[test]
fn an_anchored_ethereum_datadir_executes_the_next_payloads() {
    let (src, json, built) = eth_disk_chain("handoff", 5);
    let pivot = built[2].header.hash();
    let (dst, dir) = anchored_copy(&src, &json, pivot, "handoff");
    assert_eq!(dst.head(), (3, pivot), "the datadir opens at the pivot");
    assert_eq!(dst.evm_replayed, 0);
    assert_eq!(
        dst.code(keccak256([0x60, 0x01, 0x60, 0x00, 0x55, 0x00])),
        Some(Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0x55, 0x00]))
    );
    for b in &built[3..] {
        let out = dst
            .engine_store_payload(b.header.clone(), body_of(b), super::super::core::now())
            .unwrap();
        assert!(
            !matches!(out, xone_sync::chain::insert::Outcome::Stateless),
            "block {} kept without execution",
            b.header.number
        );
        dst.engine_set_canonical(b.header.hash(), super::super::core::now())
            .unwrap();
    }
    assert_eq!(dst.head(), src.head());
    drop(dst);
    let _ = std::fs::remove_dir_all(&dir);
}

/// `xone init-state` reads a JSONL dump (by address with storage, or by hashed key), checks
/// its root against the block, and installs it; a dump whose root differs is refused.
#[test]
fn init_state_installs_a_jsonl_dump_at_its_block() {
    let (src, json, built) = eth_disk_chain("initstate", 3);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let pivot = built[1].header.hash();
    let rows = src.chain.with_store(|s| s.state_rows(pivot)).unwrap();
    let mut dump = format!("{{\"root\": \"{:?}\"}}\n", built[1].header.state_root);
    for (h, x) in &rows.accounts {
        let bal = U256::from_be_slice(&x.balance.to_be_bytes());
        if *h == keccak256(STORE_AT) {
            dump.push_str(&format!(
                "{{\"address\": \"{STORE_AT:?}\", \"balance\": \"{bal}\", \"nonce\": {}, \"code\": \"0x600160005500\", \"storage\": {{\"0x01\": \"2a\", \"0x0000000000000000000000000000000000000000000000000000000000000002\": \"0x0100\"}}}}\n",
                x.nonce
            ));
        } else {
            assert!(rows.storage.iter().all(|(a, _, _)| a != h));
            dump.push_str(&format!(
                "{{\"key\": \"{h:?}\", \"balance\": \"0x{bal:x}\", \"nonce\": {}}}\n",
                x.nonce
            ));
        }
    }
    let (body, receipts) = src.records(2, pivot).unwrap();
    let block = xone_sync::export::encode_block(&built[1].header, &body);
    let mut rec = vec![];
    alloy_rlp::encode_list::<Bytes, Bytes>(&receipts, &mut rec);

    let d = crate::eth_install::read_state_dump(dump.as_bytes()).unwrap();
    let p = crate::eth_install::init_state_pivot(&spec, d, &block, Some(&rec)).unwrap();
    let dir = std::env::temp_dir().join(format!("xone-init-state-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    crate::eth_install::install_eth(&dir.join("xone"), &spec, true, p, 0).unwrap();
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let dst = Core::open_full(spec.clone(), &g, &dir.join("xone"), 2, true, false, true).unwrap();
    assert_eq!(dst.head(), (2, pivot));
    let b = &built[2];
    dst.engine_store_payload(b.header.clone(), body_of(b), super::super::core::now())
        .unwrap();
    dst.engine_set_canonical(b.header.hash(), super::super::core::now())
        .unwrap();
    assert_eq!(dst.head(), src.head());
    drop(dst);
    let _ = std::fs::remove_dir_all(&dir);

    // one balance off: the root check refuses it before anything is written
    let bad = dump.replacen("\"nonce\": 0}", "\"nonce\": 7}", 1);
    assert_ne!(bad, dump);
    let d = crate::eth_install::read_state_dump(bad.as_bytes()).unwrap();
    let p = crate::eth_install::init_state_pivot(&spec, d, &block, Some(&rec)).unwrap();
    let e = crate::eth_install::install_eth(&dir.join("xone"), &spec, true, p, 0).unwrap_err();
    assert!(e.to_string().contains("root"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
    // the dump names another root than the block
    let other = dump.replacen(
        &format!("{:?}", built[1].header.state_root),
        &format!("{:?}", B256::repeat_byte(9)),
        1,
    );
    let d = crate::eth_install::read_state_dump(other.as_bytes()).unwrap();
    assert!(crate::eth_install::init_state_pivot(&spec, d, &block, Some(&rec)).is_err());
}

#[test]
fn a_state_dump_line_that_repeats_an_account_is_refused() {
    let a = format!("{{\"address\": \"{STORE_AT:?}\", \"balance\": \"1\", \"nonce\": 0}}");
    let dump = format!("{{\"root\": \"{:?}\"}}\n{a}\n{a}\n", B256::ZERO);
    let e = crate::eth_install::read_state_dump(dump.as_bytes())
        .err()
        .unwrap();
    assert!(e.contains("line 3") && e.contains("repeated"), "{e}");
    assert!(crate::eth_install::read_state_dump(&b"{\"x\": 1}\n"[..]).is_err());
}

/// Ethereum snap sync (3), the Ethereum-rules snap testkit case: the state of an Ethereum pivot is served by
/// the real snap/1 server and downloaded by the real client (in process, `Loopback`), its rows go
/// through the install that `--syncmode snap --snap.beacon` uses, and the anchored datadir then
/// executes the next Engine API payloads to the source head.
#[test]
fn an_ethereum_state_synced_over_snap_installs_and_follows() {
    use xone_state::FlatWrite;
    let (src, json, built) = eth_disk_chain("snap-eth", 4);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let pivot = built[1].header.clone();
    let rows = src
        .chain
        .with_store(|s| s.state_rows(pivot.hash()))
        .unwrap();
    let mut flat = xone_state::MemFlat::default();
    let mut codes = std::collections::BTreeMap::new();
    for (h, x) in &rows.accounts {
        if x.code_hash != alloy_primitives::KECCAK256_EMPTY {
            codes.insert(x.code_hash, src.code(x.code_hash).unwrap());
        }
        flat.set_hashed_account(*h, Some(x.clone()));
    }
    for (a, k, v) in &rows.storage {
        flat.set_hashed_slot(*a, *k, *v);
    }
    let server = xone_snap::server::Server::new(
        xone_snap::server::Snapshot::from_flat(&flat, codes),
        xone_snap::server::Limits::default(),
    );
    assert_eq!(server.snapshot().root(), pivot.state_root);
    let mut peer = xone_snap::testkit::Loopback::new(server);
    let mut st = xone_snap::client::StateStore::new(pivot.state_root);
    xone_snap::client::sync(&mut st, &mut peer, &xone_snap::client::Config::default()).unwrap();
    assert_eq!(st.progress.verified, Some(pivot.state_root));
    assert!(!st.storage.is_empty() && !st.codes.is_empty());

    let (body, receipts) = src.records(pivot.number, pivot.hash()).unwrap();
    let codes = st.codes.clone();
    let p = crate::eth_install::EthPivot {
        window: vec![pivot.clone()],
        record: xone_sync::store::Record {
            block: xone_sync::store::Block::new(pivot.clone(), body),
            receipts,
            diff: Default::default(),
            aux: Bytes::new(),
        },
        rows: super::super::snapsync::rows_of(&mut st),
        preimages: vec![],
        codes,
        td: U256::ZERO,
    };
    let dir = std::env::temp_dir().join(format!("xone-snap-eth-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    crate::eth_install::install_eth(&dir.join("xone"), &spec, true, p, 0).unwrap();
    let dst = Core::open_full(spec, &g, &dir.join("xone"), 2, true, false, true).unwrap();
    assert_eq!(dst.head(), (2, pivot.hash()));
    for b in &built[2..] {
        dst.engine_store_payload(b.header.clone(), body_of(b), super::super::core::now())
            .unwrap();
        dst.engine_set_canonical(b.header.hash(), super::super::core::now())
            .unwrap();
    }
    assert_eq!(dst.head(), src.head());
    drop(dst);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Ethereum snap sync (3): the Ethereum-rules snap case under the faults of a long download. The peer drops
/// mid-way (kill), the store resumes, the pivot moves to the next block (re-pivot, `set_root`),
/// the heal pass repairs what changed, and the state of the NEW pivot verifies to its root.
#[test]
fn an_ethereum_snap_survives_a_kill_and_a_repivot() {
    use xone_state::FlatWrite;
    let (src, _json, built) = eth_disk_chain("snap-eth-repivot", 4);
    let serve = |hash| {
        let rows = src.chain.with_store(|s| s.state_rows(hash)).unwrap();
        let mut flat = xone_state::MemFlat::default();
        let mut codes = std::collections::BTreeMap::new();
        for (h, x) in &rows.accounts {
            if x.code_hash != alloy_primitives::KECCAK256_EMPTY {
                codes.insert(x.code_hash, src.code(x.code_hash).unwrap());
            }
            flat.set_hashed_account(*h, Some(x.clone()));
        }
        for (a, k, v) in &rows.storage {
            flat.set_hashed_slot(*a, *k, *v);
        }
        xone_snap::server::Server::new(
            xone_snap::server::Snapshot::from_flat(&flat, codes),
            xone_snap::server::Limits::default(),
        )
    };
    let (old, new) = (built[1].header.clone(), built[2].header.clone());
    let cfg = xone_snap::client::Config::default();
    let mut st = xone_snap::client::StateStore::new(old.state_root);
    // kill: the peer goes away after its first answer
    let mut first = xone_snap::testkit::Loopback::new(serve(old.hash()));
    first.budget = Some(1);
    assert!(xone_snap::client::sync(&mut st, &mut first, &cfg).is_err());
    // resume on the same store, then re-pivot to the next block's root and heal
    st.set_root(new.state_root);
    let mut second = xone_snap::testkit::Loopback::new(serve(new.hash()));
    xone_snap::client::sync(&mut st, &mut second, &cfg).unwrap();
    assert_eq!(st.progress.verified, Some(new.state_root));
}

/// Test node, 2026-11-22: an anchored Ethereum disk datadir with no usable state checkpoint
/// (the only file was refused) reopens at its head from the tables and the stored headers. It
/// refused to open: "an anchored datadir without a state checkpoint at or below its head", after
/// "block 1 is missing from the store".
#[test]
fn an_anchored_disk_datadir_reopens_without_a_checkpoint() {
    const RUN: usize = 20;
    let (src, json, built) = eth_disk_chain("nockpt", 3 + RUN as u64);
    let pivot = built[2].header.hash();
    let (dst, dir) = anchored_copy(&src, &json, pivot, "nockpt");
    for b in &built[3..] {
        dst.engine_store_payload(b.header.clone(), body_of(b), super::super::core::now())
            .unwrap();
        dst.engine_set_canonical(b.header.hash(), super::super::core::now())
            .unwrap();
    }
    let head = dst.head();
    drop(dst);
    let state = dir.join("xone").join("state");
    for e in std::fs::read_dir(&state).unwrap().flatten() {
        if e.file_name().to_string_lossy().starts_with("ckpt-") {
            std::fs::remove_file(e.path()).unwrap();
        }
    }
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let dst = Core::open_full(spec, &g, &dir.join("xone"), 2, true, false, true)
        .unwrap_or_else(|e| panic!("reopen without a checkpoint: {e}"));
    assert_eq!(dst.head(), head);
    assert_eq!(dst.evm_replayed, 0);
    for b in &built[2..] {
        assert!(
            dst.engine_has_block(b.header.hash()),
            "block {}",
            b.header.number
        );
    }
    drop(dst);
    let _ = std::fs::remove_dir_all(&dir);
}

/// (Hive `Invalid Missing Ancestor Syncing ReOrg`): the backfill refuses block 3 of a run
/// (wrong state root). `forkchoiceUpdated` to it, and `newPayload` of it, then answer INVALID with
/// block 2 as latest valid; before, the refused block was never stored nor remembered, so the
/// answer was SYNCING for ever.
#[test]
fn a_block_the_backfill_refuses_is_invalid_for_forkchoice_and_new_payload() {
    refused_run_is_invalid("refused-ex", 2, 9);
}

/// Property form: whichever block of a run the backfill refuses, forkchoice to it answers
/// INVALID with the block before it (genesis for the first) as latest valid.
mod refused_run_property {
    use proptest::prelude::*;
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(6))]
        #[test]
        fn prop_any_refused_block_of_a_run_is_invalid(k in 0usize..3, junk in 1u8..=255) {
            super::refused_run_is_invalid("refused-prop", k, junk);
        }
    }
}

/// A run of three good blocks whose block `k` carries the state root `junk` repeated: the walk
/// refuses it, and forkchoice to it is INVALID with the block before it as latest valid.
fn refused_run_is_invalid(tag: &str, k: usize, junk: u8) {
    let producer = eth_chain(&format!("{tag}-a"), &[], 6);
    let genesis = producer.core.head().1;
    let (_, b1) = engine_build_payload(&producer, genesis, attrs()).unwrap();
    let h1 = store(&producer, &b1);
    producer
        .core
        .engine_set_canonical(h1, super::super::core::now())
        .unwrap();
    let (_, b2) = engine_build_payload(&producer, h1, attrs_at(13)).unwrap();
    let h2 = store(&producer, &b2);
    producer
        .core
        .engine_set_canonical(h2, super::super::core::now())
        .unwrap();
    let (_, b3) = engine_build_payload(&producer, h2, attrs_at(14)).unwrap();
    let mut blocks = [b1, b2, b3];
    let valid_before = if k == 0 { genesis } else { [h1, h2][k - 1] };
    let bad_root = B256::repeat_byte(junk);
    if blocks[k].header.state_root == bad_root {
        return;
    }
    blocks[k].header.state_root = bad_root;
    let hk = blocks[k].header.hash();
    let body = |b: &EngineBuilt| xone_consensus::verify::Body {
        transactions: b.transactions.clone(),
        uncles: vec![],
        withdrawals: b.withdrawals.clone(),
    };

    let st = eth_chain(&format!("{tag}-b"), &[], 6);
    let core = st.core.clone();
    assert_eq!(core.head().1, genesis);
    let rpc = RpcChain {
        core: core.clone(),
        progress: Arc::new(Progress::default()),
        peers: xone_net::peers::Peers::new(
            xone_net::peers::Config::new("refused", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0,
        pool: Arc::new(PoolShared::new(core.clone()).unwrap()),
        mining: super::super::producer::MiningCtl::new(None, Default::default()),
        engine_choice: Mutex::new((None, None)),
        engine_invalid: Mutex::new(InvalidTips::default()),
        last_state_size: Mutex::new(None),
        builder: st,
    };
    // the walk executes the run from genesis: block `k` is refused
    let run: Vec<_> = blocks.iter().map(|b| (b.header.clone(), body(b))).collect();
    let err = crate::services::engine_sync::execute_run_for_test(&core, run).unwrap_err();
    assert!(err.contains("state root"), "{err}");
    let (status, _) = rpc
        .forkchoice_status(hk, B256::ZERO, B256::ZERO, None)
        .unwrap();
    match status {
        EngineStatus::Invalid { latest_valid, .. } => assert_eq!(latest_valid, Some(valid_before)),
        other => panic!("forkchoice to a refused block answered {other:?}"),
    }
}

/// a store fault during newPayload is an error object, never INVALID; a refused block still
/// is INVALID.
#[test]
fn a_store_fault_is_an_error_not_invalid() {
    use xone_sync::chain::insert::InsertError;
    let st = eth_chain("store-fault", &[], 6);
    let genesis = st.core.head().1;
    let fault = |error| super::super::core::CoreError::Insert { number: 1, error };
    let err = fault(InsertError::Store(xone_sync::store::StoreError::Unwind(1)));
    assert!(engine_insert_status(&st.core, genesis, &err).is_err());
    let err = fault(InsertError::MissingRecord(genesis));
    assert!(engine_insert_status(&st.core, genesis, &err).is_err());
    let err = fault(InsertError::GasUsed {
        header: 1,
        executed: 2,
    });
    assert!(matches!(
        engine_insert_status(&st.core, genesis, &err),
        Ok(EngineStatus::Invalid { .. })
    ));
}

/// a cached INVALID answer is dropped on the 128th hit, with its descendants, and the
/// payload runs again (geth `invalidBlockHitEviction`).
#[test]
fn an_invalid_tip_is_evicted_after_128_hits() {
    let mut tips = InvalidTips::default();
    let (bad, child) = (B256::repeat_byte(1), B256::repeat_byte(2));
    tips.note(bad, None, "x".into());
    assert!(tips.status_of(child, bad).is_some());
    for _ in 0..126 {
        assert!(tips.status_of(bad, B256::ZERO).is_some());
    }
    assert!(tips.status_of(bad, B256::ZERO).is_none());
    assert!(tips.status_of(child, B256::ZERO).is_none());
}

/// a header without an execution record is held, not executed: newPayload must not answer
/// VALID for it.
#[test]
fn a_header_without_a_record_is_not_executed() {
    let st = eth_chain("not-executed", &[], 6);
    let genesis = st.core.head().1;
    let (_, b1) = engine_build_payload(&st, genesis, attrs()).unwrap();
    let h1 = b1.header.hash();
    st.core.hist.note_side(b1.header.clone());
    assert!(st.core.engine_has_block(h1));
    assert!(!st.core.engine_is_executed(h1));
    store(&st, &b1);
    assert!(st.core.engine_is_executed(h1));
}

fn rpc_of(st: EngineBuilder, tag: &str) -> RpcChain {
    let core = st.core.clone();
    RpcChain {
        core: core.clone(),
        progress: Arc::new(Progress::default()),
        peers: xone_net::peers::Peers::new(
            xone_net::peers::Config::new(tag, core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0,
        pool: Arc::new(PoolShared::new(core).unwrap()),
        mining: super::super::producer::MiningCtl::new(None, Default::default()),
        engine_choice: Mutex::new((None, None)),
        engine_invalid: Mutex::new(InvalidTips::default()),
        last_state_size: Mutex::new(None),
        builder: st,
    }
}

/// Builds `n` canonical blocks on the head; returns their hashes.
fn extend(st: &EngineBuilder, n: u64) -> Vec<B256> {
    let mut out = vec![];
    for i in 0..n {
        let parent = st.core.head().1;
        let (_, b) = engine_build_payload(st, parent, attrs_at(12 + i)).unwrap();
        let h = store(st, &b);
        st.core
            .engine_set_canonical(h, super::super::core::now())
            .unwrap();
        out.push(h);
    }
    out
}

/// a canonical head below the finalized block changes nothing and starts no build; a later
/// update that names an older ancestor as finalized sets it (EEST `test_fcu_finalized_regression`).
#[test]
fn forkchoice_below_finalized_is_a_no_op() {
    let st = eth_chain("fcu-below-final", &[], 6);
    let hs = extend(&st, 3);
    let rpc = rpc_of(st, "fcu-below-final");
    rpc.forkchoice_status(hs[2], B256::ZERO, hs[1], None)
        .unwrap();
    assert_eq!(rpc.finalized(), Some(2));
    let (status, id) = rpc
        .forkchoice_status(hs[0], B256::ZERO, B256::ZERO, Some(attrs_at(1000)))
        .unwrap();
    assert!(matches!(status, EngineStatus::Valid { latest_valid } if latest_valid == hs[0]));
    assert!(id.is_none());
    assert_eq!(rpc.core.head().1, hs[2]);
    // an older finalized ancestor on a later call is the finalized block afterwards
    rpc.forkchoice_status(hs[2], B256::ZERO, hs[0], None)
        .unwrap();
    assert_eq!(rpc.finalized(), Some(1));
}

/// a head known by its header only (its payload still runs) is SYNCING, never INVALID.
#[test]
fn forkchoice_to_a_head_without_a_record_is_syncing() {
    let st = eth_chain("fcu-inflight", &[], 6);
    let genesis = st.core.head().1;
    let (_, b1) = engine_build_payload(&st, genesis, attrs()).unwrap();
    st.core.hist.note_side(b1.header.clone());
    let rpc = rpc_of(st, "fcu-inflight");
    let (status, _) = rpc
        .forkchoice_status(b1.header.hash(), B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert!(matches!(status, EngineStatus::Syncing), "{status:?}");
    assert_eq!(rpc.core.head().1, genesis);
}

/// a reorg deeper than the history window is -38006 and the head stays.
#[test]
fn a_reorg_beyond_the_window_is_too_deep() {
    let st = eth_chain("fcu-too-deep", &[], 6);
    let genesis = st.core.head().1;
    let (_, side) = engine_build_payload(&st, genesis, attrs_at(5)).unwrap();
    let side = store(&st, &side);
    let hs = extend(&st, 200);
    let rpc = rpc_of(st, "fcu-too-deep");
    let err = rpc
        .forkchoice_status(side, B256::ZERO, B256::ZERO, None)
        .unwrap_err();
    assert_eq!(err.code, -38006);
    assert_eq!(rpc.core.head().1, hs[199]);
}

/// The engine request server (`engine` and `eth` namespaces) over a fresh chain, with no
/// listener, and the node's chain backend for its payload builder.
fn engine_node(tag: &str) -> (Arc<xone_rpc::server::Rpc>, Arc<RpcChain>) {
    let st = eth_chain(tag, &[], 6);
    let core = st.core.clone();
    let chain = Arc::new(rpc_of(st, tag));
    let mut r = xone_rpc::server::Rpc::new(
        xone_rpc::api::Backend {
            chain: chain.clone(),
            state: Arc::new(RpcState::new(core.clone())),
            pool: chain.pool.clone(),
            net: Arc::new(NoNet),
            consensus: Arc::new(RpcConsensus {
                core,
                bft_pool: Default::default(),
            }),
        },
        xone_rpc::server::Limits::default(),
    );
    Arc::get_mut(&mut r).unwrap().reg =
        xone_rpc::policy::registry(&["engine".to_owned(), "eth".to_owned()]).unwrap();
    (r, chain)
}

/// geth `--engine.maxreorgdepth=0` (no limit), as public PQ devnet start lines pass it: a
/// `forkchoiceUpdated` that rewinds the head 38 blocks, deeper than geth's default cap of 32, is
/// followed. Through the Engine API request server of node A: 40 canonical blocks, then a longer
/// side chain from block 2 (39 blocks, head 41) that node B built, each sent to A with
/// `engine_newPayloadV3`; the forkchoice to the side head is VALID and A's head, block 3 and the
/// tip all move to the side chain. The flag spelled `0` gives the same configuration as no flag,
/// and a positive depth is refused at start, so this one run covers both and no cap applies.
#[test]
fn a_forkchoice_rewind_deeper_than_32_blocks_is_followed_with_maxreorgdepth_0() {
    use serde_json::{json, Value};
    // the flag: `0` is the default node, a positive depth is refused at start (not ignored)
    let mut flagged = crate::config::Config::default();
    flagged
        .set("engine.maxreorgdepth", "0")
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(flagged, crate::config::Config::default());
    let refused = flagged.set("engine.maxreorgdepth", "32").unwrap_err();
    assert!(refused.to_string().contains("no limit"), "{refused}");

    let call = |r: &xone_rpc::server::Rpc, method: &str, params: Value| {
        let v = node_ask(r, method, params);
        assert!(v.get("error").is_none(), "{method}: {v}");
        v["result"].clone()
    };
    let fcu = |r: &xone_rpc::server::Rpc, head: &Value| {
        let v = call(
            r,
            "engine_forkchoiceUpdatedV3",
            json!([{"headBlockHash": head, "safeBlockHash": B256::ZERO,
                "finalizedBlockHash": B256::ZERO}, null]),
        );
        v["payloadStatus"].clone()
    };
    let beacon = attrs().parent_beacon_root.unwrap();
    // a node builds one block on its head, as a consensus client drives it: build,
    // getPayload, newPayload, forkchoiceUpdated. Returns the payload.
    let produce = |(r, chain): &(Arc<xone_rpc::server::Rpc>, Arc<RpcChain>), timestamp: u64| {
        let id = chain
            .builder
            .start(chain.core.head().1, attrs_at(timestamp))
            .unwrap();
        let id = format!("0x{}", alloy_primitives::hex::encode(id));
        let payload = call(r, "engine_getPayloadV3", json!([id]))["executionPayload"].clone();
        let st = call(r, "engine_newPayloadV3", json!([payload, [], beacon]));
        assert_eq!(st["status"], "VALID", "{st}");
        let st = fcu(r, &payload["blockHash"]);
        assert_eq!(st["status"], "VALID", "{st}");
        payload
    };
    let hash = |p: &Value| p["blockHash"].as_str().unwrap().parse::<B256>().unwrap();

    let a = engine_node("fcu-deep-rewind-a");
    let b = engine_node("fcu-deep-rewind-b");
    let canon: Vec<B256> = (0..40).map(|i| hash(&produce(&a, 12 + i))).collect();
    assert_eq!(a.1.core.head(), (40, canon[39]));
    // B shares blocks 1 and 2 with A, then builds its own 39 blocks on block 2
    for i in 0..2 {
        assert_eq!(hash(&produce(&b, 12 + i)), canon[i as usize]);
    }
    let side: Vec<Value> = (0..39).map(|i| produce(&b, 1_000 + i)).collect();
    for p in &side {
        let st = call(&a.0, "engine_newPayloadV3", json!([p, [], beacon]));
        assert!(
            st["status"] == "VALID" || st["status"] == "ACCEPTED",
            "{st}"
        );
    }
    assert_eq!(
        a.1.core.head(),
        (40, canon[39]),
        "newPayload moved the head"
    );

    // the rewind on A: blocks 3..=40 off (38 blocks), back to block 2, 39 side blocks on
    let tip = &side[38]["blockHash"];
    let st = fcu(&a.0, tip);
    assert_eq!(st["status"], "VALID", "{st}");
    assert_eq!(&st["latestValidHash"], tip, "{st}");
    assert_eq!(a.1.core.head(), (41, hash(&side[38])));
    assert_eq!(call(&a.0, "eth_blockNumber", json!([])), json!("0x29"));
    let at = |n: u64| {
        call(
            &a.0,
            "eth_getBlockByNumber",
            json!([format!("{n:#x}"), false]),
        )["hash"]
            .clone()
    };
    assert_eq!(at(2), json!(canon[1]));
    assert_eq!(at(3), side[0]["blockHash"]);
    assert_eq!(at(41), *tip);
}

/// (EEST consume-reorg `test_safe_finalized_labels_follow_fcu`): after a side branch is
/// finalized, the old branch at or below the finalized number is pruned, and a forkchoice back to
/// it must be applied or refused with -38006. It answered SYNCING and asked for a backfill, which
/// leaves the consensus client waiting for a download that never comes.
#[test]
fn a_forkchoice_to_a_branch_pruned_at_finalization_is_too_deep_not_syncing() {
    let st = eth_chain("fcu-behind-final", &[], 6);
    let a = extend(&st, 3);
    st.core
        .engine_set_canonical(a[0], super::super::core::now())
        .unwrap();
    let mut b = vec![];
    for i in 0..2 {
        let parent = st.core.head().1;
        let (_, blk) = engine_build_payload(&st, parent, attrs_at(40 + i)).unwrap();
        let h = store(&st, &blk);
        st.core
            .engine_set_canonical(h, super::super::core::now())
            .unwrap();
        b.push(h);
    }
    let rpc = rpc_of(st, "fcu-behind-final");
    let (status, _) = rpc.forkchoice_status(b[1], b[1], b[1], None).unwrap();
    assert!(matches!(status, EngineStatus::Valid { .. }), "{status:?}");
    match rpc.forkchoice_status(a[2], a[2], a[2], None) {
        Ok((EngineStatus::Valid { latest_valid }, _)) => assert_eq!(latest_valid, a[2]),
        Ok((other, _)) => panic!("expected VALID or -38006, got {other:?}"),
        Err(e) => assert_eq!(e.code, -38006, "{}", e.message),
    }
}

/// forkchoiceUpdated waits for the engine lock that newPayload holds.
#[test]
fn forkchoice_waits_for_the_engine_lock() {
    let st = eth_chain("fcu-lock", &[], 6);
    let genesis = st.core.head().1;
    let rpc = rpc_of(st, "fcu-lock");
    let (tx, rx) = std::sync::mpsc::channel();
    let guard = rpc.core.engine_new_payload_lock();
    std::thread::scope(|s| {
        s.spawn(|| {
            rpc.forkchoice_status(genesis, B256::ZERO, B256::ZERO, None)
                .unwrap();
            tx.send(()).unwrap();
        });
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(rx.try_recv().is_err(), "forkchoice ran under the lock");
        drop(guard);
        rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
    });
}

/// (Hive `Invalid NewPayload, PrevRandao, Syncing=True`): the backfill of an older,
/// refused head makes the parent of that head canonical, which unwinds the head a
/// `forkchoiceUpdated` chose. Run between that call's head switch and its payload build, it left
/// the build reading a head that was no longer canonical: "header not found". The backfill takes
/// the engine lock, so an engine call in flight sees one head from start to end. Fails on main:
/// the backfill unwound the head while the lock was held.
#[test]
fn a_backfill_waits_for_the_engine_lock_before_it_moves_the_head() {
    let st = eth_chain("backfill-lock", &[], 6);
    let hs = extend(&st, 2);
    let (_, mut stale) = engine_build_payload(&st, hs[0], attrs_at(99)).unwrap();
    stale.header.state_root = B256::repeat_byte(9);
    let run = vec![(
        stale.header.clone(),
        xone_consensus::verify::Body {
            transactions: stale.transactions.clone(),
            uncles: vec![],
            withdrawals: stale.withdrawals.clone(),
        },
    )];
    let rpc = rpc_of(st, "backfill-lock");
    let core = rpc.core.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    let guard = core.engine_new_payload_lock();
    std::thread::scope(|s| {
        s.spawn(|| {
            let r = crate::services::engine_sync::execute_run_for_test(&core, run);
            tx.send(r).unwrap();
        });
        std::thread::sleep(std::time::Duration::from_millis(500));
        assert!(rx.try_recv().is_err(), "the backfill ran under the lock");
        assert_eq!(
            core.head().1,
            hs[1],
            "the backfill moved the head under the lock"
        );
        assert!(core.hist.read().header_by_hash(hs[1]).is_some());
        drop(guard);
        let r = rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
        assert!(r.unwrap_err().contains("state root"));
    });
    // the next forkchoice to the head the consensus client chose builds on it
    let (status, id) = rpc
        .forkchoice_status(hs[1], B256::ZERO, B256::ZERO, Some(attrs_at(500)))
        .unwrap();
    assert!(matches!(status, EngineStatus::Valid { latest_valid } if latest_valid == hs[1]));
    assert!(id.is_some());
    assert_eq!(core.head().1, hs[1]);
}

/// the first version has no pool transaction; a full build past its deadline on a refused
/// transaction fails (the empty one stays); a finished full build replaces the empty one.
#[test]
fn empty_first_then_full_replaces() {
    let (k, a) = key(41);
    let st = eth_chain("empty-first", &[a], 6);
    let genesis = st.core.head().1;
    st.pool.add_raws(&[&legacy(&k, 0, true)])[0]
        .as_ref()
        .unwrap();
    let (_, empty) = engine_build_payload_with(&st, genesis, attrs(), None).unwrap();
    assert!(empty.transactions.is_empty());
    assert_eq!(empty.block_value, U256::ZERO);
    // the job starts empty and the background build replaces it
    let id = st.start(genesis, attrs()).unwrap();
    let mut full = false;
    for _ in 0..30 {
        full = st.jobs()[&id].built.transactions.len() == 1;
        if full {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert!(full, "the full build did not replace the empty payload");
    assert!(st.get(id).unwrap().block_value > U256::ZERO);
}

/// a refused pool transaction past the fill deadline fails the full build; the empty
/// build of the same attributes still succeeds, so `getPayload` always has a valid payload.
#[test]
fn full_build_fails_late_but_empty_stays_valid() {
    let (good, a) = key(1);
    let (_, c) = key(3);
    let st = eth_chain("fill-late", &[a, c], 6);
    let imp = Arc::new(crate::impersonate::Impersonation::new());
    imp.start(c).unwrap();
    st.pool.set_impersonation(imp);
    let bad = legacy(&good, 0, false);
    st.pool.add_impersonated(c, &bad).unwrap();
    xone_executor::dev_patch::impersonate(
        xone_executor::tx::legacy_sighash(&bad).unwrap(),
        Address::repeat_byte(0xee),
    );
    let genesis = st.core.head().1;
    let now = std::time::Instant::now();
    assert!(engine_build_payload_with(&st, genesis, attrs(), Some(now)).is_err());
    let (_, empty) = engine_build_payload_with(&st, genesis, attrs(), None).unwrap();
    assert!(empty.transactions.is_empty());
}

/// the tags a forkchoice sets are read back from the store as a restart reads them.
#[test]
fn the_finalized_and_safe_tags_survive_a_restart() {
    let st = eth_chain("fcu-tags", &[], 6);
    let hs = extend(&st, 3);
    let rpc = rpc_of(st, "fcu-tags");
    assert_eq!(saved_choice(&rpc.core), (None, None));
    rpc.forkchoice_status(hs[2], hs[1], hs[0], None).unwrap();
    assert_eq!(saved_choice(&rpc.core), (Some(2), Some(1)));
    // only finalized saved: safe follows it
    rpc.core
        .chain
        .with_store_mut(|s| s.put_engine_tags(None, Some(hs[1])))
        .unwrap();
    assert_eq!(saved_choice(&rpc.core), (Some(2), Some(2)));
}

/// side payloads at or below the finalized block are dropped from memory and the store.
#[test]
fn side_payloads_below_finalized_are_pruned() {
    let st = eth_chain("fcu-prune", &[], 6);
    let genesis = st.core.head().1;
    let hs = extend(&st, 3);
    let mut orphans = vec![];
    for i in 0..5 {
        let (_, b) = engine_build_payload(&st, genesis, attrs_at(100 + i)).unwrap();
        orphans.push(store(&st, &b));
    }
    assert_eq!(st.core.chain.held_payloads(), 5);
    let rpc = rpc_of(st, "fcu-prune");
    rpc.forkchoice_status(hs[2], B256::ZERO, hs[0], None)
        .unwrap();
    assert_eq!(rpc.core.chain.held_payloads(), 0, "the orphans are gone");
    rpc.core.chain.persist_held_payloads().unwrap();
    assert_eq!(rpc.core.chain.with_store(|s| s.side_count()), 0);
    assert!(orphans.iter().all(|h| !rpc.core.engine_has_block(*h)));
}

/// a forkchoice reorg keeps the dropped blocks as side records and runs none of them again
/// (a run puts the record in the held set); a forkchoice back adopts them from the store, and the
/// side-payload pruning still removes them.
#[test]
fn a_reorg_keeps_the_dropped_blocks_without_running_them_again() {
    let st = eth_chain("fcu-keep", &[], 6);
    let now = super::super::core::now();
    let hs = extend(&st, 32);
    let genesis_hash = st.core.hist.read().hash_at(0).unwrap();
    assert_eq!(st.core.chain.held_payloads(), 0);
    st.core.engine_set_canonical(genesis_hash, now).unwrap();
    assert_eq!(st.core.head().0, 0);
    assert_eq!(
        st.core.chain.held_payloads(),
        0,
        "no dropped block ran again"
    );
    assert!(hs.iter().all(|h| st.core.chain.record_any(*h).is_some()));
    // back to the tip: adopted from the store
    st.core.engine_set_canonical(hs[31], now).unwrap();
    assert_eq!(st.core.head(), (32, hs[31]));
    assert_eq!(st.core.chain.held_payloads(), 0);
    // and away again, then the side pruning takes the kept blocks
    st.core.engine_set_canonical(genesis_hash, now).unwrap();
    st.core.chain.prune_side(40).unwrap();
    assert!(hs.iter().all(|h| st.core.chain.record_any(*h).is_none()));
}

/// the unlinked stash keeps the 64 newest payloads.
#[test]
fn the_unlinked_stash_keeps_the_newest_64() {
    let st = eth_chain("stash-fifo", &[], 6);
    let genesis = st.core.head().1;
    let mut hs = vec![];
    for i in 0..70 {
        let (_, b) = engine_build_payload(&st, genesis, attrs_at(100 + i)).unwrap();
        let body = xone_consensus::verify::Body {
            transactions: b.transactions.clone(),
            uncles: vec![],
            withdrawals: b.withdrawals.clone(),
        };
        hs.push(b.header.hash());
        st.core.engine_stash_unlinked(b.header, body);
    }
    assert!(hs[..6]
        .iter()
        .all(|h| st.core.engine_unlinked(*h).is_none()));
    assert!(hs[6..]
        .iter()
        .all(|h| st.core.engine_unlinked(*h).is_some()));
}

/// a chain where our block includes a blob transaction and a sibling block does not.
/// Returns the chain, the transaction wrapper, our block and the sibling, with `ours` canonical
/// and the pool reset on it.
fn blob_reorg_chain(tag: &str) -> (EngineBuilder, Vec<u8>, B256, B256) {
    let (k, a) = key(42);
    let st = eth_chain(tag, &[a], 6);
    let genesis = st.core.head().1;
    let (_, other) = engine_build_payload(&st, genesis, attrs_at(13)).unwrap();
    let other = store(&st, &other);
    let tx = blob_tx(&k);
    st.pool.add_raws(&[&tx])[0].as_ref().unwrap();
    let (_, ours) = engine_build_payload(&st, genesis, attrs()).unwrap();
    assert_eq!(ours.transactions.len(), 1);
    let ours = store(&st, &ours);
    st.core
        .engine_set_canonical(ours, super::super::core::now())
        .unwrap();
    st.pool.reset();
    assert_eq!(st.pool.status(), (0, 0));
    (st, tx, ours, other)
}

/// Fails on main: the sidecar went at inclusion, so the reorg could not put the transaction back.
#[test]
fn a_reorged_out_blob_tx_comes_back_with_its_sidecar() {
    let (st, tx, _, other) = blob_reorg_chain("blob-reorg");
    assert_eq!(st.pool.limbo_len(), 1);
    st.core
        .engine_set_canonical(other, super::super::core::now())
        .unwrap();
    assert_eq!(st.pool.reset(), 1);
    assert_eq!(st.pool.status(), (1, 0));
    let mut c = vec![0u8; 48];
    c[0] = 0xc0;
    let vh = xone_evm::kzg::versioned_hash(&c);
    assert_eq!(st.pool.blobs(&[vh])[0].as_ref().unwrap().0.len(), 131_072);
    let h = keccak256(xone_executor::tx::consensus_encoding(&tx).unwrap());
    assert_eq!(st.pool.transaction(h), Some(Bytes::from(tx)));
    assert_eq!(st.pool.limbo_len(), 0);
}

/// Fails on main: the limbo did not exist. Finality drops the sidecar for good.
#[test]
fn finality_empties_the_blob_limbo() {
    let (st, _, ours, other) = blob_reorg_chain("blob-final");
    st.pool.finalize(0);
    assert_eq!(st.pool.limbo_len(), 1);
    let n = st.core.hist.read().number_of(ours).unwrap();
    st.pool.finalize(n);
    assert_eq!(st.pool.limbo_len(), 0);
    st.core
        .engine_set_canonical(other, super::super::core::now())
        .unwrap();
    assert_eq!(st.pool.reset(), 0);
    assert_eq!(st.pool.status(), (0, 0));
}

/// an empty pruned datadir backfills a chain whose head moves while the run executes.
/// Live pq-devnet-0 run: execution stopped at block 5056 when new heads came, and the step loop
/// spun with no progress until a restart.
#[test]
fn a_backfill_from_genesis_reaches_a_head_that_moves_while_it_executes() {
    use super::super::engine_sync::{BackfillForTest, StepForTest};
    use std::collections::HashMap;
    let src = eth_chain("backfill-src", &[], 6);
    let json = genesis(&[], 6);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let dir = std::env::temp_dir().join(format!("xone-backfill-moving-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let dst = Core::open(spec, &g, &dir.join("xone"), 0).unwrap();
    let mut chain: Vec<(Header, xone_consensus::verify::Body)> = vec![];
    let grow = |chain: &mut Vec<(Header, xone_consensus::verify::Body)>| {
        let parent = chain.last().map_or(src.core.head().1, |(h, _)| h.hash());
        let ts = 12 * (chain.len() as u64 + 1);
        let (_, b) = engine_build_payload(&src, parent, attrs_at(ts)).unwrap();
        let hash = store(&src, &b);
        src.core
            .engine_set_canonical(hash, super::super::core::now())
            .unwrap();
        let body = xone_consensus::verify::Body {
            transactions: b.transactions.clone(),
            uncles: vec![],
            withdrawals: b.withdrawals.clone(),
        };
        chain.push((b.header, body));
    };
    for _ in 0..1200 {
        grow(&mut chain);
    }
    dst.engine_request_backfill(chain.last().unwrap().0.hash());
    let mut bf = BackfillForTest::new(&dst);
    let mut steps = 0u64;
    let mut moved = 0;
    let mut by_hash: HashMap<B256, usize> = HashMap::new();
    loop {
        steps += 1;
        assert!(
            steps < 20_000,
            "no progress: head {} of {}",
            dst.head().0,
            chain.len()
        );
        for (i, (h, _)) in chain.iter().enumerate().skip(by_hash.len()) {
            by_hash.insert(h.hash(), i);
        }
        let r = bf.step(
            &dst,
            |o| {
                // a peer near the head answers few headers: a walk takes several steps
                let i = by_hash[&o];
                (i.saturating_sub(1)..=i)
                    .rev()
                    .map(|k| chain[k].0.clone())
                    .collect()
            },
            |h| by_hash.get(&h).map(|&i| chain[i].1.clone()),
        );
        if let StepForTest::Err(e) = &r {
            panic!("step {steps}: {e}");
        }
        // after the first 300 blocks run, a new head comes every other step (newPayload, then
        // forkchoiceUpdated), 4 blocks above the last one, before the walk to the last one ends
        if dst.head().0 >= 300 && moved < 30 && steps.is_multiple_of(2) {
            for _ in 0..4 {
                grow(&mut chain);
            }
            moved += 1;
            let (h, b) = chain.last().unwrap().clone();
            if !dst.engine_has_block(h.parent_hash) {
                dst.engine_stash_unlinked(h.clone(), b);
                dst.engine_request_backfill(h.parent_hash);
            }
            dst.engine_request_backfill(h.hash());
        }
        if matches!(r, StepForTest::Idle) && moved == 30 {
            break;
        }
    }
    assert_eq!(
        dst.head(),
        (chain.len() as u64, chain.last().unwrap().0.hash())
    );
    let _ = bf.executed();
    drop(dst);
    let _ = std::fs::remove_dir_all(&dir);
}

fn as_new_payload(b: &EngineBuilt, hashes: Option<Vec<B256>>) -> EngineNewPayload {
    EngineNewPayload {
        header: b.header.clone(),
        claimed_hash: b.header.hash(),
        transactions: b.transactions.clone(),
        withdrawals: b.withdrawals.clone(),
        versioned_hashes: hashes,
        execution_requests: Some(b.requests.clone()),
        block_access_list: b.block_access_list.clone(),
        inclusion_list: None,
    }
}

/// Hive `Invalid Missing Ancestor ReOrg, StateRoot, Invalid P9` (engine-cancun), step for step:
/// with a payload build in flight on the canonical head, a side chain of 10 from block 5 is sent
/// as newPayload + forkchoiceUpdated per block. P1..P8 are VALID and become the head, P9 (wrong
/// state root) is INVALID with P8 as latest valid, P10 is not VALID. The forkchoice back to the
/// canonical head then works, and the payload built before the reorgs is still delivered and VALID.
#[test]
fn an_invalid_side_chain_reorg_answers_like_hive_and_returns_to_the_canonical_head() {
    const SIDE: usize = 10;
    const INVALID: usize = 9;
    let producer = eth_chain("ima-p", &[], 6);
    let client = eth_chain("ima-c", &[], 6);
    let ca = extend(&producer, 5)[4];
    let canonical = extend(&client, 15);
    assert_eq!(canonical[4], ca, "same genesis and attributes, same blocks");
    let head = canonical[14];
    // P1..P10 on the common ancestor, with timestamps the canonical blocks do not use
    let mut side = vec![];
    let mut parent = ca;
    for i in 1..=SIDE as u64 {
        let (_, b) = engine_build_payload(&producer, parent, attrs_at(100 + i)).unwrap();
        parent = store(&producer, &b);
        producer
            .core
            .engine_set_canonical(parent, super::super::core::now())
            .unwrap();
        side.push(b);
    }
    side[INVALID - 1].header.state_root = B256::repeat_byte(9);
    for i in INVALID..SIDE {
        side[i].header.parent_hash = side[i - 1].header.hash();
    }
    let rpc = rpc_of(client, "ima-c");
    let (status, id) = rpc
        .forkchoice_status(head, B256::ZERO, B256::ZERO, Some(attrs_at(500)))
        .unwrap();
    assert!(matches!(status, EngineStatus::Valid { .. }), "{status:?}");
    let id = id.expect("a payload build on the canonical head");
    let p8 = side[INVALID - 2].header.hash();
    for (n, b) in side.iter().enumerate().map(|(i, b)| (i + 1, b)) {
        let hash = b.header.hash();
        let np = rpc
            .new_payload_status(as_new_payload(b, Some(vec![])))
            .unwrap();
        let (fcu, _) = rpc
            .forkchoice_status(hash, B256::ZERO, B256::ZERO, None)
            .unwrap();
        match n.cmp(&INVALID) {
            std::cmp::Ordering::Less => {
                assert!(
                    matches!(np, EngineStatus::Valid { latest_valid } if latest_valid == hash),
                    "P{n}: {np:?}"
                );
                assert!(
                    matches!(fcu, EngineStatus::Valid { latest_valid } if latest_valid == hash),
                    "P{n}: {fcu:?}"
                );
                assert_eq!(rpc.core.head().1, hash, "P{n} is the head");
            }
            std::cmp::Ordering::Equal => {
                assert!(
                    matches!(&np, EngineStatus::Invalid { latest_valid: Some(v), .. } if *v == p8),
                    "P{n}: {np:?}"
                );
                assert_eq!(rpc.core.head().1, p8, "the head stays on P8");
            }
            std::cmp::Ordering::Greater => match np {
                EngineStatus::Accepted | EngineStatus::Syncing => {}
                EngineStatus::Invalid { latest_valid, .. } => assert_eq!(latest_valid, Some(p8)),
                other => panic!("P{n}: {other:?}"),
            },
        }
    }
    let (status, _) = rpc
        .forkchoice_status(head, B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert!(
        matches!(status, EngineStatus::Valid { latest_valid } if latest_valid == head),
        "{status:?}"
    );
    assert_eq!(rpc.core.head().1, head);
    let built = rpc.builder.get(id).unwrap();
    assert_eq!(built.header.parent_hash, head);
    let np = rpc
        .new_payload_status(as_new_payload(&built, Some(vec![])))
        .unwrap();
    assert!(matches!(np, EngineStatus::Valid { .. }), "{np:?}");
}

/// `newPayload` on a Cancun chain: block hash, versioned hashes, unknown parent, a bad state
/// root, a valid payload that does not move the head, and `forkchoiceUpdated` adopting it.
/// A missing parent state is ACCEPTED. A Prague requests-hash mismatch is INVALID with the parent.
#[test]
fn new_payload_status_paths_cover_hash_blobs_syncing_invalid_and_valid() {
    use xone_sync::chain::insert::InsertError;
    use xone_sync::executor::ExecError;

    let st = eth_chain("np-status", &[], 6);
    let genesis = st.core.head().1;
    let (_, built) = engine_build_payload(&st, genesis, attrs()).unwrap();
    let rpc = rpc_of(st, "np-status");

    let mut bad_hash = as_new_payload(&built, Some(vec![]));
    bad_hash.claimed_hash = B256::repeat_byte(1);
    match rpc.new_payload_status(bad_hash).unwrap() {
        EngineStatus::Invalid {
            latest_valid,
            error,
        } => {
            assert!(latest_valid.is_none(), "{error}");
            assert_eq!(error, "blockhash mismatch");
        }
        other => panic!("{other:?}"),
    }

    let mut bad_blobs = as_new_payload(&built, Some(vec![B256::repeat_byte(9)]));
    bad_blobs.claimed_hash = bad_blobs.header.hash();
    match rpc.new_payload_status(bad_blobs).unwrap() {
        EngineStatus::Invalid {
            latest_valid,
            error,
        } => {
            assert!(latest_valid.is_none());
            assert_eq!(error, "invalid versioned hashes");
        }
        other => panic!("{other:?}"),
    }

    let mut orphan = built.clone();
    orphan.header.parent_hash = B256::repeat_byte(7);
    let orphan = as_new_payload(&orphan, Some(vec![]));
    assert!(matches!(
        rpc.new_payload_status(orphan).unwrap(),
        EngineStatus::Syncing
    ));

    let mut bad_root = built.clone();
    bad_root.header.state_root = B256::repeat_byte(9);
    match rpc
        .new_payload_status(as_new_payload(&bad_root, Some(vec![])))
        .unwrap()
    {
        EngineStatus::Invalid {
            latest_valid,
            error,
        } => {
            assert_eq!(latest_valid, Some(genesis), "{error}");
            assert!(error.contains("state root"), "{error}");
        }
        other => panic!("{other:?}"),
    }

    let accepted = super::super::core::CoreError::Insert {
        number: 1,
        error: InsertError::Exec(ExecError::Failed("no state view for the parent".into())),
    };
    assert!(matches!(
        engine_insert_status(&rpc.core, genesis, &accepted).unwrap(),
        EngineStatus::Accepted
    ));

    assert_eq!(rpc.core.head().1, genesis);
    let hash = built.header.hash();
    match rpc
        .new_payload_status(as_new_payload(&built, Some(vec![])))
        .unwrap()
    {
        EngineStatus::Valid { latest_valid } => assert_eq!(latest_valid, hash),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        rpc.core.head().1,
        genesis,
        "newPayload does not move the head"
    );
    match rpc
        .new_payload_status(as_new_payload(&built, Some(vec![])))
        .unwrap()
    {
        EngineStatus::Valid { latest_valid } => assert_eq!(latest_valid, hash),
        other => panic!("a payload that already ran: {other:?}"),
    }
    let (status, id) = rpc
        .forkchoice_status(hash, B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert!(matches!(status, EngineStatus::Valid { latest_valid } if latest_valid == hash));
    assert!(id.is_none());
    assert_eq!(rpc.core.head().1, hash);

    // EIP-7685: executed requests that do not match the header are INVALID, and
    // `latestValidHash` is the parent. A Prague devnet genesis without the system
    // contracts cannot build that block; this is the status the insert maps.
    let requests = super::super::core::CoreError::Insert {
        number: 1,
        error: InsertError::RequestsHash {
            header: Some(B256::repeat_byte(4)),
            executed: Some(B256::repeat_byte(5)),
        },
    };
    match engine_insert_status(&rpc.core, genesis, &requests).unwrap() {
        EngineStatus::Invalid {
            latest_valid,
            error,
        } => {
            assert_eq!(latest_valid, Some(genesis));
            assert!(error.contains("requests hash"), "{error}");
        }
        other => panic!("{other:?}"),
    }
}

/// `eth_getProof` and `eth_getMultiProof` on the in-memory state at every block of the window
/// prove from the head trie with the later changesets undone: N calls at N blocks copy the state
/// zero times and hold no view, and each proof is the one a whole-state build at that block gives.
#[test]
fn proofs_at_varying_blocks_copy_no_state() {
    use xone_rpc::api::StateApi;
    let (core, _json, _) = eth_disk_chain("proof-no-copy", 3);
    let (_, a) = key(1);
    let rpc = RpcState::new(core.clone());
    let slots = [B256::ZERO, B256::with_last_byte(1), B256::with_last_byte(2)];
    let targets = [(a, vec![]), (STORE_AT, slots.to_vec()), (FEE_TO, vec![])];
    let blocks: Vec<B256> = (0..=3)
        .map(|n| core.chain.with_store(|s| s.canonical_hash(n)).unwrap())
        .collect();
    let copies = || core.chain.with_store(|s| s.state_copies());
    let before = copies();
    let mut got = vec![];
    for &h in blocks.iter().chain(blocks.iter().rev()) {
        let p = rpc
            .get_proof(h, STORE_AT, &slots, &Default::default())
            .unwrap();
        let m = rpc
            .get_multi_proof(h, &targets, &Default::default())
            .unwrap();
        assert_eq!(m[1], (STORE_AT, p.clone()));
        got.push((h, m));
    }
    assert_eq!(copies(), before, "proofs at varying blocks copy no state");
    assert!(core.held_state_view().is_none(), "and hold no view");
    for (h, m) in got {
        let root = root_of(&core, h);
        let rows = core.chain.with_store(|s| s.state_rows(h)).unwrap();
        for (addr, p) in m {
            let want_slots = if addr == STORE_AT { &slots[..] } else { &[] };
            let want = xone_state::trie::account_and_storage_proofs(
                rows.accounts.clone(),
                rows.storage.clone(),
                root,
                addr,
                want_slots,
            )
            .unwrap();
            assert_eq!(p, want, "proof of {addr} at {h}");
        }
    }
}

/// The shared state view is dropped once the head moves its block out of the state window: an
/// idle node does not keep a second state copy.
#[test]
fn the_state_view_is_released_when_its_block_leaves_the_window() {
    let json = genesis(&[], 6);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let dir = std::env::temp_dir().join(format!("xone-builder-view-out-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let opts = super::super::core::Opts {
        retention: 4,
        ..Default::default()
    };
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let core = Arc::new(Core::open_opts(spec, &g, &dir.join("xone"), 0, opts).unwrap());
    let st = EngineBuilder::new(
        core.clone(),
        Arc::new(PoolShared::new(core.clone()).unwrap()),
        super::super::producer::GasTargets::new(60_000_000, None),
        Bytes::from_static(b"xone-test"),
    );
    let (_, head) = core.head();
    let root = core
        .chain
        .with_store(|s| s.header(head))
        .unwrap()
        .state_root;
    core.state_view(head, root).unwrap();
    extend(&st, 3);
    assert!(
        core.held_state_view().is_some(),
        "kept while its block is in the window"
    );
    let (_, b) = engine_build_payload(&st, core.head().1, attrs_at(20)).unwrap();
    let h = store(&st, &b);
    core.engine_set_canonical(h, super::super::core::now())
        .unwrap();
    assert!(
        core.held_state_view().is_none(),
        "dropped once its block left the window"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// Another task holds the shared view lock across an import: the import does not wait for
/// it. The prune after it leaves the view to a later import, which drops it once the lock is free.
#[test]
fn an_import_does_not_wait_for_a_held_view_lock() {
    let json = genesis(&[], 6);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let dir = std::env::temp_dir().join(format!("xone-builder-view-held-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let opts = super::super::core::Opts {
        retention: 4,
        ..Default::default()
    };
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let core = Arc::new(Core::open_opts(spec, &g, &dir.join("xone"), 0, opts).unwrap());
    let st = EngineBuilder::new(
        core.clone(),
        Arc::new(PoolShared::new(core.clone()).unwrap()),
        super::super::producer::GasTargets::new(60_000_000, None),
        Bytes::from_static(b"xone-test"),
    );
    let (_, head) = core.head();
    let root = core
        .chain
        .with_store(|s| s.header(head))
        .unwrap()
        .state_root;
    core.state_view(head, root).unwrap();
    extend(&st, 3);
    let (_, b) = engine_build_payload(&st, core.head().1, attrs_at(20)).unwrap();
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let c = core.clone();
    // the holder lets go when told, or after 3 s
    let holder = std::thread::spawn(move || {
        c.with_view_lock(|| {
            locked_tx.send(()).unwrap();
            release_rx
                .recv_timeout(std::time::Duration::from_secs(3))
                .is_ok()
        })
    });
    locked_rx.recv().unwrap();
    let t = std::time::Instant::now();
    let h = store(&st, &b);
    core.engine_set_canonical(h, super::super::core::now())
        .unwrap();
    let took = t.elapsed();
    release_tx.send(()).unwrap();
    assert!(
        holder.join().unwrap(),
        "the import returned while the view lock was held"
    );
    assert!(
        took < std::time::Duration::from_secs(1),
        "import took {took:?}"
    );
    assert_eq!(core.head().1, h);
    assert!(
        core.held_state_view().is_some(),
        "the view out of the window is left to a later import"
    );
    let (_, b) = engine_build_payload(&st, h, attrs_at(21)).unwrap();
    let h = store(&st, &b);
    core.engine_set_canonical(h, super::super::core::now())
        .unwrap();
    assert!(
        core.held_state_view().is_none(),
        "dropped by the next import once the lock is free"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A reader holds the store lock: the prune and freeze after an import do not wait for
/// the write lock, they leave the round to the next import, which runs it once the lock is free.
#[test]
fn the_prune_after_an_import_does_not_wait_for_the_store_lock() {
    let st = eth_chain("prune-store-held", &[], 6);
    let core = st.core.clone();
    extend(&st, 2);
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let c = core.clone();
    let holder = std::thread::spawn(move || {
        c.chain.with_store(|_| {
            locked_tx.send(()).unwrap();
            release_rx
                .recv_timeout(std::time::Duration::from_secs(3))
                .is_ok()
        })
    });
    locked_rx.recv().unwrap();
    let t = std::time::Instant::now();
    let busy = core.prune_and_freeze();
    let took = t.elapsed();
    release_tx.send(()).unwrap();
    assert!(
        holder.join().unwrap(),
        "the prune returned while the store was held"
    );
    assert!(
        took < std::time::Duration::from_secs(1),
        "prune took {took:?}"
    );
    assert_eq!(busy, Some("prune budget"), "left to the next import");
    assert_eq!(core.prune_and_freeze(), None, "runs once the lock is free");
    // and an import after it runs its own round
    let (_, b) = engine_build_payload(&st, core.head().1, attrs_at(20)).unwrap();
    let h = store(&st, &b);
    core.engine_set_canonical(h, super::super::core::now())
        .unwrap();
    assert_eq!(core.head().1, h);
    assert_eq!(core.prune_and_freeze(), None);
}

/// A freeze round runs off the store lock (acceptance 1): it picks a chunk and starts its build on a
/// thread, and publishes a build that finished in a later round. An inline freeze would have frozen every
/// closed chunk below the floor under the lock in the first round. Later rounds finish the rest, and each
/// chunk ends frozen with no tmp file left.
#[test]
fn a_freeze_round_starts_one_build_and_later_rounds_finish_the_rest() {
    let (st, dir) = chunked_chain("freeze-off-lock");
    let core = st.core.clone();
    extend(&st, 8);
    let floor = core.head().0;
    let (v1, v2, _) = chunk_files(dir.path());
    assert!(v2 == 0 && v1 > 18, "closed chunks wait: {v1} v1, {v2} v2");
    assert_eq!(core.freeze_round(floor), None);
    let state = core.freeze_state();
    assert!(
        state.running.is_some() || state.built.is_some(),
        "a build was started"
    );
    let (v1_after, v2_after, _) = chunk_files(dir.path());
    assert!(
        v1_after == v1 && v2_after <= 1,
        "one build and no publish: {v1_after} v1, {v2_after} v2"
    );
    settle_freeze(&core, dir.path());
    let (v1_left, v2_made, tmp) = chunk_files(dir.path());
    assert!(
        v2_made >= 18,
        "closed chunks froze in later rounds: {v2_made}"
    );
    assert!(
        v1_left <= 6,
        "a frozen chunk has no v1 file: {v1_left} left"
    );
    assert_eq!(tmp, 0);
    assert!(core.freeze_state().skip.is_empty());
    // and an import goes on over the frozen chunks
    import_later(&st);
    assert_eq!(core.head().0, 9);
}

/// A build that finished while the store was busy is kept for the next round, and a round that finds the
/// store busy returns at once (acceptance 1: a slow lock holder does not delay the import).
#[test]
fn a_finished_build_waits_for_the_store_lock_and_is_published_by_the_next_round() {
    let (st, dir) = chunked_chain("freeze-busy");
    let core = st.core.clone();
    extend(&st, 6);
    let floor = core.head().0;
    let waiting = finished_build(&core, floor);
    let (v1, _, _) = chunk_files(dir.path());
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let c = core.clone();
    let holder = std::thread::spawn(move || {
        c.chain.with_store(|_| {
            locked_tx.send(()).unwrap();
            release_rx
                .recv_timeout(std::time::Duration::from_secs(3))
                .is_ok()
        })
    });
    locked_rx.recv().unwrap();
    let t = std::time::Instant::now();
    let busy = core.freeze_round(floor);
    let took = t.elapsed();
    release_tx.send(()).unwrap();
    assert!(holder.join().unwrap());
    assert!(
        took < std::time::Duration::from_secs(1),
        "round took {took:?}"
    );
    assert_eq!(busy, Some("freeze publish"));
    assert_eq!(
        core.freeze_state().built,
        Some(waiting),
        "kept, not dropped"
    );
    assert_eq!(
        chunk_files(dir.path()).0,
        v1,
        "nothing published while the store was held"
    );
    assert_eq!(core.freeze_round(floor), None);
    assert_eq!(
        chunk_files(dir.path()).0,
        v1 - 1,
        "published once the lock was free: its v1 file is gone"
    );
    assert_ne!(core.freeze_state().built, Some(waiting));
}

/// A chunk whose build fails is put on the skip list and not picked again, and the chunks after it
/// are frozen; the store goes on.
#[test]
fn a_chunk_that_fails_to_freeze_is_skipped_and_the_rest_are_frozen() {
    let (st, dir) = chunked_chain("freeze-skip");
    let core = st.core.clone();
    extend(&st, 6);
    // the first receipts chunk: cut to its header, which no build can freeze
    let seg = dir.path().join("xone/static/receipts");
    let mut files: Vec<_> = std::fs::read_dir(&seg)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".seg"))
        .collect();
    files.sort();
    let victim = files.first().expect("a closed receipts chunk").clone();
    let chunk: u64 = victim.trim_end_matches(".seg").parse().unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(seg.join(&victim))
        .unwrap()
        .set_len(20)
        .unwrap();
    settle_freeze(&core, dir.path());
    assert_eq!(core.freeze_state().skip, vec![(Segment::Receipts, chunk)]);
    assert!(seg.join(&victim).exists() && !seg.join(format!("{victim}.v2")).exists());
    assert!(chunk_files(dir.path()).1 >= 12, "the other chunks froze");
    import_later(&st);
    assert_eq!(core.head().0, 7, "the store went on");
}

/// The waiting freeze (`xone db compact-history`) publishes or drops the build an import left, and no v2 file of a
/// chunk that is gone stays behind.
#[test]
fn the_waiting_freeze_drops_the_build_of_a_chunk_that_is_gone() {
    let (st, dir) = chunked_chain("freeze-wait");
    let core = st.core.clone();
    extend(&st, 6);
    let floor = core.head().0;
    let (s, chunk) = finished_build(&core, floor);
    let name = match s {
        Segment::Headers => "headers",
        Segment::Bodies => "bodies",
        Segment::Receipts => "receipts",
    };
    let v1 = dir
        .path()
        .join(format!("xone/static/{name}/{chunk:010}.seg"));
    let v2 = dir
        .path()
        .join(format!("xone/static/{name}/{chunk:010}.seg.v2"));
    assert!(v1.exists() && v2.exists());
    std::fs::remove_file(&v1).unwrap();
    core.freeze_history_to(floor).unwrap();
    let state = core.freeze_state();
    assert!(state.running.is_none() && state.built.is_none());
    assert!(
        !v2.exists(),
        "the v2 file of a removed chunk is left behind"
    );
    let (v1_left, v2_made, tmp) = chunk_files(dir.path());
    assert_eq!(tmp, 0);
    assert!(v2_made >= 12 && v1_left <= 6, "{v1_left} v1, {v2_made} v2");
}

/// Dropping the core stops the build that is running and waits for it: no tmp file stays, and the stop flag
/// that ends the build is set.
#[test]
fn dropping_the_core_stops_the_running_build() {
    let (st, dir) = chunked_chain("freeze-drop");
    let core = st.core.clone();
    extend(&st, 6);
    core.freeze_round(core.head().0);
    let state = core.freeze_state();
    assert!(state.running.is_some() || state.built.is_some());
    assert!(!state.stop.load(std::sync::atomic::Ordering::Relaxed));
    drop(core);
    drop(st);
    assert!(
        state.stop.load(std::sync::atomic::Ordering::Relaxed),
        "the core was dropped"
    );
    assert_eq!(
        chunk_files(dir.path()).2,
        0,
        "a stopped build leaves no tmp file"
    );
}

/// The waiting freeze counts as joining until its round under the store lock is done, not only while it
/// joins the build an import left: a round after an import that finds the store free in between starts no
/// build that would write the tmp file of the inline freeze. The count is back to zero after the round.
#[test]
fn the_waiting_freeze_holds_joining_through_its_store_lock_round() {
    let (st, _dir) = chunked_chain("freeze-joining");
    let core = st.core.clone();
    extend(&st, 6);
    let floor = core.head().0;
    core.freeze_round(floor);
    assert!(core.freeze_state().running.is_some() || core.freeze_state().built.is_some());
    let (locked_tx, locked_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let c = core.clone();
    let holder = std::thread::spawn(move || {
        c.chain.with_store(|_| {
            locked_tx.send(()).unwrap();
            release_rx
                .recv_timeout(std::time::Duration::from_secs(10))
                .is_ok()
        })
    });
    locked_rx.recv().unwrap();
    let c = core.clone();
    let waiting = std::thread::spawn(move || c.freeze_history_to(floor));
    // the waiting freeze joins the build with no lock held, then waits for the store lock
    let t = std::time::Instant::now();
    let mut seen = false;
    while t.elapsed() < std::time::Duration::from_secs(5) {
        let s = core.freeze_state();
        if s.running.is_none() && s.built.is_none() && s.joining == 1 {
            seen = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    // still joining while it waits: a round now starts no build
    std::thread::sleep(std::time::Duration::from_millis(50));
    let s = core.freeze_state();
    release_tx.send(()).unwrap();
    assert!(holder.join().unwrap());
    waiting.join().unwrap().unwrap();
    assert!(seen, "the build was joined");
    assert_eq!(s.joining, 1, "joining is held until the store lock round");
    assert!(s.running.is_none(), "no build started while it waits");
    assert_eq!(core.freeze_state().joining, 0, "joining is released");
    assert_eq!(core.freeze_round(floor), None);
}

/// `Drop` waits for the running build: the build thread has exited when the core is gone, not only been
/// told to stop. The build is held at its start, so it is still running when the core is dropped.
#[test]
fn dropping_the_core_waits_for_the_build_thread_to_exit() {
    let (st, dir) = chunked_chain("freeze-drop-wait");
    let core = st.core.clone();
    extend(&st, 6);
    let delay = std::time::Duration::from_millis(400);
    core.delay_freeze_builds(delay);
    core.freeze_round(core.head().0);
    let state = core.freeze_state();
    assert!(state.running.is_some(), "a build runs");
    // the freezer, the build thread and this test hold the stop flag
    assert_eq!(std::sync::Arc::strong_count(&state.stop), 3);
    let t = std::time::Instant::now();
    drop(core);
    drop(st);
    let took = t.elapsed();
    assert_eq!(
        std::sync::Arc::strong_count(&state.stop),
        1,
        "the build thread has exited"
    );
    assert!(took >= delay / 2, "drop returned after {took:?}");
    assert!(state.stop.load(std::sync::atomic::Ordering::Relaxed));
    assert_eq!(chunk_files(dir.path()).2, 0, "no tmp file stays");
}

/// A state copy is built outside the view lock: while one build waits on the store, the held
/// view can still be read (builds at other blocks queue on `state_view_build`, not on this lock).
#[test]
fn a_state_view_build_does_not_hold_the_view_lock() {
    let core = eth_chain("view-lock", &[], 6).core.clone();
    let (_, head) = core.head();
    let root = core
        .chain
        .with_store(|s| s.header(head))
        .unwrap()
        .state_root;
    let (tx, rx) = std::sync::mpsc::channel();
    let builder = core.chain.with_store_mut(|_| {
        // the build blocks on the store read held here
        let c = core.clone();
        let builder = std::thread::spawn(move || c.state_view(head, root).map(|_| ()));
        std::thread::sleep(std::time::Duration::from_millis(200));
        let c = core.clone();
        std::thread::spawn(move || tx.send(c.held_state_view().is_none()).unwrap());
        assert_eq!(
            rx.recv_timeout(std::time::Duration::from_secs(5)),
            Ok(true),
            "the view lock is free while a build waits on the store"
        );
        builder
    });
    builder.join().unwrap().unwrap();
    assert!(core.held_state_view().is_some());
}

/// The pending execution reads the store, then the history, like `with_block`: while the
/// store is held for writing, it waits with no history guard, so the history writer of an import is
/// not blocked by a reader that itself waits on the store (a deadlock with a queued store writer).
#[test]
fn the_pending_execution_takes_the_store_before_the_history() {
    let core = eth_chain("pending-order", &[], 6).core.clone();
    let parent = core.chain.with_store(|s| s.header(core.head().1)).unwrap();
    let mut header = parent.clone();
    header.parent_hash = parent.hash();
    header.number += 1;
    header.timestamp += 1;
    header.gas_used = 0;
    let body = xone_consensus::verify::Body {
        transactions: vec![],
        uncles: vec![],
        withdrawals: core.spec.amsterdam.is_active(header.number).then(Vec::new),
    };
    let run = core.chain.with_store_mut(|_| {
        let c = core.clone();
        let run = std::thread::spawn(move || {
            super::super::pending::execute_on(&c, &parent, &header, header.coinbase, &body).is_ok()
        });
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(
            core.hist.inner.try_write().is_ok(),
            "the pending execution held the history while it waited on the store"
        );
        run
    });
    assert!(run.join().unwrap());
}

/// The head checkpoint waits on the store with no history guard, like the pending
/// execution above.
#[test]
fn the_head_checkpoint_takes_the_store_before_the_history() {
    let chain = eth_chain("ckpt-order", &[], 6);
    let (_, b1) = engine_build_payload(&chain, chain.core.head().1, attrs()).unwrap();
    let h1 = store(&chain, &b1);
    chain
        .core
        .engine_set_canonical(h1, super::super::core::now())
        .unwrap();
    let core = chain.core.clone();
    let run = core.chain.with_store_mut(|_| {
        let c = core.clone();
        let run = std::thread::spawn(move || c.checkpoint().map_err(|e| e.to_string()));
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert!(
            core.hist.inner.try_write().is_ok(),
            "the head checkpoint held the history while it waited on the store"
        );
        run
    });
    assert_eq!(run.join().unwrap(), Ok(Some(1)));
}

/// two blocks on `genesis` from a producer chain, for a follower to import
fn two_blocks(tag: &str) -> (B256, EngineBuilt, EngineBuilt) {
    let producer = eth_chain(tag, &[], 6);
    let genesis = producer.core.head().1;
    let (_, b1) = engine_build_payload(&producer, genesis, attrs()).unwrap();
    let h1 = store(&producer, &b1);
    producer
        .core
        .engine_set_canonical(h1, super::super::core::now())
        .unwrap();
    let (_, b2) = engine_build_payload(&producer, h1, attrs_at(13)).unwrap();
    (genesis, b1, b2)
}

fn follower_rpc(tag: &str, gate: crate::diskguard::ImportGate) -> RpcChain {
    let st = eth_chain(tag, &[], 6);
    let core = st.core.clone();
    RpcChain {
        core: core.clone(),
        progress: Arc::new(Progress::default()),
        peers: xone_net::peers::Peers::new(
            xone_net::peers::Config::new(tag, core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0,
        pool: Arc::new(PoolShared::new(core).unwrap()),
        mining: super::super::producer::MiningCtl::new(None, gate),
        engine_choice: Mutex::new((None, None)),
        engine_invalid: Mutex::new(InvalidTips::default()),
        last_state_size: Mutex::new(None),
        builder: st,
    }
}

/// a closed import gate (disk guard) holds newPayload: SYNCING, nothing written;
/// once it reopens the same payload imports.
#[test]
fn a_closed_gate_holds_new_payload_until_it_reopens() {
    let (_, b1, _) = two_blocks("gate-np-a");
    let gate = crate::diskguard::ImportGate::default();
    let rpc = follower_rpc("gate-np-b", gate.clone());
    let core = rpc.core.clone();
    core.set_engine_limits(
        gate.clone(),
        None,
        Arc::new(crate::syncstop::Halt::default()),
    );
    let h1 = b1.header.hash();
    gate.set(true);
    let err = core
        .engine_store_new_payload(b1.header.clone(), body_of(&b1), super::super::core::now())
        .unwrap_err();
    assert!(matches!(
        engine_insert_status(&core, b1.header.parent_hash, &err),
        Ok(EngineStatus::Syncing)
    ));
    assert!(!core.engine_has_block(h1), "a held payload was written");
    gate.set(false);
    core.engine_store_new_payload(b1.header.clone(), body_of(&b1), super::super::core::now())
        .unwrap();
    assert!(core.engine_is_executed(h1));
}

/// `admin_pauseBlockProcessing` on a CL-driven node: forkchoiceUpdated answers SYNCING
/// with no payload id and the head stays; after the resume it moves.
#[test]
fn an_admin_pause_holds_forkchoice_and_the_backfill() {
    let (genesis, b1, b2) = two_blocks("pause-fcu-a");
    let gate = crate::diskguard::ImportGate::default();
    let rpc = follower_rpc("pause-fcu-b", gate.clone());
    let core = rpc.core.clone();
    core.set_engine_limits(gate, None, Arc::new(crate::syncstop::Halt::default()));
    let h1 = b1.header.hash();
    core.engine_store_payload(b1.header.clone(), body_of(&b1), super::super::core::now())
        .unwrap();
    rpc.mining.set_processing_paused(true);
    let (status, id) = rpc
        .forkchoice_status(h1, B256::ZERO, B256::ZERO, Some(attrs_at(13)))
        .unwrap();
    assert!(matches!(status, EngineStatus::Syncing), "{status:?}");
    assert!(id.is_none());
    assert_eq!(core.head().1, genesis);
    // the backfill does not execute while paused
    let run = vec![(b2.header.clone(), body_of(&b2))];
    assert_eq!(
        crate::services::engine_sync::execute_run_for_test(&core, run.clone()),
        Ok(0)
    );
    assert!(!core.engine_has_block(b2.header.hash()));
    rpc.mining.set_processing_paused(false);
    let (status, _) = rpc
        .forkchoice_status(h1, B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert!(matches!(status, EngineStatus::Valid { .. }), "{status:?}");
    assert_eq!(core.head().1, h1);
    assert_eq!(
        crate::services::engine_sync::execute_run_for_test(&core, run),
        Ok(1)
    );
    assert_eq!(core.head().1, b2.header.hash());
}

/// `--halt.block 1` on the Engine API path. Block 2 arriving while block 1 is only a
/// side payload is refused without marking the halt reached (that mark stops the node, exit 6,
/// and `xone upgrade run` reads it as "halt reached"); the forkchoice that makes 1 the head
/// does, with the head at 1.
#[test]
fn halt_block_stops_engine_import_at_the_block() {
    let (genesis, b1, b2) = two_blocks("halt-eng-a");
    let gate = crate::diskguard::ImportGate::default();
    let rpc = follower_rpc("halt-eng-b", gate.clone());
    let core = rpc.core.clone();
    let halt = Arc::new(crate::syncstop::Halt::new(Some(1), None));
    core.set_engine_limits(gate, None, halt.clone());
    core.engine_store_new_payload(b1.header.clone(), body_of(&b1), super::super::core::now())
        .unwrap();
    let err = core
        .engine_store_new_payload(b2.header.clone(), body_of(&b2), super::super::core::now())
        .unwrap_err();
    assert!(matches!(
        engine_insert_status(&core, b1.header.hash(), &err),
        Ok(EngineStatus::Syncing)
    ));
    assert!(!core.engine_has_block(b2.header.hash()));
    assert_eq!(core.head().1, genesis);
    assert!(
        !halt.done(0, 0),
        "a block past the halt on a side parent stopped the node below the halt"
    );
    // forkchoice to 2: 1 is committed, 2 is not (held, stashed), the halt is reached at 1
    let (status, _) = rpc
        .forkchoice_status(b2.header.hash(), B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert!(matches!(status, EngineStatus::Syncing), "{status:?}");
    let (status, _) = rpc
        .forkchoice_status(b1.header.hash(), B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert!(matches!(status, EngineStatus::Valid { .. }), "{status:?}");
    assert_eq!(core.head(), (1, b1.header.hash()));
    assert!(core
        .engine_store_new_payload(b2.header.clone(), body_of(&b2), super::super::core::now())
        .is_err());
    assert!(halt.done(1, b1.header.timestamp));
    assert!(!core.engine_has_block(b2.header.hash()));

    // block 2 stored before the halt applied: the forkchoice walk commits up to the halt
    let rpc = follower_rpc("halt-eng-c", crate::diskguard::ImportGate::default());
    let core = rpc.core.clone();
    for b in [&b1, &b2] {
        core.engine_store_payload(b.header.clone(), body_of(b), super::super::core::now())
            .unwrap();
    }
    core.set_engine_limits(
        Default::default(),
        None,
        Arc::new(crate::syncstop::Halt::new(Some(1), None)),
    );
    let (status, _) = rpc
        .forkchoice_status(b2.header.hash(), B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert!(matches!(status, EngineStatus::Syncing), "{status:?}");
    assert_eq!(core.head(), (1, b1.header.hash()));
}

/// `--halt.time` at block 2's time: block 1 imports, block 2 does not.
#[test]
fn halt_time_stops_engine_import_at_the_time() {
    let (_, b1, b2) = two_blocks("halt-time-a");
    let rpc = follower_rpc("halt-time-b", Default::default());
    let core = rpc.core.clone();
    let halt = Arc::new(crate::syncstop::Halt::new(None, Some(b2.header.timestamp)));
    core.set_engine_limits(Default::default(), None, halt.clone());
    core.engine_store_new_payload(b1.header.clone(), body_of(&b1), super::super::core::now())
        .unwrap();
    rpc.forkchoice_status(b1.header.hash(), B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert_eq!(core.head().1, b1.header.hash());
    assert!(matches!(
        core.engine_store_new_payload(b2.header.clone(), body_of(&b2), super::super::core::now()),
        Err(super::super::core::CoreError::Held)
    ));
    assert!(!core.engine_has_block(b2.header.hash()));
    assert!(halt.done(1, b1.header.timestamp));
}

/// `--synctarget` = block 1: once 1 is canonical nothing above it imports.
#[test]
fn synctarget_stops_engine_import_above_the_target() {
    let (_, b1, b2) = two_blocks("target-eng-a");
    let rpc = follower_rpc("target-eng-b", Default::default());
    let core = rpc.core.clone();
    core.set_engine_limits(
        Default::default(),
        Some(b1.header.hash()),
        Arc::new(crate::syncstop::Halt::default()),
    );
    for b in [&b1, &b2] {
        core.engine_store_new_payload(b.header.clone(), body_of(b), super::super::core::now())
            .unwrap();
    }
    rpc.forkchoice_status(b1.header.hash(), B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert_eq!(core.head().1, b1.header.hash());
    let (status, _) = rpc
        .forkchoice_status(b2.header.hash(), B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert!(matches!(status, EngineStatus::Syncing), "{status:?}");
    assert_eq!(core.head().1, b1.header.hash());
}

/// a node with no peer (devnet, Hive) recovers a payload held while the gate was
/// closed: it is stashed, and after the reopen the forkchoice backfill executes it from the
/// stash, with nothing asked of a peer.
#[test]
fn a_held_payload_is_recovered_without_peers_after_the_reopen() {
    let (_, b1, _) = two_blocks("held-peerless-a");
    let gate = crate::diskguard::ImportGate::default();
    let rpc = follower_rpc("held-peerless-b", gate.clone());
    let core = rpc.core.clone();
    core.set_engine_limits(
        gate.clone(),
        None,
        Arc::new(crate::syncstop::Halt::default()),
    );
    let h1 = b1.header.hash();
    gate.set(true);
    assert!(core
        .engine_store_new_payload(b1.header.clone(), body_of(&b1), super::super::core::now())
        .is_err());
    gate.set(false);
    // the consensus client does not send the payload again, only its forkchoice
    let (status, _) = rpc
        .forkchoice_status(h1, B256::ZERO, B256::ZERO, None)
        .unwrap();
    assert!(matches!(status, EngineStatus::Syncing), "{status:?}");
    let mut bf = crate::services::engine_sync::BackfillForTest::new(&core);
    for _ in 0..50 {
        if core.engine_has_block(h1) {
            break;
        }
        let _ = bf.step(
            &core,
            |_| panic!("asked a peer for headers"),
            |_| panic!("asked a peer for a body"),
        );
    }
    assert!(core.engine_has_block(h1));
    assert_eq!(core.head().1, h1);
}

/// a state copy waits while another is being built, so `eth_getProof` calls that
/// vary the block build one copy at a time instead of one each in parallel.
#[test]
fn state_view_builds_run_one_at_a_time() {
    let core = eth_chain("view-build", &[], 6).core.clone();
    let (_, head) = core.head();
    let root = core
        .chain
        .with_store(|s| s.header(head))
        .unwrap()
        .state_root;
    let building = core.state_view_build.lock().unwrap();
    let c = core.clone();
    let builder = std::thread::spawn(move || c.state_view(head, root).map(|_| ()));
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(
        !builder.is_finished(),
        "a second build ran beside the first"
    );
    drop(building);
    builder.join().unwrap().unwrap();
    // a later call at the same block shares the built view and takes no build turn
    let _building = core.state_view_build.lock().unwrap();
    let (_, held) = core.held_state_view().unwrap();
    assert!(Arc::ptr_eq(&held, &core.state_view(head, root).unwrap()));
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(8))]

    /// Property: at any block of the chain and under either view cap, a state copy
    /// that is not held waits for the build turn instead of building beside the running build.
    #[test]
    fn a_state_view_at_any_block_waits_for_the_build_turn(
        extra in 0u64..3,
        pick in 0usize..4,
        capped in proptest::bool::ANY,
    ) {
        let st = eth_chain("prop-view-turn", &[], 6);
        let mut blocks = vec![st.core.head().1];
        blocks.extend(extend(&st, extra));
        let core = st.core.clone();
        core.set_proof_views_mb(if capped { 1024 } else { 0 });
        let at = blocks[pick % blocks.len()];
        let root = root_of(&core, at);
        let building = core.state_view_build.lock().unwrap();
        let c = core.clone();
        let builder = std::thread::spawn(move || c.state_view(at, root).map(|_| ()));
        std::thread::sleep(std::time::Duration::from_millis(100));
        proptest::prop_assert!(!builder.is_finished(), "a second build ran beside the first");
        drop(building);
        let _ = builder.join().unwrap();
    }

    /// Property: the XDPoS masternode list of any block of an Ethereum-rules chain
    /// (epoch 0) is an error, never a division by zero.
    #[test]
    fn masternodes_of_any_block_on_an_ethereum_chain_is_an_error(
        extra in 0u64..4,
        pick in 0usize..5,
    ) {
        let st = eth_chain("prop-masternodes", &[], 1);
        let mut blocks = vec![st.core.head().1];
        blocks.extend(extend(&st, extra));
        let c = RpcConsensus {
            core: st.core.clone(),
            bft_pool: Default::default(),
        };
        let at = blocks[pick % blocks.len()];
        proptest::prop_assert_eq!(c.masternodes(at).unwrap_err().message, "not an XDPoS chain");
    }
}

fn root_of(core: &Core, h: B256) -> B256 {
    core.chain.with_store(|s| s.header(h)).unwrap().state_root
}

/// `--rpc.proof-views-mb` above 0: proofs that alternate between blocks keep one view per
/// block, so a call back at an earlier block borrows its view instead of copying the state again.
#[test]
fn proof_views_under_a_cap_hold_several_blocks() {
    let st = eth_chain("proof-views-cap", &[], 6);
    let hs = extend(&st, 2);
    let core = st.core.clone();
    core.set_proof_views_mb(1024);
    let a = core.state_view(hs[0], root_of(&core, hs[0])).unwrap();
    let b = core.state_view(hs[1], root_of(&core, hs[1])).unwrap();
    assert!(!Arc::ptr_eq(&a, &b));
    assert!(
        Arc::ptr_eq(&a, &core.state_view(hs[0], root_of(&core, hs[0])).unwrap()),
        "a call back at the first block reuses its view"
    );
    assert_eq!(core.held_state_views(), vec![hs[1], hs[0]]);
}

/// A cancelled request builds no state copy: the cancel is seen after the build turn.
#[test]
fn a_cancelled_proof_builds_no_view() {
    let core = eth_chain("proof-view-cancel", &[], 6).core.clone();
    let (_, head) = core.head();
    let cancel = std::sync::atomic::AtomicBool::new(true);
    let e = core
        .state_view_cancel(head, root_of(&core, head), &cancel)
        .err();
    assert_eq!(e.as_deref(), Some("request cancelled"));
    assert!(core.held_state_view().is_none());
}

/// An archive core (retention 4) with 8 blocks on top of genesis.
fn archive_chain(name: &str) -> (Arc<Core>, EngineBuilder, Vec<B256>, std::path::PathBuf) {
    let json = genesis(&[], 6);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let dir = std::env::temp_dir().join(format!("xone-builder-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let opts = super::super::core::Opts {
        retention: 4,
        archive: true,
        ..Default::default()
    };
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let core = Arc::new(Core::open_opts(spec, &g, &dir.join("xone"), 0, opts).unwrap());
    let st = EngineBuilder::new(
        core.clone(),
        Arc::new(PoolShared::new(core.clone()).unwrap()),
        super::super::producer::GasTargets::new(60_000_000, None),
        Bytes::from_static(b"xone-test"),
    );
    let hs = extend(&st, 8);
    assert!(
        core.chain.with_store(|s| s.state_rows(hs[0])).is_err(),
        "below the window"
    );
    (core, st, hs, dir)
}

/// On an archive under `--rpc.proof-views-mb`, proofs at a block below the state window
/// prove from one held view of its history rows, also after the head advances (prune runs): a
/// repeat call does not rebuild the rows and walk them again.
#[test]
fn archive_proofs_below_the_window_reuse_one_view() {
    use xone_rpc::api::StateApi;
    let (core, st, hs, dir) = archive_chain("archive-view");
    core.set_proof_views_mb(1024);
    let old = hs[0];
    let rpc = RpcState::new(core.clone());
    let no = std::sync::atomic::AtomicBool::new(false);
    let p1 = rpc.get_proof(old, FEE_TO, &[], &no).unwrap();
    assert_eq!(keccak256(&p1.account_proof[0]), root_of(&core, old));
    let (h, v1) = core.held_state_view().expect("the archive view is held");
    assert_eq!(h, old);
    // one more block (prune runs on import); `extend` restarts its timestamps, so build it here
    let (_, b) = engine_build_payload(&st, core.head().1, attrs_at(100)).unwrap();
    let h = store(&st, &b);
    core.engine_set_canonical(h, super::super::core::now())
        .unwrap();
    assert_eq!(core.head().1, h);
    let p2 = rpc.get_proof(old, FEE_TO, &[], &no).unwrap();
    let m = rpc.get_multi_proof(old, &[(FEE_TO, vec![])], &no).unwrap();
    assert_eq!(p1, p2);
    assert_eq!(m, vec![(FEE_TO, p1)]);
    assert!(
        Arc::ptr_eq(&v1, &core.held_state_view().unwrap().1),
        "the view survives a head advance"
    );
    drop((rpc, st));
    let _ = std::fs::remove_dir_all(&dir);
}

/// Under a cap, a history view build does not take the in-window build turn, so a
/// slow history rebuild does not stall snap/1 and head proofs (nor the reverse).
#[test]
fn a_history_view_build_does_not_take_the_state_view_turn() {
    let (core, st, hs, dir) = archive_chain("history-build-turn");
    core.set_proof_views_mb(1024);
    let in_window = core.state_view_build.lock().unwrap();
    let c = core.clone();
    let old = hs[0];
    let header = core.chain.with_store(|s| s.header(old)).unwrap();
    let t = std::thread::spawn(move || {
        let no = std::sync::atomic::AtomicBool::new(false);
        c.history_view(header.number, old, header.state_root, &no)
            .map(|_| ())
    });
    let start = std::time::Instant::now();
    while !t.is_finished() && start.elapsed() < std::time::Duration::from_secs(10) {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let done = t.is_finished();
    drop(in_window);
    t.join().unwrap().unwrap();
    assert!(
        done,
        "the history build waited for the in-window build turn"
    );
    drop(st);
    let _ = std::fs::remove_dir_all(&dir);
}

/// With no cap (the default), a proof below the window on an archive builds its view per call
/// and leaves the shared in-window view (snap/1, head proofs) held.
#[test]
fn archive_proof_below_the_window_keeps_the_head_view_with_no_cap() {
    use xone_rpc::api::StateApi;
    let (core, st, hs, dir) = archive_chain("archive-nocap");
    let rpc = RpcState::new(core.clone());
    let no = std::sync::atomic::AtomicBool::new(false);
    let head = *hs.last().unwrap();
    core.state_view(head, root_of(&core, head)).unwrap();
    let (h, v) = core.held_state_view().expect("the head view is held");
    assert_eq!(h, head);
    let p = rpc.get_proof(hs[0], FEE_TO, &[], &no).unwrap();
    assert_eq!(keccak256(&p.account_proof[0]), root_of(&core, hs[0]));
    assert_eq!(core.held_state_views(), vec![head]);
    assert!(Arc::ptr_eq(&v, &core.held_state_view().unwrap().1));
    drop((rpc, st));
    let _ = std::fs::remove_dir_all(&dir);
}

proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig::with_cases(24))]

    /// Scripted-CL family: payload attributes on a known parent are refused with -38003
    /// (never -32602) exactly when the timestamp does not pass the parent's or a withdrawals or
    /// beacon root field is missing; otherwise a payload id is answered.
    #[test]
    fn invalid_payload_attributes_are_refused_with_38003(
        ts in 0u64..2,
        with_withdrawals in proptest::bool::ANY,
        with_beacon in proptest::bool::ANY,
    ) {
        let producer = eth_chain("prop-attrs", &[], 6);
        let genesis = producer.core.head().1;
        let parent_ts = producer.core.engine_header(genesis).unwrap().timestamp;
        let mut a = attrs_at(ts);
        if !with_withdrawals {
            a.withdrawals = None;
        }
        if !with_beacon {
            a.parent_beacon_root = None;
        }
        let bad = ts <= parent_ts || !with_withdrawals || !with_beacon;
        let r = engine_build_payload(&producer, genesis, a);
        if bad {
            proptest::prop_assert_eq!(r.err().map(|e| e.code), Some(-38003));
        } else {
            proptest::prop_assert!(r.is_ok());
        }
    }

    /// A payload that descends from a known-invalid block answers INVALID with the
    /// parent of that first invalid block as latestValidHash, never 0x0.
    #[test]
    fn a_descendant_of_an_invalid_block_names_the_parent_of_the_first_invalid_one(
        pick_second in proptest::bool::ANY,
    ) {
        let (genesis, b1, b2) = two_blocks("prop-lvh-a");
        let rpc = follower_rpc("prop-lvh-b", crate::diskguard::ImportGate::default());
        let core = rpc.core.clone();
        let now = super::super::core::now();
        for b in [&b1, &b2] {
            core.engine_store_payload(b.header.clone(), body_of(b), now).unwrap();
        }
        let (ancestor, want) = if pick_second {
            (b2.header.hash(), b1.header.hash())
        } else {
            (b1.header.hash(), genesis)
        };
        let err = super::super::core::CoreError::Insert {
            number: 3,
            error: xone_sync::chain::insert::InsertError::InvalidAncestor {
                number: 3,
                ancestor,
                reason: "bad".into(),
            },
        };
        match engine_insert_status(&core, ancestor, &err).unwrap() {
            EngineStatus::Invalid { latest_valid, .. } => {
                proptest::prop_assert_eq!(latest_valid, Some(want));
            }
            s => proptest::prop_assert!(false, "{s:?}"),
        }
    }

    /// A payload on a side parent (a sibling of the canonical head, any later
    /// timestamp) is stored, not refused as an unknown ancestor.
    #[test]
    fn a_side_parent_payload_is_stored_not_refused(gap in 1u64..8) {
        let producer = eth_chain("prop-side-a", &[], 6);
        let genesis = producer.core.head().1;
        let (_, b1) = engine_build_payload(&producer, genesis, attrs()).unwrap();
        let mut sa = attrs_at(12 + gap);
        sa.prev_randao = B256::repeat_byte(9);
        let (_, side) = engine_build_payload(&producer, genesis, sa).unwrap();
        let rpc = follower_rpc("prop-side-b", crate::diskguard::ImportGate::default());
        let core = rpc.core.clone();
        let now = super::super::core::now();
        core.engine_store_new_payload(b1.header.clone(), body_of(&b1), now).unwrap();
        core.engine_set_canonical(b1.header.hash(), now).unwrap();
        let r = core.engine_store_new_payload(side.header.clone(), body_of(&side), now);
        proptest::prop_assert!(r.is_ok(), "{:?}", r.err());
    }
}

/// The peer side of [`node_rpc`]: no network.
struct NoNet;

impl xone_rpc::api::NetApi for NoNet {
    fn client_version(&self) -> String {
        "xone/test".into()
    }
    fn network_id(&self) -> u64 {
        CHAIN
    }
    fn peer_count(&self) -> usize {
        0
    }
    fn listening(&self) -> bool {
        false
    }
    fn node_info(&self) -> xone_rpc::api::NodeInfo {
        xone_rpc::api::NodeInfo {
            id: String::new(),
            name: String::new(),
            enode: String::new(),
            enr: String::new(),
            ip: String::new(),
            listen_addr: String::new(),
            network: CHAIN,
            genesis: B256::ZERO,
            head: B256::ZERO,
            listener_port: 0,
            discovery_port: 0,
            eth_version: 0,
        }
    }
    fn peers(&self) -> Vec<xone_rpc::api::PeerInfo> {
        vec![]
    }
    fn add_peer(&self, _: &str, _: bool) -> Result<bool, RpcError> {
        Ok(false)
    }
    fn remove_peer(&self, _: &str, _: bool) -> Result<bool, RpcError> {
        Ok(false)
    }
}

/// The smallest in-process node RPC: the request server of `xone-rpc` over this node's chain,
/// state, pool and consensus backends (`RpcChain`, `RpcState`, `PoolShared`, `RpcConsensus`),
/// with the `eth` and `xdpos` namespaces and no network or listener. A request goes through
/// `Rpc::handle_bytes`, the dispatch every transport uses.
fn node_rpc(st: EngineBuilder, tag: &str) -> Arc<xone_rpc::server::Rpc> {
    let core = st.core.clone();
    let chain = rpc_of(st, tag);
    let pool = chain.pool.clone();
    let mut r = xone_rpc::server::Rpc::new(
        xone_rpc::api::Backend {
            chain: Arc::new(chain),
            state: Arc::new(RpcState::new(core.clone())),
            pool,
            net: Arc::new(NoNet),
            consensus: Arc::new(RpcConsensus {
                core,
                bft_pool: Default::default(),
            }),
        },
        xone_rpc::server::Limits::default(),
    );
    Arc::get_mut(&mut r).unwrap().reg =
        xone_rpc::policy::registry(&["eth".to_owned(), "xdpos".to_owned()]).unwrap();
    r
}

/// The root of an empty trie, `keccak256(rlp(""))`.
const EMPTY_TRIE: B256 =
    alloy_primitives::b256!("56e81f171bcc55a6ff8345e692c0f86e5b48e01b996cadc001622fb5e363b421");

/// [`node_rpc`] under `--rpc.pending-block mode`, with the pool on the state backend (as the node
/// serves it), and one executable pool transfer of 1 wei from the returned funded sender.
fn pending_node_rpc(
    tag: &str,
    mode: crate::config::PendingBlock,
) -> (
    Arc<xone_rpc::server::Rpc>,
    Address,
    Arc<Core>,
    Arc<PoolShared>,
) {
    let (k, a) = key(41);
    let st = eth_chain(tag, &[a], 6);
    let core = st.core.clone();
    let chain = rpc_of(st, tag);
    let pool = chain.pool.clone();
    pool.add_raws(&[&legacy(&k, 0, true)])[0].as_ref().unwrap();
    // what `services::start` does with the configured mode
    pool.set_pending_mode(mode);
    let state = RpcState {
        pool: Some(pool.clone()),
        ..RpcState::new(core.clone())
    };
    let mut r = xone_rpc::server::Rpc::new(
        xone_rpc::api::Backend {
            chain: Arc::new(chain),
            state: Arc::new(state),
            pool: pool.clone(),
            net: Arc::new(NoNet),
            consensus: Arc::new(RpcConsensus {
                core: core.clone(),
                bft_pool: Default::default(),
            }),
        },
        xone_rpc::server::Limits::default(),
    );
    Arc::get_mut(&mut r).unwrap().reg = xone_rpc::policy::registry(&["eth".to_owned()]).unwrap();
    (r, a, core, pool)
}

/// `--rpc.pending-block` through the node's backends: `full` (the default) executes the pool
/// transfer into the pending block and state; `empty` is a header on the head with no
/// transactions and the head's state; `none` has no pending block and reads `latest`. In every
/// mode the pending nonce agrees with the pending balance, and GraphQL `pending` lists the pool
/// only under `full`. A call that returns NUMBER runs under the pending header in `full` and
/// `empty` and under the head in `none`.
#[test]
fn the_pending_block_mode_selects_the_pending_view() {
    use crate::config::PendingBlock;
    use serde_json::{json, Value};
    // NUMBER PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
    let number = "0x4360005260206000f3";
    let probe = Address::repeat_byte(0x4e);
    let word = |n: u64| format!("{:#066x}", n);
    for (tag, mode) in [
        ("pending-full", PendingBlock::Full),
        ("pending-empty", PendingBlock::Empty),
        ("pending-none", PendingBlock::None),
    ] {
        let (r, a, _core, _pool) = pending_node_rpc(tag, mode);
        let get = |method: &str, params: Value| {
            let v = node_ask(&r, method, params);
            assert!(v.get("error").is_none(), "{tag} {method}: {v}");
            v["result"].clone()
        };
        let latest = get("eth_getBlockByNumber", json!(["latest", false]));
        let block = get("eth_getBlockByNumber", json!(["pending", false]));
        let count = get("eth_getTransactionCount", json!([a, "pending"]));
        let balance = get("eth_getBalance", json!([a, "pending"]));
        let latest_balance = get("eth_getBalance", json!([a, "latest"]));
        let call = get(
            "eth_call",
            json!([{"to": probe, "data": "0x"}, "pending", {probe.to_string(): {"code": number}}]),
        );
        let gql = {
            let body = json!({"query": "{ pending { transactionCount transactions { hash } } }"});
            let reply = xone_rpc::graphql::serve(&r, &r.new_conn(8), body.to_string().into_bytes());
            let v: Value = serde_json::from_slice(reply.body.as_deref().unwrap()).unwrap();
            assert!(v.get("errors").is_none(), "{tag} graphql: {v}");
            v["data"]["pending"].clone()
        };
        assert_eq!(latest["number"], "0x0", "{tag}");
        match mode {
            PendingBlock::Full => {
                assert_eq!(block["number"], "0x1", "{tag}: {block}");
                assert_eq!(
                    block["transactions"].as_array().map(Vec::len),
                    Some(1),
                    "{block}"
                );
                assert_eq!(count, "0x1", "{tag}");
                assert_ne!(
                    balance, latest_balance,
                    "{tag}: the transfer and its fee are paid"
                );
                assert_eq!(call, word(1), "{tag}");
                assert_eq!(gql["transactionCount"], "0x1", "{tag}: {gql}");
                assert_eq!(
                    gql["transactions"].as_array().map(Vec::len),
                    Some(1),
                    "{tag}: {gql}"
                );
            }
            PendingBlock::Empty => {
                assert_eq!(block["number"], "0x1", "{tag}: {block}");
                assert_eq!(block["transactions"], json!([]), "{tag}: {block}");
                assert_eq!(block["gasUsed"], "0x0", "{tag}");
                assert_eq!(
                    block["transactionsRoot"],
                    format!("{EMPTY_TRIE:#x}"),
                    "{tag}"
                );
                assert_eq!(
                    block["stateRoot"], latest["stateRoot"],
                    "{tag}: nothing executed"
                );
                assert_eq!(count, "0x0", "{tag}: the head nonce, as the balance");
                assert_eq!(balance, latest_balance, "{tag}");
                assert_eq!(
                    call,
                    word(1),
                    "{tag}: the call runs under the pending header"
                );
                assert_eq!(
                    gql,
                    json!({"transactionCount": "0x0", "transactions": []}),
                    "{tag}"
                );
            }
            PendingBlock::None => {
                assert_eq!(block, Value::Null, "{tag}");
                assert_eq!(count, "0x0", "{tag}: the head nonce, as the balance");
                assert_eq!(balance, latest_balance, "{tag}");
                assert_eq!(call, word(0), "{tag}: the call runs as latest");
                assert_eq!(
                    gql,
                    json!({"transactionCount": "0x0", "transactions": []}),
                    "{tag}"
                );
            }
        }
    }
}

/// `--rpc.pending-block` through the pool's `newPendingTransactions` events: a pending
/// transaction filter and a WebSocket `newPendingTransactions` subscription install in every
/// mode; a transaction the pool admits afterwards reaches both under `full` only. Under `empty`
/// and `none` the pending view holds no pool transaction: the filter polls `[]` and the
/// subscription emits nothing (the head published after the admission is its next message).
#[test]
fn pending_transaction_filters_and_subscriptions_follow_the_pending_block_mode() {
    use crate::config::PendingBlock;
    use serde_json::{json, Value};
    use tungstenite::Message;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    for (tag, mode) in [
        ("pending-filter-full", PendingBlock::Full),
        ("pending-filter-empty", PendingBlock::Empty),
        ("pending-filter-none", PendingBlock::None),
    ] {
        let (r, _, core, pool) = pending_node_rpc(tag, mode);
        // what `services::rpc` does with each transport's hub
        core.hubs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(r.hub.clone());
        let filter = node_ask(&r, "eth_newPendingTransactionFilter", json!([]));
        let filter = filter["result"]
            .as_str()
            .unwrap_or_else(|| panic!("{tag}: {filter}"))
            .to_owned();
        let addr = {
            let l = rt
                .block_on(tokio::net::TcpListener::bind("127.0.0.1:0"))
                .unwrap();
            let addr = l.local_addr().unwrap();
            rt.spawn(xone_rpc::transport::serve_ws(r.clone(), l));
            addr
        };
        let stream = std::net::TcpStream::connect(addr).unwrap();
        stream
            .set_read_timeout(Some(std::time::Duration::from_secs(30)))
            .unwrap();
        let (mut ws, _) = tungstenite::client(format!("ws://{addr}"), stream).unwrap();
        let mut subscribe = |id: u64, kind: &str| -> String {
            let body =
                json!({"jsonrpc": "2.0", "id": id, "method": "eth_subscribe", "params": [kind]});
            ws.send(Message::text(body.to_string())).unwrap();
            let reply: Value = serde_json::from_str(ws.read().unwrap().to_text().unwrap()).unwrap();
            reply["result"]
                .as_str()
                .unwrap_or_else(|| panic!("{tag}: {reply}"))
                .to_owned()
        };
        let sub = subscribe(1, "newPendingTransactions");
        let heads = subscribe(2, "newHeads");
        let mut next = || -> Value {
            let m = ws.read().unwrap();
            serde_json::from_str(m.to_text().unwrap()).unwrap()
        };

        let (k, _) = key(41);
        let hash = pool.add_raws(&[&legacy(&k, 1, true)])[0].clone().unwrap();
        // a sentinel after the admission: the connection's messages arrive in order
        r.hub.publish_head(
            &json!({"number": "0x1", "validators": "0x", "validator": "0x", "penalties": "0x"}),
        );
        let changes = node_ask(&r, "eth_getFilterChanges", json!([filter]));
        assert!(changes.get("error").is_none(), "{tag}: {changes}");
        let first = next();
        match mode {
            PendingBlock::Full => {
                assert_eq!(changes["result"], json!([format!("{hash:#x}")]), "{tag}");
                assert_eq!(first["params"]["subscription"], sub, "{tag}: {first}");
                assert_eq!(first["params"]["result"], format!("{hash:#x}"), "{tag}");
                let second = next();
                assert_eq!(second["params"]["subscription"], heads, "{tag}: {second}");
            }
            PendingBlock::Empty | PendingBlock::None => {
                // the filter polls nothing, and the head is the subscription's next message
                assert_eq!(
                    (&changes["result"], &first["params"]["subscription"]),
                    (&json!([]), &json!(heads)),
                    "{tag}: {first}"
                );
            }
        }
        drop(ws);
    }
}

fn node_ask(
    r: &xone_rpc::server::Rpc,
    method: &str,
    params: serde_json::Value,
) -> serde_json::Value {
    let body = serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params});
    serde_json::from_slice(&r.handle_bytes(body.to_string().as_bytes()).unwrap()).unwrap()
}

/// On an Ethereum-rules node (XDPoS epoch 0) every request that reaches the
/// masternode list, at any block tag or number of the chain, is answered `not an XDPoS chain`
/// through the request server; it never divides by the zero epoch.
#[test]
fn masternode_requests_on_an_ethereum_node_are_refused_at_any_block() {
    use proptest::prelude::*;
    let st = eth_chain("prop-masternodes-node", &[], 1);
    let hs = extend(&st, 3);
    let r = node_rpc(st, "prop-masternodes-node");
    let methods = [
        "XDPoS_getMasternodes",
        "eth_getBlockSignersByNumber",
        "eth_getBlockFinalityByNumber",
    ];
    let head = u64::try_from(hs.len()).unwrap();
    let block = prop_oneof![
        Just("latest".to_owned()),
        Just("earliest".to_owned()),
        (0..=head).prop_map(|n| format!("{n:#x}")),
    ];
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(64));
    runner
        .run(&(0..methods.len(), block), |(m, b)| {
            let v = node_ask(&r, methods[m], serde_json::json!([b]));
            prop_assert_eq!(
                v["error"]["message"].as_str(),
                Some("not an XDPoS chain"),
                "{} {}: {}",
                methods[m],
                b,
                v
            );
            Ok(())
        })
        .unwrap();
}

/// For any held views (`--rpc.proof-views-mb` 0 or a cap) and any requests at
/// blocks of the state window, while one state copy is being built (the build turn is held) a
/// request at a block with no held view waits for the turn, and a request at a held block is
/// served from its view at once. Once the turn is free every waiting request ends.
#[test]
fn state_view_requests_wait_for_the_build_turn_unless_their_view_is_held() {
    use proptest::prelude::*;
    let st = eth_chain("prop-view-turn-node", &[], 6);
    let mut hs = extend(&st, 3);
    let core = st.core.clone();
    hs.insert(0, core.chain.with_store(|s| s.canonical_hash(0)).unwrap());
    let n = hs.len();
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::with_cases(16));
    runner
        .run(
            &(
                prop_oneof![Just(0u64), Just(1024u64)],
                proptest::option::of(0..n),
                proptest::collection::vec(0..n, 1..4),
            ),
            |(mb, pre, asks)| {
                core.set_proof_views_mb(mb);
                if let Some(i) = pre {
                    let _ = core.state_view(hs[i], root_of(&core, hs[i]));
                }
                let held = core.held_state_views();
                let turn = core.state_view_build.lock().unwrap();
                let calls: Vec<_> = asks
                    .iter()
                    .map(|&i| {
                        let (c, h) = (core.clone(), hs[i]);
                        let root = root_of(&core, h);
                        (h, std::thread::spawn(move || c.state_view(h, root).is_ok()))
                    })
                    .collect();
                std::thread::sleep(std::time::Duration::from_millis(150));
                let early: Vec<(B256, bool)> =
                    calls.iter().map(|(h, t)| (*h, t.is_finished())).collect();
                drop(turn);
                for (_, t) in calls {
                    t.join().unwrap();
                }
                for (h, done) in early {
                    prop_assert_eq!(
                        done,
                        held.contains(&h),
                        "block {} (held {:?}): finished while the build turn was held = {}",
                        h,
                        held,
                        done
                    );
                }
                Ok(())
            },
        )
        .unwrap();
}

/// Genesis of an Ethereum-rules chain with Bogota at 0 and gas limit `gas_limit`. The system
/// contracts hold STOP, except the EIP-8483 registration contracts: each reads as many distinct
/// slots as a full dequeue (4 + 5 x 1,024 and 4 + 4 x 1,024), so every block drains a full backlog.
/// `READER_A` and `READER_B` each read 300 slots.
fn bogota_genesis(funded: &[Address], gas_limit: u64) -> String {
    bogota_genesis_extra(funded, gas_limit, &[])
}

fn bogota_genesis_extra(funded: &[Address], gas_limit: u64, extra: &[(&str, &[u8])]) -> String {
    let mut alloc: Vec<String> = funded
        .iter()
        .map(|a| format!("\"{a:?}\": {{\"balance\": \"0x3635c9adc5dea00000\"}}"))
        .collect();
    let code = |a: &str, c: &[u8]| {
        format!(
            "\"{a}\": {{\"balance\": \"0x0\", \"nonce\": \"0x1\", \"code\": \"0x{}\"}}",
            alloy_primitives::hex::encode(c)
        )
    };
    for a in [
        "0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02",
        "0x0000F90827F1C53a10cb7A02335B175320002935",
        "0x00000961Ef480Eb55e80D19ad83579A64c007002",
        "0x0000BBdDc7CE488642fb579F8B00f3a590007251",
        "0x0000BFF46984E3725691fa540a8c7589300D8282",
        "0x000064D678505AD48F8CCB093BC65613800E8282",
    ] {
        alloc.push(code(a, &[0x00]));
    }
    alloc.push(code(
        "0x0000A087e18201ADFAb5f03b33Cb571F7E158344",
        &reads(4 + 5 * 1024),
    ));
    alloc.push(code(
        "0x00001D225E8C1148B8f9C412A514727f9808ee20",
        &reads(4 + 4 * 1024),
    ));
    alloc.push(code(&format!("{READER_A:?}"), &reads(300)));
    alloc.push(code(&format!("{READER_B:?}"), &reads(300)));
    for (a, c) in extra {
        alloc.push(code(a, c));
    }
    format!(
        r#"{{"config": {{"chainId": {CHAIN}, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
        "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
        "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0, "mergeNetsplitBlock": 0,
        "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": true, "shanghaiTime": 0,
        "cancunTime": 0, "pragueTime": 0, "osakaTime": 0, "amsterdamTime": 0, "bogotaTime": 0,
        "blobSchedule": {{"cancun": {{"target": 1, "max": 6, "baseFeeUpdateFraction": 3338477}}}}}},
        "difficulty": "0x0", "gasLimit": "{gas_limit:#x}", "timestamp": "0x0", "nonce": "0x0",
        "baseFeePerGas": "0x3b9aca00",
        "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "coinbase": "0x0000000000000000000000000000000000000000",
        "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "extraData": "0x", "alloc": {{{}}}}}"#,
        alloc.join(",")
    )
}

const READER_A: Address = Address::repeat_byte(0xa1);
const READER_B: Address = Address::repeat_byte(0xb1);

/// `SLOAD` of slots `n - 1` down to 0, then `STOP`.
fn reads(n: u16) -> Vec<u8> {
    let [hi, lo] = n.to_be_bytes();
    vec![
        0x61, hi, lo, 0x5b, 0x80, 0x15, 0x60, 0x13, 0x57, 0x60, 0x01, 0x90, 0x03, 0x80, 0x54, 0x50,
        0x60, 0x03, 0x56, 0x5b, 0x00,
    ]
}

/// The payload built at `gas_limit` on a Bogota chain whose pool holds two transactions, each
/// adding about 302 access-list items (its reader, 300 slots, its sender).
fn backlog_payload(tag: &str, gas_limit: u64) -> EngineBuilt {
    let (ka, a) = key(41);
    let (kb, b) = key(42);
    let json = bogota_genesis(&[a, b], gas_limit);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    assert!(spec.ethereum_rules && spec.is_bogota_at(1, 12));
    let st = rpc_chain(
        tag,
        spec,
        &xone_chainspec::Genesis::from_json(&json).unwrap(),
    );
    for raw in [
        legacy_call(&ka, 0, 1_000_000, Some(READER_A), &[]),
        legacy_call(&kb, 0, 1_000_000, Some(READER_B), &[]),
    ] {
        st.pool.add_raws(&[&raw])[0].as_ref().unwrap();
    }
    let mut at = attrs();
    at.target_gas_limit = Some(gas_limit);
    at.slot_number = Some(1);
    let genesis = st.core.head().1;
    let (_, built) = engine_build_payload(&st, genesis, at).unwrap();
    assert_eq!(built.header.gas_limit, gas_limit);
    assert!(built.block_access_list.is_some());
    built
}

/// A devnet-1 import counts 150-byte and 108-byte records. Fourteen validator records are 2,100
/// bytes, which the devnet-0 width of 140 counts as 15. Twenty-six builder records are 2,808
/// bytes, which the width of 104 counts as 27. The queue tails are set in genesis; the runtimes
/// are the pinned sys-asm#62 bytes. Chain 1337, the builder harness, not 50, 51 or 5051.
#[test]
fn devnet1_import_counts_records_at_the_runtime_width() {
    let json = devnet1_backlog_json();
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    assert!(spec.chain_id != 50 && spec.chain_id != 51 && spec.chain_id != 5051);
    assert!(spec.ethereum_rules && spec.is_bogota_at(1, 12));
    let st = rpc_chain(
        "devnet1-import-width",
        spec,
        &xone_chainspec::Genesis::from_json(&json).unwrap(),
    );
    let genesis = st.core.head().1;
    let mut at = attrs();
    at.target_gas_limit = Some(30_000_000);
    let (_, built) = engine_build_payload(&st, genesis, at).unwrap();
    let v_req = built
        .requests
        .iter()
        .find(|r| r.first() == Some(&5))
        .map(|r| r.len() - 1)
        .unwrap_or(0);
    let b_req = built
        .requests
        .iter()
        .find(|r| r.first() == Some(&6))
        .map(|r| r.len() - 1)
        .unwrap_or(0);
    assert_eq!((v_req, b_req), (14 * 150, 26 * 108), "dequeue bytes");
    let hash = store(&st, &built);
    st.core
        .engine_set_canonical(hash, super::super::core::now())
        .unwrap();
    let snap = st.core.import_tallies.snapshot();
    assert_eq!(snap.request_bytes, [14 * 150, 26 * 108]);
    assert_eq!(
        snap.requests,
        [14, 26],
        "devnet-0 widths would count these bytes as 15 and 27"
    );
}

fn devnet1_backlog_json() -> String {
    let v = include_str!("../../../xone-executor/tests/data/eip8483/validator.hex").trim();
    let b = include_str!("../../../xone-executor/tests/data/eip8483/builder.hex").trim();
    let x = include_str!("../../../xone-executor/tests/data/eip8483/verifier.hex").trim();
    let mut alloc = Vec::new();
    let stop = |a: &str| {
        format!("\"{a}\": {{\"balance\": \"0x0\", \"nonce\": \"0x1\", \"code\": \"0x00\"}}")
    };
    for a in [
        "0x000F3df6D732807Ef1319fB7B8bB8522d0Beac02",
        "0x0000F90827F1C53a10cb7A02335B175320002935",
        "0x00000961Ef480Eb55e80D19ad83579A64c007002",
        "0x0000BBdDc7CE488642fb579F8B00f3a590007251",
        "0x0000BFF46984E3725691fa540a8c7589300D8282",
        "0x000064D678505AD48F8CCB093BC65613800E8282",
    ] {
        alloc.push(stop(a));
    }
    alloc.push(format!(
        "\"0x0000A087e18201ADFAb5f03b33Cb571F7E158344\": {{\"balance\": \"0x0\", \"nonce\": \"0x1\", \"code\": \"0x{v}\", \"storage\": {{\"0x03\": \"0x0e\"}}}}"
    ));
    alloc.push(format!(
        "\"0x00001D225E8C1148B8f9C412A514727f9808ee20\": {{\"balance\": \"0x0\", \"nonce\": \"0x1\", \"code\": \"0x{b}\", \"storage\": {{\"0x03\": \"0x1a\"}}}}"
    ));
    alloc.push(format!(
        "\"0x55A0529f56631235589839885Be55f8a40f704f8\": {{\"balance\": \"0x0\", \"nonce\": \"0x1\", \"code\": \"0x{x}\"}}"
    ));
    format!(
        r#"{{"config": {{"chainId": {CHAIN}, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
        "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
        "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0, "mergeNetsplitBlock": 0,
        "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": true, "shanghaiTime": 0,
        "cancunTime": 0, "pragueTime": 0, "osakaTime": 0, "amsterdamTime": 0, "bogotaTime": 0,
        "blobSchedule": {{"cancun": {{"target": 1, "max": 6, "baseFeeUpdateFraction": 3338477}}}}}},
        "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0", "nonce": "0x0",
        "baseFeePerGas": "0x3b9aca00",
        "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "coinbase": "0x0000000000000000000000000000000000000000",
        "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "extraData": "0x", "alloc": {{{}}}}}"#,
        alloc.join(",")
    )
}

fn parts_of(built: &EngineBuilt) -> (xone_primitives::Header, xone_consensus::verify::Body) {
    (
        built.header.clone(),
        xone_consensus::verify::Body {
            transactions: built.transactions.clone(),
            uncles: vec![],
            withdrawals: built.withdrawals.clone(),
        },
    )
}

/// `--sync.overlap` stages the previous block while its commit is in flight.
/// `with_state` cannot open that state; the count has to use `with_state_open`.
#[test]
fn devnet1_overlap_import_run_counts_at_the_runtime_width() {
    let json = devnet1_backlog_json();
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let src = rpc_chain("devnet1-overlap-src", spec.clone(), &g);
    let mut at = attrs();
    at.target_gas_limit = Some(30_000_000);
    let genesis = src.core.head().1;
    let (_, first) = engine_build_payload(&src, genesis, at.clone()).unwrap();
    let h1 = store(&src, &first);
    src.core
        .engine_set_canonical(h1, super::super::core::now())
        .unwrap();
    let mut at2 = attrs_at(24);
    at2.target_gas_limit = Some(30_000_000);
    let (_, second) = engine_build_payload(&src, h1, at2).unwrap();
    let run = rpc_chain("devnet1-overlap-run", spec, &g);
    run.core.chain.set_overlap(true);
    let n = run
        .core
        .import_run(
            vec![parts_of(&first), parts_of(&second)],
            super::super::core::now(),
        )
        .unwrap();
    assert_eq!(n, 2);
    let snap = run.core.import_tallies.snapshot();
    assert_eq!(snap.request_bytes, [14 * 150, 26 * 108]);
    assert_eq!(
        snap.requests,
        [14, 26],
        "overlap counted {:?} ; devnet-0 widths would be 15 and 27",
        snap.requests
    );
}

/// Lines recorded on this thread while `f` runs.
fn captured_lines(f: impl FnOnce()) -> Vec<String> {
    use tracing_subscriber::layer::SubscriberExt;
    #[derive(Clone, Default)]
    struct Cap(std::sync::Arc<std::sync::Mutex<Vec<String>>>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Cap {
        fn on_event(&self, e: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            let mut msg = e.metadata().level().to_string();
            struct Visit<'a>(&'a mut String);
            impl tracing::field::Visit for Visit<'_> {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    use std::fmt::Write;
                    let _ = write!(self.0, " {}={value:?}", field.name());
                }
            }
            e.record(&mut Visit(&mut msg));
            self.0.lock().unwrap().push(msg);
        }
    }
    let cap = Cap::default();
    tracing::subscriber::with_default(tracing_subscriber::Registry::default().with(cap.clone()), f);
    let lines = cap.0.lock().unwrap().clone();
    lines
}

/// An unknown block cannot be opened, so the count uses 140 and 104 and says so.
/// A readable block with no registration account does the same, without that warning.
#[test]
fn unreadable_state_and_missing_code_keep_the_devnet0_widths() {
    let st = eth_chain("req-width-fallback", &[], 6);
    let genesis = st.core.head().1;
    let missing = B256::repeat_byte(0x9a);
    assert!(super::super::core::registration_code_hashes(&st.core.chain, missing).is_err());
    let lines = captured_lines(|| st.core.tally_requests(missing, [2_100, 2_808]));
    assert!(
        lines
            .iter()
            .any(|l| { l.starts_with("WARN") && l.contains("block state could not be opened") }),
        "{lines:?}"
    );
    assert_eq!(
        st.core.import_tallies.snapshot().requests,
        [15, 27],
        "2,100/140 and 2,808/104"
    );
    let quiet = captured_lines(|| st.core.tally_requests(genesis, [140, 104]));
    assert!(
        quiet
            .iter()
            .all(|l| !l.contains("block state could not be opened")),
        "{quiet:?}"
    );
    assert_eq!(st.core.import_tallies.snapshot().requests, [16, 28]);
}

/// The registration accounts name a code hash, and the bytecode row is gone.
/// The count keeps 140 and 104. The state itself opened, so there is no warning.
#[test]
fn a_code_hash_with_no_stored_bytes_keeps_the_devnet0_widths() {
    let code = "6000025ff3"; // PUSH1 0; MUL; PUSH0; RETURN, so the hash is not the empty hash
    let mut alloc = Vec::new();
    for a in [
        "0x0000A087e18201ADFAb5f03b33Cb571F7E158344",
        "0x00001D225E8C1148B8f9C412A514727f9808ee20",
    ] {
        alloc.push(format!(
            "\"{a}\": {{\"balance\": \"0x0\", \"nonce\": \"0x1\", \"code\": \"0x{code}\"}}"
        ));
    }
    let json = format!(
        r#"{{"config": {{"chainId": {CHAIN}, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
        "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
        "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0, "mergeNetsplitBlock": 0,
        "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": true, "shanghaiTime": 0,
        "cancunTime": 0}},
        "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0", "nonce": "0x0",
        "baseFeePerGas": "0x3b9aca00",
        "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "coinbase": "0x0000000000000000000000000000000000000000",
        "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "extraData": "0x", "alloc": {{{}}}}}"#,
        alloc.join(",")
    );
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let st = rpc_chain(
        "req-width-missing-bytes",
        spec,
        &xone_chainspec::Genesis::from_json(&json).unwrap(),
    );
    let genesis = st.core.head().1;
    let hashes = super::super::core::registration_code_hashes(&st.core.chain, genesis).unwrap();
    let hash = hashes[0].expect("the validator account names a code hash");
    assert_eq!(hashes[1], Some(hash));
    assert_ne!(hash, alloy_primitives::KECCAK256_EMPTY);
    assert!(st.core.code(hash).is_some());
    st.core.hist.write().codes.remove(&hash);
    st.core
        .chain
        .with_store_mut(|s| s.forget_code(hash))
        .unwrap();
    assert!(st.core.code(hash).is_none());
    let lines = captured_lines(|| st.core.tally_requests(genesis, [2_100, 2_808]));
    assert!(
        lines
            .iter()
            .all(|l| !l.contains("block state could not be opened")),
        "{lines:?}"
    );
    assert_eq!(st.core.import_tallies.snapshot().requests, [15, 27]);
}

/// H0-8483-BAL-02 (builder half, EIP-8483 at `c589aaac`): while a full backlog drains, the
/// 9,226 unpaid dequeue items count against the EIP-7928 cap. At a gas limit whose cap leaves room
/// for the dequeue and one transaction but not two, the builder defers a transaction and the
/// payload is valid; on main the build failed with `AccessListTooLarge`. With a cap that has room
/// for both, both are in.
#[test]
fn h0_8483_bal_02_builder_leaves_room_for_the_dequeue() {
    // cap 9,226 + 550 items: the dequeue, the other system contracts and one transaction fit
    let tight = backlog_payload("bal-room-tight", 2000 * (9_226 + 550));
    assert_eq!(tight.transactions.len(), 1);
    let roomy = backlog_payload("bal-room-roomy", 60_000_000);
    assert_eq!(roomy.transactions.len(), 2);
}

/// `JUMPDEST; PUSH1 0; JUMP`. The call spends the gas its sender allowed.
fn burns_its_gas() -> Vec<u8> {
    vec![0x5b, 0x60, 0x00, 0x56]
}

fn bal_items(built: &EngineBuilt) -> u64 {
    xone_executor::Bal::decode(built.block_access_list.as_deref().unwrap())
        .unwrap()
        .items()
}

/// Registration-shaped calls (2,394 bytes of calldata, 8,000,000 gas) pack until the next one
/// would pass the block gas limit. The full dequeue still fits in the item cap, so the build
/// keeps both calls.
#[test]
fn registrations_pack_up_to_the_block_gas_limit() {
    const GAS: u64 = 8_000_000;
    const LIMIT: u64 = 20_000_000;
    let burner = "0x000000000000000000000000000000000000b001";
    let mut funded = Vec::new();
    let mut keys = Vec::new();
    for i in 0..4u8 {
        let (k, a) = key(60 + i);
        funded.push(a);
        keys.push(k);
    }
    let json = bogota_genesis_extra(&funded, LIMIT, &[(burner, &burns_its_gas())]);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    assert!(spec.chain_id != 50 && spec.chain_id != 51 && spec.chain_id != 5051);
    let st = rpc_chain(
        "reg-gas-pack",
        spec,
        &xone_chainspec::Genesis::from_json(&json).unwrap(),
    );
    let data = vec![0u8; 2_394];
    let to: Address = burner.parse().unwrap();
    for k in &keys {
        let raw = legacy_call(k, 0, GAS, Some(to), &data);
        st.pool.add_raws(&[&raw])[0].as_ref().unwrap();
    }
    let mut at = attrs();
    at.target_gas_limit = Some(LIMIT);
    let genesis = st.core.head().1;
    let (_, built) = engine_build_payload(&st, genesis, at).unwrap();
    assert_eq!(built.header.gas_limit, LIMIT);
    // 3 x 8,000,000 is past 20,000,000, so the gas limit itself stops the third call
    assert_eq!(
        built.transactions.len(),
        2,
        "packed {}",
        built.transactions.len()
    );
    let items = bal_items(&built);
    let cap = LIMIT / 2_000;
    assert!(items <= cap, "items {items} cap {cap}");
    assert!(
        items >= 9_226,
        "the system-call dequeue is {items} items, under the 9,226 stand-in"
    );
}

/// Seven calls, each to its own contract that reads 80 slots. The gas limit's item cap fits
/// five of them on top of the 9,226-item dequeue and not six. Halving seven keeps three.
#[test]
fn registrations_pack_until_the_system_call_list_fills_the_cap() {
    const ADDRS: [&str; 7] = [
        "0x000000000000000000000000000000000000b011",
        "0x000000000000000000000000000000000000b012",
        "0x000000000000000000000000000000000000b013",
        "0x000000000000000000000000000000000000b014",
        "0x000000000000000000000000000000000000b015",
        "0x000000000000000000000000000000000000b016",
        "0x000000000000000000000000000000000000b017",
    ];
    let code = reads(80);
    let extra: Vec<(&str, &[u8])> = ADDRS.iter().map(|a| (*a, code.as_slice())).collect();
    let mut funded = Vec::new();
    let mut keys = Vec::new();
    for i in 0..7u8 {
        let (k, a) = key(70 + i);
        funded.push(a);
        keys.push(k);
    }
    // One 300-slot reader is about 302 items. Eighty slots plus the contract and the sender
    // are about 82. Five of those fit in 440 extra items; six do not.
    let limit = 2_000 * (9_226 + 440);
    let json = bogota_genesis_extra(&funded, limit, &extra);
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    let st = rpc_chain(
        "reg-item-pack",
        spec,
        &xone_chainspec::Genesis::from_json(&json).unwrap(),
    );
    for (k, a) in keys.iter().zip(ADDRS) {
        let to: Address = a.parse().unwrap();
        st.pool
            .add_raws(&[&legacy_call(k, 0, 1_000_000, Some(to), &[])])[0]
            .as_ref()
            .unwrap();
    }
    let mut at = attrs();
    at.target_gas_limit = Some(limit);
    let genesis = st.core.head().1;
    let (_, built) = engine_build_payload(&st, genesis, at).unwrap();
    let n = built.transactions.len();
    let items = bal_items(&built);
    let cap = limit / 2_000;
    assert!(items <= cap, "items {items} cap {cap} txs {n}");
    assert_eq!(
        n, 5,
        "packed {n} (halving seven would keep three); items {items} cap {cap}"
    );
}
