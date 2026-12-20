//! blob sidecars at pool ingress, kept with the transaction, served by versioned hash.
#![allow(clippy::unwrap_used)]

use super::*;
use alloy_rlp::Encodable;
use secp256k1::{Message, SecretKey};
use xone_rpc::api::PoolApi;

const CHAIN: u64 = 1337;
const GWEI: u64 = 1_000_000_000;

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

/// The point at infinity: the commitment and every proof of the zero blob.
fn inf() -> Vec<u8> {
    let mut b = vec![0u8; 48];
    b[0] = 0xc0;
    b
}

/// A signed type-3 transfer with one blob in a network wrapper of `version` (`None`: no wrapper).
/// The commitment and proofs are those of the zero blob; `blob[31] = bad` breaks the proof.
fn blob_tx(k: &SecretKey, version: Option<u8>, bad: u8) -> Vec<u8> {
    blob_tx_at(k, version, bad, 0, 1)
}

/// [`blob_tx`] at `nonce`, with every fee times `bump`.
fn blob_tx_at(k: &SecretKey, version: Option<u8>, bad: u8, nonce: u64, bump: u64) -> Vec<u8> {
    let vh = xone_evm::kzg::versioned_hash(&inf());
    let body = |sig: Option<(u8, U256, U256)>| {
        let mut p = vec![];
        CHAIN.encode(&mut p);
        nonce.encode(&mut p);
        (2 * GWEI * bump).encode(&mut p);
        (3 * GWEI * bump).encode(&mut p);
        21_000u64.encode(&mut p);
        Address::repeat_byte(1).encode(&mut p);
        U256::ZERO.encode(&mut p);
        Bytes::new().encode(&mut p);
        p.push(0xc0);
        (10 * bump).encode(&mut p);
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
    let digest = keccak256(&pre);
    let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
        Message::from_digest(digest.0),
        k,
    );
    let (id, rs) = sig.serialize_compact();
    let y = u8::from(id);
    let payload = body(Some((
        y,
        U256::from_be_slice(&rs[..32]),
        U256::from_be_slice(&rs[32..]),
    )));
    let Some(v) = version else {
        let mut out = vec![3u8];
        out.extend(payload);
        return out;
    };
    let mut blob = vec![0u8; 131_072];
    blob[31] = bad;
    let mut w = payload;
    if v > 0 {
        v.encode(&mut w);
    }
    let proofs = if v > 0 { 128 } else { 1 };
    vec![Bytes::from(blob)].encode(&mut w);
    vec![Bytes::from(inf())].encode(&mut w);
    vec![Bytes::from(inf()); proofs].encode(&mut w);
    let mut out = vec![3u8];
    out.extend(list(&w));
    out
}

fn pool(tag: &str, funded: Address, osaka: bool) -> PoolShared {
    pool_at(tag, funded, if osaka { r#", "osakaTime": 0"# } else { "" })
}

/// A pool on a spec with `osaka` (extra `config` JSON) on top of Prague.
fn pool_at(tag: &str, funded: Address, osaka: &str) -> PoolShared {
    // the senders of the eviction test are funded too
    let extra: String = (20..=22)
        .map(|i| {
            format!(
                r#", "{:?}": {{"balance": "0x3635c9adc5dea00000"}}"#,
                key(i).1
            )
        })
        .collect();
    let json = format!(
        r#"{{"config": {{"chainId": {CHAIN}, "homesteadBlock": 0, "eip150Block": 0, "eip155Block": 0,
        "eip158Block": 0, "byzantiumBlock": 0, "constantinopleBlock": 0, "petersburgBlock": 0,
        "istanbulBlock": 0, "berlinBlock": 0, "londonBlock": 0, "mergeNetsplitBlock": 0,
        "terminalTotalDifficulty": 0, "terminalTotalDifficultyPassed": true, "shanghaiTime": 0,
        "cancunTime": 0, "pragueTime": 0{osaka}}},
        "difficulty": "0x0", "gasLimit": "0x1c9c380", "timestamp": "0x0", "nonce": "0x0",
        "baseFeePerGas": "0x3b9aca00",
        "mixHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "coinbase": "0x0000000000000000000000000000000000000000",
        "parentHash": "0x0000000000000000000000000000000000000000000000000000000000000000",
        "extraData": "0x", "alloc": {{"{funded:?}": {{"balance": "0x3635c9adc5dea00000"}}{extra}}}}}"#
    );
    let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
    assert!(spec.ethereum_rules);
    let g = xone_chainspec::Genesis::from_json(&json).unwrap();
    let dir = std::env::temp_dir().join(format!("xone-blobpool-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let core = Arc::new(Core::open(spec, &g, &dir.join("xone"), 0).unwrap());
    PoolShared::new(core).unwrap()
}

fn vh() -> B256 {
    xone_evm::kzg::versioned_hash(&inf())
}

/// Fails on main: a bad KZG proof and a missing sidecar were admitted over RPC.
#[test]
fn rpc_ingress_verifies_the_sidecar_and_keeps_it() {
    let (k, a) = key(7);
    let p = pool("v0", a, false);
    let e = p
        .add_raws(&[&blob_tx(&k, Some(0), 1)])
        .remove(0)
        .unwrap_err();
    assert_eq!(e, "invalid blob kzg proof");
    let e = p.add_raws(&[&blob_tx(&k, None, 0)]).remove(0).unwrap_err();
    assert!(e.contains("missing sidecar"), "{e}");
    let e = p
        .add_raws(&[&blob_tx(&k, Some(1), 0)])
        .remove(0)
        .unwrap_err();
    assert!(e.contains("version 1 not allowed"), "{e}");
    assert_eq!(p.blobs(&[vh()]), vec![None]);
    // the same hash with a good sidecar is not refused from a cache
    let good = blob_tx(&k, Some(0), 0);
    p.add_raws(&[&good]).remove(0).unwrap();
    let (blob, proofs) = p.blobs(&[vh(), B256::ZERO]).remove(0).unwrap();
    assert_eq!(
        (blob.len(), proofs, p.blobs(&[B256::ZERO])),
        (131_072, vec![Bytes::from(inf())], vec![None])
    );
    // the wrapped form is what GetPooledTransactions serves
    let h = keccak256(xone_executor::tx::consensus_encoding(&good).unwrap());
    assert_eq!(PoolApi::transaction(&p, h), Some(Bytes::from(good)));
    // and it survives a restart through the backup
    p.backup().unwrap().unwrap();
    let again = PoolShared::new(p.core.clone()).unwrap();
    assert_eq!(again.restore().unwrap().unwrap(), (1, 1));
    assert_eq!(again.blobs(&[vh()])[0].as_ref().unwrap().0.len(), 131_072);
}

/// From Osaka the sidecar must be version 1 with 128 cell proofs per blob.
#[test]
fn osaka_takes_cell_proof_sidecars_only() {
    let (k, a) = key(8);
    let p = pool("v1", a, true);
    let e = p
        .add_raws(&[&blob_tx(&k, Some(0), 0)])
        .remove(0)
        .unwrap_err();
    assert!(e.contains("version 0 not allowed"), "{e}");
    let e = p
        .add_raws(&[&blob_tx(&k, Some(1), 1)])
        .remove(0)
        .unwrap_err();
    assert_eq!(e, "invalid blob kzg proof");
    p.add_raws(&[&blob_tx(&k, Some(1), 0)]).remove(0).unwrap();
    assert_eq!(p.blobs(&[vh()])[0].as_ref().unwrap().1.len(), 128);
}

/// XDC is unchanged: a blob transaction is refused by type, before any sidecar rule.
#[test]
fn xdc_pool_refuses_blob_txs_by_type() {
    let net = xone_chainspec::Network::Apothem;
    let dir = std::env::temp_dir().join(format!("xone-blobpool-xdc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let core =
        Arc::new(Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap());
    let p = PoolShared::new(core).unwrap();
    let (k, _) = key(9);
    for raw in [blob_tx(&k, None, 0), blob_tx(&k, Some(0), 1)] {
        let e = p.add_raws(&[&raw]).remove(0).unwrap_err();
        assert!(!e.contains("sidecar") && !e.contains("kzg"), "{e}");
    }
}

/// The sidecar bytes of one version-0 zero blob: the blob, its commitment and its proof.
const ONE: u64 = 131_072 + 48 + 48;

/// `--blobpool.datacap` refuses the blob transaction that would go over it, lets a
/// replacement through, and frees the bytes when the transaction leaves the pool.
#[test]
fn datacap_bounds_the_sidecar_bytes() {
    let (k, a) = key(10);
    let p = pool("cap", a, false);
    p.set_blob_limits(BlobLimits {
        datacap: 2 * ONE,
        per_account: 0,
    });
    p.add_raws(&[&blob_tx_at(&k, Some(0), 0, 0, 1)])
        .remove(0)
        .unwrap();
    p.add_raws(&[&blob_tx_at(&k, Some(0), 0, 1, 1)])
        .remove(0)
        .unwrap();
    assert_eq!(p.blob_bytes(), 2 * ONE);
    let e = p
        .add_raws(&[&blob_tx_at(&k, Some(0), 0, 2, 1)])
        .remove(0)
        .unwrap_err();
    assert!(e.starts_with("blob pool full"), "{e}");
    // a replacement of a held nonce is not refused by the cap, and holds no extra bytes
    let h1 = p
        .add_raws(&[&blob_tx_at(&k, Some(0), 0, 1, 2)])
        .remove(0)
        .unwrap();
    assert_eq!(p.blob_bytes(), 2 * ONE);
    // the refusal is not cached: once bytes are freed a transaction enters (no nonce gap is left)
    assert!(p.remove_pending(h1).unwrap());
    assert_eq!(p.blob_bytes(), ONE);
    p.add_raws(&[&blob_tx_at(&k, Some(0), 0, 1, 1)])
        .remove(0)
        .unwrap();
    assert_eq!(p.blob_bytes(), 2 * ONE);
    let (k2, _) = key(11);
    let e = p
        .add_raws(&[&blob_tx_at(&k2, Some(0), 0, 0, 1)])
        .remove(0)
        .unwrap_err();
    assert!(e.starts_with("blob pool full"), "{e}");
}

/// `--blobpool.maxperaccount` bounds the blob transactions of one sender, counting the
/// earlier transactions of the same batch.
#[test]
fn per_account_limit_holds() {
    let (k, a) = key(12);
    let p = pool("acct", a, false);
    p.set_blob_limits(BlobLimits {
        datacap: 0,
        per_account: 2,
    });
    let r = p.add_raws(&[
        &blob_tx_at(&k, Some(0), 0, 0, 1),
        &blob_tx_at(&k, Some(0), 0, 1, 1),
        &blob_tx_at(&k, Some(0), 0, 2, 1),
    ]);
    assert!(r[0].is_ok() && r[1].is_ok(), "{r:?}");
    let e = r[2].as_ref().unwrap_err();
    assert!(e.starts_with("too many blob transactions"), "{e}");
    assert_eq!(p.blob_bytes(), 2 * ONE);
}

/// A signed type-2 transaction: `to` `None` creates with `data`.
fn dyn_tx(k: &SecretKey, nonce: u64, to: Option<Address>, gas: u64, data: Vec<u8>) -> Vec<u8> {
    let body = |sig: Option<(u8, U256, U256)>| {
        let mut p = vec![];
        CHAIN.encode(&mut p);
        nonce.encode(&mut p);
        (2 * GWEI).encode(&mut p);
        (3 * GWEI).encode(&mut p);
        gas.encode(&mut p);
        match to {
            Some(a) => a.encode(&mut p),
            None => p.push(0x80),
        }
        U256::ZERO.encode(&mut p);
        Bytes::from(data.clone()).encode(&mut p);
        p.push(0xc0);
        if let Some((y, r, s)) = sig {
            y.encode(&mut p);
            r.encode(&mut p);
            s.encode(&mut p);
        }
        list(&p)
    };
    let mut pre = vec![2u8];
    pre.extend(body(None));
    let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
        Message::from_digest(keccak256(&pre).0),
        k,
    );
    let (id, rs) = sig.serialize_compact();
    let y = u8::from(id);
    let mut out = vec![2u8];
    out.extend(body(Some((
        y,
        U256::from_be_slice(&rs[..32]),
        U256::from_be_slice(&rs[32..]),
    ))));
    out
}

/// under Amsterdam the pool takes gas up to 2^32-1 and 128 KiB of initcode; Osaka keeps 2^24.
#[test]
fn amsterdam_pool_uses_the_eip8037_and_eip7954_caps() {
    let (k, a) = key(11);
    let am = pool_at("am", a, r#", "osakaTime": 0, "amsterdamTime": 0"#);
    let to = Some(Address::repeat_byte(1));
    am.add_raws(&[&dyn_tx(&k, 0, to, 20_000_000, vec![])])
        .remove(0)
        .unwrap();
    let create = dyn_tx(&k, 1, None, 29_000_000, vec![0; 100 * 1024]);
    am.add_raws(&[&create]).remove(0).unwrap();
    let e = am
        .add_raws(&[&dyn_tx(&k, 2, to, 1 << 32, vec![])])
        .remove(0)
        .unwrap_err();
    assert!(e.contains("4294967295"), "{e}");
    let create = dyn_tx(&k, 2, None, 29_000_000, vec![0; 128 * 1024 + 1]);
    let e = am.add_raws(&[&create]).remove(0).unwrap_err();
    assert!(e.contains("131072"), "{e}");
    let os = pool_at("os", a, r#", "osakaTime": 0"#);
    let e = os
        .add_raws(&[&dyn_tx(&k, 0, to, 20_000_000, vec![])])
        .remove(0)
        .unwrap_err();
    assert!(e.contains("16777216"), "{e}");
}

/// A pool whose datacap holds `n` blob transactions.
fn capped(tag: &str, funded: Address, n: u64) -> PoolShared {
    let p = pool(tag, funded, false);
    p.set_blob_limits(BlobLimits {
        datacap: n * ONE,
        per_account: 0,
    });
    p
}

/// a full pool evicts the highest nonce of the worst paying sender for a better paying
/// newcomer, never leaves a nonce gap, and still refuses a newcomer that pays no more.
#[test]
fn a_full_pool_evicts_the_worst_blob_tx_for_a_better_one() {
    let ((k1, a1), (k2, _), (k3, _)) = (key(20), key(21), key(22));
    let p = capped("evict", a1, 3);
    for n in 0..2 {
        p.add_raws(&[&blob_tx_at(&k1, Some(0), 0, n, 1)])
            .remove(0)
            .unwrap();
    }
    p.add_raws(&[&blob_tx_at(&k2, Some(0), 0, 0, 3)])
        .remove(0)
        .unwrap();
    assert_eq!(p.blob_bytes(), 3 * ONE);
    // as cheap as the worst sender: refused, nothing evicted
    let e = p
        .add_raws(&[&blob_tx_at(&k3, Some(0), 0, 0, 1)])
        .remove(0)
        .unwrap_err();
    assert!(e.starts_with("blob pool full"), "{e}");
    assert_eq!(p.blob_bytes(), 3 * ONE);
    // better paying: the worst sender's highest nonce goes, its nonce 0 stays
    p.add_raws(&[&blob_tx_at(&k3, Some(0), 0, 0, 5)])
        .remove(0)
        .unwrap();
    assert_eq!(p.blob_bytes(), 3 * ONE);
    assert_eq!(p.pending_nonce(a1), Some(1));
    assert_eq!(p.lock().blobs.values().filter(|b| b.from == a1).count(), 1);
}

/// a gapped blob tx waits in a buffer, is promoted when the missing nonce comes and is
/// dropped after a minute; regular and blob txs of one sender never mix.
#[test]
fn blob_txs_are_gapless_and_exclusive_per_sender() {
    let (k, a) = key(23);
    let p = pool("gap", a, false);
    let h1 = p
        .add_raws(&[&blob_tx_at(&k, Some(0), 0, 1, 1)])
        .remove(0)
        .unwrap();
    assert_eq!((p.blob_bytes(), p.lock().gapped.len()), (0, 1));
    p.add_raws(&[&blob_tx_at(&k, Some(0), 0, 0, 1)])
        .remove(0)
        .unwrap();
    assert_eq!((p.blob_bytes(), p.lock().gapped.len()), (2 * ONE, 0));
    assert!(p.lock().raws.contains_key(&h1));
    // a regular tx from a blob sender is refused
    let to = Some(Address::repeat_byte(1));
    let e = p
        .add_raws(&[&dyn_tx(&k, 2, to, 21_000, vec![])])
        .remove(0)
        .unwrap_err();
    assert_eq!(e, "address already reserved");
    // and a blob tx from a regular sender
    let (k3, a3) = key(25);
    let q = pool("gap2", a3, false);
    q.add_raws(&[&dyn_tx(&k3, 0, to, 21_000, vec![])])
        .remove(0)
        .unwrap();
    let e = q
        .add_raws(&[&blob_tx_at(&k3, Some(0), 0, 1, 1)])
        .remove(0)
        .unwrap_err();
    assert_eq!(e, "address already reserved");
    // a buffered tx expires after a minute
    let (k4, a4) = key(26);
    let r = pool("gap3", a4, false);
    r.add_raws(&[&blob_tx_at(&k4, Some(0), 0, 3, 1)])
        .remove(0)
        .unwrap();
    assert_eq!(r.lock().gapped.len(), 1);
    for e in r.lock().gapped.values_mut() {
        e.0 -= GAPPED_LIFETIME + 1;
    }
    r.promote_gapped(r.core.head().1);
    assert_eq!((r.blob_bytes(), r.lock().gapped.len()), (0, 0));
}

/// Fails on main: after Osaka RPC refused a version-0 wrapper; geth converts it (`ToV1`).
#[test]
fn rpc_converts_a_version_0_sidecar_after_osaka() {
    let (k, a) = key(9);
    let p = pool("upcast", a, true);
    let v0 = blob_tx(&k, Some(0), 0);
    // a p2p delivery or restore (add_raws) stays strict
    let e = p.add_raws(&[&v0]).remove(0).unwrap_err();
    assert!(e.contains("version 0 not allowed"), "{e}");
    // the RPC path converts first; a bad blob still fails its proof
    assert_eq!(
        p.add_raw(&blob_tx(&k, Some(0), 1)).unwrap_err(),
        "invalid blob kzg proof"
    );
    let h = p.add_raw(&v0).unwrap();
    assert_eq!(
        h,
        keccak256(xone_executor::tx::consensus_encoding(&v0).unwrap())
    );
    let pooled = PoolApi::transaction(&p, h).unwrap();
    xone_executor::tx::check_sidecar(&pooled, true, true).unwrap();
    assert_eq!(p.blobs(&[vh()])[0].as_ref().unwrap().1.len(), 128);
    // before Osaka nothing is converted
    let (k2, a2) = key(10);
    let e = pool("upcast-pre", a2, false).add_raw(&blob_tx(&k2, Some(1), 0));
    assert!(e.unwrap_err().contains("version 1 not allowed"));
}

/// A signed type-2 transfer of 1 wei to `to`.
fn transfer(k: &SecretKey, to: Address) -> Vec<u8> {
    let body = |sig: Option<(u8, U256, U256)>| {
        let mut p = vec![];
        CHAIN.encode(&mut p);
        0u64.encode(&mut p);
        (2 * GWEI).encode(&mut p);
        (3 * GWEI).encode(&mut p);
        21_000u64.encode(&mut p);
        to.encode(&mut p);
        U256::from(1).encode(&mut p);
        Bytes::new().encode(&mut p);
        p.push(0xc0);
        if let Some((y, r, s)) = sig {
            y.encode(&mut p);
            r.encode(&mut p);
            s.encode(&mut p);
        }
        list(&p)
    };
    let mut pre = vec![2u8];
    pre.extend(body(None));
    let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
        Message::from_digest(keccak256(&pre).0),
        k,
    );
    let (id, rs) = sig.serialize_compact();
    let mut out = vec![2u8];
    out.extend(body(Some((
        u8::from(id),
        U256::from_be_slice(&rs[..32]),
        U256::from_be_slice(&rs[32..]),
    ))));
    out
}

/// off, pool warming reads nothing; on, it reads the sender and the target of a pending
/// transaction (and nothing is written: the head does not move).
#[test]
fn prewarm_is_off_by_default_and_reads_the_pending_keys_when_on() {
    let (k, a) = key(11);
    let p = pool("warm", a, false);
    p.add_raws(&[&transfer(&k, Address::repeat_byte(7))])
        .remove(0)
        .unwrap();
    let head = p.core.head();
    assert_eq!(p.prewarm_pool(), 0);
    assert_eq!(p.prewarm_runs(), 0);
    p.set_prewarm(true);
    assert_eq!(p.prewarm_pool(), 2); // sender and target
                                     // and the transaction ran once in the EVM on the head state
    assert_eq!(p.prewarm_runs(), 1);
    p.set_prewarm(false);
    assert_eq!(p.prewarm_pool(), 0);
    assert_eq!(p.core.head(), head);
}

/// the sidecars live in the blob store on disk, are read back from it, leave it with their
/// transaction, and come back after a restart without the 64 MiB backup.
#[test]
fn the_blob_store_keeps_sidecars_on_disk_and_over_a_restart() {
    let files = |d: &std::path::Path| {
        std::fs::read_dir(d)
            .unwrap()
            .filter(|e| {
                e.as_ref()
                    .unwrap()
                    .path()
                    .extension()
                    .and_then(|x| x.to_str())
                    == Some("blob")
            })
            .count()
    };
    let (k, a) = key(7);
    let p = pool("store", a, false);
    let dir = p.core.dir.join("blobpool");
    p.set_blob_store(&dir).unwrap();
    let good = blob_tx(&k, Some(0), 0);
    p.add_raws(&[&good]).remove(0).unwrap();
    assert_eq!(files(&dir), 1);
    let (bytes, n) = p.blob_store_usage();
    assert_eq!((bytes, n), (good.len() as u64, 1));
    assert_eq!(p.blobs(&[vh()])[0].as_ref().unwrap().0.len(), 131_072);
    let h = keccak256(xone_executor::tx::consensus_encoding(&good).unwrap());
    assert_eq!(PoolApi::transaction(&p, h), Some(Bytes::from(good.clone())));
    // the backup leaves the stored wrapper out
    assert_eq!(p.backup().unwrap().unwrap(), 0);
    // a 100% bump replaces it, and the replaced file goes
    let next = blob_tx_at(&k, Some(0), 0, 0, 2);
    p.add_raws(&[&next]).remove(0).unwrap();
    assert_eq!((files(&dir), p.blob_store_usage().1), (1, 1));
    assert_eq!(PoolApi::transaction(&p, h), None);
    // a restart adds it back from the store
    let again = PoolShared::new(p.core.clone()).unwrap();
    again.set_blob_store(&dir).unwrap();
    assert_eq!(again.load_blob_store(), (1, 1));
    assert_eq!(again.blobs(&[vh()])[0].as_ref().unwrap().0.len(), 131_072);
    assert_eq!(files(&dir), 1);
}

/// a pending transaction whose encoding cannot be read (its blob file is gone) is not a
/// block candidate: the producer indexes candidates by body position, and the body has only the raws.
#[test]
fn a_candidate_without_its_encoding_is_not_offered() {
    let (k, a) = key(8);
    let p = pool("noraw", a, false);
    let dir = p.core.dir.join("blobpool");
    p.set_blob_store(&dir).unwrap();
    p.add_raws(&[&blob_tx(&k, Some(0), 0)]).remove(0).unwrap();
    for e in std::fs::read_dir(&dir).unwrap() {
        std::fs::remove_file(e.unwrap().path()).unwrap();
    }
    let (pending, raws) = p.pending_raws(0, false);
    assert!(pending
        .values()
        .flatten()
        .all(|c| raws.contains_key(&c.tx.hash)));
    assert!(pending.is_empty());
}

/// Over any run of blob transactions per sender and any set of lost encodings, every
/// candidate has its encoding and a sender's candidates are the nonces before its first lost one (a later
/// nonce of that sender is no candidate either), so a body index is a candidate index.
#[test]
fn candidates_are_the_nonces_before_the_first_lost_encoding() {
    use proptest::prelude::*;
    use proptest::test_runner::{Config, TestRunner};
    let mut runner = TestRunner::new(Config::with_cases(12));
    runner
        .run(
            &(0u8..4, 0u8..4, any::<u8>(), any::<u8>()),
            |(n0, n1, lost0, lost1)| {
                let senders = [(key(20), n0, lost0), (key(21), n1, lost1)];
                let p = pool("prop-noraw", key(8).1, false);
                let dir = p.core.dir.join("blobpool");
                p.set_blob_store(&dir).unwrap();
                let mut want: std::collections::BTreeMap<Address, Vec<u64>> = Default::default();
                for ((k, a), n, lost) in &senders {
                    let mut live = true;
                    for nonce in 0..u64::from(*n) {
                        let raw = blob_tx_at(k, Some(0), 0, nonce, 1);
                        p.add_raws(&[&raw]).remove(0).unwrap();
                        if lost >> nonce & 1 == 1 {
                            let h = keccak256(xone_executor::tx::consensus_encoding(&raw).unwrap());
                            std::fs::remove_file(dir.join(format!("{h:x}.blob"))).unwrap();
                            live = false;
                        }
                        if live {
                            want.entry(*a).or_default().push(nonce);
                        }
                    }
                }
                let (pending, raws) = p.pending_raws(0, false);
                prop_assert!(pending
                    .values()
                    .flatten()
                    .all(|c| raws.contains_key(&c.tx.hash)));
                let got: std::collections::BTreeMap<Address, Vec<u64>> = pending
                    .iter()
                    .map(|(a, v)| (*a, v.iter().map(|c| c.tx.tx.nonce).collect()))
                    .collect();
                prop_assert_eq!(got, want);
                Ok(())
            },
        )
        .unwrap();
}

/// The pool decodes a PROOF-frame transaction under the profile of its head. With
/// `proofFramesTime` it is a transaction the pool then judges by its own rules; with `bogotaTime`
/// alone mode 3 is ASSERT and the payload is not one.
#[test]
fn pool_ingress_decodes_frame_transactions_from_the_bogota_fork() {
    use super::super::proof_fixtures::{genesis_json, proof_tx};
    let pool = |proof: bool, tag: &str| {
        let json = genesis_json(proof);
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&json).unwrap();
        let g = xone_chainspec::Genesis::from_json(&json).unwrap();
        let dir = std::env::temp_dir().join(format!("xone-proofpool-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(Core::open(spec, &g, &dir.join("xone"), 0).unwrap());
        PoolShared::new(core).unwrap()
    };
    let raw = proof_tx(vec![]);
    // before Bogota a type-6 transaction is not a known type
    pool(false, "off").add_raws(&[&raw]).remove(0).unwrap_err();
    let on = pool(true, "on").add_raws(&[&raw]).remove(0).unwrap_err();
    assert!(
        on.contains("validation prefix not recognized"),
        "Bogota: {on}"
    );
}
