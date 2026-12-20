#![cfg(feature = "pq-devnet")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! Type `0x50` transactions built by a second implementation (JavaScript, seeded test
//! keys, `conformance/vectors/pq-tx/node-0x50.json`) through the decoder and the block executor.
//! The bytes and the hashes must agree, and every case must have its expected outcome. That
//! covers the copied PQ signature, the 0x89 nonce burn and the
//! state-gas controls behind the registry price.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use serde_json::Value;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_executor::tx::TxError;
use xone_executor::{execute_unsealed, BlockOutcome, ExecError};
use xone_primitives::pq_tx::{PqTx, PQ_REGISTRY_ADDRESS};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

mod support;
use support::World;

fn vectors() -> Value {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../conformance/vectors/pq-tx/node-0x50.json"
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn hex(s: &str) -> Vec<u8> {
    alloy_primitives::hex::decode(s.trim_start_matches("0x")).unwrap()
}

fn raw(v: &Value, label: &str) -> Bytes {
    hex(v["txs"][label]["raw"].as_str().unwrap()).into()
}

fn addr(v: &Value, who: &str) -> Address {
    v["accounts"][who]["address"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

/// The devnet spec on chain 5051 with Prague from 0 and `pqTxBlock` at 5.
fn devnet_5051() -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.chain_id = 5051;
    s.pq_block = ForkBlock::At(1);
    s.pq_tx_block = ForkBlock::At(5);
    s.eip1559 = ForkBlock::At(0);
    s.prague = ForkBlock::At(0);
    s
}

/// The built-in QNet spec (Amsterdam from 4,500, `pqBlock` 5,400) with the row it lacks.
fn qnet() -> ChainSpec {
    let mut s = xone_chainspec::Network::Qnet.spec();
    assert_eq!(s.pq_tx_block, ForkBlock::Never);
    s.pq_tx_block = ForkBlock::At(4_503);
    s
}

fn genesis(v: &Value) -> World {
    let mut w = World::default();
    for who in ["alice", "bob", "carol"] {
        w.accounts.insert(
            addr(v, who),
            Account {
                balance: WideBalance::from(U256::from(10u128.pow(24))),
                ..Account::default()
            },
        );
    }
    w
}

/// A V2 header extra inside the block's epoch (not a switch), for the QNet spec.
fn v2_extra(spec: &ChainSpec, number: u64) -> Bytes {
    use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
    match spec.xdpos.v2.as_ref() {
        // Every block past the spec's V2 switch carries the extra, whatever its `pqBlock`.
        // The devnet-based 5051 spec switches at 2,700 and runs at block 5, so it gets none.
        Some(v2) if number > v2.switch_block => {
            let round = 1_850 + number;
            ExtraFieldsV2 {
                round,
                quorum_cert: QuorumCert {
                    proposed_block_info: BlockInfo {
                        hash: B256::ZERO,
                        round: round - 1,
                        number: number - 1,
                    },
                    signatures: vec![],
                    gap_number: 1_350,
                },
            }
            .encode_extra()
            .into()
        }
        _ => Bytes::new(),
    }
}

fn run(
    spec: &ChainSpec,
    w: &World,
    txs: Vec<Bytes>,
    number: u64,
) -> Result<BlockOutcome, ExecError> {
    let base_fee = xone_evm::basefee::base_fee_for_block(spec, number).map(U256::from);
    let parent = Header {
        number: number - 1,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number,
        gas_limit: 30_000_000,
        timestamp: number,
        base_fee,
        extra_data: v2_extra(spec, number),
        ..Header::default()
    };
    let body = Body {
        transactions: txs,
        uncles: vec![],
        withdrawals: None,
    };
    execute_unsealed(spec, w, &header, Address::ZERO, &body, &parent, w)
}

fn apply(w: &mut World, out: &BlockOutcome) {
    for (a, acc) in &out.diff.accounts {
        match acc {
            Some(acc) => w.accounts.insert(*a, acc.clone()),
            None => w.accounts.remove(a),
        };
    }
    for (k, val) in &out.diff.storage {
        w.slots.insert(*k, *val);
    }
    for (k, c) in &out.codes {
        w.codes.insert(*k, c.clone());
    }
}

/// The owner word of `key` at 0x5050: slot `keccak256(keccak256(key) || 2)`.
fn owner(w: &World, key: &[u8]) -> Address {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(keccak256(key).as_slice());
    b[63] = 2;
    let v = w
        .slots
        .get(&(PQ_REGISTRY_ADDRESS, keccak256(b)))
        .copied()
        .unwrap_or(U256::ZERO);
    Address::from_word(B256::from(v))
}

fn refused_type(r: &Result<BlockOutcome, ExecError>, ty: u8) -> bool {
    matches!(r, Err(ExecError::Tx { error: TxError::Type(t), .. }) if *t == ty)
}

fn invalid(r: &Result<BlockOutcome, ExecError>, why: &str) -> bool {
    matches!(r, Err(ExecError::Execution { index: 0, reason }) if reason.contains(why))
}

/// Every `0x50` decodes, re-encodes to the same bytes, and has the signing digest, `M_c`, `M'`,
/// full hash and sender the other implementation computed.
#[test]
fn second_implementation_bytes_and_hashes_agree() {
    let v = vectors();
    let mut checked = 0;
    for (label, e) in v["txs"].as_object().unwrap() {
        let b = hex(e["raw"].as_str().unwrap());
        assert_eq!(
            format!("{}", keccak256(&b)),
            e["fullHash"].as_str().unwrap(),
            "{label}"
        );
        let Some(sender) = e["sender"].as_str() else {
            continue;
        };
        let Ok(t) = PqTx::decode(&b) else {
            assert_eq!(label, "neg-truncated");
            continue;
        };
        assert_eq!(t.encode(), b, "{label}");
        let from: Address = sender.parse().unwrap();
        assert_eq!(t.sender().unwrap(), from, "{label}");
        assert_eq!(
            format!("{}", t.signing_hash()),
            e["signingDigest"].as_str().unwrap()
        );
        assert_eq!(
            format!("{}", keccak256(t.hybrid_preimage())),
            e["hybridMessageHash"].as_str().unwrap()
        );
        assert_eq!(
            format!("{}", keccak256(t.pq_message(from))),
            e["pqMessageHash"].as_str().unwrap(),
            "{label}"
        );
        checked += 1;
    }
    assert_eq!(checked, 9);
}

/// Alice's registration vector on `spec` at `p`. `want` is its gas there, or `None` where its
/// 2,000,000 gas limit is short of the price (an invalid block); the registry it leaves is then
/// taken from the same transaction on the devnet spec, which writes the same words.
fn register(spec: &ChainSpec, w: &World, p: u64, want: Option<u64>) -> BlockOutcome {
    let v = vectors();
    let tx = vec![raw(&v, "alice-register-n0")];
    match want {
        Some(gas) => {
            let out = run(spec, w, tx, p).unwrap();
            assert_eq!(out.receipts[0].gas_used, gas);
            out
        }
        None => {
            let r = run(spec, w, tx.clone(), p);
            assert!(invalid(&r, "gas"), "{:?}", r.map(|o| o.gas_used));
            run(&devnet_5051(), w, tx, 5).unwrap()
        }
    }
}

/// Registration, mode 1, each refused case, the 0x89 case and the front-run copy, on `spec`
/// with `pqTxBlock` at `p`. `gas` holds the registration gas ([`register`]) and mode 1 gas.
fn flow(spec: &ChainSpec, p: u64, gas: (Option<u64>, u64)) {
    let v = vectors();
    let alice = addr(&v, "alice");
    let alice_pk = hex(v["accounts"]["alice"]["mldsaPublicKey"].as_str().unwrap());
    let tx = |l: &str| vec![raw(&v, l)];
    let mut w = genesis(&v);
    assert!(refused_type(
        &run(spec, &w, tx("alice-register-n0"), p - 1),
        0x50
    ));
    let out = register(spec, &w, p, gas.0);
    apply(&mut w, &out);
    assert_eq!(owner(&w, &alice_pk), alice);
    let out = run(spec, &w, tx("alice-hybrid-n1"), p + 1).unwrap();
    assert_eq!(out.receipts[0].gas_used, gas.1);
    // the re-signed twin is valid alone, and a stale nonce once the original is in
    assert!(run(spec, &w, tx("neg-resigned-replay"), p + 1).is_ok());
    apply(&mut w, &out);
    let n = p + 2;
    assert!(refused_type(
        &run(spec, &w, tx("neg-legacy-after-register"), n),
        0
    ));
    assert!(invalid(
        &run(spec, &w, tx("neg-wrong-domain"), n),
        "not hybrid"
    ));
    assert!(matches!(
        run(spec, &w, tx("neg-high-s"), n),
        Err(ExecError::Tx {
            error: TxError::Signature,
            ..
        })
    ));
    assert!(invalid(
        &run(spec, &w, tx("neg-key-taken"), n),
        "registered to another"
    ));
    assert!(matches!(
        run(spec, &w, tx("neg-truncated"), n),
        Err(ExecError::Tx {
            error: TxError::Rlp(_),
            ..
        })
    ));
    assert!(matches!(
        run(spec, &w, tx("neg-mode2"), n),
        Err(ExecError::Tx {
            error: TxError::Rlp(_),
            ..
        })
    ));
    assert!(matches!(
        run(spec, &w, tx("neg-wrong-chain"), n),
        Err(ExecError::Tx {
            error: TxError::ChainId { .. },
            ..
        })
    ));
    assert!(invalid(
        &run(spec, &w, tx("neg-mode1-unregistered"), n),
        "not hybrid"
    ));
    assert!(invalid(
        &run(spec, &w, tx("neg-pq-wrong-key"), n),
        "does not verify"
    ));
    assert!(invalid(
        &run(spec, &w, tx("neg-resigned-replay"), n),
        "nonce"
    ));
    // Hybrid alice, no 0x88 candidate, has no classical 0x89 path, so her nonce 2 stays hers
    assert!(refused_type(&run(spec, &w, tx("neg-legacy-to-0x89"), n), 0));
    let out = run(spec, &w, tx("alice-hybrid-n2"), n).unwrap();
    assert_eq!(out.receipts[0].gas_used, gas.1);

    // Bob's copy of alice's pending registration (her PQ signature, his secp256k1 part)
    let w = genesis(&v);
    assert!(invalid(
        &run(spec, &w, tx("neg-key-taken"), p),
        "does not verify"
    ));
    let both = vec![raw(&v, "neg-key-taken"), raw(&v, "alice-register-n0")];
    assert!(invalid(&run(spec, &w, both, p), "does not verify"));
    let out = register(spec, &w, p, gas.0);
    let mut w = w;
    apply(&mut w, &out);
    assert_eq!(owner(&w, &alice_pk), alice);
}

#[test]
fn the_second_implementation_flow_on_a_devnet_spec() {
    flow(&devnet_5051(), 5, (Some(1_514_906), 221_202));
}

/// Under QNet's Amsterdam rules the 63 registry words cost 12,100 regular and 97,920 state
/// gas each, 63 * 87,920 = 5,538,960 more than the flat 22,100 (7,237,466 in all, from the
/// 1,698,506 it cost before), so the vector's 2,000,000 gas limit, signed at the flat price, makes
/// the block invalid. Mode 1 only reads the registry and costs the same.
#[test]
fn the_second_implementation_flow_on_qnet_with_a_pq_tx_row() {
    flow(&qnet(), 4_503, (None, 221_202));
}

/// What a new recipient account and one storage set cost, the comparison behind the
/// registry price (`pq-tx-type.md` section 4): 21,000 and 43,106 on the devnet Prague spec,
/// 204,600 and 125,026 under QNet's Amsterdam rules, where a registry word now costs what the
/// `SSTORE` set costs there (12,100 regular and 97,920 state gas).
#[test]
fn the_state_gas_controls() {
    let v = vectors();
    for (spec, n, want) in [
        (devnet_5051(), 5, (21_000, 43_106)),
        (qnet(), 4_503, (204_600, 125_026)),
    ] {
        let mut w = genesis(&v);
        let code = Bytes::from_static(&[0x60, 0x01, 0x60, 0x00, 0x55, 0x00]);
        let h = keccak256(&code);
        w.codes.insert(h, code);
        w.accounts.insert(
            Address::with_last_byte(0x77),
            Account {
                code_hash: h,
                ..Account::default()
            },
        );
        let a = run(&spec, &w, vec![raw(&v, "ctl-legacy-value-new-account")], n).unwrap();
        let b = run(&spec, &w, vec![raw(&v, "ctl-legacy-sstore-set")], n).unwrap();
        assert_eq!(
            (a.receipts[0].gas_used, b.receipts[0].gas_used),
            want,
            "chain {}",
            spec.chain_id
        );
    }
}
