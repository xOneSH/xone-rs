#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! type `0x50` decodes only under a block's `pq_tx` rule (from `pqTxBlock`) and only in a
//! `pq-devnet` build. Before the row a block with a `0x50` is invalid as an unknown type; from it a
//! `0x50` whose PQ part does not verify makes the block invalid, on revm and on evm2
//! (`tests/pq_tx_exec.rs` executes valid ones). The process-wide engine choice is switched inside
//! one test.

use alloy_primitives::{keccak256, Address, Bytes, TxKind, U256};
use k256::ecdsa::SigningKey;
use xone_chainspec::ForkBlock;
use xone_consensus::verify::Body;
use xone_evm::frame::Profile;
use xone_executor::tx::{decode_rules, TxError};
use xone_executor::{execute_unsealed, ExecError};
use xone_primitives::pq_tx::{PqTx, MODE_HYBRID, MODE_REGISTER, PQ_TX_TYPE};
use xone_primitives::Header;

mod support;
use support::World;

/// ML-DSA-65 sizes: public key, and the hybrid signature (secp256k1 65 + ML-DSA-65 3,309).
const KEY: usize = 1_952;
const AUTH: usize = 65 + 3_309;

/// A 0x50 transaction whose secp256k1 part is valid; its PQ part is zeros (decode checks only
/// sizes; execution refuses it).
fn signed(chain_id: u64, mode: u8) -> (PqTx, Address) {
    let sk = SigningKey::from_slice(&[7u8; 32]).unwrap();
    let p = sk.verifying_key().to_encoded_point(false);
    let from = Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..]);
    let mut t = PqTx {
        chain_id,
        nonce: 0,
        max_priority_fee: U256::from(1),
        max_fee: U256::from(2),
        gas: 100_000,
        to: TxKind::Call(Address::with_last_byte(9)),
        value: U256::ZERO,
        data: Bytes::new(),
        access_list: vec![],
        mode,
        pq_alg: 0x0002,
        pq_public_key: if mode == MODE_REGISTER {
            vec![1u8; KEY].into()
        } else {
            Bytes::new()
        },
        auth: Bytes::new(),
    };
    let (sig, id) = sk
        .sign_prehash_recoverable(keccak256(t.hybrid_preimage()).as_slice())
        .unwrap();
    let mut auth = sig.to_bytes().to_vec();
    auth.push(id.to_byte());
    auth.resize(AUTH, 0);
    t.auth = auth.into();
    (t, from)
}

fn block(raw: &[u8], chain_id: u64, pq_tx: bool) -> Result<xone_executor::Tx, TxError> {
    decode_rules(raw, chain_id, None, true, Profile::Hegota0, pq_tx)
}

/// Without the rule `0x50` is the unknown type it was; with it, only a `pq-devnet` build decodes it.
#[test]
fn a_pq_tx_decodes_only_under_the_rule_and_the_feature() {
    for mode in [MODE_REGISTER, MODE_HYBRID] {
        let (t, from) = signed(551, mode);
        let raw = t.encode();
        assert_eq!(
            block(&raw, 551, false).unwrap_err(),
            TxError::Type(PQ_TX_TYPE)
        );
        let on = block(&raw, 551, true);
        if cfg!(feature = "pq-devnet") {
            let tx = on.unwrap();
            assert_eq!(
                (tx.ty, tx.from, tx.nonce, tx.gas),
                (PQ_TX_TYPE, from, 0, 100_000)
            );
            assert_eq!(tx.to, Some(Address::with_last_byte(9)));
        } else {
            assert_eq!(on.unwrap_err(), TxError::Type(PQ_TX_TYPE));
        }
        // the classical decode never admits it
        assert_eq!(
            xone_executor::tx::decode(&raw, 551).unwrap_err(),
            TxError::Type(PQ_TX_TYPE)
        );
        // a stored block's transaction (sync sender hints, RPC reads) decodes in a pq-devnet build
        let stored = xone_executor::tx::decode_stored(&raw, 551, None);
        if cfg!(feature = "pq-devnet") {
            assert_eq!(stored.unwrap().from, from);
        } else {
            assert_eq!(stored.unwrap_err(), TxError::Type(PQ_TX_TYPE));
        }
    }
}

/// Malformed and oversize `0x50` input is refused by the decode itself (not as an unknown type).
#[cfg(feature = "pq-devnet")]
#[test]
fn malformed_and_oversize_pq_txs_are_refused() {
    let (good, _) = signed(551, MODE_REGISTER);
    let with = |f: &dyn Fn(&mut PqTx)| {
        let mut t = good.clone();
        f(&mut t);
        t.encode()
    };
    let mut trailing = good.encode();
    trailing.push(0);
    let mut junk = vec![PQ_TX_TYPE];
    junk.extend(std::iter::repeat_n(0xab, 5_340));
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty payload", vec![PQ_TX_TYPE]),
        ("empty list", vec![PQ_TX_TYPE, 0xc0]),
        ("junk", junk),
        ("trailing byte", trailing),
        ("mode 2", with(&|t| t.mode = 2)),
        ("unknown algorithm", with(&|t| t.pq_alg = 0x0001)),
        (
            "short key",
            with(&|t| t.pq_public_key = vec![1u8; KEY - 1].into()),
        ),
        (
            "oversize key",
            with(&|t| t.pq_public_key = vec![1u8; KEY + 1].into()),
        ),
        ("key in mode 1", with(&|t| t.mode = MODE_HYBRID)),
        ("short auth", with(&|t| t.auth = vec![0u8; AUTH - 1].into())),
        (
            "oversize auth",
            with(&|t| t.auth = vec![0u8; AUTH + 1].into()),
        ),
        ("no signature", with(&|t| t.auth = vec![0u8; AUTH].into())),
    ];
    for (name, raw) in cases {
        let e = block(&raw, 551, true).unwrap_err();
        assert!(!matches!(e, TxError::Type(_)), "{name}: {e:?}");
    }
    assert!(matches!(
        block(&good.encode(), 552, true),
        Err(TxError::ChainId {
            have: 551,
            want: 552
        })
    ));
}

/// Run a one-transaction block at `number` on the devnet spec with `pqTxBlock` at 5.
fn run(raw: Vec<u8>, number: u64) -> Result<(), ExecError> {
    let mut spec = xone_chainspec::devnet();
    spec.pq_block = ForkBlock::At(1);
    spec.pq_tx_block = ForkBlock::At(5);
    spec.eip1559 = ForkBlock::At(0);
    let w = World::default();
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
        base_fee: xone_evm::basefee::base_fee_for_block(&spec, number).map(U256::from),
        ..Header::default()
    };
    let body = Body {
        transactions: vec![raw.into()],
        uncles: vec![],
        withdrawals: None,
    };
    execute_unsealed(&spec, &w, &header, Address::ZERO, &body, &parent, &w).map(|_| ())
}

/// Before `pqTxBlock` a `0x50` is the unknown type at decode, as before the row. From it the
/// block decodes the transaction (a malformed one fails as malformed), and one whose ML-DSA part
/// does not verify (here zeros) makes the block invalid, not a failed transaction: no state
/// changes either way. The same on revm and on evm2.
#[test]
fn a_block_with_a_bad_pq_tx_is_invalid_before_and_from_pq_tx_block_on_both_engines() {
    let id = xone_chainspec::devnet().chain_id;
    let (t, _) = signed(id, MODE_REGISTER);
    let valid = t.encode();
    let mut bad = t.clone();
    bad.mode = 2;
    let bad = bad.encode();
    let unknown = |r: &Result<(), ExecError>| {
        matches!(
            r,
            Err(ExecError::Tx {
                index: 0,
                error: TxError::Type(PQ_TX_TYPE)
            })
        )
    };
    let mut engines = vec![xone_evm::api::Engine::Revm];
    if cfg!(feature = "evm2-backend") {
        engines.push(xone_evm::api::Engine::Evm2);
    }
    for e in engines {
        xone_executor::set_exec_backend(e).unwrap();
        for n in [2, 4] {
            assert!(unknown(&run(valid.clone(), n)), "{e} block {n}");
            assert!(unknown(&run(bad.clone(), n)), "{e} block {n}");
        }
        for n in [5, 6] {
            let r = run(valid.clone(), n);
            if cfg!(feature = "pq-devnet") {
                assert!(
                    matches!(&r, Err(ExecError::Execution { index: 0, .. })),
                    "{e} block {n}: {r:?}"
                );
            } else {
                assert!(unknown(&r), "{e} block {n}");
            }
            let r = run(bad.clone(), n);
            if cfg!(feature = "pq-devnet") {
                assert!(
                    matches!(
                        r,
                        Err(ExecError::Tx {
                            index: 0,
                            error: TxError::Rlp(_)
                        })
                    ),
                    "{e} block {n}: {r:?}"
                );
            } else {
                assert!(unknown(&r), "{e} block {n}");
            }
        }
    }
    xone_executor::set_exec_backend(xone_evm::api::Engine::Revm).unwrap();
}
