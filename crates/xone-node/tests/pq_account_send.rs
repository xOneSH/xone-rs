#![cfg(feature = "pq-devnet")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "integration test: a panic is the failure report"
)]
//! `xone pq account-keygen` and `xone pq send`: a key file of an account
//! scheme, written and opened as the CLI does, signs a type `0x50` mode 0 (registration) and then a
//! mode 1 that the executor's own rule (`xone_executor::pq_devnet::validate`, both signatures and
//! the registry transition) accepts on a chain with `pqTxBlock`. A changed field after signing, or
//! the key of another scheme, is refused.

use std::collections::HashMap;

use alloy_primitives::{Address, Bytes, TxKind, B256, U256};
use xone_chainspec::ForkBlock;
use xone_node::pq_account::{keygen_file, open, scheme_id, sign_tx};
use xone_primitives::pq_tx::{PqTx, MODE_HYBRID, MODE_REGISTER};
use xone_signer::LocalSigner;

fn rules() -> xone_evm::spec::XdcRules {
    let mut s = xone_chainspec::devnet();
    s.pq_block = ForkBlock::At(1);
    s.pq_tx_block = ForkBlock::At(1);
    s.eip1559 = ForkBlock::At(0);
    let r = xone_evm::spec::rules(&s, 5).unwrap();
    assert!(r.pq_tx);
    r
}

fn tx(chain_id: u64, nonce: u64, mode: u8, alg: u16, pk: &[u8]) -> PqTx {
    PqTx {
        chain_id,
        nonce,
        max_priority_fee: U256::from(1),
        max_fee: U256::from(100_000_000_000u64),
        gas: 3_000_000,
        to: TxKind::Call(Address::with_last_byte(0x99)),
        value: U256::from(5),
        data: Bytes::new(),
        access_list: vec![],
        mode,
        pq_alg: alg,
        pq_public_key: if mode == MODE_REGISTER {
            Bytes::copy_from_slice(pk)
        } else {
            Bytes::new()
        },
        auth: Bytes::new(),
    }
}

/// `sign_tx` names both scheme ids when the transaction and the key disagree, for an ML-DSA and an
/// SLH-DSA key, before it signs anything. The text is the whole error, so a refusal by a later
/// check (the verifier or the decode) does not pass for it.
#[test]
fn a_key_of_another_scheme_is_refused_by_name_before_signing() {
    let dir = tempfile::tempdir().unwrap();
    let password = dir.path().join("password");
    std::fs::write(&password, "pq account scheme\n").unwrap();
    std::fs::set_permissions(
        &password,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let ecdsa = LocalSigner::from_dev_seed("pq-account-scheme").unwrap();
    let me = ecdsa.address();
    let chain_id = xone_chainspec::devnet().chain_id;
    for (scheme, other) in [("mldsa44", 0x0002u16), ("slh-dsa-sha2-128f", 0x0008)] {
        let id = scheme_id(scheme).unwrap();
        let file = dir.path().join(format!("{scheme}.json"));
        keygen_file(id, &password, &file, true).unwrap();
        let key = open(&file, &password).unwrap();
        let e = sign_tx(tx(chain_id, 0, MODE_HYBRID, other, &[]), &ecdsa, me, &key).unwrap_err();
        assert_eq!(
            e,
            format!("the transaction names id {other:#06x}, the key is {id:#06x}")
        );
    }
}

/// ML-DSA-44, ML-DSA-87 and one SLH-DSA set of ids 11 to 21 (the fast
/// SHA2-128f): keygen to a file, open, register, send, as `xone pq send` does.
#[test]
fn a_cli_key_registers_and_sends_under_the_executor_rule() {
    let dir = tempfile::tempdir().unwrap();
    let password = dir.path().join("password");
    std::fs::write(&password, "pq account send\n").unwrap();
    // the password reader refuses a file that group or others can read
    std::fs::set_permissions(
        &password,
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    let rules = rules();
    let chain_id = xone_chainspec::devnet().chain_id;
    for (i, scheme) in ["mldsa44", "mldsa87", "slh-dsa-sha2-128f"]
        .into_iter()
        .enumerate()
    {
        let id = scheme_id(scheme).unwrap();
        let file = dir.path().join(format!("{scheme}.json"));
        let (_, len) = keygen_file(id, &password, &file, true).unwrap();
        assert_eq!(len, xone_primitives::pq_sizes(id).unwrap().public_key);
        // a second keygen to the same file is refused and leaves the file as it was
        let before = std::fs::read(&file).unwrap();
        assert!(keygen_file(id, &password, &file, true).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), before);
        let key = open(&file, &password).unwrap();
        assert_eq!(key.algorithm, id);

        let ecdsa = LocalSigner::from_dev_seed(&format!("pq-account-send-{i}")).unwrap();
        let me = ecdsa.address();
        let mut state: HashMap<B256, U256> = HashMap::new();
        let sload = |s: &HashMap<B256, U256>| {
            let s = s.clone();
            move |k: B256| s.get(&k).copied().unwrap_or_default()
        };

        // mode 0: the key goes into the registry
        let t0 = sign_tx(
            tx(chain_id, 0, MODE_REGISTER, id, &key.public_key),
            &ecdsa,
            me,
            &key,
        )
        .unwrap();
        assert_eq!(PqTx::decode(&t0.encode()).unwrap(), t0);
        assert_eq!(t0.sender().unwrap(), me);
        let writes = xone_executor::pq_devnet::validate(&t0, me, &rules, sload(&state))
            .unwrap_or_else(|e| panic!("{scheme}: mode 0 refused: {e}"));
        assert!(!writes.is_empty());
        // a changed value after signing: both parts no longer match
        let mut bad = t0.clone();
        bad.value = U256::from(6);
        let from = bad.sender().unwrap_or(me);
        assert!(xone_executor::pq_devnet::validate(&bad, from, &rules, sload(&state)).is_err());
        state.extend(writes);

        // mode 1 from the registered account
        let t1 = sign_tx(tx(chain_id, 1, MODE_HYBRID, id, &[]), &ecdsa, me, &key).unwrap();
        assert!(t1.pq_public_key.is_empty());
        xone_executor::pq_devnet::validate(&t1, me, &rules, sload(&state))
            .unwrap_or_else(|e| panic!("{scheme}: mode 1 refused: {e}"));
        // a second registration of the same account is refused
        let again = sign_tx(
            tx(chain_id, 2, MODE_REGISTER, id, &key.public_key),
            &ecdsa,
            me,
            &key,
        )
        .unwrap();
        assert!(xone_executor::pq_devnet::validate(&again, me, &rules, sload(&state)).is_err());
        // the transaction names another scheme than the key: the signer refuses it
        assert!(sign_tx(tx(chain_id, 1, MODE_HYBRID, 0x0002, &[]), &ecdsa, me, &key).is_err());
    }
}
