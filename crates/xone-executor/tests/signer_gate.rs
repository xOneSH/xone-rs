//! Rule B7: the signer gate of block import against geth-XDC `MakeSigner`
//! (`core/types/transaction_signing.go:41-60` at `conformance/PIN`, 6fc8e8c2). On an XDC chain the
//! London signer starts at `Eip1559Block`; before it the EIP-155 signer refuses every typed
//! transaction. So between `londonBlock` and `Eip1559Block` (mainnet 76,321,000 to 98,800,200)
//! geth-XDC has no type 1 or 2 transaction to price, and the 12.5 gwei BASEFEE price that the London-to-EIP-1559 window fix
//! describes is unreachable on a chain geth accepts. xOne refuses those blocks the same way.

use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_executor::signer_admits;

fn at(f: ForkBlock) -> u64 {
    match f {
        ForkBlock::At(n) => n,
        other => panic!("fork not scheduled: {other:?}"),
    }
}

fn check_window(spec: &ChainSpec, name: &str) {
    let london = at(spec.london);
    let eip1559 = at(spec.eip1559);
    assert!(london < eip1559, "{name}: the window exists");
    for n in [london, london + 1, (london + eip1559) / 2, eip1559 - 1] {
        assert!(signer_admits(spec, n, 0, 0), "{name} {n}: legacy");
        for ty in [1u8, 2] {
            assert!(
                !signer_admits(spec, n, 0, ty),
                "{name} {n}: geth-XDC's EIP-155 signer refuses type {ty} before Eip1559Block"
            );
        }
    }
    for n in [eip1559, eip1559 + 1] {
        for ty in [0u8, 1, 2] {
            assert!(
                signer_admits(spec, n, 0, ty),
                "{name} {n}: London signer, type {ty}"
            );
        }
    }
}

#[test]
fn xdc_chains_refuse_typed_transactions_before_eip1559_block() {
    check_window(&Network::Mainnet.spec(), "mainnet");
    check_window(&Network::Apothem.spec(), "apothem");
}

#[test]
fn mainnet_window_is_the_one_geth_xdc_names() {
    // the numbers in the geth-XDC comment at the gate
    let m = Network::Mainnet.spec();
    assert_eq!(at(m.london), 76_321_000);
    assert_eq!(at(m.eip1559), 98_800_200);
}

#[test]
fn ethereum_rules_keep_the_upstream_signers() {
    let spec = xone_chainspec::EthereumNetwork::Mainnet
        .spec()
        .expect("mainnet spec");
    for ty in [0u8, 1, 2] {
        assert!(signer_admits(&spec, 13_000_000, 1_628_000_013, ty));
    }
}

/// Only geth-XDC's Prague signer knows a set-code (type 4) transaction. Mainnet has no Prague
/// block, so a type 4 transaction makes any mainnet block invalid, even one to 0x89 that never
/// reaches revm; Apothem admits it from its Prague block on.
#[test]
fn xdc_chains_refuse_set_code_transactions_before_prague() {
    let m = Network::Mainnet.spec();
    assert_eq!(m.prague, ForkBlock::Never);
    for n in [at(m.eip1559), 100_000_000] {
        assert!(signer_admits(&m, n, 0, 2), "mainnet {n}: type 2 control");
        assert!(!signer_admits(&m, n, 0, 4), "mainnet {n}: no Prague signer");
    }
    let a = Network::Apothem.spec();
    let prague = at(a.prague);
    assert!(
        !signer_admits(&a, prague - 1, 0, 4),
        "apothem before Prague"
    );
    for n in [prague, prague + 1] {
        assert!(signer_admits(&a, n, 0, 4), "apothem {n}: Prague signer");
    }
}
