//! P1c: the import signer gate equals geth-XDC `MakeSigner` for any fork table.
//!
//! Reference model, written from `core/types/transaction_signing.go` `MakeSigner` (geth-XDC at
//! `conformance/PIN`): the Prague signer if Prague is on, else the Cancun signer, else (XDC) the
//! London signer from `Eip1559Block`, else the EIP-155 signer. Prague knows types 0 to 4,
//! Cancun 0 to 3, London 0 to 2, EIP-155 only legacy. The model reads the fork table as plain
//! block numbers and shares no code with `signer_admits` or the `ChainSpec` predicates.
//!
//! Type 3 is left out: `signer_admits` passes it on and the blob rules refuse it later, so the
//! gate alone is not the whole verdict for that type.

use proptest::prelude::*;
use xone_chainspec::{ForkBlock, Network};
use xone_executor::signer_admits;

#[derive(Debug, Clone, Copy)]
enum Signer {
    Eip155,
    London,
    Cancun,
    Prague,
}

fn on(fork: Option<u64>, n: u64) -> bool {
    fork.is_some_and(|at| n >= at)
}

fn model(eip1559: Option<u64>, cancun: Option<u64>, prague: Option<u64>, n: u64, ty: u8) -> bool {
    let signer = if on(prague, n) {
        Signer::Prague
    } else if on(cancun, n) {
        Signer::Cancun
    } else if on(eip1559, n) {
        Signer::London
    } else {
        Signer::Eip155
    };
    let newest = match signer {
        Signer::Eip155 => 0,
        Signer::London => 2,
        Signer::Cancun => 3,
        Signer::Prague => 4,
    };
    ty <= newest
}

fn fork() -> impl Strategy<Value = Option<u64>> {
    prop_oneof![Just(None), (0u64..=40).prop_map(Some)]
}

fn row(f: Option<u64>) -> ForkBlock {
    f.map_or(ForkBlock::Never, ForkBlock::At)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4096))]

    /// Any order of Eip1559, Cancun and Prague blocks (including a later fork before an earlier
    /// one, or a fork unset), any block, types 0, 1, 2 and 4: the gate admits the type exactly
    /// when the geth-XDC signer for that block knows it.
    #[test]
    fn signer_gate_equals_make_signer(
        eip1559 in fork(),
        cancun in fork(),
        prague in fork(),
        n in 0u64..=48,
        ty in prop_oneof![Just(0u8), Just(1), Just(2), Just(4)],
        net in prop_oneof![Just(Network::Mainnet), Just(Network::Apothem)],
    ) {
        let mut spec = net.spec();
        prop_assert!(!spec.ethereum_rules);
        spec.eip1559 = row(eip1559);
        spec.cancun = row(cancun);
        spec.prague = row(prague);
        prop_assert_eq!(
            signer_admits(&spec, n, 0, ty),
            model(eip1559, cancun, prague, n, ty),
            "{:?} block {} type {} (eip1559 {:?}, cancun {:?}, prague {:?})",
            net, n, ty, eip1559, cancun, prague
        );
    }
}
