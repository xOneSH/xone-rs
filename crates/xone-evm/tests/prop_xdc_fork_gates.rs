#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! P1c: the XDC fork-gated features against a model of the geth-XDC pin (`conformance/PIN`).
//! For any fork table and block number, the XDCx precompiles (0x1e, 0x28, 0x29, 0x2a) run exactly where
//! geth `activePrecompiledContracts` (`core/vm/contracts.go:240-285`, `contracts_xdc.go:92-105`) picks an
//! XDCx set, and the access list never warms them. The 0x89 sign route (`IsTIPSigning`), the 0x91-0x94
//! empty route (`IsTIPXDCXReceiver`) and the TRC21 fee owner (`> TIPTRC21Fee`,
//! `state_transition.go:507`) follow their rows. The model is written from the geth sources, not from
//! `xone_evm::spec`.

use alloy_primitives::Address;
use proptest::prelude::*;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_evm::{precompiles::row, spec::rules};

const XDCX: [u64; 4] = [0x1e, 0x28, 0x29, 0x2a];

/// The rows the gates read, as geth's `*big.Int` (`None` is `nil`).
#[derive(Debug, Clone)]
struct Table {
    byzantium: Option<u64>,
    istanbul: Option<u64>,
    cancellation_fee: Option<u64>,
    berlin: Option<u64>,
    london: Option<u64>,
    eip1559: Option<u64>,
    cancun: Option<u64>,
    prague: Option<u64>,
    osaka: Option<u64>,
    miner_disable: Option<u64>,
    signing: Option<u64>,
    trc21_fee: Option<u64>,
    xdcx: Option<u64>,
    receiver_disable: Option<u64>,
}

/// geth `isBlockForked`.
fn forked(f: Option<u64>, n: u64) -> bool {
    f.is_some_and(|f| n >= f)
}

impl Table {
    /// geth `activePrecompiledContracts` on an XDC chain: whether the chosen set holds the XDCx contracts.
    fn xdcx_runs(&self, n: u64) -> bool {
        // xdcPrecompiledContracts: the Cancun, Prague and Osaka XDC sets have none
        if forked(self.osaka, n) || forked(self.prague, n) || forked(self.cancun, n) {
            return false;
        }
        let miner_disable = forked(self.miner_disable, n);
        let istanbul = forked(self.cancellation_fee, n) || forked(self.istanbul, n);
        if forked(self.berlin, n) {
            !forked(self.eip1559, n) && !miner_disable
        } else if istanbul || forked(self.byzantium, n) {
            !miner_disable
        } else {
            false
        }
    }

    fn spec(&self) -> ChainSpec {
        let at = |f: Option<u64>| f.map_or(ForkBlock::Never, ForkBlock::At);
        let mut s = xone_chainspec::mainnet();
        s.byzantium = at(self.byzantium);
        s.istanbul = at(self.istanbul);
        s.effective.istanbul = at(self.istanbul);
        s.effective.tip_xdcx_cancellation_fee = at(self.cancellation_fee);
        s.tip_xdcx_cancellation_fee = at(self.cancellation_fee);
        s.berlin = at(self.berlin);
        s.london = at(self.london);
        s.eip1559 = at(self.eip1559);
        s.effective.eip1559 = at(self.eip1559);
        s.cancun = at(self.cancun);
        s.prague = at(self.prague);
        s.osaka = at(self.osaka);
        s.amsterdam = ForkBlock::Never;
        s.effective.tip_xdcx_miner_disable = at(self.miner_disable);
        s.tip_xdcx_miner_disable = at(self.miner_disable);
        s.effective.tip_signing = at(self.signing);
        s.tip_signing = at(self.signing);
        s.effective.tip_trc21_fee = at(self.trc21_fee);
        s.tip_trc21_fee = at(self.trc21_fee);
        s.effective.tip_xdcx = at(self.xdcx);
        s.tip_xdcx = at(self.xdcx);
        s.effective.tip_xdcx_receiver_disable = at(self.receiver_disable);
        s.tip_xdcx_receiver_disable = at(self.receiver_disable);
        s
    }
}

fn fork() -> impl Strategy<Value = Option<u64>> {
    prop_oneof![1 => Just(None), 4 => (0u64..64).prop_map(Some)]
}

/// geth `CheckConfigForkOrder`: Byzantium, Istanbul, Berlin and London are set in that order, each at or
/// after the one before, and a `nil` row leaves every later one `nil`. The XDC rows are not checked there.
fn ordered() -> impl Strategy<Value = [Option<u64>; 4]> {
    (0usize..=4, proptest::array::uniform4(0u64..16)).prop_map(|(set, steps)| {
        let mut at = 0;
        let mut out = [None; 4];
        for (i, step) in steps.iter().enumerate().take(set) {
            at += step;
            out[i] = Some(at);
        }
        out
    })
}

fn table() -> impl Strategy<Value = Table> {
    (
        (ordered(), fork(), fork(), fork(), fork()),
        (fork(), fork(), fork(), fork(), fork(), fork()),
    )
        .prop_map(|(([a, b, d, e], c, f, g, h), (i, j, k, l, m, o))| Table {
            byzantium: a,
            istanbul: b,
            cancellation_fee: c,
            berlin: d,
            london: e,
            eip1559: f,
            cancun: g,
            prague: h,
            osaka: i,
            miner_disable: j,
            signing: k,
            trc21_fee: l,
            xdcx: m,
            receiver_disable: o,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(4_000))]

    #[test]
    fn xdc_fork_gates_follow_the_geth_rows(t in table(), n in 0u64..72) {
        let spec = t.spec();
        let r = rules(&spec, n).unwrap();
        let p = row(&spec, &r, n);
        let (run, warm) = (p.executing(), p.warm());
        let want = t.xdcx_runs(n);
        for a in XDCX.map(Address::with_last_byte_u64) {
            prop_assert_eq!(run.contains(&a), want, "{} at {} in {:?}", a, n, t);
            prop_assert!(!warm.contains(&a), "{} is never warmed", a);
        }
        prop_assert_eq!(r.sign_tx_route, forked(t.signing, n));
        prop_assert_eq!(
            r.xdcx_empty_route,
            forked(t.xdcx, n) && !forked(t.receiver_disable, n)
        );
        prop_assert_eq!(r.fee_to_owner, t.trc21_fee.is_some_and(|f| n > f));
        // geth `StaticCall`: `readOnly := IsTIPXDCXCancellationFee`, so a STATICCALL frame may write
        // state below a set row. A nil row keeps STATICCALL read-only at every block.
        prop_assert_eq!(
            r.static_call_read_only,
            t.cancellation_fee.is_none_or(|f| n >= f),
            "static call at {} with row {:?}",
            n,
            t.cancellation_fee
        );
    }
}

trait LastByte {
    fn with_last_byte_u64(b: u64) -> Address;
}

impl LastByte for Address {
    fn with_last_byte_u64(b: u64) -> Address {
        Address::with_last_byte(u8::try_from(b).unwrap())
    }
}

/// The XDCx rule before the pin-exact switch above: Byzantium to `TIPXDCXMinerDisable`, never with the
/// EIP-1559 Berlin set or Cancun. It differs only where Prague or Osaka is on without Cancun, or Istanbul
/// is on through `TIPXDCXCancellationFee` without Byzantium; no built-in network has either, so their
/// precompile sets are unchanged at every fork boundary.
#[test]
fn built_in_networks_keep_their_xdcx_window() {
    for net in xone_chainspec::Network::ALL {
        let spec = net.spec();
        let mut at: Vec<u64> = spec
            .effective
            .rows()
            .into_iter()
            .map(|(_, f)| f)
            .chain([
                spec.byzantium,
                spec.berlin,
                spec.cancun,
                spec.prague,
                spec.osaka,
                spec.eip1559,
            ])
            .filter_map(|f| match f {
                ForkBlock::At(b) => Some(b),
                _ => None,
            })
            .flat_map(|b| [b.saturating_sub(1), b, b + 1])
            .collect();
        at.push(0);
        for n in at {
            let before = spec.byzantium.is_active(n)
                && !(spec.effective.tip_xdcx_miner_disable.is_active(n)
                    || (spec.berlin.is_active(n) && spec.is_eip1559(n))
                    || spec.cancun.is_active(n));
            let r = rules(&spec, n).unwrap();
            assert_eq!(r.xdcx_precompiles, before, "{net:?} at {n}");
        }
    }
}
