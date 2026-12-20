#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // integration test: a panic is the failure report
//! EIP-8151 restricted ECRECOVER on an XDC devnet row (`restrictedEcrecoverBlock`), end to end
//! through `api::run_tx_routed` under XDC rules. A contract calls `0x01` with exact gas limits and
//! stores each call's success and return word. XDC has no EIP-8038, so a successful recovery
//! costs 3,000 + 100 (code read) + 2,600 cold or 100 warm: 5,700 cold, 3,200 warm. A failed
//! recovery stays at 3,000. The output is empty when the recovered account holds code that is
//! not an EIP-7702 delegation. With the `evm2-backend` feature both engines must agree.

use alloy_primitives::{hex, keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::{ChainSpec, ForkBlock, Network};
use xone_evm::{
    api::{run_tx_routed, AccountView, Engine, ExecResult, State, StateDiff, TxInput},
    precompiles,
    spec::{self, XdcBlock},
};

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
}

impl Mem {
    fn put(mut self, a: Address, balance: U256, code: &[u8]) -> Self {
        let code = Bytes::copy_from_slice(code);
        let code_hash = if code.is_empty() {
            KECCAK256_EMPTY
        } else {
            keccak256(&code)
        };
        self.code.insert(code_hash, code);
        self.accounts.insert(
            a,
            AccountView {
                balance,
                nonce: 1,
                code_hash,
                code: None,
            },
        );
        self
    }
}

impl State for &mut Mem {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.accounts.get(&a).cloned())
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self.code.get(&h).cloned().unwrap_or_else(Bytes::new))
    }
    fn storage(&mut self, _: Address, _: U256) -> Result<U256, Infallible> {
        Ok(U256::ZERO)
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

const SENDER: Address = Address::with_last_byte(0xa1);
const CONTRACT: Address = Address::with_last_byte(0xc1);
const ECRECOVER: Address = Address::with_last_byte(1);
/// The geth `ecrecover` vector (`core/vm/contracts_test.go`): it recovers [`RECOVERED`].
const INPUT: &str = "456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3000000000000000000000000000000000000000000000000000000000000001c9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac80388256084f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada";
const RECOVERED: Address = Address::new(hex!("7156526fbd7a3c72969b54f64e42c10fbb768c8a"));
/// First block of the row in [`spec`]; Prague is at 18,000 on net2040.
const ROW: u64 = 19_000;

/// net2040 (XDC rules, Prague at 18,000) with the row at [`ROW`].
fn spec() -> ChainSpec {
    let mut s = Network::Net2040.spec();
    s.restricted_ecrecover = ForkBlock::At(ROW);
    s
}

fn push(c: &mut Vec<u8>, v: u64) {
    let b = v.to_be_bytes();
    let skip = b.iter().take_while(|x| **x == 0).count().min(7);
    c.push(0x60 + u8::try_from(7 - skip).unwrap());
    c.extend(&b[skip..]);
}

/// Copies the calldata to memory, then for each gas limit `g[i]` CALLs ECRECOVER with it:
/// slot `2i` = success, slot `2i + 1` = the return word (0 when nothing was returned).
fn calls(gas: &[u64]) -> Vec<u8> {
    let mut c = vec![0x36, 0x60, 0, 0x60, 0, 0x37];
    for (i, g) in (0u64..).zip(gas) {
        c.extend([0x60, 0, 0x60, 0x80, 0x52]); // MSTORE(0x80, 0)
        c.extend([0x60, 0x20, 0x60, 0x80, 0x36, 0x60, 0, 0x60, 0, 0x60, 0x01]);
        push(&mut c, *g);
        c.push(0xf1);
        push(&mut c, 2 * i);
        c.push(0x55);
        c.extend([0x60, 0x80, 0x51]);
        push(&mut c, 2 * i + 1);
        c.push(0x55);
    }
    c.push(0x00);
    c
}

/// What the recovered account holds.
#[derive(Clone, Copy, Debug)]
enum Held {
    Nothing,
    Plain,
    Delegated,
    Retired,
    /// An EIP-7851 indicator `0xef0101 || delegate`: the key is retired.
    SelfDelegated,
}

fn delegation() -> Vec<u8> {
    let mut d = vec![0xef, 0x01, 0x00];
    d.extend(Address::with_last_byte(0x5c).0);
    d
}

fn world(held: Held, gas: &[u64]) -> Mem {
    let m = Mem::default()
        .put(SENDER, U256::from(10u64).pow(U256::from(24)), &[])
        .put(CONTRACT, U256::ZERO, &calls(gas));
    match held {
        Held::Nothing => m,
        Held::Plain => m.put(RECOVERED, U256::from(1), &[]),
        Held::Delegated => m.put(RECOVERED, U256::from(1), &delegation()),
        Held::Retired => m.put(RECOVERED, U256::from(1), &[0x00]),
        Held::SelfDelegated => {
            let mut d = delegation();
            d[2] = 0x01;
            m.put(RECOVERED, U256::from(1), &d)
        }
    }
}

type Ran = (ExecResult, StateDiff);

fn run_on(engine: Engine, n: u64, mut pre: Mem, input: &[u8], warm: bool) -> Ran {
    let spec = spec();
    let rules = spec::rules(&spec, n).unwrap();
    let block = XdcBlock {
        number: n,
        timestamp: n,
        gas_limit: 50_000_000,
        base_fee: Some(12_500_000_000),
        ..Default::default()
    };
    let tx = TxInput {
        ty: 2,
        caller: SENDER,
        to: Some(CONTRACT),
        gas_limit: 2_000_000,
        gas_price: 50_000_000_000,
        priority_fee: Some(1),
        chain_id: Some(spec.chain_id),
        nonce: 1,
        data: Bytes::copy_from_slice(input),
        access_list: if warm {
            vec![(RECOVERED, vec![])]
        } else {
            vec![]
        },
        ..Default::default()
    };
    let r = run_tx_routed(engine, &mut pre, &spec, rules, &block, None, [], &tx);
    assert_eq!(r.fallback, None, "{engine:?}");
    let r = r.result.unwrap_or_else(|e| panic!("{engine:?}: {e:?}"));
    assert!(r.0.success, "{engine:?}: {:?}", r.0);
    r
}

/// Each call's (success, returned address or `None` for an empty output).
fn outcomes(d: &StateDiff, n: usize) -> Vec<(bool, Option<Address>)> {
    let slots = d.get(&CONTRACT).map(|a| &a.slots);
    let slot = |i: usize| {
        slots
            .and_then(|s| s.get(&U256::from(i)))
            .copied()
            .unwrap_or(U256::ZERO)
    };
    (0..n)
        .map(|i| {
            let word = slot(2 * i + 1);
            let ok = slot(2 * i) == U256::from(1);
            let addr = (word != U256::ZERO)
                .then(|| Address::from_word(B256::from(word.to_be_bytes::<32>())));
            (ok, addr)
        })
        .collect()
}

/// Runs the calls on revm and, with `evm2-backend`, checks evm2 ends in the same result.
fn run(n: u64, held: Held, input: &[u8], warm: bool, gas: &[u64]) -> Vec<(bool, Option<Address>)> {
    let a = run_on(Engine::Revm, n, world(held, gas), input, warm);
    #[cfg(feature = "evm2-backend")]
    {
        let b = run_on(Engine::Evm2, n, world(held, gas), input, warm);
        assert_eq!(
            (a.0.gas_used, &a.1),
            (b.0.gas_used, &b.1),
            "block {n} {held:?} warm {warm} {gas:?}"
        );
    }
    outcomes(&a.1, gas.len())
}

fn input() -> Vec<u8> {
    hex::decode(INPUT).unwrap()
}

const OOG: (bool, Option<Address>) = (false, None);
const GOT: (bool, Option<Address>) = (true, Some(RECOVERED));
const EMPTY: (bool, Option<Address>) = (true, None);

/// Plain and delegated EOAs (and an absent account) recover as before; a retired account (code
/// that is not a delegation) gives an empty output. Cold costs 5,700, warm 3,200, at the edge.
#[test]
fn plain_delegated_and_retired_accounts_cold_then_warm() {
    let input = input();
    for held in [Held::Nothing, Held::Plain, Held::Delegated, Held::Retired] {
        let ok = if matches!(held, Held::Retired) {
            EMPTY
        } else {
            GOT
        };
        // cold edge, then warm (warmed by the successful cold call) edge
        assert_eq!(
            run(ROW, held, &input, false, &[5_699, 5_700, 3_199, 3_200]),
            vec![OOG, ok, OOG, ok],
            "{held:?} cold then warm"
        );
        // warm from the access list
        assert_eq!(
            run(ROW, held, &input, true, &[3_199, 3_200]),
            vec![OOG, ok],
            "{held:?} access list"
        );
    }
}

/// EIP-8151 rejects an EIP-7851 `0xef0101` account as it rejects code: its ECDSA key is
/// retired. The price is the same as for any account that is read.
#[test]
fn an_eip7851_self_delegated_account_is_rejected() {
    let input = input();
    assert_eq!(
        run(
            ROW,
            Held::SelfDelegated,
            &input,
            false,
            &[5_699, 5_700, 3_199, 3_200]
        ),
        vec![OOG, EMPTY, OOG, EMPTY]
    );
}

/// An out-of-gas call at 3,000 (the plain price) and at 5,699 leaves the signer cold: the next
/// call still pays the cold price.
#[test]
fn an_out_of_gas_call_leaves_the_signer_cold() {
    let input = input();
    for held in [Held::Plain, Held::Retired] {
        let ok = if matches!(held, Held::Retired) {
            EMPTY
        } else {
            GOT
        };
        assert_eq!(
            run(ROW, held, &input, false, &[3_000, 5_699, 3_200, 5_700]),
            vec![OOG, OOG, OOG, ok],
            "{held:?}"
        );
    }
}

/// A failed recovery (invalid `v`) costs the plain 3,000, returns nothing and reads no account:
/// the signer of a later valid call is still cold.
#[test]
fn an_invalid_v_costs_3000_and_reads_no_account() {
    let mut bad = input();
    bad[63] = 0x1d;
    for held in [Held::Plain, Held::Retired] {
        assert_eq!(
            run(ROW, held, &bad, false, &[2_999, 3_000]),
            vec![OOG, EMPTY],
            "{held:?}"
        );
    }
}

/// Before the row: plain ECRECOVER, 3,000, the address of a retired account is returned and no
/// account is read (a call at 3,000 after a successful one still succeeds at 3,000).
#[test]
fn before_the_row_ecrecover_is_unrestricted() {
    let input = input();
    for held in [Held::Plain, Held::Delegated, Held::Retired] {
        assert_eq!(
            run(ROW - 1, held, &input, false, &[2_999, 3_000, 3_000]),
            vec![OOG, GOT, GOT],
            "{held:?}"
        );
    }
}

/// The rules flag and the precompile row follow the chain spec row; the precompile set itself
/// does not change. No built-in network has the row, so ECRECOVER there is plain.
#[test]
fn the_row_sets_the_rules_flag_and_the_precompile_row() {
    let s = spec();
    for (n, on) in [(ROW - 1, false), (ROW, true), (ROW + 1, true)] {
        let rules = spec::rules(&s, n).unwrap();
        assert_eq!(rules.restricted_ecrecover, on, "block {n}");
        let row = precompiles::row(&s, &rules, n);
        assert_eq!(row.restricted_ecrecover, on, "block {n}");
        assert!(!row.bogota);
        assert_eq!(row.eip8151_cold(), on.then_some(2_600), "block {n}");
        let mut off = row;
        off.restricted_ecrecover = false;
        assert_eq!(
            row.executing(),
            off.executing(),
            "block {n}: same precompile set"
        );
        assert!(row.executing().contains(&ECRECOVER));
    }
    for net in Network::ALL {
        let s = net.spec();
        for n in [0, 1, 50_000_000, u64::MAX / 2] {
            let rules = spec::rules(&s, n).unwrap();
            assert!(!rules.restricted_ecrecover, "{net:?} block {n}");
            assert_eq!(precompiles::row(&s, &rules, n).eip8151_cold(), None);
        }
    }
}

/// Bogota keeps its EIP-8038 price; the XDC price applies only on the XDC row.
#[test]
fn bogota_keeps_its_cold_price() {
    let s = spec();
    let mut row = precompiles::row(&s, &spec::rules(&s, ROW).unwrap(), ROW);
    row.restricted_ecrecover = false;
    row.bogota = true;
    assert_eq!(row.eip8151_cold(), Some(3_000));
    row.restricted_ecrecover = true;
    assert_eq!(row.eip8151_cold(), Some(3_000));
}
