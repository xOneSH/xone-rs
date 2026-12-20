//! The transaction generator shared by the EVM properties: two contracts built from opcode
//! snippets on a random prestate at a random Apothem or mainnet height, run through
//! `api::run_tx_routed`.
#![allow(dead_code, clippy::as_conversions)]

use alloy_primitives::{keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use proptest::prelude::*;
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::Network;
use xone_evm::{
    api::{run_tx_routed, AccountView, Engine, ExecError, ExecResult, State, StateDiff, TxInput},
    spec::XdcBlock,
};
use xone_primitives::WideBalance;

#[derive(Default, Clone, Debug)]
pub struct Mem {
    pub accounts: HashMap<Address, AccountView>,
    pub code: HashMap<B256, Bytes>,
    pub storage: HashMap<(Address, U256), U256>,
}

impl State for &mut Mem {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.accounts.get(&a).cloned())
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self.code.get(&h).cloned().unwrap_or_else(Bytes::new))
    }
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
        Ok(self.storage.get(&(a, k)).copied().unwrap_or(U256::ZERO))
    }
    fn block_hash(&mut self, n: u64) -> Result<B256, Infallible> {
        Ok(keccak256(n.to_be_bytes()))
    }
    fn has_storage(&mut self, a: Address) -> bool {
        self.storage.keys().any(|(x, _)| *x == a)
    }
}

pub const SENDER: Address = Address::with_last_byte(0xa1);
pub const A: Address = Address::with_last_byte(0xc1);
pub const B: Address = Address::with_last_byte(0xc2);
pub const EMPTY: Address = Address::with_last_byte(0xe1);
pub const COINBASE: Address = Address::with_last_byte(0xcb);

/// The shortest PUSHn of `v`, never PUSH0 (Shanghai only: older heights would halt on it).
pub fn push(v: &U256) -> Vec<u8> {
    let b = v.to_be_bytes::<32>();
    let skip = b.iter().take_while(|x| **x == 0).count().min(31);
    let mut out = vec![0x5f + (32 - skip) as u8];
    out.extend_from_slice(&b[skip..]);
    out
}

pub fn op_push(xs: &[U256], op: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    for x in xs.iter().rev() {
        v.extend(push(x));
    }
    v.extend_from_slice(op);
    v
}

pub fn word() -> impl Strategy<Value = U256> {
    prop_oneof![
        (0u64..40).prop_map(U256::from),
        Just(U256::MAX),
        Just(U256::from(1) << 255),
        (0usize..256).prop_map(|s| U256::from(1) << s),
        any::<[u8; 32]>().prop_map(U256::from_be_bytes),
    ]
}

pub fn small() -> impl Strategy<Value = U256> {
    (0u64..96).prop_map(U256::from)
}

pub fn target() -> impl Strategy<Value = U256> {
    prop_oneof![
        2 => Just(U256::from_be_slice(A.as_slice())),
        4 => Just(U256::from_be_slice(B.as_slice())),
        1 => Just(U256::from_be_slice(EMPTY.as_slice())),
        1 => Just(U256::from_be_slice(COINBASE.as_slice())),
        2 => (1u64..=0x11).prop_map(U256::from),
        1 => (0x0100u64..0x0103).prop_map(U256::from),
    ]
}

pub const ARITH: [u8; 23] = [
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x10, 0x11, 0x12, 0x13, 0x14,
    0x16, 0x17, 0x18, 0x1a, 0x1b, 0x1c, 0x1d,
];
pub const ENV: [u8; 20] = [
    0x30, 0x32, 0x33, 0x34, 0x36, 0x38, 0x3a, 0x3d, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48,
    0x4a, 0x58, 0x59, 0x5a,
];

/// A CALL, CALLCODE, DELEGATECALL or STATICCALL to `t`; the success flag goes to memory.
pub fn call_to(t: impl Strategy<Value = U256>) -> impl Strategy<Value = Vec<u8>> {
    (
        t,
        prop::sample::select(vec![0xf1u8, 0xf2, 0xf4, 0xfa]),
        prop_oneof![
            Just(U256::from(0xffff)),
            (0u64..30_000).prop_map(U256::from),
            Just(U256::MAX)
        ],
        0u64..2,
        small(),
        small(),
    )
        .prop_map(|(t, op, gas, val, io, il)| {
            let mut xs = vec![gas, t];
            if op == 0xf1 || op == 0xf2 {
                xs.push(U256::from(val));
            }
            xs.extend([io, il, io, il]);
            op_push(&xs, &[op, 0x60, 0x40, 0x52])
        })
}

/// One snippet of bytecode; each leaves the stack balanced or only grows it.
pub fn snippet() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        // arithmetic, comparisons and bit ops on edge operands; the result goes to memory
        1 => (word(), word(), word(), prop::sample::select(ARITH.to_vec()))
            .prop_map(|(a, b, c, op)| op_push(&[a, b, c], &[op, 0x60, 0x00, 0x52])),
        1 => (word(), prop::sample::select(vec![0x15u8, 0x19]))
            .prop_map(|(a, op)| op_push(&[a], &[op, 0x50])),
        // memory
        1 => (small(), word()).prop_map(|(o, x)| op_push(&[o, x], &[0x52])),
        1 => (small(), word()).prop_map(|(o, x)| op_push(&[o, x], &[0x53])),
        1 => (small(), small(), small()).prop_map(|(d, s, l)| op_push(&[d, s, l], &[0x5e])),
        1 => (small(), small()).prop_map(|(o, l)| op_push(&[o, l], &[0x20, 0x50])),
        // storage and transient storage
        1 => ((0u64..4).prop_map(U256::from), word()).prop_map(|(k, x)| op_push(&[k, x], &[0x55])),
        1 => (0u64..4).prop_map(|k| op_push(&[U256::from(k)], &[0x54, 0x50])),
        1 => ((0u64..4).prop_map(U256::from), word()).prop_map(|(k, x)| op_push(&[k, x], &[0x5d])),
        1 => (0u64..4).prop_map(|k| op_push(&[U256::from(k)], &[0x5c, 0x50])),
        // environment reads
        1 => prop::sample::select(ENV.to_vec()).prop_map(|op| vec![op, 0x50]),
        1 => (target(), prop::sample::select(vec![0x31u8, 0x3b, 0x3f]))
            .prop_map(|(t, op)| op_push(&[t], &[op, 0x50])),
        1 => small().prop_map(|n| op_push(&[n], &[0x40, 0x50])),
        1 => small().prop_map(|n| op_push(&[n], &[0x35, 0x50])),
        1 => (0u64..3).prop_map(|n| op_push(&[U256::from(n)], &[0x49, 0x50])),
        1 => (small(), small()).prop_map(|(d, l)| op_push(&[d, U256::ZERO, l], &[0x3e])),
        1 => (small(), small()).prop_map(|(d, l)| op_push(&[d, U256::ZERO, l], &[0x39])),
        1 => (target(), small(), small())
            .prop_map(|(t, d, l)| op_push(&[t, d, U256::ZERO, l], &[0x3c])),
        // logs
        1 => (0u8..5, small(), small(), word()).prop_map(|(n, o, l, t)| {
            let mut xs = vec![o, l];
            xs.extend(std::iter::repeat_n(t, n as usize));
            op_push(&xs, &[0xa0 + n])
        }),
        // calls of every kind; the success flag goes to memory
        4 => call_to(target()),
        // CREATE / CREATE2 of the init code `PUSH1 0x2a PUSH1 0 SSTORE PUSH1 1 PUSH1 0 RETURN`
        1 => (0u64..3, any::<bool>(), word()).prop_map(|(val, two, salt)| {
            let init = U256::from_be_slice(&[0x60, 0x2a, 0x60, 0x00, 0x55, 0x60, 0x01, 0x60, 0x00, 0xf3]);
            let mut v = op_push(&[U256::ZERO, init], &[0x52]);
            let mut xs = vec![U256::from(val), U256::from(22), U256::from(10)];
            if two {
                xs.push(salt);
            }
            v.extend(op_push(&xs, &[if two { 0xf5 } else { 0xf0 }, 0x50]));
            v
        }),
    ]
}

pub fn terminator() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        4 => Just(vec![0x00]),
        3 => (0u64..64).prop_map(|l| op_push(&[U256::ZERO, U256::from(l)], &[0xf3])),
        2 => (0u64..64).prop_map(|l| op_push(&[U256::ZERO, U256::from(l)], &[0xfd])),
        1 => Just(vec![0xfe]),
        3 => target().prop_map(|t| op_push(&[t], &[0xff])),
        // a jump to the JUMPDEST after it, and a jump into PUSH data
        2 => Just(vec![0x60, 0x04, 0x56, 0xfe, 0x5b, 0x00]),
        1 => Just(vec![0x60, 0x03, 0x56, 0x60, 0x5b, 0x00]),
    ]
}

/// Up to `max` snippets, a terminator and a few junk bytes after it.
pub fn program(max: usize) -> impl Strategy<Value = Vec<u8>> {
    (
        prop::collection::vec(snippet(), 0..max),
        terminator(),
        prop::collection::vec(any::<u8>(), 0..4),
    )
        .prop_map(|(s, t, junk)| {
            let mut v = s.concat();
            v.extend(t);
            v.extend(junk);
            v
        })
}

#[derive(Debug, Clone)]
pub struct Case {
    pub network: Network,
    pub n: u64,
    pub a: Vec<u8>,
    pub b: Vec<u8>,
    /// B is an EIP-7702 delegation to A instead of code.
    pub b_delegates: bool,
    pub slots: Vec<(u64, U256)>,
    pub value: u64,
    pub gas_limit: u64,
    pub eip1559: bool,
    pub create: bool,
    pub calldata: Vec<u8>,
    pub a_balance: u64,
}

pub fn case() -> impl Strategy<Value = Case> {
    (
        (
            prop::sample::select(vec![Network::Apothem, Network::Mainnet]),
            prop_oneof![1 => 1u64..100, 1 => 1u64..120_000_000, 3 => 56_000_000u64..120_000_000],
            prop_oneof![
                program(10),
                // a frame case: the transaction's contract calls the other one, in any call kind
                (
                    prop::collection::vec(snippet(), 0..3),
                    call_to(Just(U256::from_be_slice(B.as_slice()))),
                    prop::collection::vec(snippet(), 0..3),
                    terminator(),
                )
                    .prop_map(|(x, call, y, t)| [x.concat(), call, y.concat(), t].concat()),
            ],
            // the callee is short, so its terminator (often a SELFDESTRUCT) is reached
            program(4),
            prop::bool::weighted(0.15),
            prop::collection::vec((0u64..4, word()), 0..4),
        ),
        (
            0u64..3,
            prop_oneof![1 => Just(30_000u64), 1 => 21_000u64..200_000, 4 => 1_000_000u64..5_000_000],
            prop::bool::weighted(0.2),
            prop::bool::weighted(0.1),
            prop::collection::vec(any::<u8>(), 0..40),
            0u64..3,
        ),
    )
        .prop_map(
            |(
                (network, n, a, b, b_delegates, slots),
                (value, gas_limit, eip1559, create, calldata, a_balance),
            )| Case {
                network,
                n,
                a,
                b,
                b_delegates,
                slots,
                value,
                gas_limit,
                eip1559,
                create,
                calldata,
                a_balance,
            },
        )
}

pub fn put(m: &mut Mem, a: Address, code: Vec<u8>, balance: U256, nonce: u64) {
    let code = Bytes::from(code);
    let code_hash = if code.is_empty() {
        KECCAK256_EMPTY
    } else {
        keccak256(&code)
    };
    m.code.insert(code_hash, code);
    m.accounts.insert(
        a,
        AccountView {
            balance,
            nonce,
            code_hash,
            code: None,
        },
    );
}

pub fn prestate(c: &Case) -> Mem {
    let mut m = Mem::default();
    put(&mut m, A, c.a.clone(), U256::from(c.a_balance), 1);
    let b = if c.b_delegates {
        let mut d = vec![0xef, 0x01, 0x00];
        d.extend_from_slice(A.as_slice());
        d
    } else {
        c.b.clone()
    };
    put(&mut m, B, b, U256::from(7), 1);
    put(
        &mut m,
        SENDER,
        vec![],
        U256::from(10u64).pow(U256::from(21)),
        0,
    );
    for (k, v) in &c.slots {
        m.storage.insert((A, U256::from(*k)), *v);
    }
    m
}

pub type Out = Result<(ExecResult, StateDiff), String>;

/// The account as a reader of the post-state sees it: `None` when it does not exist.
pub type Post = Option<(U256, u64, Bytes, Vec<(U256, U256)>)>;

/// What a caller can observe: the result and the post-state of every account either engine
/// reported, as the prestate with the diff applied. So a deleted account is just gone (revm keeps
/// its nonce on the entry, evm2 the defaults), an entry that changes nothing equals no entry (revm
/// lists an account a zero-value CALL touched), and `code: None` means the code it had.
pub fn key(pre: &Mem, r: &Out) -> String {
    match r {
        Ok((r, d)) => {
            let post: Vec<(Address, Post)> = d
                .iter()
                .map(|(a, x)| (*a, post_of(pre, *a, Some(x))))
                .filter(|(a, p)| *p != post_of(pre, *a, None))
                .collect();
            format!(
                "ok gas={} exec={} state={} success={} created={:?} logs={:?} post={:?}",
                r.gas_used, r.execution_gas, r.state_gas, r.success, r.created, r.logs, post
            )
        }
        Err(e) => e.clone(),
    }
}

pub fn post_of(pre: &Mem, a: Address, d: Option<&xone_evm::api::AccountDiff>) -> Post {
    let before = pre.accounts.get(&a);
    let code_before = before
        .and_then(|v| pre.code.get(&v.code_hash).cloned())
        .unwrap_or_default();
    let mut slots: std::collections::BTreeMap<U256, U256> = pre
        .storage
        .iter()
        .filter(|((x, _), _)| *x == a)
        .map(|((_, k), v)| (*k, *v))
        .collect();
    let (balance, nonce, code) = match d {
        Some(x) if x.deleted => return None,
        Some(x) => {
            slots.extend(x.slots.iter().map(|(k, v)| (*k, *v)));
            (x.balance, x.nonce, x.code.clone().unwrap_or(code_before))
        }
        None => {
            let v = before?;
            (v.balance, v.nonce, code_before)
        }
    };
    slots.retain(|_, v| !v.is_zero());
    Some((balance, nonce, code, slots.into_iter().collect()))
}

pub fn run(engine: Engine, c: &Case) -> Out {
    run_routed(engine, c).0
}

/// The result, and the wide-balance trigger when evm2 handed the transaction to revm.
pub fn run_routed(engine: Engine, c: &Case) -> (Out, Option<String>) {
    run_priced(engine, c, 250_000_000_000, &[], false)
}

/// [`run_routed`] at `gas_price`, with the true balance of each account in `wide` (its view
/// balance is the low 256 bits); `wide_fix` turns on `wide_balance_fix` from block 0.
pub fn run_priced(
    engine: Engine,
    c: &Case,
    gas_price: u128,
    wide: &[(Address, WideBalance)],
    wide_fix: bool,
) -> (Out, Option<String>) {
    let mut spec = c.network.spec();
    if wide_fix {
        // the custom-genesis row (never on a built-in network): SELFDESTRUCT moves a wide balance whole
        spec.wide_balance_fix = xone_chainspec::ForkBlock::At(0);
    }
    let rules = xone_evm::spec::rules(&spec, c.n).unwrap();
    let block = XdcBlock {
        number: c.n,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        beneficiary: COINBASE,
        timestamp: 1_700_000_000 + c.n,
        ..Default::default()
    };
    let tx = TxInput {
        ty: if c.eip1559 { 2 } else { 0 },
        caller: SENDER,
        to: if c.create { None } else { Some(A) },
        value: U256::from(c.value),
        data: Bytes::from(if c.create {
            c.a.clone()
        } else {
            c.calldata.clone()
        }),
        nonce: 0,
        gas_limit: c.gas_limit,
        gas_price,
        priority_fee: c.eip1559.then_some(1),
        chain_id: Some(spec.chain_id),
        ..Default::default()
    };
    let routed = run_tx_routed(
        engine,
        &mut prestate(c),
        &spec,
        rules,
        &block,
        None,
        wide.iter().cloned(),
        &tx,
    );
    let out = match routed.result {
        Ok(x) => Ok(x),
        Err(ExecError::Rejected(m)) => Err(format!("rejected: {m}")),
        Err(ExecError::Unsupported(m)) => Err(format!("unsupported: {m}")),
        Err(ExecError::Database(e)) => match e {},
    };
    (out, routed.fallback.map(|t| format!("{t:?}")))
}
