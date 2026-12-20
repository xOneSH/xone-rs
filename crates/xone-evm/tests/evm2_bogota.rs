#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // integration test: a panic is the failure report
//! Bogota outside frame transactions runs the same on evm2 as on revm. Each case is one
//! transaction through `api::run_tx_on` on both engines under a Bogota chain spec, at a ladder of
//! gas limits around every price step of the Bogota opcodes, and must end with the same result,
//! logs and state diff: SELFDESTRUCT (Bogota's is Amsterdam's), EIP-7851 SETSELFDELEGATE with a
//! delegation to an ECDSA-disabled account, and EIP-8151 ECRECOVER with vouched signatures.

use alloy_primitives::{hex, keccak256, Address, Bytes, B256, U256};
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::ChainSpec;
use xone_evm::{
    api::{run_tx_routed, AccountView, Engine, ExecResult, State, StateDiff, TxInput},
    spec::XdcBlock,
};

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
    slots: HashMap<(Address, U256), U256>,
}

impl Mem {
    fn put(mut self, a: Address, balance: u64, nonce: u64, code: &[u8]) -> Self {
        let code = Bytes::copy_from_slice(code);
        let code_hash = keccak256(&code);
        self.code.insert(code_hash, code);
        self.accounts.insert(
            a,
            AccountView {
                balance: U256::from(balance),
                nonce,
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
        // code is only asked for by a hash the state gave out
        Ok(self.code.get(&h).cloned().unwrap_or_else(Bytes::new))
    }
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
        Ok(self.slots.get(&(a, k)).copied().unwrap_or(U256::ZERO))
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

/// Amsterdam with Bogota from time 0, or without it.
fn spec(bogota: bool) -> ChainSpec {
    let b = if bogota { r#","bogotaTime":0"# } else { "" };
    ChainSpec::from_genesis_json(&format!(
        r#"{{"config":{{"chainId":1,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
        "osakaTime":0,"amsterdamTime":0{b}}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        z = "0".repeat(64),
        a = "0".repeat(40),
    ))
    .unwrap()
}

const SENDER: Address = Address::with_last_byte(0xa1);
const CONTRACT: Address = Address::with_last_byte(0xc1);
/// Code an account delegates to.
const SRC: Address = Address::with_last_byte(0x5c);
/// Code starting with 0xEF: an EIP-7702 designation, and legacy bytes 0xEF02...
const DELEGATED: Address = Address::with_last_byte(0xde);
const EF_CODE: Address = Address::with_last_byte(0xef);
const ALIVE: Address = Address::with_last_byte(0xa7);
const EMPTY: Address = Address::with_last_byte(0xe0);
/// Code that SELFDESTRUCTs to the caller / SETSELFDELEGATEs SRC, for STATICCALL.
const SENDS: Address = Address::with_last_byte(0x13);
const SETS: Address = Address::with_last_byte(0x14);
/// An account holding `0xef0100 || LIB_SETS`, and one holding `0xef0101 || SRC`.
const DELEGATING: Address = Address::with_last_byte(0x15);
const DISABLED: Address = Address::with_last_byte(0x16);
/// An account delegating to DISABLED (a delegation to a disabled account is not followed).
const TO_DISABLED: Address = Address::with_last_byte(0x17);

const SELFDESTRUCT: u8 = 0xff;
const SETSELFDELEGATE: u8 = 0xa7;

fn push_addr(c: &mut Vec<u8>, a: Address) {
    c.push(0x73);
    c.extend(a.0);
}

fn push(c: &mut Vec<u8>, v: u64) {
    let b = v.to_be_bytes();
    let skip = b.iter().take_while(|x| **x == 0).count().min(7);
    c.push(0x60 + u8::try_from(7 - skip).unwrap());
    c.extend(&b[skip..]);
}

/// CALL `target` with `gas` and the calldata; slot 0 = success, slot 1 = the return word.
fn caller(target: Address, gas: u64, static_call: bool) -> Vec<u8> {
    caller_op(target, gas, if static_call { STATICCALL } else { CALL })
}

const CALL: u8 = 0xf1;
const CALLCODE: u8 = 0xf2;
const DELEGATECALL: u8 = 0xf4;
const STATICCALL: u8 = 0xfa;

/// [`caller`] with any of the four call opcodes; CALL and CALLCODE pass value 0.
fn caller_op(target: Address, gas: u64, op: u8) -> Vec<u8> {
    let mut c = vec![0x36, 0x60, 0, 0x60, 0, 0x37];
    c.extend([0x60, 0x20, 0x60, 0, 0x36, 0x60, 0]);
    if matches!(op, CALL | CALLCODE) {
        c.extend([0x60, 0]);
    }
    push_addr(&mut c, target);
    push(&mut c, gas);
    c.push(op);
    c.extend([0x60, 0, 0x55, 0x60, 0, 0x51, 0x60, 1, 0x55, 0x00]);
    c
}

/// The geth `ecrecover` vector (`core/vm/contracts_test.go`): it recovers 0x7156...8c8a.
const ECRECOVER_INPUT: &str = "456e9aea5e197a1f1af7a3e85a3212fa4049a3ba34c2289b4c860fc0b0c64ef3000000000000000000000000000000000000000000000000000000000000001c9242685bf161793cc25603c231bc2f568eb630ea16aa137d2664ac80388256084f8ae3bd7535248d0bd448298cc2e2071e56992d0774dc340c368ae950852ada";
const RECOVERED: Address = Address::new(hex!("7156526fbd7a3c72969b54f64e42c10fbb768c8a"));

/// Runs `SETSELFDELEGATE` with the address in the first calldata word.
const LIB_SETS: Address = Address::with_last_byte(0x18);

fn world() -> Mem {
    let delegating = |to: Address, marker: u8| {
        let mut c = vec![0xef, 0x01, marker];
        c.extend(to.0);
        c
    };
    let sets = [0x5f, 0x35, SETSELFDELEGATE];
    Mem::default()
        .put(SENDER, 10u64.pow(18), 0, &[])
        .put(SRC, 0, 1, &[0x60, 0x2a, 0x60, 0x05, 0x55, 0x00])
        .put(DELEGATED, 0, 1, &delegating(SRC, 0x00))
        .put(EF_CODE, 0, 1, &[0xef, 0x02, 0x00])
        .put(ALIVE, 1, 0, &[])
        .put(SENDS, 0, 1, &[0x33, SELFDESTRUCT])
        .put(SETS, 0, 1, &sets)
        .put(LIB_SETS, 0, 1, &sets)
        .put(DELEGATING, 0, 1, &delegating(LIB_SETS, 0x00))
        .put(DISABLED, 0, 1, &delegating(SRC, 0x01))
        .put(TO_DISABLED, 0, 1, &delegating(DISABLED, 0x00))
}

/// One transaction to try at a ladder of gas limits: what to change in the world and the tx.
struct Case {
    name: String,
    pre: Mem,
    tx: TxInput,
}

/// The transient storage key an account vouches under for `ECRECOVER_INPUT` (EIP-8151).
fn vouch_key(input: &[u8]) -> B256 {
    let mut b = keccak256(b"EIP-8151 vouch").to_vec();
    b.extend(input);
    keccak256(b)
}

/// `TSTORE(key, value)` then STOP.
fn vouching(key: B256, value: u8) -> Vec<u8> {
    let mut c = vec![0x60, value, 0x7f];
    c.extend(key.0);
    c.extend([0x5d, 0x00]);
    c
}

/// CALL `first` with all gas and no data, then what `caller(target, gas)` does.
fn after_call(first: Address, target: Address, gas: u64) -> Vec<u8> {
    let mut c = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0];
    push_addr(&mut c, first);
    c.extend([0x5a, 0xf1, 0x50]);
    c.extend(caller(target, gas, false));
    c
}

fn cases() -> Vec<Case> {
    let mut out = vec![];
    let call_to = |name: String, pre: Mem, to: Address, data: Vec<u8>| Case {
        name,
        pre,
        tx: TxInput {
            ty: 2,
            caller: SENDER,
            to: Some(to),
            gas_price: 10,
            priority_fee: Some(1),
            chain_id: Some(1),
            data: data.into(),
            ..Default::default()
        },
    };
    let call = |name: String, pre: Mem, data: Vec<u8>| call_to(name, pre, CONTRACT, data);
    // SELFDESTRUCT (Amsterdam's under Bogota) from a contract holding 5 wei, or none
    for (to_name, to) in [
        ("itself", CONTRACT),
        ("an alive account", ALIVE),
        ("an absent account", EMPTY),
        ("a code account", SRC),
        ("the ECRECOVER precompile", Address::with_last_byte(1)),
        ("the sender", SENDER),
    ] {
        for balance in [0, 5] {
            let mut c = vec![];
            push_addr(&mut c, to);
            c.push(SELFDESTRUCT);
            out.push(call(
                format!("SELFDESTRUCT to {to_name}, balance {balance}"),
                world().put(CONTRACT, balance, 1, &c),
                vec![],
            ));
        }
    }
    // SETSELFDELEGATE: an account delegating to code that runs it, from a transaction and a call
    for (delegate_name, delegate) in [
        ("SRC", SRC),
        ("an alive account", ALIVE),
        ("an absent account", EMPTY),
        ("the zero address", Address::ZERO),
        ("itself", DELEGATING),
        ("a delegation", DELEGATED),
        ("a disabled account", DISABLED),
    ] {
        let data = delegate.into_word().to_vec();
        out.push(call_to(
            format!("SETSELFDELEGATE {delegate_name}, transaction"),
            world(),
            DELEGATING,
            data.clone(),
        ));
        out.push(call(
            format!("SETSELFDELEGATE {delegate_name}, call"),
            world().put(CONTRACT, 0, 1, &caller(DELEGATING, 100_000, false)),
            data.clone(),
        ));
        let mut twice = caller(DELEGATING, 100_000, false);
        twice.pop();
        twice.extend(caller(DELEGATING, 100_000, false));
        out.push(call(
            format!("SETSELFDELEGATE {delegate_name}, twice"),
            world().put(CONTRACT, 0, 1, &twice),
            data,
        ));
    }
    // no delegation to run it for: a plain account, and a static frame
    out.push(call_to(
        "SETSELFDELEGATE of a plain account".into(),
        world(),
        SETS,
        SRC.into_word().to_vec(),
    ));
    for (n, t) in [("SELFDESTRUCT", SENDS), ("SETSELFDELEGATE", DELEGATING)] {
        out.push(call(
            format!("{n} under STATICCALL"),
            world().put(CONTRACT, 0, 1, &caller(t, 100_000, true)),
            SRC.into_word().to_vec(),
        ));
    }
    // an 0xef0101 account runs its delegate's code, in a transaction and in each call opcode; a
    // delegation to it runs its raw code, which halts
    for (name, to) in [
        ("a disabled account", DISABLED),
        ("a delegation to it", TO_DISABLED),
    ] {
        out.push(call_to(
            format!("transaction to {name}"),
            world(),
            to,
            vec![],
        ));
        out.push(call(
            format!("CALL to {name}"),
            world().put(CONTRACT, 0, 1, &caller(to, 100_000, false)),
            vec![],
        ));
        out.push(call(
            format!("STATICCALL to {name}"),
            world().put(CONTRACT, 0, 1, &caller(to, 100_000, true)),
            vec![],
        ));
    }
    // claim-only verifiers: evm2 refuses each of these and `run` reruns it on revm, so in the sweep
    // they only show that revm runs them the same at every gas. `verifier_calls_run_on_revm` checks
    // that evm2 refuses them; parity comes from the whole-transaction fallback.
    out.extend(verifier_cases());
    // EIP-8151: what the recovered account holds, and whether it is warm
    let delegation = |marker: u8| {
        let mut c = vec![0xef, 0x01, marker];
        c.extend(SRC.0);
        c
    };
    let input = hex::decode(ECRECOVER_INPUT).unwrap();
    let key = vouch_key(&input);
    let mut wrong = key;
    wrong.0[31] ^= 1;
    #[allow(clippy::type_complexity)]
    let holdings: [(&str, Option<Vec<u8>>, bool); 9] = [
        ("no account", None, false),
        ("an empty account", Some(vec![]), false),
        ("code", Some(vec![0x00]), false),
        ("a delegation", Some(delegation(0x00)), false),
        ("a disabled delegation", Some(delegation(0x01)), false),
        (
            "0xEF01 of a bad length",
            Some(vec![0xef, 0x01, 0x00, 0x11]),
            false,
        ),
        ("code that vouches", Some(vouching(key, 1)), true),
        (
            "code that vouches for another input",
            Some(vouching(wrong, 1)),
            true,
        ),
        ("code that vouches a zero", Some(vouching(key, 0)), true),
    ];
    for (held, code, calls_first) in holdings {
        for warm in [false, true] {
            // 2,799 to 5,900: the boundaries of the 2,800 base (row eip8151Base2800Time)
            for gas in [
                2_799, 2_800, 2_999, 3_000, 3_199, 3_200, 5_899, 5_900, 6_099, 6_100, 6_199, 6_200,
                100_000,
            ] {
                let body = if calls_first {
                    after_call(RECOVERED, Address::with_last_byte(1), gas)
                } else {
                    caller(Address::with_last_byte(1), gas, false)
                };
                let mut pre = world().put(CONTRACT, 0, 1, &body);
                if let Some(code) = &code {
                    pre = pre.put(RECOVERED, 1, 0, code);
                }
                let mut c = call(
                    format!("ECRECOVER to {held}, warm {warm}, call gas {gas}"),
                    pre,
                    input.clone(),
                );
                if warm {
                    c.tx.access_list = vec![(RECOVERED, vec![])];
                }
                out.push(c);
            }
        }
    }
    out
}

/// The EIP-8141 claim-only protocol verifiers of the Bogota (hegota-devnet-0) frame profile.
const VERIFIERS: [(&str, Address); 2] = [
    (
        "0x81a1",
        Address::new(hex!("00000000000000000000000000000000000081a1")),
    ),
    (
        "0x81a3",
        Address::new(hex!("00000000000000000000000000000000000081a3")),
    ),
];

/// A plain transaction and a CALL, STATICCALL, CALLCODE and DELEGATECALL to a claim-only protocol
/// verifier that is empty, holds `0xef0100 || SRC`, holds `0xef0101 || SRC` or holds plain code, and a
/// transaction to and a CALL to an account whose EIP-7702 designation names the verifier. revm
/// halts the verifier's message in the called context; evm2 hands each of these to revm.
fn verifier_cases() -> Vec<Case> {
    let mut out = vec![];
    let tx_to = |name: String, pre: Mem, to: Address| Case {
        name,
        pre,
        tx: TxInput {
            ty: 2,
            caller: SENDER,
            to: Some(to),
            gas_price: 10,
            priority_fee: Some(1),
            chain_id: Some(1),
            ..Default::default()
        },
    };
    for (v_name, v) in VERIFIERS {
        let delegation = |k: u8| {
            let mut c = vec![0xef, 0x01, k];
            c.extend(SRC.0);
            c
        };
        let held: [(&str, Option<Vec<u8>>); 4] = [
            ("empty", None),
            ("0xef0100 delegation", Some(delegation(0x00))),
            ("0xef0101 delegation", Some(delegation(0x01))),
            // PUSH1 1 PUSH1 0 SSTORE STOP: code that would write if it ran
            ("plain code", Some(vec![0x60, 1, 0x60, 0, 0x55, 0x00])),
        ];
        for (h_name, code) in held {
            let with = |m: Mem| match &code {
                None => m,
                Some(c) => m.put(v, 0, 1, c),
            };
            out.push(tx_to(
                format!("transaction to verifier {v_name}, {h_name}"),
                with(world()),
                v,
            ));
            for (k_name, op) in [
                ("CALL", CALL),
                ("STATICCALL", STATICCALL),
                ("CALLCODE", CALLCODE),
                ("DELEGATECALL", DELEGATECALL),
            ] {
                out.push(tx_to(
                    format!("{k_name} to verifier {v_name}, {h_name}"),
                    with(world().put(CONTRACT, 0, 1, &caller_op(v, 100_000, op))),
                    CONTRACT,
                ));
            }
        }
        let mut designation = vec![0xef, 0x01, 0x00];
        designation.extend(v.0);
        out.push(tx_to(
            format!("transaction to a delegation to verifier {v_name}"),
            world().put(HOLDER, 0, 1, &designation),
            HOLDER,
        ));
        // the CALL reaches the verifier only through the holder's designation (its code address)
        out.push(tx_to(
            format!("CALL to a delegation to verifier {v_name}"),
            world().put(HOLDER, 0, 1, &designation).put(
                CONTRACT,
                0,
                1,
                &caller(HOLDER, 100_000, false),
            ),
            CONTRACT,
        ));
    }
    out
}

/// An account whose EIP-7702 designation names a verifier.
const HOLDER: Address = Address::with_last_byte(0x19);

type Ran = (ExecResult, StateDiff);

fn run(engine: Engine, spec: &ChainSpec, c: &Case, gas: u64) -> Option<Ran> {
    let rules = xone_evm::spec::rules_at(spec, 1, 1, U256::ZERO).unwrap();
    let block = XdcBlock {
        number: 1,
        timestamp: 1,
        gas_limit: 60_000_000,
        base_fee: Some(7),
        prevrandao: Some(B256::ZERO),
        ..Default::default()
    };
    let mut tx = c.tx.clone();
    tx.gas_limit = gas;
    let go = |engine| {
        run_tx_routed(
            engine,
            &mut c.pre.clone(),
            spec,
            rules.clone(),
            &block,
            None,
            [],
            &tx,
        )
    };
    let mut r = go(engine);
    // a transaction evm2 refuses (a recipient holding 0xef0101) the block executor runs on revm
    if matches!(r.result, Err(xone_evm::api::ExecError::Unsupported(_))) {
        r = go(Engine::Revm);
    }
    // a run the wide-balance guard hands to revm would compare revm with itself
    assert_eq!(r.fallback, None, "{engine:?} at {gas}");
    r.result.ok()
}

fn key(r: &Ran) -> impl PartialEq + std::fmt::Debug + '_ {
    let (e, d) = r;
    (
        (
            e.gas_used,
            e.execution_gas,
            e.state_gas,
            e.success,
            e.created,
        ),
        &e.logs,
        d,
    )
}

/// Every case at its gas ladder; returns (agreeing runs, of them successful, runs per case).
fn sweep(spec: &ChainSpec) -> (usize, usize, Vec<(String, usize)>) {
    let (mut agree, mut ok, mut per) = (0, 0, vec![]);
    for mut c in cases() {
        // the cases are signed for chain id 1; a devnet-row spec runs them on its own chain id
        c.tx.chain_id = c.tx.chain_id.map(|_| spec.chain_id);
        let full = run(Engine::Revm, spec, &c, 2_000_000)
            .expect(&c.name)
            .0
            .gas_used;
        let mut gases = vec![2_000_000, full];
        for d in [
            1, 2, 99, 100, 101, 199, 200, 2_999, 3_000, 3_099, 3_100, 4_999, 5_000, 8_000, 9_000,
            13_999, 17_000, 30_000,
        ] {
            gases.push(full.saturating_sub(d));
        }
        gases.sort_unstable();
        gases.dedup();
        let mut n = 0;
        for g in gases {
            let a = run(Engine::Revm, spec, &c, g);
            let b = run(Engine::Evm2, spec, &c, g);
            match (&a, &b) {
                (Some(a), Some(b)) => {
                    assert_eq!(key(a), key(b), "{} at gas {g}", c.name);
                    ok += usize::from(a.0.success);
                }
                (None, None) => {}
                _ => panic!(
                    "{} at gas {g}: revm {:?} evm2 {:?}",
                    c.name,
                    a.is_some(),
                    b.is_some()
                ),
            }
            agree += 1;
            n += 1;
        }
        per.push((c.name, n));
    }
    (agree, ok, per)
}

#[test]
fn bogota_runs_the_same_on_both_engines() {
    let (agree, ok, per) = sweep(&spec(true));
    eprintln!(
        "{} cases, {agree} runs agree, {ok} of them successful",
        per.len()
    );
    // at least the full-gas run of most cases succeeds; the rest of each ladder runs out of gas
    assert!(per.len() > 120 && ok > 200, "{} {ok}", per.len());
}

/// Bogota with the EIP-8151 2,800 ECRECOVER base (devnet row `eip8151Base2800Time`, ethereum/EIPs#12854)
/// from time 0, or Bogota alone. Chain id 1337: the row is refused on public chain ids.
fn spec_2800(row: bool) -> ChainSpec {
    let r = if row {
        r#","eip8151Base2800Time":0"#
    } else {
        ""
    };
    ChainSpec::from_genesis_json(&format!(
        r#"{{"config":{{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
        "osakaTime":0,"amsterdamTime":0,"bogotaTime":0{r}}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        z = "0".repeat(64),
        a = "0".repeat(40),
    ))
    .unwrap()
}

/// The whole Bogota sweep with the 2,800 base: both engines agree at every gas of every case.
#[test]
fn eip8151_base_2800_runs_the_same_on_both_engines() {
    let spec = spec_2800(true);
    assert!(
        xone_evm::spec::rules_at(&spec, 1, 1, U256::ZERO)
            .unwrap()
            .eip8151_base_2800
    );
    let (agree, ok, per) = sweep(&spec);
    eprintln!(
        "{} cases, {agree} runs agree, {ok} of them successful",
        per.len()
    );
    assert!(per.len() > 120 && ok > 200, "{} {ok}", per.len());
}

/// EIP-8151 at ethereum/EIPs aa898f9d: ECRECOVER charges 2,800 before recovery, so a failed
/// recovery costs 2,800 and a successful one 5,900 cold and 3,000 warm (3,000, 6,100 and 3,200 on
/// Bogota alone). A CALL forwarding exactly that much succeeds with the row only, on both engines.
#[test]
fn eip8151_base_2800_prices_ecrecover_at_5900_cold_and_3000_warm() {
    let input = hex::decode(ECRECOVER_INPUT).unwrap();
    // (calldata, call gas, warm): a failed recovery at 2,800; a recovery at 5,900 cold, 3,000 warm
    let runs: [(Vec<u8>, u64, bool); 3] = [
        (vec![0u8; 128], 2_800, false),
        (input.clone(), 5_900, false),
        (input, 3_000, true),
    ];
    for (data, gas, warm) in runs {
        for row in [false, true] {
            let spec = spec_2800(row);
            let pre = world().put(
                CONTRACT,
                0,
                1,
                &caller(Address::with_last_byte(1), gas, false),
            );
            let mut c = Case {
                name: format!("ECRECOVER with {gas} gas, warm {warm}, row {row}"),
                pre,
                // type 2, so the access list of the warm run applies
                tx: TxInput {
                    ty: 2,
                    caller: SENDER,
                    to: Some(CONTRACT),
                    data: data.clone().into(),
                    gas_price: 10,
                    priority_fee: Some(1),
                    chain_id: Some(1337),
                    ..Default::default()
                },
            };
            if warm {
                c.tx.access_list = vec![(RECOVERED, vec![])];
            }
            let a = run(Engine::Revm, &spec, &c, 1_000_000).expect(&c.name);
            let b = run(Engine::Evm2, &spec, &c, 1_000_000).expect(&c.name);
            assert_eq!(key(&a), key(&b), "{}", c.name);
            // slot 0 is the CALL's success flag: written (1) with the row, unchanged (absent) without
            let flag =
                a.1.get(&CONTRACT)
                    .and_then(|d| d.slots.get(&U256::ZERO))
                    .copied();
            assert_eq!(flag, row.then_some(U256::from(1)), "{}", c.name);
        }
    }
}

/// evm2 has no claim-only protocol verifier: every verifier case is refused as unsupported, so the
/// block executor runs it on revm, while a CALL to an ordinary account still runs on evm2.
#[test]
fn verifier_calls_run_on_revm() {
    let spec = spec(true);
    let rules = xone_evm::spec::rules_at(&spec, 1, 1, U256::ZERO).unwrap();
    assert!(rules.proof_frames);
    let block = XdcBlock {
        number: 1,
        timestamp: 1,
        gas_limit: 60_000_000,
        base_fee: Some(7),
        prevrandao: Some(B256::ZERO),
        ..Default::default()
    };
    let refused = |c: &Case| {
        let mut tx = c.tx.clone();
        tx.gas_limit = 200_000;
        let r = run_tx_routed(
            Engine::Evm2,
            &mut c.pre.clone(),
            &spec,
            rules.clone(),
            &block,
            None,
            [],
            &tx,
        );
        matches!(r.result, Err(xone_evm::api::ExecError::Unsupported(_)))
    };
    let cases = verifier_cases();
    assert_eq!(cases.len(), 2 * (4 * 5 + 2));
    for c in &cases {
        assert!(refused(c), "{}", c.name);
    }
    let control = Case {
        name: "CALL to SRC".into(),
        pre: world().put(CONTRACT, 0, 1, &caller(SRC, 100_000, false)),
        tx: cases[1].tx.clone(),
    };
    assert!(!refused(&control));
}

/// The refusal follows `bogotaTime`: one block before it evm2 runs the verifier cases and matches
/// revm, at it and after it evm2 refuses them.
#[test]
fn verifier_refusal_starts_at_bogota_time() {
    let spec = spec_at(15_000);
    let cases: Vec<Case> = verifier_cases()
        .into_iter()
        .filter(|c| {
            c.name == "CALL to verifier 0x81a1, empty"
                || c.name == "transaction to verifier 0x81a3, empty"
                || c.name == "CALL to a delegation to verifier 0x81a1"
        })
        .collect();
    assert_eq!(cases.len(), 3);
    for ts in [14_999, 15_000, 15_001] {
        let rules = xone_evm::spec::rules_at(&spec, 1, ts, U256::ZERO).unwrap();
        assert_eq!(rules.proof_frames, ts >= 15_000, "{ts}");
        let block = XdcBlock {
            number: 1,
            timestamp: ts,
            gas_limit: 60_000_000,
            base_fee: Some(7),
            prevrandao: Some(B256::ZERO),
            ..Default::default()
        };
        for c in &cases {
            let mut tx = c.tx.clone();
            tx.gas_limit = 200_000;
            let go = |engine| {
                run_tx_routed(
                    engine,
                    &mut c.pre.clone(),
                    &spec,
                    rules.clone(),
                    &block,
                    None,
                    [],
                    &tx,
                )
                .result
            };
            let evm2 = go(Engine::Evm2);
            if ts < 15_000 {
                let revm = go(Engine::Revm).expect(&c.name);
                let evm2 = evm2.unwrap_or_else(|e| panic!("{} at {ts}: {e:?}", c.name));
                assert_eq!(key(&evm2), key(&revm), "{} at {ts}", c.name);
            } else {
                assert!(
                    matches!(evm2, Err(xone_evm::api::ExecError::Unsupported(_))),
                    "{} at {ts}",
                    c.name
                );
            }
        }
    }
}

/// The cases exercise Bogota: under Amsterdam without it 0xA7 is invalid, a 0xef0101 account runs
/// no code and ECRECOVER takes no vouch, so the same transactions end differently.
#[test]
fn the_cases_are_bogota_not_amsterdam() {
    let (on, off) = (spec(true), spec(false));
    let differ = cases()
        .iter()
        .filter(|c| {
            let a = run(Engine::Revm, &on, c, 2_000_000).map(|r| (r.0.gas_used, r.1));
            let b = run(Engine::Revm, &off, c, 2_000_000).map(|r| (r.0.gas_used, r.1));
            a != b
        })
        .count();
    assert!(differ > 100, "{differ}");
    // and the recovered account of the ECRECOVER vector is the one the cases give code to
    let row = xone_evm::precompiles::row(
        &on,
        &xone_evm::spec::rules_at(&on, 1, 1, U256::ZERO).unwrap(),
        1,
    );
    let out = row.call(
        &Address::with_last_byte(1),
        &hex::decode(ECRECOVER_INPUT).unwrap(),
        10_000,
    );
    match out {
        Some(xone_evm::precompiles::Outcome::Success(_, b)) => {
            assert_eq!(Address::from_slice(&b[12..]), RECOVERED);
        }
        other => panic!("{other:?}"),
    }
}

// ---------------------------------------------------------------------------------------------
// Fixed values from the Ethereum execution specs.
//
// The sweeps above compare revm with evm2, so they stay green when both engines move together.
// The cases below carry expected gas, post-state accounts and storage that are copied from the
// published fill of ethereum/execution-specs at commit 58942c65b3f1e13b4fc513d5a0b0ab22455ae252
// (release `tests-hegota-devnet@v0.1.0`, `fixtures_hegota-devnet.tar.gz`, SHA-256
// 481361a8c4e6accde005a3bf47bd14576a31c9dc331aa5d7bc9533c41a6e1f39): the test id of each case
// is its `source`, and the accounts, transactions and block headers are the fixture's `pre`,
// transactions, headers and `postState`. The expected gas of a single-transaction case is
// (sender balance before - after - value) / gas price from that fixture. None of it was
// produced by this client. Each engine must reproduce it on its own:
//
// - SELFDESTRUCT in initcode (Amsterdam's SELFDESTRUCT with EIP-8246): the created account is
//   removed when it holds nothing, and keeps its balance when it received one. Bogota's SENDALL
//   (EIP-4758) keeps the account alive instead, so `created_absent` and the kept balance fail
//   when 0xFF is SENDALL.
// - SETSELFDELEGATE (EIP-7851, 0xA7): the delegating account ends with the 0xef0101 indicator
//   and the call costs what the fixture measured; under SETCODEFROM (EIP-8298) the account code
//   and the measured gas differ.
// - ecrecover (EIP-8151): a signer with code is returned when it vouched in transient storage and
//   is not returned otherwise; without the vouch lookup the vouched case returns nothing.
// - the fork boundary (AmsterdamToBogotaAtTime15k): the blocks at 14,999 (before), 15,000 (the
//   fork block) and 15,001 (after) of the ecrecover, vouch and SETSELFDELEGATE fixtures.

struct FxAcc {
    addr: &'static str,
    nonce: u64,
    balance: &'static str,
    code: &'static str,
    slots: &'static [(&'static str, &'static str)],
}

struct FxTx {
    number: u64,
    timestamp: u64,
    base_fee: u64,
    beneficiary: &'static str,
    sender: &'static str,
    to: &'static str,
    data: &'static str,
    value: u64,
    gas_limit: u64,
    gas_price: u128,
}

struct Fx {
    name: &'static str,
    source: &'static str,
    bogota_time: u64,
    gas_used: Option<u64>,
    created_absent: bool,
    txs: &'static [FxTx],
    pre: &'static [FxAcc],
    post: &'static [FxAcc],
}

fn addr(s: &str) -> Address {
    s.parse().unwrap()
}

fn word(s: &str) -> U256 {
    U256::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

/// Amsterdam from time 0 and Bogota from `bogota_time`.
fn spec_at(bogota_time: u64) -> ChainSpec {
    ChainSpec::from_genesis_json(&format!(
        r#"{{"config":{{"chainId":1,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
        "osakaTime":0,"amsterdamTime":0,"bogotaTime":{bogota_time}}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        z = "0".repeat(64),
        a = "0".repeat(40),
    ))
    .unwrap()
}

fn put_fx(m: &mut Mem, a: &FxAcc) {
    let code = Bytes::from(hex::decode(a.code).unwrap());
    let code_hash = keccak256(&code);
    m.code.insert(code_hash, code);
    let address = addr(a.addr);
    m.accounts.insert(
        address,
        AccountView {
            balance: word(a.balance),
            nonce: a.nonce,
            code_hash,
            code: None,
        },
    );
    for (k, v) in a.slots {
        m.slots.insert((address, word(k)), word(v));
    }
}

/// The state after a transaction, for the next transaction of the case.
fn apply(m: &mut Mem, diff: &StateDiff) {
    for (a, d) in diff {
        if d.deleted {
            m.slots.retain(|(x, _), _| x != a);
            m.accounts.remove(a);
            continue;
        }
        if let Some(c) = &d.code {
            m.code.insert(d.code_hash, c.clone());
        }
        m.accounts.insert(
            *a,
            AccountView {
                balance: d.balance,
                nonce: d.nonce,
                code_hash: d.code_hash,
                code: None,
            },
        );
        for (k, v) in &d.slots {
            m.slots.insert((*a, *k), *v);
        }
    }
}

fn code_of(m: &Mem, hash: B256) -> Bytes {
    m.code.get(&hash).cloned().unwrap_or_else(Bytes::new)
}

/// Runs every transaction of `fx` on `engine`; returns the state at the end and the gas used by
/// the last transaction.
fn run_fx(engine: Engine, fx: &Fx) -> (Mem, u64) {
    let spec = spec_at(fx.bogota_time);
    let mut mem = Mem::default();
    for a in fx.pre {
        put_fx(&mut mem, a);
    }
    let mut gas_used = 0;
    for t in fx.txs {
        let rules = xone_evm::spec::rules_at(&spec, t.number, t.timestamp, U256::ZERO).unwrap();
        let block = XdcBlock {
            number: t.number,
            timestamp: t.timestamp,
            beneficiary: addr(t.beneficiary),
            gas_limit: 500_000_000,
            base_fee: Some(t.base_fee),
            prevrandao: Some(B256::ZERO),
            ..Default::default()
        };
        let sender = addr(t.sender);
        let tx = TxInput {
            ty: 0,
            caller: sender,
            to: (!t.to.is_empty()).then(|| addr(t.to)),
            value: U256::from(t.value),
            data: hex::decode(t.data).unwrap().into(),
            nonce: mem.accounts[&sender].nonce,
            gas_limit: t.gas_limit,
            gas_price: t.gas_price,
            chain_id: Some(1),
            ..Default::default()
        };
        let go = |engine| {
            run_tx_routed(
                engine,
                &mut mem.clone(),
                &spec,
                rules.clone(),
                &block,
                None,
                [],
                &tx,
            )
        };
        let mut r = go(engine);
        // a transaction evm2 refuses the block executor runs on revm
        if matches!(r.result, Err(xone_evm::api::ExecError::Unsupported(_))) {
            r = go(Engine::Revm);
        }
        assert_eq!(r.fallback, None, "{} on {engine:?}", fx.name);
        let (res, diff) = r
            .result
            .unwrap_or_else(|e| panic!("{} on {engine:?}: {e:?}", fx.name));
        gas_used = res.gas_used;
        apply(&mut mem, &diff);
    }
    (mem, gas_used)
}

fn check_fx(engine: Engine, fx: &Fx) {
    let first_nonce = {
        let sender = addr(fx.txs[0].sender);
        fx.pre
            .iter()
            .find(|a| addr(a.addr) == sender)
            .map_or(0, |a| a.nonce)
    };
    let (mem, gas_used) = run_fx(engine, fx);
    let why = |what: &str| format!("{engine:?} {} ({what}): {}", fx.name, fx.source);
    if let Some(g) = fx.gas_used {
        assert_eq!(gas_used, g, "{}", why("gas used"));
    }
    for a in fx.post {
        let address = addr(a.addr);
        let got = mem
            .accounts
            .get(&address)
            .unwrap_or_else(|| panic!("{}", why(&format!("{address} is missing"))));
        assert_eq!(got.nonce, a.nonce, "{}", why(&format!("{address} nonce")));
        assert_eq!(
            got.balance,
            word(a.balance),
            "{}",
            why(&format!("{address} balance"))
        );
        assert_eq!(
            code_of(&mem, got.code_hash).to_vec(),
            hex::decode(a.code).unwrap(),
            "{}",
            why(&format!("{address} code"))
        );
        for (k, v) in a.slots {
            let held = mem
                .slots
                .get(&(address, word(k)))
                .copied()
                .unwrap_or(U256::ZERO);
            assert_eq!(held, word(v), "{}", why(&format!("{address} slot {k}")));
        }
        for ((x, k), v) in &mem.slots {
            let listed = a.slots.iter().any(|(s, _)| word(s) == *k);
            assert!(
                *x != address || listed || v.is_zero(),
                "{}",
                why(&format!("{address} slot {k} should be empty"))
            );
        }
    }
    if fx.created_absent {
        let created = addr(fx.txs[0].sender).create(first_nonce);
        let gone = mem.accounts.get(&created).is_none_or(|a| {
            a.nonce == 0 && a.balance.is_zero() && code_of(&mem, a.code_hash).is_empty()
        });
        assert!(gone, "{}", why("the created account should be removed"));
    }
}

fn check_all(engine: Engine) {
    let failed: Vec<String> = EELS
        .iter()
        .filter_map(|fx| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| check_fx(engine, fx)))
                .err()
                .map(|e| {
                    e.downcast_ref::<String>()
                        .cloned()
                        .unwrap_or_else(|| format!("{} panicked", fx.name))
                })
        })
        .collect();
    assert!(
        failed.is_empty(),
        "{} of {} cases failed:\n{}",
        failed.len(),
        EELS.len(),
        failed.join("\n")
    );
}

#[test]
fn execution_specs_values_hold_on_revm() {
    check_all(Engine::Revm);
}

#[test]
fn execution_specs_values_hold_on_evm2() {
    check_all(Engine::Evm2);
}

const EELS: &[Fx] = &[
    Fx {
        name: "selfdestruct_in_initcode_keeps_the_balance",
        source: "tests/amsterdam/eip8246_selfdestruct_no_burn/test_selfdestruct_no_burn.py::test_create_transaction_initcode_selfdestruct[fork_Bogota-blockchain_test_from_state_test-kept]",
        bogota_time: 0,
        gas_used: Some(212636),
        created_absent: false,
        txs: &[
        FxTx { number: 1, timestamp: 1000, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "", data: "30ff", value: 1, gas_limit: 120000000, gas_price: 10 },
        ],
        pre: &[
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 0, balance: "0x033b2e3c9fd0803ce8000000", code: "", slots: &[] },
        ],
        post: &[
        FxAcc { addr: "0x081f85bbb63f960f83724898686620b3e01a5542", nonce: 0, balance: "0x01", code: "", slots: &[] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 1, balance: "0x033b2e3c9fd0803ce7df8de7", code: "", slots: &[] },
        ],
    },
    Fx {
        name: "selfdestruct_in_initcode_removes_the_account",
        source: "tests/amsterdam/eip8246_selfdestruct_no_burn/test_selfdestruct_no_burn.py::test_create_transaction_initcode_selfdestruct[fork_Bogota-blockchain_test_from_state_test-removed]",
        bogota_time: 0,
        gas_used: Some(212636),
        created_absent: true,
        txs: &[
        FxTx { number: 1, timestamp: 1000, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "", data: "30ff", value: 0, gas_limit: 120000000, gas_price: 10 },
        ],
        pre: &[
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 0, balance: "0x033b2e3c9fd0803ce8000000", code: "", slots: &[] },
        ],
        post: &[
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 1, balance: "0x033b2e3c9fd0803ce7df8de8", code: "", slots: &[] },
        ],
    },
    Fx {
        name: "setselfdelegate_gas_and_disabled_indicator",
        source: "tests/bogota/eip7851_code_controlled_delegation/test_setselfdelegate.py::test_gas_cost[fork_Bogota-blockchain_test-gas_no_reservoir-shape_current_delegate]",
        bogota_time: 0,
        gas_used: Some(250423),
        created_absent: false,
        txs: &[
        FxTx { number: 1, timestamp: 12, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "0xa76bab62993162504e8f98e0c83fc5b5f1c3b6ec", data: "", value: 0, gas_limit: 120000000, gas_price: 10 },
        ],
        pre: &[
        FxAcc { addr: "0x0e9e06f471a467a527041621fb15d134b961cd28", nonce: 1, balance: "0x033b2e3c9fd0803ce8000000", code: "ef0100a26314736f33dff4c3189d8b8264d2b32bd06fa4", slots: &[] },
        FxAcc { addr: "0x37f536464af59c8d7358cae965f92cbeadd58dcb", nonce: 1, balance: "0x00", code: "00", slots: &[] },
        FxAcc { addr: "0xa26314736f33dff4c3189d8b8264d2b32bd06fa4", nonce: 1, balance: "0x00", code: "600035a7", slots: &[] },
        FxAcc { addr: "0xa76bab62993162504e8f98e0c83fc5b5f1c3b6ec", nonce: 1, balance: "0x00", code: "73a26314736f33dff4c3189d8b8264d2b32bd06fa46000525a60006000602060006000730e9e06f471a467a527041621fb15d134b961cd28620186a0f160005d5a900360005a5a900301900360005560005c600155", slots: &[] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 0, balance: "0x033b2e3c9fd0803ce8000000", code: "", slots: &[] },
        ],
        post: &[
        FxAcc { addr: "0x0e9e06f471a467a527041621fb15d134b961cd28", nonce: 1, balance: "0x033b2e3c9fd0803ce8000000", code: "ef0101a26314736f33dff4c3189d8b8264d2b32bd06fa4", slots: &[] },
        FxAcc { addr: "0x37f536464af59c8d7358cae965f92cbeadd58dcb", nonce: 1, balance: "0x00", code: "00", slots: &[] },
        FxAcc { addr: "0xa26314736f33dff4c3189d8b8264d2b32bd06fa4", nonce: 1, balance: "0x00", code: "600035a7", slots: &[] },
        FxAcc { addr: "0xa76bab62993162504e8f98e0c83fc5b5f1c3b6ec", nonce: 1, balance: "0x00", code: "73a26314736f33dff4c3189d8b8264d2b32bd06fa46000525a60006000602060006000730e9e06f471a467a527041621fb15d134b961cd28620186a0f160005d5a900360005a5a900301900360005560005c600155", slots: &[("0x00", "0x3b7e"), ("0x01", "0x01")] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 1, balance: "0x033b2e3c9fd0803ce7d9c9da", code: "", slots: &[] },
        ],
    },
    Fx {
        name: "ecrecover_returns_a_vouched_signer",
        source: "tests/bogota/eip8151_account_code_restricted_ecrecover/test_vouched_signatures.py::test_vouched_signer_returned[fork_Bogota-call_opcode_CALL-blockchain_test_from_state_test-one]",
        bogota_time: 0,
        gas_used: Some(686681),
        created_absent: false,
        txs: &[
        FxTx { number: 1, timestamp: 1000, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "0x8056be949bd7bafcd24556a2b648905f5768a660", data: "86675fa8f5c520ed4330ee06cfbf8e8465a8f81706cedd7f68870e06c2613852000000000000000000000000000000000000000000000000000000000000001bf105cbd84b06a0b984d040ed1bc2649c4d7c1ee37bf64dd6c3b793d919d466f756fafb65d81bb404acd49048ba431ac43bf49b10f14ae7a52a373e966ea8c101", value: 0, gas_limit: 120000000, gas_price: 10 },
        ],
        pre: &[
        FxAcc { addr: "0x8056be949bd7bafcd24556a2b648905f5768a660", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6080526020608060806000600060015af16000556080516001557f80471426dabf68d03f51f084ade94ec1b2c50a1e11ae85e065b5972e7d87ec9960a052600160c05260006000604060a0600073f1228e6cc3d2ee1932772e4729e96deba8705df75af16002557fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6080526020608060806000600060015af16003556080516004553d600555", slots: &[] },
        FxAcc { addr: "0xf1228e6cc3d2ee1932772e4729e96deba8705df7", nonce: 2, balance: "0x033b2e3c9fd0803ce8000000", code: "6020356000355d00", slots: &[] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 0, balance: "0x033b2e3c9fd0803ce8000000", code: "", slots: &[] },
        ],
        post: &[
        FxAcc { addr: "0x8056be949bd7bafcd24556a2b648905f5768a660", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6080526020608060806000600060015af16000556080516001557f80471426dabf68d03f51f084ade94ec1b2c50a1e11ae85e065b5972e7d87ec9960a052600160c05260006000604060a0600073f1228e6cc3d2ee1932772e4729e96deba8705df75af16002557fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6080526020608060806000600060015af16003556080516004553d600555", slots: &[("0x00", "0x01"), ("0x01", "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), ("0x02", "0x01"), ("0x03", "0x01"), ("0x04", "0xf1228e6cc3d2ee1932772e4729e96deba8705df7"), ("0x05", "0x20")] },
        FxAcc { addr: "0xf1228e6cc3d2ee1932772e4729e96deba8705df7", nonce: 2, balance: "0x033b2e3c9fd0803ce8000000", code: "6020356000355d00", slots: &[] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 1, balance: "0x033b2e3c9fd0803ce7973886", code: "", slots: &[] },
        ],
    },
    Fx {
        name: "ecrecover_returns_nothing_without_a_vouch",
        source: "tests/bogota/eip8151_account_code_restricted_ecrecover/test_account_code.py::test_rejected_code[fork_Bogota-call_opcode_CALL-blockchain_test_from_state_test-contract]",
        bogota_time: 0,
        gas_used: Some(243485),
        created_absent: false,
        txs: &[
        FxTx { number: 1, timestamp: 1000, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "0x4cc589a95396ddfc74ed4527e21a648619a8698b", data: "86675fa8f5c520ed4330ee06cfbf8e8465a8f81706cedd7f68870e06c2613852000000000000000000000000000000000000000000000000000000000000001bf137bee376831bf4b110d5e50a2692e93918d5498d1aadb0ef8591b98f7cd9f575c5d382805d0ec802638827ed8ba2e27006b7f986b40af9f7c9a26dc5bd6e86", value: 0, gas_limit: 120000000, gas_price: 10 },
        ],
        pre: &[
        FxAcc { addr: "0x4cc589a95396ddfc74ed4527e21a648619a8698b", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6080526020608060806000600060015af16000553d600155608051600255", slots: &[("0x01", "0xba5e")] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 0, balance: "0x033b2e3c9fd0803ce8000000", code: "", slots: &[] },
        FxAcc { addr: "0xff26d1596f9fd7f436bf4122b4c6988f570e2a96", nonce: 2, balance: "0x033b2e3c9fd0803ce8000000", code: "600160005500", slots: &[] },
        ],
        post: &[
        FxAcc { addr: "0x4cc589a95396ddfc74ed4527e21a648619a8698b", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff6080526020608060806000600060015af16000553d600155608051600255", slots: &[("0x00", "0x01"), ("0x02", "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 1, balance: "0x033b2e3c9fd0803ce7dad8de", code: "", slots: &[] },
        FxAcc { addr: "0xff26d1596f9fd7f436bf4122b4c6988f570e2a96", nonce: 2, balance: "0x033b2e3c9fd0803ce8000000", code: "600160005500", slots: &[] },
        ],
    },
    Fx {
        name: "vouch_across_the_fork_boundary",
        source: "tests/bogota/eip8151_account_code_restricted_ecrecover/test_fork_transition.py::test_vouch_at_transition[fork_AmsterdamToBogotaAtTime15k-blockchain_test]",
        bogota_time: 15000,
        gas_used: None,
        created_absent: false,
        txs: &[
        FxTx { number: 1, timestamp: 14999, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "0xb7f3a9dd9a5ff4e6515cafbd0fb42ba5d427d251", data: "86675fa8f5c520ed4330ee06cfbf8e8465a8f81706cedd7f68870e06c2613852000000000000000000000000000000000000000000000000000000000000001bf105cbd84b06a0b984d040ed1bc2649c4d7c1ee37bf64dd6c3b793d919d466f756fafb65d81bb404acd49048ba431ac43bf49b10f14ae7a52a373e966ea8c101", value: 0, gas_limit: 120000000, gas_price: 10 },
        FxTx { number: 2, timestamp: 15000, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "0x667709ba5607be8cd188e040989c3cae37c60121", data: "86675fa8f5c520ed4330ee06cfbf8e8465a8f81706cedd7f68870e06c2613852000000000000000000000000000000000000000000000000000000000000001bf105cbd84b06a0b984d040ed1bc2649c4d7c1ee37bf64dd6c3b793d919d466f756fafb65d81bb404acd49048ba431ac43bf49b10f14ae7a52a373e966ea8c101", value: 0, gas_limit: 120000000, gas_price: 10 },
        FxTx { number: 3, timestamp: 15001, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "0x4474ace8cd4a7e5e993f4609c8d60b9f76e32851", data: "86675fa8f5c520ed4330ee06cfbf8e8465a8f81706cedd7f68870e06c2613852000000000000000000000000000000000000000000000000000000000000001bf105cbd84b06a0b984d040ed1bc2649c4d7c1ee37bf64dd6c3b793d919d466f756fafb65d81bb404acd49048ba431ac43bf49b10f14ae7a52a373e966ea8c101", value: 0, gas_limit: 120000000, gas_price: 10 },
        ],
        pre: &[
        FxAcc { addr: "0x4474ace8cd4a7e5e993f4609c8d60b9f76e32851", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa6000556080516001557f80471426dabf68d03f51f084ade94ec1b2c50a1e11ae85e065b5972e7d87ec9960a052600160c05260006000604060a0600073f1228e6cc3d2ee1932772e4729e96deba8705df75af16002557fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa600355608051600455", slots: &[] },
        FxAcc { addr: "0x667709ba5607be8cd188e040989c3cae37c60121", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa6000556080516001557f80471426dabf68d03f51f084ade94ec1b2c50a1e11ae85e065b5972e7d87ec9960a052600160c05260006000604060a0600073f1228e6cc3d2ee1932772e4729e96deba8705df75af16002557fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa600355608051600455", slots: &[] },
        FxAcc { addr: "0xb7f3a9dd9a5ff4e6515cafbd0fb42ba5d427d251", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa6000556080516001557f80471426dabf68d03f51f084ade94ec1b2c50a1e11ae85e065b5972e7d87ec9960a052600160c05260006000604060a0600073f1228e6cc3d2ee1932772e4729e96deba8705df75af16002557fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa600355608051600455", slots: &[] },
        FxAcc { addr: "0xf1228e6cc3d2ee1932772e4729e96deba8705df7", nonce: 2, balance: "0x033b2e3c9fd0803ce8000000", code: "6020356000355d00", slots: &[] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 0, balance: "0x033b2e3c9fd0803ce8000000", code: "", slots: &[] },
        ],
        post: &[
        FxAcc { addr: "0x4474ace8cd4a7e5e993f4609c8d60b9f76e32851", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa6000556080516001557f80471426dabf68d03f51f084ade94ec1b2c50a1e11ae85e065b5972e7d87ec9960a052600160c05260006000604060a0600073f1228e6cc3d2ee1932772e4729e96deba8705df75af16002557fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa600355608051600455", slots: &[("0x00", "0x01"), ("0x01", "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), ("0x02", "0x01"), ("0x03", "0x01"), ("0x04", "0xf1228e6cc3d2ee1932772e4729e96deba8705df7")] },
        FxAcc { addr: "0x667709ba5607be8cd188e040989c3cae37c60121", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa6000556080516001557f80471426dabf68d03f51f084ade94ec1b2c50a1e11ae85e065b5972e7d87ec9960a052600160c05260006000604060a0600073f1228e6cc3d2ee1932772e4729e96deba8705df75af16002557fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa600355608051600455", slots: &[("0x00", "0x01"), ("0x01", "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"), ("0x02", "0x01"), ("0x03", "0x01"), ("0x04", "0xf1228e6cc3d2ee1932772e4729e96deba8705df7")] },
        FxAcc { addr: "0xb7f3a9dd9a5ff4e6515cafbd0fb42ba5d427d251", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa6000556080516001557f80471426dabf68d03f51f084ade94ec1b2c50a1e11ae85e065b5972e7d87ec9960a052600160c05260006000604060a0600073f1228e6cc3d2ee1932772e4729e96deba8705df75af16002557fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff608052602060806080600060015afa600355608051600455", slots: &[("0x00", "0x01"), ("0x01", "0xf1228e6cc3d2ee1932772e4729e96deba8705df7"), ("0x02", "0x01"), ("0x03", "0x01"), ("0x04", "0xf1228e6cc3d2ee1932772e4729e96deba8705df7")] },
        FxAcc { addr: "0xf1228e6cc3d2ee1932772e4729e96deba8705df7", nonce: 2, balance: "0x033b2e3c9fd0803ce8000000", code: "6020356000355d00", slots: &[] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 3, balance: "0x033b2e3c9fd0803ce6f81774", code: "", slots: &[] },
        ],
    },
    Fx {
        name: "ecrecover_across_the_fork_boundary",
        source: "tests/bogota/eip8151_account_code_restricted_ecrecover/test_fork_transition.py::test_ecrecover_at_transition[fork_AmsterdamToBogotaAtTime15k-blockchain_test-contract]",
        bogota_time: 15000,
        gas_used: None,
        created_absent: false,
        txs: &[
        FxTx { number: 1, timestamp: 14999, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "0x925c795c39500eab3fa75c853bd272644f758ede", data: "86675fa8f5c520ed4330ee06cfbf8e8465a8f81706cedd7f68870e06c2613852000000000000000000000000000000000000000000000000000000000000001bf137bee376831bf4b110d5e50a2692e93918d5498d1aadb0ef8591b98f7cd9f575c5d382805d0ec802638827ed8ba2e27006b7f986b40af9f7c9a26dc5bd6e86", value: 0, gas_limit: 120000000, gas_price: 10 },
        FxTx { number: 2, timestamp: 15000, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "0x09cd872a22cb87a99fce89f3de5e3bd76ef85397", data: "86675fa8f5c520ed4330ee06cfbf8e8465a8f81706cedd7f68870e06c2613852000000000000000000000000000000000000000000000000000000000000001bf137bee376831bf4b110d5e50a2692e93918d5498d1aadb0ef8591b98f7cd9f575c5d382805d0ec802638827ed8ba2e27006b7f986b40af9f7c9a26dc5bd6e86", value: 0, gas_limit: 120000000, gas_price: 10 },
        FxTx { number: 3, timestamp: 15001, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "0x6fe645b0e65ff3f5b2d7a6da16348d6e38fdb9d2", data: "86675fa8f5c520ed4330ee06cfbf8e8465a8f81706cedd7f68870e06c2613852000000000000000000000000000000000000000000000000000000000000001bf137bee376831bf4b110d5e50a2692e93918d5498d1aadb0ef8591b98f7cd9f575c5d382805d0ec802638827ed8ba2e27006b7f986b40af9f7c9a26dc5bd6e86", value: 0, gas_limit: 120000000, gas_price: 10 },
        ],
        pre: &[
        FxAcc { addr: "0x09cd872a22cb87a99fce89f3de5e3bd76ef85397", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff60805260206080608060006001610bb8fa600055602060806080600060016117d4fa600155608051600255", slots: &[("0x00", "0xba5e")] },
        FxAcc { addr: "0x6fe645b0e65ff3f5b2d7a6da16348d6e38fdb9d2", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff60805260206080608060006001610bb8fa600055602060806080600060016117d4fa600155608051600255", slots: &[("0x00", "0xba5e")] },
        FxAcc { addr: "0x925c795c39500eab3fa75c853bd272644f758ede", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff60805260206080608060006001610bb8fa60005560206080608060006001610bb8fa600155608051600255", slots: &[] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 0, balance: "0x033b2e3c9fd0803ce8000000", code: "", slots: &[] },
        FxAcc { addr: "0xff26d1596f9fd7f436bf4122b4c6988f570e2a96", nonce: 2, balance: "0x033b2e3c9fd0803ce8000000", code: "600160005500", slots: &[] },
        ],
        post: &[
        FxAcc { addr: "0x09cd872a22cb87a99fce89f3de5e3bd76ef85397", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff60805260206080608060006001610bb8fa600055602060806080600060016117d4fa600155608051600255", slots: &[("0x01", "0x01"), ("0x02", "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")] },
        FxAcc { addr: "0x6fe645b0e65ff3f5b2d7a6da16348d6e38fdb9d2", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff60805260206080608060006001610bb8fa600055602060806080600060016117d4fa600155608051600255", slots: &[("0x01", "0x01"), ("0x02", "0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")] },
        FxAcc { addr: "0x925c795c39500eab3fa75c853bd272644f758ede", nonce: 1, balance: "0x00", code: "608060006000377fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff60805260206080608060006001610bb8fa60005560206080608060006001610bb8fa600155608051600255", slots: &[("0x00", "0x01"), ("0x01", "0x01"), ("0x02", "0xff26d1596f9fd7f436bf4122b4c6988f570e2a96")] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 3, balance: "0x033b2e3c9fd0803ce77ee006", code: "", slots: &[] },
        FxAcc { addr: "0xff26d1596f9fd7f436bf4122b4c6988f570e2a96", nonce: 2, balance: "0x033b2e3c9fd0803ce8000000", code: "600160005500", slots: &[] },
        ],
    },
    Fx {
        name: "setselfdelegate_from_the_fork_block",
        source: "tests/bogota/eip7851_code_controlled_delegation/test_fork_transition.py::test_instruction_runs_from_the_fork_block[fork_AmsterdamToBogotaAtTime15k-blockchain_test]",
        bogota_time: 15000,
        gas_used: None,
        created_absent: false,
        txs: &[
        FxTx { number: 1, timestamp: 14999, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "0x9e3a1f55fe5f98fb0d6486b3da8b1fc3f8c309ed", data: "00000000000000000000000037f536464af59c8d7358cae965f92cbeadd58dcb", value: 0, gas_limit: 500000, gas_price: 10 },
        FxTx { number: 2, timestamp: 15000, base_fee: 7, beneficiary: "0x2adc25665018aa1fe0e6bc666dac8fc2697ff9ba", sender: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", to: "0x6075760046882001af2020620ea5b0cb90c8f6fb", data: "00000000000000000000000037f536464af59c8d7358cae965f92cbeadd58dcb", value: 0, gas_limit: 500000, gas_price: 10 },
        ],
        pre: &[
        FxAcc { addr: "0x2364e08eb74dfea9a35c4b7661167bf33d3ee5df", nonce: 1, balance: "0x00", code: "6001600155600035a76001600255", slots: &[] },
        FxAcc { addr: "0x37f536464af59c8d7358cae965f92cbeadd58dcb", nonce: 1, balance: "0x00", code: "00", slots: &[] },
        FxAcc { addr: "0x6075760046882001af2020620ea5b0cb90c8f6fb", nonce: 1, balance: "0x033b2e3c9fd0803ce8000000", code: "ef01002364e08eb74dfea9a35c4b7661167bf33d3ee5df", slots: &[] },
        FxAcc { addr: "0x9e3a1f55fe5f98fb0d6486b3da8b1fc3f8c309ed", nonce: 1, balance: "0x033b2e3c9fd0803ce8000000", code: "ef01002364e08eb74dfea9a35c4b7661167bf33d3ee5df", slots: &[] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 0, balance: "0x033b2e3c9fd0803ce8000000", code: "", slots: &[] },
        ],
        post: &[
        FxAcc { addr: "0x2364e08eb74dfea9a35c4b7661167bf33d3ee5df", nonce: 1, balance: "0x00", code: "6001600155600035a76001600255", slots: &[] },
        FxAcc { addr: "0x37f536464af59c8d7358cae965f92cbeadd58dcb", nonce: 1, balance: "0x00", code: "00", slots: &[] },
        FxAcc { addr: "0x6075760046882001af2020620ea5b0cb90c8f6fb", nonce: 1, balance: "0x033b2e3c9fd0803ce8000000", code: "ef010137f536464af59c8d7358cae965f92cbeadd58dcb", slots: &[("0x01", "0x01")] },
        FxAcc { addr: "0x9e3a1f55fe5f98fb0d6486b3da8b1fc3f8c309ed", nonce: 1, balance: "0x033b2e3c9fd0803ce8000000", code: "ef01002364e08eb74dfea9a35c4b7661167bf33d3ee5df", slots: &[] },
        FxAcc { addr: "0xf6c3a9edc1afa0ad5b720e4d42e1437c43d3b3ff", nonce: 2, balance: "0x033b2e3c9fd0803ce79eb9a8", code: "", slots: &[] },
        ],
    },
];

// ---------------------------------------------------------------------------------------------
// Hegota devnet-0 cases H0-7851-01 to -03 (EIP-7851 at `7620737a`, EIP-8151): the same
// transaction installs a 0xef0100 delegation through an EIP-7702 authorization, sweeps funds and
// runs SETSELFDELEGATE. Each runs on both engines.

const X: Address = Address::with_last_byte(0x71);
const SWEEP_LIB: Address = Address::with_last_byte(0x72);
const SWEPT: u64 = 100;
const ONE_ETHER: u64 = 10u64.pow(18);

/// Code of the delegate: send `SWEPT` wei to ALIVE, then SETSELFDELEGATE(calldata word 0).
/// SETSELFDELEGATE ends its call frame like `RETURN`, so nothing after it runs. With `revert`,
/// the top-level frame sweeps, calls its own account with the calldata word (that call runs
/// SETSELFDELEGATE, which records the pending update and returns), then reverts.
fn sweep_lib(revert: bool) -> Vec<u8> {
    let mut c = Vec::new();
    let mut dest_at = 0;
    if revert {
        // CALLER == ADDRESS: the self-call jumps straight to SETSELFDELEGATE
        c.extend([0x33, 0x30, 0x14, 0x60, 0x00, 0x57]);
        dest_at = c.len() - 2;
    }
    c.extend([0x5f, 0x5f, 0x5f, 0x5f]);
    push(&mut c, SWEPT);
    push_addr(&mut c, ALIVE);
    c.extend([0x5a, 0xf1, 0x50]);
    if revert {
        // memory word 0 = calldata word 0; CALL(gas, ADDRESS, 0, 0, 32, 0, 0); REVERT(0, 0)
        c.extend([0x60, 0x20, 0x5f, 0x5f, 0x37]);
        c.extend([0x5f, 0x5f, 0x60, 0x20, 0x5f, 0x5f, 0x30, 0x5a, 0xf1, 0x50]);
        c.extend([0x5f, 0x5f, 0xfd]);
        c[dest_at] = u8::try_from(c.len()).unwrap();
        c.push(0x5b);
    }
    c.extend([0x5f, 0x35, SETSELFDELEGATE]);
    if !revert {
        c.extend([0x00; 3]);
    }
    c
}

/// A type-4 transaction from SENDER to X whose authorization delegates X to SWEEP_LIB; SRC is the
/// new delegate in the calldata.
fn install_case(revert: bool) -> Case {
    Case {
        name: format!("install, sweep, SETSELFDELEGATE, revert {revert}"),
        pre: world()
            .put(X, ONE_ETHER, 0, &[])
            .put(SWEEP_LIB, 0, 1, &sweep_lib(revert)),
        tx: TxInput {
            ty: 4,
            caller: SENDER,
            to: Some(X),
            gas_price: 10,
            priority_fee: Some(1),
            chain_id: Some(1),
            data: SRC.into_word().to_vec().into(),
            authorizations: vec![xone_evm::api::Auth {
                chain_id: U256::ZERO,
                address: SWEEP_LIB,
                nonce: 0,
                authority: Some(X),
            }],
            ..Default::default()
        },
    }
}

fn indicator(marker: u8, to: Address) -> Bytes {
    let mut c = vec![0xef, 0x01, marker];
    c.extend(to.0);
    c.into()
}

/// An ECDSA transaction from X in the block after `diff`; `None` when it is refused.
fn x_sends_next_block(engine: Engine, c: &Case, diff: &StateDiff) -> Option<Ran> {
    let mut pre = c.pre.clone();
    apply(&mut pre, diff);
    let nonce = diff[&X].nonce;
    let next = Case {
        name: "ECDSA transaction from X".into(),
        pre,
        tx: TxInput {
            ty: 2,
            caller: X,
            to: Some(ALIVE),
            nonce,
            gas_price: 10,
            priority_fee: Some(1),
            chain_id: Some(1),
            ..Default::default()
        },
    };
    run(engine, &spec(true), &next, 100_000)
}

/// H0-7851-01: the top-level call reverts after a call into X ran SETSELFDELEGATE. The sweep and
/// the pending update roll back; the installed 0xef0100 indicator stays, and X can still send
/// ECDSA transactions.
#[test]
fn h0_7851_01_revert_keeps_the_installed_delegation() {
    for engine in [Engine::Revm, Engine::Evm2] {
        let c = install_case(true);
        let (res, diff) =
            run(engine, &spec(true), &c, 1_000_000).expect("the transaction is valid");
        assert!(!res.success, "{engine:?}");
        let x = &diff[&X];
        assert_eq!(
            x.code.as_ref(),
            Some(&indicator(0x00, SWEEP_LIB)),
            "{engine:?}"
        );
        assert_eq!(
            x.balance,
            U256::from(ONE_ETHER),
            "sweep rolled back, {engine:?}"
        );
        assert!(
            diff.get(&ALIVE).is_none_or(|a| a.balance == U256::from(1)),
            "{engine:?}"
        );
        assert!(
            x_sends_next_block(engine, &c, &diff).is_some(),
            "{engine:?}"
        );
    }
}

/// H0-7851-02: the same sequence without the revert ends with 0xef0101 || delegate, and an
/// ECDSA transaction from X is refused in the next block.
#[test]
fn h0_7851_02_no_revert_retires_the_ecdsa_key() {
    for engine in [Engine::Revm, Engine::Evm2] {
        let c = install_case(false);
        let (res, diff) =
            run(engine, &spec(true), &c, 1_000_000).expect("the transaction is valid");
        assert!(res.success, "{engine:?}");
        let x = &diff[&X];
        assert_eq!(x.code.as_ref(), Some(&indicator(0x01, SRC)), "{engine:?}");
        assert_eq!(x.balance, U256::from(ONE_ETHER - SWEPT), "{engine:?}");
        assert_eq!(diff[&ALIVE].balance, U256::from(1 + SWEPT), "{engine:?}");
        assert!(
            x_sends_next_block(engine, &c, &diff).is_none(),
            "{engine:?}"
        );
    }
}

/// H0-7851-03: EXPECTED FAILURE of a wallet pattern, not a client bug. A wallet that authorizes
/// only through `ecRecover` of its own one-time key, with EIP-8151 active, gets empty output
/// when the recovered account holds 0xef0101 and does not vouch; the funds cannot move. The
/// control account holding no code gets the address back.
#[test]
fn h0_7851_03_expected_failure_ecrecover_wallet_locks_up() {
    let input = hex::decode(ECRECOVER_INPUT).unwrap();
    let first_word = U256::from_be_slice(&input[..32]);
    for engine in [Engine::Revm, Engine::Evm2] {
        for (held, code, returned) in [
            (
                "a disabled delegation",
                Some(indicator(0x01, SRC).to_vec()),
                false,
            ),
            ("no code", Some(vec![]), true),
        ] {
            let mut pre = world().put(
                CONTRACT,
                0,
                1,
                &caller(Address::with_last_byte(1), 100_000, false),
            );
            if let Some(code) = code {
                pre = pre.put(RECOVERED, 1, 0, &code);
            }
            let c = Case {
                name: held.into(),
                pre,
                tx: TxInput {
                    ty: 2,
                    caller: SENDER,
                    to: Some(CONTRACT),
                    gas_price: 10,
                    priority_fee: Some(1),
                    chain_id: Some(1),
                    data: input.clone().into(),
                    ..Default::default()
                },
            };
            let (res, diff) = run(engine, &spec(true), &c, 1_000_000).expect(held);
            assert!(res.success, "{held}, {engine:?}");
            // slot 1 = memory word 0 after the call: the recovered address when the precompile
            // returned one, else the untouched first word of the input
            let slot1 = diff[&CONTRACT]
                .slots
                .get(&U256::from(1))
                .copied()
                .unwrap_or(U256::ZERO);
            let want = if returned {
                RECOVERED.into_word().into()
            } else {
                first_word
            };
            assert_eq!(slot1, want, "{held}, {engine:?}");
        }
    }
}

#[test]
fn evm2_hands_back_bogota_before_amsterdam_on_an_xdc_chain_instead_of_panicking() {
    use xone_chainspec::ForkBlock;
    let mut spec = xone_chainspec::devnet();
    spec.eip1559 = ForkBlock::At(0);
    spec.prague = ForkBlock::At(0);
    spec.osaka = ForkBlock::At(100);
    spec.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
        "bogotaTime".to_string(),
        0u64.into(),
    )]));
    let to = Address::with_last_byte(0xc2);
    let pre = Mem::default()
        .put(SENDER, 10u64.pow(19), 0, &[])
        .put(to, 0, 1, &[0x00]);
    let tx = TxInput {
        ty: 0,
        caller: SENDER,
        to: Some(to),
        gas_limit: 21_000,
        gas_price: 250_000_000_000,
        chain_id: Some(spec.chain_id),
        ..Default::default()
    };
    for n in [50u64, 150] {
        let rules = xone_evm::spec::rules_at(&spec, n, n, U256::from(1)).unwrap();
        assert!(rules.bogota && !spec.amsterdam.is_active(n), "{n}");
        let block = XdcBlock {
            number: n,
            timestamp: n,
            gas_limit: 60_000_000,
            difficulty: U256::from(1),
            base_fee: Some(12_500_000_000),
            ..Default::default()
        };
        let go = |engine| {
            run_tx_routed(
                engine,
                &mut pre.clone(),
                &spec,
                rules.clone(),
                &block,
                None,
                [],
                &tx,
            )
            .result
        };
        let revm = go(Engine::Revm).unwrap();
        assert!(revm.0.success, "{n}");
        let evm2 = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| go(Engine::Evm2)))
            .unwrap_or_else(|_| panic!("evm2 panicked at {n}"));
        assert!(
            matches!(evm2, Err(xone_evm::api::ExecError::Unsupported(_))),
            "{n}: {evm2:?}"
        );
    }
}
