#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)] // integration test: a panic is the failure report
//! EIP-8163 (ethereum/EIPs `EIPS/eip-8163.md` at `6c7f0f20f597f560a3440a981efe8a4f50729752`,
//! Review): `EXTENSION (0xae)` is reserved and MUST behave exactly like `INVALID (0xfe)` on
//! Ethereum L1. The EIP needs no client change. These tests hold that 0xae stays unassigned:
//!
//! - rule 1: executing it is an exceptional halt that consumes all gas, with the same result and
//!   state diff as `INVALID` at the same position, also as the last byte of the code;
//! - rule 2: it takes no immediate in JUMPDEST analysis, so a `JUMPDEST` right after it (or one
//!   byte later) is a valid jump destination, and a jump to the byte after it that is not a
//!   `JUMPDEST` still fails.
//!
//! Each case runs on revm and, in a build with `evm2-backend`, on evm2, under mainnet (Osaka),
//! Hoodi after its Amsterdam time, and a custom genesis with `bogotaTime` (the hegota-devnet-0
//! profile). Nothing here changes a rule: the test only reads what the engines already do.

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use std::{collections::HashMap, convert::Infallible};
use xone_chainspec::{ChainSpec, EthereumNetwork};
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

const SENDER: Address = Address::with_last_byte(0xa1);
const CONTRACT: Address = Address::with_last_byte(0xc1);
const GAS: u64 = 100_000;
/// A block number past every block-numbered fork of mainnet (London is 12,965,000).
const NUMBER: u64 = 24_000_000;

const EXTENSION: u8 = 0xae;
const INVALID: u8 = 0xfe;
const PUSH1: u8 = 0x60;
const JUMP: u8 = 0x56;
const JUMPDEST: u8 = 0x5b;
const STOP: u8 = 0x00;

/// Amsterdam with Bogota from time 0: the hegota-devnet-0 profile of `bogotaTime`.
fn bogota_spec() -> ChainSpec {
    ChainSpec::from_genesis_json(&format!(
        r#"{{"config":{{"chainId":1,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
        "osakaTime":0,"amsterdamTime":0,"bogotaTime":0}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        z = "0".repeat(64),
        a = "0".repeat(40),
    ))
    .unwrap()
}

/// One rule set to run under: a name, the spec, a block timestamp, and whether Bogota is on.
struct Profile {
    name: &'static str,
    spec: ChainSpec,
    time: u64,
    bogota: bool,
}

fn profiles() -> Vec<Profile> {
    let mainnet = EthereumNetwork::Mainnet.spec().unwrap();
    let hoodi = EthereumNetwork::Hoodi.spec().unwrap();
    let mainnet_time = mainnet.time_fork("osaka").unwrap() + 12;
    let hoodi_time = hoodi.time_fork("amsterdam").unwrap() + 12;
    vec![
        Profile {
            name: "mainnet (Osaka)",
            spec: mainnet,
            time: mainnet_time,
            bogota: false,
        },
        Profile {
            name: "Hoodi after Amsterdam",
            spec: hoodi,
            time: hoodi_time,
            bogota: false,
        },
        Profile {
            name: "bogotaTime",
            spec: bogota_spec(),
            time: 1,
            bogota: true,
        },
    ]
}

/// The engines this build carries: revm always, evm2 with `evm2-backend`.
fn engines() -> Vec<Engine> {
    [Engine::Revm, Engine::Evm2]
        .into_iter()
        .filter(|e| e.built())
        .collect()
}

/// One call from SENDER to CONTRACT holding `code`.
fn run(engine: Engine, p: &Profile, code: &[u8]) -> (ExecResult, StateDiff) {
    let rules = xone_evm::spec::rules_at(&p.spec, NUMBER, p.time, U256::ZERO).unwrap();
    // the profile is the rule set it names: Ethereum rules, Bogota only where asked for
    assert!(rules.ethereum_rules, "{}", p.name);
    assert_eq!(rules.bogota, p.bogota, "{}", p.name);
    let block = XdcBlock {
        number: NUMBER,
        timestamp: p.time,
        gas_limit: 60_000_000,
        base_fee: Some(7),
        prevrandao: Some(B256::ZERO),
        ..Default::default()
    };
    let tx = TxInput {
        ty: 2,
        caller: SENDER,
        to: Some(CONTRACT),
        gas_limit: GAS,
        gas_price: 10,
        priority_fee: Some(1),
        chain_id: Some(p.spec.chain_id),
        ..Default::default()
    };
    let mut pre = Mem::default()
        .put(SENDER, 10u64.pow(18), 0, &[])
        .put(CONTRACT, 0, 1, code);
    let r = run_tx_routed(engine, &mut pre, &p.spec, rules, &block, None, [], &tx);
    // a run the wide-balance guard hands to revm would compare revm with itself
    assert_eq!(r.fallback, None, "{} {engine:?}", p.name);
    r.result
        .unwrap_or_else(|e| panic!("{} {engine:?}: {e:?}", p.name))
}

fn key(r: &(ExecResult, StateDiff)) -> impl PartialEq + std::fmt::Debug + '_ {
    let (e, d) = r;
    ((e.gas_used, e.execution_gas, e.state_gas, e.success), d)
}

/// Like `key`, but the code hash of CONTRACT is left out. A run that succeeds reports the
/// account with the hash of the code it holds, and the two codes compared differ in the 0xae byte
/// by construction, so the hashes differ. Everything else must match; the hash is checked on its
/// own against the code each run was given (see `code_hash_of`).
fn key_without_contract_code_hash(
    r: &(ExecResult, StateDiff),
) -> impl PartialEq + std::fmt::Debug + '_ {
    let (e, d) = r;
    let diff: Vec<_> = d
        .iter()
        .map(|(a, x)| {
            let hash = if *a == CONTRACT {
                None
            } else {
                Some(x.code_hash)
            };
            (
                *a,
                x.deleted,
                x.balance,
                x.nonce,
                hash,
                &x.slots,
                (&x.code, &x.wide),
            )
        })
        .collect();
    ((e.gas_used, e.execution_gas, e.state_gas, e.success), diff)
}

/// The code hash a run reports for CONTRACT, if the run reports the account at all.
fn code_hash_of(r: &(ExecResult, StateDiff)) -> Option<B256> {
    r.1.get(&CONTRACT).map(|a| a.code_hash)
}

/// `code` with the opcode at each position in `at` replaced by INVALID.
fn as_invalid(code: &[u8], at: &[usize]) -> Vec<u8> {
    let mut c = code.to_vec();
    for i in at {
        assert_eq!(c[*i], EXTENSION);
        c[*i] = INVALID;
    }
    c
}

/// Rule 1: 0xae halts exceptionally and consumes all gas, with INVALID's exact result.
#[test]
fn extension_halts_exactly_like_invalid() {
    // (case, code, positions of the executed 0xae)
    let cases: [(&str, Vec<u8>, Vec<usize>); 4] = [
        ("alone, the last byte", vec![EXTENSION], vec![0]),
        ("after a push", vec![PUSH1, 0x01, EXTENSION], vec![2]),
        ("before a stop", vec![EXTENSION, STOP], vec![0]),
        (
            "before a jumpdest",
            vec![EXTENSION, JUMPDEST, STOP],
            vec![0],
        ),
    ];
    for p in profiles() {
        for (case, code, at) in &cases {
            let mut first: Option<String> = None;
            for engine in engines() {
                let ext = run(engine, &p, code);
                let inv = run(engine, &p, &as_invalid(code, at));
                assert!(!ext.0.success, "{} {engine:?} {case}", p.name);
                assert!(ext.0.logs.is_empty(), "{} {engine:?} {case}", p.name);
                assert_eq!(key(&ext), key(&inv), "{} {engine:?} {case}", p.name);
                // every engine of the build gives the same result
                let k = format!("{:?}", key(&ext));
                let f = first.get_or_insert_with(|| k.clone());
                assert_eq!(f, &k, "{} {case}: engines differ", p.name);
            }
        }
    }
}

/// Rule 2: 0xae takes no immediate, so JUMPDEST analysis does not change around it.
#[test]
fn extension_leaves_jumpdest_analysis_alone() {
    // PUSH1 4, JUMP, 0xae, JUMPDEST, STOP: the JUMPDEST right after 0xae is valid
    let next = vec![PUSH1, 4, JUMP, EXTENSION, JUMPDEST, STOP];
    // PUSH1 5, JUMP, 0xae, 0x01, JUMPDEST, STOP: the one a byte later is valid too
    let later = vec![PUSH1, 5, JUMP, EXTENSION, 0x01, JUMPDEST, STOP];
    // control: PUSH1 4, JUMP to the 0x01 after 0xae, which is not a JUMPDEST
    let bad = vec![PUSH1, 4, JUMP, EXTENSION, 0x01, JUMPDEST, STOP];
    for p in profiles() {
        for (case, code, ok) in [
            ("next", &next, true),
            ("later", &later, true),
            ("bad", &bad, false),
        ] {
            let mut first: Option<String> = None;
            for engine in engines() {
                let ext = run(engine, &p, code);
                assert_eq!(ext.0.success, ok, "{} {engine:?} {case}", p.name);
                // 0xae is never executed here; INVALID at the same byte gives the same run
                let inv_code = as_invalid(code, &[3]);
                let inv = run(engine, &p, &inv_code);
                // the account reports the hash of the code it holds (0xae in one run, 0xfe in the
                // other), so each hash is checked against its own code
                for (r, c) in [(&ext, code.as_slice()), (&inv, inv_code.as_slice())] {
                    if let Some(h) = code_hash_of(r) {
                        assert_eq!(h, keccak256(c), "{} {engine:?} {case}", p.name);
                    }
                }
                // the rest of the result and the state diff are identical
                assert_eq!(
                    key_without_contract_code_hash(&ext),
                    key_without_contract_code_hash(&inv),
                    "{} {engine:?} {case}",
                    p.name
                );
                let k = format!("{:?}", key(&ext));
                let f = first.get_or_insert_with(|| k.clone());
                assert_eq!(f, &k, "{} {case}: engines differ", p.name);
            }
        }
    }
}
