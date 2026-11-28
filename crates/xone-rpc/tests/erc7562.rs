#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)] // test: a panic is the failure report
//! #1517: `debug_traceCall` with `erc7562Tracer` returns what geth returns.
//!
//! The three vectors in `tests/erc7562/` are geth's own
//! (`eth/tracers/internal/tracetest/testdata/erc7562_tracer/`, go-ethereum `erc7562_tracer_test.go`):
//! a prestate with the ERC-4337 EntryPoint v0.7, one signed transaction (`handleOps`,
//! `createSender` through the deployer, `depositTo`) and the JSON geth's tracer printed for it.
//! Each case runs the transaction through `call_traced` with `TraceKind::Erc7562` and compares the
//! rendered JSON, whole, to geth's: the frame tree, `usedOpcodes`, `accessedSlots`,
//! `extCodeAccessInfo`, `contractSize`, `outOfGas` and the sorted `keccak` preimages.
//!
//! The expected values follow from geth's `erc7562.go`; the checks below are the rules the three
//! vectors exercise, and each is read off the vector, not computed by this code.
//! * `usedOpcodes`: every `OnOpcode` counts its opcode in the frame that runs it, except `GAS` and
//!   the default-ignored set (PUSH0..SWAP16, POP, ADD, SUB, MUL, DIV, EQ, LT, GT, SLT, SGT, SHL,
//!   SHR, AND, OR, NOT, ISZERO); a `GAS` counts only when the next opcode is not a CALL (`[OP-012]`).
//! * `accessedSlots.reads`: the first `SLOAD` of a slot in a frame records the value the slot had
//!   then, unless the frame wrote it before; `writes`, `transientReads`, `transientWrites` count
//!   `SSTORE`, `TLOAD`, `TSTORE` per slot.
//! * `contractSize`: the first `EXT*` or `CALL*` that reaches an address records its code size and
//!   the opcode (0xf1 = CALL), read before the opcode runs.
//! * `keccak`: the memory range of every `KECCAK256`, once per distinct preimage, sorted, on the
//!   root frame.
//! * the root frame has `gas` = the transaction gas limit and `gasUsed` = the receipt's; it never
//!   sets `outOfGas`.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use serde_json::Value;
use xone_chainspec::ChainSpec;
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_executor::call::{call_traced, CallMsg};
use xone_executor::erc7562::Erc7562Config;
use xone_executor::trace::TraceKind;
use xone_executor::Env;
use xone_primitives::{Header, WideBalance};
use xone_state::{Account, StateRead};

#[derive(Default)]
struct Mem {
    accounts: BTreeMap<Address, Account>,
    storage: BTreeMap<(Address, B256), U256>,
    codes: BTreeMap<B256, Bytes>,
}

impl StateRead for Mem {
    fn account(&self, a: Address) -> Option<Account> {
        self.accounts.get(&a).cloned()
    }
    fn storage(&self, a: Address, k: B256) -> U256 {
        self.storage.get(&(a, k)).copied().unwrap_or(U256::ZERO)
    }
}
impl BlockReader for Mem {
    fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
        None
    }
}
impl Env for Mem {
    fn hash_of(&self, _: u64) -> Option<B256> {
        None
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        vec![]
    }
    fn code(&self, h: B256) -> Option<Bytes> {
        self.codes.get(&h).cloned()
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, _: u64) -> Option<U256> {
        None
    }
}

fn num(v: &Value) -> U256 {
    let s = v.as_str().unwrap();
    match s.strip_prefix("0x") {
        Some(h) => U256::from_str_radix(h, 16).unwrap(),
        None => U256::from_str_radix(s, 10).unwrap(),
    }
}

fn load(name: &str) -> (Value, ChainSpec, Mem, Header) {
    let path = format!("{}/tests/erc7562/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut genesis = v["genesis"].clone();
    // geth's `core.Genesis` names the coinbase `miner`
    genesis["coinbase"] = genesis["miner"].clone();
    let spec: ChainSpec = ChainSpec::from_ethereum_genesis_json(&genesis.to_string()).unwrap();
    let mut m = Mem::default();
    for (a, acct) in genesis["alloc"].as_object().unwrap() {
        let a: Address = a.parse().unwrap();
        let code = acct["code"]
            .as_str()
            .map(|c| Bytes::from(alloy_primitives::hex::decode(c).unwrap()))
            .filter(|c| !c.is_empty());
        let mut x = Account {
            balance: WideBalance::from(acct.get("balance").map_or(U256::ZERO, num)),
            nonce: acct.get("nonce").map_or(0, |n| num(n).to::<u64>()),
            ..Account::default()
        };
        if let Some(c) = code {
            x.code_hash = keccak256(&c);
            m.codes.insert(x.code_hash, c);
        }
        for (k, val) in acct["storage"].as_object().into_iter().flatten() {
            let k: B256 = k.parse().unwrap();
            m.storage.insert((a, k), num(val));
        }
        m.accounts.insert(a, x);
    }
    let c = &v["context"];
    let h = Header {
        number: num(&c["number"]).to(),
        timestamp: num(&c["timestamp"]).to(),
        gas_limit: num(&c["gasLimit"]).to(),
        coinbase: c["miner"].as_str().unwrap().parse().unwrap(),
        base_fee: Some(num(&c["baseFeePerGas"])),
        ..Header::default()
    };
    (v, spec, m, h)
}

fn run(name: &str, cfg: Erc7562Config) -> (Value, Value) {
    let (v, spec, m, h) = load(name);
    let raw = alloy_primitives::hex::decode(v["input"].as_str().unwrap()).unwrap();
    let tx = xone_executor::tx::decode(&raw, spec.chain_id).unwrap();
    let msg = CallMsg {
        from: tx.from,
        to: tx.to,
        gas: tx.gas,
        max_fee: Some(U256::from(tx.gas_price)),
        max_priority_fee: tx.priority_fee.map(U256::from),
        value: tx.value,
        data: tx.data.clone(),
        ..CallMsg::default()
    };
    let (_, t) = call_traced(&spec, &m, &h, &m, &msg, TraceKind::Erc7562(cfg)).unwrap();
    let out = xone_rpc::debug::trace_json(&xone_rpc::exec::trace_out(t));
    (out, v["result"].clone())
}

#[test]
fn the_tracer_matches_geth_on_its_three_vectors() {
    for name in ["test_simple", "test_deployer", "test_paymaster"] {
        let (got, want) = run(name, Erc7562Config::default());
        assert_eq!(got, want, "{name}");
    }
}

fn word(n: u64) -> String {
    format!("{:#x}", B256::from(U256::from(n)))
}

/// A hand-made contract for the rules the vectors do not reach. Code of `A` (the called contract),
/// with what geth's `erc7562.go` makes of each step:
///
/// ```text
/// PUSH1 7 PUSH1 1 TSTORE   transientWrites[1] = 1                         (handleStorageAccess)
/// PUSH1 1 TLOAD POP        transientReads[1]  = 1
/// PUSH1 2 SLOAD POP        reads[2] = [0x2a], the value in state at the SLOAD
/// PUSH1 9 PUSH1 2 SSTORE   writes[2] = 1
/// PUSH1 2 SLOAD POP        a second SLOAD of a written slot: reads[2] stays [0x2a]
/// PUSH20 B EXTCODESIZE ISZERO POP    contractSize[B] = {5, 0x3b}; no extCodeAccessInfo ([OP-051])
/// PUSH20 B EXTCODESIZE POP           extCodeAccessInfo = [B]
/// GAS POP                  GAS is counted: its next opcode is not a CALL ([OP-012])
/// PUSH1 0 x5, PUSH20 C, GAS, CALL    GAS before a CALL is not counted; contractSize[C] = {4, 0xf1}
///                          C loops (JUMPDEST PUSH1 0 JUMP) until its gas ends: the child frame
///                          has outOfGas = true, the root frame never does
/// POP
/// PUSH1 0xaa PUSH1 0 MSTORE
/// PUSH1 32 PUSH1 0 KECCAK256 POP     preimage = 31 zero bytes then 0xaa
/// PUSH1 0 PUSH1 0 KECCAK256 POP      preimage = the empty string, printed as "0x"
/// STOP
/// ```
///
/// `usedOpcodes` of `A` is then the opcodes outside the default ignored set: TSTORE 0x5d, TLOAD
/// 0x5c, SLOAD 0x54 twice, SSTORE 0x55, EXTCODESIZE 0x3b twice, GAS 0x5a once, CALL 0xf1,
/// MSTORE 0x52, KECCAK256 0x20 twice and STOP 0x00.
#[test]
fn a_hand_made_contract_shows_each_rule_of_the_tracer() {
    let (_, spec, mut m, h) = load("test_simple");
    let (a, b, c) = (
        Address::repeat_byte(0xa0),
        Address::repeat_byte(0xb0),
        Address::repeat_byte(0xc0),
    );
    let put = |m: &mut Mem, at: Address, code: &[u8]| {
        let hash = keccak256(code);
        m.codes.insert(hash, Bytes::copy_from_slice(code));
        m.accounts.insert(
            at,
            Account {
                code_hash: hash,
                ..Account::default()
            },
        );
    };
    put(&mut m, b, &[0x60, 0, 0x60, 0, 0xf3]);
    put(&mut m, c, &[0x5b, 0x60, 0, 0x56]);
    let mut code = vec![
        0x60, 7, 0x60, 1, 0x5d, 0x60, 1, 0x5c, 0x50, 0x60, 2, 0x54, 0x50, 0x60, 9, 0x60, 2, 0x55,
        0x60, 2, 0x54, 0x50,
    ];
    code.push(0x73);
    code.extend_from_slice(b.as_slice());
    code.extend_from_slice(&[0x3b, 0x15, 0x50, 0x73]);
    code.extend_from_slice(b.as_slice());
    code.extend_from_slice(&[0x3b, 0x50, 0x5a, 0x50]);
    code.extend_from_slice(&[0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73]);
    code.extend_from_slice(c.as_slice());
    code.extend_from_slice(&[0x5a, 0xf1, 0x50]);
    code.extend_from_slice(&[0x60, 0xaa, 0x60, 0, 0x52, 0x60, 32, 0x60, 0, 0x20, 0x50]);
    code.extend_from_slice(&[0x60, 0, 0x60, 0, 0x20, 0x50, 0x00]);
    put(&mut m, a, &code);
    m.storage
        .insert((a, B256::from(U256::from(2))), U256::from(0x2a));
    let msg = CallMsg {
        to: Some(a),
        gas: 1_000_000,
        ..CallMsg::default()
    };
    let (res, t) = call_traced(
        &spec,
        &m,
        &h,
        &m,
        &msg,
        TraceKind::Erc7562(Erc7562Config::default()),
    )
    .unwrap();
    let got = xone_rpc::debug::trace_json(&xone_rpc::exec::trace_out(t));
    let (root, child) = (&got, &got["calls"][0]);
    assert!(!res.failed(), "{got}");
    assert_eq!(root["outOfGas"], false);
    assert_eq!(root["gas"], "0xf4240");
    assert_eq!(root["calls"].as_array().unwrap().len(), 1);
    assert_eq!(
        root["accessedSlots"]["transientWrites"],
        serde_json::json!({ word(1): 1 })
    );
    assert_eq!(
        root["accessedSlots"]["transientReads"],
        serde_json::json!({ word(1): 1 })
    );
    assert_eq!(
        root["accessedSlots"]["reads"],
        serde_json::json!({ word(2): [word(0x2a)] })
    );
    assert_eq!(
        root["accessedSlots"]["writes"],
        serde_json::json!({ word(2): 1 })
    );
    assert_eq!(
        root["extCodeAccessInfo"],
        serde_json::json!([format!("{b:#x}")])
    );
    assert_eq!(
        root["contractSize"],
        serde_json::json!({
            format!("{b:#x}"): {"contractSize": 5, "opcode": 0x3b},
            format!("{c:#x}"): {"contractSize": 4, "opcode": 0xf1},
        })
    );
    assert_eq!(
        root["usedOpcodes"],
        serde_json::json!({
            "0x0": 1, "0x20": 2, "0x3b": 2, "0x52": 1, "0x54": 2, "0x55": 1, "0x5a": 1,
            "0x5c": 1, "0x5d": 1, "0xf1": 1
        })
    );
    let pre = format!("0x{}", "00".repeat(31));
    assert_eq!(
        root["keccak"],
        serde_json::json!(["0x", format!("{pre}aa")])
    );
    assert_eq!(child["outOfGas"], true, "{child}");
    assert_eq!(child["error"], "out of gas");
    assert!(child.get("keccak").is_none());
    let used: Vec<&str> = child["usedOpcodes"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(used, ["0x56", "0x5b"]);

    // a custom `ignoredOpcodes` list replaces the default one: no list counts PUSH1 and ADD too
    let cfg = Erc7562Config::with_ignored(false, Some(&[]));
    let (_, t) = call_traced(&spec, &m, &h, &m, &msg, TraceKind::Erc7562(cfg)).unwrap();
    let all = xone_rpc::debug::trace_json(&xone_rpc::exec::trace_out(t));
    assert!(all["usedOpcodes"]["0x60"].as_u64().unwrap() > 10, "{all}");
    assert_eq!(all["usedOpcodes"]["0x50"], 9, "POP");
}
