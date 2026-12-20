#![cfg(feature = "evm2-backend")]
#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! XDC rules on evm2 against revm, through `api::run_tx_on`: the oracle vectors of
//! `conformance/vectors/evm/` and rows of `XdcRules` that the archive vectors do not reach.
//!
//! Each run goes through both engines on the same prestate. evm2 either returns exactly revm's
//! result and state diff, or `ExecError::Unsupported` naming what it lacks;
//! an Unsupported run is counted, never passed.

use alloy_primitives::{hex, keccak256, Address, Bytes, B256, KECCAK256_EMPTY, U256};
use serde::Deserialize;
use std::{collections::HashMap, convert::Infallible, str::FromStr};
use xone_chainspec::{ChainSpec, Network};
use xone_evm::{
    api::{run_tx_on, AccountView, Engine, ExecError, ExecResult, State, StateDiff, TxInput},
    spec::{XdcBlock, XdcRules, BASEFEE_OPCODE_WITHOUT_HEADER_FEE},
};

#[derive(Default, Clone)]
struct Mem {
    accounts: HashMap<Address, AccountView>,
    code: HashMap<B256, Bytes>,
    storage: HashMap<(Address, U256), U256>,
}

impl Mem {
    fn fund(mut self, a: Address) -> Self {
        let balance = U256::from(10u64).pow(U256::from(21));
        self.accounts.insert(
            a,
            AccountView {
                balance,
                code_hash: KECCAK256_EMPTY,
                ..Default::default()
            },
        );
        self
    }
    fn code(mut self, a: Address, code: &[u8]) -> Self {
        let code = Bytes::copy_from_slice(code);
        let code_hash = keccak256(&code);
        self.code.insert(code_hash, code);
        self.accounts.insert(
            a,
            AccountView {
                code_hash,
                ..Default::default()
            },
        );
        self
    }
    fn slot(mut self, a: Address, k: u64, v: u64) -> Self {
        self.storage.insert((a, U256::from(k)), U256::from(v));
        self
    }
    fn empty(mut self, a: Address) -> Self {
        let code_hash = KECCAK256_EMPTY;
        self.accounts.insert(
            a,
            AccountView {
                code_hash,
                ..Default::default()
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
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
        // an unset slot reads zero
        Ok(self.storage.get(&(a, k)).copied().unwrap_or(U256::ZERO))
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

/// What the two engines did with one transaction.
#[derive(Debug)]
enum Both {
    /// Same result and diff on both engines.
    Agree(ExecResult, StateDiff),
    /// evm2 refused it; the message names what it lacks.
    Unsupported(String),
    /// Both engines rejected it (revm's reason).
    Rejected(String),
}

fn both(spec: &ChainSpec, rules: &XdcRules, block: &XdcBlock, pre: &Mem, tx: &TxInput) -> Both {
    both_owned(spec, rules, block, None, pre, tx)
}

/// What [`both`] does, with `owner` as the coinbase owner (`TIPTRC21Fee`).
fn both_owned(
    spec: &ChainSpec,
    rules: &XdcRules,
    block: &XdcBlock,
    owner: Option<Address>,
    pre: &Mem,
    tx: &TxInput,
) -> Both {
    let run = |e| {
        run_tx_on(
            e,
            &mut pre.clone(),
            spec,
            rules.clone(),
            block,
            owner,
            [],
            tx,
        )
    };
    let (a, da) = match run(Engine::Revm) {
        Ok(r) => r,
        Err(ExecError::Rejected(m)) => match run(Engine::Evm2) {
            Err(ExecError::Rejected(_)) => return Both::Rejected(m),
            other => panic!("revm rejected ({m}), evm2: {other:?}"),
        },
        Err(e) => panic!("revm: {e:?}"),
    };
    match run(Engine::Evm2) {
        Err(ExecError::Unsupported(m)) => {
            assert!(m.starts_with("evm2: "), "an Unsupported names evm2: {m}");
            Both::Unsupported(m)
        }
        Err(e) => panic!("evm2 failed where revm ran: {e:?}"),
        Ok((b, db)) => {
            let key = |r: &ExecResult| {
                (
                    r.gas_used,
                    r.execution_gas,
                    r.state_gas,
                    r.success,
                    r.created,
                    r.logs.clone(),
                )
            };
            assert_eq!(key(&a), key(&b), "result");
            assert_eq!(da, db, "state diff");
            Both::Agree(a, da)
        }
    }
}

const SENDER: Address = Address::with_last_byte(0xa1);
const CONTRACT: Address = Address::with_last_byte(0xc1);

fn call(gas_limit: u64, gas_price: u128) -> TxInput {
    TxInput {
        caller: SENDER,
        to: Some(CONTRACT),
        gas_limit,
        gas_price,
        ..Default::default()
    }
}

fn block(number: u64, base_fee: Option<u64>) -> XdcBlock {
    XdcBlock {
        number,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee,
        ..Default::default()
    }
}

fn vector<T: for<'a> Deserialize<'a>>(name: &str) -> T {
    let p = format!(
        "{}/../../conformance/vectors/evm/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

/// `conformance/vectors/evm/blobbasefee.json`: BLOBBASEFEE pushes 0 under XDC rules.
#[test]
fn blobbasefee_vector_on_both_engines() {
    #[derive(Deserialize)]
    struct F {
        code: String,
        #[serde(rename = "gasLimit")]
        gas_limit: u64,
        cases: Vec<C>,
    }
    #[derive(Deserialize)]
    struct C {
        network: String,
        number: u64,
        success: bool,
        slot0: U256,
        #[serde(rename = "gasUsed")]
        gas_used: u64,
    }
    let f: F = vector("blobbasefee.json");
    let code = hex::decode(&f.code).unwrap();
    let (mut ran, mut refused) = (0, vec![]);
    for c in f.cases {
        let spec = Network::from_str(&c.network).unwrap().spec();
        let b = block(c.number, Some(12_500_000_000));
        let rules = xone_evm::spec::rules(&spec, c.number).unwrap();
        let pre = Mem::default().fund(SENDER).code(CONTRACT, &code);
        let tx = call(f.gas_limit, 12_500_000_000);
        match both(&spec, &rules, &b, &pre, &tx) {
            Both::Agree(r, d) => {
                let slot = d
                    .get(&CONTRACT)
                    .and_then(|a| a.slots.get(&U256::ZERO).copied())
                    .unwrap_or(U256::ZERO);
                assert_eq!(
                    (r.success, slot, r.gas_used),
                    (c.success, c.slot0, c.gas_used),
                    "{} {}",
                    c.network,
                    c.number
                );
                ran += 1;
            }
            Both::Unsupported(m) => refused.push(format!("{} {}: {m}", c.network, c.number)),
            Both::Rejected(m) => panic!("{} {}: {m}", c.network, c.number),
        }
    }
    eprintln!("blobbasefee: {ran} ran on both, refused by evm2: {refused:#?}");
}

/// `conformance/vectors/evm/static_call_touch.json`: STATICCALL touches its callee only from the
/// Istanbul rules (geth-XDC oracle).
#[test]
fn static_call_touch_vector_on_both_engines() {
    #[derive(Deserialize)]
    struct F {
        cases: Vec<C>,
    }
    #[derive(Deserialize)]
    struct C {
        network: String,
        number: u64,
        code: String,
        target: String,
        #[serde(rename = "existsAfter")]
        exists_after: bool,
    }
    let f: F = vector("static_call_touch.json");
    let (mut ran, mut refused) = (0, vec![]);
    for c in f.cases {
        let spec = Network::from_str(&c.network).unwrap().spec();
        let target = Address::from_str(&c.target).unwrap();
        let rules = xone_evm::spec::rules(&spec, c.number).unwrap();
        let b = block(c.number, Some(BASEFEE_OPCODE_WITHOUT_HEADER_FEE));
        let pre = Mem::default()
            .fund(SENDER)
            .code(CONTRACT, &hex::decode(&c.code).unwrap())
            .empty(target);
        let tx = call(200_000, u128::from(BASEFEE_OPCODE_WITHOUT_HEADER_FEE));
        match both(&spec, &rules, &b, &pre, &tx) {
            Both::Agree(r, d) => {
                assert!(r.success);
                let exists = !d.get(&target).is_some_and(|t| t.deleted);
                assert_eq!(exists, c.exists_after, "{} {}", c.network, c.number);
                ran += 1;
            }
            Both::Unsupported(m) => refused.push(format!("{} {}: {m}", c.network, c.number)),
            Both::Rejected(m) => panic!("{} {}: {m}", c.network, c.number),
        }
    }
    eprintln!("static_call_touch: {ran} ran on both, refused by evm2: {refused:#?}");
}

/// XDC rules with every coupling evm2 lacks switched off, so only the data rows differ from stock.
fn rows(spec: &ChainSpec, n: u64) -> XdcRules {
    let mut r = xone_evm::spec::rules(spec, n).unwrap();
    r.static_call_touch = true;
    r.static_call_read_only = true;
    r.fee_to_owner = false;
    r.marker_opcodes = false;
    r
}

/// Calldata at 68 gas a non-zero byte and the refund cap at gas/2: evm2 takes both rows, and they
/// change the gas (so the rows, not stock prices, are what agree).
#[test]
fn calldata_price_and_refund_cap_rows_agree() {
    let spec = Network::Apothem.spec();
    // SSTORE(0, 0) over a set slot: a refund the cap bites on
    let code = [0x60, 0, 0x60, 0, 0x55, 0x00];
    let pre = Mem::default()
        .fund(SENDER)
        .code(CONTRACT, &code)
        .slot(CONTRACT, 0, 1);
    let mut tx = call(200_000, 1);
    tx.data = Bytes::from(vec![0xff; 40]);
    let b = block(10, None);
    let mut gas = vec![];
    for (calldata, quotient) in [(68, 2), (16, 2), (68, 5), (16, 5)] {
        let mut r = rows(&spec, 10);
        r.non_zero_calldata_gas = calldata;
        r.max_refund_quotient = quotient;
        r.spec_id = xone_evm::spec::SpecId::PETERSBURG;
        r.xdcx_precompiles = false;
        match both(&spec, &r, &b, &pre, &tx) {
            Both::Agree(res, _) => gas.push(res.gas_used),
            other => panic!("{other:?}"),
        }
    }
    let distinct: std::collections::BTreeSet<_> = gas.iter().collect();
    assert_eq!(distinct.len(), 4, "each row changes the gas: {gas:?}");
}

/// An Ethereum Amsterdam devnet (chain id 1337, from time 0), with the EIP-8131 row from time 0 or
/// without it.
fn eth_amsterdam_8131(row: bool) -> ChainSpec {
    let row = if row { r#","eip8131Time":0"# } else { "" };
    ChainSpec::from_genesis_json(&format!(
        r#"{{"config":{{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
        "osakaTime":0,"amsterdamTime":0{row}}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        z = "0".repeat(64),
        a = "0".repeat(40),
    ))
    .unwrap()
}

/// EIP-8131 (devnet row): a set-code transaction's authorization and a blob transaction's versioned
/// hash join the floor at 64 gas a byte (133 and 32 bytes). With 4,000 bytes of calldata the floor
/// binds on both sides, so the row adds exactly that to the gas used; a gas limit between the two
/// floors is refused with the row only. Both engines agree on each run.
#[test]
fn eip8131_counts_authorizations_and_blob_hashes_in_the_floor_on_both_engines() {
    const SIGNER: Address = Address::with_last_byte(0xb1);
    let b = XdcBlock {
        number: 1,
        timestamp: 1,
        gas_limit: 30_000_000,
        difficulty: U256::ZERO,
        base_fee: Some(7),
        prevrandao: Some(B256::ZERO),
        excess_blob_gas: Some(0),
        ..Default::default()
    };
    let pre = Mem::default()
        .fund(SENDER)
        .empty(SIGNER)
        .code(CONTRACT, &[0x00]);
    let base = |ty: u8, gas_limit: u64| TxInput {
        ty,
        caller: SENDER,
        to: Some(CONTRACT),
        data: Bytes::from(vec![0xff; 4_000]),
        gas_limit,
        gas_price: 10,
        priority_fee: Some(1),
        chain_id: Some(1337),
        ..Default::default()
    };
    let set_code = |gas_limit: u64| {
        let mut t = base(4, gas_limit);
        t.authorizations = vec![xone_evm::api::Auth {
            chain_id: U256::from(1337u64),
            address: CONTRACT,
            nonce: 0,
            authority: Some(SIGNER),
        }];
        t
    };
    let blob = |gas_limit: u64| {
        let mut t = base(3, gas_limit);
        let mut h = [0u8; 32];
        h[0] = 1;
        t.blob_hashes = vec![B256::from(h)];
        t.max_fee_per_blob_gas = 10;
        t
    };
    let run = |row: bool, tx: &TxInput| -> Both {
        let spec = eth_amsterdam_8131(row);
        let rules = xone_evm::spec::rules_at(&spec, 1, 1, U256::ZERO).unwrap();
        assert_eq!(rules.eip8131, row);
        both(&spec, &rules, &b, &pre, tx)
    };
    let used = |row: bool, tx: &TxInput| match run(row, tx) {
        Both::Agree(r, _) => {
            assert!(r.success, "row={row}");
            r.gas_used
        }
        other => panic!("row={row}: {other:?}"),
    };
    for (tx, extra) in [(set_code(1_000_000), 64 * 133), (blob(1_000_000), 64 * 32)] {
        let (off, on) = (used(false, &tx), used(true, &tx));
        assert_eq!(on - off, extra, "ty {}", tx.ty);
        // the floor without the row is enough gas without it, and too little with it
        let mut tight = tx.clone();
        tight.gas_limit = off;
        assert_eq!(used(false, &tight), off);
        assert!(
            matches!(run(true, &tight), Both::Rejected(_)),
            "ty {}: a gas limit under the EIP-8131 floor",
            tx.ty
        );
    }
    // a transaction with neither has the same floor with or without the row
    let plain = base(2, 1_000_000);
    assert_eq!(used(false, &plain), used(true, &plain));
}

/// An Ethereum Amsterdam devnet with or without the EIP-3298 row (chain id 1337, both from time 0).
fn eth_amsterdam(eip3298: bool) -> ChainSpec {
    let row = if eip3298 { r#","eip3298Time":0"# } else { "" };
    ChainSpec::from_genesis_json(&format!(
        r#"{{"config":{{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
        "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
        "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
        "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
        "osakaTime":0,"amsterdamTime":0{row}}},
        "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
        "difficulty":"0x0","mixHash":"0x{z}","coinbase":"0x{a}","alloc":{{}},
        "baseFeePerGas":"0x7"}}"#,
        z = "0".repeat(64),
        a = "0".repeat(40),
    ))
    .unwrap()
}

/// EIP-3298 (devnet row): the storage-clear refund is gone, so clearing a slot costs more; the
/// refund cap is gone, so undoing writes in the same transaction gets the whole EIP-8038
/// `STORAGE_WRITE` back where the 1/5 cap used to bite. Both engines agree on each run.
#[test]
fn eip3298_drops_the_clear_refund_and_the_cap_on_both_engines() {
    let run = |eip3298: bool, code: &[u8], slots: &[(u64, u64)]| -> u64 {
        let spec = eth_amsterdam(eip3298);
        let rules = xone_evm::spec::rules_at(&spec, 1, 1, U256::ZERO).unwrap();
        assert_eq!(rules.eip3298, eip3298);
        let mut pre = Mem::default().fund(SENDER).code(CONTRACT, code);
        for (k, v) in slots {
            pre = pre.slot(CONTRACT, *k, *v);
        }
        let b = XdcBlock {
            number: 1,
            timestamp: 1,
            gas_limit: 30_000_000,
            difficulty: U256::ZERO,
            base_fee: Some(7),
            prevrandao: Some(B256::ZERO),
            ..Default::default()
        };
        match both(&spec, &rules, &b, &pre, &call(1_000_000, 10)) {
            Both::Agree(r, _) => {
                assert!(r.success, "eip3298={eip3298}");
                r.gas_used
            }
            other => panic!("eip3298={eip3298}: {other:?}"),
        }
    };
    // SSTORE(0, 0) over slot 0 = 1: the EIP-8038 clear refund, struck by EIP-3298
    let clear = [0x60, 0, 0x60, 0, 0x55, 0x00];
    let (stock, on) = (run(false, &clear, &[(0, 1)]), run(true, &clear, &[(0, 1)]));
    assert!(on > stock, "no clear refund: {on} vs {stock}");
    // x -> y -> x on eight slots: eight STORAGE_WRITE reversals, far above gas/5
    let mut code = vec![];
    for k in 0..8u8 {
        code.extend([0x60, 2, 0x60, k, 0x55, 0x60, 1, 0x60, k, 0x55]);
    }
    code.push(0x00);
    let slots: Vec<(u64, u64)> = (0..8).map(|k| (k, 1)).collect();
    let (stock, on) = (run(false, &code, &slots), run(true, &code, &slots));
    assert!(on < stock, "no refund cap: {on} vs {stock}");
}

/// An XDC Amsterdam block runs on evm2 with the XDC precompile row (geth-XDC's Cancun row has no
/// 0x0a), and the access-list price row agrees end to end.
#[test]
fn an_xdc_amsterdam_block_agrees_with_the_xdc_precompile_row() {
    let spec = Network::Apothem.spec();
    let pre = Mem::default().fund(SENDER).code(CONTRACT, &[0x00]);
    let mut tx = call(200_000, 1);
    tx.ty = 1;
    tx.chain_id = Some(spec.chain_id);
    tx.access_list = vec![(CONTRACT, vec![B256::ZERO, B256::with_last_byte(1)])];
    let b = block(10, Some(0));
    let mut r = rows(&spec, 10);
    r.spec_id = xone_evm::spec::SpecId::AMSTERDAM;
    r.header_has_basefee = true;
    r.prevrandao_is_number_hash = true;
    r.non_zero_calldata_gas = 16;
    r.amsterdam_port = true;
    match both(&spec, &r, &b, &pre, &tx) {
        Both::Agree(r, _) => assert!(r.success),
        other => panic!("{other:?}"),
    }
}

/// A row with the XDCx precompiles runs on evm2 with them (they execute but are not warm).
#[test]
fn an_xdcx_precompile_row_agrees() {
    let spec = Network::Apothem.spec();
    let n = 10;
    let mut r = rows(&spec, n);
    r.xdcx_precompiles = true;
    let b = block(n, None);
    let tx = call(200_000, 1);
    let pre = Mem::default().fund(SENDER).code(CONTRACT, &[0x00]);
    match both(&spec, &r, &b, &pre, &tx) {
        Both::Agree(r, _) => assert!(r.success),
        other => panic!("{other:?}"),
    }
}

/// A contract that STATICCALLs `to` and stores the success word in its slot 0.
fn staticcaller(to: Address) -> Vec<u8> {
    let mut c = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0, 0x73];
    c.extend_from_slice(to.as_slice());
    c.extend_from_slice(&[0x61, 0xff, 0xff, 0xfa, 0x60, 0, 0x55, 0x00]);
    c
}

/// The four STATICCALL rows (touch or not, read-only or writable) on the Byzantium and Istanbul
/// forks: both engines agree, an untouched empty callee survives, and a writable callee's SSTORE
/// lands. The one combination no XDC network reaches (a touch before Istanbul) is refused.
#[test]
fn staticcall_rows_agree() {
    const EMPTY: Address = Address::with_last_byte(0xe1);
    const WRITER: Address = Address::with_last_byte(0xd1);
    let spec = Network::Apothem.spec();
    let mut ran = 0;
    for n in [10, 61_290_000] {
        for (touch, read_only) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut r = xone_evm::spec::rules(&spec, n).unwrap();
            r.xdcx_precompiles = false;
            r.fee_to_owner = false;
            r.static_call_touch = touch;
            r.static_call_read_only = read_only;
            let b = block(n, None);
            let tx = call(300_000, 1);
            // into an empty account: EIP-161 deletes it only when touched
            let pre = Mem::default()
                .fund(SENDER)
                .code(CONTRACT, &staticcaller(EMPTY))
                .empty(EMPTY);
            let d = match both(&spec, &r, &b, &pre, &tx) {
                Both::Agree(res, d) => {
                    assert!(res.success);
                    d
                }
                Both::Unsupported(m) => {
                    assert!(
                        touch && !read_only && r.spec_id < xone_evm::spec::SpecId::ISTANBUL,
                        "{n} touch={touch} read_only={read_only}: {m}"
                    );
                    continue;
                }
                Both::Rejected(m) => panic!("{n}: {m}"),
            };
            let gone = d.get(&EMPTY).is_some_and(|a| a.deleted);
            assert_eq!(gone, touch, "{n} touch={touch} read_only={read_only}");
            // into a writer: its SSTORE lands only in a writable frame
            let pre = Mem::default()
                .fund(SENDER)
                .code(CONTRACT, &staticcaller(WRITER))
                .code(WRITER, &[0x60, 1, 0x60, 0, 0x55, 0x00]);
            let Both::Agree(_, d) = both(&spec, &r, &b, &pre, &tx) else {
                panic!("{n} touch={touch} read_only={read_only}: refused the writer");
            };
            let wrote = d
                .get(&WRITER)
                .is_some_and(|a| a.slots.get(&U256::ZERO) == Some(&U256::from(1)));
            assert_eq!(wrote, !read_only, "{n} touch={touch} read_only={read_only}");
            ran += 1;
        }
    }
    assert_eq!(ran, 7);
}

/// PUSH0, BASEFEE and 0x44 as PREVRANDAO on the Istanbul fork (XDC London markers): both
/// engines agree and the three values land.
#[test]
fn marker_opcodes_agree() {
    let spec = Network::Apothem.spec();
    let n = 61_290_000;
    let mut r = xone_evm::spec::rules(&spec, n).unwrap();
    assert!(r.marker_opcodes && r.spec_id == xone_evm::spec::SpecId::ISTANBUL);
    r.fee_to_owner = false;
    // SSTORE(0, PUSH0 + 7), SSTORE(1, BASEFEE), SSTORE(2, PREVRANDAO)
    let code = [
        0x5f, 0x60, 7, 0x01, 0x60, 0, 0x55, 0x48, 0x60, 1, 0x55, 0x44, 0x60, 2, 0x55, 0x00,
    ];
    let pre = Mem::default().fund(SENDER).code(CONTRACT, &code);
    let b = block(n, None);
    let tx = call(200_000, u128::from(BASEFEE_OPCODE_WITHOUT_HEADER_FEE));
    let Both::Agree(res, d) = both(&spec, &r, &b, &pre, &tx) else {
        panic!("the marker opcodes must run on evm2");
    };
    assert!(res.success);
    let slots = &d[&CONTRACT].slots;
    assert_eq!(slots.get(&U256::ZERO), Some(&U256::from(7)));
    assert_eq!(
        slots.get(&U256::from(1)),
        Some(&U256::from(BASEFEE_OPCODE_WITHOUT_HEADER_FEE))
    );
    assert_eq!(
        slots.get(&U256::from(2)).copied(),
        Some(U256::from_be_bytes(xone_evm::spec::prevrandao(n).0)),
        "0x44 is keccak256(block number)"
    );
}

const COINBASE: Address = Address::with_last_byte(0xcb);
const OWNER: Address = Address::with_last_byte(0x0e);

/// An Istanbul-era XDC block (Apothem, XDCx precompiles gone, `TIPTRC21Fee` on) whose precompile
/// row is evm2's base set, so the fee rules run on evm2 today.
fn fee_era() -> (ChainSpec, XdcRules, XdcBlock) {
    let spec = Network::Apothem.spec();
    let n = 61_290_000;
    let r = xone_evm::spec::rules(&spec, n).unwrap();
    assert!(r.fee_to_owner && !r.xdcx_precompiles);
    let b = XdcBlock {
        beneficiary: COINBASE,
        ..block(n, None)
    };
    (spec, r, b)
}

fn agree(b: Both) -> (ExecResult, StateDiff) {
    match b {
        Both::Agree(r, d) => (r, d),
        other => panic!("{other:?}"),
    }
}

/// The fee goes to the coinbase owner after `TIPTRC21Fee`, to nobody when the owner is unknown,
/// and to the coinbase before it; both engines agree on every balance.
#[test]
fn fee_recipient_rows_agree() {
    let (spec, r, b) = fee_era();
    let pre = Mem::default()
        .fund(SENDER)
        .code(CONTRACT, &[0x60, 1, 0x60, 0, 0x55, 0x00]);
    let tx = call(100_000, 250_000_000);
    let (res, d) = agree(both_owned(&spec, &r, &b, Some(OWNER), &pre, &tx));
    let fee = U256::from(res.gas_used) * U256::from(250_000_000u64);
    assert_eq!(d[&OWNER].balance, fee);
    assert!(!d.contains_key(&COINBASE));
    let (_, d) = agree(both_owned(&spec, &r, &b, None, &pre, &tx));
    assert!(!d.contains_key(&OWNER) && !d.contains_key(&COINBASE));
    let mut before = r.clone();
    before.fee_to_owner = false;
    let (res, d) = agree(both_owned(&spec, &before, &b, Some(OWNER), &pre, &tx));
    let fee = U256::from(res.gas_used) * U256::from(250_000_000u64);
    assert_eq!(d[&COINBASE].balance, fee);
    assert!(!d.contains_key(&OWNER));
}

/// A special transaction (to 0x89 or 0x90) with a zero price and a priced header: no fee-cap check
/// and no fee credited.
#[test]
fn special_transactions_agree() {
    let spec = Network::Apothem.spec();
    let n = 71_551_799;
    let mut r = xone_evm::spec::rules(&spec, n).unwrap();
    assert!(r.header_has_basefee);
    r.xdcx_precompiles = false;
    let b = XdcBlock {
        beneficiary: COINBASE,
        ..block(n, Some(12_500_000_000))
    };
    for to in [0x89u8, 0x90] {
        let to = Address::with_last_byte(to);
        let pre = Mem::default().fund(SENDER).code(to, &[0x00]);
        let tx = TxInput {
            to: Some(to),
            ..call(200_000, 0)
        };
        match both_owned(&spec, &r, &b, Some(OWNER), &pre, &tx) {
            Both::Agree(res, d) => {
                assert!(res.success);
                assert!(!d.contains_key(&OWNER) && !d.contains_key(&COINBASE));
            }
            other => panic!("{to}: {other:?}"),
        }
    }
}

/// The other half of `special_fee_floor.rs` on evm2: the same zero-price call to an ordinary
/// address is refused by the base-fee floor on both engines (the named mutant "floor applied to
/// special transactions" would make 0x89/0x90 look like this).
#[test]
fn a_zero_price_call_to_an_ordinary_address_is_refused_on_both_engines() {
    let spec = Network::Apothem.spec();
    let n = 71_551_799;
    let mut r = xone_evm::spec::rules(&spec, n).unwrap();
    assert!(r.header_has_basefee);
    r.xdcx_precompiles = false;
    let b = XdcBlock {
        beneficiary: COINBASE,
        ..block(n, Some(12_500_000_000))
    };
    let to = Address::repeat_byte(0x77);
    let pre = Mem::default().fund(SENDER).code(to, &[0x00]);
    let tx = TxInput {
        to: Some(to),
        ..call(200_000, 0)
    };
    match both_owned(&spec, &r, &b, Some(OWNER), &pre, &tx) {
        Both::Rejected(m) => assert!(m.contains("base"), "the base-fee floor refuses it: {m}"),
        other => panic!("{other:?}"),
    }
}

/// A TRC21 token-fee call: the sender is neither charged nor refunded, the owner is credited at
/// the token price, a capacity below `gas * price` and a value above the balance are rejected.
#[test]
fn trc21_token_fee_agrees() {
    let (spec, r, b) = fee_era();
    let price = 250_000_000u128;
    let pre = Mem::default()
        .fund(SENDER)
        .code(CONTRACT, &[0x60, 1, 0x60, 0, 0x55, 0x00]);
    let base = TxInput {
        token_fee: Some(U256::from(100_000u128 * price)),
        ..call(100_000, price)
    };
    let (res, d) = agree(both_owned(&spec, &r, &b, Some(OWNER), &pre, &base));
    assert!(res.success);
    assert_eq!(
        d[&OWNER].balance,
        U256::from(res.gas_used) * U256::from(price)
    );
    let low = TxInput {
        token_fee: Some(U256::from(100_000u128 * price - 1)),
        ..base.clone()
    };
    assert!(matches!(
        both_owned(&spec, &r, &b, Some(OWNER), &pre, &low),
        Both::Rejected(_)
    ));
    let rich = TxInput {
        value: U256::MAX,
        ..base
    };
    assert!(matches!(
        both_owned(&spec, &r, &b, Some(OWNER), &pre, &rich),
        Both::Rejected(_)
    ));
}

/// From Prague the EIP-7623 floor under a 68-gas calldata price is the stock one (geth
/// `FloorDataGas`), not one priced from the 68-gas multiplier: both engines charge the intrinsic
/// price.
#[test]
fn calldata_floor_under_68_gas_agrees() {
    let spec = Network::Apothem.spec();
    let n = 61_290_000;
    let mut r = xone_evm::spec::rules(&spec, n).unwrap();
    r.fee_to_owner = false;
    r.spec_id = xone_evm::spec::SpecId::PRAGUE;
    r.non_zero_calldata_gas = 68;
    r.header_has_basefee = true;
    r.marker_opcodes = false;
    let pre = Mem::default().fund(SENDER).code(CONTRACT, &[0x00]);
    let mut tx = call(200_000, 1);
    tx.data = Bytes::from(vec![0xff; 400]);
    let (res, _) = agree(both(&spec, &r, &block(n, Some(0)), &pre, &tx));
    assert!(res.success);
    // the stock floor (21,000 + 400 x 4 x 10) stays under the 68-gas intrinsic price; a floor
    // priced from the 68-gas multiplier (21,000 + 400 x 17 x 10 = 89,000) would bite
    assert_eq!(res.gas_used, 21_000 + 400 * 68);
}

// EIP-7851 `SETSELFDELEGATE` (0xA7) on the XDC devnet row `setSelfDelegateBlock`, and the
// `0xef0101` delegation it writes, on both engines.

const AUTH: Address = Address::with_last_byte(0xa5);
const LIB: Address = Address::with_last_byte(0x1b);
const LIB2: Address = Address::with_last_byte(0x2b);
const MID: Address = Address::with_last_byte(0x3d);
const DELEGATE: Address = Address::with_last_byte(0xd1);

/// `0xef01 || version || d`: an EIP-7702 indicator for version 0, EIP-7851 for version 1.
fn indicator(version: u8, d: Address) -> Vec<u8> {
    let mut c = vec![0xef, 0x01, version];
    c.extend(d.0);
    c
}

fn push20(c: &mut Vec<u8>, a: Address) {
    c.push(0x73);
    c.extend(a.0);
}

/// `SETSELFDELEGATE(d)`, then `SSTORE(1, 1)`, which a frame that `SETSELFDELEGATE` ended never
/// reaches.
fn set_self(d: Address) -> Vec<u8> {
    let mut c = vec![];
    push20(&mut c, d);
    c.extend([0xa7, 0x60, 1, 0x60, 1, 0x55, 0x00]);
    c
}

/// `n` calls of `to` with opcode `op`, `value` and `gas` (all the gas left for `None`), the
/// success of call `i` in slot `i`; then STOP, or REVERT when `revert`.
fn caller_of(op: u8, to: Address, value: u8, gas: Option<u32>, n: u8, revert: bool) -> Vec<u8> {
    let mut c = vec![];
    for i in 0..n {
        c.extend([0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0]);
        if matches!(op, 0xf1 | 0xf2) {
            c.extend([0x60, value]);
        }
        push20(&mut c, to);
        match gas {
            Some(g) => {
                c.push(0x63);
                c.extend(g.to_be_bytes());
            }
            None => c.push(0x5a),
        }
        c.extend([op, 0x60, i, 0x55]);
    }
    if revert {
        c.extend([0x60, 0, 0x60, 0, 0xfd]);
    } else {
        c.push(0x00);
    }
    c
}

const CALL: u8 = 0xf1;
const CALLCODE: u8 = 0xf2;
const DELEGATECALL: u8 = 0xf4;
const STATICCALL: u8 = 0xfa;

/// XDC rules on `fork` (Prague or Amsterdam, which has EIP-2780) with the row `on` or off.
fn self_delegate_rules(fork: xone_evm::spec::SpecId, on: bool) -> (ChainSpec, XdcRules) {
    let spec = Network::Apothem.spec();
    let mut r = rows(&spec, 10);
    r.spec_id = fork;
    r.header_has_basefee = true;
    r.prevrandao_is_number_hash = true;
    r.non_zero_calldata_gas = 16;
    r.amsterdam_port = fork >= xone_evm::spec::SpecId::AMSTERDAM;
    r.xdcx_precompiles = false;
    r.set_self_delegate = on;
    (spec, r)
}

const FORKS: [xone_evm::spec::SpecId; 2] = [
    xone_evm::spec::SpecId::PRAGUE,
    xone_evm::spec::SpecId::AMSTERDAM,
];

fn with_balance(mut m: Mem, a: Address, v: u64) -> Mem {
    if let Some(x) = m.accounts.get_mut(&a) {
        x.balance = U256::from(v);
    }
    m
}

/// Both engines agree on `tx` over `pre`; the result and diff.
fn agree_on(
    fork: xone_evm::spec::SpecId,
    on: bool,
    pre: &Mem,
    tx: &TxInput,
) -> (ExecResult, StateDiff) {
    let (spec, r) = self_delegate_rules(fork, on);
    match both(&spec, &r, &block(10, Some(0)), pre, tx) {
        Both::Agree(res, d) => (res, d),
        other => panic!("{fork:?} row {on}: {other:?}"),
    }
}

fn slot(d: &StateDiff, a: Address, k: u64) -> U256 {
    d.get(&a)
        .and_then(|x| x.slots.get(&U256::from(k)).copied())
        .unwrap_or(U256::ZERO)
}

/// The code a transaction wrote to `a`, if any.
fn written(d: &StateDiff, a: Address) -> Option<Vec<u8>> {
    d.get(&a).and_then(|x| x.code.as_ref()).map(|c| c.to_vec())
}

/// A delegated account (either indicator) that runs `SETSELFDELEGATE(d)` in its delegate's code
/// ends with `0xef0101 || d`; the frame ends there as `RETURN(0, 0)`, so its caller sees
/// success and the code after 0xA7 never runs. A write costs 9,100, the same indicator 100:
/// the `0xef0101` call pays exactly what the `0xef0100` one pays.
#[test]
fn set_self_delegate_writes_the_indicator_on_both_engines() {
    for fork in FORKS {
        let run = |held: u8, lib: Address, d: Address| {
            let pre = Mem::default()
                .fund(SENDER)
                .code(CONTRACT, &caller_of(CALL, AUTH, 0, None, 1, false))
                .code(AUTH, &indicator(held, lib))
                .code(lib, &set_self(d));
            agree_on(fork, true, &pre, &call(1_000_000, 1))
        };
        let writes = xone_evm::self_delegate::counters::writes();
        let (from_7702, d) = run(0, LIB, DELEGATE);
        assert!(from_7702.success);
        // a new indicator on each engine (other tests may add more at the same time)
        assert!(
            xone_evm::self_delegate::counters::writes() >= writes + 2,
            "{fork:?}"
        );
        assert_eq!(slot(&d, CONTRACT, 0), U256::from(1), "{fork:?}");
        assert_eq!(
            slot(&d, AUTH, 1),
            U256::ZERO,
            "{fork:?}: 0xA7 ends the frame"
        );
        assert_eq!(written(&d, AUTH), Some(indicator(1, DELEGATE)), "{fork:?}");
        let (from_7851, d) = run(1, LIB, DELEGATE);
        assert_eq!(slot(&d, CONTRACT, 0), U256::from(1), "{fork:?}");
        assert_eq!(written(&d, AUTH), Some(indicator(1, DELEGATE)));
        assert_eq!(from_7702.gas_used, from_7851.gas_used, "{fork:?}");
        // the same indicator: nothing written, 9,000 less
        let (same, d) = run(1, LIB, LIB);
        assert_eq!(slot(&d, CONTRACT, 0), U256::from(1), "{fork:?}");
        assert_ne!(written(&d, AUTH), Some(indicator(0, LIB)));
        assert_eq!(from_7851.gas_used - same.gas_used, 9_000, "{fork:?}");
        // `0xef0100 || LIB` to `0xef0101 || LIB` is a write
        let (bump, d) = run(0, LIB, LIB);
        assert_eq!(written(&d, AUTH), Some(indicator(1, LIB)));
        assert_eq!(bump.gas_used, from_7702.gas_used, "{fork:?}");
    }
}

/// The running account's raw code decides, not the frame's code: a delegate that
/// DELEGATECALLs a library running 0xA7 retires the account. Twice in one transaction, the
/// second call finds the pending indicator and writes nothing new.
#[test]
fn set_self_delegate_through_delegatecall_and_twice_on_both_engines() {
    let mut lib2 = vec![0x60, 0, 0x60, 0, 0x60, 0, 0x60, 0];
    push20(&mut lib2, LIB);
    lib2.extend([0x5a, DELEGATECALL, 0x60, 9, 0x55, 0x00]);
    for fork in FORKS {
        let pre = Mem::default()
            .fund(SENDER)
            .code(CONTRACT, &caller_of(CALL, AUTH, 0, None, 1, false))
            .code(AUTH, &indicator(0, LIB2))
            .code(LIB2, &lib2)
            .code(LIB, &set_self(DELEGATE));
        let (r, d) = agree_on(fork, true, &pre, &call(1_000_000, 1));
        assert!(r.success);
        assert_eq!(slot(&d, AUTH, 9), U256::from(1), "{fork:?}");
        assert_eq!(written(&d, AUTH), Some(indicator(1, DELEGATE)));
        let twice = Mem::default()
            .fund(SENDER)
            .code(CONTRACT, &caller_of(CALL, AUTH, 0, None, 2, false))
            .code(AUTH, &indicator(0, LIB))
            .code(LIB, &set_self(DELEGATE));
        let (r, d) = agree_on(fork, true, &twice, &call(1_000_000, 1));
        assert!(r.success);
        assert_eq!(slot(&d, CONTRACT, 1), U256::from(1), "{fork:?}");
        assert_eq!(written(&d, AUTH), Some(indicator(1, DELEGATE)));
    }
}

/// Exceptional halts: in a static frame, on the zero address, and in an account whose raw code
/// is not an indicator (a contract, and DELEGATECALL or CALLCODE into the library from one).
/// The call fails and nothing is written. Before the row 0xA7 is undefined and an `0xef0101`
/// account is plain code starting with 0xEF.
#[test]
fn set_self_delegate_halts_on_both_engines() {
    let plain = Address::with_last_byte(0x9c);
    let cases: [(&str, Vec<u8>, Address, Address); 5] = [
        (
            "static",
            caller_of(STATICCALL, AUTH, 0, None, 1, false),
            LIB,
            DELEGATE,
        ),
        (
            "zero",
            caller_of(CALL, AUTH, 0, None, 1, false),
            LIB,
            Address::ZERO,
        ),
        (
            "contract",
            caller_of(CALL, plain, 0, None, 1, false),
            LIB,
            DELEGATE,
        ),
        (
            "delegatecall",
            caller_of(DELEGATECALL, LIB, 0, None, 1, false),
            LIB,
            DELEGATE,
        ),
        (
            "callcode",
            caller_of(CALLCODE, LIB, 0, None, 1, false),
            LIB,
            DELEGATE,
        ),
    ];
    for fork in FORKS {
        for (name, caller, lib, d) in &cases {
            let pre = Mem::default()
                .fund(SENDER)
                .code(CONTRACT, caller)
                .code(AUTH, &indicator(0, *lib))
                .code(*lib, &set_self(*d))
                .code(plain, &set_self(*d));
            let (r, diff) = agree_on(fork, true, &pre, &call(1_000_000, 1));
            assert!(r.success, "{fork:?} {name}");
            assert_eq!(slot(&diff, CONTRACT, 0), U256::ZERO, "{fork:?} {name}");
            assert!(written(&diff, AUTH).is_none(), "{fork:?} {name}");
            assert!(written(&diff, CONTRACT).is_none(), "{fork:?} {name}");
        }
        for held in [0, 1] {
            let pre = Mem::default()
                .fund(SENDER)
                .code(CONTRACT, &caller_of(CALL, AUTH, 0, None, 1, false))
                .code(AUTH, &indicator(held, LIB))
                .code(LIB, &set_self(DELEGATE));
            let (r, d) = agree_on(fork, false, &pre, &call(1_000_000, 1));
            assert!(r.success);
            assert_eq!(slot(&d, CONTRACT, 0), U256::ZERO, "{fork:?} before the row");
            assert!(written(&d, AUTH).is_none());
        }
    }
}

/// The pending indicator follows the frames: an inner frame that reverts after the call drops
/// it, and a transaction that reverts writes nothing.
#[test]
fn set_self_delegate_follows_reverts_on_both_engines() {
    for fork in FORKS {
        let inner = Mem::default()
            .fund(SENDER)
            .code(CONTRACT, &caller_of(CALL, MID, 0, None, 1, false))
            .code(MID, &caller_of(CALL, AUTH, 0, None, 1, true))
            .code(AUTH, &indicator(0, LIB))
            .code(LIB, &set_self(DELEGATE));
        let (r, d) = agree_on(fork, true, &inner, &call(1_000_000, 1));
        assert!(r.success);
        assert_eq!(slot(&d, CONTRACT, 0), U256::ZERO, "{fork:?}: MID reverted");
        assert!(written(&d, AUTH).is_none(), "{fork:?}");
        let outer = Mem::default()
            .fund(SENDER)
            .code(CONTRACT, &caller_of(CALL, AUTH, 0, None, 1, true))
            .code(AUTH, &indicator(0, LIB))
            .code(LIB, &set_self(DELEGATE));
        let (r, d) = agree_on(fork, true, &outer, &call(1_000_000, 1));
        assert!(!r.success);
        assert!(written(&d, AUTH).is_none(), "{fork:?}");
    }
}

/// The CALL opcodes run the delegate of an `0xef0101` callee as EIP-7702 runs an `0xef0100`
/// one: same storage, same gas, with a value (the stipend), a stack gas limit below and above
/// what is left, and a sweep of transaction gas through the out-of-gas edges of the delegate's
/// access.
#[test]
fn a_call_to_an_0xef0101_account_runs_its_delegate_on_both_engines() {
    let store = [0x60, 7, 0x60, 5, 0x55, 0x00]; // SSTORE(5, 7)
    for fork in FORKS {
        let ops = [
            (CALL, 0),
            (CALL, 1),
            (CALLCODE, 1),
            (DELEGATECALL, 0),
            (STATICCALL, 0),
        ];
        for (op, value) in ops {
            for gas in [None, Some(30_000), Some(2_000)] {
                let ran = |held: u8| {
                    let pre = Mem::default()
                        .fund(SENDER)
                        .code(CONTRACT, &caller_of(op, AUTH, value, gas, 1, false))
                        .code(AUTH, &indicator(held, LIB))
                        .code(LIB, &store);
                    let pre = with_balance(pre, CONTRACT, 10);
                    agree_on(fork, true, &pre, &call(1_000_000, 1))
                };
                let (a, da) = ran(0);
                let (b, db) = ran(1);
                let what = format!("{fork:?} op {op:#x} value {value} gas {gas:?}");
                assert_eq!(a.gas_used, b.gas_used, "{what}");
                let home = if matches!(op, CALLCODE | DELEGATECALL) {
                    CONTRACT
                } else {
                    AUTH
                };
                assert_eq!(slot(&da, home, 5), slot(&db, home, 5), "{what}");
                if gas.is_none() {
                    let stored = slot(&db, home, 5) == U256::from(7);
                    assert_eq!(stored, op != STATICCALL, "{what}");
                }
            }
        }
        // the transaction gas through the edges: the callee's cold access, then the delegate's
        for limit in (23_000..29_000).step_by(97) {
            let ran = |held: u8| {
                let pre = Mem::default()
                    .fund(SENDER)
                    .code(CONTRACT, &caller_of(CALL, AUTH, 0, None, 1, false))
                    .code(AUTH, &indicator(held, LIB))
                    .code(LIB, &store);
                agree_on(fork, true, &pre, &call(limit, 1))
            };
            let (a, da) = ran(0);
            let (b, db) = ran(1);
            assert_eq!(
                (a.gas_used, a.success),
                (b.gas_used, b.success),
                "{fork:?} {limit}"
            );
            assert_eq!(slot(&da, AUTH, 5), slot(&db, AUTH, 5), "{fork:?} {limit}");
        }
    }
}

/// A transaction to an `0xef0101` account: evm2 has no hook for the first message, so it
/// names the case and leaves it to revm, which runs the delegate's code at revm's price for an
/// EIP-7702 recipient.
#[test]
fn a_transaction_to_an_0xef0101_account_runs_its_delegate_on_revm() {
    let store = [0x60, 7, 0x60, 5, 0x55, 0x00];
    for fork in FORKS {
        let (spec, r) = self_delegate_rules(fork, true);
        let b = block(10, Some(0));
        let tx = TxInput {
            to: Some(AUTH),
            ..call(200_000, 1)
        };
        let mut gas = vec![];
        for held in [0, 1] {
            let pre = Mem::default()
                .fund(SENDER)
                .code(AUTH, &indicator(held, LIB))
                .code(LIB, &store);
            if held == 1 {
                match both(&spec, &r, &b, &pre, &tx) {
                    Both::Unsupported(m) => assert!(m.contains("0xef0101"), "{m}"),
                    other => panic!("{fork:?}: {other:?}"),
                }
            }
            let (res, d) = run_tx_on(
                Engine::Revm,
                &mut pre.clone(),
                &spec,
                r.clone(),
                &b,
                None,
                [],
                &tx,
            )
            .unwrap();
            assert!(res.success, "{fork:?} {held}");
            assert_eq!(slot(&d, AUTH, 5), U256::from(7), "{fork:?} {held}");
            gas.push(res.gas_used);
        }
        assert_eq!(gas[0], gas[1], "{fork:?}");
    }
}
