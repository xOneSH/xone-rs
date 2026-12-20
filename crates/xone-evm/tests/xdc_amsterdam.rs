#![allow(clippy::unwrap_used, clippy::expect_used)] // integration test: a panic is the failure report
//! XDC Amsterdam rules pinned at the activation height against the reference client's port:
//! SLOTNUM is the block number (no header field), and the intrinsic gas of a transaction is the
//! EIP-2780 base plus the EIP-7981 access-list data charge on top of the EIP-2930 entry price.
//! The block before Amsterdam keeps the Osaka rules.
//!
//! Also pinned here, for the review rows of `spec/execution/xdc-amsterdam.md`: the EIP-7954 code
//! and initcode size limits and the EIP-8024 opcodes DUPN, SWAPN and EXCHANGE, at the activation
//! block and the block before it. The limits come from revm's own constants, not from numbers
//! written here.

use alloy_primitives::{Address, Bytes, U256};
use revm::{
    context::TxEnv,
    context_interface::{
        result::{ExecutionResult, HaltReason},
        JournalTr,
    },
    database::{CacheDB, EmptyDB},
    handler::Handler,
    primitives::{eip170, eip3860, eip7954, TxKind},
    state::{AccountInfo, Bytecode},
};
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_evm::{
    gas::{self, IntrinsicTables},
    handler::{build_evm, XdcHandler},
    spec::{rules, XdcBlock, XdcRules},
};

const SENDER: Address = Address::repeat_byte(0x11);
const RECEIVER: Address = Address::repeat_byte(0x22);
const CONTRACT: Address = Address::with_last_byte(0xc1);
/// The activation block of the reference client's fork-gate tests.
const AMSTERDAM: u64 = 10;

/// An XDC network with Prague and Osaka on and Amsterdam at [`AMSTERDAM`].
fn xdc() -> ChainSpec {
    let mut s = xone_chainspec::mainnet();
    s.prague = ForkBlock::At(2);
    s.osaka = ForkBlock::At(2);
    s.amsterdam = ForkBlock::At(AMSTERDAM);
    s
}

/// Runs `SLOTNUM PUSH0 SSTORE STOP` at `block`: (success, slot 0).
fn slotnum(spec: &ChainSpec, block: &XdcBlock) -> (bool, U256) {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        SENDER,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(21)),
            ..Default::default()
        },
    );
    let code = Bytecode::new_raw(Bytes::from_static(&alloy_primitives::hex!("4b5f5500")));
    db.insert_account_info(
        CONTRACT,
        AccountInfo {
            code_hash: code.hash_slow(),
            code: Some(code),
            ..Default::default()
        },
    );
    let mut evm = build_evm(db, spec, block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: SENDER,
        kind: TxKind::Call(CONTRACT),
        gas_limit: 1_000_000,
        gas_price: u128::from(block.base_fee.unwrap_or(0)),
        chain_id: None,
        ..Default::default()
    };
    let res = XdcHandler::default().run(&mut evm).unwrap();
    let state = evm.ctx.journaled_state.finalize();
    let slot = state
        .get(&CONTRACT)
        .and_then(|a| a.storage.get(&U256::ZERO))
        .map_or(U256::ZERO, |s| s.present_value);
    (res.is_success(), slot)
}

fn block(number: u64, slot_num: u64) -> XdcBlock {
    XdcBlock {
        number,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        excess_blob_gas: Some(0),
        prevrandao: Some(alloy_primitives::B256::ZERO),
        slot_num,
        ..Default::default()
    }
}

/// Our boundary pins (the activation height 10 is ours, chosen to match the other tests): SLOTNUM
/// is undefined before Amsterdam and returns the block number from it on; a slot number handed in
/// from a header is not read on XDC rules.
#[test]
fn slotnum_is_the_block_number_from_the_xdc_amsterdam_block() {
    let spec = xdc();
    assert_eq!(
        slotnum(&spec, &block(AMSTERDAM - 1, 0)),
        (false, U256::ZERO)
    );
    for n in [AMSTERDAM, AMSTERDAM + 1] {
        assert_eq!(
            slotnum(&spec, &block(n, 0)),
            (true, U256::from(n)),
            "block {n}"
        );
        assert_eq!(
            slotnum(&spec, &block(n, 7)),
            (true, U256::from(n)),
            "block {n}"
        );
    }
}

/// The reference port's own SLOTNUM vectors (sources in the PR body): a contract that stores
/// SLOTNUM, Amsterdam at 0, block 1 stores 1 and block 42 stores 42; without Amsterdam the call
/// fails and nothing is stored.
#[test]
fn slotnum_matches_the_reference_vectors() {
    let mut from_genesis = xone_chainspec::mainnet();
    for f in [
        &mut from_genesis.prague,
        &mut from_genesis.osaka,
        &mut from_genesis.amsterdam,
    ] {
        *f = ForkBlock::At(0);
    }
    assert_eq!(slotnum(&from_genesis, &block(1, 0)), (true, U256::from(1)));
    assert_eq!(
        slotnum(&from_genesis, &block(42, 0)),
        (true, U256::from(42))
    );

    let mut before = from_genesis.clone();
    before.amsterdam = ForkBlock::Never;
    assert_eq!(slotnum(&before, &block(1, 0)), (false, U256::ZERO));
}

/// Ethereum rules keep the header's slot number.
#[test]
fn slotnum_keeps_the_header_value_on_ethereum_rules() {
    let mut s = xone_chainspec::mainnet().with_ethereum_rules();
    for f in [
        &mut s.shanghai,
        &mut s.cancun,
        &mut s.prague,
        &mut s.osaka,
        &mut s.amsterdam,
    ] {
        *f = ForkBlock::At(0);
    }
    let r = rules(&s, 5).unwrap();
    assert_eq!(r.block_env(&block(5, 7)).slot_num, 7);
    let r = rules(&xdc(), AMSTERDAM).unwrap();
    assert_eq!(r.block_env(&block(AMSTERDAM, 7)).slot_num, AMSTERDAM);
}

/// (intrinsic gas, calldata floor) at block `n` of [`xdc`].
fn priced(
    n: u64,
    data: &[u8],
    to: Option<Address>,
    value: u64,
    accounts: u64,
    keys: u64,
) -> (u64, u64) {
    let r = rules(&xdc(), n).unwrap();
    assert_eq!(r.non_zero_calldata_gas, 16);
    let info = gas::eip2780(&r, U256::from(value), to == Some(SENDER));
    IntrinsicTables::new(&r).of(data, to.is_none(), accounts, keys, info)
}

/// 3 non-zero and 2 zero bytes.
const DATA5: [u8; 5] = [0x01, 0x02, 0x03, 0x00, 0x00];

/// EIP-7981 on top of the EIP-8038 entry price: two addresses and three storage keys. geth-XDC at
/// `conformance/PIN`: `core/state_transition.go:141-171`, `params/protocol_params.go:132-133`.
#[test]
fn access_list_is_priced_as_tokens_from_the_xdc_amsterdam_block() {
    let to = Some(RECEIVER);
    // before: 21,000 + 2 * 2,400 + 3 * 1,900
    assert_eq!(priced(AMSTERDAM - 1, &[], to, 0, 2, 3).0, 31_500);
    assert_eq!(priced(AMSTERDAM - 1, &DATA5, to, 0, 2, 3).0, 31_556);
    // from: 12,000 + 3,000 + 2 * 2,900 + 3 * 2,000 + (2 * 20 + 3 * 32) * 4 * 16
    for n in [AMSTERDAM, AMSTERDAM + 1] {
        assert_eq!(priced(n, &[], to, 0, 2, 3).0, 35_504, "block {n}");
        assert_eq!(priced(n, &DATA5, to, 0, 2, 3).0, 35_560, "block {n}");
        assert_eq!(priced(n, &[], to, 0, 0, 0).0, 15_000, "block {n}");
    }
}

/// The access-list charge added to the intrinsic gas equals the one added to the floor.
#[test]
fn access_list_charge_is_the_same_in_the_intrinsic_gas_and_the_floor() {
    let base = |n| priced(n, &[], None, 0, 0, 0);
    for (accounts, keys) in [(0, 0), (1, 0), (1, 2), (2, 1)] {
        let at = |n| priced(n, &[], None, 0, accounts, keys);
        // take away the entry price on each side (EIP-2930 before, EIP-8038 from Amsterdam), so
        // only the token charge is left
        let entries = |a: u64, k: u64| accounts * a + keys * k;
        let charge = (at(AMSTERDAM).0 - base(AMSTERDAM).0 - entries(2_900, 2_000))
            - (at(AMSTERDAM - 1).0 - base(AMSTERDAM - 1).0 - entries(2_400, 1_900));
        assert_eq!(
            charge,
            at(AMSTERDAM).1 - base(AMSTERDAM).1,
            "{accounts} addresses, {keys} keys"
        );
    }
}

/// EIP-2780 intrinsic base and the floor anchored on it (data: 5 bytes * 4 tokens * 16 = 320).
#[test]
fn eip2780_base_and_floor_from_the_xdc_amsterdam_block() {
    for (name, to, value, base) in [
        ("self-transfer", Some(SENDER), 1, 12_000),
        ("self-transfer, zero value", Some(SENDER), 0, 12_000),
        ("zero-value call", Some(RECEIVER), 0, 15_000),
        ("value transfer", Some(RECEIVER), 1, 21_000),
        ("creation, zero value", None, 0, 24_000),
        ("creation, value", None, 1, 24_000),
    ] {
        assert_eq!(priced(AMSTERDAM, &[], to, value, 0, 0).0, base, "{name}");
        let (intrinsic, floor) = priced(AMSTERDAM, &DATA5, to, value, 0, 0);
        assert_eq!(floor, base + 320, "{name}");
        assert!(floor >= intrinsic, "{name}");
    }
    // before: the flat 21,000 (53,000 for a creation)
    assert_eq!(priced(AMSTERDAM - 1, &[], Some(SENDER), 1, 0, 0).0, 21_000);
    assert_eq!(priced(AMSTERDAM - 1, &[], None, 0, 0, 0).0, 53_000);
}

/// Runs a plain transfer with `gas_limit` at `block`: the handler's verdict.
fn transfer_with_gas(spec: &ChainSpec, block: &XdcBlock, gas_limit: u64) -> bool {
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        SENDER,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(30)),
            ..Default::default()
        },
    );
    let mut evm = build_evm(db, spec, block, None).unwrap();
    evm.ctx.tx = TxEnv {
        caller: SENDER,
        kind: TxKind::Call(RECEIVER),
        gas_limit,
        gas_price: u128::from(block.base_fee.unwrap_or(0)),
        chain_id: None,
        ..Default::default()
    };
    XdcHandler::default().run(&mut evm).is_ok()
}

/// XDPoSChain #3136 `CheckGasLimitCap` (`core/state_transition.go` preCheck): Osaka-only heads cap
/// the gas limit at EIP-7825's 2^24; from Amsterdam the EIP-8037 total 2^32-1 replaces it.
#[test]
fn the_executor_gas_cap_is_7825_on_osaka_and_the_8037_total_from_amsterdam() {
    let spec = xdc();
    let mut b = block(AMSTERDAM - 1, 0);
    b.gas_limit = u64::MAX;
    let over_7825 = (1u64 << 24) + 1;
    assert!(transfer_with_gas(&spec, &b, 1 << 24), "osaka at the cap");
    assert!(!transfer_with_gas(&spec, &b, over_7825), "osaka above");
    b.number = AMSTERDAM;
    assert!(
        transfer_with_gas(&spec, &b, over_7825),
        "amsterdam above 7825"
    );
    assert!(
        transfer_with_gas(&spec, &b, gas::TX_MAX_TOTAL_GAS_LIMIT),
        "amsterdam at the total"
    );
    assert!(
        !transfer_with_gas(&spec, &b, gas::TX_MAX_TOTAL_GAS_LIMIT + 1),
        "amsterdam above the total"
    );
}

// ---- EIP-7954 code and initcode size limits, EIP-8024 opcodes ----

/// Code limit: Osaka keeps EIP-170, Amsterdam takes EIP-7954. Initcode is twice that (EIP-3860,
/// and the same factor in EIP-7954). All from revm's constants.
const OSAKA_CODE: usize = eip170::MAX_CODE_SIZE;
const OSAKA_INITCODE: usize = eip3860::MAX_INITCODE_SIZE;
const AMSTERDAM_CODE: usize = eip7954::MAX_CODE_SIZE;
const AMSTERDAM_INITCODE: usize = 2 * eip7954::MAX_CODE_SIZE;

/// What a run left behind.
struct Out {
    /// `Err` is a transaction refused before execution.
    res: Result<ExecutionResult<HaltReason>, String>,
    /// Storage slot 0 of [`CONTRACT`] and slots 1.. in order, 0 where unset.
    slots: Vec<U256>,
    /// Length of the code of every account the run created (other than [`CONTRACT`]).
    created: Vec<usize>,
}

impl Out {
    fn ok(&self) -> bool {
        matches!(&self.res, Ok(r) if r.is_success())
    }
    fn halt(&self) -> Option<HaltReason> {
        match &self.res {
            Ok(ExecutionResult::Halt { reason, .. }) => Some(reason.clone()),
            _ => None,
        }
    }
}

/// Runs one transaction from [`SENDER`] at block `n` of [`xdc`] (with `rules` when given, to
/// mutate a rule). `code` is installed at [`CONTRACT`]; `nslots` slots of it are read back.
fn exec(
    n: u64,
    rules_override: Option<XdcRules>,
    kind: TxKind,
    data: Vec<u8>,
    code: Option<&[u8]>,
    nslots: u64,
) -> Out {
    let spec = xdc();
    let mut db = CacheDB::new(EmptyDB::default());
    db.insert_account_info(
        SENDER,
        AccountInfo {
            balance: U256::from(10u64).pow(U256::from(24)),
            ..Default::default()
        },
    );
    if let Some(code) = code {
        let code = Bytecode::new_raw(Bytes::copy_from_slice(code));
        db.insert_account_info(
            CONTRACT,
            AccountInfo {
                code_hash: code.hash_slow(),
                code: Some(code),
                ..Default::default()
            },
        );
    }
    let rules_override_set = rules_override.is_some();
    let mut b = block(n, 0);
    // room for a transaction that funds EIP-8037 state gas for 65,536 bytes of code
    b.gas_limit = 2_000_000_000;
    let mut evm = match rules_override {
        Some(r) => xone_evm::handler::build_evm_with_rules(db, &spec, r, &b, None),
        None => build_evm(db, &spec, &b, None).unwrap(),
    };
    evm.ctx.tx = TxEnv {
        caller: SENDER,
        kind,
        data: Bytes::from(data),
        // EIP-7825 caps a transaction before Amsterdam; EIP-8037 funds state gas above it from there
        gas_limit: if n < AMSTERDAM || rules_override_set {
            16_777_216
        } else {
            1_000_000_000
        },
        gas_price: 0,
        chain_id: None,
        ..Default::default()
    };
    let res = XdcHandler::default()
        .run(&mut evm)
        .map_err(|e| format!("{e:?}"));
    let state = evm.ctx.journaled_state.finalize();
    let slots = (0..nslots)
        .map(|i| {
            state
                .get(&CONTRACT)
                .and_then(|a| a.storage.get(&U256::from(i)))
                .map_or(U256::ZERO, |s| s.present_value)
        })
        .collect();
    let created = state
        .iter()
        .filter(|(a, acc)| **a != CONTRACT && **a != SENDER && acc.is_created())
        .map(|(_, acc)| {
            acc.info
                .code
                .as_ref()
                .map_or(0, |c| c.original_bytes().len())
        })
        .collect();
    Out {
        res,
        slots,
        created,
    }
}

/// Initcode that returns `size` zero bytes as the new code: `PUSH3 size PUSH0 RETURN`.
fn returns_code_of(size: usize) -> Vec<u8> {
    let s = u32::try_from(size).unwrap().to_be_bytes();
    vec![0x62, s[1], s[2], s[3], 0x5f, 0xf3]
}

/// Initcode of exactly `size` bytes that returns no code: `PUSH0 PUSH0 RETURN`, then padding.
fn initcode_of(size: usize) -> Vec<u8> {
    let mut v = vec![0x5f, 0x5f, 0xf3];
    v.resize(size, 0);
    v
}

/// A contract that runs its calldata as initcode in `CREATE` or in `CREATE2` (salt 0) and stores
/// the returned address in slot 0: `CALLDATASIZE PUSH0 PUSH0 CALLDATACOPY`, the create, `PUSH0
/// SSTORE STOP`.
fn factory(create2: bool) -> Vec<u8> {
    let mut c = vec![0x36, 0x5f, 0x5f, 0x37];
    if create2 {
        c.extend([0x5f, 0x36, 0x5f, 0x5f, 0xf5]); // salt, size, offset, value
    } else {
        c.extend([0x36, 0x5f, 0x5f, 0xf0]); // size, offset, value
    }
    c.extend([0x5f, 0x55, 0x00]);
    c
}

/// One creation path: the creation transaction, CREATE or CREATE2 from a contract.
#[derive(Clone, Copy, Debug)]
enum Path {
    Tx,
    Create,
    Create2,
}

const PATHS: [Path; 3] = [Path::Tx, Path::Create, Path::Create2];

/// Runs `initcode` through `path` at block `n`: `Some(code length)` when a contract was created,
/// `None` when the creation was refused or halted. For CREATE and CREATE2 that is the address
/// slot left at 0 (code too large: the opcode pushes 0 and the caller goes on) or the calling
/// transaction halting (initcode too large: the opcode halts its caller). Also returns the run,
/// for the halt reason.
fn create(n: u64, path: Path, initcode: Vec<u8>) -> (Option<usize>, Out) {
    let out = match path {
        Path::Tx => exec(n, None, TxKind::Create, initcode, None, 0),
        Path::Create => exec(
            n,
            None,
            TxKind::Call(CONTRACT),
            initcode,
            Some(&factory(false)),
            1,
        ),
        Path::Create2 => exec(
            n,
            None,
            TxKind::Call(CONTRACT),
            initcode,
            Some(&factory(true)),
            1,
        ),
    };
    let made = match path {
        Path::Tx => out.ok().then(|| out.created.first().copied()).flatten(),
        _ => (out.ok() && out.slots[0] != U256::ZERO)
            .then(|| out.created.first().copied())
            .flatten(),
    };
    (made, out)
}

/// Created code of exactly the limit is accepted and one byte more is refused, on all three
/// creation paths. Osaka (EIP-170) before the fork, EIP-7954 from it. The limit the reference
/// client applies is the same (`CheckMaxCodeSize`, `params.MaxCodeSizeAmsterdam`, pinned in the
/// spec row), so this is not a divergence.
#[test]
fn code_size_limit_is_eip170_before_and_eip7954_from_the_xdc_amsterdam_block() {
    assert_eq!((OSAKA_CODE, AMSTERDAM_CODE), (0x6000, 0x10000));
    for (n, limit) in [
        (AMSTERDAM - 1, OSAKA_CODE),
        (AMSTERDAM, AMSTERDAM_CODE),
        (AMSTERDAM + 1, AMSTERDAM_CODE),
    ] {
        for path in PATHS {
            let (made, _) = create(n, path, returns_code_of(limit));
            assert_eq!(made, Some(limit), "{path:?} at {n}: limit accepted");
            let (made, out) = create(n, path, returns_code_of(limit + 1));
            assert_eq!(made, None, "{path:?} at {n}: limit + 1 refused");
            match path {
                Path::Tx => {
                    assert_eq!(
                        out.halt(),
                        Some(HaltReason::CreateContractSizeLimit),
                        "{:?}",
                        out.res
                    )
                }
                // the create fails and pushes 0, the caller succeeds
                _ => {
                    assert!(out.ok(), "{path:?} at {n}: {:?}", out.res);
                    assert_eq!(out.slots[0], U256::ZERO, "{path:?} at {n}: pushed 0");
                    assert!(
                        out.created.is_empty(),
                        "{path:?} at {n}: nothing left behind"
                    );
                }
            }
        }
    }
    // the Osaka limit still refuses what the Amsterdam limit takes
    for path in PATHS {
        let (made, _) = create(AMSTERDAM - 1, path, returns_code_of(OSAKA_CODE + 1));
        assert_eq!(made, None, "{path:?}");
    }
}

/// Initcode of exactly the limit is accepted and one byte more is refused: the creation
/// transaction is refused before it runs, CREATE and CREATE2 halt their caller.
#[test]
fn initcode_size_limit_is_eip3860_before_and_doubled_from_the_xdc_amsterdam_block() {
    assert_eq!(OSAKA_INITCODE, 2 * OSAKA_CODE);
    assert_eq!((OSAKA_INITCODE, AMSTERDAM_INITCODE), (0xc000, 0x20000));
    for (n, limit) in [
        (AMSTERDAM - 1, OSAKA_INITCODE),
        (AMSTERDAM, AMSTERDAM_INITCODE),
        (AMSTERDAM + 1, AMSTERDAM_INITCODE),
    ] {
        for path in PATHS {
            let (made, out) = create(n, path, initcode_of(limit));
            // the initcode returns no code, so what a created account holds is 0 bytes
            assert_eq!(
                made,
                Some(0),
                "{path:?} at {n}: limit accepted: {:?}",
                out.res
            );
            let (made, out) = create(n, path, initcode_of(limit + 1));
            assert_eq!(made, None, "{path:?} at {n}: limit + 1 refused");
            match path {
                Path::Tx => {
                    // refused before it runs, by the initcode check and nothing else
                    assert!(
                        matches!(&out.res, Err(e) if e.contains("CreateInitCodeSizeLimit")),
                        "{path:?} at {n}: {:?}",
                        out.res
                    )
                }
                _ => assert_eq!(
                    out.halt(),
                    Some(HaltReason::CreateInitCodeSizeLimit),
                    "{path:?} at {n}"
                ),
            }
        }
    }
    // 0xc001..=0x20000 is refused before the fork and accepted from it
    for path in PATHS {
        assert_eq!(
            create(AMSTERDAM - 1, path, initcode_of(OSAKA_INITCODE + 1)).0,
            None,
            "{path:?}"
        );
        assert_eq!(
            create(AMSTERDAM, path, initcode_of(OSAKA_INITCODE + 1)).0,
            Some(0),
            "{path:?}"
        );
    }
}

/// A wrong rule is seen: the same code-size check, run with the Osaka revm fork at the Amsterdam
/// block, refuses the EIP-7954 limit. This is the mutation the code-size test above fails on.
#[test]
fn a_wrong_spec_id_fails_the_amsterdam_code_size_check() {
    let mut r = rules(&xdc(), AMSTERDAM).unwrap();
    r.spec_id = revm::primitives::hardfork::SpecId::OSAKA;
    let out = exec(
        AMSTERDAM,
        Some(r),
        TxKind::Create,
        returns_code_of(AMSTERDAM_CODE),
        None,
        0,
    );
    assert_eq!(
        out.halt(),
        Some(HaltReason::CreateContractSizeLimit),
        "{:?}",
        out.res
    );
}

const DUPN: u8 = 0xe6;
const SWAPN: u8 = 0xe7;
const EXCHANGE: u8 = 0xe8;

/// `PUSH2 1 .. PUSH2 count` (the top is `count`), then `ops`, then `PUSH1 i SSTORE` for the `read`
/// top items: slot i is the i-th item from the top.
fn stack_program(count: usize, ops: &[u8], read: usize) -> Vec<u8> {
    let mut c = Vec::new();
    for v in 1..=count {
        let v = u16::try_from(v).unwrap().to_be_bytes();
        c.extend([0x61, v[0], v[1]]);
    }
    c.extend(ops);
    for i in 0..read {
        c.extend([0x60, u8::try_from(i).unwrap(), 0x55]);
    }
    c.push(0x00);
    c
}

/// Items from the top of the stack after `ops`, or the halt reason.
fn stack_after(
    n: u64,
    count: usize,
    ops: &[u8],
    read: usize,
) -> Result<Vec<u64>, Option<HaltReason>> {
    let code = stack_program(count, ops, read);
    let out = exec(
        n,
        None,
        TxKind::Call(CONTRACT),
        vec![],
        Some(&code),
        u64::try_from(read).unwrap(),
    );
    if out.ok() {
        Ok(out.slots.iter().map(|v| v.to::<u64>()).collect())
    } else {
        assert!(out.res.is_ok(), "{:?}", out.res);
        Err(out.halt())
    }
}

/// Valid immediates give the stack the EIP gives (EIP-8024: DUPN and SWAPN read N from
/// `(x + 145) % 256`, EXCHANGE reads a pair from `x ^ 143`). Stack values are 1..=count, so the
/// value is also its distance from the bottom.
#[test]
fn eip8024_valid_immediates_give_the_expected_stack_from_the_xdc_amsterdam_block() {
    for n in [AMSTERDAM, AMSTERDAM + 1] {
        // DUPN: 0x80 is N = 17, 0xff is 144, 0x00 is 145, 0x5a is 235. The N-th item from the
        // top of `count` items is `count + 1 - N`.
        for (imm, depth) in [(0x80u8, 17usize), (0xff, 144), (0x00, 145), (0x5a, 235)] {
            let r = stack_after(n, depth, &[DUPN, imm], 2).unwrap();
            assert_eq!(
                r,
                vec![1, u64::try_from(depth).unwrap()],
                "DUPN {imm:#x} at {n}"
            );
        }
        // one deeper than the minimum is also fine
        assert_eq!(
            stack_after(n, 20, &[DUPN, 0x80], 1).unwrap(),
            vec![4],
            "DUPN, 20 items"
        );

        // SWAPN: N = 17 swaps the top with the 18th item.
        for (imm, depth) in [(0x80u8, 17usize), (0xff, 144), (0x00, 145), (0x5a, 235)] {
            let r = stack_after(n, depth + 1, &[SWAPN, imm], depth + 1).unwrap();
            let mut want: Vec<u64> = (1..=u64::try_from(depth).unwrap() + 1).rev().collect();
            want.swap(0, depth);
            assert_eq!(r, want, "SWAPN {imm:#x} at {n}");
        }

        // EXCHANGE swaps the (a+1)-th and (b+1)-th items. k = imm ^ 143, q = k / 16, r = k % 16:
        // 0x8e is k = 1, (1, 2); 0x8f is k = 0, q = r, (1, 29); 0x00 is k = 0x8f, q < r, (9, 16);
        // 0x51 is k = 0xde, q < r, (14, 15).
        for (imm, a, b) in [
            (0x8eu8, 1usize, 2usize),
            (0x8f, 1, 29),
            (0x00, 9, 16),
            (0x51, 14, 15),
        ] {
            let depth = b + 1;
            let r = stack_after(n, depth, &[EXCHANGE, imm], depth).unwrap();
            let mut want: Vec<u64> = (1..=u64::try_from(depth).unwrap()).rev().collect();
            want.swap(a, b);
            assert_eq!(r, want, "EXCHANGE {imm:#x} at {n}");
        }
    }
}

/// Immediates the EIP declares invalid, a stack too shallow for N and a stack too deep for DUPN
/// all halt (no result, no storage write).
#[test]
fn eip8024_invalid_or_out_of_range_immediates_halt_from_the_xdc_amsterdam_block() {
    for n in [AMSTERDAM, AMSTERDAM + 1] {
        // single immediate: 91..=127 is invalid (revm reports the halt as OpcodeNotFound)
        for imm in [0x5bu8, 0x60, 0x7f] {
            for op in [DUPN, SWAPN] {
                let r = stack_after(n, 240, &[op, imm], 1);
                assert_eq!(r, Err(Some(HaltReason::OpcodeNotFound)), "{op:#x} {imm:#x}");
            }
        }
        // pair immediate: 82..=127 is invalid
        for imm in [0x52u8, 0x60, 0x7f] {
            let r = stack_after(n, 40, &[EXCHANGE, imm], 1);
            assert_eq!(
                r,
                Err(Some(HaltReason::OpcodeNotFound)),
                "EXCHANGE {imm:#x}"
            );
        }
        // too few items: DUPN 0x80 needs 17, SWAPN 0x80 needs 18, EXCHANGE 0x8e needs 3
        // (revm names a DUPN with too few items StackOverflow; the EIP only asks for a halt)
        assert!(
            matches!(
                stack_after(n, 16, &[DUPN, 0x80], 1),
                Err(Some(HaltReason::StackUnderflow | HaltReason::StackOverflow))
            ),
            "DUPN on 16 items"
        );
        assert_eq!(
            stack_after(n, 17, &[SWAPN, 0x80], 1),
            Err(Some(HaltReason::StackUnderflow))
        );
        assert_eq!(
            stack_after(n, 2, &[EXCHANGE, 0x8e], 1),
            Err(Some(HaltReason::StackUnderflow))
        );
        // a full stack: DUPN pushes one more
        assert_eq!(
            stack_after(n, 1024, &[DUPN, 0x80], 1),
            Err(Some(HaltReason::StackOverflow))
        );
    }
}

/// An opcode as the last code byte has no immediate; the reference reads it as 0x00 (DUPN and
/// SWAPN N = 145, EXCHANGE (9, 16)). Nothing runs after it, so the result is seen as success with
/// exactly the stack depth that immediate needs, and a halt with one item fewer.
#[test]
fn eip8024_missing_immediate_reads_as_zero_from_the_xdc_amsterdam_block() {
    for (op, need) in [(DUPN, 145usize), (SWAPN, 146), (EXCHANGE, 17)] {
        for (depth, ok) in [(need, true), (need - 1, false)] {
            let mut code = stack_program(depth, &[], 0);
            code.pop(); // the STOP: the opcode is now the last byte
            code.push(op);
            let out = exec(
                AMSTERDAM,
                None,
                TxKind::Call(CONTRACT),
                vec![],
                Some(&code),
                0,
            );
            assert_eq!(out.ok(), ok, "{op:#x} on {depth} items: {:?}", out.res);
        }
    }
}

/// The opcodes do not exist before the fork, with a valid immediate and the stack to match.
#[test]
fn eip8024_opcodes_are_invalid_at_the_block_before_the_xdc_amsterdam_block() {
    for (op, imm, depth) in [
        (DUPN, 0x80u8, 17usize),
        (SWAPN, 0x80, 18),
        (EXCHANGE, 0x8e, 3),
    ] {
        assert_eq!(
            stack_after(AMSTERDAM - 1, depth, &[op, imm], 1),
            Err(Some(HaltReason::NotActivated)),
            "{op:#x}"
        );
        // and the same program runs one block later
        assert!(
            stack_after(AMSTERDAM, depth, &[op, imm], 1).is_ok(),
            "{op:#x}"
        );
    }
}
