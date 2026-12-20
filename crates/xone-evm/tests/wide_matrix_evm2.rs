#![cfg(feature = "evm2-backend")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods
)] // integration test: a panic is the failure report
//! The wide-balance oracle matrix (`conformance/vectors/wide-balance/vectors/matrix.json`, geth-XDC) through
//! `api::run_tx_routed` on both engines (option D). Every transaction row runs on revm and
//! on evm2; evm2 keeps its result only when the wide-balance guard accepts it and otherwise hands
//! the transaction to revm. The two must agree on every transaction (the `--exec.diff` rule), and
//! the evm2 path must end where geth ends: balances, nonces, storage, outcome and state root.
//! Rows made of journal primitives (credit, debit, snapshot, revert outside a transaction) are not
//! transactions and stay with `wide_matrix` on the revm journal.

#[allow(dead_code)]
#[path = "wide_matrix.rs"]
mod wm;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use alloy_trie::{HashBuilder, Nibbles, EMPTY_ROOT_HASH};
use std::{collections::BTreeMap, convert::Infallible};
use wm::{AcctOut, Final, Row, TxOut};
use xone_evm::{
    api::{run_tx_routed, AccountView, Engine, ExecError, State, TxInput},
    spec::XdcBlock,
    wide_guard::WideTrigger,
};
use xone_primitives::WideBalance;

const KECCAK_EMPTY: B256 =
    alloy_primitives::b256!("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470");

fn hex(s: &str) -> Vec<u8> {
    let s = s.strip_prefix("0x").unwrap_or(s);
    let s = if s.len() % 2 == 1 {
        format!("0{s}")
    } else {
        s.to_string()
    };
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn u(s: &str) -> U256 {
    U256::from_be_slice(&hex(s))
}
fn addr(s: &str) -> Address {
    Address::from_slice(&hex(s))
}

#[derive(Clone)]
struct Acct {
    balance: WideBalance,
    nonce: u64,
    code_hash: B256,
    storage: BTreeMap<U256, U256>,
}

#[derive(Clone, Default)]
struct World {
    accounts: BTreeMap<Address, Acct>,
    codes: BTreeMap<B256, Bytes>,
}

impl State for &World {
    type Error = Infallible;
    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
        Ok(self.accounts.get(&a).map(|x| AccountView {
            balance: x.balance.low(),
            nonce: x.nonce,
            code_hash: x.code_hash,
            code: None,
        }))
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Infallible> {
        Ok(self.codes.get(&h).cloned().unwrap_or_default())
    }
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Infallible> {
        Ok(self
            .accounts
            .get(&a)
            .and_then(|x| x.storage.get(&k).copied())
            .unwrap_or_default())
    }
    fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
        Ok(B256::ZERO)
    }
}

impl World {
    fn of(row: &Row) -> Self {
        let mut w = Self::default();
        for (a, i) in &row.accounts {
            let code = Bytes::from(hex(&i.code));
            let code_hash = if code.is_empty() {
                KECCAK_EMPTY
            } else {
                keccak256(&code)
            };
            w.codes.insert(code_hash, code);
            w.accounts.insert(
                addr(a),
                Acct {
                    balance: WideBalance::from_be_bytes(&hex(&i.balance)),
                    nonce: i.nonce,
                    code_hash,
                    storage: i.storage.iter().map(|(k, v)| (u(k), u(v))).collect(),
                },
            );
        }
        w
    }

    fn wide(&self) -> Vec<(Address, WideBalance)> {
        self.accounts
            .iter()
            .filter(|(_, x)| x.balance.is_wide())
            .map(|(a, x)| (*a, x.balance.clone()))
            .collect()
    }

    fn apply(&mut self, diff: &xone_evm::api::StateDiff) {
        for (a, d) in diff {
            if d.deleted {
                self.accounts.remove(a);
                continue;
            }
            let x = self.accounts.entry(*a).or_insert(Acct {
                balance: WideBalance::from(U256::ZERO),
                nonce: 0,
                code_hash: KECCAK_EMPTY,
                storage: BTreeMap::new(),
            });
            if x.code_hash != d.code_hash && x.code_hash == KECCAK_EMPTY {
                // a create: the slots start from zero
                x.storage.clear();
            }
            x.balance = d.wide.clone().unwrap_or(WideBalance::from(d.balance));
            x.nonce = d.nonce;
            x.code_hash = d.code_hash;
            for (k, v) in &d.slots {
                if v.is_zero() {
                    x.storage.remove(k);
                } else {
                    x.storage.insert(*k, *v);
                }
            }
        }
    }

    fn final_of(&self, row: &Row, txs: Vec<TxOut>) -> Final {
        let mut leaves = BTreeMap::new();
        for (a, x) in &self.accounts {
            let root = wm::storage_root(&x.storage);
            leaves.insert(
                keccak256(a),
                wm::encode_account(x.nonce, &x.balance, root, x.code_hash),
            );
        }
        let root = if leaves.is_empty() {
            EMPTY_ROOT_HASH
        } else {
            let mut hb = HashBuilder::default();
            for (k, v) in &leaves {
                hb.add_leaf(Nibbles::unpack(*k), v);
            }
            hb.root()
        };
        let mut accounts = BTreeMap::new();
        for w in &row.watch {
            let out = match self.accounts.get(&addr(w)) {
                None => AcctOut {
                    exists: false,
                    nonce: 0,
                    low: String::new(),
                    r#true: String::new(),
                    wide: false,
                    code_hash: String::new(),
                    storage_root: String::new(),
                    storage: BTreeMap::new(),
                    rlp: String::new(),
                },
                Some(x) => {
                    let sroot = wm::storage_root(&x.storage);
                    let rlp = wm::encode_account(x.nonce, &x.balance, sroot, x.code_hash);
                    AcctOut {
                        exists: true,
                        nonce: x.nonce,
                        low: wm::hx(&WideBalance::from(x.balance.low())),
                        r#true: wm::hx(&x.balance),
                        wide: x.balance.is_wide(),
                        code_hash: format!("{:?}", x.code_hash),
                        storage_root: format!("{sroot:?}"),
                        storage: row
                            .slots
                            .get(w)
                            .map(|ks| {
                                ks.iter()
                                    .map(|k| {
                                        let v = x.storage.get(&u(k)).copied().unwrap_or_default();
                                        let h: String = v
                                            .to_be_bytes::<32>()
                                            .iter()
                                            .map(|b| format!("{b:02x}"))
                                            .collect();
                                        (k.clone(), format!("0x{h}"))
                                    })
                                    .collect()
                            })
                            .unwrap_or_default(),
                        rlp: format!(
                            "0x{}",
                            rlp.iter().map(|b| format!("{b:02x}")).collect::<String>()
                        ),
                    }
                }
            };
            accounts.insert(w.clone(), out);
        }
        Final {
            root,
            txs,
            accounts,
        }
    }
}

/// One row on the evm2 path: the end state, and per transaction the guard's decision and
/// whether revm's api run agreed.
struct Ran {
    end: Final,
    fallbacks: Vec<Option<WideTrigger>>,
    divergences: Vec<String>,
}

fn run(row: &Row) -> Ran {
    let spec = xone_chainspec::apothem();
    let number = if row.rule == "cancun" {
        72_000_000
    } else {
        40_000_000
    };
    let mut world = World::of(row);
    let (mut txs, mut fallbacks, mut divergences) = (vec![], vec![], vec![]);
    for (i, op) in row.ops.iter().enumerate() {
        assert_eq!(op.op, "tx", "{}: only transaction rows run here", row.id);
        let from = addr(&op.from);
        let tx = TxInput {
            ty: 0,
            caller: from,
            to: (!op.to.is_empty()).then(|| addr(&op.to)),
            value: u(&op.value),
            data: Bytes::from(hex(&op.data)),
            nonce: world.accounts.get(&from).map_or(0, |x| x.nonce),
            gas_limit: op.gas,
            gas_price: u128::try_from(u(&op.gas_price)).unwrap(),
            ..Default::default()
        };
        let block = XdcBlock {
            number,
            gas_limit: 30_000_000,
            difficulty: U256::from(1),
            base_fee: (row.rule == "cancun").then_some(0),
            beneficiary: addr(&op.coinbase),
            ..Default::default()
        };
        // geth pays the coinbase owner after TIPTRC21Fee; the oracle's owner defaults to the coinbase
        let owner = Some(addr(if op.owner.is_empty() {
            &op.coinbase
        } else {
            &op.owner
        }));
        let go = |e| {
            let rules = xone_evm::spec::rules(&spec, number).unwrap();
            run_tx_routed(e, &world, &spec, rules, &block, owner, world.wide(), &tx)
        };
        let (on_revm, on_evm2) = (go(Engine::Revm), go(Engine::Evm2));
        if format!("{:?}", on_revm.result) != format!("{:?}", on_evm2.result) {
            divergences.push(format!(
                "{} tx{i}: revm {:?} evm2 {:?}",
                row.id, on_revm.result, on_evm2.result
            ));
        }
        fallbacks.push(on_evm2.fallback);
        txs.push(match on_evm2.result {
            Ok((r, diff)) => {
                world.apply(&diff);
                TxOut {
                    consensus_err: String::new(),
                    vm_err: if r.success {
                        String::new()
                    } else {
                        "failed".into()
                    },
                    gas_used: r.gas_used,
                }
            }
            Err(ExecError::Rejected(m) | ExecError::Unsupported(m)) => TxOut {
                consensus_err: m,
                vm_err: String::new(),
                gas_used: 0,
            },
            Err(ExecError::Database(e)) => match e {},
        });
    }
    Ran {
        end: world.final_of(row, txs),
        fallbacks,
        divergences,
    }
}

fn tx_rows() -> Vec<Row> {
    wm::rows()
        .into_iter()
        .filter(|r| r.ops.iter().all(|o| o.op == "tx"))
        .collect()
}

#[test]
fn matrix_transactions_agree_and_equal_geth_on_the_evm2_path() {
    let rows = tx_rows();
    assert_eq!(rows.len(), 32, "the transaction rows of the 40");
    let (mut bad, mut divergences) = (vec![], vec![]);
    let (mut kept, mut by_trigger) = (0usize, BTreeMap::<String, usize>::new());
    for r in &rows {
        let ran = run(r);
        divergences.extend(ran.divergences);
        for f in &ran.fallbacks {
            match f {
                None => kept += 1,
                Some(t) => *by_trigger.entry(t.name().into()).or_default() += 1,
            }
        }
        let d = wm::diff(r, &ran.end);
        if !d.is_empty() {
            bad.push((r.id.clone(), d.join("; ")));
        }
    }
    eprintln!(
        "wide matrix on evm2: {} rows, {} txs kept on evm2, fallbacks {by_trigger:?}, {} divergences, {} rows differ from geth",
        rows.len(),
        kept,
        divergences.len(),
        bad.len()
    );
    assert!(divergences.is_empty(), "{divergences:#?}");
    assert!(bad.is_empty(), "{bad:#?}");
}

/// The guard is what keeps the evm2 path exact: every row geth ends with a balance of 2^256 or
/// more (on any account) must have left evm2.
#[test]
fn every_row_that_reaches_two_to_the_256_leaves_evm2() {
    for r in &tx_rows() {
        let wide_somewhere = r.expect.accounts.values().any(|a| a.wide)
            || r.accounts
                .values()
                .any(|a| WideBalance::from_be_bytes(&hex(&a.balance)).is_wide());
        let ran = run(r);
        if wide_somewhere {
            assert!(
                ran.fallbacks.iter().any(Option::is_some),
                "{}: a wide row stayed on evm2",
                r.id
            );
        }
    }
}

/// A transfer between two accounts whose balances sum to `total`, on both engines; returns the
/// guard's decision on evm2 and whether the two engines agreed.
fn transfer(total: WideBalance, recipient_share: U256, value: U256) -> (Option<WideTrigger>, bool) {
    let spec = xone_chainspec::apothem();
    let number = 72_000_000;
    let (a, b) = (Address::with_last_byte(0xa1), Address::with_last_byte(0xb1));
    let mut world = World::default();
    world.codes.insert(KECCAK_EMPTY, Bytes::new());
    let low = total.checked_sub(recipient_share).unwrap();
    for (who, balance) in [(a, low), (b, WideBalance::from(recipient_share))] {
        world.accounts.insert(
            who,
            Acct {
                balance,
                nonce: 0,
                code_hash: KECCAK_EMPTY,
                storage: BTreeMap::new(),
            },
        );
    }
    let tx = TxInput {
        caller: a,
        to: Some(b),
        value,
        gas_limit: 21_000,
        ..Default::default()
    };
    let block = XdcBlock {
        number,
        gas_limit: 30_000_000,
        difficulty: U256::from(1),
        base_fee: Some(0),
        beneficiary: a,
        ..Default::default()
    };
    let go = |e| {
        let rules = xone_evm::spec::rules(&spec, number).unwrap();
        run_tx_routed(e, &world, &spec, rules, &block, Some(a), world.wide(), &tx)
    };
    let (r, e) = (go(Engine::Revm), go(Engine::Evm2));
    (
        e.fallback,
        format!("{:?}", r.result) == format!("{:?}", e.result),
    )
}

/// The boundary of check 2 on the real engine: a sum of 2^256-1 stays on evm2 (and equals revm), a
/// sum of 2^256 leaves it, and a credit that would reach 2^256 leaves it before evm2 can saturate.
#[test]
fn the_headroom_boundary_on_the_real_engine() {
    let max = WideBalance::from(U256::MAX);
    let one = U256::from(1);
    assert_eq!(transfer(max.clone(), U256::ZERO, one), (None, true));
    assert_eq!(
        transfer(max.clone(), U256::from(1000), U256::from(7)),
        (None, true)
    );
    let two_256 = max.checked_add(one).unwrap();
    assert_eq!(
        transfer(two_256.clone(), U256::from(1000), U256::from(7)),
        (Some(WideTrigger::Headroom), true)
    );
    // the recipient holds 2^256-1 and receives 1: geth makes it wide, evm2 would saturate
    assert_eq!(
        transfer(two_256, U256::MAX, one),
        (Some(WideTrigger::Headroom), true)
    );
}
