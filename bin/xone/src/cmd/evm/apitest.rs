//! `xone evm statetest --exec.api` / `--exec.backend evm2`: one state-test case through
//! `xone_evm::api::run_tx` instead of the block executor.
//!
//! This is the path the evm2 backend covers until the executor has an engine trait: one
//! transaction on an in-memory prestate, no block rules (no system calls, no rewards, no
//! withdrawals). The state root is the prestate with the returned diff on top. `--exec.diff` runs
//! every case on both engines and reports each field that differs.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use xone_chainspec::ChainSpec;
use xone_evm::{
    api::{self, AccountView, Engine, ExecResult, TxInput},
    spec::XdcBlock,
};
use xone_executor::prestate::PrestateTracer;
use xone_executor::trace::{CallTracer, PrestateConfig, StructConfig, StructLogger};
use xone_primitives::WideBalance;
use xone_state::{trie::root_after, Account, StateDiff};

use super::{Fail, PreAccount, StEnv, ERR_CONFIG};

/// One case on the api path.
pub(super) enum Outcome {
    Ran(Run),
    /// The api path cannot express this case; counted by reason, never as a pass.
    Skip(String),
}

/// What one engine made of one case.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Run {
    pub root: B256,
    pub logs: B256,
    pub rejected: bool,
    /// gas used, success, created address; `None` when rejected.
    pub result: Option<(u64, bool, Option<Address>)>,
    /// Why evm2 handed the case to revm (the wide-balance guard); not compared. A traced
    /// case that fell back was traced on revm.
    pub wide_fallback: Option<&'static str>,
    /// `--exec.trace call`: the `callTracer` tree (geth `callTracer` with `withLog`, the source of
    /// `4byteTracer` too), as the executor's tracer built it on this engine.
    pub call_trace: Option<String>,
    /// `--exec.trace`: geth `prestateTracer`, as `[prestate, diff mode]`.
    pub prestate: Option<[String; 2]>,
    /// `--exec.trace`: the struct logger's steps (memory and return data on), as the keccak of
    /// their debug form.
    pub struct_trace: Option<B256>,
}

impl Run {
    /// The fields of `self` and `other` that differ, as `field a=.. b=..`.
    pub(super) fn diff(&self, other: &Self) -> Vec<String> {
        let mut out = vec![];
        if self.rejected != other.rejected {
            out.push(format!("rejected {} {}", self.rejected, other.rejected));
        }
        if self.result != other.result {
            out.push(format!("result {:?} {:?}", self.result, other.result));
        }
        if self.logs != other.logs {
            out.push(format!("logsHash {} {}", self.logs, other.logs));
        }
        if self.root != other.root {
            out.push(format!("stateRoot {} {}", self.root, other.root));
        }
        if self.call_trace != other.call_trace {
            out.push(format!(
                "callTrace {:?} {:?}",
                self.call_trace, other.call_trace
            ));
        }
        if self.struct_trace != other.struct_trace {
            out.push(format!(
                "structLogs {:?} {:?}",
                self.struct_trace, other.struct_trace
            ));
        }
        if self.prestate != other.prestate {
            out.push(format!("prestate {:?} {:?}", self.prestate, other.prestate));
        }
        out
    }
}

/// The prestate of a state test as an [`api::State`].
struct Pre<'a> {
    alloc: &'a BTreeMap<Address, PreAccount>,
    hashes: &'a BTreeMap<u64, B256>,
    codes: BTreeMap<B256, Bytes>,
}

impl api::State for &mut Pre<'_> {
    type Error = std::convert::Infallible;

    fn account(&mut self, a: Address) -> Result<Option<AccountView>, Self::Error> {
        Ok(self.alloc.get(&a).map(|x| AccountView {
            balance: x.balance,
            nonce: x.nonce,
            code_hash: keccak256(&x.code),
            code: Some(x.code.clone()),
        }))
    }
    fn code(&mut self, h: B256) -> Result<Bytes, Self::Error> {
        Ok(self.codes.get(&h).cloned().unwrap_or_default())
    }
    fn storage(&mut self, a: Address, k: U256) -> Result<U256, Self::Error> {
        Ok(self
            .alloc
            .get(&a)
            .and_then(|x| x.storage.get(&B256::from(k)))
            .copied()
            .unwrap_or_default())
    }
    fn block_hash(&mut self, n: u64) -> Result<B256, Self::Error> {
        Ok(self.hashes.get(&n).copied().unwrap_or_default())
    }
    fn has_storage(&mut self, a: Address) -> bool {
        self.alloc.get(&a).is_some_and(|x| !x.storage.is_empty())
    }
}

/// The transaction of `raw` as the api takes it, or why the api cannot take it.
fn tx_input(raw: &[u8], spec: &ChainSpec, n: u64) -> Result<Result<TxInput, String>, String> {
    let homestead = spec.homestead.is_active(n);
    let mut tx = match xone_executor::tx::decode_at(raw, spec.chain_id, None, homestead) {
        Ok(t) => t,
        Err(e) => return Err(e.to_string()),
    };
    // before the fee checks: a frame transaction has its own fee rules (EIP-8141)
    if tx.ty > 4 {
        return Ok(Err(format!("api path: type-{} transaction", tx.ty)));
    }
    if tx.tip_above_fee_cap() {
        return Err("max priority fee per gas higher than max fee per gas".into());
    }
    tx.recover_authorities();
    let mut authorizations = vec![];
    for (a, who) in tx.authorizations.iter().zip(&tx.authorities) {
        authorizations.push(api::Auth {
            chain_id: a.chain_id,
            address: a.address,
            nonce: a.nonce,
            authority: *who,
        });
    }
    Ok(Ok(TxInput {
        ty: tx.ty,
        caller: tx.from,
        to: tx.to,
        value: tx.value,
        data: tx.data.clone(),
        nonce: tx.nonce,
        gas_limit: tx.gas,
        gas_price: tx.gas_price_u128(),
        priority_fee: tx.priority_fee_u128(),
        chain_id: tx.chain_id,
        access_list: tx
            .access_list
            .iter()
            .map(|i| (i.address, i.keys.clone()))
            .collect(),
        authorizations,
        token_fee: None,
        blob_hashes: tx.blob_hashes.clone(),
        max_fee_per_blob_gas: tx.blob_fee_cap.unwrap_or_default(),
    }))
}

/// Logs hash as geth's `rlpHash(statedb.Logs())`.
fn logs_hash(r: &ExecResult) -> B256 {
    let mut enc = vec![];
    alloy_rlp::encode_list::<_, alloy_primitives::Log>(&r.logs, &mut enc);
    keccak256(&enc)
}

/// The prestate with `diff` on top, as a root.
fn root(alloc: &BTreeMap<Address, PreAccount>, env: &StEnv, diff: &api::StateDiff) -> B256 {
    let pre = super::Pre::new(alloc, env, false);
    let mut d = StateDiff::default();
    for (a, x) in diff {
        if x.deleted {
            d.accounts.insert(*a, None);
            continue;
        }
        d.accounts.insert(
            *a,
            Some(Account {
                nonce: x.nonce,
                balance: WideBalance::from(x.balance),
                storage_root: B256::ZERO,
                code_hash: x.code_hash,
            }),
        );
        for (k, v) in &x.slots {
            d.storage.insert((*a, B256::from(*k)), *v);
        }
    }
    root_after(&pre.flat, &d)
}

/// One case on `engine`.
pub(super) fn run(
    engine: Engine,
    spec: &ChainSpec,
    alloc: &BTreeMap<Address, PreAccount>,
    env: &StEnv,
    raw: &[u8],
    trace: bool,
) -> Result<Outcome, Fail> {
    let rules = xone_evm::spec::rules_at(spec, env.number, env.timestamp, env.difficulty)
        .map_err(|e| Fail(ERR_CONFIG, e.to_string()))?;
    let block = XdcBlock {
        number: env.number,
        timestamp: env.timestamp,
        beneficiary: env.coinbase,
        gas_limit: env.gas_limit,
        difficulty: env.difficulty,
        base_fee: match env.base_fee.map(u64::try_from).transpose() {
            Ok(f) => f,
            Err(_) => return Ok(Outcome::Skip("api path: base fee above 2^64".into())),
        },
        prevrandao: Some(env.random.unwrap_or_default()),
        excess_blob_gas: env.excess_blob_gas,
        blob_base_fee: None,
        slot_num: env.slot_number.unwrap_or(0),
    };
    let untouched = || Run {
        root: root(alloc, env, &api::StateDiff::new()),
        logs: logs_hash(&ExecResult {
            gas_used: 0,
            execution_gas: 0,
            state_gas: 0,
            success: false,
            created: None,
            logs: vec![],
        }),
        rejected: true,
        result: None,
        wide_fallback: None,
        call_trace: None,
        prestate: None,
        struct_trace: None,
    };
    let tx = match tx_input(raw, spec, env.number) {
        Ok(Ok(t)) => t,
        Ok(Err(skip)) => return Ok(Outcome::Skip(skip)),
        Err(_) => return Ok(Outcome::Ran(untouched())),
    };
    let mut pre = Pre {
        alloc,
        hashes: &env.block_hashes,
        codes: alloc
            .values()
            .map(|x| (keccak256(&x.code), x.code.clone()))
            .collect(),
    };
    let mut tracer = trace.then(|| {
        (
            CallTracer::new(false, true),
            (
                PrestateTracer::new(&tx, env.coinbase, &rules),
                StructLogger::new(StructConfig {
                    enable_memory: true,
                    enable_return_data: true,
                    ..StructConfig::default()
                }),
            ),
        )
    });
    let routed = match tracer.as_mut() {
        None => api::run_tx_routed(engine, &mut pre, spec, rules, &block, None, [], &tx),
        Some(t) => {
            api::run_tx_routed_traced(engine, &mut pre, spec, rules, &block, None, [], &tx, t)
        }
    };
    let wide_fallback = routed.fallback.as_ref().map(|t| t.name());
    match routed.result {
        Ok((r, diff)) => Ok(Outcome::Ran(Run {
            prestate: match tracer.as_mut() {
                None => None,
                Some((_, (p, _))) => {
                    let p = std::mem::take(p);
                    let cfg = PrestateConfig::default();
                    let diff_cfg = PrestateConfig {
                        diff_mode: true,
                        ..cfg
                    };
                    let mut one = |p: PrestateTracer, cfg| match p.finish(&mut &mut pre, &diff, cfg)
                    {
                        Ok(t) => format!("{t:?}"),
                        Err(e) => match e {},
                    };
                    Some([one(p.clone(), cfg), one(p, diff_cfg)])
                }
            },
            root: root(alloc, env, &diff),
            logs: logs_hash(&r),
            rejected: false,
            result: Some((r.gas_used, r.success, r.created)),
            wide_fallback,
            struct_trace: tracer
                .as_mut()
                .map(|(_, (_, l))| keccak256(format!("{:?}", l.finish()))),
            call_trace: tracer
                .as_mut()
                .map(|(t, _)| format!("{:?}", t.finish(tx.gas_limit, r.gas_used))),
        })),
        Err(api::ExecError::Rejected(_)) => Ok(Outcome::Ran(Run {
            wide_fallback,
            ..untouched()
        })),
        Err(api::ExecError::Unsupported(m)) => Ok(Outcome::Skip(format!("{engine}: {m}"))),
        Err(api::ExecError::Database(e)) => match e {},
    }
}
