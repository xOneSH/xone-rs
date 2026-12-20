//! geth `prestateTracer` on the neutral tracer hooks, so it runs the same on revm and evm2.
//!
//! [`PrestateTracer`] records what geth's tracer looks up (`eth/tracers/native/prestate.go`):
//! the sender, recipient (or created address), coinbase, EIP-7702 authorities and the recipient's
//! delegation target at the start; then, per executed opcode, the slot of SLOAD/SSTORE, the
//! account of BALANCE/EXTCODE*/SELFDESTRUCT, the target (and its delegation target) of a call and
//! the address of a create. [`PrestateTracer::finish`] reads the values: the earlier ones from the
//! state before the transaction, the later ones (diff mode) from the transaction's
//! [`StateDiff`].

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, Bytes, B256, U256};
use xone_evm::api::{State, StateDiff, TxInput};
use xone_evm::backend::context_interface::result::HaltReason;
use xone_evm::backend::interpreter::SuccessOrHalt;
use xone_evm::backend::primitives::hardfork::SpecId;
use xone_evm::backend::primitives::KECCAK_EMPTY;
use xone_evm::hooks::{CallKind, Enter, Exit, Step, Tracer};
use xone_evm::spec::XdcRules;

use crate::trace::{PreAccount, PrestateConfig, TxTrace};

/// A lookup an opcode asked for: kept once the opcode runs (geth looks up in `OnOpcode`, which an
/// op that fails its gas or stack check never reaches).
#[derive(Debug, Clone, Copy)]
enum Lookup {
    Slot(Address, B256),
    Account(Address),
    Call(Address),
    Selfdestruct {
        contract: Address,
        beneficiary: Address,
    },
    /// CREATE (`create2: None`) or CREATE2 (salt and init code hash) by `creator`. A create that
    /// starts a frame is recorded at [`Tracer::enter`]; one the opcode refuses without a frame
    /// (EIP-8037 balance, nonce or depth checks) is recorded from this.
    Create {
        creator: Address,
        create2: Option<(B256, B256)>,
        /// The op's regular gas (memory, init code words, create cost) is paid: an out-of-gas
        /// after it came from inside the op (EIP-8037 state gas), past geth's lookup.
        paid: bool,
    },
}

/// What a create's regular gas is made of (revm `GasParams` of the fork).
#[derive(Debug, Default, Clone, Copy)]
struct CreateGas {
    create: u64,
    keccak_word: u64,
    initcode_word: u64,
    memory_word: u64,
    memory_quadratic: u64,
}

impl CreateGas {
    fn of(rules: &XdcRules) -> Self {
        use xone_evm::backend::context_interface::cfg::gas_params::GasId;
        let g = xone_evm::gas::gas_params(rules);
        Self {
            create: g.get(GasId::create()),
            keccak_word: g.get(GasId::keccak256_per_word()),
            initcode_word: g.get(GasId::initcode_per_word()),
            memory_word: g.get(GasId::memory_linear_cost()),
            memory_quadratic: g.get(GasId::memory_quadratic_reduction()).max(1),
        }
    }

    fn memory(&self, words: u64) -> u64 {
        self.memory_word
            .saturating_mul(words)
            .saturating_add(words.saturating_mul(words) / self.memory_quadratic)
    }

    /// The regular gas of a CREATE (or CREATE2) of `size` bytes at `offset` in a memory of
    /// `have` bytes.
    fn need(&self, create2: bool, offset: U256, size: U256, have: usize) -> u64 {
        let words = |n: U256| u64::try_from(n.div_ceil(U256::from(32))).unwrap_or(u64::MAX);
        let len = words(size);
        let mut need = self
            .create
            .saturating_add(self.initcode_word.saturating_mul(len));
        if create2 {
            need = need.saturating_add(self.keccak_word.saturating_mul(len));
        }
        if !size.is_zero() {
            let end = words(offset.saturating_add(size));
            let old = words(U256::from(have));
            if end > old {
                need = need.saturating_add(self.memory(end).saturating_sub(self.memory(old)));
            }
        }
        need
    }
}

/// geth `internal.GetMemoryCopyPadded`'s limit on the zero padding past the end of memory.
const MEMORY_PAD_LIMIT: usize = 1024 * 1024;

/// geth `prestateTracer`'s lookups for one transaction.
#[derive(Debug, Default, Clone)]
pub struct PrestateTracer {
    /// Accounts looked up, each with the slots looked up.
    accounts: BTreeMap<Address, BTreeSet<B256>>,
    /// Call targets, whose EIP-7702 delegation target geth also looks up (Prague).
    call_targets: BTreeSet<Address>,
    created: BTreeSet<Address>,
    deleted: BTreeSet<Address>,
    cancun: bool,
    prague: bool,
    pending: Option<Lookup>,
    /// The recipient at the start, and whether its delegation target is looked up there.
    to: Option<Address>,
    /// The sender and the authorities, whose nonces the transaction bumps before execution.
    tx_bumps: Vec<Address>,
    /// The creators of the creates that bumped a nonce so far and still stand (a frame that
    /// fails takes its creates' bumps back, as the journal does).
    bumps: Vec<Address>,
    /// For each open frame, the length of `bumps` when it started.
    marks: Vec<usize>,
    /// CREATEs refused without a frame: creator and the nonce bumps it had then (the address
    /// needs the creator's nonce, read at [`PrestateTracer::finish`]).
    unframed: Vec<(Address, u64)>,
    gas: CreateGas,
    /// EIP-161: a contract starts at nonce 1.
    eip161: bool,
    /// XDC rules: geth-XDC's `processDiffState` has no code hash, so a diff never reports one.
    xdc: bool,
}

impl PrestateTracer {
    /// The tracer for `tx` (geth `OnTxStart`) under `rules`.
    pub fn new(tx: &TxInput, coinbase: Address, rules: &XdcRules) -> Self {
        let mut t = Self {
            cancun: rules.spec_id.is_enabled_in(SpecId::CANCUN),
            prague: rules.spec_id.is_enabled_in(SpecId::PRAGUE),
            gas: CreateGas::of(rules),
            eip161: rules.spec_id.is_enabled_in(SpecId::SPURIOUS_DRAGON),
            xdc: !rules.ethereum_rules,
            ..Self::default()
        };
        let to = tx.to.unwrap_or_else(|| tx.caller.create(tx.nonce));
        if tx.to.is_none() {
            t.created.insert(to);
        } else {
            t.to = Some(to);
        }
        for a in [tx.caller, to, coinbase] {
            t.account(a);
        }
        t.tx_bumps.push(tx.caller);
        // an authorization whose signer does not recover touches no account
        for a in tx.authorizations.iter().filter_map(|a| a.authority) {
            t.account(a);
            t.tx_bumps.push(a);
        }
        t
    }

    fn account(&mut self, a: Address) {
        self.accounts.entry(a).or_default();
    }

    fn commit(&mut self) {
        match self.pending.take() {
            Some(Lookup::Slot(a, k)) => {
                self.accounts.entry(a).or_default().insert(k);
            }
            Some(Lookup::Account(a)) => self.account(a),
            Some(Lookup::Call(a)) => {
                self.account(a);
                self.call_targets.insert(a);
            }
            Some(Lookup::Create {
                creator,
                create2: Some((salt, hash)),
                ..
            }) => {
                let a = creator.create2(salt, hash);
                self.account(a);
                self.created.insert(a);
            }
            Some(Lookup::Create {
                creator,
                create2: None,
                ..
            }) => {
                let n = self.bumps.iter().filter(|b| **b == creator).count();
                self.unframed
                    .push((creator, u64::try_from(n).unwrap_or(u64::MAX)));
            }
            Some(Lookup::Selfdestruct {
                contract,
                beneficiary,
            }) => {
                self.account(beneficiary);
                // EIP-6780: only a contract created in this transaction is deleted
                if !self.cancun || self.created.contains(&contract) {
                    self.deleted.insert(contract);
                }
            }
            None => {}
        }
    }

    /// The trace: earlier values from `state` (before the transaction), later ones from `diff`.
    pub fn finish<S: State>(
        mut self,
        state: &mut S,
        diff: &StateDiff,
        cfg: PrestateConfig,
    ) -> Result<TxTrace, S::Error> {
        self.commit();
        // geth reads the delegation of the recipient before the authorizations apply, and of a
        // call target when the call runs: after them (only an authorization changes an account's
        // code to a delegation, so the code after the transaction is the code at the call)
        let mut targets = vec![];
        if self.prague {
            if let Some(to) = self.to {
                targets.extend(delegation(&code_before(state, to)?));
            }
            for a in &self.call_targets {
                let before = before(state, *a)?;
                let code = match diff.get(a) {
                    Some(d) if d.code_hash != before.code_hash.unwrap_or(KECCAK_EMPTY) => {
                        match &d.code {
                            Some(c) => c.clone(),
                            None if d.code_hash == KECCAK_EMPTY || d.code_hash.is_zero() => {
                                Bytes::new()
                            }
                            None => state.code(d.code_hash)?,
                        }
                    }
                    _ => before.code.unwrap_or_else(Bytes::new),
                };
                targets.extend(delegation(&code));
            }
        }
        for a in targets {
            self.account(a);
        }
        for (creator, n) in std::mem::take(&mut self.unframed) {
            // a creator this transaction created started at its creation nonce
            let at_start = if self.created.contains(&creator) {
                u64::from(self.eip161)
            } else {
                state.account(creator)?.map_or(0, |v| v.nonce)
            };
            let by_tx = self.tx_bumps.iter().filter(|b| **b == creator).count();
            let nonce = at_start
                .saturating_add(u64::try_from(by_tx).unwrap_or(u64::MAX))
                .saturating_add(n);
            let a = creator.create(nonce);
            self.account(a);
            self.created.insert(a);
        }
        let mut pre = BTreeMap::new();
        let mut empty = BTreeSet::new();
        let mut absent = BTreeSet::new();
        for (a, keys) in &self.accounts {
            if state.account(*a)?.is_none() {
                absent.insert(*a);
            }
            let mut p = before(state, *a)?;
            if !(p.nonce.is_some_and(|n| n > 0)
                || p.code.is_some()
                || p.balance.is_some_and(|b| !b.is_zero()))
            {
                empty.insert(*a);
            }
            if !cfg.disable_storage {
                for k in keys {
                    let v = state.storage(*a, U256::from_be_bytes(k.0))?;
                    p.storage.insert(*k, B256::from(v));
                }
            }
            pre.insert(*a, p);
        }
        let post = if cfg.diff_mode {
            let mut post = BTreeMap::new();
            let mut unchanged = vec![];
            for (a, p) in pre.iter_mut() {
                if self.deleted.contains(a) {
                    continue;
                }
                let mut q = PreAccount::default();
                let d = diff.get(a);
                let (balance, nonce, code_hash) = match d {
                    Some(d) if d.deleted => (U256::ZERO, 0, B256::ZERO),
                    Some(d) => (d.balance, d.nonce, d.code_hash),
                    // geth `GetCodeHash`: zero for an account that does not exist
                    None if absent.contains(a) => (U256::ZERO, 0, B256::ZERO),
                    None => (
                        p.balance.unwrap_or(U256::ZERO),
                        p.nonce.unwrap_or(0),
                        p.code_hash.unwrap_or(KECCAK_EMPTY),
                    ),
                };
                let mut modified = false;
                if Some(balance) != p.balance {
                    modified = true;
                    q.balance = Some(balance);
                }
                if nonce != p.nonce.unwrap_or(0) {
                    modified = true;
                    q.nonce = Some(nonce);
                }
                if !self.xdc && code_hash != p.code_hash.unwrap_or(KECCAK_EMPTY) {
                    modified = true;
                    q.code_hash = Some(code_hash);
                }
                if !cfg.disable_code {
                    let code = match d {
                        Some(d) if d.deleted => Bytes::new(),
                        Some(d) if Some(d.code_hash) != p.code_hash => match &d.code {
                            Some(c) => c.clone(),
                            None if d.code_hash == KECCAK_EMPTY || d.code_hash.is_zero() => {
                                Bytes::new()
                            }
                            None => state.code(d.code_hash)?,
                        },
                        _ => p.code.clone().unwrap_or_else(Bytes::new),
                    };
                    if code != p.code.clone().unwrap_or_else(Bytes::new) {
                        modified = true;
                        q.code = Some(code);
                    }
                }
                if !cfg.disable_storage {
                    let keys: Vec<B256> = p.storage.keys().copied().collect();
                    for k in keys {
                        let old = p.storage[&k];
                        // "don't include the empty slot"
                        if old.is_zero() {
                            p.storage.remove(&k);
                        }
                        let new = match d {
                            Some(d) if d.deleted => B256::ZERO,
                            Some(d) => d
                                .slots
                                .get(&U256::from_be_bytes(k.0))
                                .map_or(old, |v| B256::from(*v)),
                            None => old,
                        };
                        if new == old {
                            p.storage.remove(&k);
                        } else {
                            modified = true;
                            if !new.is_zero() {
                                q.storage.insert(k, new);
                            }
                        }
                    }
                }
                if modified {
                    post.insert(*a, q);
                } else {
                    unchanged.push(*a);
                }
            }
            for a in unchanged {
                pre.remove(&a);
            }
            Some(post)
        } else {
            None
        };
        if !cfg.include_empty {
            pre.retain(|a, _| !empty.contains(a));
        }
        if cfg.disable_code {
            for p in pre.values_mut() {
                p.code = None;
            }
        }
        Ok(TxTrace::Prestate { pre, post })
    }
}

/// CREATE2's salt and init code hash at its step, as geth reads them (the init code padded with
/// zeros past the end of memory, up to [`MEMORY_PAD_LIMIT`]); `None` when geth gives up.
fn create2_key(s: &Step<'_>) -> Option<(B256, B256)> {
    let offset = usize::try_from(s.peek(1)?).ok()?;
    let size = usize::try_from(s.peek(2)?).ok()?;
    let salt = B256::from(s.peek(3)?);
    let end = offset.checked_add(size)?;
    let hash = s.with_memory(|m| {
        if end.saturating_sub(m.len()) > MEMORY_PAD_LIMIT {
            return None;
        }
        let mut code = vec![0u8; size];
        if let Some(have) = m.get(offset..end.min(m.len())) {
            code[..have.len()].copy_from_slice(have);
        }
        Some(alloy_primitives::keccak256(&code))
    })?;
    Some((salt, hash))
}

/// The delegation target `code` names: an EIP-7702 `0xef0100` or an EIP-7851 `0xef0101`
/// indicator.
fn delegation(code: &[u8]) -> Option<Address> {
    xone_evm::self_delegate::delegate_of(code)
}

fn code_before<S: State>(state: &mut S, a: Address) -> Result<Bytes, S::Error> {
    Ok(before(state, a)?.code.unwrap_or_else(Bytes::new))
}

/// geth `lookupAccount` on the state before the transaction.
fn before<S: State>(state: &mut S, a: Address) -> Result<PreAccount, S::Error> {
    let Some(v) = state.account(a)? else {
        return Ok(PreAccount {
            balance: Some(U256::ZERO),
            ..PreAccount::default()
        });
    };
    let code = match v.code {
        Some(c) if !c.is_empty() => Some(c),
        _ if v.code_hash != KECCAK_EMPTY && !v.code_hash.is_zero() => {
            Some(state.code(v.code_hash)?).filter(|c| !c.is_empty())
        }
        _ => None,
    };
    let code_hash = code.is_some().then_some(v.code_hash);
    Ok(PreAccount {
        balance: Some(v.balance),
        nonce: Some(v.nonce),
        code,
        code_hash,
        storage: BTreeMap::new(),
    })
}

impl PrestateTracer {
    /// Whether the regular gas of the create at `s` is covered.
    fn paid(&self, s: &Step<'_>, create2: bool) -> bool {
        let (Some(offset), Some(size)) = (s.peek(1), s.peek(2)) else {
            return false;
        };
        let have = s.with_memory(<[u8]>::len);
        s.regular_gas_left() >= self.gas.need(create2, offset, size, have)
    }
}

impl Tracer for PrestateTracer {
    /// evm2 runs a prestate-traced transaction once and puts this copy back if its result is
    /// dropped.
    fn checkpoint(&self) -> Option<Self> {
        Some(self.clone())
    }

    fn step(&mut self, s: &Step<'_>) {
        self.commit();
        let op = s.op();
        let addr = |n| s.peek(n).map(|w| Address::from_word(B256::from(w)));
        self.pending = match op {
            // SLOAD, SSTORE
            0x54 | 0x55 => s.peek(0).map(|k| Lookup::Slot(s.target(), B256::from(k))),
            // BALANCE, EXTCODESIZE, EXTCODECOPY, EXTCODEHASH
            0x31 | 0x3b | 0x3c | 0x3f => addr(0).map(Lookup::Account),
            0xff => addr(0).map(|beneficiary| Lookup::Selfdestruct {
                contract: s.target(),
                beneficiary,
            }),
            // CALL, CALLCODE, DELEGATECALL, STATICCALL
            0xf1 | 0xf2 | 0xf4 | 0xfa if s.stack_len() >= 5 => addr(1).map(Lookup::Call),
            0xf0 if s.stack_len() >= 3 => Some(Lookup::Create {
                creator: s.target(),
                create2: None,
                paid: self.paid(s, false),
            }),
            0xf5 if s.stack_len() >= 4 => create2_key(s).map(|k| Lookup::Create {
                creator: s.target(),
                create2: Some(k),
                paid: self.paid(s, true),
            }),
            _ => None,
        };
    }

    fn enter(&mut self, e: &Enter<'_>) {
        // the create starts a frame: its address comes with it
        if let Some(Lookup::Create { .. }) = self.pending {
            self.pending = None;
        }
        self.commit();
        if e.kind.is_create() && !self.marks.is_empty() {
            self.bumps.push(e.from);
        }
        self.marks.push(self.bumps.len());
        // geth looks the address of an inner create up at the opcode; the hooks name it here
        if e.kind.is_create() && e.to != Address::ZERO {
            self.account(e.to);
            self.created.insert(e.to);
        }
    }

    fn exit(&mut self, x: &Exit<'_>) {
        // a create that paid its gas and then ran out (EIP-8037 state gas) was looked up
        let paid_create = matches!(self.pending, Some(Lookup::Create { paid: true, .. }));
        // the frame's last step failed its stack or gas check (geth checks write protection and
        // the init code size in the gas function): geth never ran, or looked anything up for, it
        if let SuccessOrHalt::Halt(
            HaltReason::OutOfGas(_)
            | HaltReason::StackUnderflow
            | HaltReason::StackOverflow
            | HaltReason::StateChangeDuringStaticCall
            | HaltReason::CallNotAllowedInsideStatic
            | HaltReason::CreateInitCodeSizeLimit,
        ) = SuccessOrHalt::<HaltReason>::from(x.result)
        {
            let oog = matches!(
                SuccessOrHalt::<HaltReason>::from(x.result),
                SuccessOrHalt::Halt(HaltReason::OutOfGas(_))
            );
            if !(oog && paid_create) {
                self.pending = None;
            }
        }
        self.commit();
        if let Some(mark) = self.marks.pop() {
            match SuccessOrHalt::<HaltReason>::from(x.result) {
                SuccessOrHalt::Success(_) => {}
                // the checks before the nonce bump refused the create: take back its own bump
                SuccessOrHalt::Halt(
                    HaltReason::OutOfFunds | HaltReason::CallTooDeep | HaltReason::NonceOverflow,
                ) if x.kind.is_create() && !self.marks.is_empty() => {
                    self.bumps.truncate(mark.saturating_sub(1));
                }
                _ => self.bumps.truncate(mark),
            }
        }
        if let (CallKind::Create | CallKind::Create2, Some(a)) = (x.kind, x.created) {
            self.account(a);
            self.created.insert(a);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{collections::HashMap, convert::Infallible};
    use xone_chainspec::Network;
    use xone_evm::api::{self, AccountView, Engine};
    use xone_evm::spec::XdcBlock;

    struct Mem(HashMap<Address, AccountView>);

    impl State for &Mem {
        type Error = Infallible;
        fn account(&mut self, a: Address) -> Result<Option<AccountView>, Infallible> {
            Ok(self.0.get(&a).cloned())
        }
        fn code(&mut self, _: B256) -> Result<Bytes, Infallible> {
            Ok(Bytes::new())
        }
        fn storage(&mut self, _: Address, _: U256) -> Result<U256, Infallible> {
            Ok(U256::ZERO)
        }
        fn block_hash(&mut self, _: u64) -> Result<B256, Infallible> {
            Ok(B256::ZERO)
        }
    }

    fn word(n: u8) -> B256 {
        B256::with_last_byte(n)
    }

    /// The contract reads slot 2, writes 7 to slot 1, then asks the balance of an account that
    /// does not exist; run on `engine`, both prestate forms.
    fn trace(engine: Engine) -> [TxTrace; 2] {
        let (from, to, nobody) = (
            Address::repeat_byte(1),
            Address::repeat_byte(2),
            Address::repeat_byte(0xbb),
        );
        // PUSH1 2 SLOAD POP  PUSH1 7 PUSH1 1 SSTORE  PUSH20 nobody BALANCE POP  STOP
        let mut code = vec![0x60, 2, 0x54, 0x50, 0x60, 7, 0x60, 1, 0x55, 0x73];
        code.extend_from_slice(nobody.as_slice());
        code.extend_from_slice(&[0x31, 0x50, 0x00]);
        let code = Bytes::from(code);
        let mem = Mem(HashMap::from([
            (
                from,
                AccountView {
                    balance: U256::from(1_000_000u64),
                    ..Default::default()
                },
            ),
            (
                to,
                AccountView {
                    nonce: 1,
                    code_hash: alloy_primitives::keccak256(&code),
                    code: Some(code),
                    ..Default::default()
                },
            ),
        ]));
        let spec = Network::Apothem.spec();
        let n = 90_000_000;
        let block = XdcBlock {
            number: n,
            gas_limit: 30_000_000,
            ..Default::default()
        };
        let tx = TxInput {
            caller: from,
            to: Some(to),
            gas_limit: 100_000,
            ..Default::default()
        };
        let rules = xone_evm::spec::rules(&spec, n).unwrap();
        let mut t = PrestateTracer::new(&tx, block.beneficiary, &rules);
        let (r, diff) =
            api::run_tx_traced_on(engine, &mem, &spec, rules, &block, None, [], &tx, &mut t)
                .unwrap();
        assert!(r.success);
        let cfg = PrestateConfig::default();
        let diff_cfg = PrestateConfig {
            diff_mode: true,
            ..cfg
        };
        [
            t.clone().finish(&mut &mem, &diff, cfg).unwrap(),
            t.finish(&mut &mem, &diff, diff_cfg).unwrap(),
        ]
    }

    fn check(engine: Engine) {
        let [plain, diff] = trace(engine);
        let (from, to, nobody) = (
            Address::repeat_byte(1),
            Address::repeat_byte(2),
            Address::repeat_byte(0xbb),
        );
        let TxTrace::Prestate { pre, post: None } = plain else {
            panic!("{plain:?}")
        };
        // the slots it looked up, at their value before; no empty account
        assert_eq!(pre.keys().copied().collect::<Vec<_>>(), [from, to]);
        assert_eq!(
            pre[&to].storage,
            BTreeMap::from([(word(1), B256::ZERO), (word(2), B256::ZERO)])
        );
        let TxTrace::Prestate {
            pre,
            post: Some(post),
        } = diff
        else {
            panic!("{diff:?}")
        };
        // the sender's nonce and the written slot changed; zero slots leave the prestate; on XDC
        // rules geth-XDC's `processDiffState` has no code hash, so the absent account is unchanged
        assert_eq!(pre.keys().copied().collect::<Vec<_>>(), [from, to]);
        assert!(pre[&to].storage.is_empty());
        assert_eq!(post[&from].nonce, Some(1));
        assert_eq!(post[&to].storage, BTreeMap::from([(word(1), word(7))]));
        assert!(!post.contains_key(&nobody));
    }

    #[test]
    fn a_prestate_holds_what_the_transaction_looked_up_and_its_diff_what_changed() {
        check(Engine::Revm);
        #[cfg(feature = "evm2-backend")]
        check(Engine::Evm2);
    }
}
