//! EIP-8141 public mempool rules for frame transactions (type 6).
//!
//! The pool recognizes the validation prefixes of the EIP: `[self_verify]`,
//! `[deploy, self_verify]`, `[only_verify, pay]` and `[deploy, only_verify, pay]`, each with an
//! optional leading `expiry_verify`. A prefix whose frames all have protocol-defined semantics
//! (code-less sender and sponsor, the canonical expiry verifier) is evaluated directly, which the
//! EIP allows in place of simulation.

use super::{Error, Pool, PoolTx};
use alloy_primitives::{keccak256, Address, B256, KECCAK256_EMPTY, U256};
use xone_evm::frame::{
    Checked, FrameTx, Mode, Scheme, APPROVE_EXECUTION, APPROVE_PAYMENT, APPROVE_SCOPE,
    ATOMIC_BATCH, EXPIRY_VERIFIER,
};
use xone_executor::frame_sim::SimHead;
use xone_state::StateRead;

/// `MAX_PENDING_TXS_USING_NON_CANONICAL_PAYMASTER`.
pub const MAX_PENDING_TXS_USING_NON_CANONICAL_PAYMASTER: usize = 1;

/// Runs a validation prefix under the public mempool trace rules (EIP-8141 `Validation Trace
/// Rules`): the first `len` frames of `f` against `state` at the head, the `deploy` frame at its
/// index when there is one. The node supplies it ([`Pool::set_prefix_simulator`]); without one the
/// pool admits only prefixes it can evaluate directly.
pub trait PrefixSimulator: Send + Sync {
    fn simulate(
        &self,
        state: &dyn StateRead,
        head: &SimHead,
        f: &FrameTx,
        len: usize,
        deploy: Option<usize>,
    ) -> Result<(), String>;
}

/// A simulator and the head it runs on.
#[derive(Clone, Copy)]
pub struct Sim<'a> {
    pub run: &'a dyn PrefixSimulator,
    pub head: SimHead,
}

/// `MAX_VERIFY_GAS`: validation work, signature checks included.
pub const MAX_VERIFY_GAS: u64 = 100_000;
/// `MAX_VERIFY_STATE_GAS`: state gas budgeted across the validation prefix.
pub const MAX_VERIFY_STATE_GAS: u64 = 500_000;
/// Runtime code of the canonical expiry verifier at `EXPIRY_VERIFIER`.
pub const EXPIRY_VERIFIER_CODE: &[u8] = &[
    0x60, 0x08, 0x36, 0x14, 0x60, 0x0a, 0x57, 0x5f, 0x5f, 0xfd, 0x5b, 0x5f, 0x35, 0x60, 0xc0, 0x1c,
    0x42, 0x11, 0x60, 0x16, 0x57, 0x00, 0x5b, 0x5f, 0x5f, 0xfd,
];

/// The recognized validation prefix of a frame transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prefix {
    /// Deadline of a leading `expiry_verify` frame.
    pub expiry: Option<u64>,
    /// Whether a `deploy` frame opens the prefix.
    pub deploy: bool,
    /// The target of the `pay` frame; `None` for `self_verify`, where the sender pays.
    pub sponsor: Option<Address>,
    /// Frames in the prefix, the expiry frame included.
    pub len: usize,
}

impl Prefix {
    /// Who pays: the sponsor, else the sender.
    pub fn payer(&self, f: &FrameTx) -> Address {
        self.sponsor.unwrap_or(f.sender)
    }
}

fn refuse<T>(why: &str) -> Result<T, Error> {
    Err(Error::FrameTx(why.into()))
}

/// Structural rules 1-8 of the EIP (`Structural Rules`), plus the expiry frame placement.
pub fn prefix(f: &FrameTx) -> Result<Prefix, Error> {
    let frames = &f.frames;
    let mut i = 0;
    let mut expiry = None;
    if let Some(e) = frames.first() {
        if e.mode == Mode::Verify && e.to == Some(EXPIRY_VERIFIER) {
            let mut b = [0u8; 8];
            b.copy_from_slice(e.data.get(..8).unwrap_or(&[0; 8]));
            expiry = Some(u64::from_be_bytes(b));
            i = 1;
        }
    }
    let is_verify_on_sender = |k: usize, flags: u8| {
        frames
            .get(k)
            .is_some_and(|x| x.mode == Mode::Verify && x.flags == flags && f.target(x) == f.sender)
    };
    let deploy = frames
        .get(i)
        .is_some_and(|x| x.mode == Mode::Default && x.flags == 0);
    if deploy {
        i += 1;
    }
    let sponsor = if is_verify_on_sender(i, APPROVE_SCOPE) {
        i += 1;
        None
    } else if is_verify_on_sender(i, APPROVE_EXECUTION)
        && frames
            .get(i + 1)
            .is_some_and(|x| x.mode == Mode::Verify && x.flags == APPROVE_PAYMENT)
    {
        let pay = &frames[i + 1];
        i += 2;
        Some(f.target(pay))
    } else {
        return refuse("validation prefix not recognized");
    };
    let len = i;
    if frames[..len].iter().any(|x| x.flags & ATOMIC_BATCH != 0) {
        return refuse("atomic batch in the validation prefix");
    }
    if frames[len..].iter().any(|x| x.mode == Mode::Verify) {
        return refuse("VERIFY frame after the validation prefix");
    }
    let sig_gas: u64 = f
        .signatures
        .iter()
        .map(|s| match s.scheme {
            Scheme::Secp256k1 => xone_evm::frame::gas::SIG_SECP256K1,
            Scheme::P256 => xone_evm::frame::gas::SIG_P256,
            Scheme::Arbitrary => xone_evm::frame::gas::SIG_ARBITRARY,
        })
        .fold(0, u64::saturating_add);
    let exec = frames[..len]
        .iter()
        .map(|x| x.execution_gas)
        .fold(sig_gas, u64::saturating_add);
    let state = frames[..len]
        .iter()
        .map(|x| x.state_gas)
        .fold(0, u64::saturating_add);
    if exec > MAX_VERIFY_GAS || state > MAX_VERIFY_STATE_GAS {
        return refuse("validation gas above the mempool limit");
    }
    Ok(Prefix {
        expiry,
        deploy,
        sponsor,
        len,
    })
}

/// Whether signature `i` makes default VERIFY approve for `target`: an empty-message secp256k1
/// signature whose signer is `target` (`frame_exec::default_verify`).
fn default_signed(f: &FrameTx, c: &Checked, i: usize, target: Address) -> bool {
    f.signatures
        .get(i)
        .is_some_and(|s| s.scheme == Scheme::Secp256k1 && s.message.is_empty())
        && c.signers.get(i).copied().flatten() == Some(target)
}

fn code_hash<S: StateRead>(state: &S, a: Address) -> B256 {
    state.account(a).map_or(KECCAK256_EMPTY, |x| x.code_hash)
}

/// State part of the admission. A prefix of protocol-defined frames is evaluated directly against
/// the head. One that would run deployed code (a deploy frame, a sender or sponsor with code) is
/// simulated under the trace rules, and refused when the pool has no simulator. Returns the payer.
pub fn check_state<S: StateRead>(
    state: &S,
    head_time: u64,
    f: &FrameTx,
    sim: Option<Sim<'_>>,
) -> Result<Address, Error> {
    let p = prefix(f)?;
    if let Some(deadline) = p.expiry {
        if code_hash(state, EXPIRY_VERIFIER) != keccak256(EXPIRY_VERIFIER_CODE) {
            return refuse("expiry verifier code is not canonical");
        }
        if deadline < head_time {
            return refuse("expired");
        }
    }
    check_keyed_nonce(state, f)?;
    let sender_code = code_hash(state, f.sender) != KECCAK256_EMPTY;
    let sponsor_code = p
        .sponsor
        .is_some_and(|s| code_hash(state, s) != KECCAK256_EMPTY);
    if p.deploy || sender_code || sponsor_code {
        let Some(sim) = sim else {
            return refuse(if p.deploy {
                "deploy prefix needs simulation"
            } else if sender_code {
                "sender has code; validation needs simulation"
            } else {
                "paymaster with code; validation needs simulation"
            });
        };
        let deploy = p.deploy.then_some(usize::from(p.expiry.is_some()));
        sim.run
            .simulate(state, &sim.head, f, p.len, deploy)
            .map_err(|e| Error::FrameTx(format!("validation prefix: {e}")))?;
        return Ok(p.payer(f));
    }
    let c = xone_evm::frame::validate(f).map_err(|e| Error::FrameTx(e.to_string()))?;
    if !default_signed(f, &c, 0, f.sender) {
        return refuse("no sender signature for default VERIFY");
    }
    if let Some(s) = p.sponsor {
        if !default_signed(f, &c, 1, s) {
            return refuse("no sponsor signature for default VERIFY");
        }
    }
    Ok(p.payer(f))
}

/// The payer of a frame transaction in the pool: the sponsor of a recognized prefix, else the
/// sender. Static: the prefix shape alone decides it.
pub fn payer_of(tx: &PoolTx) -> Option<Address> {
    let f = tx.tx.frame.as_deref()?;
    prefix(f).ok().map(|p| p.payer(f))
}

/// The EIP's per-sender and per-payer limits at admission: one pending frame transaction per
/// sender (a same-nonce replacement aside), and the max costs of the frame transactions a payer
/// funds, this one included, within its balance.
pub fn check_limits<S: StateRead>(
    pool: &Pool,
    state: &S,
    tx: &PoolTx,
    payer: Address,
) -> Result<(), Error> {
    let from = tx.from();
    let keys = |t: &PoolTx| t.tx.frame.as_deref().map(|f| f.nonce_keys.clone());
    let replaced =
        |t: &PoolTx| t.from() == from && t.tx.nonce == tx.tx.nonce && keys(t) == keys(tx);
    let mut reserved = tx.cost().ok_or(Error::InsufficientFunds)?;
    // the canonical paymaster code is not published, so a sponsor with code is a non-canonical
    // paymaster, and only so many pending transactions may use it
    let paymaster = tx
        .tx
        .frame
        .as_deref()
        .and_then(|f| prefix(f).ok())
        .and_then(|p| p.sponsor)
        .filter(|s| code_hash(state, *s) != KECCAK256_EMPTY);
    let mut users = 0usize;
    for t in pool
        .all
        .values()
        .filter(|t| t.tx.frame.is_some() && !replaced(t))
    {
        if t.from() == from {
            return refuse("one pending frame transaction per sender");
        }
        if payer_of(t) == Some(payer) {
            reserved = reserved.saturating_add(t.cost().unwrap_or(U256::MAX));
            users += 1;
        }
    }
    if paymaster.is_some() && users >= MAX_PENDING_TXS_USING_NON_CANONICAL_PAYMASTER {
        return refuse("paymaster already sponsors a pending transaction");
    }
    if balance(state, payer) < reserved {
        return Err(Error::InsufficientFunds);
    }
    Ok(())
}

impl Pool {
    /// The head a prefix is simulated on: the block after the pool's head.
    pub(crate) fn sim_head(&self) -> SimHead {
        SimHead {
            number: self.head.number.saturating_add(1),
            timestamp: self.head.time,
            gas_limit: self.head.gas_limit,
            base_fee: self.pending_base_fee(self.head.number).unwrap_or(0),
        }
    }

    /// Lets the pool admit frame transactions whose validation prefix runs deployed code, by
    /// simulating it (EIP-8141 `Validation Trace Rules`).
    pub fn set_prefix_simulator(&mut self, sim: std::sync::Arc<dyn PrefixSimulator>) {
        self.sim = Some(sim);
    }

    /// EIP-8141 revalidation on a new head: every frame transaction's prefix is evaluated again
    /// (sender, sponsor, expiry deadline), and each payer's reservations are refilled against its
    /// new balance, best tip first. What fails is dropped as invalid. Frame transactions are few,
    /// so all of them are rechecked rather than only those whose dependencies the block touched.
    pub(crate) fn revalidate_frames<S: StateRead>(&mut self, state: &S) {
        let mut frames: Vec<_> = self
            .all
            .values()
            .filter(|t| t.tx.frame.is_some())
            .cloned()
            .collect();
        if frames.is_empty() {
            return;
        }
        frames.sort_by_key(|t| (std::cmp::Reverse(t.tip_cap()), t.hash));
        let head = self.sim_head();
        let runner = self.sim.clone();
        let mut left: std::collections::HashMap<Address, U256> = Default::default();
        let mut drop = Vec::new();
        for t in &frames {
            let Some(f) = t.tx.frame.as_deref() else {
                continue;
            };
            let sim = runner.as_deref().map(|run| Sim { run, head });
            let payer = match check_state(state, self.head_time, f, sim) {
                Ok(p) => p,
                Err(_) => {
                    drop.push(t.hash);
                    continue;
                }
            };
            let have = left.entry(payer).or_insert_with(|| balance(state, payer));
            match t.cost() {
                Some(c) if c <= *have => *have -= c,
                _ => drop.push(t.hash),
            }
        }
        for h in drop {
            self.remove_tx(state, h, true);
            self.emit_invalid(h);
        }
    }
}

/// EIP-8250 keyed nonces: every key's sequence in the nonce manager must be the transaction's
/// (a `MAX_NONCE_SEQ` transaction needs unused keys), as `check_nonce_set` asks at execution.
/// A keyed transaction is never queued for a later sequence.
pub fn check_keyed_nonce<S: StateRead>(state: &S, f: &FrameTx) -> Result<(), Error> {
    use xone_evm::frame::{MAX_NONCE_SEQ, NONCE_MANAGER};
    for k in &f.nonce_keys {
        let slot = B256::from(xone_evm::frame_exec::nonce_slot(f.sender, *k));
        let cur = state.storage(NONCE_MANAGER, slot);
        let want = if f.nonce_seq == MAX_NONCE_SEQ {
            U256::ZERO
        } else {
            U256::from(f.nonce_seq)
        };
        if cur != want {
            return refuse(if cur > want {
                "keyed nonce too low"
            } else {
                "keyed nonce too high"
            });
        }
    }
    Ok(())
}

/// Balance of `a` at the head, capped at `U256::MAX` for a wide account; zero when absent.
pub fn balance<S: StateRead>(state: &S, a: Address) -> U256 {
    state
        .account(a)
        .map_or(U256::ZERO, |x| x.balance.to_u256().unwrap_or(U256::MAX))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use alloy_primitives::Bytes;
    use k256::ecdsa::SigningKey;
    use std::collections::HashMap;
    use xone_evm::frame::{Frame, Signature};
    use xone_state::Account;

    fn frame(mode: Mode, flags: u8, to: Option<Address>, data: &[u8]) -> Frame {
        Frame {
            mode,
            flags,
            to,
            execution_gas: 20_000,
            state_gas: 0,
            value: U256::ZERO,
            data: Bytes::copy_from_slice(data),
        }
    }

    fn key(b: u8) -> (SigningKey, Address) {
        let k = SigningKey::from_slice(&[b; 32]).unwrap();
        let pk = k.verifying_key().to_encoded_point(false);
        let a = Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..]);
        (k, a)
    }

    /// A frame transaction from key 7 with `frames`, signed by key 7 and then each of `more`.
    fn tx(frames: Vec<Frame>, more: &[u8]) -> FrameTx {
        tx_from(7, 0, 1, frames, more)
    }

    fn tx_from(who: u8, nonce: u64, chain_id: u64, frames: Vec<Frame>, more: &[u8]) -> FrameTx {
        tx_full(who, vec![], nonce, chain_id, frames, more)
    }

    fn tx_full(
        who: u8,
        nonce_keys: Vec<U256>,
        nonce: u64,
        chain_id: u64,
        frames: Vec<Frame>,
        more: &[u8],
    ) -> FrameTx {
        let (_, sender) = key(who);
        let mut keys = vec![who];
        keys.extend_from_slice(more);
        let mut f = FrameTx {
            chain_id,
            nonce_keys,
            nonce_seq: nonce,
            sender,
            frames,
            signatures: keys
                .iter()
                .map(|b| Signature {
                    scheme: Scheme::Secp256k1,
                    signer: Bytes::copy_from_slice(key(*b).1.as_slice()),
                    message: Bytes::new(),
                    signature: Bytes::from(vec![0u8; 65]),
                })
                .collect(),
            // 100 and 2 gwei
            max_fee: Bytes::from_static(&[0x17, 0x48, 0x76, 0xe8, 0x00]),
            max_priority_fee: Bytes::from_static(&[0x77, 0x35, 0x94, 0x00]),
            blob_hashes: vec![],
        };
        let h = f.signature_hash();
        for (s, b) in f.signatures.iter_mut().zip(&keys) {
            let (sig, rec) = key(*b).0.sign_prehash_recoverable(h.as_slice()).unwrap();
            let mut v = vec![rec.to_byte()];
            v.extend_from_slice(&sig.to_bytes());
            s.signature = Bytes::from(v);
        }
        f
    }

    #[derive(Default)]
    struct St(HashMap<Address, Account>, HashMap<(Address, B256), U256>);
    impl StateRead for St {
        fn account(&self, a: Address) -> Option<Account> {
            self.0.get(&a).cloned()
        }
        fn storage(&self, a: Address, k: B256) -> U256 {
            self.1.get(&(a, k)).copied().unwrap_or(U256::ZERO)
        }
    }

    fn with_code(a: Address, code: &[u8]) -> (Address, Account) {
        (
            a,
            Account {
                code_hash: keccak256(code),
                ..Account::default()
            },
        )
    }

    #[test]
    fn recognized_prefixes() {
        let v = |flags| frame(Mode::Verify, flags, None, &[]);
        let sponsor = key(8).1;
        let pay = frame(Mode::Verify, APPROVE_PAYMENT, Some(sponsor), &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let deploy = frame(Mode::Default, 0, Some(Address::repeat_byte(6)), &[]);
        let exp = frame(Mode::Verify, 0, Some(EXPIRY_VERIFIER), &99u64.to_be_bytes());

        let p = prefix(&tx(vec![v(3), call.clone()], &[])).unwrap();
        assert_eq!(
            (p.len, p.sponsor, p.deploy, p.expiry),
            (1, None, false, None)
        );
        let p = prefix(&tx(vec![v(2), pay.clone(), call.clone()], &[8])).unwrap();
        assert_eq!((p.len, p.sponsor), (2, Some(sponsor)));
        let p = prefix(&tx(vec![exp.clone(), deploy.clone(), v(3)], &[])).unwrap();
        assert_eq!((p.len, p.deploy, p.expiry), (3, true, Some(99)));
        let p = prefix(&tx(vec![deploy, v(2), pay.clone()], &[8])).unwrap();
        assert_eq!((p.len, p.sponsor), (3, Some(sponsor)));

        // not a recognized shape, VERIFY after the prefix, an atomic batch, too much gas
        assert!(prefix(&tx(vec![call.clone(), v(3)], &[])).is_err());
        assert!(prefix(&tx(vec![v(2), call.clone()], &[])).is_err());
        assert!(prefix(&tx(vec![v(3), call.clone(), v(3)], &[])).is_err());
        assert!(prefix(&tx(vec![v(3), pay], &[8])).is_err());
        let mut b = v(3);
        b.flags |= ATOMIC_BATCH;
        assert!(prefix(&tx(vec![b, call.clone()], &[])).is_err());
        let mut big = v(3);
        big.execution_gas = MAX_VERIFY_GAS;
        assert!(prefix(&tx(vec![big, call], &[])).is_err());
    }

    #[test]
    fn direct_evaluation() {
        let v = |flags| frame(Mode::Verify, flags, None, &[]);
        let (_, sender) = key(7);
        let sponsor = key(8).1;
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let st = St::default();
        assert_eq!(
            check_state(&st, 0, &tx(vec![v(3), call.clone()], &[]), None).unwrap(),
            sender
        );
        let pay = frame(Mode::Verify, APPROVE_PAYMENT, Some(sponsor), &[]);
        let sponsored = tx(vec![v(2), pay, call.clone()], &[8]);
        assert_eq!(check_state(&st, 0, &sponsored, None).unwrap(), sponsor);
        // the sponsor signed with the wrong key
        let other = key(9).1;
        let pay = frame(Mode::Verify, APPROVE_PAYMENT, Some(other), &[]);
        assert!(check_state(&st, 0, &tx(vec![v(2), pay, call.clone()], &[8]), None).is_err());
        // code at the sender or the sponsor needs simulation
        let st = St(
            [with_code(sponsor, &[0x00])].into_iter().collect(),
            HashMap::new(),
        );
        assert!(check_state(&st, 0, &sponsored, None).is_err());
        let st = St(
            [with_code(sender, &[0x00])].into_iter().collect(),
            HashMap::new(),
        );
        assert!(check_state(&st, 0, &tx(vec![v(3), call.clone()], &[]), None).is_err());
        // expiry: canonical code and a deadline at or after the head
        let exp = frame(
            Mode::Verify,
            0,
            Some(EXPIRY_VERIFIER),
            &100u64.to_be_bytes(),
        );
        let t = tx(vec![exp, v(3), call], &[]);
        assert!(check_state(&St::default(), 0, &t, None).is_err());
        let st = St(
            [with_code(EXPIRY_VERIFIER, EXPIRY_VERIFIER_CODE)]
                .into_iter()
                .collect(),
            HashMap::new(),
        );
        assert!(check_state(&st, 100, &t, None).is_ok());
        assert!(check_state(&st, 101, &t, None).is_err());
    }

    fn funded(list: &[(Address, U256)]) -> St {
        St(
            list.iter()
                .map(|(a, b)| {
                    (
                        *a,
                        Account {
                            balance: (*b).into(),
                            ..Account::default()
                        },
                    )
                })
                .collect(),
            HashMap::new(),
        )
    }

    fn bogota_pool() -> (Pool, u64) {
        let mut spec = xone_chainspec::EthereumNetwork::Hoodi.spec().unwrap();
        spec.eip7910
            .as_mut()
            .unwrap()
            .time_forks
            .push((0, "bogota".into()));
        let chain = spec.chain_id;
        let mut p = Pool::new(
            spec,
            &super::super::Config::default(),
            super::super::special::Authority::Syncing,
            10,
            36_000_000,
        )
        .unwrap();
        p.set_head_info(1, Some(7));
        (p, chain)
    }

    /// A sponsored transaction from `who`, paid by key 8.
    fn sponsored(who: u8, nonce: u64, chain: u64) -> std::sync::Arc<PoolTx> {
        let v = frame(Mode::Verify, APPROVE_EXECUTION, None, &[]);
        let pay = frame(Mode::Verify, APPROVE_PAYMENT, Some(key(8).1), &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let f = tx_from(who, nonce, chain, vec![v, pay, call], &[8]);
        PoolTx::decode(&f.encode(), chain).unwrap()
    }

    /// Per-payer reservations, one frame transaction per sender, and revalidation when the
    /// sponsor's balance falls.
    #[test]
    fn payer_caps_and_revalidation() {
        let (mut p, chain) = bogota_pool();
        let a = sponsored(1, 0, chain);
        let cost = a.cost().unwrap();
        let sponsor = key(8).1;
        let rich = funded(&[(sponsor, cost * U256::from(3) / U256::from(2))]);
        assert_eq!(p.add_decoded(&rich, 1, vec![Ok(a.clone())]), vec![Ok(())]);
        // a second sender on the same sponsor does not fit its balance
        let b = sponsored(2, 0, chain);
        assert_eq!(
            p.add_decoded(&rich, 1, vec![Ok(b)]),
            vec![Err(Error::InsufficientFunds)]
        );
        // the first sender cannot hold a second frame transaction
        let a2 = sponsored(1, 1, chain);
        assert!(matches!(
            p.add_decoded(&rich, 1, vec![Ok(a2)])[0],
            Err(Error::FrameTx(_))
        ));
        assert_eq!(p.all.values().count(), 1);
        // a new head with the sponsor still funded keeps it, though the sender holds nothing
        p.reset(&rich, 2, 11, 36_000_000).unwrap();
        assert_eq!(p.all.values().count(), 1);
        // the sponsor's balance is gone at the next head: the transaction is dropped
        let poor = funded(&[]);
        p.reset(&poor, 3, 12, 36_000_000).unwrap();
        assert_eq!(p.all.values().count(), 0);
    }

    /// EIP-8250 keyed nonces: admitted when every key's sequence matches, kept beside the
    /// per-sender lists and handed to the packer, dropped once the sequence moves on.
    #[test]
    fn keyed_nonces() {
        let (mut p, chain) = bogota_pool();
        let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let keys = vec![U256::from(5)];
        let f = tx_full(
            7,
            keys.clone(),
            3,
            chain,
            vec![v.clone(), call.clone()],
            &[],
        );
        let t = PoolTx::decode(&f.encode(), chain).unwrap();
        let sender = key(7).1;
        let slot = B256::from(xone_evm::frame_exec::nonce_slot(sender, keys[0]));
        let mut st = funded(&[(sender, t.cost().unwrap())]);
        st.0.get_mut(&sender).unwrap().nonce = 40;
        st.1.insert((xone_evm::frame::NONCE_MANAGER, slot), U256::from(3));
        assert_eq!(p.add_decoded(&st, 1, vec![Ok(t.clone())]), vec![Ok(())]);
        assert_eq!(p.status(&t.hash), super::super::Status::Pending);
        assert_eq!(p.pending(None, 0, None).get(&sender).map(Vec::len), Some(1));
        assert_eq!(p.stats().0, 1);
        // another sender at a stale sequence
        let g = tx_full(9, keys.clone(), 2, chain, vec![v, call], &[]);
        let g = PoolTx::decode(&g.encode(), chain).unwrap();
        let mut st2 = funded(&[(key(9).1, g.cost().unwrap())]);
        st2.1.insert(
            (
                xone_evm::frame::NONCE_MANAGER,
                B256::from(xone_evm::frame_exec::nonce_slot(key(9).1, keys[0])),
            ),
            U256::from(3),
        );
        assert!(matches!(
            p.add_decoded(&st2, 1, vec![Ok(g)])[0],
            Err(Error::FrameTx(_))
        ));
        // the sequence moved on: dropped at the next head
        st.1.insert((xone_evm::frame::NONCE_MANAGER, slot), U256::from(4));
        p.reset(&st, 2, 11, 36_000_000).unwrap();
        assert_eq!(p.status(&t.hash), super::super::Status::Unknown);
        assert!(p.keyed.is_empty());
    }

    /// A keyed transaction at the maximum sequence is admitted when the keys are unused, and
    /// refused once a key has a value.
    #[test]
    fn keyed_max_sequence() {
        let (mut p, chain) = bogota_pool();
        let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let keys = vec![U256::from(5)];
        let f = tx_full(
            7,
            keys.clone(),
            xone_evm::frame::MAX_NONCE_SEQ,
            chain,
            vec![v.clone(), call.clone()],
            &[],
        );
        let t = PoolTx::decode(&f.encode(), chain).unwrap();
        let sender = key(7).1;
        let st = funded(&[(sender, t.cost().unwrap())]);
        assert_eq!(p.add_decoded(&st, 1, vec![Ok(t.clone())]), vec![Ok(())]);
        assert_eq!(p.status(&t.hash), super::super::Status::Pending);
        // the same key already used
        let g = tx_full(
            9,
            keys.clone(),
            xone_evm::frame::MAX_NONCE_SEQ,
            chain,
            vec![v, call],
            &[],
        );
        let g = PoolTx::decode(&g.encode(), chain).unwrap();
        let mut st2 = funded(&[(key(9).1, g.cost().unwrap())]);
        st2.1.insert(
            (
                xone_evm::frame::NONCE_MANAGER,
                B256::from(xone_evm::frame_exec::nonce_slot(key(9).1, keys[0])),
            ),
            U256::from(1),
        );
        assert!(matches!(
            p.add_decoded(&st2, 1, vec![Ok(g)])[0],
            Err(Error::FrameTx(_))
        ));
    }

    /// A frame transaction that names a blob is admitted; one without blobs is unchanged.
    #[test]
    fn blob_carrying_frame_tx() {
        let (mut p, chain) = bogota_pool();
        let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let mut f = tx_from(7, 0, chain, vec![v, call], &[]);
        let mut h = [0u8; 32];
        h[0] = 1;
        f.blob_hashes = vec![B256::from(h)];
        let hash = f.signature_hash();
        let (sig, rec) = key(7).0.sign_prehash_recoverable(hash.as_slice()).unwrap();
        let mut v = vec![rec.to_byte()];
        v.extend_from_slice(&sig.to_bytes());
        f.signatures[0].signature = Bytes::from(v);
        let t = PoolTx::decode(&f.encode(), chain).unwrap();
        assert!(!t.tx.blob_hashes.is_empty());
        let sender = key(7).1;
        let st = funded(&[(sender, t.cost().unwrap())]);
        assert_eq!(p.add_decoded(&st, 1, vec![Ok(t.clone())]), vec![Ok(())]);
        assert_eq!(p.status(&t.hash), super::super::Status::Pending);
    }

    /// An in-memory code store and the real simulator over it.
    struct Sim {
        spec: xone_chainspec::ChainSpec,
        codes: std::collections::BTreeMap<B256, Bytes>,
    }

    impl xone_consensus::chain::BlockReader for Sim {
        fn header(&self, _: B256, _: u64) -> Option<xone_consensus::chain::HeaderView> {
            None
        }
        fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<xone_consensus::chain::SignTx>> {
            None
        }
    }

    impl xone_executor::Env for Sim {
        fn hash_of(&self, _: u64) -> Option<B256> {
            None
        }
        fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
            None
        }
        fn wide_balances(&self) -> Vec<(Address, xone_primitives::WideBalance)> {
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

    impl PrefixSimulator for Sim {
        fn simulate(
            &self,
            state: &dyn StateRead,
            head: &SimHead,
            f: &FrameTx,
            len: usize,
            deploy: Option<usize>,
        ) -> Result<(), String> {
            xone_executor::frame_sim::simulate_prefix(
                &self.spec,
                &xone_executor::frame_sim::DynView(state),
                self,
                head,
                f,
                len,
                deploy,
            )
        }
    }

    /// `PUSH1 scope; PUSH0; PUSH0; APPROVE`.
    fn approve(scope: u8) -> Vec<u8> {
        vec![0x60, scope, 0x5f, 0x5f, 0xaa]
    }

    fn sim_pool(codes: &[&[u8]]) -> (Pool, u64) {
        let (mut p, chain) = bogota_pool();
        let sim = Sim {
            spec: p.spec.clone(),
            codes: codes
                .iter()
                .map(|c| (keccak256(c), Bytes::copy_from_slice(c)))
                .collect(),
        };
        p.set_prefix_simulator(std::sync::Arc::new(sim));
        (p, chain)
    }

    fn coded(a: Address, code: &[u8], balance: U256) -> (Address, Account) {
        (
            a,
            Account {
                code_hash: keccak256(code),
                balance: balance.into(),
                ..Account::default()
            },
        )
    }

    /// Admits a self-relay from key 7 whose account holds `code`; the error text of a refusal.
    fn admit_with_code(code: &[u8], others: &[(Address, Account)]) -> Result<(), String> {
        let (mut p, chain) = sim_pool(&[code, &[0x5f, 0x54, 0x50, 0x00]]);
        let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let t = PoolTx::decode(&tx_from(7, 0, chain, vec![v, call], &[]).encode(), chain).unwrap();
        let sender = key(7).1;
        let mut st = funded(&[]);
        st.0.extend(others.iter().cloned());
        st.0.extend([coded(sender, code, t.cost().unwrap())]);
        match p.add_decoded(&st, 1, vec![Ok(t)]).remove(0) {
            Ok(()) => Ok(()),
            Err(Error::FrameTx(m)) => Err(m),
            Err(e) => Err(e.to_string()),
        }
    }

    /// A sender with code is admitted when its VERIFY frame approves cleanly, and refused for
    /// each way of breaking the trace rules.
    #[test]
    fn simulated_sender_code() {
        let ok = approve(3);
        admit_with_code(&ok, &[]).unwrap();
        // storage of the sender is readable
        admit_with_code(&[&[0x5f, 0x54, 0x50][..], &ok].concat(), &[]).unwrap();
        // banned opcodes
        for op in [0x42u8, 0x43, 0x48, 0x31, 0x47, 0x3a, 0x41, 0xfe] {
            let e = admit_with_code(&[&[op, 0x50][..], &ok].concat(), &[]).unwrap_err();
            assert!(e.contains("banned opcode"), "{op:#x}: {e}");
        }
        // GAS only before a call
        let e = admit_with_code(&[&[0x5a, 0x50][..], &ok].concat(), &[]).unwrap_err();
        assert!(e.contains("GAS"), "{e}");
        // a write
        let e = admit_with_code(&[&[0x5f, 0x5f, 0x55][..], &ok].concat(), &[]).unwrap_err();
        assert!(e.contains("state write"), "{e}");
        // no APPROVE
        assert!(admit_with_code(&[0x00], &[]).is_err());
        // a call into a helper that reads its own storage, and into an empty address
        let helper = Address::repeat_byte(0x77);
        let call = |a: Address| {
            let mut c = vec![0x5f; 5];
            c.push(0x73);
            c.extend_from_slice(a.as_slice());
            c.extend_from_slice(&[0x61, 0xff, 0xff, 0xfa, 0x50]);
            [c, ok.clone()].concat()
        };
        let h = coded(helper, &[0x5f, 0x54, 0x50, 0x00], U256::ZERO);
        let e = admit_with_code(&call(helper), std::slice::from_ref(&h)).unwrap_err();
        assert!(e.contains("storage read outside"), "{e}");
        let e = admit_with_code(&call(Address::repeat_byte(0x78)), &[h]).unwrap_err();
        assert!(e.contains("not an existing contract"), "{e}");
    }

    /// A paymaster with code is simulated, and a second pending transaction on it is refused.
    #[test]
    fn non_canonical_paymaster_cap() {
        let pm_code = approve(1);
        let (mut p, chain) = sim_pool(&[&pm_code]);
        let pm = Address::repeat_byte(0x99);
        let mk = |who: u8| {
            let v = frame(Mode::Verify, APPROVE_EXECUTION, None, &[]);
            let pay = frame(Mode::Verify, APPROVE_PAYMENT, Some(pm), &[]);
            let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
            PoolTx::decode(
                &tx_from(who, 0, chain, vec![v, pay, call], &[]).encode(),
                chain,
            )
            .unwrap()
        };
        let (a, b) = (mk(1), mk(2));
        let cost = a.cost().unwrap();
        // the senders exist, so their approval creates no account
        let mut st = funded(&[
            (key(1).1, U256::from(1)),
            (key(2).1, U256::from(1)),
            (key(3).1, U256::from(1)),
        ]);
        st.0.extend([coded(pm, &pm_code, cost * U256::from(5))]);
        assert_eq!(p.add_decoded(&st, 1, vec![Ok(a)]), vec![Ok(())]);
        let r = p.add_decoded(&st, 1, vec![Ok(b)]).remove(0);
        assert!(
            matches!(&r, Err(Error::FrameTx(m)) if m.contains("paymaster already")),
            "{r:?}"
        );
        // without a simulator the same paymaster is refused outright
        let (mut q, _) = bogota_pool();
        let r = q.add_decoded(&st, 1, vec![Ok(mk(3))]).remove(0);
        assert!(
            matches!(&r, Err(Error::FrameTx(m)) if m.contains("needs simulation")),
            "{r:?}"
        );
    }

    /// A deploy prefix is simulated; a factory that leaves no code at the sender is refused, and
    /// so is one that creates a contract elsewhere.
    #[test]
    fn deploy_prefix_needs_code_at_sender() {
        let factory = Address::repeat_byte(0x66);
        let run = |code: &[u8]| {
            let (mut p, chain) = sim_pool(&[code]);
            let mut deploy = frame(Mode::Default, 0, Some(factory), &[]);
            deploy.execution_gas = 60_000;
            deploy.state_gas = 100_000;
            let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
            let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
            let f = tx_from(7, 0, chain, vec![deploy, v, call], &[]);
            let t = PoolTx::decode(&f.encode(), chain).unwrap();
            let mut st = funded(&[(key(7).1, t.cost().unwrap())]);
            st.0.extend([coded(factory, code, U256::ZERO)]);
            match p.add_decoded(&st, 1, vec![Ok(t)]).remove(0) {
                Err(Error::FrameTx(m)) => m,
                other => format!("{other:?}"),
            }
        };
        assert!(run(&[0x00]).contains("no code at the sender"));
        // PUSH0 PUSH0 PUSH0 CREATE POP: a contract at the factory's own derived address
        let e = run(&[0x5f, 0x5f, 0x5f, 0xf0, 0x50]);
        assert!(e.contains("away from the sender"), "{e}");
    }
}
