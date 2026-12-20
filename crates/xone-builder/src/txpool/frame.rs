//! EIP-8141 public mempool rules for frame transactions (type 6).
//!
//! The pool recognizes the validation prefixes of the EIP: `[self_verify]`,
//! `[deploy, self_verify]`, `[only_verify, pay]` and `[deploy, only_verify, pay]`, each with an
//! optional leading `expiry_verify`. Any number of `proof` frames may come
//! first; they belong to the prefix and count against `MAX_VERIFY_GAS`. A prefix whose frames all
//! have protocol-defined semantics (code-less sender and sponsor, the canonical expiry verifier,
//! proofs on the secp256k1 and P-256 protocol verifiers) is evaluated directly, which the EIP
//! allows in place of simulation. A proof on a contract verifier is simulated. leanSPHINCS proofs
//! are not admitted.

use super::{Error, Pool, PoolTx};
use alloy_primitives::{keccak256, Address, B256, KECCAK256_EMPTY, U256};
use xone_evm::frame::{
    FrameTx, Mode, APPROVE_EXECUTION, APPROVE_PAYMENT, APPROVE_SCOPE, ATOMIC_BATCH, EXPIRY_VERIFIER,
};
use xone_evm::frame_claim::{is_protocol_verifier_on, ClaimSet, SECP256K1_VERIFIER};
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
pub const MAX_VERIFY_GAS: u64 = 300_000;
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
    /// Leading `proof` frames (proof profile only).
    pub proofs: usize,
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
    counters::refused(why);
    Err(Error::FrameTx(why.into()))
}

/// Frame transactions a pool rule refused, by reason (`xone_txpool_frame_refused_total`). Each refusal
/// counts once, at admission or at a re-check against a new head. The reason list is fixed, so the
/// series count stays bounded; a message no entry matches counts as `other`.
pub mod counters {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    /// Label values of `reason`, each with the refusal messages it covers (prefix match).
    pub const REASONS: [(&str, &[&str]); 15] = [
        // xone_evm::frame::validate: the structure and limits of the EIP, before any pool rule
        ("frame_rules", &[FRAME_RULES]),
        (
            "prefix_not_recognized",
            &["validation prefix not recognized"],
        ),
        (
            "atomic_batch_in_prefix",
            &["atomic batch in the validation prefix"],
        ),
        (
            "verify_after_prefix",
            &["VERIFY frame after the validation prefix"],
        ),
        (
            "verify_gas_above_limit",
            &["validation gas above the mempool limit"],
        ),
        (
            "expiry_verifier_not_canonical",
            &["expiry verifier code is not canonical"],
        ),
        ("expired", &["expired"]),
        (
            "needs_simulation",
            &[
                "deploy prefix needs simulation",
                "sender has code; validation needs simulation",
                "paymaster with code; validation needs simulation",
                "contract verifier; validation needs simulation",
            ],
        ),
        ("simulation_failed", &["validation prefix: "]),
        ("proof_claim_failed", &["proof frame claim does not hold"]),
        (
            "no_claim",
            &[
                "no sender claim for default VERIFY",
                "no sponsor claim for default VERIFY",
            ],
        ),
        (
            "sender_pending_limit",
            &["one pending frame transaction per sender"],
        ),
        (
            "max_fee_below_base_fee",
            &["total max_fee below max_gas x base fee"],
        ),
        (
            "paymaster_pending_limit",
            &["paymaster already sponsors a pending transaction"],
        ),
        ("other", &[]),
    ];
    const OTHER: usize = REASONS.len() - 1;
    /// The message prefix [`refused`] takes for a transaction `xone_evm::frame::validate` refused.
    pub const FRAME_RULES: &str = "frame rules: ";

    static REFUSED: [AtomicU64; REASONS.len()] = [const { AtomicU64::new(0) }; REASONS.len()];

    /// The `REASONS` index of a refusal message.
    pub fn reason(why: &str) -> usize {
        REASONS
            .iter()
            .position(|(_, m)| m.iter().any(|p| why.starts_with(p)))
            .unwrap_or(OTHER)
    }

    /// Count one refusal with this message.
    pub fn refused(why: &str) {
        REFUSED[reason(why)].fetch_add(1, Relaxed);
    }

    /// Refusals per `REASONS` entry.
    pub fn counts() -> [u64; REASONS.len()] {
        std::array::from_fn(|i| REFUSED[i].load(Relaxed))
    }
}

/// Structural rules 1-8 of the EIP (`Structural Rules`), plus the expiry frame placement.
pub fn prefix(f: &FrameTx) -> Result<Prefix, Error> {
    let frames = &f.frames;
    // decode already holds proof frames to the front; they are skipped when matching the shape
    let proofs = frames.iter().take_while(|x| x.mode == Mode::Proof).count();
    let mut i = proofs;
    let mut expiry = None;
    if let Some(e) = frames.get(i) {
        if e.mode == Mode::Verify && e.to == Some(EXPIRY_VERIFIER) {
            let mut b = [0u8; 8];
            b.copy_from_slice(e.data.get(..8).unwrap_or(&[0; 8]));
            expiry = Some(u64::from_be_bytes(b));
            i += 1;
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
    let exec = frames[..len]
        .iter()
        .map(|x| x.execution_gas)
        .fold(0, u64::saturating_add);
    let state = frames[..len]
        .iter()
        .map(|x| x.state_gas)
        .fold(0, u64::saturating_add);
    if exec > MAX_VERIFY_GAS || state > MAX_VERIFY_STATE_GAS {
        return refuse("validation gas above the mempool limit");
    }
    Ok(Prefix {
        proofs,
        expiry,
        deploy,
        sponsor,
        len,
    })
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
    let proofs = &f.frames[..p.proofs];
    let proof_code = proofs
        .iter()
        .any(|x| !is_protocol_verifier_on(f.profile, f.target(x)));
    let sender_code = code_hash(state, f.sender) != KECCAK256_EMPTY;
    let sponsor_code = p
        .sponsor
        .is_some_and(|s| code_hash(state, s) != KECCAK256_EMPTY);
    if p.deploy || sender_code || sponsor_code || proof_code {
        let Some(sim) = sim else {
            return refuse(if p.deploy {
                "deploy prefix needs simulation"
            } else if sender_code {
                "sender has code; validation needs simulation"
            } else if sponsor_code {
                "paymaster with code; validation needs simulation"
            } else {
                "contract verifier; validation needs simulation"
            });
        };
        let deploy = p
            .deploy
            .then_some(p.proofs + usize::from(p.expiry.is_some()));
        sim.run
            .simulate(state, &sim.head, f, p.len, deploy)
            .map_err(|e| {
                let why = format!("validation prefix: {e}");
                counters::refused(&why);
                Error::FrameTx(why)
            })?;
        return Ok(p.payer(f));
    }
    xone_evm::frame::validate(f).map_err(|e| Error::FrameTx(e.to_string()))?;
    check_proofs_directly(f, &p)?;
    Ok(p.payer(f))
}

/// Direct evaluation of a prefix whose proofs are all on protocol verifiers and whose
/// VERIFY frames run default code: every proof must hold within its frame's limit, and each
/// approving VERIFY frame needs empty data and the claim (`SECP256K1_VERIFIER`, its target, the
/// canonical signature hash), as `frame_exec::default_verify` asks.
fn check_proofs_directly(f: &FrameTx, p: &Prefix) -> Result<(), Error> {
    let sig_hash = f.signature_hash();
    for x in &f.frames[..p.proofs] {
        let holds = xone_evm::frame_proof::protocol_proof_holds(
            f.profile,
            f.target(x),
            &x.data,
            x.execution_gas,
            sig_hash,
            f.signature_hash_40(),
        );
        if holds != Some(true) {
            return refuse("proof frame claim does not hold");
        }
    }
    let claims = ClaimSet::of(f);
    let word = |a: Address| U256::from_be_slice(a.as_slice());
    let start = p.proofs + usize::from(p.expiry.is_some());
    for x in &f.frames[start..p.len] {
        let target = f.target(x);
        let proven = x.data.is_empty()
            && claims.has(
                word(SECP256K1_VERIFIER),
                word(target),
                U256::from_be_bytes(sig_hash.0),
            );
        if !proven {
            return refuse(if target == f.sender {
                "no sender claim for default VERIFY"
            } else {
                "no sponsor claim for default VERIFY"
            });
        }
    }
    Ok(())
}

/// The payer of a frame transaction in the pool: the sponsor of a recognized prefix, else the
/// sender. Static: the prefix shape alone decides it.
pub fn payer_of(tx: &PoolTx) -> Option<Address> {
    let f = tx.tx.frame.as_deref()?;
    prefix(f).ok().map(|p| p.payer(f))
}

/// The fee rule every block applies (FrameTx::fees, FrameError::MaxFee): the total max_fee
/// must cover max_gas x base fee of the pending block. A frame transaction below it is refused by
/// every block, so the pool must not admit it or keep it. Blob-carrying frame
/// transactions are not admitted on XDC chains, so the blob fee is zero here.
pub fn pays_base_fee(pool: &Pool, tx: &PoolTx) -> bool {
    let Some(f) = tx.tx.frame.as_deref() else {
        return true;
    };
    let base = pool
        .pending_base_fee(pool.head.number)
        .map_or(U256::ZERO, U256::from);
    f.fees(f.max_gas(), base, U256::ZERO).is_ok()
}

/// Refuses a frame transaction whose total max_fee cannot pay max_gas x base fee.
pub fn refuse_fee_floor<T>() -> Result<T, Error> {
    refuse("total max_fee below max_gas x base fee")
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
    let replaced = |t: &PoolTx| t.from() == from && t.tx.nonce == tx.tx.nonce;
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
        let base = self.pending_base_fee(self.head.number);
        frames.sort_by_key(|t| (std::cmp::Reverse(t.min_tip_value(base)), t.hash));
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
            if !pays_base_fee(self, t) {
                // below max_gas x base fee at this head: every block refuses it
                drop.push(t.hash);
                continue;
            }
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
    use xone_evm::frame::{Frame, Profile};
    use xone_evm::frame_claim::LEANSPHINCS_VERIFIER;
    use xone_state::Account;

    #[test]
    fn every_refusal_message_has_its_own_reason() {
        use counters::{reason, REASONS};
        let named = |w: &str| REASONS[reason(w)].0;
        for (label, msgs) in REASONS {
            for m in msgs {
                assert_eq!(named(m), label, "{m}");
            }
        }
        // every literal message of a refuse call in this file is listed, so none counts as "other"
        let src = include_str!("frame.rs");
        let mut seen = 0;
        for part in src.split("refuse(\"").skip(1) {
            let m = &part[..part.find('"').unwrap()];
            assert_ne!(named(m), "other", "{m}");
            seen += 1;
        }
        assert!(seen >= 9, "{seen}");
        assert_eq!(named("validation prefix: reverted"), "simulation_failed");
        assert_eq!(named(counters::FRAME_RULES), "frame_rules");
        assert_eq!(named("something new"), "other");
        assert_eq!(REASONS.len(), counters::counts().len());
        let before = counters::counts()[reason("expired")];
        counters::refused("expired");
        assert!(counters::counts()[reason("expired")] > before);
    }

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

    fn pad(a: Address) -> [u8; 32] {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(a.as_slice());
        w
    }

    /// A secp256k1 proof frame for key `who` over the canonical signature hash; the proof bytes
    /// are filled in by [`proof_tx`].
    fn secp_proof(who: u8) -> Frame {
        let mut d = pad(key(who).1).to_vec();
        d.extend_from_slice(&[0; 32]);
        d.extend_from_slice(&[0; 65]);
        let mut f = frame(Mode::Proof, 0, Some(SECP256K1_VERIFIER), &d);
        f.execution_gas = 3_100;
        f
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
        // one secp256k1 proof frame for the sender and for each of `more`, then `frames`
        let proofs = std::iter::once(who)
            .chain(more.iter().copied())
            .map(secp_proof);
        let mut f = FrameTx {
            chain_id,
            profile: Profile::Hegota0,
            nonce_keys,
            nonce_seq: nonce,
            sender,
            frames: proofs.chain(frames).collect(),
            // 100 and 2 gwei
            max_fee: Bytes::from_static(&[0x17, 0x48, 0x76, 0xe8, 0x00]),
            max_priority_fee: Bytes::from_static(&[0x77, 0x35, 0x94, 0x00]),
            blob_hashes: vec![],
        };
        sign_proofs(&mut f);
        f
    }

    /// Sign each secp256k1 proof frame with the key its claim names, over the signature hash
    /// (the proofs are outside it).
    fn sign_proofs(f: &mut FrameTx) {
        let h = f.signature_hash();
        for fr in f.frames.iter_mut() {
            if fr.mode != Mode::Proof || fr.to != Some(SECP256K1_VERIFIER) {
                continue;
            }
            let who = (1..=9u8).find(|b| fr.data[..32] == pad(key(*b).1)).unwrap();
            let (sig, rec) = key(who).0.sign_prehash_recoverable(h.as_slice()).unwrap();
            let mut d = fr.data[..64].to_vec();
            d.push(rec.to_byte());
            d.extend_from_slice(&sig.to_bytes());
            fr.data = Bytes::from(d);
        }
        assert_eq!(
            f.signature_hash(),
            h,
            "proofs are outside the signature hash"
        );
    }

    /// A transaction from key 7 with `frames` as they are: each secp256k1 proof frame is signed
    /// by the key its claim names.
    fn proof_tx(chain_id: u64, frames: Vec<Frame>) -> FrameTx {
        let mut f = FrameTx {
            chain_id,
            profile: Profile::Hegota0,
            nonce_keys: vec![],
            nonce_seq: 0,
            sender: key(7).1,
            frames,
            max_fee: Bytes::from_static(&[0x17, 0x48, 0x76, 0xe8, 0x00]),
            max_priority_fee: Bytes::from_static(&[0x77, 0x35, 0x94, 0x00]),
            blob_hashes: vec![],
        };
        sign_proofs(&mut f);
        f
    }

    use xone_state::testkit::MemState as St;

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

        // the length counts the leading proof frames: one for the sender and one per extra signer
        let p = prefix(&tx(vec![v(3), call.clone()], &[])).unwrap();
        assert_eq!(
            (p.len, p.sponsor, p.deploy, p.expiry),
            (2, None, false, None)
        );
        let p = prefix(&tx(vec![v(2), pay.clone(), call.clone()], &[8])).unwrap();
        assert_eq!((p.len, p.sponsor), (4, Some(sponsor)));
        let p = prefix(&tx(vec![exp.clone(), deploy.clone(), v(3)], &[])).unwrap();
        assert_eq!((p.len, p.deploy, p.expiry), (4, true, Some(99)));
        let p = prefix(&tx(vec![deploy, v(2), pay.clone()], &[8])).unwrap();
        assert_eq!((p.len, p.sponsor), (5, Some(sponsor)));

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

    /// A validation prefix of about 250k gas (a hash-based post-quantum or Groth16 verifier) is
    /// within MAX_VERIFY_GAS (300_000); one above 300_000 is refused.
    #[test]
    fn a_verify_prefix_up_to_300k_gas_is_within_the_mempool_limit() {
        assert_eq!(MAX_VERIFY_GAS, 300_000);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let mut v = frame(Mode::Verify, 3, None, &[]);
        v.execution_gas = 250_000;
        // the leading secp256k1 proof frame (3,100 gas) counts against the limit too
        let proof_gas = 3_100;
        prefix(&tx(vec![v.clone(), call.clone()], &[])).unwrap();
        v.execution_gas = MAX_VERIFY_GAS - proof_gas;
        prefix(&tx(vec![v.clone(), call.clone()], &[])).unwrap();
        v.execution_gas = MAX_VERIFY_GAS - proof_gas + 1;
        let e = prefix(&tx(vec![v, call], &[])).unwrap_err();
        assert!(e.to_string().contains("mempool limit"), "{e}");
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
        let st = St::accounts([with_code(sponsor, &[0x00])]);
        assert!(check_state(&st, 0, &sponsored, None).is_err());
        let st = St::accounts([with_code(sender, &[0x00])]);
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
        let st = St::accounts([with_code(EXPIRY_VERIFIER, EXPIRY_VERIFIER_CODE)]);
        assert!(check_state(&st, 100, &t, None).is_ok());
        assert!(check_state(&st, 101, &t, None).is_err());
    }

    fn funded(list: &[(Address, U256)]) -> St {
        St::accounts(list.iter().map(|(a, b)| {
            (
                *a,
                Account {
                    balance: (*b).into(),
                    ..Account::default()
                },
            )
        }))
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
        sign_proofs(&mut f);
        let t = PoolTx::decode(&f.encode(), chain).unwrap();
        assert!(!t.tx.blob_hashes.is_empty());
        let sender = key(7).1;
        let st = funded(&[(sender, t.cost().unwrap())]);
        assert_eq!(p.add_decoded(&st, 1, vec![Ok(t.clone())]), vec![Ok(())]);
        assert_eq!(p.status(&t.hash), super::super::Status::Pending);
    }

    /// An XDC pool at `number`, its head time 0.
    fn xdc_pool(spec: xone_chainspec::ChainSpec, number: u64) -> Pool {
        Pool::new(
            spec,
            &super::super::Config::default(),
            super::super::special::Authority::Syncing,
            number,
            36_000_000,
        )
        .unwrap()
    }

    /// A self-verified frame transaction from key 7 on `chain`.
    fn self_verified(chain: u64) -> std::sync::Arc<PoolTx> {
        let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let f = tx_from(7, 0, chain, vec![v, call], &[]);
        PoolTx::decode(&f.encode(), chain).unwrap()
    }

    /// An XDC chain takes a frame transaction only when its custom genesis sets
    /// `bogotaTime`. Mainnet, Apothem and QNet 5051 never do, and still refuse type 6.
    #[test]
    fn xdc_chains_take_frame_txs_only_with_bogota_time() {
        use xone_chainspec::Network;
        let refused =
            |p: &Pool, chain| super::super::validate::basics(p, &self_verified(chain)).unwrap_err();
        for net in [Network::Mainnet, Network::Apothem, Network::Qnet] {
            let spec = net.spec();
            assert!(spec.time_fork("bogota").is_none(), "{net:?}");
            let chain = spec.chain_id;
            let p = xdc_pool(spec, 1 << 40);
            assert!(
                matches!(refused(&p, chain), Error::TypeNotSupported(_)),
                "{net:?}"
            );
        }
        // net2040 (XDC rules) past its EIP-1559 row: refused for Bogota alone without `bogotaTime`
        let mut g: serde_json::Value =
            serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&g.to_string()).unwrap();
        let chain = spec.chain_id;
        let p = xdc_pool(spec, 30_000);
        assert!(matches!(refused(&p, chain), Error::TypeNotSupported(m) if m.contains("Bogota")));
        // with `bogotaTime` the same XDC devnet admits it
        g["config"]["bogotaTime"] = 0u64.into();
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&g.to_string()).unwrap();
        assert!(!spec.ethereum_rules);
        let mut p = xdc_pool(spec, 30_000);
        assert!(p.frame_txs_on());
        let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let mut ft = tx_from(7, 0, chain, vec![v, call], &[]);
        // a total `max_fee` that pays max gas x base fee (625 gwei), as every block requires
        ft.max_fee = Bytes::from(
            (U256::from(ft.max_gas()) * U256::from(1_000_000_000_000u64)).to_be_bytes_trimmed_vec(),
        );
        sign_proofs(&mut ft);
        let t = PoolTx::decode(&ft.encode(), chain).unwrap();
        // the reservation is the transaction's total `max_fee`, not `max gas x max_fee`
        assert_eq!(t.cost(), Some(t.tx.gas_price));
        let st = funded(&[(key(7).1, t.cost().unwrap())]);
        assert_eq!(p.add_decoded(&st, 1, vec![Ok(t.clone())]), vec![Ok(())]);
        assert_eq!(p.status(&t.hash), super::super::Status::Pending);
    }

    #[test]
    fn xdc_frame_admission_requires_an_empty_blob_list() {
        use xone_chainspec::Network;

        let mut genesis: serde_json::Value =
            serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
        genesis["config"]["bogotaTime"] = 0u64.into();
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&genesis.to_string()).unwrap();
        let pool = xdc_pool(spec, 30_000);
        let mut tx = (*self_verified(pool.spec.chain_id)).clone();
        let base = pool.pending_base_fee(30_000).unwrap();
        tx.tx.gas_price = U256::from(tx.tx.gas) * U256::from(base + 1_000_000_000);
        let tx = std::sync::Arc::new(tx);
        assert_eq!(super::super::validate::basics(&pool, &tx), Ok(()));

        // Change only the decoded field so this test exercises admission, independent of signing.
        let mut with_blob = (*tx).clone();
        with_blob.tx.blob_hashes.push(B256::ZERO);
        assert!(matches!(
            super::super::validate::basics(&pool, &with_blob),
            Err(Error::TypeNotSupported(message)) if message.contains("blob hashes")
        ));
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
        st.accounts.extend(others.iter().cloned());
        st.accounts.extend([coded(sender, code, t.cost().unwrap())]);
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
        st.accounts
            .extend([coded(pm, &pm_code, cost * U256::from(5))]);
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
            st.accounts.extend([coded(factory, code, U256::ZERO)]);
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

    #[test]
    fn proof_frames_lead_the_recognized_prefixes() {
        let v = |flags| frame(Mode::Verify, flags, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let deploy = frame(Mode::Default, 0, Some(Address::repeat_byte(6)), &[]);
        let exp = frame(Mode::Verify, 0, Some(EXPIRY_VERIFIER), &99u64.to_be_bytes());
        let ps = secp_proof(7);

        let p = prefix(&proof_tx(
            1,
            vec![ps.clone(), ps.clone(), v(3), call.clone()],
        ))
        .unwrap();
        assert_eq!((p.proofs, p.len, p.sponsor), (2, 3, None));
        let p = prefix(&proof_tx(1, vec![ps.clone(), exp, deploy, v(3)])).unwrap();
        assert_eq!(
            (p.proofs, p.len, p.deploy, p.expiry),
            (1, 4, true, Some(99))
        );
        // proofs alone, or proofs and then a call, are no prefix
        let e = prefix(&proof_tx(1, vec![ps.clone(), call.clone()])).unwrap_err();
        assert!(e.to_string().contains("not recognized"), "{e}");
        // proof gas counts against MAX_VERIFY_GAS
        let mut big = ps;
        big.execution_gas = MAX_VERIFY_GAS - 20_000 + 1;
        let e = prefix(&proof_tx(1, vec![big, v(3), call])).unwrap_err();
        assert!(e.to_string().contains("mempool limit"), "{e}");
    }

    #[test]
    fn proof_profile_direct_evaluation() {
        let v = |flags| frame(Mode::Verify, flags, None, &[]);
        let (sender, sponsor) = (key(7).1, key(8).1);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let pay = frame(Mode::Verify, APPROVE_PAYMENT, Some(sponsor), &[]);
        let st = St::default();
        let run = |frames: Vec<Frame>| check_state(&st, 0, &proof_tx(1, frames), None);
        let err = |frames: Vec<Frame>| run(frames).unwrap_err().to_string();

        assert_eq!(
            run(vec![secp_proof(7), v(3), call.clone()]).unwrap(),
            sender
        );
        let both = vec![
            secp_proof(7),
            secp_proof(8),
            v(2),
            pay.clone(),
            call.clone(),
        ];
        assert_eq!(run(both).unwrap(), sponsor);
        // the sponsor proved nothing, or the sender proved nothing
        let e = err(vec![secp_proof(7), v(2), pay.clone(), call.clone()]);
        assert!(e.contains("no sponsor claim"), "{e}");
        let e = err(vec![secp_proof(8), v(2), pay, call.clone()]);
        assert!(e.contains("no sender claim"), "{e}");
        // default VERIFY needs empty data
        let e = err(vec![
            secp_proof(7),
            frame(Mode::Verify, 3, None, &[1]),
            call.clone(),
        ]);
        assert!(e.contains("no sender claim"), "{e}");
        // a forged proof, and a proof frame without room for the warm access and the verifier
        let mut t = proof_tx(1, vec![secp_proof(7), v(3), call.clone()]);
        let mut d = t.frames[0].data.to_vec();
        d[100] ^= 1;
        t.frames[0].data = Bytes::from(d);
        let e = check_state(&st, 0, &t, None).unwrap_err().to_string();
        assert!(e.contains("does not hold"), "{e}");
        let mut short = secp_proof(7);
        short.execution_gas = 3_099;
        let e = err(vec![short, v(3), call.clone()]);
        assert!(e.contains("does not hold"), "{e}");
        // a contract verifier needs simulation; leanSPHINCS is evaluated natively, so a malformed proof
        // does not hold
        let mut claim = pad(sender).to_vec();
        claim.extend_from_slice(&[0; 32]);
        claim.push(1);
        let contract = frame(Mode::Proof, 0, Some(Address::repeat_byte(0x44)), &claim);
        let e = err(vec![secp_proof(7), contract, v(3), call.clone()]);
        assert!(
            e.contains("contract verifier; validation needs simulation"),
            "{e}"
        );
        let lean = frame(Mode::Proof, 0, Some(LEANSPHINCS_VERIFIER), &claim);
        let e = err(vec![secp_proof(7), lean, v(3), call.clone()]);
        assert!(e.contains("does not hold"), "{e}");
        // an expiry frame after the proofs
        let exp = frame(
            Mode::Verify,
            0,
            Some(EXPIRY_VERIFIER),
            &100u64.to_be_bytes(),
        );
        let t = proof_tx(1, vec![secp_proof(7), exp, v(3), call]);
        let st = St::accounts([with_code(EXPIRY_VERIFIER, EXPIRY_VERIFIER_CODE)]);
        assert_eq!(check_state(&st, 100, &t, None).unwrap(), sender);
        assert!(check_state(&st, 101, &t, None).is_err());
    }

    /// The pool at the Bogota fork (hegota-devnet-0 frames), with the real simulator over `codes`.
    fn proof_pool(codes: &[&[u8]]) -> (Pool, u64) {
        let (mut p, chain) = sim_pool(codes);
        let sim = Sim {
            spec: p.spec.clone(),
            codes: codes
                .iter()
                .map(|c| (keccak256(c), Bytes::copy_from_slice(c)))
                .collect(),
        };
        p.set_prefix_simulator(std::sync::Arc::new(sim));
        assert_eq!(p.frame_profile(), Profile::Hegota0);
        (p, chain)
    }

    /// A proof-profile transaction decoded and offered to the pool; the error text of a refusal.
    fn admit_proof(
        codes: &[&[u8]],
        accounts: &[(Address, Account)],
        frames: Vec<Frame>,
    ) -> Result<(), String> {
        let (mut p, chain) = proof_pool(codes);
        let raw = proof_tx(chain, frames).encode();
        let t = PoolTx::decode_in(&raw, chain, p.frame_profile()).unwrap();
        let mut st = funded(&[(key(7).1, t.cost().unwrap())]);
        st.accounts.extend(accounts.iter().cloned());
        match p.add_decoded(&st, 1, vec![Ok(t)]).remove(0) {
            Ok(()) => Ok(()),
            Err(Error::FrameTx(m)) => Err(m),
            Err(e) => Err(e.to_string()),
        }
    }

    /// The pool names a proof-profile transaction by EIP-8141's identifying hash, the hash
    /// JSON-RPC returns for it, not by keccak of its encoding.
    #[test]
    fn proof_profile_pool_hash_is_the_identifying_hash() {
        let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let (mut p, chain) = proof_pool(&[]);
        let f = proof_tx(chain, vec![secp_proof(7), v, call]);
        let raw = f.encode();
        let t = PoolTx::decode_in(&raw, chain, p.frame_profile()).unwrap();
        let id = f.identifying_hash();
        assert_eq!(t.hash, id);
        assert_ne!(id, alloy_primitives::keccak256(&raw));
        let st = funded(&[(key(7).1, t.cost().unwrap())]);
        assert!(p.add_decoded(&st, 1, vec![Ok(t)]).remove(0).is_ok());
        assert!(p.has(&id));
    }

    /// Admission through the pool: protocol proofs directly, a contract verifier by simulation
    /// (where `GAS` is allowed, since a proof frame's gas depends only on the transaction).
    #[test]
    fn proof_profile_pool_admission() {
        let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        admit_proof(&[], &[], vec![secp_proof(7), v.clone(), call.clone()]).unwrap();

        let verifier = Address::repeat_byte(0x44);
        let mut claim = pad(key(7).1).to_vec();
        claim.extend_from_slice(&[0x11; 32]);
        claim.push(1);
        let contract = frame(Mode::Proof, 0, Some(verifier), &claim);
        let frames = vec![secp_proof(7), contract, v, call];
        // GAS POP STOP: holds
        let ok = [0x5a, 0x50, 0x00];
        let acct = [coded(verifier, &ok, U256::ZERO)];
        admit_proof(&[&ok], &acct, frames.clone()).unwrap();
        // PUSH0 PUSH0 REVERT: the claim does not hold
        let bad = [0x5f, 0x5f, 0xfd];
        let acct = [coded(verifier, &bad, U256::ZERO)];
        let e = admit_proof(&[&bad], &acct, frames.clone()).unwrap_err();
        assert!(e.contains("claim does not hold"), "{e}");
        // TIMESTAMP halts in the pure context
        let ts = [0x42, 0x50, 0x00];
        let acct = [coded(verifier, &ts, U256::ZERO)];
        assert!(admit_proof(&[&ts], &acct, frames.clone()).is_err());
        // no code at the verifier
        let e = admit_proof(&[], &[], frames).unwrap_err();
        assert!(e.contains("claim does not hold"), "{e}");
    }

    /// EIP-8141's mempool rule: one pending frame transaction per sender. A sender without code and with
    /// protocol proofs is checked directly, with no simulated prefix, so a second transaction on the next
    /// nonce reaches the rule and is refused by it (a sender with code is refused by the simulated
    /// prefix first, see the pq-lab `frame_account` test). A same-nonce transaction replaces the pending
    /// one and is not the rule's business: with too small a fee bump it is refused as underpriced.
    #[test]
    fn proof_profile_pool_admits_one_pending_transaction_per_sender() {
        let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let (mut p, chain) = proof_pool(&[]);
        let profile = p.frame_profile();
        assert_eq!(profile, Profile::Hegota0);
        let make = |nonce: u64, tip: u8| {
            let mut f = proof_tx(chain, vec![secp_proof(7), v.clone(), call.clone()]);
            f.nonce_seq = nonce;
            f.max_priority_fee = Bytes::from(vec![tip, 0x35, 0x94, 0x00]);
            let h = f.signature_hash();
            for fr in f.frames.iter_mut().filter(|fr| fr.mode == Mode::Proof) {
                let (sig, rec) = key(7).0.sign_prehash_recoverable(h.as_slice()).unwrap();
                let mut d = fr.data[..64].to_vec();
                d.push(rec.to_byte());
                d.extend_from_slice(&sig.to_bytes());
                fr.data = Bytes::from(d);
            }
            PoolTx::decode_in(&f.encode(), chain, profile).unwrap()
        };
        let first = make(0, 0x77);
        let st = funded(&[(key(7).1, first.cost().unwrap() * U256::from(10))]);
        let id = first.hash;
        assert!(p.add_decoded(&st, 1, vec![Ok(first)]).remove(0).is_ok());
        // the second transaction of the sender, next nonce
        match p.add_decoded(&st, 1, vec![Ok(make(1, 0x77))]).remove(0) {
            Err(Error::FrameTx(m)) => assert_eq!(m, "one pending frame transaction per sender"),
            other => panic!("{other:?}"),
        }
        // the same nonce with a higher tip is a replacement attempt, not the rule
        let r = p.add_decoded(&st, 1, vec![Ok(make(0, 0x99))]).remove(0);
        assert!(matches!(r, Err(Error::ReplaceUnderpriced)), "{r:?}");
        assert!(p.has(&id));
    }

    /// hunt H57: a frame transaction whose total `max_fee` cannot pay `max_gas x base fee` is
    /// refused by every block (`FrameTx::fees` -> `FrameError::MaxFee`); the pool must not take it
    /// and hand it to the producer, or must drop it at the next head.
    #[test]
    fn hunt_h57_pool_takes_frame_tx_whose_max_fee_cannot_pay_max_gas_times_base_fee() {
        use xone_chainspec::Network;
        let mut g: serde_json::Value =
            serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
        g["config"]["bogotaTime"] = 0u64.into();
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&g.to_string()).unwrap();
        let chain = spec.chain_id;
        let mut p = xdc_pool(spec, 30_000);
        let base = p.pending_base_fee(30_000).unwrap();
        // the self-verified tx of `self_verified`, its total max_fee set to 2 x base fee
        let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let mut f = tx_from(7, 0, chain, vec![v, call], &[]);
        f.max_fee = Bytes::from(U256::from(2 * base).to_be_bytes_trimmed_vec());
        f.max_priority_fee = Bytes::from(U256::from(1_000_000_000u64).to_be_bytes_trimmed_vec());
        sign_proofs(&mut f);
        let t = PoolTx::decode(&f.encode(), chain).unwrap();
        let ft = t.tx.frame.as_deref().unwrap();
        let max_gas = t.tx.gas;
        let required = U256::from(max_gas) * U256::from(base);
        let exec = ft.fees(max_gas, U256::from(base), U256::ZERO);
        println!(
            "H57 base_fee={base} max_gas={max_gas} max_fee(total)={} required=max_gas*base={required} executor fees()={exec:?}",
            ft.max_fee()
        );
        // the block refuses it: the executor's own fee rule
        assert_eq!(exec.err(), Some(xone_evm::frame::FrameError::MaxFee));
        let rich = funded(&[(key(7).1, U256::from(10u64).pow(U256::from(24)))]);
        let added = p.add_decoded(&rich, 1, vec![Ok(t.clone())]);
        let pending_now = p
            .pending(None, base, None)
            .values()
            .flatten()
            .any(|x| x.hash == t.hash);
        p.reset(&rich, 2, 30_001, 36_000_000).unwrap();
        let base2 = p.pending_base_fee(30_001).unwrap();
        let held = p.get(&t.hash).is_some();
        let pending_after = p
            .pending(None, base2, None)
            .values()
            .flatten()
            .any(|x| x.hash == t.hash);
        println!(
            "H57 add={added:?} pending_for_producer={pending_now} after_reset: held={held} pending_for_producer={pending_after} status={:?}",
            p.status(&t.hash)
        );
        assert!(
            added[0].is_err() || !held,
            "the pool keeps (and offers the producer) a frame tx every block refuses: add={added:?} held after reset={held}"
        );
    }

    #[test]
    fn hunt_h74_frame_tx_min_tip_uses_charged_tip_not_nominal_priority_fee() {
        use xone_chainspec::Network;
        let mut g: serde_json::Value =
            serde_json::from_str(Network::Net2040.genesis_json()).unwrap();
        g["config"]["bogotaTime"] = 0u64.into();
        let spec = xone_chainspec::ChainSpec::from_genesis_json(&g.to_string()).unwrap();
        let chain = spec.chain_id;
        let mut p = xdc_pool(spec, 30_000);
        let base = p.pending_base_fee(30_000).unwrap();
        let min_tip: u128 = 2_000_000_000;
        let rich = funded(&[(key(7).1, U256::from(10u64).pow(U256::from(24)))]);
        p.set_min_tip(&rich, min_tip, false);
        let v = frame(Mode::Verify, APPROVE_SCOPE, None, &[]);
        let call = frame(Mode::Sender, 0, Some(Address::repeat_byte(5)), &[]);
        let mut probe = tx_from(7, 0, chain, vec![v.clone(), call.clone()], &[]);
        probe.max_fee = Bytes::from(U256::from(base).to_be_bytes_trimmed_vec());
        probe.max_priority_fee =
            Bytes::from(U256::from(1_000_000_000_000_000u64).to_be_bytes_trimmed_vec());
        sign_proofs(&mut probe);
        let max_gas = PoolTx::decode(&probe.encode(), chain).unwrap().tx.gas;

        // max_fee == max_gas * base_fee: executor charges tip == 0 despite huge nominal priority fee.
        let mut f = tx_from(7, 0, chain, vec![v.clone(), call.clone()], &[]);
        f.max_fee = Bytes::from((U256::from(max_gas) * U256::from(base)).to_be_bytes_trimmed_vec());
        f.max_priority_fee =
            Bytes::from(U256::from(1_000_000_000_000_000u64).to_be_bytes_trimmed_vec());
        sign_proofs(&mut f);
        let t = PoolTx::decode(&f.encode(), chain).unwrap();
        assert_eq!(t.tx.gas, max_gas);
        assert_eq!(t.effective_tip(base), Some(0));

        let added = p.add_decoded(&rich, 1, vec![Ok(t.clone())]);
        assert!(
            matches!(added[0], Err(Error::GasPriceTooLow { tip: 0, min }) if min == min_tip),
            "zero-charged-tip frame tx must be rejected at min_tip admission: {added:?}"
        );
        let in_filtered = p
            .pending(Some(min_tip), base, None)
            .values()
            .flatten()
            .any(|x| x.hash == t.hash);
        assert!(
            !in_filtered,
            "zero-charged-tip frame tx must not appear in filtered pending"
        );

        // A genuinely tip-paying frame tx with max_fee = max_gas * (base + min_tip) passes and
        // ranks strictly above the zero-tip frame tx.
        let mut paying = tx_from(7, 0, chain, vec![v, call], &[]);
        paying.max_fee = Bytes::from(
            (U256::from(max_gas) * U256::from(base + min_tip)).to_be_bytes_trimmed_vec(),
        );
        paying.max_priority_fee = Bytes::from(U256::from(min_tip).to_be_bytes_trimmed_vec());
        sign_proofs(&mut paying);
        let t_pay = PoolTx::decode(&paying.encode(), chain).unwrap();
        assert_eq!(t_pay.effective_tip(base), Some(min_tip));
        assert!(t_pay.effective_tip(base) > t.effective_tip(base));
        let added_pay = p.add_decoded(&rich, 2, vec![Ok(t_pay.clone())]);
        assert!(
            added_pay[0].is_ok(),
            "tip-paying frame tx must be admitted: {added_pay:?}"
        );
        assert!(p
            .pending(Some(min_tip), base, None)
            .values()
            .flatten()
            .any(|x| x.hash == t_pay.hash));
    }
}
