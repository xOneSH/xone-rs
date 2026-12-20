#![cfg(feature = "pq-profiles-lab")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::as_conversions,
    clippy::disallowed_methods,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "test code: keys are generated here and a panic is the failure signal"
)]
//! Signing under a post-quantum signature profile (lab, feature `pq-profiles-lab`): the safety unit signs
//! hybrid votes, timeouts and seals through the durable leaf log, and the S5 verifier takes what it signs.
//! Both pairs. Keys come from fixed seeds; leanXMSS keys cover a few leaves. No process, no socket.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use alloy_primitives::{keccak256, Address, Bytes, B256};
use k256::ecdsa::SigningKey;
use xone_chainspec::{
    ChainSpec, LeafRule as RowRule, MissingInputs, Network, PqKeyRow, PqPair, PqProfile,
    RosterCheck, SwitchCommittee, TimeoutForm,
};
use xone_consensus::{
    unit::{Authorized, Backend, Fenced, SafetyUnit, Sealer, UnitError},
    v2::{
        bft::{
            drive::drive, Bft, Chain, Config as BftConfig, Effect, EpochFacts, Event, HeaderFacts,
            Outbound,
        },
        cert::{self, min_signers, timeout_digest, vote_digest, Scheme, Secp},
        pq_metrics,
        profile::{self, ProfileError},
        profile_sign::{
            audit_leaf_log, key_from_secret, next_switch_round, restore_leaf_log, ProfileSignError,
            ProfileSigner, Typed,
        },
        safety::{Intent as SafetyIntent, Kind as SafetyKind, Refusal as SafetyRefusal},
        Error,
    },
};
use xone_pq_profile::{
    keys::{Falcon1024Key, FalconKey, LeanKey, MlDsaKey, PqSigningKey},
    leaflog::{LogStore, Refusal},
};
use xone_primitives::{
    Ack, AlgorithmId, BlockInfo, ExtraFieldsV2, Header, Loaded, QuorumCert, SafetyStore, Signature,
    StoreError, SyncInfo, Timeout, TimeoutCert, Vote,
};
use xone_signer::remote::{FencingToken, Refusal as RemoteRefusal, RemoteSigner, SignRequest};

const PAIRS: [PqPair; 5] = [
    PqPair::EcdsaLeanXmss,
    PqPair::EcdsaLeanXmss160,
    PqPair::EcdsaMlDsa65,
    PqPair::EcdsaFalcon512,
    PqPair::EcdsaFalcon1024,
];
/// The vote of this round is leaf 1; a leanXMSS key covers the leaves of four rounds.
const ORIGIN: u64 = 1_800;
const KEY: (u32, u32) = (0, 14);
const ROW: (u32, u32) = (1, 14);
const GAP: u64 = 450;

// ---------------------------------------------------------------- fixtures

#[derive(Clone, Default)]
struct Mem(Arc<Mutex<Option<Loaded>>>);

impl Mem {
    /// A copy of the record as it is now: restored later, it is a stale backup.
    fn backup(&self) -> Mem {
        Mem(Arc::new(Mutex::new(self.0.lock().unwrap().clone())))
    }
}

impl SafetyStore for Mem {
    fn load(&mut self) -> Result<Option<Loaded>, StoreError> {
        Ok(self.0.lock().unwrap().clone())
    }
    fn persist_intent(&mut self, i: &[u8], r: &[u8]) -> Result<Ack, StoreError> {
        *self.0.lock().unwrap() = Some(Loaded {
            intent: i.to_vec(),
            record: r.to_vec(),
        });
        Ok(Ack { seq: 0 })
    }
}

/// The leaf log's bytes, shared so a "restart" reads what the last process wrote; `fail_s` makes the
/// append of a signature line fail (the crash between the record line and the signature line).
#[derive(Clone, Default)]
struct MemLog(Arc<Mutex<(Vec<u8>, bool)>>);

impl MemLog {
    fn fail_signature_lines(&self, on: bool) {
        self.0.lock().unwrap().1 = on;
    }
    /// A copy of the log as it is now: restored later, it is a stale backup.
    fn backup(&self) -> MemLog {
        MemLog(Arc::new(Mutex::new((
            self.0.lock().unwrap().0.clone(),
            false,
        ))))
    }
    fn lines(&self) -> usize {
        self.0
            .lock()
            .unwrap()
            .0
            .iter()
            .filter(|b| **b == b'\n')
            .count()
    }
}

impl LogStore for MemLog {
    fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
        let g = self.0.lock().unwrap();
        Ok((!g.0.is_empty()).then(|| g.0.clone()))
    }
    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let mut g = self.0.lock().unwrap();
        if g.1 && bytes.starts_with(b"S ") {
            return Err(std::io::Error::other("injected: the disk failed"));
        }
        g.0.extend_from_slice(bytes);
        Ok(())
    }
    fn sync(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct Key(SigningKey);

impl Backend for Key {
    fn address(&self) -> Address {
        address_of(&self.0)
    }
    fn sign(&self, a: &Authorized<'_>) -> Result<Signature, UnitError> {
        let (s, id) = self
            .0
            .sign_prehash_recoverable(a.digest().as_slice())
            .unwrap();
        let mut b = s.to_bytes().to_vec();
        b.push(id.to_byte());
        Ok(Signature {
            algorithm: AlgorithmId::Secp256k1Keccak,
            bytes: b.into(),
        })
    }
}

fn address_of(k: &SigningKey) -> Address {
    let p = k.verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
}

fn ec_key(i: usize) -> SigningKey {
    SigningKey::from_slice(&keccak256([b'e', i as u8])[..]).unwrap()
}

fn pq_key(pair: PqPair, i: usize) -> Box<dyn PqSigningKey + Send> {
    let seed = keccak256([b'p', i as u8]).0;
    match pair {
        PqPair::EcdsaLeanXmss => Box::new(LeanKey::pruned(&seed, KEY.0, KEY.1).unwrap()),
        PqPair::EcdsaLeanXmss160 => {
            Box::new(xone_pq_profile::keys::LeanKey160::pruned(&seed, KEY.0, KEY.1).unwrap())
        }
        PqPair::EcdsaMlDsa65 => Box::new(MlDsaKey::from_seed(&seed)),
        PqPair::EcdsaFalcon512 => Box::new(FalconKey::from_seed(&seed)),
        PqPair::EcdsaFalcon1024 => Box::new(Falcon1024Key::from_seed(&seed)),
    }
}

struct Net {
    spec: Arc<ChainSpec>,
    who: Vec<Address>,
}

fn net(pair: PqPair, n: usize, form: TimeoutForm) -> Net {
    net_at(pair, n, form, ORIGIN)
}

fn net_at(pair: PqPair, n: usize, form: TimeoutForm, origin: u64) -> Net {
    let keys: Vec<PqKeyRow> = (0..n)
        .map(|i| {
            let (address, key) = (address_of(&ec_key(i)), pq_key(pair, i));
            let chain_id = Network::Net2040.spec().chain_id;
            PqKeyRow {
                address,
                public_key: key.public_key().into(),
                leaves: pair.stateful().then_some(ROW),
                pop: Some(
                    xone_pq_profile::pop::sign_pop(key.as_ref(), chain_id, 7, &address.0 .0)
                        .unwrap()
                        .into(),
                ),
            }
        })
        .collect();
    let who = keys.iter().map(|r| r.address).collect();
    let profile = PqProfile {
        profile_id: 7,
        fork_id: 11,
        pair,
        timeout_form: form,
        leaf_rule: RowRule::Fixed {
            origin_round: origin,
            stride: 3,
        },
        switch_committee: SwitchCommittee::HeadView,
        roster: RosterCheck::SetOnly,
        missing_inputs: MissingInputs::PendingNotCounted,
        keyset_version: 1,
        keyset_hash: PqProfile::compute_keyset_hash(&keys),
        keys,
        next_keysets: Vec::new(),
    };
    let mut spec = Network::Net2040.spec();
    spec.pq_profile = Some(profile);
    Net {
        spec: Arc::new(spec),
        who,
    }
}

type Unit = SafetyUnit<Mem, Key>;

/// A node's process: its safety store and leaf log live on across `unit` calls (a restart keeps them).
struct Node {
    i: usize,
    pair: PqPair,
    safety: Mem,
    log: MemLog,
}

impl Node {
    fn new(pair: PqPair, i: usize) -> Self {
        Self {
            i,
            pair,
            safety: Mem::default(),
            log: MemLog::default(),
        }
    }

    fn signer(&self, net: &Net) -> ProfileSigner {
        ProfileSigner::new(
            net.spec.clone(),
            pq_key(self.pair, self.i),
            Box::new(self.log.clone()),
        )
        .unwrap()
    }

    /// A process start over the same stores, head at round `head`.
    fn unit(&self, net: &Net, head: u64) -> Result<Unit, UnitError> {
        let mut u = SafetyUnit::open_or_init(self.safety.clone(), Key(ec_key(self.i)), 0).unwrap();
        u.set_profile(self.signer(net))?;
        u.set_profile_head_round(head);
        Ok(u)
    }
}

fn info(round: u64) -> BlockInfo {
    BlockInfo {
        hash: B256::repeat_byte(0x42),
        round,
        number: 5_000 + round,
    }
}

fn vote(u: &mut Unit, round: u64) -> Result<Signature, UnitError> {
    vote_gap(u, round, GAP)
}

/// A vote of `round` in the epoch of `gap`: another gap is another action for the same round.
fn vote_gap(u: &mut Unit, round: u64, gap: u64) -> Result<Signature, UnitError> {
    let i = info(round);
    let payload = cert::vote_payload(&i, gap);
    u.sign_typed(
        SafetyIntent::vote(round, vote_digest(&i, gap), 0, true),
        &Typed::Vote { info: i, gap },
        &payload,
        None,
    )
}

fn timeout(u: &mut Unit, round: u64, gap: u64) -> Result<Signature, UnitError> {
    let payload = cert::timeout_payload(round, gap);
    u.sign_typed(
        SafetyIntent::new(SafetyKind::Timeout, round, timeout_digest(round, gap)),
        &Typed::Timeout { round, gap },
        &payload,
        None,
    )
}

fn leaf(e: UnitError) -> Refusal {
    match e {
        UnitError::Profile(ProfileSignError::Leaf(r)) => r,
        e => panic!("not a leaf log refusal: {e}"),
    }
}

fn item_len(net: &Net) -> usize {
    profile::item_len(net.spec.pq_profile().unwrap())
}

/// The address the S5 verifier recovers from a vote item of `round`.
fn recover_vote(net: &Net, round: u64, sig: &[u8]) -> Result<Address, Error> {
    let spec = &*net.spec;
    let epoch = profile::epoch_number(spec, round).unwrap();
    let intent = profile::vote_intent(spec, &info(round), GAP, epoch);
    profile::scheme(spec, spec.pq_profile().unwrap(), &intent).recover(&B256::ZERO, sig)
}

fn recover_timeout(
    net: &Net,
    head: u64,
    round: u64,
    gap: u64,
    sig: &[u8],
) -> Result<Address, Error> {
    let spec = &*net.spec;
    let p = spec.pq_profile().unwrap();
    let epoch = profile::timeout_epoch(spec, p, round, Some(head)).unwrap();
    let intent = profile::timeout_intent(spec, round, gap, epoch);
    profile::scheme(spec, p, &intent).recover(&B256::ZERO, sig)
}

/// A V2 header of round `round` as the verifier reads it.
fn header(round: u64) -> (Header, ExtraFieldsV2) {
    let v2 = Network::Net2040.spec().xdpos.v2.clone().unwrap();
    let extra = ExtraFieldsV2 {
        round,
        quorum_cert: QuorumCert {
            proposed_block_info: info(0),
            signatures: vec![],
            gap_number: 0,
        },
    };
    let h = Header {
        number: v2.switch_block + 1_000,
        extra_data: extra.encode_extra().into(),
        ..Header::default()
    };
    (h, extra)
}

// ---------------------------------------------------------------- tests

/// The main proof that the signer and the verifier agree: what the unit signs, S5 takes, for every kind.
#[test]
fn vote_timeout_seal_roundtrip_both_pairs() {
    for pair in PAIRS {
        for form in [TimeoutForm::WithGap, TimeoutForm::RoundOnly] {
            let net = net(pair, 4, form);
            let node = Node::new(pair, 0);
            let me = net.who[0];
            let mut u = node.unit(&net, ORIGIN).unwrap();

            let v = vote(&mut u, ORIGIN).unwrap();
            assert_eq!(v.bytes.len(), item_len(&net), "{pair:?} vote length");
            assert_eq!(
                recover_vote(&net, ORIGIN, &v.bytes),
                Ok(me),
                "{pair:?} vote"
            );
            // no other round, and no other signer's item
            assert!(
                recover_vote(&net, ORIGIN + 1, &v.bytes).is_err(),
                "{pair:?}"
            );

            let t = timeout(&mut u, ORIGIN, GAP).unwrap();
            assert_eq!(t.bytes.len(), item_len(&net));
            assert_eq!(
                recover_timeout(&net, ORIGIN, ORIGIN, GAP, &t.bytes),
                Ok(me),
                "{pair:?} {form:?} timeout"
            );

            let (h, extra) = header(ORIGIN);
            let spec = &*net.spec;
            let seal_gap = profile::seal_gap(spec, &h, &extra, 0).unwrap();
            let hash = spec.v2_sig_hash(&h);
            let s = u
                .sign_typed(
                    SafetyIntent::new(SafetyKind::Propose, ORIGIN, hash),
                    &Typed::Seal {
                        round: ORIGIN,
                        gap: seal_gap,
                        hash,
                    },
                    hash.as_slice(),
                    None,
                )
                .unwrap();
            assert_eq!(s.bytes.len(), item_len(&net));
            let mut sealed = h.clone();
            sealed.validator = s.bytes;
            assert_eq!(
                profile::seal_signer(spec, spec.pq_profile().unwrap(), &sealed, &extra, 0),
                Ok(me),
                "{pair:?} seal"
            );
            // the seal is not a vote or a timeout of the same round
            assert!(recover_vote(&net, ORIGIN, &sealed.validator).is_err());
        }
    }
}

/// A Falcon-512 vote item is 65 + 666 bytes; a flipped byte of its post-quantum half (header, salt, last
/// byte) is refused by the verifier.
#[test]
fn falcon512_tampered_vote_is_refused() {
    let net = net(PqPair::EcdsaFalcon512, 4, TimeoutForm::WithGap);
    let mut u = Node::new(PqPair::EcdsaFalcon512, 0)
        .unit(&net, ORIGIN)
        .unwrap();
    let v = vote(&mut u, ORIGIN).unwrap();
    assert_eq!(v.bytes.len(), 65 + 666);
    assert_eq!(recover_vote(&net, ORIGIN, &v.bytes), Ok(net.who[0]));
    for i in [65, 65 + 10, 65 + 665] {
        let mut b = v.bytes.to_vec();
        b[i] ^= 1;
        assert!(recover_vote(&net, ORIGIN, &b).is_err(), "byte {i}");
    }
}

#[test]
fn second_timeout_with_new_gap_withheld_under_stride3_withgap() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let node = Node::new(pair, 0);
        let mut u = node.unit(&net, ORIGIN).unwrap();
        let first = timeout(&mut u, ORIGIN, GAP).unwrap();
        // the classical record would sign this one (a new gap is a new timeout); the leaf log must not
        let e = timeout(&mut u, ORIGIN, GAP + 900).unwrap_err();
        assert_eq!(leaf(e), Refusal::LeafUsedForOtherMessage, "{pair:?}");
        // the first message is still answered with its stored bytes
        assert_eq!(timeout(&mut u, ORIGIN, GAP).unwrap().bytes, first.bytes);
    }
}

#[test]
fn retry_returns_identical_bytes() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let node = Node::new(pair, 0);
        let mut u = node.unit(&net, ORIGIN).unwrap();
        let a = vote(&mut u, ORIGIN).unwrap();
        assert_eq!(
            vote(&mut u, ORIGIN).unwrap().bytes,
            a.bytes,
            "{pair:?} same unit"
        );
        drop(u);
        // a restart: new unit, new handle on the same stores (the ML-DSA-65 half is hedged: stored, not redone)
        let mut u = node.unit(&net, ORIGIN).unwrap();
        assert_eq!(
            vote(&mut u, ORIGIN).unwrap().bytes,
            a.bytes,
            "{pair:?} after restart"
        );
        // (the classical record releases no vote of a round after its timeout, so the timeout is retried last)
        let t = timeout(&mut u, ORIGIN, GAP).unwrap();
        drop(u);
        let mut u = node.unit(&net, ORIGIN).unwrap();
        assert_eq!(
            timeout(&mut u, ORIGIN, GAP).unwrap().bytes,
            t.bytes,
            "{pair:?} timeout"
        );
    }
}

#[test]
fn round_only_timeout_resend_after_head_change_is_byte_identical() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::RoundOnly);
        let node = Node::new(pair, 0);
        let mut u = node.unit(&net, ORIGIN).unwrap();
        let first = timeout(&mut u, ORIGIN, GAP).unwrap();
        // the head moves into the next epoch and the gap changes: the signed bytes do not
        u.set_profile_head_round(ORIGIN + 900);
        let again = timeout(&mut u, ORIGIN, GAP + 900).unwrap();
        assert_eq!(first.bytes, again.bytes, "{pair:?}");
        // the verifier takes it for either head view
        for (head, gap) in [(ORIGIN, GAP), (ORIGIN + 900, GAP + 900)] {
            assert_eq!(
                recover_timeout(&net, head, ORIGIN, gap, &first.bytes),
                Ok(net.who[0]),
                "{pair:?}"
            );
        }
    }
}

#[test]
fn crash_between_record_and_signature_never_resigns() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let node = Node::new(pair, 0);
        let mut u = node.unit(&net, ORIGIN).unwrap();
        node.log.fail_signature_lines(true);
        // the record line is written, the signature line is not: the leaf is burned, nothing is returned
        assert_eq!(
            leaf(vote(&mut u, ORIGIN).unwrap_err()),
            Refusal::Corrupt,
            "{pair:?}"
        );
        node.log.fail_signature_lines(false);
        drop(u);
        // a restart finds a record with no signature: the vote of the round is never signed again
        let mut u = node.unit(&net, ORIGIN).unwrap();
        assert_eq!(
            leaf(vote(&mut u, ORIGIN).unwrap_err()),
            Refusal::Burned,
            "{pair:?}"
        );
        // and no other message takes its leaf
        let other = SafetyIntent::vote(ORIGIN, vote_digest(&info(ORIGIN), GAP + 1), 0, true);
        let payload = cert::vote_payload(&info(ORIGIN), GAP + 1);
        let e = u
            .sign_typed(
                other,
                &Typed::Vote {
                    info: info(ORIGIN),
                    gap: GAP + 1,
                },
                &payload,
                None,
            )
            .unwrap_err();
        assert!(
            matches!(e, UnitError::Refused(_) | UnitError::Profile(_)),
            "{e}"
        );
        // the next round is signed with its own leaf
        let next = vote(&mut u, ORIGIN + 1).unwrap();
        assert_eq!(recover_vote(&net, ORIGIN + 1, &next.bytes), Ok(net.who[0]));
    }
}

#[test]
fn lost_leaf_log_refuses_signing() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let node = Node::new(pair, 0);
        // a fresh node (empty record, empty log) starts
        let mut u = node.unit(&net, ORIGIN).unwrap();
        vote(&mut u, ORIGIN).unwrap();
        drop(u);
        // the leaf log is lost: the same safety record with an empty log must not look like a fresh start
        let lost = Node {
            log: MemLog::default(),
            safety: node.safety.clone(),
            ..Node::new(pair, 0)
        };
        let e = lost.unit(&net, ORIGIN + 1).err().expect("refused");
        assert!(
            matches!(
                e,
                UnitError::Profile(ProfileSignError::LeafLogLost {
                    signed_round: ORIGIN
                })
            ),
            "{pair:?}: {e}"
        );
        // the kept log still opens
        assert!(node.unit(&net, ORIGIN + 1).is_ok());
        assert!(node.log.lines() > 1);
    }
}

/// A restored backup is stale. An old safety record over the current leaf log: the retry of the
/// last vote is the stored decision, and another vote of that round is refused by the leaf log. The
/// current record over an old leaf log is refused at start (`LeafLogBehind`), because strict is the
/// default. With the check turned off, the record refuses the other vote (`Conflict`), and the same
/// vote is signed again (leanXMSS: the stored bytes). Both pairs.
#[test]
fn stale_record_or_stale_leaf_log_never_signs_another_action() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let node = Node::new(pair, 0);
        let mut u = node.unit(&net, ORIGIN).unwrap();
        vote(&mut u, ORIGIN).unwrap();
        let (old_record, old_log) = (node.safety.backup(), node.log.backup());
        let last = vote(&mut u, ORIGIN + 1).unwrap();
        drop(u);
        let restored = |safety: &Mem, log: &MemLog| Node {
            safety: safety.backup(),
            log: log.backup(),
            ..Node::new(pair, 0)
        };

        // old record, current log
        let n = restored(&old_record, &node.log);
        let mut u = n.unit(&net, ORIGIN + 1).unwrap();
        assert_eq!(
            vote(&mut u, ORIGIN + 1).unwrap().bytes,
            last.bytes,
            "{pair:?} retry"
        );
        let n = restored(&old_record, &node.log);
        let mut u = n.unit(&net, ORIGIN + 1).unwrap();
        assert_eq!(
            leaf(vote_gap(&mut u, ORIGIN + 1, GAP + 1).unwrap_err()),
            Refusal::LeafUsedForOtherMessage,
            "{pair:?}"
        );

        // current record, old log: strict is the default, so the start is refused
        let n = restored(&node.safety, &old_log);
        let e = n.unit(&net, ORIGIN + 1).err().expect("refused");
        assert!(
            matches!(
                e,
                UnitError::Profile(ProfileSignError::LeafLogBehind {
                    signed_round,
                    log_round,
                }) if signed_round == ORIGIN + 1 && log_round == ORIGIN
            ),
            "{pair:?}: {e}"
        );
        // with the check off, the record still refuses another vote, and the same vote is signed again
        let mut s = n.signer(&net);
        s.set_require_current_log(false);
        let mut u = SafetyUnit::open_or_init(n.safety.clone(), Key(ec_key(n.i)), 0).unwrap();
        u.set_profile(s).unwrap();
        u.set_profile_head_round(ORIGIN + 1);
        let e = vote_gap(&mut u, ORIGIN + 1, GAP + 1).unwrap_err();
        assert!(
            matches!(
                e,
                UnitError::Refused(SafetyRefusal::Conflict {
                    kind: SafetyKind::Vote,
                    round
                }) if round == ORIGIN + 1
            ),
            "{pair:?}: {e}"
        );
        // the same action is signed again: leanXMSS is deterministic, so its bytes are the stored
        // ones; the ML-DSA-65 half is hedged, so it is a new signature of the same message
        let again = vote(&mut u, ORIGIN + 1).unwrap();
        assert_eq!(
            recover_vote(&net, ORIGIN + 1, &again.bytes),
            Ok(net.who[0]),
            "{pair:?}"
        );
        if pair == PqPair::EcdsaLeanXmss {
            assert_eq!(again.bytes, last.bytes, "{pair:?} re-signed bytes");
        }
    }
}

/// A remote signer for the type check only: it is never asked to sign.
struct Never;

impl RemoteSigner for Never {
    fn sign(&self, _: &SignRequest) -> Result<Signature, RemoteRefusal> {
        Err(RemoteRefusal::Timeout)
    }
}

#[test]
fn remote_backend_refused_under_profile() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let backend = Fenced {
            signer: Never,
            fence: FencingToken(1),
            address: net.who[0],
        };
        let mut u = SafetyUnit::open_or_init(Mem::default(), backend, 0).unwrap();
        let signer = Node::new(pair, 0).signer(&net);
        let e = u.set_profile(signer).unwrap_err();
        assert!(
            matches!(e, UnitError::Profile(ProfileSignError::RemoteBackend)),
            "{pair:?}: {e}"
        );
        assert!(!u.has_profile());
    }
}

/// A refused leaf withholds the message: nothing, and in particular nothing classical, is returned; a
/// call that carries no typed action is withheld too.
#[test]
fn leaf_log_refusal_withholds_and_nothing_classical_is_emitted() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let node = Node::new(pair, 0);
        let mut u = node.unit(&net, ORIGIN).unwrap();
        timeout(&mut u, ORIGIN, GAP).unwrap();
        // the signature is on the scrape: its key set is the active one, with fewer unused leaves
        // than its range holds
        let signed = pq_metrics::snapshot();
        assert!(signed.active_keyset.is_some(), "{pair:?}");
        assert!(
            signed.keysets.iter().any(|r| r.leaves_unused < u64::MAX),
            "{pair:?}"
        );
        assert!(timeout(&mut u, ORIGIN, GAP + 900).is_err());
        // and the refusal is counted under one of the leaf log reasons
        let refused = pq_metrics::snapshot();
        assert!(refused.leaflog_refusals.iter().sum::<u64>() > 0, "{pair:?}");
        // the untyped entry points of a profile unit sign no V2 message
        let digest = vote_digest(&info(ORIGIN + 1), GAP);
        let i = SafetyIntent::vote(ORIGIN + 1, digest, 0, true);
        let payload = cert::vote_payload(&info(ORIGIN + 1), GAP);
        for r in [
            u.sign(i),
            u.sign_payload(i, &payload, None),
            u.sign_joined(
                i,
                &xone_consensus::v2::safety::SafetyRecord::new(net.who[0]),
            ),
        ] {
            assert!(
                matches!(r, Err(UnitError::Profile(ProfileSignError::NoTypedAction))),
                "{pair:?}"
            );
        }
        // a typed action that is not the safety intent's is withheld before anything is written
        let wrong = u
            .sign_typed(
                i,
                &Typed::Vote {
                    info: info(ORIGIN + 2),
                    gap: GAP,
                },
                &payload,
                None,
            )
            .unwrap_err();
        assert!(matches!(
            wrong,
            UnitError::Profile(ProfileSignError::ActionMismatch)
        ));
        // a unit has not signed anything above round ORIGIN by now
        assert_eq!(u.signed_up_to(SafetyKind::Vote), 0);
    }
}

/// Items signed by separate units form a certificate the S5 verifier counts: 4 members, quorum 3.
#[test]
fn quorum_certificate_from_unit_items_verifies() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let q = min_signers(4, 0.667).unwrap();
        assert_eq!(q, 3);
        let items: Vec<Bytes> = (0..4)
            .map(|i| {
                let mut u = Node::new(pair, i).unit(&net, ORIGIN).unwrap();
                vote(&mut u, ORIGIN).unwrap().bytes
            })
            .collect();
        let qc = |signers: &[usize]| QuorumCert {
            proposed_block_info: info(ORIGIN),
            signatures: signers.iter().map(|i| items[*i].clone()).collect(),
            gap_number: GAP,
        };
        let check = |signers: &[usize]| {
            profile::verify_qc(
                &net.spec,
                net.spec.pq_profile().unwrap(),
                &qc(signers),
                &net.who,
                0.667,
            )
        };
        assert_eq!(check(&[0, 1, 2, 3]), Ok(()), "{pair:?} all");
        assert_eq!(check(&[0, 1, 3]), Ok(()), "{pair:?} one absent");
        assert_eq!(
            check(&[1, 3]),
            Err(Error::BelowThreshold {
                unique: 2,
                required: 3,
                masternodes: 4
            }),
            "{pair:?} two absent"
        );
        // a classical-only item of a member never counts
        let mut classical = qc(&[0, 1, 2]);
        classical.signatures[2] = ec_key(2)
            .sign_prehash_recoverable(vote_digest(&info(ORIGIN), GAP).as_slice())
            .map(|(s, id)| {
                let mut v = s.to_bytes().to_vec();
                v.push(id.to_byte());
                Bytes::from(v)
            })
            .unwrap();
        assert!(matches!(
            profile::verify_qc(
                &net.spec,
                net.spec.pq_profile().unwrap(),
                &classical,
                &net.who,
                0.667
            ),
            Err(Error::Profile(ProfileError::ItemLength { got: 65, .. }))
        ));
    }
}

/// `drive` hands the unit the typed action that follows each `Sign`: the votes and timeouts it returns are
/// the hybrid items the verifier takes.
#[test]
fn drive_signs_the_machines_vote_and_timeout_through_the_profile() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let node = Node::new(pair, 0);
        let mut u = node.unit(&net, ORIGIN).unwrap();
        let spec = &*net.spec;
        let bft = Bft::new(
            BftConfig {
                v2: spec.xdpos.v2.clone().unwrap(),
                gap: spec.xdpos.gap,
                me: Some(net.who[0]),
            },
            Secp,
            u.record().clone(),
        )
        .unwrap();
        let i = info(ORIGIN);
        let fx = vec![
            Effect::Sign(SafetyIntent::vote(ORIGIN, vote_digest(&i, GAP), 0, true)),
            Effect::Send(Outbound::Vote {
                info: i.clone(),
                gap: GAP,
            }),
            Effect::Sign(SafetyIntent::new(
                SafetyKind::Timeout,
                ORIGIN,
                timeout_digest(ORIGIN, GAP),
            )),
            Effect::Send(Outbound::Timeout {
                round: ORIGIN,
                gap: GAP,
            }),
        ];
        let d = drive(&bft, &mut u, fx).unwrap();
        assert_eq!(d.votes.len(), 1);
        assert_eq!(d.timeouts.len(), 1);
        assert_eq!(
            recover_vote(&net, ORIGIN, &d.votes[0].signature),
            Ok(net.who[0])
        );
        assert_eq!(
            recover_timeout(&net, ORIGIN, ORIGIN, GAP, &d.timeouts[0].signature),
            Ok(net.who[0])
        );
        // the same effects again: identical bytes
        let d2 = drive(
            &bft,
            &mut u,
            vec![
                Effect::Sign(SafetyIntent::vote(ORIGIN, vote_digest(&i, GAP), 0, true)),
                Effect::Send(Outbound::Vote { info: i, gap: GAP }),
            ],
        );
        // after the timeout the classical record releases no vote of that round: a refusal, never a new item
        assert!(d2.is_err(), "{pair:?}");
    }
}

#[test]
fn keystore_secret_rows_make_the_pairs_keys() {
    let seed = [9u8; 32];
    let mut lean = seed.to_vec();
    lean.extend_from_slice(&0u32.to_be_bytes());
    lean.extend_from_slice(&KEY.1.to_be_bytes());
    let k = key_from_secret(
        PqPair::EcdsaLeanXmss,
        xone_signer::pq_keystore::LEAN_XMSS_144_ID,
        &lean,
    )
    .unwrap();
    assert_eq!(k.key_range(), KEY);
    assert_eq!(
        k.public_key(),
        LeanKey::pruned(&seed, KEY.0, KEY.1).unwrap().public_key()
    );
    let k = key_from_secret(PqPair::EcdsaMlDsa65, 0x0002, &seed).unwrap();
    assert_eq!(k.public_key(), MlDsaKey::from_seed(&seed).public_key());
    // the other pair's row, and a short secret, are refused
    assert!(key_from_secret(
        PqPair::EcdsaMlDsa65,
        xone_signer::pq_keystore::LEAN_XMSS_144_ID,
        &lean
    )
    .is_err());
    assert!(key_from_secret(
        PqPair::EcdsaLeanXmss,
        xone_signer::pq_keystore::LEAN_XMSS_144_ID,
        &lean[..10]
    )
    .is_err());
}

// ---------------------------------------------------------------- the BFT call sites under a profile

/// A chain of four members whose spec carries the profile row: the switch block as head, one block of round 1.
struct Fake {
    net: Net,
    head: Arc<HeaderFacts>,
    b1: Arc<HeaderFacts>,
    epoch: Arc<EpochFacts>,
}

const B1_HASH: B256 = B256::repeat_byte(0x42);

fn fake(net: Net) -> Fake {
    let switch = net.spec.xdpos.v2.as_ref().unwrap().switch_block;
    let head = Arc::new(HeaderFacts {
        number: switch,
        hash: B256::repeat_byte(0x01),
        parent: B256::ZERO,
        round: 0,
        qc: None,
    });
    let b1 = Arc::new(HeaderFacts {
        number: 5_001,
        hash: B1_HASH,
        parent: head.hash,
        round: 1,
        qc: None,
    });
    let epoch = Arc::new(EpochFacts {
        masternodes: net.who.clone(),
        gap: GAP,
        switch: head.hash,
    });
    Fake {
        net,
        head,
        b1,
        epoch,
    }
}

impl Chain for Fake {
    fn header(&self, h: &B256) -> Option<Arc<HeaderFacts>> {
        [&self.head, &self.b1]
            .into_iter()
            .find(|f| f.hash == *h)
            .cloned()
    }
    fn head(&self) -> Option<Arc<HeaderFacts>> {
        Some(self.head.clone())
    }
    fn epoch(&self, _: &B256) -> Result<Arc<EpochFacts>, Error> {
        Ok(self.epoch.clone())
    }
    fn epoch_of_round(&self, _: u64) -> Result<Arc<EpochFacts>, Error> {
        Ok(self.epoch.clone())
    }
    fn candidates(&self, _: u64) -> Option<Arc<[Address]>> {
        Some(self.net.who.clone().into())
    }
    fn timeout_gap(&self, _: u64) -> Result<u64, Error> {
        Ok(GAP)
    }
    fn pq_profile(&self) -> Option<&ChainSpec> {
        Some(&self.net.spec)
    }
}

fn machine(f: &Fake) -> Bft<Secp> {
    let spec = &*f.net.spec;
    Bft::new(
        BftConfig {
            v2: spec.xdpos.v2.clone().unwrap(),
            gap: spec.xdpos.gap,
            me: None,
        },
        Secp,
        xone_consensus::v2::safety::SafetyRecord::new(f.net.who[0]),
    )
    .unwrap()
}

/// Whether the machine took the message's signatures (`Bft::verified`) on a fresh machine.
fn took(f: &Fake, ev: Event) -> bool {
    let mut m = machine(f);
    m.step(f, xone_primitives::Durability::Durable, ev);
    m.verified()
}

/// One member's vote and timeout items of round 1, signed by that member's unit (head round 0).
fn items(f: &Fake, pair: PqPair, i: usize) -> (Bytes, Bytes) {
    let mut u = Node::new(pair, i).unit(&f.net, 0).unwrap();
    (
        vote(&mut u, 1).unwrap().bytes,
        timeout(&mut u, 1, GAP).unwrap().bytes,
    )
}

fn classical(i: usize, digest: B256) -> Bytes {
    let (s, id) = ec_key(i)
        .sign_prehash_recoverable(digest.as_slice())
        .unwrap();
    let mut v = s.to_bytes().to_vec();
    v.push(id.to_byte());
    v.into()
}

/// A valid item with one byte of its post-quantum half changed.
fn bad_pq_half(item: &Bytes) -> Bytes {
    let mut v = item.to_vec();
    v[65 + 10] ^= 0x01;
    v.into()
}

fn blank_tc() -> TimeoutCert {
    TimeoutCert {
        round: 0,
        signatures: vec![],
        gap_number: 0,
    }
}

#[test]
fn bft_vote_and_timeout_call_sites_take_profile_items_and_refuse_the_rest() {
    for pair in PAIRS {
        let f = fake(net_at(pair, 4, TimeoutForm::WithGap, 1));
        let (v, t) = items(&f, pair, 0);
        let vote_ev = |sig: Bytes| {
            Event::Vote(
                Vote {
                    proposed_block_info: BlockInfo {
                        hash: B1_HASH,
                        round: 1,
                        number: 5_001,
                    },
                    signature: sig,
                    gap_number: GAP,
                },
                Some(9),
            )
        };
        let timeout_ev = |sig: Bytes| {
            Event::Timeout(
                Timeout {
                    round: 1,
                    signature: sig,
                    gap_number: GAP,
                },
                Some(9),
            )
        };
        assert!(took(&f, vote_ev(v.clone())), "{pair:?} profile vote");
        assert!(
            !took(&f, vote_ev(classical(0, vote_digest(&info(1), GAP)))),
            "{pair:?} classical vote"
        );
        assert!(
            !took(&f, vote_ev(bad_pq_half(&v))),
            "{pair:?} vote with a wrong post-quantum half"
        );
        assert!(took(&f, timeout_ev(t.clone())), "{pair:?} profile timeout");
        assert!(
            !took(&f, timeout_ev(classical(0, timeout_digest(1, GAP)))),
            "{pair:?} classical timeout"
        );
        assert!(
            !took(&f, timeout_ev(bad_pq_half(&t))),
            "{pair:?} timeout with a wrong post-quantum half"
        );
    }
}

#[test]
fn bft_sync_info_qc_and_tc_are_checked_by_the_profile() {
    for pair in PAIRS {
        let f = fake(net_at(pair, 4, TimeoutForm::WithGap, 1));
        let all: Vec<(Bytes, Bytes)> = (0..4).map(|i| items(&f, pair, i)).collect();
        let qc = |sigs: Vec<Bytes>| QuorumCert {
            proposed_block_info: BlockInfo {
                hash: B1_HASH,
                round: 1,
                number: 5_001,
            },
            signatures: sigs,
            gap_number: GAP,
        };
        let tc = |sigs: Vec<Bytes>| TimeoutCert {
            round: 1,
            signatures: sigs,
            gap_number: GAP,
        };
        let votes = |n: usize| -> Vec<Bytes> { all[..n].iter().map(|x| x.0.clone()).collect() };
        let touts = |n: usize| -> Vec<Bytes> { all[..n].iter().map(|x| x.1.clone()).collect() };
        let si = |q: QuorumCert, t: TimeoutCert| {
            Event::SyncInfo(
                SyncInfo {
                    highest_quorum_cert: q,
                    highest_timeout_cert: t,
                },
                Some(9),
            )
        };
        // the QC (syncinfo::verify_qc), with the blank TC
        assert!(
            took(&f, si(qc(votes(3)), blank_tc())),
            "{pair:?} profile QC"
        );
        let mut with_classical = votes(3);
        with_classical[2] = classical(2, vote_digest(&info(1), GAP));
        assert!(
            !took(&f, si(qc(with_classical), blank_tc())),
            "{pair:?} QC with a classical item"
        );
        let mut with_bad = votes(3);
        with_bad[2] = bad_pq_half(&with_bad[2]);
        assert!(
            !took(&f, si(qc(with_bad), blank_tc())),
            "{pair:?} QC with a wrong post-quantum half"
        );
        // the TC (syncinfo::verify), beside a valid QC
        assert!(
            took(&f, si(qc(votes(3)), tc(touts(3)))),
            "{pair:?} profile TC"
        );
        let mut with_classical = touts(3);
        with_classical[2] = classical(2, timeout_digest(1, GAP));
        assert!(
            !took(&f, si(qc(votes(3)), tc(with_classical))),
            "{pair:?} TC with a classical item"
        );
        let mut with_bad = touts(3);
        with_bad[2] = bad_pq_half(&with_bad[2]);
        assert!(
            !took(&f, si(qc(votes(3)), tc(with_bad))),
            "{pair:?} TC with a wrong post-quantum half"
        );
    }
}

/// The leaf log a unit wrote reads back with the public data of the chain spec only, for both pairs:
/// the audit names the signer's key row and counts each leaf once; a table without that key, or a chain
/// without a profile row, refuses the log.
#[test]
fn a_leaf_log_the_unit_wrote_passes_the_audit_with_public_data_only() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let node = Node::new(pair, 1);
        let mut u = node.unit(&net, ORIGIN).unwrap();
        vote(&mut u, ORIGIN).unwrap();
        timeout(&mut u, ORIGIN, GAP).unwrap();
        vote(&mut u, ORIGIN + 1).unwrap();
        let bytes = node.log.load().unwrap().unwrap();
        let (who, a) = audit_leaf_log(&net.spec, &bytes).unwrap();
        assert_eq!(who, net.who[1], "{pair:?}");
        assert_eq!((a.records, a.signed, a.burned), (3, 3, 0), "{pair:?}");
        // vote ORIGIN is leaf 1, its timeout leaf 2, vote ORIGIN + 1 leaf 4
        assert_eq!(a.leaves, Some((1, 4)), "{pair:?}");
        assert_eq!(a.last_round, Some(ORIGIN + 1), "{pair:?}");

        let mut spec = (*net.spec).clone();
        spec.pq_profile.as_mut().unwrap().keys.remove(1);
        assert!(
            matches!(
                audit_leaf_log(&spec, &bytes),
                Err(ProfileSignError::Leaf(Refusal::WrongKey))
            ),
            "{pair:?}"
        );
        spec.pq_profile = None;
        assert!(
            matches!(
                audit_leaf_log(&spec, &bytes),
                Err(ProfileSignError::NoProfile)
            ),
            "{pair:?}"
        );
    }
}

/// The restore of a backed-up leaf log with the public data of the chain spec only (`xone pq
/// profile-leaf-restore`): no floor refuses, the floor is written, and a signer that starts on the
/// restored log refuses every round at or below it, for both pairs.
/// A leaf log older than the safety record (a copy put back by hand) is behind (`log_behind`).
/// Strict is the default (`--mine.pq-leaf-log-strict`): the start is refused with `LeafLogBehind`
/// until the log is restored with a chain floor that covers the record. Turning the check off opens
/// the copied-back log. A log that keeps up, and a fresh start, open. Both pairs.
#[test]
fn strict_mode_refuses_a_leaf_log_behind_the_safety_record() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let node = Node::new(pair, 0);
        let strict = |n: &Node| -> Result<Unit, UnitError> {
            let mut s = n.signer(&net);
            s.set_require_current_log(true);
            let mut u = SafetyUnit::open_or_init(n.safety.clone(), Key(ec_key(n.i)), 0).unwrap();
            u.set_profile(s)?;
            Ok(u)
        };
        // a fresh start and a log that keeps up open in strict mode
        let mut u = strict(&node).unwrap();
        u.set_profile_head_round(ORIGIN);
        vote(&mut u, ORIGIN).unwrap();
        let old_log = node.log.backup();
        vote(&mut u, ORIGIN + 1).unwrap();
        drop(u);
        assert!(strict(&node).is_ok(), "{pair:?}");

        // the current record over the old log
        let behind = Node {
            safety: node.safety.backup(),
            log: old_log.backup(),
            ..Node::new(pair, 0)
        };
        let e = strict(&behind).err().expect("refused");
        assert!(
            matches!(
                e,
                UnitError::Profile(ProfileSignError::LeafLogBehind {
                    signed_round,
                    log_round,
                }) if signed_round == ORIGIN + 1 && log_round == ORIGIN
            ),
            "{pair:?}: {e}"
        );
        // strict is the default: the same copied-back log refuses without the flag set
        let e = behind.unit(&net, ORIGIN + 1).err().expect("refused");
        assert!(
            matches!(
                e,
                UnitError::Profile(ProfileSignError::LeafLogBehind {
                    signed_round,
                    log_round,
                }) if signed_round == ORIGIN + 1 && log_round == ORIGIN
            ),
            "{pair:?}: {e}"
        );
        // turning the check off opens it
        let mut s = behind.signer(&net);
        s.set_require_current_log(false);
        let mut u =
            SafetyUnit::open_or_init(behind.safety.clone(), Key(ec_key(behind.i)), 0).unwrap();
        assert!(u.set_profile(s).is_ok(), "{pair:?}");

        // restored with a chain floor at the record's round: strict mode opens it, and the floor holds
        let backup = old_log.load().unwrap().unwrap();
        let (_, restored, _) = restore_leaf_log(&net.spec, &backup, Some(ORIGIN + 1)).unwrap();
        let back = Node {
            safety: node.safety.backup(),
            ..Node::new(pair, 0)
        };
        back.log.0.lock().unwrap().0 = restored;
        let mut u = strict(&back).unwrap();
        u.set_profile_head_round(ORIGIN + 3);
        vote(&mut u, ORIGIN + 3).unwrap();
    }
}

#[test]
fn a_restored_leaf_log_takes_the_chain_floor_and_the_signer_honours_it() {
    for pair in PAIRS {
        let net = net(pair, 4, TimeoutForm::WithGap);
        let node = Node::new(pair, 1);
        let mut u = node.unit(&net, ORIGIN).unwrap();
        vote(&mut u, ORIGIN).unwrap();
        vote(&mut u, ORIGIN + 1).unwrap();
        let backup = node.log.load().unwrap().unwrap();
        assert!(
            matches!(
                restore_leaf_log(&net.spec, &backup, None),
                Err(ProfileSignError::Leaf(Refusal::NoChainFloor))
            ),
            "{pair:?}"
        );
        let floor = ORIGIN + 2;
        let (who, restored, a) = restore_leaf_log(&net.spec, &backup, Some(floor)).unwrap();
        assert_eq!(who, net.who[1], "{pair:?}");
        assert_eq!(a.floor, Some(floor), "{pair:?}");
        assert_eq!((a.records, a.signed, a.burned), (2, 2, 0), "{pair:?}");
        assert!(restored.starts_with(&backup), "{pair:?}");
        // the audit of the restored bytes is the one that was returned
        assert_eq!(
            audit_leaf_log(&net.spec, &restored).unwrap().1,
            a,
            "{pair:?}"
        );
        // a chain floor below the backup's own highest round does not lower the floor
        let (_, _, low) = restore_leaf_log(&net.spec, &backup, Some(1)).unwrap();
        assert_eq!(low.floor, Some(ORIGIN + 1), "{pair:?}");

        // a node started on the restored log (a fresh safety record, as on a rebuilt machine)
        let back = Node::new(pair, 1);
        back.log.0.lock().unwrap().0 = restored.clone();
        let mut u = back.unit(&net, floor).unwrap();
        for round in [ORIGIN + 1, floor, floor + 1] {
            assert_eq!(
                leaf(vote(&mut u, round).unwrap_err()),
                Refusal::BelowRestoreFloor,
                "{pair:?} {round}"
            );
        }
        vote(&mut u, floor + 2).unwrap();
        // and keeps the floor over a restart (the safety record is fresh again, as after a rebuild)
        let again = Node {
            safety: Mem::default(),
            ..back
        };
        let mut u = again.unit(&net, floor).unwrap();
        assert_eq!(
            leaf(vote(&mut u, floor + 1).unwrap_err()),
            Refusal::BelowRestoreFloor,
            "{pair:?}"
        );
    }
}

// ------------------------------------------------------------------ key-set rotation

/// The first round of the second key set; its own leaf count starts here (`originRound`).
const SWITCH: u64 = 2_700;

/// The next key set switch round of the PQ series is the first round of key set 2's epoch until the
/// head reaches it, and then there is none.
#[test]
fn the_next_switch_round_is_the_first_round_of_the_next_key_set() {
    let rot = rotation_net(4);
    let epoch = rot.spec.xdpos.epoch;
    let first = SWITCH - SWITCH % epoch;
    assert_eq!(next_switch_round(&rot.spec, ORIGIN), Some(first));
    assert_eq!(next_switch_round(&rot.spec, first - 1), Some(first));
    assert_eq!(next_switch_round(&rot.spec, first), None);
    assert_eq!(next_switch_round(&rot.spec, SWITCH + 900), None);
    // a row with one key set has no switch
    let one = net(PqPair::EcdsaLeanXmss, 4, TimeoutForm::WithGap);
    assert_eq!(next_switch_round(&one.spec, ORIGIN), None);
}

/// A leanXMSS net whose key set 2 takes over at the epoch of round [`SWITCH`]. The genesis keys reach
/// round `SWITCH + 3`, inside the `headView` margin; the key set 2 keys count from `SWITCH`.
fn rotation_net(n: usize) -> Net {
    rotation_net_with(n, TimeoutForm::WithGap, SwitchCommittee::HeadView)
}

/// [`rotation_net`] with the timeout form and the committee rule of the profile given.
fn rotation_net_with(n: usize, form: TimeoutForm, committee: SwitchCommittee) -> Net {
    let pair = PqPair::EcdsaLeanXmss;
    let chain_id = Network::Net2040.spec().chain_id;
    let old_hi = 1 + 3 * (SWITCH + 3 - ORIGIN) as u32 + 2;
    let row = |i: usize, key: &dyn PqSigningKey, hi: u32| {
        let address = address_of(&ec_key(i));
        PqKeyRow {
            address,
            public_key: key.public_key().into(),
            leaves: Some((1, hi)),
            pop: Some(
                xone_pq_profile::pop::sign_pop(key, chain_id, 7, &address.0 .0)
                    .unwrap()
                    .into(),
            ),
        }
    };
    let old: Vec<PqKeyRow> = (0..n)
        .map(|i| row(i, &*old_key(i, old_hi), old_hi))
        .collect();
    let new: Vec<PqKeyRow> = (0..n).map(|i| row(i, &*new_key(i), KEY.1)).collect();
    let mut spec = Network::Net2040.spec();
    let from_epoch = profile::epoch_number(&spec, SWITCH).unwrap();
    spec.pq_profile = Some(PqProfile {
        profile_id: 7,
        fork_id: 11,
        pair,
        timeout_form: form,
        leaf_rule: RowRule::Fixed {
            origin_round: ORIGIN,
            stride: 3,
        },
        switch_committee: committee,
        roster: RosterCheck::SetOnly,
        missing_inputs: MissingInputs::PendingNotCounted,
        keyset_version: 1,
        keyset_hash: PqProfile::compute_keyset_hash(&old),
        keys: old,
        next_keysets: vec![xone_chainspec::PqKeyset {
            keyset_version: 2,
            from_epoch,
            keyset_hash: PqProfile::compute_keyset_hash(&new),
            origin_round: Some(SWITCH),
            keys: new,
        }],
    });
    let who = (0..n).map(|i| address_of(&ec_key(i))).collect();
    Net {
        spec: Arc::new(spec),
        who,
    }
}

fn old_key(i: usize, hi: u32) -> Box<dyn PqSigningKey + Send> {
    Box::new(LeanKey::pruned(&keccak256([b'p', i as u8]).0, 0, hi).unwrap())
}

fn new_key(i: usize) -> Box<dyn PqSigningKey + Send> {
    Box::new(LeanKey::pruned(&keccak256([b'q', i as u8]).0, KEY.0, KEY.1).unwrap())
}

/// A unit over `safety` with the genesis key on `old` and, if given, the key set 2 key on `new`.
fn rotation_unit(
    net: &Net,
    i: usize,
    safety: &Mem,
    old: &MemLog,
    new: Option<&MemLog>,
    head: u64,
) -> Result<Unit, UnitError> {
    let old_hi = 1 + 3 * (SWITCH + 3 - ORIGIN) as u32 + 2;
    let mut s =
        ProfileSigner::new(net.spec.clone(), old_key(i, old_hi), Box::new(old.clone())).unwrap();
    if let Some(log) = new {
        s.add(new_key(i), Box::new(log.clone())).unwrap();
    }
    let mut u = SafetyUnit::open_or_init(safety.clone(), Key(ec_key(i)), 0).unwrap();
    u.set_profile(s)?;
    u.set_profile_head_round(head);
    Ok(u)
}

/// One epoch, one key set: a vote before the switch round verifies under key set 1, a vote from the
/// switch round under key set 2 only, and each key signs through its own leaf log.
#[test]
fn a_rotated_key_set_signs_and_verifies_by_epoch() {
    let net = rotation_net(4);
    let (safety, old, new) = (Mem::default(), MemLog::default(), MemLog::default());
    let mut u = rotation_unit(&net, 0, &safety, &old, Some(&new), SWITCH - 1).unwrap();
    let before = vote(&mut u, SWITCH - 1).unwrap();
    assert_eq!(
        recover_vote(&net, SWITCH - 1, &before.bytes),
        Ok(net.who[0])
    );
    let (old_lines, new_lines) = (old.lines(), new.lines());
    u.set_profile_head_round(SWITCH);
    let after = vote(&mut u, SWITCH).unwrap();
    assert_eq!(recover_vote(&net, SWITCH, &after.bytes), Ok(net.who[0]));
    assert_eq!(
        old.lines(),
        old_lines,
        "the genesis log is not touched after the switch"
    );
    assert!(
        new.lines() > new_lines,
        "key set 2 signs through its own log"
    );
    // the same item checked as an epoch of key set 1 is refused: it binds version 2 and its key
    let spec = &*net.spec;
    let epoch = profile::epoch_number(spec, SWITCH).unwrap() - 1;
    let intent = profile::vote_intent(spec, &info(SWITCH), GAP, epoch);
    assert!(profile::scheme(spec, spec.pq_profile().unwrap(), &intent)
        .recover(&B256::ZERO, &after.bytes)
        .is_err());
}

/// A `headView` timeout after the switch round whose head is still in the old epoch is checked
/// against key set 1, so it is signed with the genesis key: the margin of rule 1 is for it.
#[test]
fn a_head_view_timeout_inside_the_margin_signs_with_the_old_key() {
    let net = rotation_net(4);
    let (safety, old, new) = (Mem::default(), MemLog::default(), MemLog::default());
    let head = SWITCH - 10;
    let mut u = rotation_unit(&net, 0, &safety, &old, Some(&new), head).unwrap();
    let lines = new.lines();
    let t = timeout(&mut u, SWITCH + 1, GAP).unwrap();
    assert_eq!(new.lines(), lines, "not signed with key set 2");
    assert_eq!(
        recover_timeout(&net, head, SWITCH + 1, GAP, &t.bytes),
        Ok(net.who[0])
    );
    // with the head in the new epoch the same round is key set 2's
    assert!(recover_timeout(&net, SWITCH, SWITCH + 1, GAP, &t.bytes).is_err());
}

/// A node of the rotation net for the round-only cases: one unit and both leaf logs, kept across
/// the cases so that the slow keys are made once.
struct RoundOnlyNode {
    unit: Unit,
    old: MemLog,
    new: MemLog,
}

/// A round-only timeout of `round` signed with the head at round `head` (the head never goes back):
/// the key set whose log grew (1 or 2, exactly one of them). The verifier of its epoch takes it, and
/// the verifier of the epoch on the other side of the switch does not.
fn round_only_timeout_key_set(net: &Net, n: &mut RoundOnlyNode, head: u64, round: u64) -> u32 {
    n.unit.set_profile_head_round(head);
    let (old_lines, new_lines) = (n.old.lines(), n.new.lines());
    let t = timeout(&mut n.unit, round, GAP).unwrap();
    let at = format!("head {head}, round {round}");
    assert_eq!(
        recover_timeout(net, head, round, GAP, &t.bytes),
        Ok(net.who[0]),
        "{at}"
    );
    let used = match (n.old.lines() > old_lines, n.new.lines() > new_lines) {
        (true, false) => 1,
        (false, true) => 2,
        both => panic!("{at}: logs grown (old, new) = {both:?}"),
    };
    let spec = &*net.spec;
    let p = spec.pq_profile().unwrap();
    let epoch = profile::timeout_epoch(spec, p, round, Some(head)).unwrap();
    let other = if used == 1 { epoch + 1 } else { epoch - 1 };
    let intent = profile::timeout_intent(spec, round, GAP, other);
    assert!(
        profile::scheme(spec, p, &intent)
            .recover(&B256::ZERO, &t.bytes)
            .is_err(),
        "{at}: taken by the other key set"
    );
    used
}

/// A round-only timeout is signed with the key set of its own epoch, one round before the switch, at
/// it and one round after it. The epoch, the gap and the key set version are zeroed in what is
/// signed, so the key set comes from the epoch of the intent before that: a signer that read the
/// zeroed epoch would sign every one of these with the genesis keys. `FromRound` takes the epoch of
/// the round, whatever the head; `HeadView` takes that of the head, so a round at or after the
/// switch with the head still in the old epoch is signed with the genesis keys.
#[test]
fn a_round_only_timeout_across_the_switch_signs_with_the_key_set_of_its_epoch() {
    // (head, round, key set): the head and the round both go forward
    let cases = |committee: SwitchCommittee, sets: [u32; 4]| {
        let net = rotation_net_with(4, TimeoutForm::RoundOnly, committee);
        let (safety, old, new) = (Mem::default(), MemLog::default(), MemLog::default());
        let unit = rotation_unit(&net, 0, &safety, &old, Some(&new), SWITCH - 2).unwrap();
        let mut node = RoundOnlyNode { unit, old, new };
        for ((head, round), set) in [
            (SWITCH - 2, SWITCH - 1),
            (SWITCH - 1, SWITCH),
            (SWITCH - 1, SWITCH + 1),
            (SWITCH, SWITCH + 2),
        ]
        .into_iter()
        .zip(sets)
        {
            assert_eq!(
                round_only_timeout_key_set(&net, &mut node, head, round),
                set,
                "{committee:?}, head {head}, round {round}"
            );
        }
    };
    cases(SwitchCommittee::FromRound, [1, 2, 2, 2]);
    cases(SwitchCommittee::HeadView, [1, 1, 1, 2]);
}

/// A node without the key of key set 2 signs to the switch and nothing after it: no fall back.
#[test]
fn a_node_without_the_next_key_set_signs_nothing_after_the_switch() {
    let net = rotation_net(4);
    let (safety, old) = (Mem::default(), MemLog::default());
    let mut u = rotation_unit(&net, 1, &safety, &old, None, SWITCH - 1).unwrap();
    vote(&mut u, SWITCH - 1).unwrap();
    u.set_profile_head_round(SWITCH);
    let Err(e) = vote(&mut u, SWITCH) else {
        panic!("a node without the next key set signed after the switch");
    };
    assert!(
        matches!(e, UnitError::Profile(ProfileSignError::NoKeyForKeyset(2))),
        "{e}"
    );
}

/// A restart on each side of the switch finds both logs again; a restart with every log lost is
/// refused, and a fresh key set 2 log beside a kept genesis log is not a lost log.
#[test]
fn a_restart_across_the_switch_keeps_both_logs() {
    let net = rotation_net(4);
    let (safety, old, new) = (Mem::default(), MemLog::default(), MemLog::default());
    let mut u = rotation_unit(&net, 2, &safety, &old, Some(&new), SWITCH - 2).unwrap();
    vote(&mut u, SWITCH - 2).unwrap();
    drop(u);
    // restart before the switch: key set 2's log is still empty, the genesis log is not
    let mut u = rotation_unit(&net, 2, &safety, &old, Some(&new), SWITCH - 1).unwrap();
    vote(&mut u, SWITCH - 1).unwrap();
    u.set_profile_head_round(SWITCH);
    vote(&mut u, SWITCH).unwrap();
    drop(u);
    // restart after the switch
    let mut u = rotation_unit(&net, 2, &safety, &old, Some(&new), SWITCH + 1).unwrap();
    let v = vote(&mut u, SWITCH + 1).unwrap();
    assert_eq!(recover_vote(&net, SWITCH + 1, &v.bytes), Ok(net.who[2]));
    drop(u);
    // every log lost
    let e = rotation_unit(
        &net,
        2,
        &safety,
        &MemLog::default(),
        Some(&MemLog::default()),
        SWITCH + 2,
    )
    .err()
    .expect("refused");
    assert!(
        matches!(e, UnitError::Profile(ProfileSignError::LeafLogLost { .. })),
        "{e}"
    );
}

/// The current key set's log is gone and the older key set's log still has records. That is a lost
/// log, not a warning that the remaining log is behind.
#[test]
fn a_lost_current_key_set_log_is_refused_while_the_old_log_remains() {
    let net = rotation_net(4);
    let (safety, old, new) = (Mem::default(), MemLog::default(), MemLog::default());
    let mut u = rotation_unit(&net, 0, &safety, &old, Some(&new), SWITCH - 1).unwrap();
    vote(&mut u, SWITCH - 1).unwrap();
    u.set_profile_head_round(SWITCH);
    vote(&mut u, SWITCH).unwrap();
    drop(u);
    assert!(old.lines() > 1 && new.lines() > 1);
    let e = rotation_unit(&net, 0, &safety, &old, Some(&MemLog::default()), SWITCH + 1)
        .err()
        .expect("refused");
    assert!(
        matches!(
            e,
            UnitError::Profile(ProfileSignError::LeafLogLost { signed_round }) if signed_round == SWITCH
        ),
        "{e}"
    );
}

/// An empty log file of a key the safety record has signed with is refused. A key that has never
/// signed opens that same empty file as a fresh log. A new log also syncs its directory through
/// the signer's store.
#[test]
fn an_empty_log_file_of_a_signed_key_is_refused() {
    let pair = PqPair::EcdsaLeanXmss;
    let net = net(pair, 4, TimeoutForm::WithGap);
    let dir = tempfile::tempdir().expect("scratch");
    let path = dir.path().join("pq-leaf.log");
    let safety = Mem::default();
    let open_at = |path: &std::path::Path, safety: &Mem| -> Result<Unit, UnitError> {
        let signer = ProfileSigner::open(net.spec.clone(), pq_key(pair, 0), path)?;
        let mut u = SafetyUnit::open_or_init(safety.clone(), Key(ec_key(0)), 0).unwrap();
        u.set_profile(signer)?;
        u.set_profile_head_round(ORIGIN);
        Ok(u)
    };
    {
        let mut u = open_at(&path, &safety).unwrap();
        vote(&mut u, ORIGIN).unwrap();
    }
    std::fs::write(&path, []).unwrap();
    let e = open_at(&path, &safety).err().expect("refused");
    assert!(
        matches!(
            e,
            UnitError::Profile(ProfileSignError::LeafLogLost { signed_round }) if signed_round == ORIGIN
        ),
        "{e}"
    );

    let fresh_path = dir.path().join("fresh.log");
    std::fs::write(&fresh_path, []).unwrap();
    assert!(
        open_at(&fresh_path, &Mem::default()).is_ok(),
        "a key that has never signed treats an empty file as a fresh log"
    );

    let hits = Arc::new(AtomicU32::new(0));
    struct CountDir(Arc<AtomicU32>);
    impl LogStore for CountDir {
        fn load(&self) -> std::io::Result<Option<Vec<u8>>> {
            Ok(None)
        }
        fn append(&mut self, _: &[u8]) -> std::io::Result<()> {
            Ok(())
        }
        fn sync(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        fn sync_dir(&mut self) -> std::io::Result<()> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }
    let _signer = ProfileSigner::new(
        net.spec.clone(),
        pq_key(pair, 0),
        Box::new(CountDir(hits.clone())),
    )
    .unwrap();
    assert_eq!(hits.load(Ordering::Relaxed), 1);
}
