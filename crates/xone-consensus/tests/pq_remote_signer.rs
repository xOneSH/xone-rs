#![cfg(all(unix, feature = "pq-devnet"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "test code: a panic is the failure signal"
)]
//! A producer with no local ML-DSA-65 key: the three role keys sit in the reference remote signer.
//! The node signs hybrid votes, timeouts and seals through `--signer.remote` over a Unix
//! socket, under one fence for both halves; a signer restart at any step of a signature never lets
//! a round be signed twice, and the node resumes.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::rc::Rc;
use std::sync::Arc;
use std::time::Duration;

use alloy_primitives::{keccak256, Address, Bytes, B256};
use xone_chainspec::{ChainSpec, Network};
use xone_consensus::unit::{Fenced, SafetyUnit, Sealer, UnitError};
use xone_consensus::v2::cert::{self, TcContext};
use xone_consensus::v2::hybrid::{
    seal_signer, verify_qc, verify_tc, Family, PqKey, PqKeys, RoleKeys, HYBRID_SIG,
};
use xone_consensus::v2::safety::{Intent, Kind};
use xone_primitives::{
    Ack, BlockInfo, CryptoError, Domain, Loaded, QuorumCert, SafetyStore, Signature, StoreError,
    TimeoutCert,
};
use xone_signer::custody::{self, Custody, KeyBackend};
use xone_signer::remote::{
    FencingToken, HttpRemoteSigner, PqSignRequest, Refusal, RemoteSigner, SignRequest,
};
use xone_signer::LocalSigner;

/// The in-memory safety store of the node; clones share one record (a node restart keeps it).
#[derive(Clone, Default)]
struct Mem(Rc<RefCell<Option<Loaded>>>);

impl SafetyStore for Mem {
    fn load(&mut self) -> Result<Option<Loaded>, StoreError> {
        Ok(self.0.borrow().clone())
    }
    fn persist_intent(&mut self, i: &[u8], r: &[u8]) -> Result<Ack, StoreError> {
        *self.0.borrow_mut() = Some(Loaded {
            intent: i.to_vec(),
            record: r.to_vec(),
        });
        Ok(Ack { seq: 0 })
    }
}

/// The classical key of the signer process.
struct Ecdsa(LocalSigner);

impl KeyBackend for Ecdsa {
    fn address(&self) -> Address {
        self.0.address()
    }
    fn sign_rs(&self, d: &B256) -> Result<[u8; 64], CryptoError> {
        let s = xone_primitives::Signer::sign(&self.0, Domain::VoteV2, d)?;
        let mut rs = [0u8; 64];
        rs.copy_from_slice(&s.bytes[..64]);
        Ok(rs)
    }
}

const SEED: &str = "pq-remote-signer";

fn role(i: u8) -> PqKey {
    PqKey::from_seed(&[i; 32])
}

fn spec() -> ChainSpec {
    let mut s = Network::Devnet.spec();
    s.set_pq_devnet(true);
    s
}

/// A signer process: the classical key and the three role keys behind one fence file in
/// `dir/state`, served on `dir/s.sock`. Starting it again on the same `dir` is a restart.
fn start_signer(dir: &Path) -> String {
    let c = Custody::open(
        Ecdsa(LocalSigner::from_dev_seed(SEED).unwrap()),
        dir.join("state"),
    )
    .unwrap()
    .with_pq(Box::new(RoleKeys::new(role(1), role(2), role(3)).unwrap()));
    let sock = dir.join("s.sock");
    let l = custody::bind_unix(&sock).unwrap();
    std::thread::spawn(move || custody::serve_unix(Arc::new(c), l));
    format!("unix:{}", sock.display())
}

/// A private directory (0700) for one signer process: its socket and its state.
fn signer_dir() -> tempfile::TempDir {
    let d = tempfile::Builder::new()
        .prefix("xone-pqrs")
        .tempdir()
        .unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    d
}

fn client(url: &str) -> HttpRemoteSigner {
    let addr = LocalSigner::from_dev_seed(SEED).unwrap().address();
    HttpRemoteSigner::new(url, Duration::from_secs(5), 0, Some(addr)).unwrap()
}

type Unit<R> = SafetyUnit<Mem, Fenced<R>>;

/// A node unit on `store` whose ECDSA key and PQ role keys are all in the signer at `url`.
fn unit<R: RemoteSigner>(store: Mem, signer: R, fence: u64) -> Unit<R> {
    let keys = signer.pq_public_keys().unwrap();
    let address = LocalSigner::from_dev_seed(SEED).unwrap().address();
    let mut u = SafetyUnit::open_or_init(
        store,
        Fenced {
            signer,
            fence: FencingToken(fence),
            address,
        },
        0,
    )
    .unwrap();
    u.set_pq_keys(PqKeys::remote(&spec(), &keys).unwrap());
    u
}

fn info(round: u64, h: u8) -> BlockInfo {
    BlockInfo {
        hash: B256::repeat_byte(h),
        round,
        number: 100 + round,
    }
}

fn one(who: Address, k: &PqKey) -> BTreeMap<Address, Bytes> {
    BTreeMap::from([(who, k.public_key())])
}

/// What a node signs for `kind` in `round`; `v` picks one of two different messages of the round.
fn intent(kind: Kind, round: u64, v: u8) -> (Intent, Vec<u8>) {
    let payload = match kind {
        Kind::Vote => cert::vote_payload(&info(round, v), 50),
        Kind::Timeout => cert::timeout_payload(round, 50 + u64::from(v)),
        Kind::Propose | Kind::SealV1 => B256::repeat_byte(v).to_vec(),
    };
    let digest = match kind {
        Kind::Propose | Kind::SealV1 => B256::from_slice(&payload),
        Kind::Vote | Kind::Timeout => keccak256(&payload),
    };
    (Intent::new(kind, round, digest), payload)
}

/// Whether `sig` counts as `who`'s hybrid `kind` for the intent `v` of `round` (the verifier path).
fn counts(kind: Kind, round: u64, v: u8, who: Address, sig: &Signature) -> bool {
    let spec = spec();
    match kind {
        Kind::Vote => {
            let q = QuorumCert {
                proposed_block_info: info(round, v),
                signatures: vec![sig.bytes.clone()],
                gap_number: 50,
            };
            verify_qc(&spec, Family::MlDsa, &one(who, &role(1)), &q, &[who], 0.667).is_ok()
        }
        Kind::Timeout => {
            let t = TimeoutCert {
                round,
                signatures: vec![sig.bytes.clone()],
                gap_number: 50 + u64::from(v),
            };
            let ctx = TcContext {
                snapshot_candidates: 1,
                masternodes: &[who],
                threshold: 0.667,
            };
            verify_tc(&spec, Family::MlDsa, &one(who, &role(2)), &t, &ctx).is_ok()
        }
        Kind::Propose | Kind::SealV1 => {
            seal_signer(
                &spec,
                &one(who, &role(3)),
                &B256::repeat_byte(v),
                &sig.bytes,
            ) == Ok(who)
        }
    }
}

const KINDS: [Kind; 3] = [Kind::Vote, Kind::Timeout, Kind::Propose];

/// A node with no local PQ key signs hybrid votes, timeouts and seals through the remote signer,
/// each under the role key of its own domain, and the verifiers count them.
#[test]
fn a_node_with_no_local_pq_key_signs_hybrid_through_the_remote_signer() {
    let dir = signer_dir();
    let remote = client(&start_signer(dir.path()));
    assert_eq!(remote.verify_holder().unwrap(), remote_addr());
    let keys = remote.pq_public_keys().unwrap();
    assert_eq!(
        keys,
        [
            (Domain::VoteV2, role(1).public_key()),
            (Domain::TimeoutV2, role(2).public_key()),
            (Domain::SealV2, role(3).public_key()),
        ]
    );
    let mut u = unit(Mem::default(), remote, 100);
    for kind in KINDS {
        let (i, payload) = intent(kind, 9, 1);
        let sig = u.sign_payload(i, &payload, None).unwrap();
        assert_eq!(sig.bytes.len(), HYBRID_SIG, "{kind:?}");
        assert!(counts(kind, 9, 1, remote_addr(), &sig), "{kind:?}");
        // the role keys are not interchangeable: the vote is not a seal
        if kind == Kind::Vote {
            assert!(!counts(Kind::Propose, 9, 1, remote_addr(), &sig));
        }
    }
}

fn remote_addr() -> Address {
    LocalSigner::from_dev_seed(SEED).unwrap().address()
}

/// A remote signer that dies at one step of a signature: before the ECDSA half or before the
/// ML-DSA-65 half.
struct Dies {
    inner: HttpRemoteSigner,
    ecdsa: Cell<bool>,
    pq: Cell<bool>,
}

impl RemoteSigner for Dies {
    fn sign(&self, req: &SignRequest) -> Result<Signature, Refusal> {
        match self.ecdsa.replace(false) {
            true => Err(Refusal::Ambiguous("the signer process was killed")),
            false => self.inner.sign(req),
        }
    }
    fn sign_pq(&self, req: &PqSignRequest) -> Result<Bytes, Refusal> {
        match self.pq.replace(false) {
            true => Err(Refusal::Ambiguous("the signer process was killed")),
            false => self.inner.sign_pq(req),
        }
    }
    fn pq_public_keys(&self) -> Result<Vec<(Domain, Bytes)>, Refusal> {
        self.inner.pq_public_keys()
    }
}

/// The signer restart loop: kill the signer at each step of a vote, a timeout and a seal, start it again
/// on the same state and retry. The retry signs the same bytes, a second message of the round is
/// refused (for a timeout, one below its round: a timeout for a new gap is signed again), and the
/// node goes on with the next round.
#[test]
fn a_signer_restart_at_any_step_never_signs_a_round_twice_and_the_node_resumes() {
    for kind in KINDS {
        for at_pq in [false, true] {
            let dir = signer_dir();
            let url = start_signer(dir.path());
            let dies = Dies {
                inner: client(&url),
                ecdsa: Cell::new(!at_pq),
                pq: Cell::new(at_pq),
            };
            let store = Mem::default();
            let mut u = unit(store.clone(), dies, 100);
            let (i, payload) = intent(kind, 9, 1);
            assert!(
                u.sign_payload(i, &payload, None).is_err(),
                "{kind:?} {at_pq}"
            );
            // the intent is on record before any half was asked for
            assert_eq!(u.signed_up_to(kind), 9);
            // restart the signer process on the same state and socket
            start_signer(dir.path());
            let a = u.sign_payload(i, &payload, None).unwrap();
            assert!(counts(kind, 9, 1, remote_addr(), &a), "{kind:?} {at_pq}");
            assert_eq!(
                u.sign_payload(i, &payload, None).unwrap(),
                a,
                "a retry signs the same bytes"
            );
            // the node restarts too: the record is the store's, not the process's
            drop(u);
            let mut u = unit(store, client(&url), 100);
            assert_eq!(u.sign_payload(i, &payload, None).unwrap(), a);
            let (other, other_payload) = intent(kind, 9, 2);
            let second = u.sign_payload(other, &other_payload, None);
            match kind {
                Kind::Timeout => {
                    let (low, low_payload) = intent(kind, 8, 2);
                    assert!(matches!(
                        u.sign_payload(low, &low_payload, None),
                        Err(UnitError::Refused(_))
                    ));
                }
                _ => assert!(matches!(second, Err(UnitError::Refused(_))), "{kind:?}"),
            }
            let (next, next_payload) = intent(kind, 10, 1);
            let n = u.sign_payload(next, &next_payload, None).unwrap();
            assert!(counts(kind, 10, 1, remote_addr(), &n), "{kind:?} {at_pq}");
        }
    }
}

/// One fence for both halves: once a holder with a higher fence signed, the older holder gets
/// neither half, also from a restarted signer.
#[test]
fn a_stale_fence_gets_neither_half() {
    let dir = signer_dir();
    let url = start_signer(dir.path());
    let mut newer = unit(Mem::default(), client(&url), 200);
    let (i, payload) = intent(Kind::Vote, 9, 1);
    newer.sign_payload(i, &payload, None).unwrap();
    start_signer(dir.path());
    let mut older = unit(Mem::default(), client(&url), 100);
    let e = older.sign_payload(i, &payload, None).unwrap_err();
    assert!(e.to_string().contains("stale fencing token"), "{e}");
    let m = xone_consensus::v2::hybrid::message(Domain::VoteV2, &spec(), &payload);
    let e = client(&url)
        .sign_pq(&PqSignRequest {
            domain: Domain::VoteV2,
            message: m.into(),
            fence: FencingToken(100),
        })
        .unwrap_err();
    assert!(matches!(e, Refusal::StaleFence { .. }), "{e}");
}

/// A node that was given other public keys than the signer holds refuses the remote answer: a
/// signature counts only under the key the node checks it against.
#[test]
fn a_remote_answer_under_another_key_is_refused() {
    let dir = signer_dir();
    let remote = client(&start_signer(dir.path()));
    let address = remote_addr();
    let mut u = SafetyUnit::open_or_init(
        Mem::default(),
        Fenced {
            signer: remote,
            fence: FencingToken(100),
            address,
        },
        0,
    )
    .unwrap();
    let wrong = |i: u8| PqKey::remote(role(i).public_key()).unwrap();
    u.set_pq_keys(PqKeys::new(&spec(), wrong(4), wrong(5), wrong(6)).unwrap());
    let (i, payload) = intent(Kind::Vote, 9, 1);
    let e = u.sign_payload(i, &payload, None).unwrap_err();
    assert!(e.to_string().contains("does not verify"), "{e}");
}

/// The remote list must name all three roles with ML-DSA-65 keys, a named network takes none, a
/// local ECDSA key has no remote half, and the reference signer serves only keys it holds.
#[test]
fn remote_role_keys_are_complete_devnet_only_and_need_a_remote_backend() {
    let all = [
        (Domain::VoteV2, role(1).public_key()),
        (Domain::TimeoutV2, role(2).public_key()),
        (Domain::SealV2, role(3).public_key()),
    ];
    assert!(PqKeys::remote(&spec(), &all).is_ok());
    let e = PqKeys::remote(&spec(), &all[..2]).unwrap_err();
    assert!(e.contains("xone/seal-v2"), "{e}");
    let mut short = all.clone();
    short[0].1 = Bytes::from_static(&[1, 2, 3]);
    assert!(PqKeys::remote(&spec(), &short).is_err());
    for n in [Network::Mainnet, Network::Apothem, Network::Devnet] {
        assert!(PqKeys::remote(&n.spec(), &all).is_err(), "{n:?}");
    }
    let mut local =
        SafetyUnit::open_or_init(Mem::default(), LocalSigner::from_dev_seed(SEED).unwrap(), 0)
            .unwrap();
    local.set_pq_keys(PqKeys::remote(&spec(), &all).unwrap());
    let (i, payload) = intent(Kind::Vote, 9, 1);
    let e = local.sign_payload(i, &payload, None).unwrap_err();
    assert!(e.to_string().contains("holds no ML-DSA-65 role key"), "{e}");
    let remote = PqKey::remote(role(1).public_key()).unwrap();
    assert!(remote.sign(b"m").is_err());
    assert!(RoleKeys::new(remote, role(2), role(3)).is_err());
}
