//! The `producer` service: builds, seals and sends the blocks of one validator, and drives the V2
//! BFT step machine for it. It runs only with `--mine`, an explicit keystore and password file (or a remote
//! signer), and on chain id 50 (mainnet) only with the `--mine.mainnet` acknowledgement. Every chain signs behind the ADR-010
//! quiet window of its chainspec (`ChainSpec::quiet_window`), fed by the sightings of our key in votes, timeouts and headers.
//!
//! One std thread polls the chain head every 50 ms. Everything that signs goes through the safety unit
//! (`xone_consensus::unit`): the validator key is moved into it at start. The pure rules are in
//! `xone_builder::producer`; this file reads the chain and the clock, executes the transactions
//! (`xone_executor::execute_unsealed`), imports the sealed block through `Core::import_built` (the full header check,
//! then the outcome it built is committed, not executed again) and sends it.
//!
//! Crash safety: the block to be signed is written to `producer/pending.rlp` before the unit signs it, so a
//! restart that finds the signature in the record signs the same bytes again and sends the same block (the
//! signer is deterministic). The highest QC and TC are written to `producer/syncinfo.rlp` as the machine asks
//! (`Effect::Store`) and fed back at start.
//!
//! ponytail: the producer builds on the head of the chain only (the node executes no side branches yet), the
//! M2 co-signature of another masternode's V1 block and the V1 checkpoint M2 tokens of more than one
//! masternode (Go's `math/rand` source) are not wired, and execution is not interruptible inside one block
//! (a stop is honoured between transactions, between phases and while waiting for a slot).

use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        mpsc::Receiver,
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use alloy_primitives::{Address, Bytes, B256};
use alloy_rlp::{Decodable, Encodable};
use xone_builder::{
    producer::{
        build::{assemble, select_counted, Cand, Commit, Params, Roots, Skipped},
        gaslimit, schedule, seal_v1, seal_v2, signtx, timing,
    },
    txpool::{special::Authority, PoolTx, Trc21Fees},
};
use xone_chainspec::ChainSpec;
use xone_consensus::{
    unit::{Authorized, Backend, Fenced, SafetyUnit, Sealer, UnitError},
    v1::{
        checkpoint::addresses,
        penalty::{penalties_v1, penalty_era, scan_blocks, PenaltyEra},
        turn,
    },
    v2::{
        self,
        bft::{drive::drive, Bft, Chain, Config as BftConfig, EpochFacts, Event, HeaderFacts},
        cert::{timeout_digest, vote_digest, Scheme, Secp},
        epoch_switch, gap_snapshot,
        safety::{Fence, Kind},
    },
    verify::{Body, Context, SizeBudget},
};
use xone_db::Durability;
use xone_executor::{execute_unsealed, BlockOutcome, ExecError};
use xone_net::eth::{BftMessage, Block, Message, NewBlock};
use xone_net::{peers::Peers, rlpx::PeerId};
use xone_primitives::{Header, Signature, SyncInfo};
use xone_signer::remote::{HttpRemoteSigner, RemoteSigner, TlsOptions};
use xone_signer::LocalSigner;
use xone_sync::{
    chain::{insert::Outcome, ChainRead},
    store::Store,
};

use super::{
    chain::Progress,
    core::{now, Core, Dyn},
    hist::{HistInner, Stored},
    pool::PoolShared,
    safety_file::FileSafety,
    to_wire,
};
use crate::observe::metrics::Tallies;
use crate::{
    lifecycle::{Service, ServiceError},
    Config,
};

/// The miner's static gas ceiling, read on a chain that has a `DynamicGasLimitBlock` row: geth's default
/// `GasCeil` (`miner/miner.go:70`), the value the geth validators of such a chain build with.
/// The gas ceiling without `--miner.gaslimit`: geth's default.
/// Shared producer gas ceiling and floor, updated through admin RPC.
#[derive(Debug)]
pub struct GasTargets {
    ceil: std::sync::atomic::AtomicU64,
    /// 0 means unset: the ceiling is the target.
    floor: std::sync::atomic::AtomicU64,
}

impl GasTargets {
    pub fn new(ceil: u64, floor: Option<u64>) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            ceil: std::sync::atomic::AtomicU64::new(ceil),
            floor: std::sync::atomic::AtomicU64::new(floor.unwrap_or(0)),
        })
    }

    pub fn ceil(&self) -> u64 {
        self.ceil.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn floor(&self) -> Option<u64> {
        match self.floor.load(std::sync::atomic::Ordering::Relaxed) {
            0 => None,
            f => Some(f),
        }
    }

    /// The desired limit from the DynamicGasLimitBlock row: the floor when set, else the ceiling.
    pub fn desired(&self) -> u64 {
        self.floor()
            .map_or_else(|| self.ceil(), |f| f.min(self.ceil()))
    }

    pub fn set_floor(&self, floor: u64) -> Result<u64, String> {
        const MIN: u64 = 5_000;
        const MAX: u64 = gaslimit::XDC_BLOCK_GAS_LIMIT;
        if !(MIN..=MAX).contains(&floor) {
            return Err(
                "outside the XDC gas limit bounds 5000 (geth MinGasLimit) to 420000000 (XDCBlockGasLimit)"
                    .into(),
            );
        }
        let ceil = self.ceil();
        if floor > ceil {
            return Err("the gas floor must not exceed the gas ceiling".into());
        }
        self.floor
            .store(floor, std::sync::atomic::Ordering::Relaxed);
        Ok(self.desired())
    }

    pub fn set_ceil(&self, ceil: u64) -> Result<u64, String> {
        const MIN: u64 = 5_000;
        const MAX: u64 = gaslimit::XDC_BLOCK_GAS_LIMIT;
        if !(MIN..=MAX).contains(&ceil) {
            return Err(
                "outside the XDC gas limit bounds 5000 (geth MinGasLimit) to 420000000 (XDCBlockGasLimit)"
                    .into(),
            );
        }
        if self.floor().is_some_and(|f| f > ceil) {
            return Err("the gas floor must not exceed the gas ceiling".into());
        }
        self.ceil.store(ceil, std::sync::atomic::Ordering::Relaxed);
        Ok(ceil)
    }
}

/// Outcome of a runtime signing identity transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerSwapOutcome {
    pub active: bool,
    pub signer: Option<Address>,
    pub previous_signer: Option<Address>,
    pub quiet_window: u32,
}

/// A key loaded for a swap: the signer, its remote client and whether that answered.
type Loaded = (ProdSigner, Option<HttpRemoteSigner>, bool);

/// A signer command waits in the queue; the producer takes it, or the caller withdraws it after
/// [`SWAP_REPLY_WAIT`]. Only one of the two wins, so a reply of "withdrawn" means it never runs.
const QUEUED: u8 = 0;
const TAKEN: u8 = 1;
const WITHDRAWN: u8 = 2;

/// How long a signer command waits in the queue before the caller withdraws it.
const SWAP_REPLY_WAIT: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(15)
};

/// The producer takes a queued command; `false` when the caller withdrew it.
fn take_cmd(state: &AtomicU8) -> bool {
    state
        .compare_exchange(QUEUED, TAKEN, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
}

pub(crate) enum SignerCmd {
    Set {
        /// Loaded by the caller (keystore decrypt, remote signer probes), never on the producer
        /// thread: a slow remote signer cannot stall votes and seals.
        loaded: Box<Loaded>,
        /// `--handover` of `signer set-identity`: the first wait in seconds.
        handover: Option<u64>,
        reply: std::sync::mpsc::SyncSender<Result<SignerSwapOutcome, String>>,
        state: Arc<AtomicU8>,
    },
    Clear {
        reply: std::sync::mpsc::SyncSender<Result<SignerSwapOutcome, String>>,
        state: Arc<AtomicU8>,
    },
}

/// What loading a run-time signer needs from the config.
#[derive(Clone, Default)]
pub(crate) struct SignerLoad {
    remote_timeout_ms: u64,
    remote_retries: u32,
    tls: xone_signer::remote::TlsOptions,
    /// A swap this node refuses whatever the key ([`static_refusal`]): checked before the key is loaded.
    refused: Option<&'static str>,
}

/// The swap refusals that do not depend on the key or the producer's state. The producer checks them
/// again; the caller checks them first, so a refused call decrypts no keystore and probes no remote signer.
fn static_refusal(shadow: bool, chain_id: u64, solo: bool) -> Option<&'static str> {
    if shadow {
        Some("runtime signer switch is refused with --mine.shadow")
    } else if chain_id == 50 && !solo {
        Some("runtime signer switch is refused on mainnet")
    } else {
        None
    }
}

/// Remote-signer client options from the config: timeout in ms (default 2000), retries
/// (default 2) and TLS. Boot ([`plan`]) and a runtime swap ([`SignerLoad::of`]) both read them here.
fn remote_opts(cfg: &Config) -> (u64, u32, TlsOptions) {
    (
        cfg.mining.signer_timeout_ms.unwrap_or(2000),
        cfg.mining
            .signer_retries
            .unwrap_or(2)
            .try_into()
            .unwrap_or(u32::MAX),
        TlsOptions {
            ca_path: cfg.mining.signer_tls_ca.clone(),
            cert_path: cfg.mining.signer_tls_cert.clone(),
            key_path: cfg.mining.signer_tls_key.clone(),
            key_password_path: cfg.mining.signer_tls_key_password.clone(),
            allow_http: cfg.mining.signer_allow_http,
            token_path: cfg.mining.signer_token_file.clone(),
            // `Config::validate` already refused a bad version at start; if one got here, the
            // strictest policy fails closed rather than weaken the channel
            policy: cfg
                .signer_tls_policy()
                .unwrap_or(xone_signer::remote::Policy::PqOnly),
        },
    )
}

impl SignerLoad {
    fn of(cfg: &Config, refused: Option<&'static str>) -> Self {
        let (remote_timeout_ms, remote_retries, tls) = remote_opts(cfg);
        Self {
            refused,
            remote_timeout_ms,
            remote_retries,
            tls,
        }
    }
}

/// Operator pause and runtime signer control for block production.
/// Distinct from [`ProducerService::stop`], which tears the service down. History and the safety
/// record are never deleted.
pub struct MiningCtl {
    /// Active validator address (`None` when in follower/standby mode).
    signer: std::sync::Mutex<Option<Address>>,
    paused: AtomicBool,
    /// The ADR-010 quiet-window fence is open (updated by the producer tick).
    fence_open: AtomicBool,
    /// An unexplained sighting of our key is holding the fence closed.
    doppelganger: AtomicBool,
    /// The safety unit is still able to sign.
    signer_ok: AtomicBool,
    gate: crate::diskguard::ImportGate,
    cmd_tx: std::sync::Mutex<Option<(std::sync::mpsc::Sender<SignerCmd>, SignerLoad)>>,
}

impl MiningCtl {
    pub fn new(
        signer: Option<Address>,
        gate: crate::diskguard::ImportGate,
    ) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            signer: std::sync::Mutex::new(signer),
            paused: AtomicBool::new(false),
            fence_open: AtomicBool::new(false),
            doppelganger: AtomicBool::new(false),
            signer_ok: AtomicBool::new(signer.is_some()),
            gate,
            cmd_tx: std::sync::Mutex::new(None),
        })
    }

    pub(crate) fn attach_cmd_tx(&self, tx: std::sync::mpsc::Sender<SignerCmd>, load: SignerLoad) {
        *self.cmd_tx.lock().unwrap_or_else(|e| e.into_inner()) = Some((tx, load));
    }

    fn cmd_tx(&self) -> Result<(std::sync::mpsc::Sender<SignerCmd>, SignerLoad), String> {
        self.cmd_tx
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| {
                "producer runtime signer control is not available on this node".to_owned()
            })
    }

    /// The real outcome of a queued command. One the producer has not taken within
    /// [`SWAP_REPLY_WAIT`] is withdrawn and never runs; one it took is waited for.
    fn wait_reply(
        rx: &std::sync::mpsc::Receiver<Result<SignerSwapOutcome, String>>,
        state: &AtomicU8,
    ) -> Result<SignerSwapOutcome, String> {
        let stopped = |_| "producer service stopped".to_owned();
        match rx.recv_timeout(SWAP_REPLY_WAIT) {
            Ok(r) => r,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => Err(stopped(())),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                if state
                    .compare_exchange(QUEUED, WITHDRAWN, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
                {
                    Err("timed out waiting for the producer; the command was withdrawn and not applied".to_owned())
                } else {
                    rx.recv().map_err(|_| stopped(()))?
                }
            }
        }
    }

    pub(crate) fn set_active_signer(
        &self,
        addr: Option<Address>,
        fence_open: bool,
        signer_ok: bool,
    ) {
        // the operator pause (`miner_stop`) is kept: a swap or clear never resumes production
        *self.signer.lock().unwrap_or_else(|e| e.into_inner()) = addr;
        self.fence_open
            .store(fence_open, std::sync::atomic::Ordering::SeqCst);
        self.doppelganger
            .store(false, std::sync::atomic::Ordering::SeqCst);
        self.signer_ok
            .store(signer_ok, std::sync::atomic::Ordering::SeqCst);
    }

    /// Hot-swap the active signing identity on a running node.
    pub fn set_signer(
        &self,
        source: String,
        password_or_file: Option<String>,
        handover: Option<u64>,
    ) -> Result<SignerSwapOutcome, String> {
        let (tx, load) = self.cmd_tx()?;
        if let Some(why) = load.refused {
            return Err(why.to_owned());
        }
        let loaded = load_runtime_signer(&source, password_or_file.as_deref(), &load)?;
        let (reply, rx) = std::sync::mpsc::sync_channel(1);
        let state = Arc::new(AtomicU8::new(QUEUED));
        tx.send(SignerCmd::Set {
            loaded: Box::new(loaded),
            handover,
            reply,
            state: state.clone(),
        })
        .map_err(|_| "producer service stopped".to_owned())?;
        Self::wait_reply(&rx, &state)
    }

    /// Clear the active signing identity and drop to follower mode without restart.
    pub fn clear_signer(&self) -> Result<SignerSwapOutcome, String> {
        let (tx, _) = self.cmd_tx()?;
        let (reply, rx) = std::sync::mpsc::sync_channel(1);
        let state = Arc::new(AtomicU8::new(QUEUED));
        tx.send(SignerCmd::Clear {
            reply,
            state: state.clone(),
        })
        .map_err(|_| "producer service stopped".to_owned())?;
        Self::wait_reply(&rx, &state)
    }

    /// `admin_pauseBlockProcessing` / `admin_resumeBlockProcessing`: the import gate's
    /// pause bit.
    pub fn set_processing_paused(&self, on: bool) {
        self.gate.slot(crate::diskguard::PAUSE_SLOT).set(on);
    }
    pub fn processing_paused(&self) -> bool {
        self.gate.paused()
    }
    pub fn paused(&self) -> bool {
        self.paused.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The configured validator address, paused or not.
    pub fn signer(&self) -> Option<Address> {
        *self.signer.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The coinbase while this node is actually producing (not paused).
    pub fn coinbase(&self) -> Option<Address> {
        let s = self.signer();
        if s.is_some() && !self.paused() {
            s
        } else {
            None
        }
    }

    pub fn signing(&self) -> bool {
        self.coinbase().is_some()
    }

    pub fn report(&self, fence_open: bool, doppelganger: bool, signer_ok: bool) {
        self.fence_open
            .store(fence_open, std::sync::atomic::Ordering::SeqCst);
        self.doppelganger
            .store(doppelganger, std::sync::atomic::Ordering::SeqCst);
        self.signer_ok
            .store(signer_ok, std::sync::atomic::Ordering::SeqCst);
    }

    /// Stop new proposals and votes. The safety record and history stay on disk.
    pub fn stop(&self) -> Result<bool, String> {
        if self.signer().is_none() {
            return Err("mining is not configured".into());
        }
        self.paused.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(true)
    }

    /// Resume production after rechecking the disk gate, signer health, quiet window, and doppelganger fence.
    pub fn start(&self) -> Result<bool, String> {
        if self.signer().is_none() {
            return Err("mining is not configured".into());
        }
        if self.gate.stopped() {
            return Err("disk low: block production paused".into());
        }
        if !self.signer_ok.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("signer is not healthy".into());
        }
        if self.doppelganger.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("doppelganger protection is active".into());
        }
        if !self.fence_open.load(std::sync::atomic::Ordering::SeqCst) {
            return Err("quiet window has not passed".into());
        }
        self.paused
            .store(false, std::sync::atomic::Ordering::SeqCst);
        Ok(true)
    }
}

/// Live BFT vote and timeout pool sizes for `XDPoS_getLatestPoolStatus`.
#[derive(Default)]
pub struct BftPool {
    votes: std::sync::atomic::AtomicU64,
    timeouts: std::sync::atomic::AtomicU64,
    round: std::sync::atomic::AtomicU64,
    /// Best-effort last-seen signing observations.
    liveness: std::sync::Mutex<xone_consensus::v2::liveness::Book>,
}

impl BftPool {
    pub fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self::default())
    }

    pub fn publish(&self, votes: usize, timeouts: usize, round: u64) {
        self.votes
            .store(votes as u64, std::sync::atomic::Ordering::Relaxed);
        self.timeouts
            .store(timeouts as u64, std::sync::atomic::Ordering::Relaxed);
        self.round
            .store(round, std::sync::atomic::Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.votes.load(std::sync::atomic::Ordering::Relaxed),
            self.timeouts.load(std::sync::atomic::Ordering::Relaxed),
            self.round.load(std::sync::atomic::Ordering::Relaxed),
        )
    }

    /// Record a vote, timeout, or header sighting. `source` is a kind, never a peer identity.
    pub fn observe(
        &self,
        address: alloy_primitives::Address,
        message: &'static str,
        round: u64,
        source: &'static str,
    ) {
        self.liveness
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .observe(address, message, round, source);
    }

    pub fn liveness(&self) -> Vec<xone_consensus::v2::liveness::Observation> {
        self.liveness
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .snapshot()
    }
}

const TICK: Duration = Duration::from_millis(50);

/// Why `--mine` is refused.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProducerError {
    /// Chain 50 needs the explicit `--mine.mainnet` acknowledgement (owner decision, 2026-12-07).
    #[error("--mine is refused on chain id {0} without --mine.mainnet: set it to acknowledge real block production on XDC mainnet")]
    PublicNetwork(u64),
    #[error("--mine needs --keystore: no key is picked up from the datadir")]
    NoKeystore,
    #[error("--mine needs --password, a file that holds the keystore password")]
    NoPassword,
    #[error("--mine with --signer.remote needs --signer.address")]
    NoSignerAddress,
    #[error("--signer.remote cannot be used with --keystore or --password")]
    RemoteAndKeystore,
    #[error("{0}")]
    BadRemote(String),
    #[error("{0}")]
    PqKey(String),
    #[error("--miner.coldstart is refused on chain id {0}: it is for private networks (ADR-010 section 16)")]
    ColdStartPublic(u64),
    #[error("--miner.quietwindow {have} is below the {min} s quiet window of this network (ADR-010 section 8): it can only be raised")]
    QuietWindowLowered { have: u64, min: u64 },
}

/// Local keystore files or a remote signer URL, after the `--mine` checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Custody {
    Local {
        keystore: PathBuf,
        password: PathBuf,
    },
    Remote {
        url: String,
        address: Address,
        timeout: std::time::Duration,
        retries: u32,
        tls: TlsOptions,
    },
}

/// The files or remote signer of a producer, after the checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub custody: Custody,
}

/// The first wait of a planned key handover, when it is below the quiet window `quiet`; `None` keeps
/// the default. A value at or above the window is no handover. A `--dev` key has no window to lower.
pub fn handover_first(asked: Option<u64>, quiet: u32) -> Option<u32> {
    let first = u32::try_from(asked?).unwrap_or(u32::MAX);
    (first < quiet).then_some(first)
}

/// The log line for a handover wait below the default: loud on purpose.
pub fn handover_warning(first: u32, quiet: u32) -> String {
    format!(
        "WARNING: HANDOVER MODE: the signing quiet window is {first} s, below the {quiet} s default (ADR-010). \
         Use it only for a planned key move and stop the old signer first. A signature of our key seen from \
         any other peer closes the fence for the full {quiet} s."
    )
}

/// on a node without `--mine`, `--keystore` and `--password` load nothing; the key is never
/// decrypted. Each such flag gets one startup note, so an operator does not keep key material and a
/// plaintext password next to a follower without knowing it is unused. On Unix the mode of each path
/// is read with a stat (nothing is opened or read): a password or keystore file that the group or
/// others can access, or a keystore directory wider than 0700, gets a louder note with the fix.
/// Nothing here refuses the start; a refused `--mine` is still checked in [`plan`].
pub fn unused_key_notes(cfg: &Config) -> Vec<String> {
    if cfg.mining.mine || cfg.mining.shadow {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (flag, path) in [
        ("--keystore", cfg.mining.keystore.as_deref()),
        ("--password", cfg.mining.password_file.as_deref()),
    ] {
        let Some(path) = path else { continue };
        out.push(format!(
            "WARNING: {flag} {} is set but --mine is not: the key is not loaded on this node. \
             If you do not intend to produce blocks, remove {flag} and move the key material off this host.",
            path.display()
        ));
        #[cfg(unix)]
        if let Some(note) = loose_key_path(flag, path) {
            out.push(note);
        }
    }
    out
}

/// the mode of `path` (following symlinks); `Some(note)` when the group or others can reach
/// it (any bit in 0o077). The path is only stat'ed, never opened, so a FIFO or a device given by
/// mistake cannot block a follower's start, and the content is never read.
#[cfg(unix)]
fn loose_key_path(flag: &str, path: &std::path::Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let md = std::fs::metadata(path).ok()?;
    let mode = md.permissions().mode() & 0o7777;
    if mode & 0o077 == 0 {
        return None;
    }
    let fix = if md.is_dir() {
        "chmod 700"
    } else {
        "chmod 600"
    };
    Some(format!(
        "WARNING: {flag} {} has mode {mode:o}: users other than its owner can reach it; run {fix} on it, \
         or delete it if this node never produces blocks",
        path.display()
    ))
}

/// The checks of `--mine`, in order: the network, local files or a remote signer, the quiet window.
pub fn plan(cfg: &Config, spec: &ChainSpec) -> Result<Plan, ProducerError> {
    let chain_id = spec.chain_id;
    // `--mine.shadow` signs nothing that leaves the node, so chain 50 is open to it; real signing
    // needs the `--mine.mainnet` acknowledgement, then every check below
    if chain_id == 50 && !cfg.mining.shadow && !cfg.mining.mainnet {
        return Err(ProducerError::PublicNetwork(chain_id));
    }
    if cfg.mining.cold_start && matches!(chain_id, 50 | 51) {
        return Err(ProducerError::ColdStartPublic(chain_id));
    }
    let min = spec.quiet_window();
    let have = cfg.mining.quiet_window.unwrap_or(min);
    if have < min {
        return Err(ProducerError::QuietWindowLowered { have, min });
    }
    if let Some(f) = cfg.mining.pq_key.as_deref() {
        pq_key_allowed(spec, cfg.mining.password_file.is_some())
            .map_err(|why| ProducerError::PqKey(format!("--mine.pq-key {}: {why}", f.display())))?;
    }
    let remote = cfg.mining.signer_remote.as_deref();
    let has_local = cfg.mining.keystore.is_some() || cfg.mining.password_file.is_some();
    if let Some(url) = remote {
        // `plan` is public: do not rely on the caller having run `Config::validate`
        cfg.signer_tls_policy().map_err(ProducerError::BadRemote)?;
        if has_local {
            return Err(ProducerError::RemoteAndKeystore);
        }
        // the config check cannot see a chain id that comes from --override.genesis; the spec can
        if cfg.mining.signer_allow_http && matches!(chain_id, 1 | 50) {
            return Err(ProducerError::BadRemote(format!(
                "--signer.allow-http is refused on chain id {chain_id}: use https:// or a loopback http:// URL"
            )));
        }
        let address = cfg
            .mining
            .signer_address
            .as_deref()
            .ok_or(ProducerError::NoSignerAddress)?
            .parse()
            .map_err(|_| ProducerError::BadRemote("--signer.address is not an address".into()))?;
        let (timeout_ms, retries, tls) = remote_opts(cfg);
        // validate the URL and TLS files now so a bad flag fails before the database is opened
        HttpRemoteSigner::with_tls(url, std::time::Duration::from_millis(1), 0, None, &tls)
            .map_err(ProducerError::BadRemote)?;
        let timeout = std::time::Duration::from_millis(timeout_ms);
        return Ok(Plan {
            custody: Custody::Remote {
                url: url.to_string(),
                address,
                timeout,
                retries,
                tls,
            },
        });
    }
    let keystore = cfg
        .mining
        .keystore
        .clone()
        .ok_or(ProducerError::NoKeystore)?;
    let password = cfg
        .mining
        .password_file
        .clone()
        .ok_or(ProducerError::NoPassword)?;
    Ok(Plan {
        custody: Custody::Local { keystore, password },
    })
}

/// `--mine.pq-key` (devnet only): refused on chain ids 50 and 51, without the `pq-devnet` build
/// feature, on a chain spec without `pq_devnet`, and without `--password` (the PQ keystores share it).
pub fn pq_key_allowed(spec: &ChainSpec, has_password: bool) -> Result<(), String> {
    if matches!(spec.chain_id, 50 | 51) {
        return Err(format!("refused on chain id {}", spec.chain_id));
    }
    if !cfg!(feature = "pq-devnet") {
        return Err("this build has no pq-devnet feature".into());
    }
    if !spec.pq_devnet() {
        return Err("the chain spec does not set pqDevnet".into());
    }
    if !has_password {
        return Err("needs --password, the password of the PQ keystores".into());
    }
    Ok(())
}

/// `--mine.pq-key FILE` (devnet only): the ML-DSA-65 keystores of the three registry roles,
/// `FILE` = `<prefix>-seal.json` and its siblings `<prefix>-vote.json` and `<prefix>-timeout.json`
/// (0600 each, the `--password` password), go into the safety unit, which then signs hybrid in each
/// epoch whose registry holds our key. Errors name a file, never a key.
///
/// Without `--mine.pq-key`, a `--signer.remote` that lists ML-DSA-65 role keys
/// (`/v1/pqPublicKeys`) signs the PQ half too, under the same fence ([`load_remote_pq_keys`]).
#[cfg(feature = "pq-devnet")]
fn load_pq_keys(
    cfg: &Config,
    spec: &ChainSpec,
    unit: &mut Unit,
    remote: Option<(&impl RemoteSigner, &str)>,
) -> Result<(), String> {
    use xone_consensus::v2::hybrid::{PqKey, PqKeys};
    let Some(seal) = cfg.mining.pq_key.as_deref() else {
        return match remote {
            Some((r, url)) => load_remote_pq_keys(spec, r, url, unit),
            None => Ok(()),
        };
    };
    let pw = cfg.mining.password_file.as_deref().unwrap_or(Path::new(""));
    pq_key_allowed(spec, cfg.mining.password_file.is_some())?;
    let prefix = seal
        .to_str()
        .and_then(|f| f.strip_suffix("-seal.json"))
        .ok_or_else(|| {
            format!(
                "--mine.pq-key {}: not a <prefix>-seal.json file",
                seal.display()
            )
        })?;
    let pw = xone_signer::local_keystore::read_password_file(pw)
        .map_err(|e| format!("--password: {e}"))?;
    let open = |role: &str| PqKey::open(Path::new(&format!("{prefix}-{role}.json")), &pw);
    let keys = PqKeys::new(spec, open("vote")?, open("timeout")?, open("seal")?)
        .ok_or_else(|| {
            format!(
                "--mine.pq-key {}: the chain spec does not set pqDevnet, or a role key is not of the chain's PQ consensus pair (scheme id {:#06x})",
                seal.display(),
                spec.pq_consensus_id()
            )
        })?;
    unit.set_pq_keys(keys);
    Ok(())
}

/// `--mine.pq-key <prefix>-seal.json` (devnet only): the SLH-DSA-SHA2-128s backup key
/// `<prefix>-backup.json` beside the role keys (`xone network init --pq --pq-backup`; 0600, the
/// `--password` password), if that file exists. It signs this masternode's votes and timeouts from
/// the epoch of `pqBackupSwitchBlock` on, when the registry holds its commitment. A chain with
/// the switch row and no backup file is started with a warning: after the switch no vote of this
/// masternode counts. Errors name the file, never the key.
#[cfg(feature = "pq-devnet")]
fn load_pq_backup_key(cfg: &Config, spec: &ChainSpec, unit: &mut Unit) -> Result<(), String> {
    let Some(prefix) = cfg
        .mining
        .pq_key
        .as_deref()
        .and_then(Path::to_str)
        .and_then(|f| f.strip_suffix("-seal.json"))
    else {
        return Ok(());
    };
    let file = std::path::PathBuf::from(format!("{prefix}-backup.json"));
    if !file.is_file() {
        if matches!(
            spec.pq_backup_switch_block,
            xone_chainspec::ForkBlock::At(_)
        ) {
            say(format!(
                "no SLH-DSA backup key {}: from pqBackupSwitchBlock no vote or timeout of this masternode counts",
                file.display()
            ));
        }
        return Ok(());
    }
    let pw = cfg.mining.password_file.as_deref().unwrap_or(Path::new(""));
    let pw = xone_signer::local_keystore::read_password_file(pw)
        .map_err(|e| format!("--password: {e}"))?;
    unit.set_pq_backup_key(xone_consensus::v2::hybrid::BackupKey::open(&file, &pw)?);
    say(format!(
        "SLH-DSA backup key {}: signs votes and timeouts from pqBackupSwitchBlock",
        file.display()
    ));
    Ok(())
}

/// Devnet only: the ML-DSA-65 role keys that `--signer.remote` holds. Nothing on chain ids 50 and 51
/// or on a chain spec without `pqDevnet`, and nothing for a signer that lists no PQ keys (HTTP
/// 404 or an empty list): the node then signs as today. A list that is unreadable or misses a
/// role stops the start, so a node whose signer should hold PQ keys never falls back to
/// classical-only signing in silence.
#[cfg(feature = "pq-devnet")]
fn load_remote_pq_keys(
    spec: &ChainSpec,
    remote: &impl RemoteSigner,
    url: &str,
    unit: &mut Unit,
) -> Result<(), String> {
    if let Some(keys) = remote_pq_keys(spec, remote, url)? {
        say(format!(
            "remote signer at {url} holds the ML-DSA-65 vote, timeout and seal keys; hybrid signatures are made there"
        ));
        unit.set_pq_keys(keys);
    } else if let Some(w) = remote_pq_fallback_warning(spec, url) {
        say(w);
    }
    Ok(())
}

/// The warning for a PQ devnet whose remote signer lists no ML-DSA-65 role keys (HTTP 404 or an
/// empty list): the node signs classical-only, and in an epoch whose registry holds its key its
/// votes and timeouts lack the PQ half and do not count. `None` where the node never reads the list
/// (chain ids 50 and 51, a chain spec without `pqDevnet`).
#[cfg(feature = "pq-devnet")]
fn remote_pq_fallback_warning(spec: &ChainSpec, url: &str) -> Option<String> {
    (spec.pq_devnet() && !matches!(spec.chain_id, 50 | 51)).then(|| {
        format!(
            "remote signer at {url} lists no ML-DSA-65 role keys: this masternode signs classical-only, and in an epoch whose role-key registry holds its key its votes and timeouts do not count"
        )
    })
}

/// The decision of [`load_remote_pq_keys`]: `None` when the node signs as today.
#[cfg(feature = "pq-devnet")]
fn remote_pq_keys(
    spec: &ChainSpec,
    remote: &impl RemoteSigner,
    url: &str,
) -> Result<Option<xone_consensus::v2::hybrid::PqKeys>, String> {
    if matches!(spec.chain_id, 50 | 51) || !spec.pq_devnet() {
        return Ok(None);
    }
    let keys = remote
        .pq_public_keys()
        .map_err(|e| format!("--signer.remote {url}: ML-DSA-65 role keys: {e}"))?;
    if keys.is_empty() {
        return Ok(None);
    }
    xone_consensus::v2::hybrid::PqKeys::remote(spec, &keys)
        .map(Some)
        .map_err(|e| format!("--signer.remote {url}: {e}"))
}

/// `--mine.pq-profile-key FILE` (lab only, `pq-profiles-lab`): the keystore file of the key that signs under
/// the post-quantum signature profile row of the chain spec, opened with the `--password` password (the one that
/// opens the mining key; never logged). The leaf log is `pq-leaf.log` in the directory of the safety record. A chain with a profile row needs the flag, and the flag needs a chain with a profile row. A remote
/// signer is refused by the unit.
#[cfg(feature = "pq-profiles-lab")]
fn load_profile_signer(cfg: &Config, spec: &Arc<ChainSpec>, unit: &mut Unit) -> Result<(), String> {
    use xone_consensus::v2::profile_sign::{
        key_from_secret, key_from_secret_cached, ProfileSigner,
    };
    let Some(p) = spec.pq_profile() else {
        return match cfg.mining.pq_profile_key.as_deref() {
            None => Ok(()),
            Some(_) => {
                Err("--mine.pq-profile-key: the chain spec has no signature profile row".into())
            }
        };
    };
    let file =
        cfg.mining.pq_profile_key.as_deref().ok_or(
            "the chain spec has a signature profile row: --mine needs --mine.pq-profile-key",
        )?;
    let pw = cfg
        .mining
        .password_file
        .as_deref()
        .ok_or("--mine.pq-profile-key needs --password")?;
    let pw = xone_signer::local_keystore::read_password_file(pw)
        .map_err(|e| format!("--password: {e}"))?;
    // beside the safety record of this key, as `open_boot_unit` places it
    let safety_dir = if cfg.mining.shadow {
        cfg.datadir.join("xone").join("safety-shadow")
    } else {
        record_dir(&super::safety_file::dir(&cfg.datadir), unit.address())?
    };
    // one keystore file per key set of the row, comma-separated; each key is matched to its
    // key set by its public key. ponytail: a path with a comma cannot be named; a repeated flag if needed.
    let mut signer: Option<ProfileSigner> = None;
    for file in file.to_string_lossy().split(',').map(Path::new) {
        let json = xone_signer::read_secret_file(file, 64 * 1024)
            .map_err(|e| format!("--mine.pq-profile-key {}: {e}", file.display()))?;
        // a leanXMSS tree cache beside the file (`pq-profile-key.cache`, written by `xone pq
        // profile-keygen`) opens the key without hashing every one-time key of its range again
        let cache_file = file.with_extension("cache");
        let key = if cache_file.is_file() {
            let cache = std::fs::read(&cache_file)
                .map_err(|e| format!("--mine.pq-profile-key {}: {e}", cache_file.display()))?;
            let label = xone_signer::pq_keystore::stored_public_key(&json)
                .map_err(|e| format!("--mine.pq-profile-key {}: {e}", file.display()))?;
            let check = xone_signer::pq_keystore::CachedLeanPairCheck {
                public_key: &label,
                cache: &cache,
            };
            let s = xone_signer::pq_keystore::decrypt_checked(&json, &pw, &check)
                .map_err(|e| format!("--mine.pq-profile-key {}: {e}", file.display()))?;
            let key = key_from_secret_cached(p.pair, s.algorithm, &s.secret, &s.public_key, &cache)
                .map_err(|e| format!("--mine.pq-profile-key {}: {e}", cache_file.display()))?;
            tracing::info!(target: "producer", "PQ profile key loaded from its tree cache {}", cache_file.display());
            key
        } else {
            let s = xone_signer::pq_keystore::decrypt_checked(
                &json,
                &pw,
                &xone_signer::pq_keystore::ProfilePairCheck,
            )
            .map_err(|e| format!("--mine.pq-profile-key {}: {e}", file.display()))?;
            key_from_secret(p.pair, s.algorithm, &s.secret)
                .map_err(|e| format!("--mine.pq-profile-key {}: {e}", file.display()))?
        };
        let pk = key.public_key();
        let version = p
            .keysets()
            .find(|ks| {
                ks.keys
                    .iter()
                    .any(|r| r.address == unit.address() && r.public_key.as_ref() == pk.as_slice())
            })
            .map(|ks| ks.keyset_version)
            .ok_or_else(|| {
                format!(
                    "--mine.pq-profile-key {}: no key set of the profile row has this key for {}",
                    file.display(),
                    unit.address()
                )
            })?;
        // the genesis key set keeps the original name, so an existing log is found again
        let log = if version == p.keyset_version {
            safety_dir.join("pq-leaf.log")
        } else {
            safety_dir.join(format!("pq-leaf-v{version}.log"))
        };
        match signer.as_mut() {
            None => {
                signer = Some(
                    ProfileSigner::open(spec.clone(), key, &log)
                        .map_err(|e| format!("leaf log {}: {e}", log.display()))?,
                )
            }
            Some(sg) => sg
                .add_file(key, &log)
                .map_err(|e| format!("leaf log {}: {e}", log.display()))?,
        }
    }
    let mut signer = signer.ok_or("--mine.pq-profile-key names no file")?;
    signer.set_require_current_log(cfg.mining.pq_leaf_log_strict);
    // every validator shares the leaf range under the fixed rule: the committee stops together
    for (version, last) in signer.coverage() {
        say(match last {
            Some(r) => format!("signature profile key, keyset version {version}: signs up to round {r}"),
            None => format!("signature profile key, keyset version {version}: its leaf range cannot sign one round"),
        });
    }
    let held: Vec<u32> = signer.coverage().iter().map(|c| c.0).collect();
    for ks in p.keysets().filter(|ks| !held.contains(&ks.keyset_version)) {
        if ks.keys.iter().any(|r| r.address == unit.address()) {
            say(format!("signature profile: no key of keyset version {} is loaded; this validator signs nothing in its epochs (fail closed)", ks.keyset_version));
        }
    }
    if let Some(r) = signer.last_round() {
        say(format!("signature profile: after round {r} this validator signs nothing until a later key set is loaded"));
    }
    unit.set_profile(signer).map_err(|e| e.to_string())
}

/// The key behind the safety unit: a local keystore or a fenced remote signer.
pub enum ProdSigner {
    Local(LocalSigner),
    Remote(Fenced<HttpRemoteSigner>),
}

impl ProdSigner {
    pub fn address(&self) -> Address {
        match self {
            Self::Local(s) => s.address(),
            Self::Remote(s) => s.address,
        }
    }

    /// Local keys are always ready. A remote signer is probed at `/upcheck` and never signs.
    pub fn health(&self) -> Result<(), xone_signer::remote::Refusal> {
        match self {
            Self::Local(_) => Ok(()),
            Self::Remote(s) => s.signer.health(),
        }
    }
}

impl Backend for ProdSigner {
    fn address(&self) -> Address {
        ProdSigner::address(self)
    }
    fn sign(&self, auth: &Authorized<'_>) -> Result<Signature, UnitError> {
        match self {
            Self::Local(s) => Backend::sign(s, auth),
            Self::Remote(s) => Backend::sign(s, auth),
        }
    }
    #[cfg(feature = "pq-profiles-lab")]
    fn is_remote(&self) -> bool {
        matches!(self, Self::Remote(_))
    }
    #[cfg(feature = "pq-devnet")]
    fn sign_pq(&self, auth: &Authorized<'_>, message: &[u8]) -> Result<Vec<u8>, UnitError> {
        match self {
            Self::Local(s) => Backend::sign_pq(s, auth, message),
            Self::Remote(s) => Backend::sign_pq(s, auth, message),
        }
    }
}

type Unit = SafetyUnit<FileSafety, ProdSigner>;

// ---- the chain, as the BFT machine reads it ----

fn facts(s: &Stored) -> HeaderFacts {
    let f = s.header.extra_fields_v2().ok();
    HeaderFacts {
        number: s.header.number,
        hash: s.hash,
        parent: s.header.parent_hash,
        round: f.as_ref().map_or(0, |f| f.round),
        qc: f.map(|f| f.quorum_cert),
    }
}

/// The facts of a side header (a V2 sibling kept beside the head). Unlike a canonical header, which can be a
/// V1 block with no V2 fields, a side header is always V2: one whose extra does not decode is not read as round
/// 0 with no QC but left out, so the BFT machine treats it as unknown. xOneGo does the same
/// (`consensus/xdpos` `DecodeV2RoundQC` returns the error, `HeadV2RoundState` returns ok=false).
fn side_facts(h: &Header) -> Option<HeaderFacts> {
    match h.extra_fields_v2() {
        Ok(f) => Some(HeaderFacts {
            number: h.number,
            hash: h.hash(),
            parent: h.parent_hash,
            round: f.round,
            qc: Some(f.quorum_cert),
        }),
        Err(e) => {
            eprintln!(
                "producer: side block {} {} has no readable V2 fields ({e}); not used",
                h.number,
                h.hash()
            );
            None
        }
    }
}

struct HistChain<'a>(&'a HistInner, &'a HashMap<B256, Header>);

impl HistChain<'_> {
    fn epoch_of(&self, number: u64) -> Result<Arc<EpochFacts>, v2::Error> {
        let spec = &self.0.spec;
        let w = self.0.switch_of(number).ok_or(v2::Error::Missing {
            what: "epoch switch",
            number,
        })?;
        Ok(Arc::new(EpochFacts {
            masternodes: self.0.switch_masternodes(w),
            gap: gap_snapshot::gap_number(w.number, spec.xdpos.epoch, spec.xdpos.gap)?,
            switch: w.hash,
        }))
    }

    fn header_of(&self, hash: &B256) -> Option<&Header> {
        self.0
            .by_hash(*hash)
            .map(|s| &s.header)
            .or_else(|| self.1.get(hash))
    }

    fn is_switch_header(&self, h: &Header) -> bool {
        let Some(v2c) = self.0.spec.xdpos.v2.as_ref() else {
            return false;
        };
        epoch_switch::of_header(v2c, self.0.spec.xdpos.epoch, h)
            .ok()
            .is_some_and(|(is_switch, _)| is_switch)
    }

    fn masternodes_of_header(&self, h: &Header) -> Vec<Address> {
        if self
            .0
            .spec
            .xdpos
            .v2
            .as_ref()
            .is_none_or(|v| h.number <= v.switch_block)
        {
            xone_consensus::v1::checkpoint::masternodes_of(&h.extra_data).unwrap_or_default()
        } else {
            addresses(&h.validators)
        }
    }

    /// Epoch facts of a header that is itself the epoch switch, including one that is
    /// only in `side` and not yet on the canonical chain.
    fn facts_of_switch_header(
        &self,
        hash: &B256,
        h: &Header,
    ) -> Result<Arc<EpochFacts>, v2::Error> {
        let spec = &self.0.spec;
        let mut masternodes = self.masternodes_of_header(h);
        if masternodes.is_empty() {
            if let Ok(prev) = self.epoch_of(h.number) {
                masternodes = prev.masternodes.clone();
            }
        }
        Ok(Arc::new(EpochFacts {
            masternodes,
            gap: gap_snapshot::gap_number(h.number, spec.xdpos.epoch, spec.xdpos.gap)?,
            switch: *hash,
        }))
    }

    /// The newest epoch-switch header in `side` whose round is at most `round`.
    fn side_switch_at(&self, round: u64) -> Option<(&B256, &Header, u64)> {
        let v2c = self.0.spec.xdpos.v2.as_ref()?;
        let mut best: Option<(&B256, &Header, u64)> = None;
        for (hash, h) in self.1 {
            let Ok((true, _)) = epoch_switch::of_header(v2c, self.0.spec.xdpos.epoch, h) else {
                continue;
            };
            let r = h.extra_fields_v2().map(|f| f.round).unwrap_or(0);
            if r <= round && best.is_none_or(|(_, _, br)| r >= br) {
                best = Some((hash, h, r));
            }
        }
        best
    }
}

impl Chain for HistChain<'_> {
    fn header(&self, hash: &B256) -> Option<Arc<HeaderFacts>> {
        self.0
            .by_hash(*hash)
            .map(|s| Arc::new(facts(s)))
            .or_else(|| self.1.get(hash).and_then(side_facts).map(Arc::new))
    }
    fn head(&self) -> Option<Arc<HeaderFacts>> {
        Some(Arc::new(facts(self.0.tip())))
    }
    fn epoch(&self, hash: &B256) -> Result<Arc<EpochFacts>, v2::Error> {
        let h = self
            .header_of(hash)
            .ok_or(v2::Error::MissingHeader { hash: *hash })?;
        // A late first block of an epoch lives only in `side` until it is certified.
        // `switch_of` sees canonical switches only, so a lookup by number would inherit
        // the previous epoch's gap (net2040 852529).
        if self.is_switch_header(h) {
            return self.facts_of_switch_header(hash, h);
        }
        if self
            .0
            .switch_of(h.number)
            .is_some_and(|w| w.number == h.number && w.hash != *hash)
        {
            return self.epoch(&h.parent_hash);
        }
        self.epoch_of(h.number)
    }
    // ponytail: a round of an epoch that has no switch block yet answers with the last known epoch.
    // Once a late switch is in `side`, its gap is used.
    fn epoch_of_round(&self, round: u64) -> Result<Arc<EpochFacts>, v2::Error> {
        let canon = self.0.switches.iter().rev().find(|w| w.round <= round);
        let side = self.side_switch_at(round);
        match (canon, side) {
            (Some(w), Some((hash, h, sr))) if sr > w.round => self.facts_of_switch_header(hash, h),
            (Some(w), _) => self.epoch_of(w.number),
            (None, Some((hash, h, _))) => self.facts_of_switch_header(hash, h),
            (None, None) => {
                let w = self.0.switches.last().ok_or(v2::Error::Missing {
                    what: "epoch switch",
                    number: round,
                })?;
                self.epoch_of(w.number)
            }
        }
    }
    // geth `verifyTC` loads the gap snapshot by gap number. A round that opens an epoch signs the gap of a
    // switch block that does not exist yet, so without a known switch the epoch's first
    // number (`gap + spec gap`) stands in for it; `pool` maps it back to the same gap or the V1 list.
    fn candidates(&self, gap: u64) -> Option<Arc<[Address]>> {
        let spec = &self.0.spec;
        let number = match self.0.switches.iter().rev().find(|w| {
            gap_snapshot::gap_number(w.number, spec.xdpos.epoch, spec.xdpos.gap).ok() == Some(gap)
        }) {
            Some(w) => w.number,
            // only a real gap number: `pool` rounds any other number down to a neighbouring gap's list, and geth
            // `getSnapshot(gapNumber, true)` has no snapshot for it
            None if gap > 0 => gap.checked_add(spec.xdpos.gap).filter(|n| {
                gap_snapshot::gap_number(*n, spec.xdpos.epoch, spec.xdpos.gap).ok() == Some(gap)
            })?,
            None => return None,
        };
        self.0.pool(number).ok().map(|s| s.candidates.into())
    }
    // geth `timeoutGapMatchesEpoch` with the relaxation of `e866aeb3`: the epoch switch `getTCEpochInfo` finds for
    // `round` (the one `epoch_of_round` reads), its gap, or the gap of head + 1 for a round past that epoch.
    fn timeout_gap_ok(&self, round: u64, gap: u64) -> bool {
        let spec = &self.0.spec;
        let canon = self.0.switches.iter().rev().find(|w| w.round <= round);
        let (number, switch_round) = match (canon, self.side_switch_at(round)) {
            (Some(w), Some((_, h, sr))) if sr > w.round => (h.number, sr),
            (Some(w), _) => (w.number, w.round),
            (None, Some((_, h, sr))) => (h.number, sr),
            (None, None) => match self.0.switches.last() {
                Some(w) => (w.number, w.round),
                None => return true,
            },
        };
        gap_snapshot::timeout_gap_matches(
            number,
            switch_round,
            round,
            gap,
            self.0.tip().header.number,
            spec.xdpos.epoch,
            spec.xdpos.gap,
        )
    }
    // lab only: a chain spec with a signature profile row verifies votes, timeouts and sync-info by the profile
    #[cfg(feature = "pq-profiles-lab")]
    fn pq_profile(&self) -> Option<&ChainSpec> {
        self.0.spec.pq_profile().map(|_| &self.0.spec)
    }
    #[cfg(feature = "pq-devnet")]
    fn pq_keys(
        &self,
        role: xone_primitives::pq_registry::Role,
        gap: u64,
    ) -> Option<(
        &ChainSpec,
        &std::collections::BTreeMap<Address, alloy_primitives::Bytes>,
    )> {
        Some((&self.0.spec, self.0.pq_keys(role, gap)?))
    }
    #[cfg(feature = "pq-devnet")]
    fn pq_spec(&self) -> Option<&ChainSpec> {
        Some(&self.0.spec)
    }
    // geth `sendTimeout` (`engine_v2/timeout.go:226-264`): a round that opens an epoch signs the gap of
    // head + 1, because its switch block does not exist yet; any other round the gap of the head's epoch.
    // It was the gap of the last known epoch for both (F-2026-19612): timeouts of the two kinds of
    // validator were counted apart and no certificate formed at an epoch-switch round.
    fn timeout_gap(&self, round: u64) -> Result<u64, v2::Error> {
        let spec = &self.0.spec;
        let v2c = spec.xdpos.v2.as_ref().ok_or(v2::Error::NoV2)?;
        let head = self.0.tip();
        let head_round = head.header.extra_fields_v2().map_or(0, |f| f.round);
        let (opens, _) = epoch_switch::is_epoch_switch_at_round(
            v2c,
            spec.xdpos.epoch,
            round,
            head.header.number,
            head_round,
        )?;
        let head_gap = if opens {
            0
        } else {
            self.epoch(&head.hash)?.gap
        };
        gap_snapshot::timeout_gap(
            opens,
            head.header.number,
            head_gap,
            spec.xdpos.epoch,
            spec.xdpos.gap,
        )
    }
}

// ---- the worker ----

struct Worker {
    core: Arc<Core>,
    pool: Arc<PoolShared>,
    peers: Peers,
    unit: Unit,
    bft: Bft<Secp>,
    /// Shared with `XDPoS_getLatestPoolStatus`.
    bft_pool: std::sync::Arc<BftPool>,
    me: Address,
    spec: ChainSpec,
    /// `--miner.gaslimit` / `--miner.gasfloor`, shared with admin RPC.
    gas: std::sync::Arc<GasTargets>,
    /// Operator pause, shared with miner_start / miner_stop.
    mining: std::sync::Arc<MiningCtl>,
    /// An unexplained sighting of our key is holding the fence closed.
    doppelganger: bool,
    /// Last remote-signer `/upcheck` result. Local signers stay true.
    remote: Option<xone_signer::remote::HttpRemoteSigner>,
    remote_up: bool,
    health_at: Instant,
    stop: Arc<AtomicBool>,
    dir: PathBuf,
    last_head: B256,
    committee: Committee,
    /// Parent state already loaded off the tick path.
    warm: std::sync::Arc<std::sync::Mutex<Option<B256>>>,
    prefetching: std::sync::Arc<AtomicBool>,
    /// The last round a cold-state skip was logged.
    budget_said: u64,
    /// The number of the last head `on_head` saw; `None` until the first one after the start.
    last_signed_head: Option<u64>,
    /// The parent a block was attempted on (V1), or the round and parent (V2).
    attempted: Option<(u64, B256)>,
    /// The V1 slot (parent number, head) whose build last failed before the seal, and when ([`v1_retry_held`]).
    v1_failed: Option<(u64, B256, Instant)>,
    /// The blocks proposed to the BFT machine, and the blocks a sign transaction was sent for, each with its
    /// number: both keep the last [`SEEN_WINDOW`] blocks below the head only.
    fed: HashMap<B256, u64>,
    /// V2 blocks stored beside the head (a sibling of the head): the machine reads their headers and votes on them.
    side: HashMap<B256, Header>,
    signed_for: HashMap<B256, u64>,
    timer: Option<(u64, Instant)>,
    mine_period: u64,
    /// The round the machine entered last and when, for the PQ time-to-QC series.
    #[cfg(any(feature = "pq-devnet", feature = "pq-profiles-lab"))]
    pq_round_start: Option<(u64, Instant)>,
    dead: bool,
    /// The votes, timeouts and SyncInfos of the peers (from the chain service), and a small number per peer
    /// for the machine's `ScorePeer`.
    bft_in: Receiver<(PeerId, BftMessage)>,
    tags: PeerTags,
    /// The last store durability that was logged.
    dur: Durability,
    /// The round the machine is in and when it entered it; the last round `stuck` spoke of.
    round_start: (u64, Instant),
    stuck_said: u64,
    /// The last round a stale-round sibling was refused for (said once per round).
    stale_said: u64,
    last_skip: Option<std::mem::Discriminant<schedule::Skip>>,
    /// The last round a timeout was said for (geth resends one every timeout period).
    timeout_said: u64,
    /// Our last vote: sent again with the timeout of its round, so a peer whose own queue was full when it
    /// first went out still gets it.
    own_vote: Option<xone_primitives::Vote>,
    /// Shared with NodeStats.
    tallies: std::sync::Arc<Tallies>,
    /// A V2 round this node was scheduled to propose and has not sealed yet.
    eligible_open: Option<u64>,
    /// The chain service's progress, and whether it proved us caught up once since the start.
    progress: Arc<Progress>,
    caught_up: bool,
    /// `--dev` (`services::build_dev`, chain id 1337 only): mint without peers.
    solo: bool,
    /// The block of `pending.rlp` found at the start, until `finish_pending` decides.
    pending: Option<(Header, Vec<Bytes>)>,
    /// `--mine.shadow`: the transaction hashes of each shadow block by number, until the canonical block of
    /// that number arrives. `Some` closes every path that would put a block, a vote or a transaction of
    /// this key on the network or in the real safety record.
    shadow: Option<BTreeMap<u64, Vec<B256>>>,
    /// How long the last seal took (record write, sync and signature).
    seal_ms: u128,
    /// what the last filled body holds, for the "sealed and sent" line and the metrics.
    last_fill: Option<FillReport>,
    /// Peer votes received per round (the last 16 rounds), for the `stuck` line.
    votes_in: BTreeMap<u64, u32>,
    /// ADR-010 fence clock: when valid BFT gossip last arrived.
    heard_at: Option<Instant>,
    /// Closed by the disk guard: no block is sealed while it is closed (ADR-007 section 7).
    gate: crate::diskguard::ImportGate,
    /// The last BFT round whose refused signature was logged (one line per round).
    fence_said: u64,
    /// The last leader round skipped for the closed fence (one line per round).
    fence_leader_said: u64,
    /// the last logged state of the fence clock and the window left at the last credit.
    fence_clock: Option<FenceClock>,
    fence_left: u32,
    /// `--dev.order fifo`: block transactions in arrival order.
    fifo: bool,
    /// `--dev` mining control: automine off holds proposals until a block is asked for.
    dev: Option<Arc<crate::devctl::DevControl>>,
    /// Votes for a block this node does not hold, shared with the chain follower.
    wants: super::chain::BlockWants,
    /// Shared configuration for runtime identity swaps.
    swap: SwapEnv,
    /// Verifies and relays the peers' BFT messages while the machine does not run (paused, not seeded).
    relay: Option<Relay>,
}

#[derive(Clone)]
struct SwapEnv {
    datadir: PathBuf,
    quiet_override: Option<u64>,
    /// `--miner.handover`: the default first wait of a runtime swap.
    handover: Option<u64>,
    cmd_rx: Arc<std::sync::Mutex<std::sync::mpsc::Receiver<SignerCmd>>>,
    recent_sights: Arc<std::sync::Mutex<HashMap<Address, Instant>>>,
    /// `--mine.shadow`: a runtime signer switch would open the real safety record, so it is refused.
    shadow: bool,
    /// `--miner.coldstart` (ADR-010 section 16).
    cold_start: bool,
}

struct StandbyState {
    core: Arc<Core>,
    pool: Arc<PoolShared>,
    peers: Peers,
    spec: ChainSpec,
    gas: Arc<GasTargets>,
    mining: Arc<MiningCtl>,
    bft_pool: Arc<BftPool>,
    bft_in: Receiver<(PeerId, BftMessage)>,
    progress: Arc<Progress>,
    stop: Arc<AtomicBool>,
    tallies: Arc<Tallies>,
    gate: crate::diskguard::ImportGate,
    dev: Option<Arc<crate::devctl::DevControl>>,
    wants: super::chain::BlockWants,
    solo: bool,
    fifo: bool,
    mine_period: u64,
    last_head: B256,
    committee: Committee,
    swap: SwapEnv,
    /// Verifies and relays the peers' BFT messages: a standby node runs no machine of its own.
    relay: Option<Relay>,
}

enum Runner {
    Standby(Box<StandbyState>),
    Active(Box<Worker>),
}

/// What `finish_pending` does with the block of `pending.rlp`, given the head.
#[derive(Debug, PartialEq, Eq)]
enum PendingPlan {
    /// The chain went on without the block.
    Drop,
    /// Seal and send it. `sibling`: a same-height sibling of the head, not a child. `v2_vote`: the block is
    /// proposed to the BFT machine once it is sent (the one place its own proposal is fed, `seal_and_send`).
    Send { sibling: bool, v2_vote: bool },
}

/// The blocks `fed` and `signed_for` remember below the head. A block further back is not
/// proposed or signed again unless a reorg brings back that same block, deeper than any XDPoS reorg.
const SEEN_WINDOW: u64 = 64;
/// The peers `tags` numbers at most. A number comes back in the machine's `ScorePeer`, which `bft_event` maps
/// back to a peer to report it. Past the cap the peer used longest ago loses its number; numbers are never
/// given out twice, so a score that comes back after an eviction finds no peer rather than the wrong one.
const PEER_TAGS: usize = 1024;

fn forget_below(seen: &mut HashMap<B256, u64>, head: u64) {
    seen.retain(|_, n| n.saturating_add(SEEN_WINDOW) >= head);
}

/// A small number per peer for the machine's `ScorePeer`; peer ids are free to mint, so at most [`PEER_TAGS`] are
/// kept, the least recently used dropped first. A number is never reused.
#[derive(Debug, Default)]
struct PeerTags {
    /// Each peer's number and the use count at its last use.
    by_peer: HashMap<PeerId, (u64, u64)>,
    /// The next number to give out.
    next: u64,
    /// Counts uses, to find the least recently used peer.
    uses: u64,
}

impl PeerTags {
    /// The number of `from`, given out now if it has none.
    fn tag(&mut self, from: PeerId) -> u64 {
        self.uses = self.uses.saturating_add(1);
        if let Some((t, used)) = self.by_peer.get_mut(&from) {
            *used = self.uses;
            return *t;
        }
        if self.by_peer.len() >= PEER_TAGS {
            let oldest = self
                .by_peer
                .iter()
                .min_by_key(|(_, (_, used))| *used)
                .map(|(p, _)| *p);
            if let Some(p) = oldest {
                self.by_peer.remove(&p);
            }
        }
        let t = self.next;
        self.next = self.next.saturating_add(1);
        self.by_peer.insert(from, (t, self.uses));
        t
    }

    /// The peer that holds number `tag`, if it still has one.
    fn peer(&self, tag: u64) -> Option<PeerId> {
        self.by_peer
            .iter()
            .find(|(_, (t, _))| *t == tag)
            .map(|(p, _)| *p)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.by_peer.len()
    }
}

/// A V1 slot is not tried again on the same head once its block was built, once the unit signed a block at
/// its height (a second one would be refused, and a missing M2 co-signature does not come later), or when the
/// error depends on the parent only (`permanent`: the difficulty or the checkpoint lists, the same on every
/// tick). Any other failure before the signature (gate closed during the fill, a state read error) is retried,
/// as V2 does: before, the slot was marked first and a solo producer stalled on that head.
fn v1_slot_spent(built: bool, permanent: bool, sealed_up_to: u64, number: u64) -> bool {
    built || permanent || sealed_up_to >= number
}

/// The wait before a V1 build that failed before the seal is tried again on the same head. Each try may
/// execute the block several times (`fill`), so a retry on every 50 ms tick spins the CPU.
const V1_RETRY: Duration = Duration::from_secs(1);

/// True while the last failed V1 build was on this slot and [`V1_RETRY`] has not passed.
fn v1_retry_held(last: Option<(u64, B256, Instant)>, n: u64, head: B256, now: Instant) -> bool {
    last.is_some_and(|(m, h, at)| {
        (m, h) == (n, head) && now.saturating_duration_since(at) < V1_RETRY
    })
}

/// How many sign transactions one block may carry: twice the V2 masternode set (the pending view
/// shares this, so it shows what the producer builds). 256 when the spec sets no set size.
pub(super) fn max_sign_txs(spec: &ChainSpec) -> usize {
    match spec.xdpos.max_masternodes_v2 {
        0 => 256,
        m => 2 * usize::try_from(m).unwrap_or(128),
    }
}

/// [`select_counted`] with the block size budget: a transaction whose bytes no longer fit is not taken
/// (geth `txFitsSize`, `miner/worker.go:112-114,662`; the Engine API build does the same, `rpc.rs` `engine_fill`).
fn select_sized(
    pending: BTreeMap<Address, Vec<Cand>>,
    p: &Params,
    raws: &HashMap<B256, Bytes>,
    mut budget: SizeBudget,
    mut commit: impl FnMut(&PoolTx) -> Commit,
) -> (Vec<Arc<PoolTx>>, Skipped) {
    select_counted(pending, p, |t| match raws.get(&t.hash) {
        Some(raw) if !budget.take(raw) => Commit::Invalid,
        _ => commit(t),
    })
}

/// The block either extends the head, or is a same-height sibling on the head's parent (the highest-QC block
/// when the head has no QC). A block above the V2 switch is a V2 proposal whichever of the two it is; at or
/// below the switch it is a V1 block and the BFT machine is not asked about it.
fn pending_plan(
    h: &Header,
    tip_number: u64,
    tip_hash: B256,
    tip_parent: B256,
    switch_block: u64,
) -> PendingPlan {
    let extends = h.parent_hash == tip_hash && h.number == tip_number + 1;
    let sibling = h.number == tip_number && h.parent_hash == tip_parent && tip_parent != tip_hash;
    if extends || sibling {
        PendingPlan::Send {
            sibling,
            v2_vote: h.number > switch_block,
        }
    } else {
        PendingPlan::Drop
    }
}

/// Whether a sealed block goes to the peers after its import: the head extended or adopted, a side
/// block, or the block that already is the head. That last one was imported before a stop that came
/// before the send (`pending.rlp` is removed only after it), and only our disk holds it.
fn sendable(out: &Outcome, hash: B256, head: B256) -> bool {
    match out {
        Outcome::Extended | Outcome::Adopted { .. } | Outcome::Side => true,
        Outcome::Known => hash == head,
        Outcome::Stateless => false,
    }
}

/// The signer of a vote, timeout or seal signature, for the ADR-010 sightings and the gossip
/// checks. A classical 65-byte signature recovers over the digest, as before. On a
/// pq-devnet chain a longer signature is a PQ one: a hybrid ECDSA then ML-DSA signature whose
/// ECDSA half is over keccak256(M'), a backup-family ECDSA + pk + SLH-DSA signature, or, for votes
/// and timeouts in Stage 4, the PQ signature alone. The ECDSA half names the signer; a PQ-only
/// signature names it through the role keys of the epoch's gap block, and only when exactly one
/// key verifies.
fn pq_aware_signer(
    spec: &ChainSpec,
    domain: xone_primitives::Domain,
    digest: &B256,
    payload: &[u8],
    sig: &[u8],
    keys: impl FnOnce() -> Option<BTreeMap<Address, Bytes>>,
) -> Option<Address> {
    #[cfg(feature = "pq-devnet")]
    if spec.pq_devnet() && sig.len() != 65 {
        use xone_consensus::v2::hybrid;
        let hybrid_len = hybrid::hybrid_sig(spec)?;
        let classical = xone_primitives::CLASSICAL_SIG;
        let half = if sig.len() == hybrid_len || sig.len() == hybrid::BACKUP_SIG {
            let m = if sig.len() == hybrid_len {
                hybrid::message(domain, spec, payload)
            } else {
                xone_evm::fees::hybrid_message_for(
                    spec,
                    domain,
                    xone_primitives::pq_registry::BACKUP_ALG,
                    payload,
                )
            };
            Some(alloy_primitives::keccak256(&m))
        } else {
            None
        };
        if let Some(h) = half {
            return Secp.recover(&h, &sig[..classical]).ok();
        }
        // the PQ signature alone: votes and timeouts only
        if domain == xone_primitives::Domain::SealV2 || sig.len() + classical != hybrid_len {
            return None;
        }
        let keys = keys()?;
        let m = hybrid::message(domain, spec, payload);
        let mut found = None;
        for (who, key) in &keys {
            if key.is_empty() {
                continue;
            }
            let ok = hybrid::PqKey::remote(key.clone()).is_ok_and(|k| k.verifies(&m, sig));
            if ok {
                if found.is_some() {
                    return None;
                }
                found = Some(*who);
            }
        }
        return found;
    }
    #[cfg(not(feature = "pq-devnet"))]
    let _ = (spec, domain, payload, keys);
    Secp.recover(digest, sig).ok()
}

/// The role keys of a role at gap block of a vote or timeout, cloned out of the history.
fn bft_role_keys(core: &Core, msg: &BftMessage) -> Option<BTreeMap<Address, Bytes>> {
    #[cfg(feature = "pq-devnet")]
    {
        use xone_primitives::pq_registry::Role;
        let h = core.hist.read();
        match msg {
            BftMessage::Vote(v) => h.pq_keys(Role::Vote, v.gap_number).cloned(),
            BftMessage::Timeout(t) => h.pq_keys(Role::Timeout, t.gap_number).cloned(),
            BftMessage::SyncInfo(_) => None,
        }
    }
    #[cfg(not(feature = "pq-devnet"))]
    {
        let _ = (core, msg);
        None
    }
}

/// a vote or a timeout whose signature recovers to an address other than `me` that `is_masternode`
/// accepts. A SyncInfo, or a signature that does not recover, is not.
fn signed_by_another_masternode(
    spec: &ChainSpec,
    msg: &BftMessage,
    me: Address,
    keys: impl FnOnce() -> Option<BTreeMap<Address, Bytes>>,
    is_masternode: impl FnOnce(&Address) -> bool,
) -> bool {
    use xone_consensus::v2::cert::{timeout_payload, vote_payload};
    let (domain, digest, payload, sig) = match msg {
        BftMessage::Vote(v) => (
            xone_primitives::Domain::VoteV2,
            vote_digest(&v.proposed_block_info, v.gap_number),
            vote_payload(&v.proposed_block_info, v.gap_number),
            &v.signature,
        ),
        BftMessage::Timeout(t) => (
            xone_primitives::Domain::TimeoutV2,
            timeout_digest(t.round, t.gap_number),
            timeout_payload(t.round, t.gap_number),
            &t.signature,
        ),
        BftMessage::SyncInfo(_) => return false,
    };
    match pq_aware_signer(spec, domain, &digest, &payload, sig, keys) {
        Some(a) => a != me && is_masternode(&a),
        None => false,
    }
}

/// the longest silence between two valid gossip messages that still counts as connected time: the V2
/// timeout period at `round` plus the 5 s freshness. A live network sends a timeout at least once per
/// period, but in a round that times out the next valid message comes one full period after the round
/// started *plus* its delivery and check time. So a bridge of exactly one period never spans a timeout
/// round: the fence then credited only the 5 s tail of the last message and a restarted signer stayed
/// fenced for many rounds (ADR-010 section 16.3). Mainnet and net2040: 65 s.
fn fence_bridge(spec: &ChainSpec, round: u64) -> Duration {
    let period = spec
        .xdpos
        .v2
        .as_ref()
        .and_then(|v| v.config_at_round(round))
        .map_or(0, |c| c.timeout_period);
    Duration::from_secs(period) + xone_consensus::v2::safety::FENCE_GOSSIP_FRESH
}

/// why the ADR-010 fence clock counts or not.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FenceClock {
    Counting,
    FewPeers,
    NoGossip,
    Silent,
    /// Our key was seen signing elsewhere: the window restarted.
    Restarted,
}

fn fence_clock(
    peers: usize,
    heard: Option<Instant>,
    now: Instant,
    bridge: Duration,
    restarted: bool,
) -> FenceClock {
    if restarted {
        return FenceClock::Restarted;
    }
    if peers < xone_consensus::v2::safety::FENCE_MIN_PEERS {
        return FenceClock::FewPeers;
    }
    match heard {
        None => FenceClock::NoGossip,
        Some(h) if now.saturating_duration_since(h) > bridge => FenceClock::Silent,
        Some(_) => FenceClock::Counting,
    }
}

fn fence_clock_line(
    clock: FenceClock,
    left: u32,
    peers: usize,
    heard: Option<Instant>,
    now: Instant,
    bridge: Duration,
) -> String {
    let why = match clock {
        FenceClock::Counting => "counting".to_string(),
        FenceClock::FewPeers => format!(
            "paused: {peers} peers, {} needed",
            xone_consensus::v2::safety::FENCE_MIN_PEERS
        ),
        FenceClock::NoGossip => "paused: no valid vote or timeout heard yet".to_string(),
        FenceClock::Silent => format!(
            "paused: no valid vote or timeout for {} s (more than {} s)",
            heard.map_or(0, |h| now.saturating_duration_since(h).as_secs()),
            bridge.as_secs()
        ),
        FenceClock::Restarted => "restarted: our key was seen signing elsewhere".to_string(),
    };
    format!("fence clock {why}, {left} s of the quiet window left (ADR-010)")
}

/// The V1 seal of `h`: the digest the unit signs as `Kind::SealV1` (the seal hash) and the signature,
/// the last 65 bytes of `extra_data`.
fn v1_seal(h: &Header) -> Option<(B256, &[u8])> {
    let at = h.extra_data.len().checked_sub(65)?;
    Some((h.seal_hash(), &h.extra_data[at..]))
}

/// The signature a head carries, as the sighting check takes it: a V2 proposal (ADR-010 section 8.3) or a
/// V1 seal. Our key in it, when this process did not sign it, is another process on the key.
fn head_sighting(
    spec: &ChainSpec,
    header: &Header,
    keys: impl FnOnce() -> Option<BTreeMap<Address, Bytes>>,
) -> Option<(Kind, u64, B256, Address)> {
    let switch = spec.xdpos.v2.as_ref().map_or(u64::MAX, |v| v.switch_block);
    if header.number > switch {
        let f = header.extra_fields_v2().ok()?;
        let digest = spec.v2_sig_hash(header);
        let a = pq_aware_signer(
            spec,
            xone_primitives::Domain::SealV2,
            &digest,
            digest.as_slice(),
            &header.validator,
            keys,
        )?;
        Some((Kind::Propose, f.round, digest, a))
    } else {
        let (digest, sig) = v1_seal(header)?;
        let a = Secp.recover(&digest, sig).ok()?;
        Some((Kind::SealV1, header.number, digest, a))
    }
}

/// What the ADR-010 fence counts as heard gossip at a head of number `head`. A V2 vote or timeout
/// that passed the checks sets `heard_at`. Where none can exist, none is waited for: at block 0 nothing has
/// been signed yet, and a V1 chain has no votes or timeouts (a twin instance shows in the headers it seals,
/// which the sighting check reads). There the connected time with peers counts. Before, a fresh devnet never
/// opened the fence and block 1 was never sealed. A V2 head (net2040, Apothem, mainnet) is unchanged.
/// `cold_start` (`--miner.coldstart`, ADR-010 section 16, never on chain ids 50 and 51): while no valid gossip
/// arrived in the last `bridge` (none yet, or a silence longer than one timeout period), a V2 head counts
/// connected time too, so a private network whose signers all stopped restarts. Before, the first message
/// ended it for good: a peer that sent one timeout and no retry (an xOneTS node, 2026-12-10) left every
/// fenced signer waiting for gossip that only an open signer can send.
fn fence_heard(
    head: u64,
    spec: &ChainSpec,
    heard_at: Option<Instant>,
    now: Instant,
    cold_start: bool,
    bridge: Duration,
) -> Option<Instant> {
    let switch = spec.xdpos.v2.as_ref().map(|v| v.switch_block);
    let silent = heard_at.is_none_or(|h| now.saturating_duration_since(h) > bridge);
    let cold = cold_start && silent && !matches!(spec.chain_id, 50 | 51);
    if cold || head == 0 || !xone_consensus::v1::switch::is_v2_block(head + 1, switch) {
        Some(now)
    } else {
        heard_at
    }
}

/// The line for a leader round skipped while the ADR-010 fence is closed, once per round. The prefix is the
/// text of `UnitError::FenceClosed`, which log parsers match.
fn fenced_leader_line(said: &mut u64, number: u64, round: u64, left: u32) -> Option<String> {
    if *said == round {
        return None;
    }
    *said = round;
    Some(format!(
        "block {number} (round {round}) not produced: {}, {left} s left",
        xone_consensus::unit::UnitError::FenceClosed
    ))
}

fn say(m: impl std::fmt::Display) {
    #[cfg(test)]
    SAID.with(|s| s.borrow_mut().push(m.to_string()));
    eprintln!("producer: {m}");
}

#[cfg(test)]
thread_local! {
    /// Tests only: each line `say` printed on this thread, so a test can check a warning.
    static SAID: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A forensics proof is two diverging QCs: a safety violation. Say it at WARN and count it.
/// Vote-equivocation proofs are not built yet (`v2/forensics.rs`).
fn record_proofs(tallies: &Tallies, proofs: &[xone_consensus::v2::forensics::Proof]) {
    for p in proofs {
        say(format!(
            "WARN: forensics proof {}: diverging block {} {:#x}, QC rounds {} and {}, across epoch {}",
            p.id,
            p.diverging_number,
            p.diverging_hash,
            p.smaller.qc.proposed_block_info.round,
            p.larger.qc.proposed_block_info.round,
            p.across_epoch
        ));
        tallies.forensics_proof();
    }
}

/// One signer voted for two blocks in one round: say it at WARN and count it with the proofs.
fn record_equivocations(
    tallies: &Tallies,
    evidence: &crate::evidence::Evidence,
    eq: &[xone_consensus::v2::bft::drive::Equivocated],
) {
    for (signer, round, first, second, votes) in eq {
        say(format!(
            "WARN: vote equivocation: {signer} voted for {first:#x} and {second:#x} in round {round}"
        ));
        tallies.forensics_proof();
        let _ = evidence.record_votes(*round, *signer, &votes.0, &votes.1);
    }
}

/// A head of round `round` or above proves a QC or TC of that round or above: a quorum has left `round` and
/// votes only in its own (`engine_v2/vote.go:414-421`), so a sibling of `round` can never be certified and geth
/// keeps its head (`core/blockchain.go:2413-2424`).
pub fn behind_head(tip: &Header, round: u64) -> bool {
    tip.extra_fields_v2().is_ok_and(|f| f.round >= round)
}

/// The sign blocks below head `number` that a tick skipped: geth signs on every chain-head event of an imported
/// block (`miner/xdpos_worker.go:231-246`, `maybeBroadcastImportedSignTx` `:1119`), but a sign block imported with
/// its child within one tick is never the head the producer sees (xOneTS Gate D defect 15, blocks 5280 and 6810).
/// Every sign block after the last head seen, inside geth's freshness window (`isSigningTxStale`,
/// `:1192-1209`), oldest first. The first head after a start (`last` is `None`) owes none: a restart does not
/// sign again what it signed before.
pub fn skipped_sign_blocks(
    spec: &ChainSpec,
    h: &HistInner,
    last: Option<u64>,
    number: u64,
) -> Vec<(u64, B256)> {
    let Some(last) = last else { return vec![] };
    let from = last
        .saturating_add(1)
        .max(number.saturating_sub(timing::SIGN_FRESHNESS))
        .max(1);
    (from..number)
        .filter(|&n| signtx::is_sign_block(spec, n))
        .filter_map(|n| Some((n, h.hash_at(n)?)))
        .collect()
}

/// After a sibling's unwind: the pool reads the new head, then the transactions of every block taken off, oldest
/// block first, go back (geth `core/txpool/legacypool/legacypool.go` `reset`, the `reinject` set). The pool's own
/// rules drop what the new state refuses (a nonce the chain holds again). Returns how many it took.
pub fn reinject(pool: &PoolShared, dropped: &[Stored]) -> usize {
    pool.reset();
    let raws: Vec<&[u8]> = dropped
        .iter()
        .flat_map(|s| s.body.transactions.iter().map(|t| &t[..]))
        .collect();
    pool.add_raws(&raws).iter().filter(|r| r.is_ok()).count()
}

fn write_durable(path: &Path, bytes: &[u8]) -> Result<(), String> {
    crate::fsutil::write_durable(path, bytes).map_err(|e| e.to_string())
}

/// Starts loading `hash` on a `producer-prefetch` thread unless it is already warm or a load is in flight.
fn kick_warm(
    warm: &Arc<std::sync::Mutex<Option<B256>>>,
    busy: &Arc<AtomicBool>,
    hash: B256,
    load: impl FnOnce(B256) -> bool + Send + 'static,
) {
    if is_warm(warm, hash) || busy.swap(true, Ordering::SeqCst) {
        return;
    }
    let (warm, busy) = (warm.clone(), busy.clone());
    let _ = thread::Builder::new()
        .name("producer-prefetch".into())
        .spawn(move || {
            if load(hash) {
                if let Ok(mut g) = warm.lock() {
                    *g = Some(hash);
                }
            }
            busy.store(false, Ordering::SeqCst);
        });
}

fn is_warm(warm: &std::sync::Mutex<Option<B256>>, hash: B256) -> bool {
    warm.lock().ok().and_then(|g| *g) == Some(hash)
}

/// The leader's parent state, loaded by `deadline`. geth reads it synchronously when it builds
/// (`miner/xdpos_worker.go:464` FindParentBlockToAssign, `:676` StateAtForkBoundary), so a leader never skips
/// its round for a cold cache. The one warm slot holds the head after every import: a sibling head moves it off
/// the highest-QC block, the head's parent (net2040 round 890873). Re-kicks while waiting: a load of another
/// hash may hold the slot. False only when the state is not loaded by `deadline`.
fn await_warm(
    warm: &Arc<std::sync::Mutex<Option<B256>>>,
    busy: &Arc<AtomicBool>,
    hash: B256,
    deadline: Instant,
    load: impl Fn(B256) -> bool + Clone + Send + 'static,
) -> bool {
    loop {
        if is_warm(warm, hash) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        kick_warm(warm, busy, hash, load.clone());
        thread::sleep(Duration::from_millis(5));
    }
}

impl Worker {
    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Relaxed) || self.dead
    }

    /// Waits `d`, or less when a stop is requested.
    fn wait(&self, d: Duration) {
        let end = Instant::now() + d;
        while !self.stopped() && Instant::now() < end {
            thread::sleep(TICK.min(end.saturating_duration_since(Instant::now())));
        }
    }

    /// The time block production uses: the wall clock, moved by `--dev` time control.
    fn clock(&self) -> u64 {
        self.dev.as_ref().map_or_else(now, |d| d.clock(now()))
    }

    fn clock_ms(&self) -> u64 {
        let wall_ms = now_ms();
        self.dev.as_ref().map_or(wall_ms, |d| {
            let wall = wall_ms / 1000;
            wall_ms + d.clock(wall).saturating_sub(wall) * 1000
        })
    }

    /// `--dev` with automine off and no block asked for.
    fn dev_held(&self) -> bool {
        self.dev.as_ref().is_some_and(|d| !d.may_build())
    }

    fn switch_block(&self) -> u64 {
        self.spec
            .xdpos
            .v2
            .as_ref()
            .map_or(u64::MAX, |v| v.switch_block)
    }

    // ---- start ----

    fn recover(&mut self) {
        // a block that was about to be signed when the process stopped
        // is kept until the node is synced (`finish_pending`)
        if let Ok(raw) = std::fs::read(self.dir.join("pending.rlp")) {
            let mut b: &[u8] = &raw;
            if let (Ok(h), Ok(txs)) = (Header::decode(&mut b), Vec::<Bytes>::decode(&mut b)) {
                self.pending = Some((h, txs));
            }
        }
        // the highest QC and TC the machine asked to keep
        if let Ok(raw) = std::fs::read(self.dir.join("syncinfo.rlp")) {
            if let Ok(si) = SyncInfo::decode(&mut &raw[..]) {
                if self.core.head().0 >= self.switch_block() {
                    self.bft_event(Event::Synced);
                    self.bft_event(Event::SyncInfo(si, None));
                }
            }
        }
    }

    // ---- the loop ----

    /// The block that was being signed when the process stopped, once the node is synced: sent if its parent
    /// is still the head (the same bytes, signed again: the unit returns the same signature for the same
    /// intent), dropped if the chain went on without it. Sent at once, before the peers were back, it landed
    /// beside a chain the network had already extended (gate D rehearsal, kill -9 in the seal window after an
    /// 80 s restart).
    fn finish_pending(&mut self) {
        if self.pending.is_none() || self.synced().is_err() {
            return;
        }
        let Some((h, txs)) = self.pending.take() else {
            return;
        };
        let (n, head, parent) = {
            let t = self.core.hist.read();
            let tip = t.tip();
            (t.tip_number(), tip.hash, tip.header.parent_hash)
        };
        match pending_plan(&h, n, head, parent, self.switch_block()) {
            PendingPlan::Send { sibling, v2_vote } => {
                say(format!(
                    "finishing the block {} that was being signed{}",
                    h.number,
                    if sibling {
                        " (sibling of the head)"
                    } else {
                        ""
                    }
                ));
                let body = Body {
                    transactions: txs,
                    uncles: vec![],
                    withdrawals: h.withdrawals_hash.map(|_| vec![]),
                };
                if let Err(e) = self.seal_and_send(h, body, None, v2_vote) {
                    say(format!("the pending block is dropped: {e}"));
                }
            }
            PendingPlan::Drop => say(format!(
                "the pending block {} is dropped: the chain is at {n} without it",
                h.number
            )),
        }
        let _ = std::fs::remove_file(self.dir.join("pending.rlp"));
    }

    /// Re-checks a remote signer at most every five seconds. A failure is said once until recovery.
    fn probe_remote(&mut self) -> bool {
        let Some(remote) = &self.remote else {
            return true;
        };
        if self.health_at.elapsed() < Duration::from_secs(5) {
            return self.remote_up;
        }
        self.health_at = Instant::now();
        match remote.health() {
            Ok(()) => match remote.verify_holder() {
                Ok(addr) => {
                    if !self.remote_up {
                        say(format!("remote signer is reachable again and holds {addr}"));
                    }
                    self.remote_up = true;
                    true
                }
                Err(e) => {
                    if self.remote_up {
                        say(format!("remote signer account check failed: {e}"));
                    }
                    self.remote_up = false;
                    false
                }
            },
            Err(e) => {
                if self.remote_up {
                    say(format!("remote signer health check failed: {e}"));
                }
                self.remote_up = false;
                false
            }
        }
    }

    fn tick(&mut self) {
        self.inbound();
        let (votes, timeouts) = self.bft.pooled();
        self.bft_pool.publish(votes, timeouts, self.bft.round());
        if let Some(to) = self.dev.as_ref().and_then(|d| d.take_rewind()) {
            let r = self.dev_rewind(to);
            match &r {
                Ok(()) => say(format!("dev: chain taken back to block {} {}", to.0, to.1)),
                Err(e) => say(format!("dev: revert to block {} refused: {e}", to.0)),
            }
            if let Some(d) = &self.dev {
                d.rewound(r);
            }
        }
        if let Some(d) = &self.dev {
            d.set_min_gap(self.mine_period.max(self.spec.xdpos.period).max(1));
        }
        // The fence (ADR-010 section 8) counts wall seconds of connected time with valid gossip.
        // Credit elapsed monotonic time so a delayed loop cannot drop seconds.
        let was = self.unit.fence_mut().open();
        let peers = self.peers.peer_count();
        let now = Instant::now();
        let bridge = fence_bridge(&self.spec, self.bft.round());
        let heard = fence_heard(
            self.core.head().0,
            &self.spec,
            self.heard_at,
            now,
            self.swap.cold_start,
            bridge,
        );
        self.unit
            .fence_mut()
            .credit_bridged(now, peers, heard, bridge);
        let left = self.unit.fence_mut().left();
        if !was && !self.unit.fence_mut().open() {
            let clock = fence_clock(peers, heard, now, bridge, left > self.fence_left);
            if self.fence_clock != Some(clock) {
                self.fence_clock = Some(clock);
                say(fence_clock_line(clock, left, peers, heard, now, bridge));
            }
        }
        self.fence_left = left;
        if !was && self.unit.fence_mut().open() {
            say("fence open: the quiet window passed, signing starts");
            self.doppelganger = false;
        }
        let fence_open = self.unit.fence_mut().open();
        let signer_ok = !self.dead && self.probe_remote();
        self.mining
            .report(fence_open, self.doppelganger && !fence_open, signer_ok);
        if self.mining.paused() {
            let head = self.core.hist.read().tip().hash;
            if head != self.last_head {
                self.last_head = head;
            }
            return;
        }
        self.finish_pending();
        self.vote_siblings();
        // The head as the BFT machine sees it: the history's tip. `Core::head` is the store's head, which a
        // block reaches before the history does (`Core::import` commits, then derives and pushes); a tick in
        // between fed the machine a Proposal for a block it could not read yet, `on_proposal` dropped it, `fed`
        // kept it from being fed again, and the votes that had arrived first never made the QC: the leader of
        // the next round timed out with the votes in its pool (the round-37 misses, gate D rehearsal).
        let (n, head) = {
            let h = self.core.hist.read();
            (h.tip_number(), h.tip().hash)
        };
        if head != self.last_head {
            self.last_head = head;
            self.on_head(n, head);
        }
        if n >= self.switch_block() {
            self.v2_tick(n);
        } else {
            self.v1_tick(n);
        }
    }

    /// `--dev` revert: the chain back to `to` (V1 only, within the retained window), and
    /// the safety unit onto a new empty record, so that the heights above `to` can be sealed again.
    /// The key is in memory only (`solo`), so the abandoned blocks exist on no other node.
    fn dev_rewind(&mut self, (number, hash): (u64, B256)) -> Result<(), String> {
        if !self.solo {
            return Err("not a --dev node".into());
        }
        let (tip, at) = {
            let h = self.core.hist.read();
            (h.tip_number(), h.header_at(number).map(|x| x.hash()))
        };
        if at != Some(hash) {
            return Err(format!("block {number} {hash} is not on the chain"));
        }
        if tip >= self.switch_block() {
            return Err(format!(
                "the chain is past the V2 switch (block {}): a revert is for the V1 part of a dev chain",
                self.switch_block()
            ));
        }
        if number < tip {
            self.core.unwind_to(number).map_err(|e| e.to_string())?;
        }
        // the fixtures of the abandoned blocks go with them
        xone_executor::dev_patch::forget_above(number);
        if let Err(e) = crate::devctl::save_patches(&self.dir) {
            say(format!("dev: fixture patches not saved: {e}"));
        }
        static GEN: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = self.dir.join(format!(
            "dev-safety-{}",
            GEN.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let store = FileSafety::open(&dir).map_err(|e| format!("safety store: {e}"))?;
        self.unit
            .restart_on(store)
            .map_err(|e| format!("safety unit: {e}"))?;
        let _ = std::fs::remove_file(self.dir.join("pending.rlp"));
        self.pending = None;
        self.attempted = None;
        self.timer = None;
        self.signed_for.clear();
        self.fed.clear();
        self.last_head = hash;
        self.last_signed_head = Some(number);
        Ok(())
    }

    /// The side blocks that peers sent at the height of the head (geth `handler_eth.go`, `keepsV2Head`): each is
    /// a proposal like any other (`ProposedBlockHandler`, `engine_v2/utils.go:758-790`), the machine decides by the
    /// voting rule (`vote.go:404-446`), not by the head. Ours are fed when they are sealed.
    fn vote_siblings(&mut self) {
        for (h, _) in self.core.take_siblings() {
            let (hash, number) = (h.hash(), h.number);
            self.side.insert(hash, h);
            if self.fed.insert(hash, number).is_none() {
                self.bft_event(Event::Proposal(hash));
            }
        }
        // the side map keeps the blocks of the last rounds only
        if self.side.len() > 64 {
            let tip = self.core.hist.read().tip_number();
            self.side.retain(|_, h| h.number + 8 >= tip);
        }
    }

    /// A new head: the sign transaction of a block that is not ours, and the proposal for the BFT machine.
    fn on_head(&mut self, number: u64, hash: B256) {
        let last = self.last_signed_head.replace(number);
        if number == 0 {
            return;
        }
        let (miner, header) = {
            let h = self.core.hist.read();
            let t = h.tip();
            (t.miner, t.header.clone())
        };
        if let Some(open) = self.shadow.as_mut() {
            // the canonical block of a shadow turn: the transactions both hold
            if let Some(mine) = open.remove(&number) {
                let canon: HashSet<B256> = self
                    .core
                    .hist
                    .read()
                    .tip()
                    .body
                    .transactions
                    .iter()
                    .map(alloy_primitives::keccak256)
                    .collect();
                let shared = mine.iter().filter(|h| canon.contains(*h)).count();
                crate::observe::metrics::sign_shadow("compared", 1);
                crate::observe::metrics::sign_shadow("tx_shared", shared as u64);
                crate::observe::metrics::sign_shadow("tx_canonical", canon.len() as u64);
            }
            open.retain(|n, _| *n > number);
        }
        let head_round = header.extra_fields_v2().ok().map(|f| f.round).unwrap_or(0);
        self.bft_pool
            .observe(miner, "header", head_round, "canonicalHeader");
        forget_below(&mut self.fed, number);
        forget_below(&mut self.signed_for, number);
        if number > self.switch_block()
            && self.fed.insert(hash, number).is_none()
            && miner != self.me
        {
            self.bft_event(Event::Proposal(hash));
        }
        // the pool admits the special transactions of the head's candidates, not only ours
        let set = self.candidates(&self.core.hist.read());
        self.pool.set_authority(Authority::candidates(set));
        let skipped = skipped_sign_blocks(&self.spec, &self.core.hist.read(), last, number);
        if !skipped.is_empty() {
            say(format!(
                "head {number}: also signing {:?}, sign block(s) imported since head {}",
                skipped.iter().map(|(n, _)| n).collect::<Vec<_>>(),
                last.unwrap_or_default()
            ));
        }
        for (n, h) in skipped {
            self.sign_tx_for(n, h);
        }
        self.sign_tx_for(number, hash);
        if let Some((kind, round, digest, a)) = head_sighting(&self.spec, &header, || None) {
            self.sight(kind, round, digest, a);
        }
        self.kick_warm(hash);
    }

    // ---- sign transactions ----

    /// The candidates of the head's epoch: who may send a special transaction (to 0x89 or 0x90) at gas price 0.
    /// geth's pool admits one from a signer of the head (`hasKnownSpecialCalldata`, `legacypool.go:924-939`,
    /// with the signer set the backend keeps for the head, `eth/backend.go:474-485`): V2 the epoch's masternodes and
    /// its candidate pool (standby and penalised included), V1 the masternodes of the snapshot. Before, the pool
    /// admitted only this node's own, so a geth validator's sign transaction never entered an xone block.
    fn candidates(&self, h: &HistInner) -> Vec<Address> {
        let n = h.tip_number();
        if n >= self.switch_block() {
            h.switch_of(n).map_or(vec![], |w| {
                let mut v = h.switch_masternodes(w);
                if let Ok(p) = h.pool(w.number) {
                    v.extend(p.candidates);
                }
                v
            })
        } else {
            h.snaps.get(&n).map_or(vec![], |s| s.get_signers())
        }
    }

    /// The 0x89 transaction for block `number`, every 15th block and every block of this node's, also when
    /// the node is penalised (it is a candidate then, which is the gate).
    fn sign_tx_for(&mut self, number: u64, hash: B256) {
        // a sign transaction goes to the pool and to every peer: not in a shadow run
        if self.shadow.is_some() || self.signed_for.insert(hash, number).is_some() || self.stopped()
        {
            return;
        }
        let candidate = self.candidates(&self.core.hist.read()).contains(&self.me);
        let state_nonce = {
            let (_, head) = self.core.head();
            let mut out = None;
            let _ = self.core.chain.reader().with_state(head, &mut |s| {
                out = Some(xone_state::StateRead::account(&Dyn(s), self.me).map_or(0, |a| a.nonce));
            });
            out
        };
        let pool_nonce = xone_rpc::api::PoolApi::pending_nonce(&*self.pool, self.me).unwrap_or(0);
        let head = self.core.head().0;
        match signtx::emit(
            &self.spec,
            number,
            hash,
            head,
            candidate,
            pool_nonce,
            state_nonce,
            &mut self.unit,
        ) {
            Ok(Some(raw)) => {
                match self.pool.add_raws(&[&raw]).remove(0) {
                    Ok(h) => say(format!("sign transaction {h} for block {number}")),
                    Err(e) => say(format!(
                        "sign transaction for block {number} not added: {e}"
                    )),
                }
                // To the peers, as geth's pool announces a local transaction (`eth/handler.go`
                // `txBroadcastLoop`), and again every transaction of ours still in the pool: a peer
                // that was missing, busy or dropped the first send left a nonce gap that kept every
                // later sign transaction out of a block. One sign block in 15: no flood.
                let own: Vec<_> = self.pool.raws_of(self.me).iter().map(to_wire).collect();
                if !own.is_empty() {
                    let reached = self.peers.broadcast_transactions(own);
                    if reached == 0 {
                        say(format!(
                            "sign transactions not broadcast: 0 of {} peers accepted the packet",
                            self.peers.peer_count()
                        ));
                    }
                }
            }
            Ok(None) => {}
            Err(e) => say(format!("sign transaction for block {number}: {e}")),
        }
    }

    // ---- V1 ----

    fn loader(&self) -> impl Fn(B256) -> bool + Clone + Send + 'static {
        let core = self.core.clone();
        move |h| core.chain.reader().with_state(h, &mut |_| {}).is_ok()
    }

    /// Loads `hash` off the tick path so a later tick finds it warm.
    fn kick_warm(&self, hash: B256) {
        kick_warm(&self.warm, &self.prefetching, hash, self.loader());
    }

    /// True when this eligible turn cannot be built: the parent state did not load by `deadline`. Every tick
    /// of the round tries again, so the leader builds as soon as the load lands. Says so once per round.
    fn parent_cold(&mut self, parent: &Header, round: u64, deadline: Instant) -> bool {
        let hash = parent.hash();
        let t0 = Instant::now();
        // the budget is spent once per round: a later tick of the round only checks
        let deadline = if self.budget_said == round {
            t0
        } else {
            deadline
        };
        if await_warm(&self.warm, &self.prefetching, hash, deadline, self.loader()) {
            let ms = t0.elapsed().as_millis();
            if ms >= 100 {
                say(format!(
                    "round {round}: parent {hash} state loaded on the turn in {ms} ms"
                ));
            }
            return false;
        }
        if self.budget_said != round {
            self.budget_said = round;
            self.tallies.missed_turn();
            say(format!(
                "ERROR round {round}: leader cannot build, the state of parent {} (number {}) did not load \
                 within the slot budget; still loading, will build when it does",
                hash, parent.number
            ));
        }
        true
    }

    fn v1_tick(&mut self, n: u64) {
        if self.synced().is_err() {
            return;
        }
        let (head, parent_creator, ctx, snap_signers, parent) = {
            let h = self.core.hist.read();
            let tip = h.tip();
            if self.attempted == Some((n, tip.hash))
                || v1_retry_held(self.v1_failed, n, tip.hash, Instant::now())
            {
                return;
            }
            let Some(snap) = h.snaps.get(&n) else { return };
            // the header is a skeleton: the context only reads its number and the chain
            let skel = Header {
                number: n + 1,
                parent_hash: tip.hash,
                extra_data: vec![0; 97].into(),
                ..Header::default()
            };
            let c = match h.context(&skel, &tip.header, Some(snap)) {
                Ok(Context::V1(c)) => c,
                Ok(Context::V2(_)) => return,
                Err(e) => return say(format!("no V1 context for block {}: {e}", n + 1)),
            };
            (
                tip.hash,
                tip.miner,
                *c,
                snap.get_signers(),
                tip.header.clone(),
            )
        };
        let epoch = self.spec.xdpos.epoch;
        let me = self.me;
        let now_s = self.clock();
        let slot = match schedule::v1_slot(
            &ctx.parent_masternodes,
            n,
            (n > 0).then_some(parent_creator),
            me,
            epoch,
        ) {
            Ok(s) => s,
            Err(e) => return say(format!("no V1 slot: {e}")),
        };
        if !schedule::v1_may_seal(slot, parent.timestamp, now_s)
            || !timing::v1_header_time_reached(parent.timestamp, self.spec.xdpos.period, now_s)
        {
            return;
        }
        if self.dev_held() {
            return;
        }
        let budget = Duration::from_secs(self.mine_period.max(1));
        if self.parent_cold(&parent, n + 1, Instant::now() + budget) {
            return;
        }
        // a closed gate (disk guard, admin_pauseBlockProcessing) is not an attempt: the slot is
        // tried again once it reopens, so a solo producer does not stall on the same head
        if self.gate.stopped() {
            return;
        }
        // ADR-010: a V1 slot refused by the closed fence is not an attempt. Marking it one left a fresh
        // chain's first sealer stuck at genesis: the head never changes, so the slot was never retried
        // after the window passed (ops/devnet/gate-d.sh, x never sealed block 1).
        if !self.unit.fence_mut().open() {
            if self.fence_leader_said != n + 1 {
                self.fence_leader_said = n + 1;
                say(format!(
                    "block {} not produced: the fence is closed: a start is unproven until the quiet window has passed, {} s left",
                    n + 1,
                    self.unit.fence_mut().left()
                ));
            }
            return;
        }
        // the difficulty and the checkpoint lists depend on the parent only: an error there is the same on
        // every tick, so it spends the slot
        let list = &ctx.parent_masternodes;
        let fixed = turn::difficulty(list, n, (n > 0).then_some(parent_creator), me)
            .map_err(|e| e.to_string())
            .and_then(|d| {
                let number = n + 1;
                let checkpoint = (number.is_multiple_of(epoch) && number >= epoch)
                    .then(|| self.v1_checkpoint(number, list, &snap_signers))
                    .transpose()?;
                Ok((d, checkpoint))
            });
        let permanent = fixed.is_err();
        let built = fixed.and_then(|(d, c)| self.v1_build(&parent, list.len(), d, c));
        if v1_slot_spent(
            built.is_ok(),
            permanent,
            self.unit.signed_up_to(Kind::SealV1),
            n + 1,
        ) {
            self.attempted = Some((n, head));
        }
        if let Err(e) = built {
            // one line per slot, not one per retry
            let again = matches!(self.v1_failed, Some((m, h, _)) if (m, h) == (n, head));
            self.v1_failed = Some((n, head, Instant::now()));
            if !again {
                say(format!("block {} not produced: {e}", n + 1));
            }
        }
    }

    fn v1_build(
        &mut self,
        parent: &Header,
        masternodes: usize,
        difficulty: i64,
        mut checkpoint: Option<seal_v1::Checkpoint>,
    ) -> Result<(), String> {
        if let Some(checkpoint) = &mut checkpoint {
            checkpoint.validators = self.v1_m2(parent.hash(), &checkpoint.masternodes)?;
        }
        let number = parent.number + 1;
        let time = timing::v1_block_time(parent.timestamp, self.spec.xdpos.period, self.clock());
        let h = seal_v1::prepare(&seal_v1::Prepare {
            parent,
            gas_limit: gaslimit::gas_limit_with_floor(
                &self.spec,
                parent.gas_limit,
                number,
                self.gas.ceil(),
                self.gas.floor(),
            ),
            base_fee: gaslimit::base_fee(&self.spec, number),
            difficulty,
            time,
            checkpoint,
            vanity: &[],
        });
        let (body, out) = self.fill(parent, &h, self.me)?;
        let h = assemble(h, &Roots::from(&out));
        // a difficulty-1 block waits a random part of the wiggle before it is sent (`Seal`)
        let mut j = [0u8; 8];
        getrandom::fill(&mut j).map_err(|e| e.to_string())?;
        let delay = timing::v1_release_delay(
            h.timestamp,
            self.clock_ms(),
            u64::try_from(difficulty).unwrap_or(1),
            masternodes,
            u64::from_le_bytes(j),
        );
        self.write_pending(&h, &body)?;
        self.seal_and_send_after(h, body, out, delay)
    }

    /// The `Penalties`, `Validators` and masternode list of the V1 checkpoint `number` (geth `Prepare`,
    /// `xdpos.go:1439-1480`).
    fn v1_checkpoint(
        &self,
        number: u64,
        prev: &[Address],
        signers: &[Address],
    ) -> Result<seal_v1::Checkpoint, String> {
        let h = self.core.hist.read();
        let spec = &self.spec;
        let epoch = spec.xdpos.epoch;
        let era = penalty_era(
            spec.effective.tip_signing.is_active(number),
            spec.effective.tip_randomize.is_active(number),
        );
        let tip2019 = match spec.effective.tip2019 {
            xone_chainspec::ForkBlock::At(b) => b,
            _ => u64::MAX,
        };
        let current = if era == PenaltyEra::Creators {
            let mut counts: BTreeMap<Address, u64> = BTreeMap::new();
            for i in scan_blocks(era, number, epoch, tip2019) {
                if let Some(s) = h.at(i) {
                    *counts.entry(s.miner).or_default() += 1;
                }
            }
            penalties_v1(era, prev, &counts).map_err(|e| e.to_string())?
        } else if era == PenaltyEra::ComebackOnly {
            vec![]
        } else {
            return Err("the V1 penalty list before TIPSigning reads the 0x89 state, which the producer does not".into());
        };
        let mut earlier = BTreeMap::new();
        for i in 1..=v1_limit() {
            if number > epoch * i {
                let key = number - epoch * i;
                let pens = h.header_at(key).map_or(vec![], |s| addresses(&s.penalties));
                earlier.insert(key, pens);
            }
        }
        let removed =
            xone_consensus::v1::checkpoint::checkpoint_penalties(number, epoch, &current, &earlier)
                .map_err(|e| e.to_string())?;
        let masternodes: Vec<Address> = signers
            .iter()
            .filter(|s| !removed.contains(s))
            .copied()
            .collect();
        if masternodes.is_empty() {
            return Err("every signer is penalised".into());
        }
        Ok(seal_v1::Checkpoint {
            masternodes,
            penalties: current,
            // Filled from parent state during the build, where read failures can retry.
            validators: Bytes::new(),
        })
    }

    /// The M2 `validators` bytes of a V1 checkpoint with `masternodes` (geth `GenM2FromRandomize`,
    /// `BuildValidatorFromM2`): from the 0x90 randomize state of the parent `parent`, the list import
    /// checks (`xone_executor::verify_checkpoint_validators`).
    fn v1_m2(&self, parent: B256, masternodes: &[Address]) -> Result<Bytes, String> {
        use xone_state::system_contracts::randomize_0x90 as r90;
        let mut out = None;
        self.core
            .chain
            .reader()
            .with_state(parent, &mut |s| {
                let s = Dyn(s);
                let r: Vec<_> = masternodes
                    .iter()
                    .map(|m| (r90::secrets(&s, *m), r90::opening(&s, *m)))
                    .collect();
                out = Some(xone_consensus::v1::m2::validators(&r).into());
            })
            .map_err(|e| e.to_string())?;
        out.ok_or_else(|| "no parent state for the checkpoint M2 list".into())
    }

    // ---- V2 ----

    fn v2_tick(&mut self, n: u64) {
        if !self.bft.initialized() {
            self.bft_event(Event::Synced);
            if !self.bft.initialized() {
                return;
            }
        }
        if let Some((token, at)) = self.timer {
            if Instant::now() >= at {
                self.timer = None;
                self.bft_event(Event::Timer(token));
            }
        }
        let round = self.bft.round();
        if self.round_start.0 != round {
            self.round_start = (round, Instant::now());
        }
        let qc = self.bft.highest_qc().proposed_block_info.clone();
        let qc_hash = qc.hash;
        if self.attempted == Some((round, qc_hash)) {
            return;
        }
        let found = {
            let h = self.core.hist.read();
            let tip = h.tip();
            match h.by_hash(qc_hash) {
                None => Err(format!("the block of the highest QC (number {}, round {}) is not here", qc.number, qc.round)),
                // when the head has no QC and is the child of the highest-QC block, build
                // on that QC parent (geth FindParentBlockToAssign). The sibling is imported as a
                // side block (keepsV2Head); the QC block's state stays available for root_with.
                Some(p) if p.hash != tip.hash && tip.header.parent_hash != p.hash => Err(format!(
                    "the highest QC is for block {} round {}, not the head {} (no QC for the head yet)",
                    qc.number, qc.round, tip.header.number
                )),
                Some(p) => {
                    let parent = p.header.clone();
                    match self.v2_header(&parent, round, None, self.clock()) {
                        Err(e) => Err(format!("prepare: {e}")),
                        Ok(skel) => match h.context(&skel, &parent, None) {
                            Ok(Context::V2(c)) => {
                                let is_switch = epoch_switch::of_header_spec(&self.spec, &skel)
                                    .is_ok_and(|(s, _)| s);
                                Ok((parent, c, is_switch))
                            }
                            Ok(Context::V1(_)) => Err("a V1 context above the switch".into()),
                            Err(e) => Err(format!("context: {e}")),
                        },
                    }
                }
            }
        };
        let (parent, ctx, switch) = match found {
            Ok(f) => {
                // Warm the highest-QC block before any turn: after a sibling head it is not the head.
                self.kick_warm(f.0.hash());
                f
            }
            Err(why) => {
                if self.sibling(round, &qc) || self.qc_on_sibling(round, &qc) {
                    return;
                }
                return self.stuck(round, &why);
            }
        };
        if let Err(why) = self.synced() {
            return self.stuck(round, why);
        }
        let now_s = self.clock();
        let mp = self.mine_period.max(1);
        if !timing::v2_period_elapsed(parent.timestamp, mp, now_s) {
            return self.stuck(
                round,
                &format!(
                    "mine period {mp} s after parent time {} not over at {now_s}",
                    parent.timestamp
                ),
            );
        }
        match schedule::v2_turn(&self.unit, round, self.spec.xdpos.epoch, &ctx.masternodes) {
            Ok(()) => {
                self.last_skip = None;
                self.eligible_open = Some(round);
            }
            Err(skip) => {
                self.attempted = Some((round, qc_hash));
                // said once per streak of one kind (a penalised node is out of the list for a whole epoch)
                let kind = std::mem::discriminant(&skip);
                if !matches!(skip, schedule::Skip::NotLeader { .. }) && self.last_skip != Some(kind)
                {
                    say(format!("round {round} not proposed: {skip:?}"));
                }
                self.last_skip = Some(kind);
                return;
            }
        }
        if self.dev_held() {
            return;
        }
        // Half the round's timeout from the round's start: the vote of the round must still fit.
        let timeout = self
            .spec
            .xdpos
            .v2
            .as_ref()
            .and_then(|v| v.config_at_round(round))
            .map_or(10, |c| c.timeout_period);
        // A fenced node must not sign, so the fence comes before the parent wait: the skip is said
        // once per round even while the parent state is cold (the seat's turn-watch reads this line).
        if !self.unit.fence_mut().open() {
            let left = self.unit.fence_mut().left();
            if let Some(line) = fenced_leader_line(&mut self.fence_leader_said, n + 1, round, left)
            {
                say(line);
            }
            return;
        }
        if self.parent_cold(
            &parent,
            round,
            self.round_start.1 + Duration::from_secs(timeout.max(2)) / 2,
        ) {
            return;
        }
        // Do not remember the attempt until the block is sealed and imported
        // (or stored as a side sibling). A failed first try — a peer re-serving
        // the uncertified head mid-build, a transient state-view error — must
        // be retried on the next tick of the same round.
        let lists = if self.spec.xdpos.subnet {
            switch.then_some((ctx.masternodes.clone(), Vec::new()))
        } else {
            switch.then_some((ctx.masternodes.clone(), ctx.penalties.clone()))
        };
        if let Err(e) = self.v2_build(&parent, round, lists, now_s) {
            say(format!("block {} (round {round}) not produced: {e}", n + 1));
        } else {
            self.attempted = Some((round, qc_hash));
            self.eligible_open = None;
        }
    }

    /// geth's worker does not mint before the node is synced (`miner/xdpos_worker.go:383-387`). Here: a peer is
    /// connected, the chain service has seen a peer serve nothing above our head at least once since the start
    /// (its caught-up proof), and no peer served linked headers above our head that we have not imported yet.
    /// A block sealed without that reaches no one, or lands beside a chain the network has already extended.
    /// A bare announcement (NewBlockHashes, NewBlock, BlockRangeUpdate, a vote) does not count: any peer can
    /// send one, and geth's worker stops only while its downloader is actually syncing (`miner/miner.go`).
    fn synced(&mut self) -> Result<(), &'static str> {
        if self.solo {
            return Ok(()); // `--dev`: the only validator of a chain made at start; there is no one to wait for
        }
        if self.peers.peer_ids().is_empty() {
            return Err("not synced: no peers");
        }
        self.caught_up |= self.progress.confirmed.load(Ordering::Relaxed);
        if !self.caught_up {
            return Err("not synced: no peer has confirmed our head since the start");
        }
        if self.progress.ahead_of(self.core.head().0) {
            return Err("not synced: a peer served headers above our head");
        }
        Ok(())
    }

    /// The leader's sibling (geth `FindParentBlockToAssign`, `engine_v2/engine.go:3294-3319`): when the head
    /// has no QC and the highest QC is for its parent, a leader builds on the QC block, beside the head. geth
    /// keeps its head and inserts the new block on the side (`keepsV2Head`, `core/blockchain.go:2419-2442`); this
    /// node executes on its head only, so it takes the uncertified head off (`Core::unwind_to`, never below the
    /// committed block) and builds on the QC block on the next tick; the dropped block comes back by the branch
    /// rule if the network extends it. Only when this node leads `round`, is synced, has not proposed the round,
    /// and the mine period after the QC block has passed, and only when the head's round is below `round`
    /// ([`behind_head`]). The dropped blocks' transactions go back to the pool ([`reinject`]). True when it
    /// unwound.
    fn sibling(&mut self, round: u64, qc: &xone_primitives::BlockInfo) -> bool {
        if self.synced().is_err() || self.unit.signed_up_to(Kind::Propose) >= round {
            return false;
        }
        let (leads, depth_one, qc_time, stale) = {
            let h = self.core.hist.read();
            let tip = h.tip();
            let Some(p) = h.by_hash(qc.hash) else {
                return false;
            };
            let leads = HistChain(&h, &HashMap::new())
                .epoch_of_round(round)
                .is_ok_and(|e| {
                    let n = e.masternodes.len() as u64;
                    n > 0
                        && usize::try_from(round % self.spec.xdpos.epoch % n)
                            .ok()
                            .and_then(|i| e.masternodes.get(i))
                            == Some(&self.me)
                });
            (
                leads,
                tip.header.parent_hash == p.hash,
                p.header.timestamp,
                behind_head(&tip.header, round),
            )
        };
        if !leads
            || !depth_one
            || !timing::v2_period_elapsed(qc_time, self.mine_period.max(1), self.clock())
        {
            return false;
        }
        if stale {
            if self.stale_said != round {
                self.stale_said = round;
                say(format!(
                    "round {round}: no sibling: the head's round is not below ours, a quorum has left this round"
                ));
            }
            return false;
        }
        match self.core.unwind_to(qc.number) {
            Ok(dropped) => {
                let back = reinject(&self.pool, &dropped);
                say(format!(
                    "round {round}: the head has no QC; {} block(s) taken off to build on the QC block {} (the leader's sibling); {back} transaction(s) back in the pool",
                    dropped.len(),
                    qc.number
                ));
                self.last_head = B256::ZERO;
                true
            }
            Err(e) => {
                say(format!("round {round}: no sibling: {e}"));
                false
            }
        }
    }

    /// net2040 round 915719: the highest QC is on a sibling of the head that this node holds as a side
    /// block (pushed, or fetched by hash for a vote). geth builds on the QC block whatever the head; here the
    /// sibling becomes the head first, so the turn builds on it at the next tick instead of timing out.
    fn qc_on_sibling(&mut self, round: u64, qc: &xone_primitives::BlockInfo) -> bool {
        if self.synced().is_err() || qc.number != self.core.head().0 {
            return false;
        }
        match self.core.adopt_sibling(qc.hash, self.clock()) {
            Ok(dropped) => {
                let back = reinject(&self.pool, &dropped);
                say(format!(
                    "round {round}: the highest QC is on the held sibling {} of the head (number {}); it is the head now, {back} transaction(s) back in the pool",
                    qc.hash, qc.number
                ));
                self.last_head = B256::ZERO;
                true
            }
            Err(e) => {
                tracing::debug!(target: "producer", "round {round}: QC sibling not adopted: {e}");
                false
            }
        }
    }

    /// Why this tick did not reach the turn check, said once per round when the round is older than a mine
    /// period and two seconds (before that, waiting for the QC of the head or the period is normal).
    fn stuck(&mut self, round: u64, why: &str) {
        let late = self.round_start.1.elapsed() > Duration::from_secs(self.mine_period.max(1) + 2);
        if late && self.stuck_said != round {
            self.stuck_said = round;
            let votes = self
                .votes_in
                .get(&round.saturating_sub(1))
                .copied()
                .unwrap_or(0);
            say(format!(
                "round {round}, head {}: {why}; {votes} peer votes received for round {}",
                self.core.head().0,
                round.saturating_sub(1)
            ));
        }
    }

    fn v2_header(
        &self,
        parent: &Header,
        round: u64,
        switch: Option<(Vec<Address>, Vec<Address>)>,
        now_s: u64,
    ) -> Result<Header, seal_v2::Error> {
        let number = parent.number + 1;
        let mut h = seal_v2::prepare(&seal_v2::Prepare {
            parent,
            round,
            qc: self.bft.highest_qc(),
            me: self.me,
            gas_limit: gaslimit::gas_limit_with_floor(
                &self.spec,
                parent.gas_limit,
                number,
                self.gas.ceil(),
                self.gas.floor(),
            ),
            base_fee: gaslimit::base_fee(&self.spec, number),
            time: timing::v2_block_time(parent.timestamp, self.mine_period.max(1), now_s),
            switch,
        })?;
        if self.spec.xdpos.subnet {
            h.layout = xone_primitives::HeaderLayout::XdcSubnet;
            let (epoch, gap) = (self.spec.xdpos.epoch, self.spec.xdpos.gap);
            if xone_consensus::v2::subnet_snapshot::is_gap_plus_one(number, epoch, gap) {
                let hist = self.core.hist.read();
                let lists = xone_consensus::v2::subnet_snapshot::lists_for(
                    number,
                    epoch,
                    gap,
                    hist.subnet_snap(parent.hash()),
                );
                h.next_validators =
                    xone_consensus::v2::subnet_snapshot::pack(&lists.next_validators);
                h.penalties = xone_consensus::v2::subnet_snapshot::pack(&lists.penalties);
            }
        }
        Ok(h)
    }

    fn v2_build(
        &mut self,
        parent: &Header,
        round: u64,
        switch: Option<(Vec<Address>, Vec<Address>)>,
        now_s: u64,
    ) -> Result<(), String> {
        let h = self
            .v2_header(parent, round, switch, now_s)
            .map_err(|e| e.to_string())?;
        let (body, out) = self.fill(parent, &h, self.me)?;
        let h = assemble(h, &Roots::from(&out));
        self.write_pending(&h, &body)?;
        self.seal_and_send(h, body, Some(out), true)
    }

    // ---- block body ----

    /// Selects the transactions and executes them: a transaction the execution refuses is dropped with the
    /// later ones of its sender, and the block is executed again.
    fn fill(
        &mut self,
        parent: &Header,
        h: &Header,
        author: Address,
    ) -> Result<(Body, BlockOutcome), String> {
        let number = h.number;
        let base_fee = h.base_fee.map(|b| u128::try_from(b).unwrap_or(u128::MAX));
        let (pending, raws) = self.pool.pending_raws(base_fee.unwrap_or(0), self.fifo);
        let p = Params {
            number,
            gas_limit: h.gas_limit,
            soft_gas_cap: 0,
            base_fee,
            max_sign_txs: max_sign_txs(&self.spec),
            fifo: self.fifo,
            priority: self.pool.priority_senders(),
        };
        let stop = self.stop.clone();
        // geth `txFitsSize` (`miner/worker.go:112-114`): the body stays below the size cap the
        // verifier enforces, or our own import refuses the block after its round is signed
        let budget =
            SizeBudget::new(h, None).ok_or("the header leaves no room in the block size budget")?;
        // the first selection charges each transaction its declared gas. Once the body has
        // executed, the receipts give what each transaction really used; the selection is made
        // again charging that (declared gas for the ones not yet executed), which fills the room
        // the declared limits left, and the larger body is executed. A refinement that fails or does
        // not add a transaction is dropped and the last executed body stands, so the block is never
        // over its limit and never holds a transaction the execution refused.
        let mut executed: HashMap<B256, u64> = HashMap::new();
        let mut refused: HashSet<(Address, u64)> = HashSet::new();
        let trc21 = self.trc21_fees(parent)?;
        let select_ms = std::cell::Cell::new(0u128);
        let pick = |executed: &HashMap<B256, u64>, refused: &HashSet<(Address, u64)>| {
            let mut pending = pending.clone();
            for (a, list) in pending.iter_mut() {
                if let Some(n) = refused.iter().filter(|r| r.0 == *a).map(|r| r.1).min() {
                    list.retain(|c| c.tx.tx.nonce < n);
                }
            }
            let mut fees = trc21.clone();
            let t0 = Instant::now();
            let (v, skipped) = select_sized(pending, &p, &raws, budget.clone(), |t| {
                let used = executed.get(&t.hash).copied().unwrap_or(t.tx.gas);
                if stop.load(Ordering::Relaxed) || !fees.charge(t, used) {
                    Commit::Invalid
                } else {
                    Commit::Used(used)
                }
            });
            select_ms.set(select_ms.get() + t0.elapsed().as_millis());
            (v, skipped)
        };
        let pool_txs: usize = pending.values().map(Vec::len).sum();
        let (mut txs, mut skipped): (Vec<Arc<PoolTx>>, Skipped) = pick(&executed, &refused);
        let (mut body, mut out) = drop_refused(
            &mut txs,
            |t| (t.from(), t.tx.nonce),
            |txs| {
                if self.stopped() {
                    return Err("stopped".into());
                }
                let body = self.body_of(txs, &raws);
                Ok(self
                    .execute_body(parent, h, author, &body)?
                    .map(|o| (body, o)))
            },
            |t, e| {
                say(format!(
                    "dropping a transaction the execution refused: {} ({e})",
                    t.hash
                ));
                refused.insert((t.from(), t.tx.nonce));
            },
        )?;
        for _ in 0..2 {
            if out.gas_used.saturating_add(21_000) > h.gas_limit || self.stopped() {
                break;
            }
            let included: Vec<&Arc<PoolTx>> =
                txs.iter().filter(|t| raws.contains_key(&t.hash)).collect();
            for (t, r) in included.iter().zip(&out.receipts) {
                executed.insert(t.hash, r.gas_used);
            }
            let (more, more_skipped) = pick(&executed, &refused);
            if more.len() <= txs.len() {
                break;
            }
            let b = self.body_of(&more, &raws);
            match self.execute_body(parent, h, author, &b)? {
                Ok(o) if o.gas_used <= h.gas_limit => {
                    (body, out, txs, skipped) = (b, o, more, more_skipped);
                }
                _ => break,
            }
        }
        let included: Vec<&Arc<PoolTx>> =
            txs.iter().filter(|t| raws.contains_key(&t.hash)).collect();
        let gas_used: Vec<u64> = out.receipts.iter().map(|r| r.gas_used).collect();
        self.last_fill = Some(FillReport::new(
            &included,
            &gas_used,
            base_fee,
            pool_txs,
            skipped,
            refused.len(),
            select_ms.get(),
        ));
        Ok((body, out))
    }

    fn body_of(&self, txs: &[Arc<PoolTx>], raws: &HashMap<B256, Bytes>) -> Body {
        Body {
            transactions: txs
                .iter()
                .filter_map(|t| raws.get(&t.hash).cloned())
                .collect(),
            uncles: vec![],
            withdrawals: None,
        }
    }

    /// The TRC21 token capacities at `parent` and the token gas price of the block on it.
    fn trc21_fees(&self, parent: &Header) -> Result<Trc21Fees, String> {
        let mut out = None;
        self.core
            .chain
            .reader()
            .with_state(parent.hash(), &mut |s| {
                out = Some(Trc21Fees::read(&self.spec, &Dyn(s), parent.number));
            })
            .map_err(|e| e.to_string())?;
        out.ok_or_else(|| "no parent state".to_string())
    }

    /// Executes `body` on the state after `parent`; the outer error is a state read failure.
    fn execute_body(
        &self,
        parent: &Header,
        h: &Header,
        author: Address,
        body: &Body,
    ) -> Result<Result<BlockOutcome, ExecError>, String> {
        // a `--dev` producer's pending fixtures become this block's pre-state patch
        if let Some(d) = &self.dev {
            crate::devctl::arm_fixtures(d, h.number, parent.hash());
        }
        let mut out = None;
        // Lock order: the store (`with_state`) before the history.
        self.core
            .chain
            .reader()
            .with_state(parent.hash(), &mut |s| {
                let hist = self.core.hist.read();
                out = Some(execute_unsealed(
                    &self.spec,
                    &Dyn(s),
                    h,
                    author,
                    body,
                    parent,
                    &*hist,
                ));
            })
            .map_err(|e| e.to_string())?;
        out.ok_or_else(|| "no parent state".to_string())
    }

    // ---- seal, import, send ----

    fn write_pending(&self, h: &Header, body: &Body) -> Result<(), String> {
        if self.shadow.is_some() {
            return Ok(()); // a shadow block is never sent, so a restart has nothing to finish
        }
        let mut b = Vec::new();
        h.encode(&mut b);
        body.transactions.encode(&mut b);
        write_durable(&self.dir.join("pending.rlp"), &b)
    }

    fn seal_and_send_after(
        &mut self,
        h: Header,
        body: Body,
        built: BlockOutcome,
        delay: Duration,
    ) -> Result<(), String> {
        let sealed = self.seal(h)?;
        if self.shadow.is_some() {
            return self.shadow_turn(sealed, &body, false);
        }
        self.wait(delay);
        if self.stopped() {
            return Err("stopped".into());
        }
        self.import_and_send(sealed, body, Some(built))
    }

    /// `built`: the outcome the block was built with, committed instead of a second execution.
    fn seal_and_send(
        &mut self,
        h: Header,
        body: Body,
        built: Option<BlockOutcome>,
        v2_vote: bool,
    ) -> Result<(), String> {
        let sealed = self.seal(h)?;
        if self.shadow.is_some() {
            return self.shadow_turn(sealed, &body, v2_vote);
        }
        // a block whose time is still ahead waits for it (geth `commitMinedBlock`, `xdpos_worker.go:957-967`)
        let ahead = sealed.timestamp.saturating_sub(self.clock());
        self.wait(Duration::from_secs(ahead));
        if self.stopped() {
            return Err("stopped".into());
        }
        let (hash, number) = (sealed.hash(), sealed.number);
        self.import_and_send(sealed, body, built)?;
        if v2_vote {
            self.fed.insert(hash, number);
            self.bft_event(Event::Proposal(hash));
        }
        Ok(())
    }

    /// The seal: the unit decides, writes its record, then signs (`seal_v1::seal`, `seal_v2::seal`).
    /// [`Worker::seal_now`], timed: the time is the safety record's write and sync plus the signature, and
    /// goes into the "sealed and sent" line, so a stalled disk shows as a number.
    fn seal(&mut self, h: Header) -> Result<Header, String> {
        // disk low: nothing is signed that the store could not keep
        if self.gate.stopped() {
            return Err("disk low: block production paused".into());
        }
        let t = Instant::now();
        let r = self.seal_now(h);
        self.seal_ms = t.elapsed().as_millis();
        r
    }

    fn seal_now(&mut self, h: Header) -> Result<Header, String> {
        self.durability();
        let spec = &self.spec;
        let number = h.number;
        if number > self.switch_block() {
            let round = h.extra_fields_v2().map_err(|e| e.to_string())?.round;
            let bind_bal = spec
                .xdpos
                .v2
                .as_ref()
                .is_some_and(|v| v.is_bal_seal(number));
            #[cfg(feature = "pq-devnet")]
            {
                let on = self.core.hist.read().pq_seals(&h, self.me);
                self.unit.set_pq_active(on);
            }
            // lab only: under a signature profile the seal is a hybrid item for the epoch's gap
            #[cfg(feature = "pq-profiles-lab")]
            if self.unit.has_profile() {
                let extra = h.extra_fields_v2().map_err(|e| e.to_string())?;
                let parent_switch = self
                    .core
                    .hist
                    .read()
                    .switch_of(number.saturating_sub(1))
                    .map_or(0, |w| w.number);
                let gap = xone_consensus::v2::profile::seal_gap(spec, &h, &extra, parent_switch)
                    .map_err(|e| e.to_string())?;
                return seal_v2::seal_profiled(h, round, gap, &mut self.unit, bind_bal)
                    .map_err(|e| e.to_string());
            }
            return seal_v2::seal(h, round, &mut self.unit, bind_bal).map_err(|e| e.to_string());
        }
        let epoch = spec.xdpos.epoch;
        let tip_randomize = spec.effective.tip_randomize.is_active(number);
        let checkpoint = {
            let hist = self.core.hist.read();
            let cp = number - number % epoch;
            (cp != number && cp != 0)
                .then(|| hist.header_at(cp).map(std::borrow::Cow::into_owned))
                .flatten()
        };
        let s = seal_v1::seal(h, &mut self.unit, epoch, checkpoint.as_ref(), tip_randomize)
            .map_err(|e| e.to_string())?;
        if let Some(m2) = s.needs_m2 {
            return Err(format!(
                "the assigned M2 is {m2}: a co-signature of another masternode is not wired"
            ));
        }
        Ok(s.header)
    }

    /// `--mine.shadow`: what a sealed block would have been, kept as numbers. The block is not imported, not
    /// sent and not announced; its transactions are only hashed. Counts: built, ready within one mine period
    /// of its own timestamp, header accepted by the node's rules on its parent, and (later, in `on_head`) the
    /// transactions it shares with the canonical block of its number. The V2 vote is signed by the machine
    /// into the shadow record and counted in `bft_event`; it is not broadcast there.
    fn shadow_turn(&mut self, sealed: Header, body: &Body, v2_vote: bool) -> Result<(), String> {
        use crate::observe::metrics::sign_shadow;
        let hash = sealed.hash();
        let number = sealed.number;
        let period = self.mine_period.max(self.spec.xdpos.period);
        let ready_ms = self.clock_ms();
        sign_shadow("turn", 1);
        if ready_ms <= (sealed.timestamp + period) * 1000 {
            sign_shadow("on_time", 1);
        }
        let parent = {
            let h = self.core.hist.read();
            let tip = h.tip();
            (tip.hash == sealed.parent_hash).then(|| tip.header.clone())
        }
        .or_else(|| self.side.get(&sealed.parent_hash).cloned());
        // a block stamped ahead of our clock is checked at its own time: the wait is not simulated
        let valid = match &parent {
            Some(p) => self
                .core
                .check_header(&sealed, p, sealed.timestamp.max(self.clock())),
            None => Err("parent not held".into()),
        };
        match &valid {
            Ok(()) => sign_shadow("header_valid", 1),
            Err(e) => {
                sign_shadow("header_invalid", 1);
                say(format!("shadow block {number} {hash}: header refused: {e}"));
            }
        }
        let txs: Vec<B256> = body
            .transactions
            .iter()
            .map(alloy_primitives::keccak256)
            .collect();
        say(format!(
            "shadow block {number} {hash} built and signed, not sent ({} txs, header {})",
            txs.len(),
            if valid.is_ok() { "valid" } else { "refused" }
        ));
        if let Some(open) = self.shadow.as_mut() {
            open.insert(number, txs);
            while open.len() > 64 {
                open.pop_first();
            }
        }
        if v2_vote {
            // the machine reads the header from `side` for the vote; it is taken out again at once
            self.side.insert(hash, sealed);
            self.fed.insert(hash, number);
            self.bft_event(Event::Proposal(hash));
            self.side.remove(&hash);
        }
        Ok(())
    }

    fn import_and_send(
        &mut self,
        h: Header,
        body: Body,
        built: Option<BlockOutcome>,
    ) -> Result<(), String> {
        // the last guard: nothing of a shadow run is stored or sent, whatever path got here
        if self.shadow.is_some() {
            return Err("--mine.shadow never imports or sends".into());
        }
        let hash = h.hash();
        let number = h.number;
        let ts = h.timestamp;
        let t = Instant::now();
        let out = match built {
            Some(b) => self
                .core
                .import_built(h.clone(), body.clone(), self.me, b, self.clock()),
            None => self.core.import(h.clone(), body.clone(), self.clock()),
        }
        .map_err(|e| e.to_string())?;
        // `pending.rlp` stays until the block is sent: a stop between the import and the send
        // leaves it, and the restart sends the stored head (`sendable`)
        let pending = self.dir.join("pending.rlp");
        if !sendable(&out, hash, self.core.head().1) {
            let _ = std::fs::remove_file(&pending);
            return Err(format!("not adopted: {out:?}"));
        }
        // A same-height sibling of an uncertified head is stored as a side block (geth
        // keepsV2Head). That is success: the block is sealed, broadcast, and voted. The
        // canonical head stays until a child of the sibling arrives and reorgs.
        let td = self.core.hist.read().td;
        match out {
            Outcome::Extended | Outcome::Adopted { .. } => {
                self.last_head = hash;
                if let Some(d) = &self.dev {
                    d.produced_at(ts, now());
                    // impersonated senders are saved with the patches
                    if xone_executor::dev_patch::patch_for(number, h.parent_hash).is_some()
                        || !xone_executor::dev_patch::senders().is_empty()
                    {
                        if let Err(e) = crate::devctl::save_patches(&self.dir) {
                            say(format!("dev: fixture patches not saved: {e}"));
                        }
                    }
                }
                self.peers.set_head(hash, td);
            }
            Outcome::Side => {
                self.side.insert(hash, h.clone());
                self.last_head = hash;
                if let Some(d) = &self.dev {
                    d.produced_at(ts, now());
                }
            }
            // the head already (imported before a stop, sent now); `sendable` refused the rest
            Outcome::Known | Outcome::Stateless => {
                self.last_head = hash;
                self.peers.set_head(hash, td);
            }
        }
        let msg = Message::NewBlock(Box::new(NewBlock {
            block: Block {
                header: h,
                transactions: body.transactions.iter().map(to_wire).collect(),
                uncles: vec![],
                withdrawals: body
                    .withdrawals
                    .map(|w| w.into_iter().map(xone_net::eth::Raw).collect()),
            },
            td,
        }));
        for p in self.peers.peer_ids() {
            let _ = self.peers.send(&p, msg.clone());
        }
        let _ = std::fs::remove_file(&pending);
        let import_ms = t.elapsed().as_millis();
        let fill = self.last_fill.take().unwrap_or_default();
        self.tallies.built(&fill.metrics(self.seal_ms, import_ms));
        say(format!(
            "block {number} {hash} sealed and sent (seal {} ms, import {} ms, {})",
            self.seal_ms,
            import_ms,
            fill.line()
        ));
        self.sign_tx_for(number, hash);
        Ok(())
    }

    // ---- the BFT machine ----

    /// The durability of the block store (`xone_db::Durability`, ADR-010 section 9), handed to the unit
    /// and the machine before every signature: only `Durable` signs. A producer's store commits each block
    /// to the device (no group commit, `services::build`), so anything else is a fault and is logged.
    fn durability(&mut self) -> Durability {
        let d = self.core.chain.with_store(|s| s.durability());
        if d != self.dur {
            say(format!("store durability {d:?}"));
            self.dur = d;
        }
        self.unit.set_durability(d);
        d
    }

    /// The BFT messages of the peers, in arrival order: verified and handled by the machine, then relayed
    /// to the other peers when the machine verified them and found nothing wrong (geth `Bfter.Vote`, `Timeout`,
    /// `SyncInfo`: verify, `tryForward`, handle; `eth/bft/handler.go:187-229`).
    fn inbound(&mut self) {
        for (from, msg) in inbound_batch(&self.bft_in) {
            if self.stopped() {
                continue;
            }
            self.sight_msg(&msg);
            if !self.bft.initialized() {
                // before the V2 switch, or not seeded yet: geth's engine is not ready either. The relay's
                // machine forgets what it cannot judge, so a later copy is handled.
                if let Some(r) = &mut self.relay {
                    r.handle(&self.core, from, &msg);
                }
                continue;
            }
            let tag = self.tags.tag(from);
            let ev = match &msg {
                BftMessage::Vote(v) => {
                    let r = v.proposed_block_info.round;
                    *self.votes_in.entry(r).or_default() += 1;
                    while self.votes_in.len() > 16 {
                        self.votes_in.pop_first();
                    }
                    // a vote for a block we do not hold: ask the sender for that block
                    let info = &v.proposed_block_info;
                    let have = self.core.hist.read().number_of(info.hash);
                    if self
                        .wants
                        .want_if_missing(have, from, info.hash, info.number)
                    {
                        say(format!(
                            "vote for unknown block {} {} from {}; requesting it",
                            info.number,
                            info.hash,
                            super::short(&from)
                        ));
                    }
                    Event::Vote(v.clone(), Some(tag))
                }
                BftMessage::Timeout(t) => Event::Timeout(t.clone(), Some(tag)),
                BftMessage::SyncInfo(s) => Event::SyncInfo(s.clone(), Some(tag)),
            };
            if self.mining.paused() {
                // the machine does not run while paused, so only a signature of a masternode
                // counts as valid gossip
                if self.paused_gossip_valid(&msg) {
                    self.heard_at = Some(Instant::now());
                }
                // nor does it relay: the relay's follower machine verifies and relays instead
                if let Some(r) = &mut self.relay {
                    r.handle(&self.core, from, &msg);
                }
                continue;
            }
            if self.bft_event(ev) {
                self.heard_at = Some(Instant::now());
                self.peers.relay_bft(&msg, &from);
            }
        }
    }

    /// whether a BFT message heard while paused is valid gossip for the fence: a vote or a timeout
    /// whose signature recovers to a masternode of the head's epoch other than this node. A SyncInfo
    /// carries no signature of its sender and does not count.
    fn paused_gossip_valid(&self, msg: &BftMessage) -> bool {
        signed_by_another_masternode(
            &self.spec,
            msg,
            self.me,
            || bft_role_keys(&self.core, msg),
            |a| {
                let h = self.core.hist.read();
                HistChain(&h, &self.side)
                    .epoch(&h.tip().hash)
                    .is_ok_and(|e| e.masternodes.contains(a))
            },
        )
    }

    /// ADR-010 section 8.3: a vote or a timeout of our key from the network.
    /// The signer is recovered once for the pool status, the recent sightings and the record.
    fn sight_msg(&mut self, msg: &BftMessage) {
        use xone_consensus::v2::cert::{timeout_payload, vote_payload};
        let (kind, what, round, digest, domain, payload, sig) = match msg {
            BftMessage::Vote(v) => {
                let info = &v.proposed_block_info;
                let digest = vote_digest(info, v.gap_number);
                (
                    Kind::Vote,
                    "vote",
                    info.round,
                    digest,
                    xone_primitives::Domain::VoteV2,
                    vote_payload(info, v.gap_number),
                    &v.signature,
                )
            }
            BftMessage::Timeout(t) => {
                let digest = timeout_digest(t.round, t.gap_number);
                (
                    Kind::Timeout,
                    "timeout",
                    t.round,
                    digest,
                    xone_primitives::Domain::TimeoutV2,
                    timeout_payload(t.round, t.gap_number),
                    &t.signature,
                )
            }
            BftMessage::SyncInfo(_) => return,
        };
        let Some(a) = pq_aware_signer(&self.spec, domain, &digest, &payload, sig, || {
            bft_role_keys(&self.core, msg)
        }) else {
            return;
        };
        if self.committee.keeps(&self.core, &self.me, &a) {
            self.bft_pool.observe(a, what, round, "bftGossip");
            record_recent_sight(&self.swap.recent_sights, a);
        }
        self.sight(kind, round, digest, a);
    }

    /// A signature of our key (`signer`) that the record does not explain (another process on the key, or
    /// a stale record) raises the record and restarts the quiet window.
    fn sight(&mut self, kind: Kind, round: u64, digest: B256, signer: Address) {
        if signer != self.me {
            return;
        }
        match self.unit.sight(kind, round, digest) {
            Ok(false) => {}
            Ok(true) => {
                self.doppelganger = true;
                say(format!(
                "fence closed: our key signed {kind:?} round {round} ({digest}) and this process did not; the quiet window restarts (ADR-010 section 8)"
                ));
            }
            Err(e) => {
                say(format!("stopping: the sighting could not be written: {e}"));
                self.dead = true;
            }
        }
    }

    /// Devnet only: the unit signs the vote or timeout of `fx` hybrid when the registry keys of its
    /// epoch hold ours (the peers then verify it with the hybrid scheme), else as today.
    #[cfg(feature = "pq-devnet")]
    fn pq_activate(&mut self, fx: &[xone_consensus::v2::bft::Effect]) {
        use xone_consensus::v2::bft::{Effect, Outbound};
        use xone_primitives::pq_registry::Role;
        // ponytail: one setting per step, by its first message; no step signs in two epochs today
        let Some((role, gap)) = fx.iter().find_map(|e| match e {
            Effect::Send(Outbound::Vote { gap, .. }) => Some((Role::Vote, *gap)),
            Effect::Send(Outbound::Timeout { gap, .. }) => Some((Role::Timeout, *gap)),
            _ => None,
        }) else {
            return;
        };
        let (on, backup) = self
            .core
            .hist
            .read()
            .pq_keys(role, gap)
            .and_then(|k| k.get(&self.me))
            .map_or((false, false), |e| {
                (true, e.len() == xone_consensus::v2::hybrid::BACKUP_ENTRY)
            });
        self.unit.set_pq_active(on);
        // a backup entry is in the map only from the switch epoch (`hybrid::registry_keys`)
        self.unit.set_pq_backup_active(backup);
    }

    /// One event and everything it causes. True when the machine checked the message's signatures and
    /// scored no peer for it: only then is a peer's message valid gossip and relayed (geth relays what
    /// `verifyVote` and its siblings call verified). A message the machine ignored was never checked.
    fn bft_event(&mut self, ev: Event) -> bool {
        let mut clean = true;
        let mut first = true;
        let mut q = VecDeque::from([ev]);
        while let Some(ev) = q.pop_front() {
            if self.stopped() {
                return false;
            }
            let dur = self.durability();
            let fx = {
                let h = self.core.hist.read();
                self.bft.step(&HistChain(&h, &self.side), dur, ev)
            };
            if std::mem::take(&mut first) {
                clean = self.bft.verified();
            }
            #[cfg(feature = "pq-devnet")]
            self.pq_activate(&fx);
            // lab only: a timeout under a `HeadView` profile is signed for the epoch of the head's round
            #[cfg(feature = "pq-profiles-lab")]
            {
                let round = facts(self.core.hist.read().tip()).round;
                self.unit.set_profile_head_round(round);
            }
            let t = Instant::now();
            let driven = drive(&self.bft, &mut self.unit, fx);
            if t.elapsed() > Duration::from_millis(500) {
                say(format!(
                    "slow safety write: a BFT step took {} ms to persist and sign",
                    t.elapsed().as_millis()
                ));
            }
            let d = match driven {
                Ok(d) => d,
                Err(e) => {
                    say(format!("stopping: {e}"));
                    self.dead = true;
                    return clean;
                }
            };
            // the quiet window (ADR-010) refuses every signature for a while after a start: that is a skip,
            // not a fault, and `drive` keeps the rest of the step (the round timer above all).
            // One line per round, so a fenced leader turn is not silent.
            if let Some(round) = d.fenced {
                if self.fence_said != round {
                    self.fence_said = round;
                    say(format!(
                        "fence closed: a signature of round {round} was refused, {} s of the quiet window left (ADR-010)",
                        self.unit.fence_mut().left()
                    ));
                }
            }
            if !d.scores.is_empty() {
                clean = false;
            }
            // the machine found the message invalid (bad signature, not a masternode, oversized): score the
            // sender, so a flood of junk ends its session instead of costing a recovery each
            for (tag, off) in &d.scores {
                if let Some(id) = self.tags.peer(*tag) {
                    self.peers.report(&id, net_offence(*off));
                }
            }
            for l in &d.commits {
                say(format!("committed block {} round {}", l.number, l.round));
            }
            for s in &d.stores {
                let mut b = Vec::new();
                s.encode(&mut b);
                if let Err(e) = write_durable(&self.dir.join("syncinfo.rlp"), &b) {
                    say(format!("the sync info is not kept: {e}"));
                }
            }
            if let Some((token, after)) = d.timer {
                self.timer = Some((token, Instant::now() + after));
            }
            if let Some((_, mp)) = d.rounds.last() {
                self.mine_period = *mp;
            }
            // the PQ time-to-QC series: from entering a round to holding its quorum certificate (formed
            // here or received); a measurement only, no decision reads it
            #[cfg(any(feature = "pq-devnet", feature = "pq-profiles-lab"))]
            {
                for s in &d.stores {
                    let qc_round = s.highest_quorum_cert.proposed_block_info.round;
                    if let Some((round, at)) = self.pq_round_start {
                        if qc_round == round {
                            crate::observe::metrics::pq_time_to_qc(at.elapsed());
                            self.pq_round_start = None;
                        }
                    }
                }
                if let Some((round, _)) = d.rounds.last() {
                    self.pq_round_start = Some((*round, Instant::now()));
                }
            }
            record_proofs(&self.tallies, &d.proofs);
            record_equivocations(&self.tallies, &self.core.evidence, &d.equivocations);
            for (kind, why) in &d.refused {
                say(format!("the safety unit refused a {kind:?}: {why}"));
            }
            for v in d.votes {
                let i = &v.proposed_block_info;
                say(format!(
                    "bft vote: round {} block {} hash {:#x}",
                    i.round, i.number, &i.hash
                ));
                if self.shadow.is_some() {
                    crate::observe::metrics::sign_shadow("vote_signed", 1);
                } else {
                    self.peers.broadcast_bft(&BftMessage::Vote(v.clone()));
                    self.own_vote = Some(v.clone());
                }
                q.push_back(Event::Vote(v, None));
            }
            for t in d.timeouts {
                // a second timeout of the same round: the round did not advance since the last timer
                let retry = self.timeout_said == t.round;
                if self.timeout_said != t.round {
                    self.timeout_said = t.round;
                    let votes = self.votes_in.get(&t.round).copied().unwrap_or(0);
                    let head = self.core.head().0;
                    // why the votes made no QC: what the machine holds for the round against the head's epoch
                    let why = {
                        let h = self.core.hist.read();
                        let c = HistChain(&h, &self.side);
                        let held: Vec<String> = self
                            .bft
                            .votes_at(t.round)
                            .map(|(a, v)| {
                                format!(
                                    "{}:{}@{}/gap{}",
                                    &a.to_string()[..6],
                                    v.proposed_block_info.number,
                                    &v.proposed_block_info.hash.to_string()[..8],
                                    v.gap_number
                                )
                            })
                            .collect();
                        let epoch = c.epoch(&h.tip().hash).map_or_else(
                            |e| format!("epoch of the head: {e}"),
                            |e| {
                                format!(
                                    "head {} epoch gap {} with {} masternodes, candidates {}",
                                    &h.tip().hash.to_string()[..8],
                                    e.gap,
                                    e.masternodes.len(),
                                    c.candidates(e.gap).map_or(0, |x| x.len())
                                )
                            },
                        );
                        format!("held [{}]; {epoch}", held.join(" "))
                    };
                    say(format!("timeout round {} detail: {why}", t.round));
                    say(format!(
                        "timeout for round {} sent (head {head}, {votes} peer votes received for round {}, highest QC round {})",
                        t.round,
                        t.round,
                        self.bft.highest_qc().proposed_block_info.round
                    ));
                }
                self.tallies.timeout();
                if self.eligible_open == Some(t.round) {
                    self.tallies.missed_turn();
                    self.eligible_open = None;
                }
                if self.shadow.is_none() {
                    // The first timeout of a round goes once to each peer (a peer that already has the vote is
                    // skipped). A retry goes to every peer again: when the other signers sit behind a closed
                    // fence after a full stop, this signer's same-round timeout and vote are the only live
                    // gossip they can hear, and the per-peer filter would drop the byte-identical copy
                    // (ADR-010 section 16).
                    let send = |m: &BftMessage| {
                        if retry {
                            self.peers.resend_bft(m)
                        } else {
                            self.peers.broadcast_bft(m)
                        }
                    };
                    send(&BftMessage::Timeout(t.clone()));
                    if let Some(v) = self
                        .own_vote
                        .as_ref()
                        .filter(|v| v.proposed_block_info.round == t.round)
                    {
                        send(&BftMessage::Vote(v.clone()));
                    }
                }
                q.push_back(Event::Timeout(t, None));
            }
            for s in d.sync_infos {
                if self.shadow.is_none() {
                    self.peers.broadcast_bft(&BftMessage::SyncInfo(s));
                }
            }
        }
        clean
    }
}

/// BFT messages one tick takes from the channel. A tick is at least `TICK` (50 ms), so this is about 5000
/// a second, far above what a committee sends, while a flood can no longer hold the seal turn and the timers
/// behind a drain of the whole channel; the rest waits for the next tick.
const INBOUND_PER_TICK: usize = 256;

fn inbound_batch<T>(rx: &Receiver<T>) -> Vec<T> {
    rx.try_iter().take(INBOUND_PER_TICK).collect()
}

/// The wire offence of a machine's `ScorePeer`. An invalid message counts as `Malformed`
/// (10 points, ten in a short window end the session), not `Invalid` (25): a signer outside the committee
/// or a wrong gap can also come from an honest relay while this node's epoch view lags at a switch, and
/// that must not ban the peer; a junk flood still ends the session within its first dozen messages.
/// ponytail: one weight for every `Invalid`; split the machine's offence by cause if the lag case is ever seen.
fn net_offence(o: xone_consensus::v2::bft::Offence) -> xone_primitives::limits::Offence {
    match o {
        xone_consensus::v2::bft::Offence::Invalid => xone_primitives::limits::Offence::Malformed,
        xone_consensus::v2::bft::Offence::Oversized => xone_primitives::limits::Offence::Oversized,
    }
}

fn v1_limit() -> u64 {
    xone_consensus::v1::checkpoint::LIMIT_PENALTY_EPOCH
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(0))
}

// ---- the service ----

fn record_recent_sight(map: &Arc<std::sync::Mutex<HashMap<Address, Instant>>>, addr: Address) {
    let mut g = map.lock().unwrap_or_else(|e| e.into_inner());
    if g.len() > 512 {
        let now = Instant::now();
        g.retain(|_, t| now.duration_since(*t) < Duration::from_secs(3600));
    }
    g.insert(addr, Instant::now());
}

/// Records the signer of a gossip vote or timeout in the liveness book and the recent sightings, only
/// when `keep` accepts it: a key that is not in the committee cannot sign a valid message, and a random
/// signature recovers to a random address, so recording it would let a peer grow both without bound.
fn observe_bft_msg(
    spec: &ChainSpec,
    msg: &BftMessage,
    bft_pool: &BftPool,
    sights: &Arc<std::sync::Mutex<HashMap<Address, Instant>>>,
    keys: impl FnOnce() -> Option<BTreeMap<Address, Bytes>>,
    mut keep: impl FnMut(&Address) -> bool,
) {
    use xone_consensus::v2::cert::{timeout_payload, vote_payload};
    let (what, round, digest, domain, payload, sig) = match msg {
        BftMessage::Vote(v) => {
            let info = &v.proposed_block_info;
            (
                "vote",
                info.round,
                vote_digest(info, v.gap_number),
                xone_primitives::Domain::VoteV2,
                vote_payload(info, v.gap_number),
                &v.signature,
            )
        }
        BftMessage::Timeout(t) => (
            "timeout",
            t.round,
            timeout_digest(t.round, t.gap_number),
            xone_primitives::Domain::TimeoutV2,
            timeout_payload(t.round, t.gap_number),
            &t.signature,
        ),
        BftMessage::SyncInfo(_) => return,
    };
    if let Some(a) = pq_aware_signer(spec, domain, &digest, &payload, sig, keys) {
        if keep(&a) {
            bft_pool.observe(a, what, round, "bftGossip");
            record_recent_sight(sights, a);
        }
    }
}

/// How soon one peer may hand the relay again a message the node could not judge before the copy counts as a
/// replay: the net layer's `REPEAT_AFTER`. An honest peer sends a message to us once; a signer's own retry
/// comes one V2 timeout period (10 s or more) later.
const REPLAY_WINDOW: Duration = xone_net::bft_gossip::REPEAT_AFTER;

/// (peer, message) pairs [`Replays`] keeps, oldest first dropped. About 300 KiB.
const REPLAYS_KNOWN: usize = 4096;

/// When each peer last handed the relay each message the node could not judge. A message the relay cannot judge
/// is forgotten (`Peers::forget_bft`), so the same peer's next copy is taken again; a peer that sends it again
/// within [`REPLAY_WINDOW`] is replaying it and gets a light score (`Offence::Useless`).
#[derive(Default)]
struct Replays {
    last: HashMap<(PeerId, B256), Instant>,
    order: VecDeque<(PeerId, B256)>,
}

impl Replays {
    /// `peer` sent `hash`, which the node could not judge, at `now`. True when the same peer sent the same
    /// message within [`REPLAY_WINDOW`] before.
    fn replayed(&mut self, peer: PeerId, hash: B256, now: Instant) -> bool {
        let key = (peer, hash);
        if let Some(prev) = self.last.insert(key, now) {
            return now.saturating_duration_since(prev) < REPLAY_WINDOW;
        }
        self.order.push_back(key);
        while self.last.len() > REPLAYS_KNOWN {
            let Some(old) = self.order.pop_front() else {
                break;
            };
            self.last.remove(&old);
        }
        false
    }
}

/// Verify, then relay, the BFT messages of the peers on a node whose own machine does not handle them: a
/// standby producer, a paused or unseeded signer, a node without a producer. A follower machine (no key, it
/// never signs) checks each message as a producer's machine does: the signer against the masternodes of
/// the epoch its gap names, the round window, the QC and TC of a SyncInfo. Only a verified message that
/// scored no peer is relayed, once per peer and never back to its sender ([`Peers::relay_bft`]). An invalid
/// one scores its sender. One the node cannot judge yet (consensus not seeded, no masternode set for its
/// gap, the QC's block not imported) is forgotten, so a later copy can pass; a peer that sends it again within
/// [`REPLAY_WINDOW`] gets a light score ([`Replays`]).
struct Relay {
    bft: Bft<Secp>,
    peers: Peers,
    /// No side blocks: a follower verifies against its canonical chain.
    side: HashMap<B256, Header>,
    tags: PeerTags,
    /// The head last shown to the machine as a proposal.
    head: B256,
    replays: Replays,
}

impl Relay {
    /// `None` on a chain the node does not relay BFT messages for: one without XDPoS V2, and one that runs
    /// Ethereum rules, whatever its chain spec carries ([`super::relays_bft`], the rule that decides whether
    /// the chain service gets a BFT intake at all).
    fn new(spec: &ChainSpec, peers: Peers) -> Option<Self> {
        if !super::relays_bft(spec) {
            return None;
        }
        let cfg = BftConfig {
            v2: spec.xdpos.v2.clone()?,
            gap: spec.xdpos.gap,
            me: None,
        };
        let rec = xone_consensus::v2::safety::SafetyRecord::new(Address::ZERO);
        Some(Self {
            bft: Bft::new(cfg, Secp, rec).ok()?,
            peers,
            side: HashMap::new(),
            tags: PeerTags::default(),
            head: B256::ZERO,
            replays: Replays::default(),
        })
    }

    /// One message of `from`. True when it was verified and relayed.
    fn handle(&mut self, core: &Core, from: PeerId, msg: &BftMessage) -> bool {
        use xone_consensus::v2::bft::Effect;
        let h = core.hist.read();
        let c = HistChain(&h, &self.side);
        // a new head is a proposal: its QC moves the round as it does on a producer
        let tip = h.tip().hash;
        if tip != self.head {
            self.head = tip;
            let _ = self.bft.step(&c, Durability::Durable, Event::Proposal(tip));
        }
        let tag = self.tags.tag(from);
        let ev = match msg {
            BftMessage::Vote(v) => Event::Vote(v.clone(), Some(tag)),
            BftMessage::Timeout(t) => Event::Timeout(t.clone(), Some(tag)),
            BftMessage::SyncInfo(s) => Event::SyncInfo(s.clone(), Some(tag)),
        };
        let fx = self.bft.step(&c, Durability::Durable, ev);
        let mut scored = false;
        for e in fx {
            if let Effect::ScorePeer { peer, offence } = e {
                scored = true;
                if let Some(id) = self.tags.peer(peer) {
                    self.peers.report(&id, net_offence(offence));
                }
            }
        }
        if self.bft.verified() && !scored {
            drop(h);
            self.peers.relay_bft(msg, &from);
            return true;
        }
        if !scored && !self.judged(&c, msg) {
            drop(h);
            let hash = alloy_primitives::keccak256(msg.encode_body());
            if self.replays.replayed(from, hash, Instant::now()) {
                self.peers
                    .report(&from, xone_primitives::limits::Offence::Useless);
            }
            self.peers.forget_bft(msg);
        }
        false
    }

    /// Whether the node holds what it needs to judge `msg`.
    fn judged(&self, c: &HistChain<'_>, msg: &BftMessage) -> bool {
        if !self.bft.initialized() {
            return false;
        }
        match msg {
            BftMessage::Vote(v) => c.candidates(v.gap_number).is_some_and(|l| !l.is_empty()),
            BftMessage::Timeout(t) => c.candidates(t.gap_number).is_some_and(|l| !l.is_empty()),
            BftMessage::SyncInfo(s) => c
                .header(&s.highest_quorum_cert.proposed_block_info.hash)
                .is_some(),
        }
    }
}

/// The masternodes of the head epoch, read from hist once per head hash.
#[derive(Default)]
struct Committee {
    head: B256,
    set: HashSet<Address>,
}

impl Committee {
    /// Whom the gossip record keeps: the head-epoch masternodes and our own key.
    fn keeps(&mut self, core: &Core, me: &Address, a: &Address) -> bool {
        a == me || self.has(core, a)
    }

    fn has(&mut self, core: &Core, a: &Address) -> bool {
        let h = core.hist.read();
        let tip = h.tip().hash;
        if tip != self.head {
            self.set = HistChain(&h, &HashMap::new())
                .epoch(&tip)
                .map(|e| e.masternodes.iter().copied().collect())
                .unwrap_or_default();
            self.head = tip;
        }
        self.set.contains(a)
    }
}

/// The fencing token of a remote signer: this node's wall-clock milliseconds, at least 1
/// (docs/ops/remote-signer.md: the service refuses a fence more than 10 minutes ahead).
pub(crate) fn fence_now() -> xone_signer::remote::FencingToken {
    let millis = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(1);
    xone_signer::remote::FencingToken(u64::try_from(millis).unwrap_or(u64::MAX).max(1))
}

fn effective_quiet(spec: &ChainSpec, quiet_override: Option<u64>, solo: bool) -> u32 {
    if solo {
        return 0;
    }
    let min = spec.quiet_window();
    let q = quiet_override.unwrap_or(min).max(min);
    u32::try_from(q).unwrap_or(u32::MAX)
}

fn load_runtime_signer(
    source: &str,
    password_or_file: Option<&str>,
    swap: &SignerLoad,
) -> Result<Loaded, String> {
    if source.starts_with("http://")
        || source.starts_with("https://")
        || source.starts_with("unix:")
    {
        let expected = password_or_file
            .filter(|s| !s.trim().is_empty())
            .map(|s| {
                s.parse::<Address>()
                    .map_err(|e| format!("invalid signer address {s}: {e}"))
            })
            .transpose()?;
        let client = |want| {
            xone_signer::remote::HttpRemoteSigner::with_tls(
                source,
                Duration::from_millis(swap.remote_timeout_ms),
                swap.remote_retries,
                want,
                &swap.tls,
            )
        };
        let r = client(expected)?;
        r.health()
            .map_err(|e| format!("remote signer health check failed: {e}"))?;
        let held = if expected.is_some() {
            r.verify_holder()
                .map_err(|e| format!("remote signer verify holder failed: {e}"))?
        } else {
            let accts = r
                .accounts()
                .map_err(|e| format!("remote signer accounts failed: {e}"))?;
            if accts.len() != 1 {
                return Err(format!(
                    "remote signer holds {} keys; specify expected address",
                    accts.len()
                ));
            }
            accts[0]
        };
        // every later reply must recover to the key held now, as at boot
        let r = if expected.is_some() {
            r
        } else {
            client(Some(held))?
        };
        let fence = fence_now();
        let fenced = xone_consensus::unit::Fenced {
            signer: r.clone(),
            fence,
            address: held,
        };
        return Ok((ProdSigner::Remote(fenced), Some(r), true));
    }
    let ks_path = Path::new(source);
    let pw_raw = password_or_file
        .ok_or_else(|| "password or password file is required for a local keystore".to_owned())?;
    let pw_path = Path::new(pw_raw);
    let local = if pw_path.is_file() {
        xone_signer::local_keystore::load(ks_path, pw_path).map_err(|e| e.to_string())?
    } else {
        let pw = xone_signer::Password::new(pw_raw.as_bytes().to_vec());
        let json = xone_signer::read_secret_file(ks_path, 64 * 1024)
            .map_err(|e| format!("keystore: {e}"))?;
        xone_signer::local_keystore::decrypt(&json, &pw).map_err(|e| e.to_string())?
    };
    Ok((ProdSigner::Local(local), None, true))
}

fn check_recent_sighting(
    core: &Core,
    sights: &Arc<std::sync::Mutex<HashMap<Address, Instant>>>,
    addr: Address,
    quiet_secs: u32,
) -> Result<(), String> {
    if quiet_secs == 0 {
        return Ok(());
    }
    let window = Duration::from_secs(u64::from(quiet_secs));
    if let Some(seen) = sights
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&addr)
        .copied()
    {
        let elapsed = seen.elapsed();
        if elapsed < window {
            let rem = window.saturating_sub(elapsed).as_secs().max(1);
            return Err(format!(
                "fence active: recent BFT signature from {addr} seen ({rem}s remaining in quiet window)"
            ));
        }
    }
    let (tip_num, tip_time, tip_miner) = {
        let h = core.hist.read();
        let t = h.tip();
        (t.header.number, t.header.timestamp, t.miner)
    };
    if tip_num > 0 && tip_miner == addr {
        let now_s = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if now_s.saturating_sub(tip_time) < u64::from(quiet_secs) {
            let rem = u64::from(quiet_secs)
                .saturating_sub(now_s.saturating_sub(tip_time))
                .max(1);
            return Err(format!(
                "fence active: recent block {tip_num} sealed by {addr} ({rem}s remaining in quiet window)"
            ));
        }
    }
    Ok(())
}

/// A file in the producer directory that says a safety record was opened for it. `pending.rlp` is
/// removed after every import and `syncinfo.rlp` is V2 only, so without it a V1-only producer left an
/// empty directory and a lost record was silently made again at zero.
const OPENED_MARKER: &str = "safety-opened";

/// The producer directory shows that a safety record was used: a lost record is then refused.
fn producer_history(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut d| d.next().is_some())
}

/// Where a key swapped in at run time keeps its record when the base record is another key's.
pub(crate) fn identity_dir(safety_dir: &Path, who: Address) -> PathBuf {
    safety_dir.join("identities").join(format!("{who:#x}"))
}

/// The identity of the record in `dir`, `None` when there is none or it does not decode.
fn record_identity(dir: &Path) -> Result<Option<Address>, String> {
    if std::fs::metadata(dir.join("safety.rec")).map_or(true, |m| m.len() == 0) {
        return Ok(None);
    }
    let mut store = FileSafety::open(dir).map_err(|e| format!("safety store: {e}"))?;
    match xone_db::safety::SafetyStore::load(&mut store) {
        Ok(Some(l)) => Ok(xone_consensus::v2::safety::SafetyRecord::decode(&l.record)
            .ok()
            .map(|r| r.identity)),
        Ok(None) => Ok(None),
        Err(e) => Err(format!("safety store: {e}")),
    }
}

/// The directory of the record `who` signs with: its `identities/<addr>` one when that exists, else the base.
/// Both holding a record of `who` (left by an older version after the base record was removed) is
/// refused: either can be the newer one, and signing from the older one could sign a round twice.
fn record_dir(safety_dir: &Path, who: Address) -> Result<PathBuf, String> {
    let id = identity_dir(safety_dir, who);
    if !id.join("safety.rec").exists() {
        return Ok(safety_dir.to_path_buf());
    }
    if record_identity(safety_dir)? == Some(who) {
        return Err(format!(
            "safety store: {} and {} both hold a record of {who}; keep the one with the higher rounds and move the other away (docs/ops/keys.md)",
            safety_dir.join("safety.rec").display(),
            id.join("safety.rec").display()
        ));
    }
    Ok(id)
}

/// `signer-swaps.log` shows an earlier swap that made `who` the signer (the log has only swaps
/// that took effect): its record existed, so a missing one was lost.
fn swapped_in_before(safety_dir: &Path, who: Address) -> Result<bool, String> {
    let want: [u8; 20] = who.into();
    xone_db::safety::read_signer_swaps(safety_dir)
        .map(|log| log.iter().any(|e| e.to == Some(want)))
        .map_err(|e| format!("signer-swaps.log: {e}"))
}

/// The safety unit of `signer` for a run-time swap. The record of a key swapped in earlier is under
/// `identities/<addr>`; the base record is used when it is this key's or when there is none. A record
/// that existed before and is gone is `StoreError::Missing`, as at boot (PLAN SK08): the base one when
/// the producer directory shows a history (`history`), an identity one when the swap log shows the key.
fn open_safety_for_identity(
    datadir: &Path,
    signer: ProdSigner,
    quiet: u32,
    history: bool,
) -> Result<Unit, String> {
    let base_dir = super::safety_file::dir(datadir);
    let id_dir = identity_dir(&base_dir, signer.address());
    let store = if record_dir(&base_dir, signer.address())? == id_dir {
        // checked as the other branches are: an identity record cut to 0 bytes is lost, not new
        FileSafety::open_checked(&id_dir, swapped_in_before(&base_dir, signer.address())?)
    } else if base_dir.join("safety.rec").exists() {
        let mut store =
            FileSafety::open_checked(&base_dir, true).map_err(|e| format!("safety store: {e}"))?;
        let matches_base = match xone_db::safety::SafetyStore::load(&mut store) {
            Ok(Some(loaded)) => xone_consensus::v2::safety::SafetyRecord::decode(&loaded.record)
                .is_ok_and(|r| r.identity == signer.address()),
            Ok(None) => true,
            Err(e) => return Err(format!("safety store: {e}")),
        };
        if matches_base {
            Ok(store)
        } else {
            drop(store);
            FileSafety::open_checked(&id_dir, swapped_in_before(&base_dir, signer.address())?)
        }
    } else {
        FileSafety::open_checked(&base_dir, history)
    }
    .map_err(|e| format!("safety store: {e}"))?;
    SafetyUnit::open_or_init(store, signer, quiet).map_err(|e| format!("safety unit: {e}"))
}

/// The producer directory and the safety unit of a run-time swap to `signer`; the marker that a record
/// was opened is left in the producer directory.
fn open_swap_unit(
    datadir: &Path,
    signer: ProdSigner,
    quiet: u32,
) -> Result<(PathBuf, Unit), String> {
    let dir = datadir.join("xone").join("producer");
    let history = producer_history(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let unit = open_safety_for_identity(datadir, signer, quiet, history)?;
    std::fs::write(dir.join(OPENED_MARKER), b"").map_err(|e| e.to_string())?;
    Ok((dir, unit))
}

/// The producer directory and the safety unit of `signer` at boot: the record of a key swapped in
/// earlier is its `identities/<addr>` one, and the marker that a record was opened is
/// left in the producer directory, so a lost record is refused at the next start.
fn open_boot_unit(
    datadir: &Path,
    shadow: bool,
    signer: ProdSigner,
    quiet: u32,
) -> Result<(PathBuf, Unit), String> {
    // `--mine.shadow` keeps its own record and files: a shadow run never touches the real safety record,
    // so a later real seal is not blocked by it, and it cannot be fenced or replayed by it
    let dir = datadir.join("xone").join(if shadow {
        "producer-shadow"
    } else {
        "producer"
    });
    let safety_dir = if shadow {
        datadir.join("xone").join("safety-shadow")
    } else {
        record_dir(&super::safety_file::dir(datadir), signer.address())?
    };
    // a producer that has run left a file here (`safety-opened`, `pending.rlp`, `syncinfo.rlp`):
    // its safety record must still be there
    let history = producer_history(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let store =
        FileSafety::open_checked(&safety_dir, history).map_err(|e| format!("safety store: {e}"))?;
    let unit =
        SafetyUnit::open_or_init(store, signer, quiet).map_err(|e| format!("safety unit: {e}"))?;
    std::fs::write(dir.join(OPENED_MARKER), b"").map_err(|e| e.to_string())?;
    Ok((dir, unit))
}

impl StandbyState {
    fn drain_bft(&mut self) {
        while let Ok((from, msg)) = self.bft_in.try_recv() {
            let (core, committee) = (&self.core, &mut self.committee);
            observe_bft_msg(
                &self.spec,
                &msg,
                &self.bft_pool,
                &self.swap.recent_sights,
                || bft_role_keys(&self.core, &msg),
                |a| committee.has(core, a),
            );
            if let Some(r) = &mut self.relay {
                r.handle(&self.core, from, &msg);
            }
        }
        let (head_hash, head_num, head_miner) = {
            let h = self.core.hist.read();
            let tip = h.tip();
            (tip.hash, tip.header.number, tip.miner)
        };
        if head_hash != self.last_head {
            self.last_head = head_hash;
            if head_num > 0 {
                record_recent_sight(&self.swap.recent_sights, head_miner);
            }
        }
    }

    fn into_active(
        self,
        signer: ProdSigner,
        remote: Option<xone_signer::remote::HttpRemoteSigner>,
        remote_up: bool,
        quiet: u32,
        first: Option<u32>,
        fence: Option<Fence>,
    ) -> Result<Box<Worker>, (Box<StandbyState>, String)> {
        let me = signer.address();
        // lab only: the unit made here has no leaf log, and a classical-only message on a profile chain is refused
        #[cfg(feature = "pq-profiles-lab")]
        if self.spec.pq_profile().is_some() {
            return Err((
                Box::new(self),
                "a run-time key swap is refused under a signature profile".to_owned(),
            ));
        }
        let (dir, mut unit) = match open_swap_unit(&self.swap.datadir, signer, quiet) {
            Ok(v) => v,
            Err(e) => return Err((Box::new(self), e)),
        };
        if let Some(f) = fence {
            // the same key coming back after a failed swap keeps the window it had
            *unit.fence_mut() = f;
        } else if let Some(first) = first {
            unit.fence_mut().set_handover(first);
            say(handover_warning(first, quiet));
        }
        let v2 = match self.spec.xdpos.v2.clone() {
            Some(v) => v,
            None => return Err((Box::new(self), "the chain has no V2 section".to_owned())),
        };
        let bft = match Bft::new(
            BftConfig {
                v2,
                gap: self.spec.xdpos.gap,
                me: Some(me),
            },
            Secp,
            unit.record().clone(),
        ) {
            Ok(b) => b,
            Err(e) => return Err((Box::new(self), e.to_string())),
        };
        if let Err(e) = self.core.chain.with_store_mut(|s| s.set_durable()) {
            return Err((Box::new(self), format!("store durability: {e}")));
        }
        let dur = self.core.chain.with_store(|s| s.durability());
        self.pool.set_authority(Authority::candidates([me]));
        let fence_open = unit.fence_mut().open();
        self.mining
            .set_active_signer(Some(me), fence_open, remote_up);
        say(format!(
            "runtime signer active: {me}, quiet window {}s, safety record: highest voted round {}, last proposal round {}",
            first.unwrap_or(quiet),
            unit.record().highest_voted_round,
            unit.record().signed[2].round
        ));
        Ok(Box::new(Worker {
            core: self.core,
            pool: self.pool,
            peers: self.peers,
            unit,
            bft,
            bft_pool: self.bft_pool,
            me,
            spec: self.spec,
            gas: self.gas,
            mining: self.mining,
            doppelganger: false,
            remote,
            remote_up,
            health_at: Instant::now(),
            stop: self.stop,
            dir,
            last_head: self.last_head,
            committee: Committee::default(),
            warm: std::sync::Arc::new(std::sync::Mutex::new(None)),
            prefetching: std::sync::Arc::new(AtomicBool::new(false)),
            budget_said: 0,
            last_signed_head: None,
            attempted: None,
            v1_failed: None,
            fed: HashMap::new(),
            side: HashMap::new(),
            signed_for: HashMap::new(),
            #[cfg(any(feature = "pq-devnet", feature = "pq-profiles-lab"))]
            pq_round_start: None,
            timer: None,
            mine_period: self.mine_period,
            dead: false,
            bft_in: self.bft_in,
            tags: PeerTags::default(),
            dur,
            round_start: (0, Instant::now()),
            stuck_said: 0,
            stale_said: 0,
            last_skip: None,
            timeout_said: 0,
            own_vote: None,
            tallies: self.tallies,
            eligible_open: None,
            progress: self.progress,
            caught_up: false,
            solo: self.solo,
            pending: None,
            shadow: None,
            seal_ms: 0,
            last_fill: None,
            votes_in: BTreeMap::new(),
            heard_at: None,
            fence_said: 0,
            fence_leader_said: 0,
            fence_clock: None,
            fence_left: u32::MAX,
            gate: self.gate,
            dev: self.dev,
            fifo: self.fifo,
            wants: self.wants,
            swap: self.swap,
            relay: self.relay,
        }))
    }
}

/// The key of a worker taken apart for a swap, kept so a failed swap can put it back.
struct OldSigner {
    signer: ProdSigner,
    remote: Option<HttpRemoteSigner>,
    remote_up: bool,
    fence: Fence,
}

impl Worker {
    fn into_standby(self) -> (Box<StandbyState>, OldSigner) {
        self.pool.set_authority(Authority::Syncing);
        self.mining.set_active_signer(None, false, false);
        let mut unit = self.unit;
        let old = OldSigner {
            fence: *unit.fence_mut(),
            // the store closes here: its lock is free for the next identity
            signer: unit.into_backend(),
            remote: self.remote,
            remote_up: self.remote_up,
        };
        let standby = Box::new(StandbyState {
            core: self.core,
            pool: self.pool,
            peers: self.peers,
            spec: self.spec,
            gas: self.gas,
            mining: self.mining,
            bft_pool: self.bft_pool,
            bft_in: self.bft_in,
            progress: self.progress,
            stop: self.stop,
            tallies: self.tallies,
            gate: self.gate,
            dev: self.dev,
            wants: self.wants,
            solo: self.solo,
            fifo: self.fifo,
            mine_period: self.mine_period,
            last_head: self.last_head,
            committee: Committee::default(),
            swap: self.swap,
            relay: self.relay,
        });
        (standby, old)
    }
}

impl Runner {
    fn stopped(&self) -> bool {
        match self {
            Self::Standby(s) => s.stop.load(Ordering::Relaxed),
            Self::Active(w) => w.stopped(),
        }
    }

    fn process_cmds(mut self) -> Self {
        loop {
            let cmd = {
                let rx = match &self {
                    Self::Standby(s) => &s.swap.cmd_rx,
                    Self::Active(w) => &w.swap.cmd_rx,
                };
                rx.lock().unwrap_or_else(|e| e.into_inner()).try_recv().ok()
            };
            let Some(cmd) = cmd else { break };
            match cmd {
                SignerCmd::Clear { reply, state } => {
                    if !take_cmd(&state) {
                        say("signer clear withdrawn: the caller timed out before the producer took it");
                        continue;
                    }
                    let (old, quiet, datadir) = match &self {
                        Self::Standby(s) => (
                            None,
                            effective_quiet(&s.spec, s.swap.quiet_override, s.solo),
                            s.swap.datadir.clone(),
                        ),
                        Self::Active(w) => (
                            Some(w.me),
                            effective_quiet(&w.spec, w.swap.quiet_override, w.solo),
                            w.swap.datadir.clone(),
                        ),
                    };
                    let now_s = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_secs());
                    let ev = xone_db::safety::SignerSwapEvent {
                        timestamp: now_s,
                        from: old.map(|a| a.into()),
                        to: None,
                        reason: "xone_clearSigner".into(),
                    };
                    if let Err(e) =
                        xone_db::safety::record_signer_swap(&super::safety_file::dir(&datadir), &ev)
                    {
                        let _ = reply.send(Err(format!("safety audit log failed: {e}")));
                        continue;
                    }
                    self = match self {
                        Self::Standby(s) => Self::Standby(s),
                        Self::Active(w) => {
                            say(format!("runtime signer cleared (was {})", w.me));
                            Self::Standby(w.into_standby().0)
                        }
                    };
                    let _ = reply.send(Ok(SignerSwapOutcome {
                        active: false,
                        signer: None,
                        previous_signer: old,
                        quiet_window: quiet,
                    }));
                }
                SignerCmd::Set {
                    loaded,
                    handover,
                    reply,
                    state,
                } => {
                    if !take_cmd(&state) {
                        say("signer swap withdrawn: the caller timed out before the producer took it");
                        continue;
                    }
                    let (signer, remote, remote_up) = *loaded;
                    let (spec, solo, swap_env, core, old, active_quiet_rem) = match &mut self {
                        Self::Standby(s) => (
                            s.spec.clone(),
                            s.solo,
                            s.swap.clone(),
                            s.core.clone(),
                            None,
                            0u32,
                        ),
                        Self::Active(w) => (
                            w.spec.clone(),
                            w.solo,
                            w.swap.clone(),
                            w.core.clone(),
                            Some(w.me),
                            if w.unit.fence_mut().open() {
                                0
                            } else {
                                w.unit.fence_mut().left()
                            },
                        ),
                    };
                    if let Some(why) = static_refusal(swap_env.shadow, spec.chain_id, solo) {
                        let _ = reply.send(Err(why.into()));
                        continue;
                    }
                    let quiet = effective_quiet(&spec, swap_env.quiet_override, solo);
                    let first = handover_first(handover.or(swap_env.handover), quiet);
                    if quiet > 0 && active_quiet_rem > 0 {
                        let _ = reply.send(Err(format!(
                            "quiet window active: {active_quiet_rem}s remaining before switching signer"
                        )));
                        continue;
                    }
                    let new_addr = signer.address();
                    // a key the key manager disabled never signs, as at boot and `miner_start`
                    if let Err(e) = crate::keyman::refuse_disabled(&swap_env.datadir, new_addr) {
                        let _ = reply.send(Err(e));
                        continue;
                    }
                    if let Err(e) = check_recent_sighting(
                        &core,
                        &swap_env.recent_sights,
                        new_addr,
                        first.unwrap_or(quiet),
                    ) {
                        let _ = reply.send(Err(e));
                        continue;
                    }
                    // The old worker goes first (its store lock is released), but its key is kept:
                    // a swap that fails from here puts it back, so a failed swap never leaves a
                    // signing node without a signer.
                    let (standby, kept) = match self {
                        Self::Standby(s) => (s, None),
                        Self::Active(w) => {
                            let (s, k) = w.into_standby();
                            (s, Some(k))
                        }
                    };
                    match standby.into_active(signer, remote, remote_up, quiet, first, None) {
                        Ok(mut w) => {
                            if old.is_none() {
                                w.recover();
                            }
                            self = Self::Active(w);
                            // written once the swap took effect: the log names only keys that became
                            // the signer, which the missing-record check of a later swap relies on
                            let now_s = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .map_or(0, |d| d.as_secs());
                            let ev = xone_db::safety::SignerSwapEvent {
                                timestamp: now_s,
                                from: old.map(|a| a.into()),
                                to: Some(new_addr.into()),
                                reason: "xone_setSigner".into(),
                            };
                            if let Err(e) = xone_db::safety::record_signer_swap(
                                &super::safety_file::dir(&swap_env.datadir),
                                &ev,
                            ) {
                                say(format!(
                                    "signer swap to {new_addr} took effect, but the safety audit log failed: {e}"
                                ));
                            }
                            let _ = reply.send(Ok(SignerSwapOutcome {
                                active: true,
                                signer: Some(new_addr),
                                previous_signer: old,
                                quiet_window: first.unwrap_or(quiet),
                            }));
                        }
                        Err((s, e)) => {
                            let (back, msg) = match (kept, old) {
                                (Some(k), Some(was)) => match s.into_active(
                                    k.signer,
                                    k.remote,
                                    k.remote_up,
                                    quiet,
                                    None,
                                    Some(k.fence),
                                ) {
                                    Ok(w) => (
                                        Self::Active(w),
                                        format!("{e}; {was} stays the signer"),
                                    ),
                                    Err((s, e2)) => (
                                        Self::Standby(s),
                                        format!(
                                            "{e}; {was} could not be put back ({e2}): the node has no signer"
                                        ),
                                    ),
                                },
                                _ => (Self::Standby(s), e),
                            };
                            say(format!("signer swap to {new_addr} failed: {msg}"));
                            self = back;
                            let _ = reply.send(Err(msg));
                        }
                    }
                }
            }
        }
        self
    }

    fn run(mut self) {
        if let Self::Active(w) = &mut self {
            w.recover();
        }
        while !self.stopped() {
            self = self.process_cmds();
            match &mut self {
                Self::Standby(s) => {
                    s.drain_bft();
                    std::thread::sleep(TICK);
                }
                Self::Active(w) => {
                    w.tick();
                    w.wait(TICK);
                }
            }
        }
        say("stopped");
    }
}

pub struct ProducerService {
    runner: Option<Runner>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    /// The worker thread is critical.
    supervisor: crate::lifecycle::Supervisor,
}

impl ProducerService {
    pub fn with_supervisor(mut self, s: crate::lifecycle::Supervisor) -> Self {
        self.supervisor = s;
        self
    }

    /// The disk guard's gate: no block is sealed while it is closed.
    /// `--dev` mining control; `None` on every other node.
    pub fn with_dev(mut self, dev: Option<Arc<crate::devctl::DevControl>>) -> Self {
        match self.runner.as_mut() {
            Some(Runner::Active(w)) => {
                w.dev = dev.filter(|_| w.solo);
                if w.dev.is_some() {
                    match crate::devctl::load_patches(&w.dir) {
                        Ok(0) => {}
                        Ok(n) => say(format!("dev: {n} fixture patches loaded")),
                        Err(e) => say(format!("dev: fixture patches not loaded: {e}")),
                    }
                }
            }
            Some(Runner::Standby(s)) => {
                s.dev = dev.filter(|_| s.solo);
            }
            None => {}
        }
        self
    }

    pub fn with_gate(mut self, gate: crate::diskguard::ImportGate) -> Self {
        match self.runner.as_mut() {
            Some(Runner::Active(w)) => w.gate = gate,
            Some(Runner::Standby(s)) => s.gate = gate,
            None => {}
        }
        self
    }

    /// Shared with the chain follower so a vote for an unknown hash can fetch that block.
    pub fn with_wants(mut self, wants: super::chain::BlockWants) -> Self {
        match self.runner.as_mut() {
            Some(Runner::Active(w)) => w.wants = wants,
            Some(Runner::Standby(s)) => s.wants = wants,
            None => {}
        }
        self
    }

    /// Share producer tallies with the metrics snapshot.
    pub fn with_tallies(mut self, t: std::sync::Arc<Tallies>) -> Self {
        match self.runner.as_mut() {
            Some(Runner::Active(w)) => w.tallies = t,
            Some(Runner::Standby(s)) => s.tallies = t,
            None => {}
        }
        self
    }

    /// Standby follower producer service that accepts `xone_setSigner` at runtime.
    #[allow(
        clippy::too_many_arguments,
        reason = "the config, the chain, the pool, the peers, the BFT channels and the progress of one standby producer"
    )]
    pub fn new_standby(
        cfg: &Config,
        core: Arc<Core>,
        pool: Arc<PoolShared>,
        peers: Peers,
        bft_in: Receiver<(PeerId, BftMessage)>,
        progress: Arc<Progress>,
        gas: Arc<GasTargets>,
        mining: Arc<MiningCtl>,
        bft_pool: Arc<BftPool>,
    ) -> Result<Self, String> {
        let spec = core.spec.clone();
        let solo = cfg.dev.enabled && spec.chain_id == crate::dev::CHAIN_ID;
        let stop = Arc::new(AtomicBool::new(false));
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        mining.attach_cmd_tx(
            cmd_tx,
            SignerLoad::of(cfg, static_refusal(false, spec.chain_id, solo)),
        );
        let swap = SwapEnv {
            datadir: cfg.datadir.clone(),
            quiet_override: cfg.mining.quiet_window,
            handover: cfg.mining.handover,
            cmd_rx: Arc::new(std::sync::Mutex::new(cmd_rx)),
            recent_sights: Arc::new(std::sync::Mutex::new(HashMap::new())),
            shadow: false,
            cold_start: cfg.mining.cold_start,
        };
        let relay = Relay::new(&spec, peers.clone());
        Ok(Self {
            runner: Some(Runner::Standby(Box::new(StandbyState {
                core,
                pool,
                peers,
                spec,
                gas,
                mining,
                bft_pool,
                bft_in,
                progress,
                stop: stop.clone(),
                tallies: Arc::new(Tallies::default()),
                gate: Default::default(),
                dev: None,
                wants: super::chain::BlockWants::default(),
                solo,
                fifo: solo && cfg.dev.order == "fifo",
                mine_period: 2,
                last_head: B256::ZERO,
                committee: Committee::default(),
                swap,
                relay,
            }))),
            stop,
            thread: None,
            supervisor: Default::default(),
        })
    }

    /// Opens the safety record. The key is moved into the unit and goes nowhere else.
    #[allow(
        clippy::too_many_arguments,
        reason = "the signer, the config, the chain, the pool, the peers, the BFT channels and the progress of one producer; a struct would be a redesign of the service wiring"
    )]
    pub fn new(
        signer: ProdSigner,
        cfg: &Config,
        core: Arc<Core>,
        pool: Arc<PoolShared>,
        peers: Peers,
        bft_in: Receiver<(PeerId, BftMessage)>,
        progress: Arc<Progress>,
        gas: Arc<GasTargets>,
        mining: Arc<MiningCtl>,
        bft_pool: Arc<BftPool>,
    ) -> Result<Self, String> {
        let me = signer.address();
        let shadow = cfg.mining.shadow;
        // ADR-010 section 8 on every chain: a private chain can have a second signer on the key too
        // (a copied datadir, a failover), so no chain runs with an inactive fence
        // `--dev` only (`crate::dev::prepare` sets it; `services::build_dev` refuses other chains)
        let solo = cfg.dev.enabled && core.spec.chain_id == crate::dev::CHAIN_ID;
        // The window `plan` checked. A `--dev` key was made in memory at this start and is never written,
        // so no second signer can hold it: its window is 0.
        let quiet = effective_quiet(&core.spec, cfg.mining.quiet_window, solo);
        let remote = match &signer {
            ProdSigner::Remote(f) => Some(f.signer.clone()),
            ProdSigner::Local(_) => None,
        };
        let (remote, remote_up) = match remote {
            None => (None, true),
            Some(r) => {
                let up = match r.health() {
                    Ok(()) => match r.verify_holder() {
                        Ok(addr) => {
                            say(format!(
                                "remote signer reachable at {} and holds {addr}",
                                r.url()
                            ));
                            true
                        }
                        Err(e) => {
                            say(format!(
                                "remote signer at {} does not hold the configured address: {e}; production stays paused until it recovers",
                                r.url()
                            ));
                            false
                        }
                    },
                    Err(e) => {
                        say(format!(
                            "remote signer health check failed at {}: {e}; production stays paused until it recovers",
                            r.url()
                        ));
                        false
                    }
                };
                (Some(r), up)
            }
        };
        let (dir, mut unit) = open_boot_unit(&cfg.datadir, shadow, signer, quiet)?;
        #[cfg(feature = "pq-devnet")]
        load_pq_keys(
            cfg,
            &core.spec,
            &mut unit,
            remote.as_ref().map(|r| (r, r.url())),
        )?;
        #[cfg(feature = "pq-devnet")]
        load_pq_backup_key(cfg, &core.spec, &mut unit)?;
        #[cfg(feature = "pq-profiles-lab")]
        load_profile_signer(cfg, &Arc::new(core.spec.clone()), &mut unit)?;
        if let Some(first) = handover_first(cfg.mining.handover, quiet) {
            unit.fence_mut().set_handover(first);
            say(handover_warning(first, quiet));
        }
        let spec = core.spec.clone();
        let v2 = spec.xdpos.v2.clone().ok_or("the chain has no V2 section")?;
        let bft = Bft::new(
            BftConfig {
                v2,
                gap: spec.xdpos.gap,
                me: Some(me),
            },
            Secp,
            unit.record().clone(),
        )
        .map_err(|e| e.to_string())?;
        // the producer's own sign transactions are admitted: this node is a candidate
        pool.set_authority(Authority::candidates([me]));
        let stop = Arc::new(AtomicBool::new(false));
        let dur = core.chain.with_store(|s| s.durability());
        if !remote_up {
            mining.report(false, false, false);
        }
        say(format!(
            "validator {me}, safety record: highest voted round {}, last proposal round {}, store durability {dur:?}",
            unit.record().highest_voted_round,
            unit.record().signed[2].round
        ));
        let (cmd_tx, cmd_rx) = std::sync::mpsc::channel();
        mining.attach_cmd_tx(
            cmd_tx,
            SignerLoad::of(cfg, static_refusal(shadow, core.spec.chain_id, solo)),
        );
        let swap = SwapEnv {
            datadir: cfg.datadir.clone(),
            quiet_override: cfg.mining.quiet_window,
            handover: cfg.mining.handover,
            cmd_rx: Arc::new(std::sync::Mutex::new(cmd_rx)),
            recent_sights: Arc::new(std::sync::Mutex::new(HashMap::new())),
            shadow,
            cold_start: cfg.mining.cold_start,
        };
        let relay = Relay::new(&spec, peers.clone());
        Ok(Self {
            runner: Some(Runner::Active(Box::new(Worker {
                core,
                pool,
                peers,
                unit,
                bft,
                bft_pool,
                me,
                spec,
                gas: gas.clone(),
                mining: mining.clone(),
                doppelganger: false,
                remote,
                remote_up,
                health_at: Instant::now(),
                stop: stop.clone(),
                dir,
                last_head: B256::ZERO,
                committee: Committee::default(),
                warm: std::sync::Arc::new(std::sync::Mutex::new(None)),
                prefetching: std::sync::Arc::new(AtomicBool::new(false)),
                budget_said: 0,
                last_signed_head: None,
                attempted: None,
                v1_failed: None,
                fed: HashMap::new(),
                side: HashMap::new(),
                signed_for: HashMap::new(),
                #[cfg(any(feature = "pq-devnet", feature = "pq-profiles-lab"))]
                pq_round_start: None,
                timer: None,
                mine_period: 2,
                dead: false,
                bft_in,
                tags: PeerTags::default(),
                dur,
                round_start: (0, Instant::now()),
                stuck_said: 0,
                stale_said: 0,
                last_skip: None,
                timeout_said: 0,
                own_vote: None,
                tallies: std::sync::Arc::new(Tallies::default()),
                eligible_open: None,
                progress,
                caught_up: false,
                solo,
                pending: None,
                shadow: cfg.mining.shadow.then(BTreeMap::new),
                seal_ms: 0,
                last_fill: None,
                votes_in: BTreeMap::new(),
                heard_at: None,
                fence_said: 0,
                fence_leader_said: 0,
                fence_clock: None,
                fence_left: u32::MAX,
                gate: Default::default(),
                dev: None,
                fifo: solo && cfg.dev.order == "fifo",
                wants: super::chain::BlockWants::default(),
                swap,
                relay,
            }))),
            stop,
            thread: None,
            supervisor: Default::default(),
        })
    }
}

impl Service for ProducerService {
    fn name(&self) -> &str {
        "producer"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let r = self
            .runner
            .take()
            .ok_or_else(|| ServiceError("producer restarted".into()))?;
        self.thread = Some(
            self.supervisor
                .thread("producer", move || r.run())
                .map_err(|e| ServiceError(e.to_string()))?,
        );
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A node of an XDPoS V2 chain without a producer (no key, and no standby producer: XDC mainnet). It reads
/// the BFT messages of its peers from the chain service and verifies and relays them ([`Relay`]), so a
/// masternode behind it still gets the votes, timeouts and SyncInfos of the others.
pub struct RelayService {
    run: Option<RelayRun>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    supervisor: crate::lifecycle::Supervisor,
}

/// What the relay thread owns: the chain, the follower machine and the inbox from the chain service.
type RelayRun = (Arc<Core>, Relay, Receiver<(PeerId, BftMessage)>);

impl RelayService {
    /// `None` on a chain without XDPoS V2.
    pub fn new(
        core: Arc<Core>,
        peers: Peers,
        bft_in: Receiver<(PeerId, BftMessage)>,
    ) -> Option<Self> {
        let relay = Relay::new(&core.spec, peers)?;
        Some(Self {
            run: Some((core, relay, bft_in)),
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
            supervisor: Default::default(),
        })
    }

    pub fn with_supervisor(mut self, s: crate::lifecycle::Supervisor) -> Self {
        self.supervisor = s;
        self
    }
}

impl Service for RelayService {
    fn name(&self) -> &str {
        "bft-relay"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let (core, mut relay, rx) = self
            .run
            .take()
            .ok_or_else(|| ServiceError("bft relay restarted".into()))?;
        let stop = self.stop.clone();
        self.thread = Some(
            self.supervisor
                .thread("bft-relay", move || {
                    while !stop.load(Ordering::Relaxed) {
                        match rx.recv_timeout(TICK) {
                            Ok((from, msg)) => {
                                relay.handle(&core, from, &msg);
                            }
                            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                })
                .map_err(|e| ServiceError(e.to_string()))?,
        );
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Executes `txs` until a body executes: each refused transaction is dropped with its sender's
/// later ones (`key` gives sender and nonce) and the rest executed again. A round drops at least
/// one transaction, so there are at most `txs.len() + 1`; a fixed cap would let a few
/// transactions that are pool-valid and block-invalid stop every build (F2).
fn drop_refused<T, O>(
    txs: &mut Vec<T>,
    key: impl Fn(&T) -> (Address, u64),
    mut exec: impl FnMut(&[T]) -> Result<Result<O, ExecError>, String>,
    mut on_drop: impl FnMut(&T, &ExecError),
) -> Result<O, String> {
    loop {
        match exec(txs)? {
            Ok(o) => return Ok(o),
            Err(e) if refused_index(&e).is_some_and(|i| i < txs.len()) => {
                let (from, nonce) = key(&txs[refused_index(&e).unwrap_or_default()]);
                if let Some(t) = txs.iter().find(|t| key(t) == (from, nonce)) {
                    on_drop(t, &e);
                }
                txs.retain(|t| {
                    let (f, n) = key(t);
                    !(f == from && n >= nonce)
                });
            }
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// The transaction a block-execution error blames, when the build can drop it and try again.
fn refused_index(e: &ExecError) -> Option<usize> {
    match e {
        ExecError::Tx { index, .. }
        | ExecError::Execution { index, .. }
        | ExecError::GasLimitReached { index }
        | ExecError::Special { index, .. }
        | ExecError::Denylisted { index, .. } => Some(*index),
        _ => None,
    }
}

/// what one filled block holds (geth-XDC "Committing new block" `txs`, `special_txs`; bsc
/// and rbuilder built-block series).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FillReport {
    pub txs: u64,
    pub special: u64,
    pub gas: u64,
    /// Sum of `gas_used * effective gas price`, wei.
    pub fees_wei: u128,
    /// Pending pool transactions offered to the selection.
    pub pool: u64,
    pub skipped: Skipped,
    /// Transactions the execution refused (dropped with their sender's later ones).
    pub refused: u64,
    pub select_ms: u128,
}

impl FillReport {
    fn new(
        included: &[&Arc<PoolTx>],
        gas_used: &[u64],
        base_fee: Option<u128>,
        pool: usize,
        skipped: Skipped,
        refused: usize,
        select_ms: u128,
    ) -> Self {
        let n = |x: usize| u64::try_from(x).unwrap_or(u64::MAX);
        let price = |t: &PoolTx| match base_fee {
            None => t.fee_cap(),
            Some(b) => t.fee_cap().min(b.saturating_add(t.tip_cap())),
        };
        Self {
            txs: n(included.len()),
            special: n(included.iter().filter(|t| t.is_special()).count()),
            gas: gas_used.iter().sum(),
            fees_wei: included
                .iter()
                .zip(gas_used)
                .map(|(t, g)| price(t).saturating_mul(u128::from(*g)))
                .fold(0u128, u128::saturating_add),
            pool: n(pool),
            skipped,
            refused: n(refused),
            select_ms,
        }
    }

    /// The tail of the "sealed and sent" line.
    pub fn line(&self) -> String {
        let s = &self.skipped;
        format!(
            "txs {} special {} gas {} fees {} wei, pool {} skipped {} (gas {} sign {} nonce {} invalid {}) refused {}, select {} ms",
            self.txs,
            self.special,
            self.gas,
            self.fees_wei,
            self.pool,
            s.total(),
            s.gas,
            s.sign,
            s.nonce,
            s.invalid,
            self.refused,
            self.select_ms
        )
    }

    /// The counters this block adds to the `xone_built_*` series.
    pub fn metrics(&self, seal_ms: u128, import_ms: u128) -> crate::observe::metrics::Built {
        let ms = |x: u128| u64::try_from(x).unwrap_or(u64::MAX);
        crate::observe::metrics::Built {
            blocks: 1,
            txs: self.txs,
            special: self.special,
            gas: self.gas,
            fees_gwei: u64::try_from(self.fees_wei / 1_000_000_000).unwrap_or(u64::MAX),
            skipped_gas: self.skipped.gas,
            skipped_sign: self.skipped.sign,
            skipped_nonce: self.skipped.nonce,
            skipped_invalid: self.skipped.invalid,
            refused: self.refused,
            select_ms: ms(self.select_ms),
            seal_ms: ms(seal_ms),
            import_ms: ms(import_ms),
        }
    }
}

#[cfg(test)]
mod mining_ctl_tests {
    use super::*;

    /// `--mine.pq-key` is refused on chains 50 and 51, without the build feature, on a spec
    /// without `pq_devnet` and without `--password`.
    #[test]
    fn the_pq_key_flag_is_devnet_only() {
        let mut spec = xone_chainspec::Network::Devnet.spec();
        assert!(pq_key_allowed(&spec, true).is_err(), "no pq_devnet");
        spec.set_pq_devnet(true);
        assert_eq!(
            pq_key_allowed(&spec, true).is_ok(),
            cfg!(feature = "pq-devnet")
        );
        assert!(pq_key_allowed(&spec, false).is_err());
        for id in [50, 51] {
            spec.chain_id = id;
            let e = pq_key_allowed(&spec, true).unwrap_err();
            assert!(e.contains(&id.to_string()), "{e}");
        }
    }

    /// A remote signer's ML-DSA-65 list: nothing is read on chains 50 and 51 or without
    /// `pq_devnet`; no list means classical signing; a partial or unreadable list stops the start.
    #[cfg(feature = "pq-devnet")]
    #[test]
    fn remote_pq_keys_are_read_only_on_a_pq_devnet_and_must_be_complete() {
        use xone_primitives::Domain;
        use xone_signer::remote::{Refusal, SignRequest};
        struct Listed(Option<Vec<(Domain, Bytes)>>, std::cell::Cell<u32>);
        impl RemoteSigner for Listed {
            fn sign(&self, _: &SignRequest) -> Result<Signature, Refusal> {
                Err(Refusal::Timeout)
            }
            fn pq_public_keys(&self) -> Result<Vec<(Domain, Bytes)>, Refusal> {
                self.1.set(self.1.get() + 1);
                self.0.clone().ok_or(Refusal::Timeout)
            }
        }
        let pk = Bytes::from(vec![7u8; xone_signer::remote::ML_DSA_65_PK]);
        let all = vec![
            (Domain::VoteV2, pk.clone()),
            (Domain::TimeoutV2, pk.clone()),
            (Domain::SealV2, pk),
        ];
        let listed = |l: Option<Vec<(Domain, Bytes)>>| Listed(l, std::cell::Cell::new(0));
        let mut spec = xone_chainspec::Network::Devnet.spec();
        let full = listed(Some(all.clone()));
        assert!(
            remote_pq_keys(&spec, &full, "u").unwrap().is_none(),
            "no pq_devnet"
        );
        spec.set_pq_devnet(true);
        assert!(remote_pq_keys(&spec, &full, "u").unwrap().is_some());
        assert!(remote_pq_keys(&spec, &listed(Some(vec![])), "u")
            .unwrap()
            .is_none());
        let e = remote_pq_keys(&spec, &listed(Some(all[..2].to_vec())), "u").unwrap_err();
        assert!(e.contains("xone/seal-v2"), "{e}");
        assert!(remote_pq_keys(&spec, &listed(None), "u").is_err());
        for id in [50, 51] {
            spec.chain_id = id;
            let l = listed(Some(all.clone()));
            assert!(remote_pq_keys(&spec, &l, "u").unwrap().is_none());
            assert_eq!(l.1.get(), 0, "chain {id}: nothing is read");
        }
    }

    fn ctl(signer: bool) -> std::sync::Arc<MiningCtl> {
        MiningCtl::new(
            signer.then_some(Address::repeat_byte(7)),
            crate::diskguard::ImportGate::default(),
        )
    }

    #[test]
    fn miner_stop_keeps_history_and_start_rechecks_safeguards() {
        let c = ctl(true);
        c.report(true, false, true);
        assert!(c.signing());
        assert_eq!(c.stop(), Ok(true));
        assert!(!c.signing());
        assert_eq!(c.start(), Ok(true), "open fence and healthy signer resume");
        assert!(c.signing());

        assert_eq!(c.stop(), Ok(true));
        c.report(false, false, true);
        let e = c.start().unwrap_err();
        assert!(e.contains("quiet window"), "{e}");
        assert!(!c.signing(), "start refused: still paused, no signing");

        c.report(false, true, true);
        let e = c.start().unwrap_err();
        assert!(e.contains("doppelganger"), "{e}");
        assert!(!c.signing());

        c.report(true, false, false);
        let e = c.start().unwrap_err();
        assert!(e.contains("healthy"), "{e}");
        assert!(!c.signing());

        c.report(true, false, true);
        assert_eq!(c.start(), Ok(true));
        assert!(c.signing());
    }

    /// a command the producer did not take in time is withdrawn and never runs; one it
    /// took is answered with its real outcome, also after the wait.
    #[test]
    fn a_command_not_taken_in_time_is_withdrawn() {
        let c = ctl(true);
        let (tx, rx) = std::sync::mpsc::channel();
        c.attach_cmd_tx(tx, SignerLoad::default());
        let e = c.clear_signer().unwrap_err();
        assert!(e.contains("withdrawn"), "{e}");
        let Ok(SignerCmd::Clear { state, .. }) = rx.try_recv() else {
            panic!("a clear command was queued")
        };
        assert!(!take_cmd(&state), "a withdrawn command is not run");

        let worker = std::thread::spawn(move || {
            let Ok(SignerCmd::Clear { reply, state }) = rx.recv() else {
                panic!("a clear command was queued")
            };
            assert!(take_cmd(&state));
            std::thread::sleep(SWAP_REPLY_WAIT * 2);
            let out = SignerSwapOutcome {
                active: false,
                signer: None,
                previous_signer: None,
                quiet_window: 0,
            };
            reply.send(Ok(out)).unwrap();
            rx
        });
        assert!(
            !c.clear_signer().unwrap().active,
            "the real outcome, after the wait"
        );
        let rx = worker.join().unwrap();

        // the key is loaded by the caller: a bad keystore fails before anything reaches the producer
        let e = c
            .set_signer("/nonexistent/keystore".into(), Some("pw".into()), None)
            .unwrap_err();
        assert!(e.contains("keystore"), "{e}");
        assert!(
            rx.try_recv().is_err(),
            "nothing was queued for the producer"
        );
    }

    // The producer's take and the caller's withdrawal of one queued command, in any order and any
    // number of tries. Exactly one of them wins, the first, so a withdrawn command never runs.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(256))]
        #[test]
        fn a_command_is_taken_or_withdrawn_never_both(
            takes in proptest::collection::vec(proptest::prelude::any::<bool>(), 1..8),
        ) {
            let state = AtomicU8::new(QUEUED);
            let wins: Vec<bool> = takes
                .iter()
                .map(|take| {
                    if *take {
                        take_cmd(&state)
                    } else {
                        // the caller's withdrawal in `wait_reply`, written apart so the revert row of
                        // that fix still names one place in this file
                        let withdraw = |s: &AtomicU8| {
                            s.compare_exchange(QUEUED, WITHDRAWN, Ordering::AcqRel, Ordering::Acquire)
                        };
                        withdraw(&state).is_ok()
                    }
                })
                .collect();
            proptest::prop_assert_eq!(wins.iter().filter(|w| **w).count(), 1);
            proptest::prop_assert!(wins[0]);
            let end = if takes[0] { TAKEN } else { WITHDRAWN };
            proptest::prop_assert_eq!(state.load(Ordering::SeqCst), end);
        }
    }

    /// The producer side of the withdrawal: the runner skips a command the caller withdrew (no
    /// swap, no clear, no audit line, no answer) and runs one still queued.
    #[test]
    fn the_runner_skips_a_withdrawn_command() {
        let net = xone_chainspec::Network::Apothem;
        let dir =
            std::env::temp_dir().join(format!("xone-runner-withdrawn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let pool = Arc::new(PoolShared::new(core.clone()).unwrap());
        let peers = Peers::new(
            xone_net::peers::Config::new("runner", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0;
        let (_bft_tx, bft_rx) = std::sync::mpsc::sync_channel(1);
        let mining = ctl(false);
        let cfg = Config {
            datadir: dir.clone(),
            ..Config::default()
        };
        let mut svc = ProducerService::new_standby(
            &cfg,
            core,
            pool,
            peers,
            bft_rx,
            Arc::new(Progress::default()),
            GasTargets::new(30_000_000, None),
            mining.clone(),
            BftPool::new(),
        )
        .unwrap();
        let runner = svc.runner.take().unwrap();
        let (tx, _) = mining.cmd_tx().unwrap();
        let log = super::super::safety_file::dir(&dir).join("signer-swaps.log");
        let withdrawn = || Arc::new(AtomicU8::new(WITHDRAWN));

        let (reply, clear_rx) = std::sync::mpsc::sync_channel(1);
        tx.send(SignerCmd::Clear {
            reply,
            state: withdrawn(),
        })
        .unwrap();
        let (reply, set_rx) = std::sync::mpsc::sync_channel(1);
        let key = ProdSigner::Local(LocalSigner::from_dev_seed("withdrawn").unwrap());
        tx.send(SignerCmd::Set {
            loaded: Box::new((key, None, true)),
            handover: None,
            reply,
            state: withdrawn(),
        })
        .unwrap();
        let runner = runner.process_cmds();
        assert!(
            matches!(runner, Runner::Standby(_)),
            "the withdrawn swap was not applied"
        );
        assert!(
            clear_rx.try_recv().is_err(),
            "the withdrawn clear was not run"
        );
        assert!(set_rx.try_recv().is_err(), "the withdrawn swap was not run");
        assert!(!log.exists(), "no audit line for a withdrawn command");

        let (reply, clear_rx) = std::sync::mpsc::sync_channel(1);
        tx.send(SignerCmd::Clear {
            reply,
            state: Arc::new(AtomicU8::new(QUEUED)),
        })
        .unwrap();
        drop(runner.process_cmds());
        assert!(
            clear_rx.try_recv().unwrap().is_ok(),
            "a queued clear is run"
        );
        assert!(log.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A run-time swap to a key the key manager disabled is refused before it touches the safety
    /// store, as `miner_start` and boot refuse it.
    #[test]
    fn a_swap_to_a_disabled_key_is_refused() {
        let net = xone_chainspec::Network::Apothem;
        let dir = std::env::temp_dir().join(format!("xone-swap-disabled-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Arc::new(
            Core::open(net.spec(), &net.genesis().unwrap(), &dir.join("xone"), 0).unwrap(),
        );
        let pool = Arc::new(PoolShared::new(core.clone()).unwrap());
        let peers = Peers::new(
            xone_net::peers::Config::new("disabled", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0;
        let (_bft_tx, bft_rx) = std::sync::mpsc::sync_channel(1);
        let mining = ctl(false);
        let cfg = Config {
            datadir: dir.clone(),
            ..Config::default()
        };
        let mut svc = ProducerService::new_standby(
            &cfg,
            core,
            pool,
            peers,
            bft_rx,
            Arc::new(Progress::default()),
            GasTargets::new(30_000_000, None),
            mining.clone(),
            BftPool::new(),
        )
        .unwrap();
        let runner = svc.runner.take().unwrap();
        let (tx, _) = mining.cmd_tx().unwrap();
        let key = LocalSigner::from_dev_seed("disabled").unwrap();
        // not in the keystore, so `disable` answers an error after it stored the set
        let _ = crate::keyman::disable(&dir, key.address());
        assert!(crate::keyman::is_disabled(&dir, key.address()).unwrap());
        let (reply, set_rx) = std::sync::mpsc::sync_channel(1);
        tx.send(SignerCmd::Set {
            loaded: Box::new((ProdSigner::Local(key), None, true)),
            handover: None,
            reply,
            state: Arc::new(AtomicU8::new(QUEUED)),
        })
        .unwrap();
        let runner = runner.process_cmds();
        assert!(matches!(runner, Runner::Standby(_)), "no swap");
        let e = set_rx.try_recv().unwrap().unwrap_err();
        assert!(e.contains("disabled"), "{e}");
        assert!(mining.signer().is_none());
        let safety = super::super::safety_file::dir(&dir);
        assert!(!safety.join("signer-swaps.log").exists());
        assert!(
            !safety.join("safety.rec").exists(),
            "safety store untouched"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Refusals that do not depend on the key come before it is loaded.
    #[test]
    fn a_refused_swap_loads_no_key() {
        let c = ctl(true);
        let (tx, rx) = std::sync::mpsc::channel();
        let load = SignerLoad {
            refused: static_refusal(false, 50, false),
            ..SignerLoad::default()
        };
        c.attach_cmd_tx(tx, load);
        let e = c
            .set_signer("/nonexistent/keystore".into(), Some("pw".into()), None)
            .unwrap_err();
        assert!(e.contains("mainnet"), "{e}");
        assert!(rx.try_recv().is_err());
        assert_eq!(static_refusal(false, 50, true), None, "--dev on chain 50");
    }

    #[test]
    fn miner_start_without_a_signer_is_refused() {
        let c = ctl(false);
        assert_eq!(c.stop().unwrap_err(), "mining is not configured");
        assert_eq!(c.start().unwrap_err(), "mining is not configured");
        assert!(c.coinbase().is_none());
    }
}

#[cfg(test)]
mod cold_parent_tests {
    use super::*;

    fn slot(h: Option<B256>) -> (Arc<std::sync::Mutex<Option<B256>>>, Arc<AtomicBool>) {
        (
            Arc::new(std::sync::Mutex::new(h)),
            Arc::new(AtomicBool::new(false)),
        )
    }

    /// net2040 round 890873: the head is a sibling at N (imported last, so the warm slot holds it), the highest QC
    /// is its parent at N-1 and that state is cold. Before: the leader skipped the round. Now it loads the QC
    /// block's state within the budget and builds.
    #[test]
    fn leader_on_cold_qc_parent_of_a_sibling_head_loads_it_and_builds() {
        let (qc_block, sibling_head) = (B256::repeat_byte(0x16), B256::repeat_byte(0x17));
        let (warm, busy) = slot(Some(sibling_head));
        let slow = |_| {
            thread::sleep(Duration::from_millis(30));
            true
        };
        let deadline = Instant::now() + Duration::from_secs(5);
        assert!(await_warm(&warm, &busy, qc_block, deadline, slow));
        assert!(is_warm(&warm, qc_block));
    }

    /// A load of another hash (the head) holds the slot: the wait re-kicks once it ends.
    #[test]
    fn a_load_in_flight_for_the_head_does_not_starve_the_qc_parent() {
        let (qc_block, head) = (B256::repeat_byte(1), B256::repeat_byte(2));
        let (warm, busy) = slot(None);
        let load = |_| {
            thread::sleep(Duration::from_millis(20));
            true
        };
        kick_warm(&warm, &busy, head, load);
        assert!(await_warm(
            &warm,
            &busy,
            qc_block,
            Instant::now() + Duration::from_secs(5),
            load
        ));
    }

    /// A state that does not load: false at the deadline (the caller logs it), never a hang.
    #[test]
    fn a_fenced_leader_round_says_one_line_with_the_parser_prefix() {
        let mut said = 0;
        let l = fenced_leader_line(&mut said, 911_809, 905_683, 120).unwrap();
        assert_eq!(
            l,
            "block 911809 (round 905683) not produced: the fence is closed: a start is unproven until the quiet window has passed, 120 s left"
        );
        assert!(fenced_leader_line(&mut said, 911_809, 905_683, 119).is_none());
        assert!(fenced_leader_line(&mut said, 911_810, 905_684, 118).is_some());
    }

    #[test]
    fn an_unloadable_parent_returns_at_the_deadline() {
        let (warm, busy) = slot(None);
        let t0 = Instant::now();
        let fail = |_| false;
        assert!(!await_warm(
            &warm,
            &busy,
            B256::repeat_byte(3),
            t0 + Duration::from_millis(50),
            fail
        ));
        assert!(t0.elapsed() < Duration::from_secs(2));
    }
}

#[cfg(test)]
mod late_epoch_gap_tests {
    use super::*;
    use std::collections::VecDeque;

    use alloy_primitives::U256;
    use xone_chainspec::Network;
    use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};

    use super::super::hist::Switch;

    /// net2040: epoch 900, gap 450. Block 852529 (round 846000) is the first of epoch 952.
    const PREV_SWITCH: u64 = 851_400;
    const PREV_ROUND: u64 = 845_100;
    const PARENT: u64 = 852_528;
    const LATE: u64 = 852_529;
    const LATE_ROUND: u64 = 846_000;
    const OLD_GAP: u64 = 850_950;
    const NEW_GAP: u64 = 851_850;

    fn stored(header: Header) -> Stored {
        Stored {
            hash: header.hash(),
            header,
            miner: Address::ZERO,
            signs: vec![],
            body: Body::default(),
            receipts: vec![],
        }
    }

    fn v2_header(
        number: u64,
        parent: B256,
        round: u64,
        qc_round: u64,
        qc_number: u64,
        validators: Bytes,
    ) -> Header {
        let extra = ExtraFieldsV2 {
            round,
            quorum_cert: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: parent,
                    round: qc_round,
                    number: qc_number,
                },
                signatures: vec![],
                gap_number: OLD_GAP,
            },
        };
        Header {
            number,
            parent_hash: parent,
            extra_data: extra.encode_extra().into(),
            validators,
            ..Header::default()
        }
    }

    fn hist() -> HistInner {
        let parent = v2_header(
            PARENT,
            B256::repeat_byte(1),
            845_999,
            845_998,
            PARENT - 1,
            Bytes::new(),
        );
        HistInner {
            spec: Network::Net2040.spec(),
            base: PARENT,
            blocks: VecDeque::from([stored(parent)]),
            window: 1000,
            src: None,
            codes: BTreeMap::new(),
            wide: BTreeMap::new(),
            wide_undo: BTreeMap::new(),
            undo_from: None,
            snaps: BTreeMap::new(),
            gaps: BTreeMap::new(),
            switches: vec![Switch {
                number: PREV_SWITCH,
                hash: B256::repeat_byte(0x51),
                round: PREV_ROUND,
                epoch: 951,
            }],
            td: U256::ZERO,
            code_cache: Default::default(),
            fork: None,
            subnet_snaps: Default::default(),
            pq: Default::default(),
        }
    }

    fn late_header(parent: B256) -> Header {
        let nodes = [Address::repeat_byte(0xa1), Address::repeat_byte(0xa2)]
            .into_iter()
            .flat_map(|a| a.0 .0)
            .collect::<Vec<_>>();
        v2_header(LATE, parent, LATE_ROUND, 845_999, PARENT, nodes.into())
    }

    /// a late first block of an epoch that is not yet canonical must be voted with
    /// the new epoch's gap, not the previous switch's.
    #[test]
    fn a_late_epoch_switch_in_side_uses_the_new_gap() {
        let hist = hist();
        let parent = hist.tip().hash;
        let late = late_header(parent);
        let hash = late.hash();
        let side = HashMap::from([(hash, late.clone())]);
        let c = HistChain(&hist, &side);

        assert!(
            c.is_switch_header(&late),
            "round 846000 with a QC of 845999 opens epoch 952"
        );
        let facts = c.epoch(&hash).unwrap();
        assert_eq!(facts.gap, NEW_GAP, "vote gap of 852529");
        assert_eq!(facts.switch, hash);
        assert_eq!(facts.masternodes.len(), 2);

        // the certified parent is still in the previous epoch
        let parent_facts = c.epoch(&parent).unwrap();
        assert_eq!(parent_facts.gap, OLD_GAP);

        // geth `sendTimeout` signs the gap of head + 1 at a round that opens an epoch, before the
        // switch block is known (it was the previous gap here, F-2026-19612)
        let empty = HashMap::new();
        let before = HistChain(&hist, &empty);
        assert_eq!(before.timeout_gap(LATE_ROUND).unwrap(), NEW_GAP);

        // and the same once the late switch is in `side`
        assert_eq!(c.timeout_gap(LATE_ROUND).unwrap(), NEW_GAP);
        assert_eq!(c.timeout_gap(LATE_ROUND - 1).unwrap(), OLD_GAP);

        // `timeoutGapMatchesEpoch`, relaxed form (`e866aeb3`): the timeout an honest validator signs at the
        // epoch-switch round is accepted before the switch block is known (the strict form refused it and
        // halted net 2040), and so is the known epoch's gap; any other gap is not
        assert!(before.timeout_gap_ok(LATE_ROUND, NEW_GAP));
        assert!(before.timeout_gap_ok(LATE_ROUND, OLD_GAP));
        assert!(!before.timeout_gap_ok(LATE_ROUND, 0));
        // inside the known epoch only its own gap
        assert!(before.timeout_gap_ok(LATE_ROUND - 1, OLD_GAP));
        assert!(!before.timeout_gap_ok(LATE_ROUND - 1, NEW_GAP));
        // once the late switch is known the round is in its epoch: its gap, not the older one
        assert!(c.timeout_gap_ok(LATE_ROUND, NEW_GAP));
        assert!(!c.timeout_gap_ok(LATE_ROUND, OLD_GAP));
    }

    #[test]
    fn non_switch_sibling_of_canonical_switch_keeps_old_epoch() {
        let mut hist = hist();
        let parent = v2_header(
            PARENT,
            B256::repeat_byte(1),
            845_997,
            845_996,
            PARENT - 1,
            Bytes::new(),
        );
        let ph = parent.hash();
        let nodes = [Address::repeat_byte(0xa1), Address::repeat_byte(0xa2)]
            .into_iter()
            .flat_map(|a| a.0 .0)
            .collect::<Vec<_>>();
        let t = v2_header(LATE, ph, LATE_ROUND, 845_997, PARENT, nodes.into());
        let th = t.hash();
        let s = v2_header(LATE, ph, LATE_ROUND - 2, 845_997, PARENT, Bytes::new());
        let sh = s.hash();
        hist.blocks = VecDeque::from([stored(parent), stored(t.clone())]);
        hist.switches.push(Switch {
            number: LATE,
            hash: th,
            round: LATE_ROUND,
            epoch: 952,
        });
        let side = HashMap::from([(sh, s.clone())]);
        let c = HistChain(&hist, &side);
        assert_eq!(hist.tip().hash, th);
        assert!(c.is_switch_header(&t));
        assert!(!c.is_switch_header(&s));
        let tf = c.epoch(&th).unwrap();
        assert_eq!(tf.gap, NEW_GAP);
        assert_eq!(tf.switch, th);
        let sf = c.epoch(&sh).unwrap();
        assert_eq!(sf.gap, OLD_GAP);
        assert_eq!(sf.switch, B256::repeat_byte(0x51));
    }

    /// the candidates of the gap an epoch-opening timeout signs resolve from the gap pool
    /// before the new switch block exists (they were None, so the timeout was dropped and no TC formed).
    #[test]
    fn candidates_of_the_new_gap_resolve_before_the_switch_block() {
        let mut hist = hist();
        let pool = vec![Address::repeat_byte(0xa1), Address::repeat_byte(0xa2)];
        hist.gaps.insert(
            NEW_GAP,
            gap_snapshot::SnapshotV2 {
                number: NEW_GAP,
                candidates: pool.clone(),
            },
        );
        let empty = HashMap::new();
        let c = HistChain(&hist, &empty);
        assert_eq!(c.candidates(NEW_GAP).as_deref(), Some(&pool[..]));
        // a gap with no pool stays unknown
        assert_eq!(c.candidates(NEW_GAP + 900), None);
        // a number that is not a gap number does not borrow the pool of the gap below it
        assert_eq!(c.candidates(NEW_GAP + 5), None);
    }

    /// Lab only: on a spec with a signature profile row the node's chain view hands the machine the profile,
    /// so a classical 65-byte vote is not counted and a profile vote is.
    #[cfg(feature = "pq-profiles-lab")]
    #[test]
    fn a_profile_chain_counts_a_profile_vote_and_not_a_classical_one() {
        use xone_chainspec::{
            LeafRule, MissingInputs, PqKeyRow, PqPair, PqProfile, RosterCheck, SwitchCommittee,
            TimeoutForm,
        };
        use xone_consensus::unit::{SafetyUnit, Sealer};
        use xone_consensus::v2::{
            bft::Event,
            cert::{vote_digest, vote_payload},
            profile_sign::{key_from_secret, ProfileSigner, Typed},
            safety::{Intent as SafetyIntent, SafetyRecord},
        };
        use xone_primitives::{Domain, Durability, Signer, Vote};
        use xone_signer::pq_keystore::{PairCheck, ProfilePairCheck};

        let signer = LocalSigner::from_dev_seed("profile-chain-test").unwrap();
        let me = signer.address();
        let seed = [7u8; 32];
        let pk = ProfilePairCheck.public_key(0x0002, &seed).unwrap();
        let keys = vec![PqKeyRow {
            address: me,
            public_key: pk.into(),
            leaves: None,
            // built in memory, not loaded from a genesis file: the load-time proof check is not run
            pop: None,
        }];
        let mut hist = hist();
        hist.spec.pq_profile = Some(PqProfile {
            profile_id: 7,
            fork_id: 11,
            pair: PqPair::EcdsaMlDsa65,
            timeout_form: TimeoutForm::WithGap,
            leaf_rule: LeafRule::Fixed {
                origin_round: 1,
                stride: 3,
            },
            switch_committee: SwitchCommittee::HeadView,
            roster: RosterCheck::SetOnly,
            missing_inputs: MissingInputs::PendingNotCounted,
            keyset_version: 1,
            keyset_hash: PqProfile::compute_keyset_hash(&keys),
            keys,
            next_keysets: Vec::new(),
        });
        hist.gaps.insert(
            NEW_GAP,
            gap_snapshot::SnapshotV2 {
                number: NEW_GAP,
                candidates: vec![me],
            },
        );
        let spec = Arc::new(hist.spec.clone());
        let info = BlockInfo {
            hash: B256::repeat_byte(0x42),
            round: 1,
            number: LATE,
        };
        // the profile vote, signed by the unit
        let dir = tempfile::tempdir().unwrap();
        let key = key_from_secret(PqPair::EcdsaMlDsa65, 0x0002, &seed).unwrap();
        #[derive(Default)]
        struct Mem(Option<xone_primitives::Loaded>);
        impl xone_primitives::SafetyStore for Mem {
            fn load(
                &mut self,
            ) -> Result<Option<xone_primitives::Loaded>, xone_primitives::StoreError> {
                Ok(self.0.clone())
            }
            fn persist_intent(
                &mut self,
                i: &[u8],
                r: &[u8],
            ) -> Result<xone_primitives::Ack, xone_primitives::StoreError> {
                self.0 = Some(xone_primitives::Loaded {
                    intent: i.to_vec(),
                    record: r.to_vec(),
                });
                Ok(xone_primitives::Ack { seq: 0 })
            }
        }
        let mut unit = SafetyUnit::open_or_init(Mem::default(), signer, 0).unwrap();
        unit.set_profile(
            ProfileSigner::open(spec.clone(), key, &dir.path().join("pq-leaf.log")).unwrap(),
        )
        .unwrap();
        let payload = vote_payload(&info, NEW_GAP);
        let digest = vote_digest(&info, NEW_GAP);
        let hybrid = unit
            .sign_typed(
                SafetyIntent::vote(1, digest, 0, true),
                &Typed::Vote {
                    info: info.clone(),
                    gap: NEW_GAP,
                },
                &payload,
                None,
            )
            .unwrap();
        // the classical vote of the same key
        let classical = Signer::sign(
            &LocalSigner::from_dev_seed("profile-chain-test").unwrap(),
            Domain::VoteV2,
            &digest,
        )
        .unwrap();
        assert_eq!(classical.bytes.len(), 65);

        let counted = |signature: alloy_primitives::Bytes| {
            let mut bft = Bft::new(
                BftConfig {
                    v2: spec.xdpos.v2.clone().unwrap(),
                    gap: spec.xdpos.gap,
                    me: None,
                },
                Secp,
                SafetyRecord::new(me),
            )
            .unwrap();
            let empty = HashMap::new();
            let c = HistChain(&hist, &empty);
            let v = Vote {
                proposed_block_info: info.clone(),
                signature,
                gap_number: NEW_GAP,
            };
            bft.step(&c, Durability::Durable, Event::Vote(v, Some(1)));
            bft.verified()
        };
        assert!(counted(hybrid.bytes), "a profile vote is counted");
        assert!(!counted(classical.bytes), "a classical vote is not");
    }

    // Gaps of epochs whose switch block is not known yet, some with a gap pool. A gap number with a
    // pool resolves to that pool; one without a pool, or a number that is not a gap number, is None.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        #[test]
        fn gap_candidates_resolve_without_their_switch_block(
            pooled in proptest::collection::vec(proptest::prelude::any::<bool>(), 1..6),
            off in 1u64..900,
        ) {
            let mut hist = hist();
            let gap = |k: usize| NEW_GAP + 900 * u64::try_from(k).unwrap();
            let pool_of = |k: usize| vec![Address::with_last_byte(u8::try_from(k + 1).unwrap())];
            for (k, p) in pooled.iter().enumerate() {
                if *p {
                    hist.gaps.insert(gap(k), gap_snapshot::SnapshotV2 { number: gap(k), candidates: pool_of(k) });
                }
            }
            let empty = HashMap::new();
            let c = HistChain(&hist, &empty);
            for (k, p) in pooled.iter().enumerate() {
                proptest::prop_assert_eq!(c.candidates(gap(k)).map(|a| a.to_vec()), p.then(|| pool_of(k)), "gap {}", gap(k));
                proptest::prop_assert_eq!(c.candidates(gap(k) + off), None);
            }
        }
    }
}

#[cfg(test)]
mod inbound_budget_tests {
    use super::*;

    /// one tick takes at most `INBOUND_PER_TICK` messages; the rest stays for the next tick.
    #[test]
    fn one_tick_takes_a_bounded_batch_of_bft_messages() {
        let (tx, rx) = std::sync::mpsc::sync_channel(4096);
        for i in 0..4096u32 {
            tx.send(i).unwrap();
        }
        let first = inbound_batch(&rx);
        assert_eq!(first.len(), INBOUND_PER_TICK);
        assert_eq!(first[0], 0);
        assert_eq!(inbound_batch(&rx)[0], 256);
        assert_eq!(rx.try_iter().count(), 4096 - 2 * INBOUND_PER_TICK);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// Through any run of arrivals and ticks, a tick takes at most
        /// `INBOUND_PER_TICK` messages, oldest first, and leaves the rest queued.
        #[test]
        fn prop_a_tick_takes_a_bounded_batch_in_order(
            run in crate::services::bounded_ops::ops(1_000, 400)
        ) {
            use crate::services::bounded_ops::Op;
            let (tx, rx) = std::sync::mpsc::channel();
            let mut model = std::collections::VecDeque::new();
            let mut next = 0u32;
            for op in run {
                match op {
                    // a burst of up to 199 messages, so the queue can pass one tick's batch
                    Op::Push(k) => {
                        for _ in 0..k % 200 {
                            tx.send(next).unwrap();
                            model.push_back(next);
                            next += 1;
                        }
                    }
                    Op::Remove(_) => {
                        let got = inbound_batch(&rx);
                        let take = model.len().min(INBOUND_PER_TICK);
                        let want: Vec<u32> = model.drain(..take).collect();
                        proptest::prop_assert_eq!(got, want);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod fence_gossip_tests {
    use super::*;
    use xone_consensus::v2::safety::Fence;

    /// The bridge of a 10 s timeout period (the 5052 devnets).
    const B: Duration = Duration::from_secs(10);

    /// A model of a 4-signer V2 network after a full stop (ADR-010 section 16), built from the real gossip
    /// filter, the real fence and the node's own gossip rule (`fence_heard`, `fence_bridge`): staggered
    /// starts 60 s apart, a 10 s timeout period, a 20 s quiet window. A signer signs the timeout of the stalled
    /// round on each timer once its fence is open, and sends it as the node does (the first copy once per
    /// peer, a retry again to every peer). Returns the second at which some node holds 3 of 4 timeouts (a
    /// TC), or `None` after 15 minutes. Each timeout is byte-identical on every retry, as a deterministic
    /// signature is. `once`: that signer is another client with no fence that sends its timeout once and
    /// never again (xOneTS d1bb784 on the 5052 devnet, 2026-12-10); `start`: the start second of each signer.
    fn full_stop_restart(cold: [bool; 4]) -> (Option<u64>, [u32; 4]) {
        full_stop_restart_with(cold, [0, 60, 120, 180], None)
    }

    fn full_stop_restart_with(
        cold: [bool; 4],
        start: [u64; 4],
        once: Option<usize>,
    ) -> (Option<u64>, [u32; 4]) {
        use std::collections::BTreeSet;
        use xone_net::bft_gossip::{BftMessage, Gossip, Receive};
        use xone_net::rlpx::PeerId;
        use xone_primitives::Timeout;

        const PERIOD: u64 = 10;
        const ROUND: u64 = 1883;
        let mut spec = xone_chainspec::apothem();
        spec.chain_id = 5052;
        let v2 = spec.xdpos.v2.as_mut().unwrap();
        for c in v2.configs.values_mut() {
            c.timeout_period = PERIOD;
        }
        let head = v2.switch_block + 10;
        let bridge = fence_bridge(&spec, ROUND);
        assert_eq!(bridge, Duration::from_secs(PERIOD + 5));
        let id = |i: usize| PeerId::repeat_byte(u8::try_from(i).unwrap() + 1);
        let of = |p: &PeerId| (0..4).find(|&i| id(i) == *p).unwrap();
        let timeout = |i: usize| {
            BftMessage::Timeout(Timeout {
                round: ROUND,
                signature: vec![u8::try_from(i).unwrap(); 65].into(),
                gap_number: 450,
            })
        };
        let signer = |m: &BftMessage| match m {
            BftMessage::Timeout(t) => usize::from(t.signature[0]),
            _ => unreachable!(),
        };
        struct Node {
            gossip: Gossip,
            fence: Fence,
            heard: Option<Instant>,
            said: bool,
            held: BTreeSet<usize>,
        }
        let mut nodes: Vec<Node> = (0..4)
            .map(|i| Node {
                gossip: Gossip::default(),
                fence: Fence::start(if once == Some(i) { 0 } else { 20 }),
                heard: None,
                said: false,
                held: BTreeSet::new(),
            })
            .collect();
        let t0 = Instant::now();
        for s in 0..=900u64 {
            let now = t0 + Duration::from_secs(s);
            let up: Vec<usize> = (0..4).filter(|&i| start[i] <= s).collect();
            for &i in &up {
                for &j in &up {
                    if i != j {
                        nodes[i].gossip.add_peer(id(j));
                    }
                }
            }
            let mut wire: VecDeque<(usize, usize, BftMessage)> = VecDeque::new();
            for &i in &up {
                let n = &mut nodes[i];
                let peers = n.gossip.peer_count();
                let heard = fence_heard(head, &spec, n.heard, now, cold[i], bridge);
                n.fence.credit_bridged(now, peers, heard, bridge);
                let silent = once == Some(i) && n.said;
                if (s - start[i]).is_multiple_of(PERIOD) && n.fence.open() && !silent {
                    let m = timeout(i);
                    n.held.insert(i);
                    let retry = std::mem::replace(&mut n.said, true);
                    let (_, to) = if retry {
                        n.gossip.resend(&m)
                    } else {
                        n.gossip.originate(&m)
                    };
                    wire.extend(to.iter().map(|p| (i, of(p), m.clone())));
                }
            }
            while let Some((from, to, m)) = wire.pop_front() {
                let n = &mut nodes[to];
                let body = m.encode_body();
                if let Receive::Accepted { msg, hash } | Receive::Repeat { msg, hash } =
                    n.gossip.receive_at(&id(from), m.code(), &body, now)
                {
                    // the engine verifies the masternode's signature: valid gossip for the fence
                    n.heard = Some(now);
                    n.held.insert(signer(&msg));
                    let relay = n.gossip.targets(&hash, Some(&id(from)));
                    wire.extend(relay.iter().map(|p| (to, of(p), msg.clone())));
                }
            }
            if nodes.iter().any(|n| n.held.len() >= 3) {
                return (Some(s), [0; 4]);
            }
        }
        let left = [0, 1, 2, 3].map(|i| nodes[i].fence.left());
        (None, left)
    }

    /// The field case: every signer stopped, then started one at a time with the default start flags, one of
    /// them with `--miner.coldstart`. That one opens and keeps re-signing the same timeout; the others heard
    /// its first copy only. Before the retry reached them again they stayed fenced with 15 s left and no
    /// round ever moved. Now each retry counts as live gossip, their fences open, and a TC forms.
    #[test]
    fn a_full_stop_restart_resumes_when_one_signer_opens_first() {
        let (tc, left) = full_stop_restart([true, false, false, false]);
        let at = tc.unwrap_or_else(|| {
            panic!(
                "no TC in 15 minutes: the fenced signers never opened (quiet window left {left:?})"
            )
        });
        // the last node is up at 180 s: its fence and the others' need two retries and a timer
        assert!(at <= 300, "TC at {at} s");
        // every node started with --miner.coldstart (what `network init` and the lab script set): resumes too
        assert!(full_stop_restart([true; 4]).0.is_some());
    }

    /// The 5052 field case (2026-12-10): all four stopped and started together, three fenced xOneRS signers
    /// with `--miner.coldstart` and one client with no fence that sent its timeout once and never again. Its
    /// one copy ended the cold start of the other three; they counted 5 s, then waited for gossip that only
    /// an open signer could send: no TC, chain stalled. Now a silence longer than the bridge counts as
    /// connected time again, so the three open and form the TC on their own.
    #[test]
    fn a_full_stop_restart_resumes_when_a_peer_sends_one_timeout_and_goes_quiet() {
        let (tc, left) = full_stop_restart_with([true, true, true, false], [0; 4], Some(3));
        let at = tc.unwrap_or_else(|| panic!("no TC in 15 minutes (quiet window left {left:?})"));
        assert!(at <= 60, "TC at {at} s");
        // the same with the stock staggered starts
        assert!(
            full_stop_restart_with([true, true, true, false], [0, 60, 120, 0], Some(3))
                .0
                .is_some()
        );
    }

    /// The rule of section 8 is unchanged: with nobody open there is no gossip, so no fence counts and nobody
    /// signs. A repeat only ever carries a signature some open signer made.
    #[test]
    fn a_full_stop_restart_without_any_cold_start_still_waits() {
        assert_eq!(full_stop_restart([false; 4]), (None, [20; 4]));
    }

    #[test]
    fn the_fence_opens_on_a_fresh_chain_and_a_v1_head_but_waits_for_gossip_on_v2() {
        // Apothem is V1 below its switch block, V2 above it
        let spec = xone_chainspec::apothem();
        let switch = spec.xdpos.v2.as_ref().unwrap().switch_block;
        let t0 = Instant::now();
        assert_eq!(fence_heard(0, &spec, None, t0, false, B), Some(t0));
        assert_eq!(fence_heard(switch - 1, &spec, None, t0, false, B), Some(t0));
        assert_eq!(fence_heard(switch + 10, &spec, None, t0, false, B), None);
        let h = t0 - Duration::from_secs(1);
        assert_eq!(
            fence_heard(switch + 10, &spec, Some(h), t0, false, B),
            Some(h)
        );

        // a 20 s window at block 0 with 3 peers and no gossip opens after 20 s
        let mut f = Fence::start(20);
        f.credit(t0, 3, fence_heard(0, &spec, None, t0, false, B));
        for s in 1..=20 {
            let now = t0 + Duration::from_secs(s);
            f.credit(now, 3, fence_heard(0, &spec, None, now, false, B));
        }
        assert!(f.open());
        // on a V2 head with no gossip it does not move
        let mut f = Fence::start(20);
        for s in 0..=40 {
            let now = t0 + Duration::from_secs(s);
            f.credit(now, 3, fence_heard(switch + 10, &spec, None, now, false, B));
        }
        assert_eq!(f.left(), 20);
    }

    #[test]
    fn a_cold_start_counts_silent_connected_time_on_a_private_v2_head_only() {
        // ADR-010 section 16: every signer of a private V2 network stopped, so nobody gossips
        let apothem = xone_chainspec::apothem();
        let switch = apothem.xdpos.v2.as_ref().unwrap().switch_block;
        let mut private = apothem.clone();
        private.chain_id = 5052;
        let t0 = Instant::now();
        let head = switch + 10;
        assert_eq!(fence_heard(head, &private, None, t0, false, B), None);
        assert_eq!(fence_heard(head, &private, None, t0, true, B), Some(t0));
        // while a vote or timeout is fresh (within the bridge), the gossip rule is back
        let h = t0 - Duration::from_secs(5);
        assert_eq!(fence_heard(head, &private, Some(h), t0, true, B), Some(h));
        // a silence longer than the bridge is a stalled network again: connected time counts
        let h = t0 - Duration::from_secs(30);
        assert_eq!(fence_heard(head, &private, Some(h), t0, true, B), Some(t0));
        // without the flag a silence never counts
        assert_eq!(fence_heard(head, &private, Some(h), t0, false, B), Some(h));
        // never on chain ids 50 and 51
        assert_eq!(fence_heard(head, &apothem, None, t0, true, B), None);
        let mut main = apothem.clone();
        main.chain_id = 50;
        assert_eq!(fence_heard(head, &main, None, t0, true, B), None);

        // the full window still has to pass, with enough peers
        let mut f = Fence::start(20);
        for s in 0..=19 {
            let now = t0 + Duration::from_secs(s);
            f.credit(now, 3, fence_heard(head, &private, None, now, true, B));
        }
        assert!(!f.open());
        let now = t0 + Duration::from_secs(20);
        f.credit(now, 3, fence_heard(head, &private, None, now, true, B));
        assert!(f.open());
        let mut f = Fence::start(20);
        for s in 0..=40 {
            let now = t0 + Duration::from_secs(s);
            f.credit(now, 2, fence_heard(head, &private, None, now, true, B));
        }
        assert_eq!(f.left(), 20);
    }

    /// A restarted signer in a network where one leader is missing: three rounds of blocks 2 s apart,
    /// then a round that times out, whose timeouts arrive one period plus 1 s after the last vote. The
    /// fence counts the timeout round as connected time, so a 120 s window opens in about 120-140 s. With a
    /// bridge of exactly one period it credited only the 5 s tail of each vote (box smoke of chain 6961,
    /// 15 Dec 2026: 120 s took over 12 minutes with a 60 s timeout period).
    #[test]
    fn a_timeout_round_is_bridged_so_the_window_opens_in_wall_time() {
        for period in [10u64, 60] {
            let mut spec = xone_chainspec::apothem();
            for c in spec.xdpos.v2.as_mut().unwrap().configs.values_mut() {
                c.timeout_period = period;
            }
            let bridge = fence_bridge(&spec, 0);
            let mut fence = Fence::start(120);
            let t0 = Instant::now();
            let mut heard: Option<Instant> = None;
            let mut t = 0u64;
            let mut opened_at = None;
            // one cycle: votes at +0, +2, +4, then the timeouts of the missing leader's round
            while t <= 1_200 && opened_at.is_none() {
                let cycle = [0, 2, 4, 4 + period + 1];
                let base = t;
                for dt in cycle {
                    let msg = base + dt;
                    // tick every second up to the message, then hear it
                    while t < msg {
                        t += 1;
                        fence.credit_bridged(t0 + Duration::from_secs(t), 5, heard, bridge);
                        if fence.open() && opened_at.is_none() {
                            opened_at = Some(t);
                        }
                    }
                    heard = Some(t0 + Duration::from_secs(msg));
                    fence.credit_bridged(t0 + Duration::from_secs(t), 5, heard, bridge);
                }
            }
            let opened = opened_at.expect("the fence opens");
            assert!(opened <= 140, "period {period}: opened after {opened} s");
            // the old bridge of exactly one period does not span the timeout round
            let mut old = Fence::start(120);
            let mut heard: Option<Instant> = None;
            let mut t = 0u64;
            let mut old_open = None;
            while t <= 600 && old_open.is_none() {
                let base = t;
                for dt in [0, 2, 4, 4 + period + 1] {
                    let msg = base + dt;
                    while t < msg {
                        t += 1;
                        old.credit_bridged(
                            t0 + Duration::from_secs(t),
                            5,
                            heard,
                            Duration::from_secs(period),
                        );
                        if old.open() && old_open.is_none() {
                            old_open = Some(t);
                        }
                    }
                    heard = Some(t0 + Duration::from_secs(msg));
                    old.credit_bridged(
                        t0 + Duration::from_secs(t),
                        5,
                        heard,
                        Duration::from_secs(period),
                    );
                }
            }
            assert!(
                old_open.is_none_or(|o| o > opened + 20),
                "period {period}: old bridge opened at {old_open:?}, new at {opened}"
            );
        }
    }

    #[test]
    fn the_bridge_is_the_timeout_period_and_the_clock_names_its_reason() {
        let spec = xone_chainspec::apothem();
        let v2 = spec.xdpos.v2.as_ref().unwrap();
        let period = v2.config_at_round(0).unwrap().timeout_period;
        assert_eq!(fence_bridge(&spec, 0), Duration::from_secs(period + 5));
        assert_eq!(
            fence_bridge(&xone_chainspec::mainnet(), 1),
            Duration::from_secs(
                xone_chainspec::mainnet()
                    .xdpos
                    .v2
                    .as_ref()
                    .unwrap()
                    .config_at_round(1)
                    .unwrap()
                    .timeout_period
                    + 5
            )
        );
        let t0 = Instant::now();
        let b = Duration::from_secs(60);
        let now = t0 + Duration::from_secs(70);
        assert_eq!(
            fence_clock(22, Some(t0), now, b, true),
            FenceClock::Restarted
        );
        assert_eq!(
            fence_clock(2, Some(now), now, b, false),
            FenceClock::FewPeers
        );
        assert_eq!(fence_clock(22, None, now, b, false), FenceClock::NoGossip);
        assert_eq!(fence_clock(22, Some(t0), now, b, false), FenceClock::Silent);
        assert_eq!(
            fence_clock(22, Some(t0 + Duration::from_secs(20)), now, b, false),
            FenceClock::Counting
        );
        let line = fence_clock_line(FenceClock::Silent, 90, 22, Some(t0), now, b);
        assert!(line.contains("no valid vote or timeout for 70 s"), "{line}");
        assert!(line.contains("90 s of the quiet window left"), "{line}");
    }

    #[test]
    fn paused_gossip_counts_only_a_masternode_signature() {
        // a SyncInfo or a vote with a junk signature never counts, whatever the masternode set
        let me = Address::repeat_byte(1);
        let junk = BftMessage::Timeout(xone_primitives::Timeout {
            round: 7,
            signature: Bytes::from(vec![0xab; 65]),
            gap_number: 0,
        });
        assert!(!signed_by_another_masternode(
            &xone_chainspec::apothem(),
            &junk,
            me,
            || None,
            |_| true
        ));
        let sync = BftMessage::SyncInfo(SyncInfo {
            highest_quorum_cert: xone_primitives::QuorumCert {
                proposed_block_info: xone_primitives::BlockInfo {
                    hash: B256::ZERO,
                    round: 0,
                    number: 0,
                },
                signatures: vec![],
                gap_number: 0,
            },
            highest_timeout_cert: xone_primitives::TimeoutCert {
                round: 0,
                signatures: vec![],
                gap_number: 0,
            },
        });
        assert!(!signed_by_another_masternode(
            &xone_chainspec::apothem(),
            &sync,
            me,
            || None,
            |_| true
        ));
    }
}

#[cfg(test)]
mod forensics_proof_tests {
    use super::*;
    use std::sync::atomic::Ordering::Relaxed;
    use xone_consensus::v2::forensics::{Proof, Side};
    use xone_primitives::{BlockInfo, QuorumCert};

    fn side(round: u64) -> Side {
        Side {
            path: vec![],
            qc: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: B256::ZERO,
                    round,
                    number: round,
                },
                signatures: vec![],
                gap_number: 0,
            },
            signers: vec![],
        }
    }

    #[test]
    fn a_proof_in_the_bft_output_reaches_the_counter() {
        let t = Tallies::default();
        let p = Proof {
            id: "0xab".into(),
            diverging_hash: B256::ZERO,
            diverging_number: 5,
            across_epoch: false,
            smaller: side(6),
            larger: side(7),
        };
        record_proofs(&t, &[p.clone(), p]);
        let dir = std::env::temp_dir().join(format!("xone-eq-{}", std::process::id()));
        let ev = crate::evidence::Evidence::new(&dir);
        let v = xone_primitives::Vote {
            proposed_block_info: xone_primitives::BlockInfo {
                hash: B256::ZERO,
                round: 3,
                number: 3,
            },
            signature: Default::default(),
            gap_number: 0,
        };
        record_equivocations(
            &t,
            &ev,
            &[(
                Default::default(),
                3,
                B256::ZERO,
                B256::ZERO,
                Box::new((v.clone(), v)),
            )],
        );
        assert_eq!(ev.list(0).len(), 1);
        let _ = std::fs::remove_dir_all(dir);
        assert_eq!(t.forensics_proofs_total.load(Relaxed), 3);
    }
}

#[cfg(test)]
mod refused_index_tests {
    use super::*;

    /// A pooled transaction from or to a denylisted address must be dropped, not fail the build.
    #[test]
    fn a_denylisted_pooled_tx_is_dropped_by_the_build_retry() {
        let e = ExecError::Denylisted {
            index: 3,
            address: Address::ZERO,
            side: xone_executor::DenySide::Sender,
        };
        assert_eq!(refused_index(&e), Some(3));
    }

    /// F2: twenty senders whose transactions the execution refuses one at a time (as a block
    /// refuses a classical transaction from a hybrid account) do not stop the build: the body
    /// that executes holds the valid transactions only. The old loop gave up after 8.
    #[test]
    fn a_build_drops_every_refused_transaction_and_keeps_the_rest() {
        let bad: Vec<(Address, u64)> = (1..=20u8)
            .map(|i| (Address::with_last_byte(i), 0))
            .collect();
        let good: Vec<(Address, u64)> = (21..=23u8)
            .flat_map(|i| {
                [
                    (Address::with_last_byte(i), 0),
                    (Address::with_last_byte(i), 1),
                ]
            })
            .collect();
        let mut txs: Vec<(Address, u64)> = bad.iter().chain(&good).copied().collect();
        let (mut runs, mut dropped) = (0, 0);
        let out = drop_refused(
            &mut txs,
            |t| *t,
            |body| {
                runs += 1;
                Ok(match body.iter().position(|t| t.0 .0[19] <= 20) {
                    Some(index) => Err(ExecError::Tx {
                        index,
                        error: xone_executor::tx::TxError::Type(0),
                    }),
                    None => Ok(body.len()),
                })
            },
            |_, _| dropped += 1,
        );
        assert_eq!(out, Ok(6));
        assert_eq!((runs, dropped), (21, 20));
        assert_eq!(txs, good);
        // an error that blames no transaction still ends the build
        let mut txs = good.clone();
        let r: Result<(), String> = drop_refused(
            &mut txs,
            |t| *t,
            |_| Ok(Err(ExecError::Unsupported("x"))),
            |_, _| {},
        );
        assert!(r.is_err());
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod unused_key_tests {
    use super::unused_key_notes;
    use crate::Config;

    /// no key flag, or `--mine`, gives no note.
    #[test]
    fn audit_gap3200_no_note_without_key_flags_or_with_mine() {
        let c = Config::default();
        assert!(unused_key_notes(&c).is_empty());
        let mut m = Config::default();
        m.mining.mine = true;
        m.mining.keystore = Some("/nonexistent/ks".into());
        m.mining.password_file = Some("/nonexistent/pw".into());
        assert!(unused_key_notes(&m).is_empty());
    }

    /// a follower with `--keystore` and `--password` is told the key is not loaded; a
    /// password file that others can read, and a keystore dir wider than 0700, get the fix.
    /// The password itself never reaches a note.
    #[cfg(unix)]
    #[test]
    fn audit_gap3200_a_follower_with_key_flags_is_warned_and_loose_modes_are_named() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("xone-gap3200-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let ks = dir.join("keystore");
        std::fs::create_dir_all(&ks).unwrap();
        let pw = dir.join("password.txt");
        let secret = "not-a-real-password-3200";
        std::fs::write(&pw, format!("{secret}\n")).unwrap();
        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&ks, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut c = Config::default();
        c.mining.keystore = Some(ks.clone());
        c.mining.password_file = Some(pw.clone());

        let tight = unused_key_notes(&c);
        assert_eq!(tight.len(), 2, "{tight:?}");
        assert!(tight[0].contains("--keystore") && tight[0].contains("not loaded"));
        assert!(tight[1].contains("--password") && tight[1].contains("--mine"));

        std::fs::set_permissions(&pw, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&ks, std::fs::Permissions::from_mode(0o755)).unwrap();
        let loose = unused_key_notes(&c);
        assert_eq!(loose.len(), 4, "{loose:?}");
        assert!(loose
            .iter()
            .any(|n| n.contains("password.txt") && n.contains("644") && n.contains("chmod 600")));
        assert!(loose
            .iter()
            .any(|n| n.contains("keystore") && n.contains("755") && n.contains("chmod 700")));
        assert!(
            loose.iter().all(|n| !n.contains(secret)),
            "no secret in a note"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod pending_plan_tests {
    use super::*;

    const SWITCH: u64 = 100;
    const HEAD: B256 = B256::repeat_byte(0xaa);
    const PARENT: B256 = B256::repeat_byte(0xbb);

    fn pending(number: u64, parent_hash: B256) -> Header {
        Header {
            number,
            parent_hash,
            ..Header::default()
        }
    }

    fn plan(h: &Header, tip_number: u64) -> PendingPlan {
        pending_plan(h, tip_number, HEAD, PARENT, SWITCH)
    }

    fn send(sibling: bool, v2_vote: bool) -> PendingPlan {
        PendingPlan::Send { sibling, v2_vote }
    }

    /// A V2 block that was being signed and extends the head is proposed to the machine, like the same block
    /// sent without a restart (the head's own block is not fed again from `on_head`).
    #[test]
    fn a_pending_v2_block_that_extends_the_head_is_proposed_to_the_machine() {
        for tip in [SWITCH, SWITCH + 1, SWITCH + 50] {
            let h = pending(tip + 1, HEAD);
            assert_eq!(plan(&h, tip), send(false, true), "head {tip}");
        }
    }

    #[test]
    fn a_pending_v2_sibling_of_the_head_is_proposed_to_the_machine() {
        for tip in [SWITCH + 1, SWITCH + 50] {
            let h = pending(tip, PARENT);
            assert_eq!(plan(&h, tip), send(true, true), "head {tip}");
        }
    }

    /// At or below the switch block the block is a V1 block: no proposal, extends or sibling.
    #[test]
    fn a_pending_v1_block_is_not_proposed_to_the_machine() {
        for tip in [0, 7, SWITCH - 2] {
            assert_eq!(plan(&pending(tip + 1, HEAD), tip), send(false, false));
        }
        for tip in [1, 7, SWITCH - 1] {
            assert_eq!(plan(&pending(tip, PARENT), tip), send(true, false));
        }
    }

    /// The switch block itself is sealed as V1 (`seal_now` seals V2 only above it); the block after is V2.
    #[test]
    fn the_switch_block_is_v1_and_the_next_one_is_v2() {
        assert_eq!(plan(&pending(SWITCH, HEAD), SWITCH - 1), send(false, false));
        assert_eq!(plan(&pending(SWITCH, PARENT), SWITCH), send(true, false));
        assert_eq!(plan(&pending(SWITCH + 1, HEAD), SWITCH), send(false, true));
        assert_eq!(
            plan(&pending(SWITCH + 1, PARENT), SWITCH + 1),
            send(true, true)
        );
    }

    /// A chain with no V2 section never proposes (`switch_block()` is `u64::MAX` then).
    #[test]
    fn a_chain_without_v2_never_proposes() {
        let h = pending(1_000_000, HEAD);
        assert_eq!(
            pending_plan(&h, 999_999, HEAD, PARENT, u64::MAX),
            send(false, false)
        );
    }

    /// A block imported before a stop that came before its send is the head at the restart: it is
    /// sent, not refused as known. Another known block, or one without state, is not.
    #[test]
    fn the_pending_block_that_already_is_the_head_is_sent() {
        let other = B256::repeat_byte(0xcc);
        assert!(sendable(&Outcome::Known, HEAD, HEAD));
        assert!(!sendable(&Outcome::Known, other, HEAD));
        assert!(!sendable(&Outcome::Stateless, HEAD, HEAD));
        assert!(sendable(&Outcome::Side, other, HEAD));
        assert!(sendable(&Outcome::Extended, other, HEAD));
        // the restart's plan for that block: a same-height sibling of the head's parent, so it is
        // sealed again (the same signature) and reaches `sendable`
        assert_eq!(
            plan(&pending(SWITCH + 5, PARENT), SWITCH + 5),
            send(true, true)
        );
    }

    /// A block the chain went past, or on another parent, is dropped whatever the version.
    #[test]
    fn a_pending_block_off_the_head_is_dropped() {
        let other = B256::repeat_byte(0xcc);
        let tip = SWITCH + 10;
        assert_eq!(plan(&pending(tip + 1, other), tip), PendingPlan::Drop);
        assert_eq!(plan(&pending(tip, other), tip), PendingPlan::Drop);
        assert_eq!(plan(&pending(tip - 1, PARENT), tip), PendingPlan::Drop);
        assert_eq!(plan(&pending(tip + 2, HEAD), tip), PendingPlan::Drop);
        assert_eq!(plan(&pending(tip, HEAD), tip), PendingPlan::Drop);
    }

    // A pending.rlp block of any number and parent against any head and V2 switch. It is sent only
    // when it extends the head or is a sibling on the head's parent, and a sent block above the switch is
    // always proposed to the BFT machine (the leader's own vote).
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(1_000))]
        #[test]
        fn a_recovered_block_above_the_switch_is_proposed(
            tip in 0u64..1_000,
            delta in 0u64..4,
            parent in 0u8..3,
            switch in proptest::prop_oneof![0u64..1_000, proptest::strategy::Just(u64::MAX)],
        ) {
            let parent_hash = [HEAD, PARENT, B256::repeat_byte(0xcc)][usize::from(parent)];
            let Some(number) = (tip + delta).checked_sub(1) else { return Ok(()) };
            let extends = parent_hash == HEAD && number == tip + 1;
            let sibling = parent_hash == PARENT && number == tip;
            let got = pending_plan(&pending(number, parent_hash), tip, HEAD, PARENT, switch);
            let want = if extends || sibling {
                send(sibling, number > switch)
            } else {
                PendingPlan::Drop
            };
            proptest::prop_assert_eq!(got, want);
        }
    }
}

#[cfg(test)]
mod size_tests {
    use super::*;
    use alloy_primitives::U256;

    fn big_tx(i: u8, len: usize) -> (Arc<PoolTx>, Bytes) {
        let from = Address::repeat_byte(i);
        let tx = PoolTx {
            hash: B256::repeat_byte(i),
            size: u64::try_from(len).unwrap(),
            tx: xone_executor::tx::Tx {
                ty: 0,
                chain_id: Some(51),
                nonce: 0,
                gas_price: U256::from(13_000_000_000u64),
                priority_fee: None,
                gas: 1_000_000,
                to: Some(Address::repeat_byte(0xee)),
                value: U256::ZERO,
                data: Bytes::new(),
                access_list: vec![],
                from,
                blob_fee_cap: None,
                blob_hashes: vec![],
                authorizations: vec![],
                authorities: vec![],
                frame: None,
            },
            pq: None,
        };
        // a legacy encoding is an RLP list: its first byte is at least 0xc0 and its length is its size
        let mut raw = vec![0u8; len];
        raw[0] = 0xf9;
        (Arc::new(tx), Bytes::from(raw))
    }

    /// 80 transactions of 120 KiB under a 420M gas limit. Before, `fill` took them all
    /// (9.4 MiB), sealed the block, and its own import refused it as oversized, burning the round.
    #[test]
    fn fill_stops_below_the_block_size_cap() {
        let (mut pending, mut raws) = (BTreeMap::new(), HashMap::new());
        for i in 1..=80u8 {
            let (t, raw) = big_tx(i, 120 * 1024);
            raws.insert(t.hash, raw);
            pending.insert(
                t.from(),
                vec![Cand {
                    tx: t,
                    seen: u64::from(i),
                }],
            );
        }
        let p = Params {
            number: 1,
            gas_limit: 420_000_000,
            soft_gas_cap: 0,
            base_fee: None,
            max_sign_txs: 256,
            fifo: false,
            priority: Default::default(),
        };
        let h = Header::default();
        let budget = SizeBudget::new(&h, None).unwrap();
        let (txs, _) = select_sized(pending, &p, &raws, budget, |t| Commit::Used(t.tx.gas));
        assert!(!txs.is_empty() && txs.len() < 80, "{} taken", txs.len());
        let size: usize = txs.iter().map(|t| raws[&t.hash].len()).sum();
        // the verifier's cap (EIP-7934, `body.rs` `MAX_BLOCK_SIZE`) less geth's 1 MB buffer
        assert!(
            size <= 8_388_608 - 1_000_000,
            "transactions of {size} bytes"
        );
    }

    // Any mix of transaction sizes under a gas limit that never binds; the selected bytes stay under
    // the verifier's cap less geth's buffer, and since each transaction fits alone, some are taken.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        #[test]
        fn fill_never_passes_the_block_size_cap(
            sizes in proptest::collection::vec(1usize..400 * 1024, 1..60),
        ) {
            let (mut pending, mut raws) = (BTreeMap::new(), HashMap::new());
            for (i, len) in sizes.iter().enumerate() {
                let (t, raw) = big_tx(u8::try_from(i + 1).unwrap(), *len);
                raws.insert(t.hash, raw);
                pending.insert(t.from(), vec![Cand { tx: t, seen: u64::try_from(i).unwrap() }]);
            }
            let p = Params {
                number: 1,
                gas_limit: 420_000_000,
                soft_gas_cap: 0,
                base_fee: None,
                max_sign_txs: 256,
                fifo: false,
                priority: Default::default(),
            };
            let budget = SizeBudget::new(&Header::default(), None).unwrap();
            let (txs, _) = select_sized(pending, &p, &raws, budget, |t| Commit::Used(t.tx.gas));
            let size: usize = txs.iter().map(|t| raws[&t.hash].len()).sum();
            proptest::prop_assert!(size <= 8_388_608 - 1_000_000, "transactions of {} bytes", size);
            proptest::prop_assert!(!txs.is_empty(), "a block of small transactions takes some");
        }
    }
}

#[cfg(test)]
mod v1_slot_tests {
    use super::*;

    /// a build that failed before the seal leaves the slot open for the next tick.
    #[test]
    fn v1_slot_is_retried_after_a_failure_before_the_seal() {
        assert!(
            !v1_slot_spent(false, false, 41, 42),
            "nothing signed at 42: retry"
        );
        assert!(
            v1_slot_spent(false, false, 42, 42),
            "signed at 42, then failed: done"
        );
        assert!(v1_slot_spent(true, false, 42, 42));
    }

    /// A parent-only error (checkpoint lists, difficulty) spends the slot; any other failure is retried no
    /// sooner than V1_RETRY on the same head, and at once on a new head.
    #[test]
    fn v1_failure_is_not_retried_on_every_tick() {
        assert!(
            v1_slot_spent(false, true, 41, 42),
            "M2 not wired: the same on every tick"
        );
        let (head, t0) = (B256::repeat_byte(1), Instant::now());
        let last = Some((41, head, t0));
        assert!(v1_retry_held(
            last,
            41,
            head,
            t0 + Duration::from_millis(50)
        ));
        assert!(!v1_retry_held(last, 41, head, t0 + V1_RETRY));
        assert!(!v1_retry_held(last, 42, B256::repeat_byte(2), t0));
        assert!(!v1_retry_held(None, 41, head, t0));
    }

    // A scripted run of producer ticks on one V1 slot, with new heads and build outcomes (0 built,
    // 1 transient failure, 2 parent-only failure). A transient failure never spends the slot, a slot is
    // tried again no sooner than V1_RETRY on the same head, and a held slot is one tried less than
    // V1_RETRY ago or one already spent.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(512))]
        #[test]
        fn a_transient_v1_failure_is_retried_after_the_wait(
            ticks in proptest::collection::vec((0u64..1_500, 0u8..8, 0u8..3), 1..30),
        ) {
            let mut now = Instant::now();
            let mut head = 1u8;
            let (mut attempted, mut failed, mut tried) = (None, None, None::<(u64, B256, Instant)>);
            for (dt, new_head, outcome) in ticks {
                now += Duration::from_millis(dt);
                if new_head == 0 {
                    head += 1;
                }
                let (n, hh) = (40 + u64::from(head), B256::repeat_byte(head));
                let recent = tried.is_some_and(|(m, h, at)| (m, h) == (n, hh) && now - at < V1_RETRY);
                if attempted == Some((n, hh)) || v1_retry_held(failed, n, hh, now) {
                    proptest::prop_assert!(attempted == Some((n, hh)) || recent, "slot {} held past the wait", n);
                    continue;
                }
                proptest::prop_assert!(!recent, "slot {} tried again before the wait", n);
                tried = Some((n, hh, now));
                if v1_slot_spent(outcome == 0, outcome == 2, n, n + 1) {
                    proptest::prop_assert!(outcome != 1, "a transient failure spent slot {}", n);
                    attempted = Some((n, hh));
                } else {
                    failed = Some((n, hh, now));
                }
            }
        }
    }
}

#[cfg(test)]
mod bounded_tests {
    use super::*;

    /// `fed` and `signed_for` keep a window below the head, `tags` a capped number of peers.
    /// Before, all three only grew (a head every 2 s, a fresh peer id per BFT message).
    #[test]
    fn producer_collections_stay_bounded() {
        let mut seen = HashMap::new();
        for n in 1..=200_000u64 {
            forget_below(&mut seen, n);
            seen.insert(B256::from(alloy_primitives::U256::from(n)), n);
        }
        assert_eq!(seen.len(), usize::try_from(SEEN_WINDOW).unwrap() + 1);
        let mut tags = PeerTags::default();
        let first = PeerId::repeat_byte(1);
        let t = tags.tag(first);
        assert_eq!(tags.tag(first), t, "a known peer keeps its number");
        for i in 0..100_000u32 {
            let mut id = [0u8; 64];
            id[..4].copy_from_slice(&i.to_be_bytes());
            tags.tag(PeerId::from(id));
        }
        assert!(tags.len() <= PEER_TAGS);
    }

    /// Past `PEER_TAGS` the peer used longest ago loses its number, a peer in use keeps its own, and a number is
    /// never given out again: a score for an evicted number finds no peer instead of a newer one.
    #[test]
    fn peer_tags_evict_the_least_recently_used_and_never_reuse_a_number() {
        let id = |i: u32| {
            let mut b = [0u8; 64];
            b[..4].copy_from_slice(&i.to_be_bytes());
            PeerId::from(b)
        };
        let mut tags = PeerTags::default();
        let cap = u32::try_from(PEER_TAGS).unwrap();
        for i in 0..cap {
            assert_eq!(tags.tag(id(i)), u64::from(i));
        }
        // peer 0 is used again, so peer 1 is now the least recently used
        assert_eq!(tags.tag(id(0)), 0);
        let fresh = tags.tag(id(cap));
        assert_eq!(fresh, u64::from(cap), "a new number, not a reused one");
        assert_eq!(tags.len(), PEER_TAGS);
        assert_eq!(
            tags.peer(0),
            Some(id(0)),
            "the peer in use keeps its number"
        );
        assert_eq!(tags.peer(1), None, "the evicted number points at nobody");
        assert_eq!(tags.peer(fresh), Some(id(cap)));
        // the evicted peer comes back with a new number
        let back = tags.tag(id(1));
        assert!(back > fresh);
        assert_eq!(tags.peer(back), Some(id(1)));
        assert_eq!(tags.len(), PEER_TAGS);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(64))]
        /// Through any run of rising heads and new peers, `seen` keeps only entries within
        /// `SEEN_WINDOW` of the head, and `tags` stays at most `PEER_TAGS` with a known peer
        /// keeping its number.
        #[test]
        fn prop_producer_collections_stay_bounded(
            run in crate::services::bounded_ops::ops(4_000, 3_000)
        ) {
            use crate::services::bounded_ops::Op;
            let mut seen = HashMap::new();
            let mut tags = PeerTags::default();
            let mut head = 0u64;
            let mut inserted = 0u64;
            for op in run {
                match op {
                    Op::Push(k) => {
                        head += u64::from(k % 8);
                        forget_below(&mut seen, head);
                        inserted += 1;
                        seen.insert(B256::from(alloy_primitives::U256::from(inserted)), head);
                        proptest::prop_assert!(seen.values().all(|n| n + SEEN_WINDOW >= head));
                    }
                    Op::Remove(k) => {
                        let mut id = [0u8; 64];
                        id[..4].copy_from_slice(&k.to_be_bytes());
                        let t = tags.tag(PeerId::from(id));
                        proptest::prop_assert_eq!(tags.tag(PeerId::from(id)), t);
                        proptest::prop_assert_eq!(tags.peer(t), Some(PeerId::from(id)));
                        proptest::prop_assert!(tags.len() <= PEER_TAGS);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod identity_record_tests {
    use super::*;

    fn key(seed: &str) -> ProdSigner {
        ProdSigner::Local(LocalSigner::from_dev_seed(seed).unwrap())
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-idrec-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn swapped_in(datadir: &Path, who: Address) {
        let ev = xone_db::safety::SignerSwapEvent {
            timestamp: 1,
            from: None,
            to: Some(who.into()),
            reason: "xone_setSigner".into(),
        };
        xone_db::safety::record_signer_swap(&super::super::safety_file::dir(datadir), &ev).unwrap();
    }

    /// a run-time swap to a key whose record was lost is refused, as boot
    /// refuses it; before, the record was made again at round 0.
    #[test]
    fn a_lost_record_is_refused_on_the_swap_path() {
        let d = scratch("lost");
        let (a, b) = (key("a"), key("b"));
        let (aa, ba) = (a.address(), b.address());
        drop(open_safety_for_identity(&d, a, 0, false).unwrap());
        drop(open_safety_for_identity(&d, b, 0, false).unwrap());
        swapped_in(&d, ba);
        let base = super::super::safety_file::dir(&d);
        let id = identity_dir(&base, ba);
        assert!(id.join("safety.rec").exists());
        std::fs::remove_file(id.join("safety.rec")).unwrap();
        let e = open_safety_for_identity(&d, key("b"), 0, false)
            .err()
            .unwrap();
        assert!(e.contains("missing"), "{e}");
        // the same record cut to 0 bytes is lost too, not a new record at round 0
        std::fs::write(id.join("safety.rec"), b"").unwrap();
        let e = open_safety_for_identity(&d, key("b"), 0, false)
            .err()
            .unwrap();
        assert!(e.contains("missing"), "{e}");
        // the base record lost while the producer directory shows a history
        std::fs::remove_file(base.join("safety.rec")).unwrap();
        let e = open_safety_for_identity(&d, key("a"), 0, true)
            .err()
            .unwrap();
        assert!(e.contains("missing"), "{e}");
        // a first use of a key is still allowed
        let u = open_safety_for_identity(&d, key("a"), 0, false).unwrap();
        assert_eq!(u.record().identity, aa);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// a V1 head sealed by our key in another process is a sighting the unit takes:
    /// the slot rises and this process refuses another block at that height.
    #[test]
    fn a_v1_seal_of_our_key_elsewhere_is_sighted() {
        use xone_consensus::v2::safety::Intent;
        let (d1, d2) = (scratch("v1-other"), scratch("v1-ours"));
        let mut other =
            SafetyUnit::open_or_init(FileSafety::open(&d1).unwrap(), key("k"), 0).unwrap();
        let mut ours =
            SafetyUnit::open_or_init(FileSafety::open(&d2).unwrap(), key("k"), 0).unwrap();
        let mut h = Header {
            number: 7,
            extra_data: vec![0u8; 32 + 65].into(),
            ..Header::default()
        };
        let digest = h.seal_hash();
        let sig = other.sign(Intent::new(Kind::SealV1, 7, digest)).unwrap();
        let mut extra = h.extra_data.to_vec();
        extra[32..].copy_from_slice(&sig.bytes);
        h.extra_data = extra.into();
        let (dg, s) = v1_seal(&h).unwrap();
        assert_eq!(Secp.recover(&dg, s).ok(), Some(ours.address()));
        assert!(ours.sight(Kind::SealV1, 7, dg).unwrap());
        assert!(ours
            .sign(Intent::new(Kind::SealV1, 7, B256::repeat_byte(1)))
            .is_err());
        let _ = (std::fs::remove_dir_all(&d1), std::fs::remove_dir_all(&d2));
    }

    /// A base record and an `identities/<addr>` record of the same key (left by an older version
    /// after the base record was removed) are refused at boot and on a swap: neither is known to be
    /// the newer one.
    #[test]
    fn two_records_of_one_key_are_refused() {
        let d = scratch("twice");
        let (a, b) = (key("a"), key("b"));
        let ba = b.address();
        drop(open_safety_for_identity(&d, a, 0, false).unwrap());
        drop(open_safety_for_identity(&d, b, 0, false).unwrap());
        let base = super::super::safety_file::dir(&d);
        // the old code: the base record removed, then key b made a new base record beside its own
        std::fs::remove_file(base.join("safety.rec")).unwrap();
        drop(SafetyUnit::open_or_init(FileSafety::open(&base).unwrap(), key("b"), 0).unwrap());
        let e = record_dir(&base, ba).unwrap_err();
        assert!(e.contains("both hold a record"), "{e}");
        let e = open_safety_for_identity(&d, key("b"), 0, false)
            .err()
            .unwrap();
        assert!(e.contains("both hold a record"), "{e}");
        // key a has only the base record of another key: not affected
        assert_eq!(record_dir(&base, key("a").address()).unwrap(), base);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// `on_head` takes a V1 head through `head_sighting`, which names the seal of our key.
    #[test]
    fn a_v1_head_is_a_seal_sighting() {
        use xone_consensus::v2::safety::Intent;
        let d = scratch("v1-head");
        let mut other =
            SafetyUnit::open_or_init(FileSafety::open(&d).unwrap(), key("k"), 0).unwrap();
        let mut h = Header {
            number: 7,
            extra_data: vec![0u8; 32 + 65].into(),
            ..Header::default()
        };
        let digest = h.seal_hash();
        let sig = other.sign(Intent::new(Kind::SealV1, 7, digest)).unwrap();
        let mut extra = h.extra_data.to_vec();
        extra[32..].copy_from_slice(&sig.bytes);
        h.extra_data = extra.into();
        let got = head_sighting(&xone_chainspec::apothem(), &h, || None);
        assert_eq!(got, Some((Kind::SealV1, 7, digest, other.address())));
        let _ = std::fs::remove_dir_all(&d);
    }

    // P4: a V1 head carrying a seal of any key is a (SealV1, number, seal_hash, signer)
    // sighting whatever the number, the vanity prefix or the extra-data length; a head
    // with fewer than 65 extra bytes is none. Without it a twin process sealing V1 stays unseen.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2_000))]
        #[test]
        fn a_v1_seal_of_any_key_is_a_sighting(
            number in 1u64..1_000_000,
            vanity in 0usize..64,
            fill in proptest::prelude::any::<u8>(),
            seed in "[a-z]{1,8}",
            short in 0usize..65,
        ) {
            let spec = xone_chainspec::apothem();
            let signer = LocalSigner::from_dev_seed(&seed).unwrap();
            let mut h = Header { number, extra_data: vec![fill; vanity + 65].into(), ..Header::default() };
            let digest = h.seal_hash();
            let sig = xone_primitives::Signer::sign(&signer, xone_primitives::Domain::SealV1, &digest).unwrap();
            let mut extra = h.extra_data.to_vec();
            extra[vanity..].copy_from_slice(&sig.bytes);
            h.extra_data = extra.into();
            proptest::prop_assert_eq!(
                head_sighting(&spec, &h, || None),
                Some((Kind::SealV1, number, digest, signer.address()))
            );
            h.extra_data = vec![fill; short].into();
            proptest::prop_assert_eq!(head_sighting(&spec, &h, || None), None);
        }
    }

    /// a producer that opened a record at boot or on a swap leaves the marker, so a lost
    /// record is refused at the next open, also on a V1-only chain where no other file is left.
    #[test]
    fn a_lost_record_after_any_open_is_refused() {
        let base_of = |d: &Path| super::super::safety_file::dir(d).join("safety.rec");
        let d = scratch("marker-boot");
        drop(open_boot_unit(&d, false, key("a"), 0).unwrap());
        std::fs::remove_file(base_of(&d)).unwrap();
        let e = open_boot_unit(&d, false, key("a"), 0).err().unwrap();
        assert!(e.contains("missing"), "{e}");
        let _ = std::fs::remove_dir_all(&d);

        let d = scratch("marker-swap");
        drop(open_swap_unit(&d, key("a"), 0).unwrap());
        std::fs::remove_file(base_of(&d)).unwrap();
        let e = open_swap_unit(&d, key("a"), 0).err().unwrap();
        assert!(e.contains("missing"), "{e}");
        let e = open_boot_unit(&d, false, key("a"), 0).err().unwrap();
        assert!(e.contains("missing"), "{e}");
        let _ = std::fs::remove_dir_all(&d);
    }

    // P4: through the real boot and swap openers and the files they use, the highest round
    // a key signed never goes down across restarts, key swaps and lost or cut records: an open either
    // refuses or gives a unit whose `signed_up_to` is at least the model. Reverting the 0-byte
    // identity-record refusal or the producer-history check lets a lost record come back at 0.
    // An open of a key that opened before and whose record was never lost or cut is not refused,
    // at boot as on a swap (a boot that reads the base record, not the key's identity record, refuses it).
    // The two-records refusal is covered by `two_records_of_one_key_are_refused`, not here.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(150))]
        #[test]
        fn the_highest_signed_round_never_goes_down_across_restarts(
            ops in proptest::collection::vec((0u8..5, 0u8..2, 0u8..2, 1u64..40), 1..14),
        ) {
            use xone_consensus::v2::safety::Intent;
            let d = scratch("prop-restart");
            let keys = ["a", "b"];
            let mut model = [[0u64; 2]; 2]; // [key][kind]
            // [key]: opened once; its record removed or cut since
            let (mut opened_once, mut lost) = ([false; 2], [false; 2]);
            let kinds = [Kind::Vote, Kind::SealV1];
            for (op, k, ki, round) in ops {
                let (k, ki) = (usize::from(k), usize::from(ki));
                let base = super::super::safety_file::dir(&d);
                let who = key(keys[k]).address();
                match op {
                    // lose the record the key signs with: removed, or cut to 0 bytes
                    3 | 4 => {
                        if let Ok(dir) = record_dir(&base, who) {
                            let f = dir.join("safety.rec");
                            if f.exists() {
                                // the key whose record this is, which may be another key's base record
                                if let Ok(Some(owner)) = record_identity(&dir) {
                                    if let Some(i) = keys.iter().position(|s| key(s).address() == owner) {
                                        lost[i] = true;
                                    }
                                }
                                if op == 3 { std::fs::remove_file(&f).unwrap(); }
                                else { std::fs::write(&f, b"").unwrap(); }
                            }
                        }
                    }
                    _ => {
                        let opened = if op == 0 {
                            open_boot_unit(&d, false, key(keys[k]), 0)
                        } else {
                            open_swap_unit(&d, key(keys[k]), 0)
                        };
                        let (_, mut u) = match opened {
                            Ok(v) => v,
                            Err(e) => {
                                proptest::prop_assert!(
                                    !opened_once[k] || lost[k],
                                    "key {} with its record in place was refused ({}): {}",
                                    keys[k], if op == 0 { "boot" } else { "swap" }, e
                                );
                                continue;
                            }
                        };
                        opened_once[k] = true;
                        if op != 0 {
                            // a swap that took effect is in `signer-swaps.log`, as the swap command writes it
                            swapped_in(&d, who);
                        }
                        for (j, kind) in kinds.iter().enumerate() {
                            proptest::prop_assert!(
                                u.signed_up_to(*kind) >= model[k][j],
                                "key {} kind {:?}: record at {} below signed {}",
                                keys[k], kind, u.signed_up_to(*kind), model[k][j]
                            );
                        }
                        if op == 2 {
                            let digest = B256::repeat_byte(u8::try_from(round).unwrap());
                            if u.sign(Intent::new(kinds[ki], round, digest)).is_ok() {
                                model[k][ki] = model[k][ki].max(round);
                            }
                        }
                    }
                }
            }
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// a boot with a key swapped in earlier goes on from its `identities/<addr>` record.
    #[test]
    fn boot_with_a_swapped_in_key_uses_its_record() {
        use xone_consensus::v2::safety::Intent;
        let d = scratch("boot-id");
        drop(open_boot_unit(&d, false, key("a"), 0).unwrap());
        let (_, mut u) = open_swap_unit(&d, key("b"), 0).unwrap();
        u.sign(Intent::new(Kind::SealV1, 9, B256::repeat_byte(2)))
            .unwrap();
        drop(u);
        let (_, u) = open_boot_unit(&d, false, key("b"), 0).unwrap();
        assert_eq!(u.signed_up_to(Kind::SealV1), 9);
        drop(u);
        let base = super::super::safety_file::dir(&d);
        assert_eq!(record_identity(&base).unwrap(), Some(key("a").address()));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// the record of a key swapped in at run time is the one used again for that key,
    /// at boot (`record_dir`) and on a later swap, also when the base record is gone.
    #[test]
    fn the_identity_record_is_found_again() {
        let d = scratch("again");
        let (a, b) = (key("a"), key("b"));
        let ba = b.address();
        drop(open_safety_for_identity(&d, a, 0, false).unwrap());
        drop(open_safety_for_identity(&d, b, 0, false).unwrap());
        let base = super::super::safety_file::dir(&d);
        assert_eq!(record_dir(&base, ba).unwrap(), identity_dir(&base, ba));
        assert_eq!(record_dir(&base, key("a").address()).unwrap(), base);
        std::fs::remove_file(base.join("safety.rec")).unwrap();
        drop(open_safety_for_identity(&d, key("b"), 0, false).unwrap());
        assert!(
            !base.join("safety.rec").exists(),
            "key b must not start a zero base record beside its own"
        );
        let _ = std::fs::remove_dir_all(&d);
    }
}

/// `load_pq_keys` with a remote signer: the wiring from the signer's role-key list to the unit.
#[cfg(all(test, feature = "pq-devnet"))]
mod remote_pq_load_tests {
    use super::*;
    use xone_primitives::Domain;
    use xone_signer::remote::{Refusal, SignRequest};

    struct Listed(Option<Vec<(Domain, Bytes)>>);

    impl RemoteSigner for Listed {
        fn sign(&self, _: &SignRequest) -> Result<Signature, Refusal> {
            Err(Refusal::Timeout)
        }
        fn pq_public_keys(&self) -> Result<Vec<(Domain, Bytes)>, Refusal> {
            self.0.clone().ok_or(Refusal::Timeout)
        }
    }

    fn all_roles() -> Vec<(Domain, Bytes)> {
        let pk = Bytes::from(vec![7u8; xone_signer::remote::ML_DSA_65_PK]);
        vec![
            (Domain::VoteV2, pk.clone()),
            (Domain::TimeoutV2, pk.clone()),
            (Domain::SealV2, pk),
        ]
    }

    fn pq_devnet() -> ChainSpec {
        let mut spec = xone_chainspec::Network::Devnet.spec();
        spec.set_pq_devnet(true);
        spec
    }

    /// A node on a PQ devnet whose `--signer.remote` lists the three role keys gives its unit
    /// the PQ keys; a signer that lists none leaves the unit classical-only and says so; no signer
    /// leaves it classical-only; a partial or unreadable list stops the start.
    #[test]
    fn load_pq_keys_installs_the_role_keys_a_remote_signer_lists() {
        let (spec, cfg) = (pq_devnet(), Config::default());
        let unit = || {
            let dir = tempfile::tempdir().unwrap();
            let (_, unit) = open_boot_unit(
                dir.path(),
                false,
                ProdSigner::Local(LocalSigner::from_dev_seed("remote-pq").unwrap()),
                0,
            )
            .unwrap();
            (dir, unit)
        };
        let load = |l: Option<&Listed>| {
            let (_dir, mut u) = unit();
            SAID.with(|s| s.borrow_mut().clear());
            let r = load_pq_keys(&cfg, &spec, &mut u, l.map(|l| (l, "unix:/s")));
            let warned = SAID.with(|s| s.borrow().iter().any(|m| m.contains("classical-only")));
            (r, u.has_pq_keys(), warned)
        };
        assert_eq!(
            load(Some(&Listed(Some(all_roles())))),
            (Ok(()), true, false)
        );
        assert_eq!(load(Some(&Listed(Some(vec![])))), (Ok(()), false, true));
        assert_eq!(load(None), (Ok(()), false, false));
        let (partial, installed, _) = load(Some(&Listed(Some(all_roles()[..2].to_vec()))));
        assert!(partial.unwrap_err().contains("xone/seal-v2"));
        assert!(!installed);
        let (unreadable, installed, _) = load(Some(&Listed(None)));
        assert!(unreadable.is_err() && !installed);
    }

    /// The fall-back to classical-only signing is announced on a PQ devnet, and only there.
    #[test]
    fn a_pq_devnet_signer_without_role_keys_is_announced() {
        let mut spec = pq_devnet();
        let w = remote_pq_fallback_warning(&spec, "unix:/s").unwrap();
        assert!(w.contains("unix:/s") && w.contains("classical-only"), "{w}");
        for id in [50, 51] {
            spec.chain_id = id;
            assert_eq!(remote_pq_fallback_warning(&spec, "unix:/s"), None);
        }
        let plain = xone_chainspec::Network::Devnet.spec();
        assert_eq!(remote_pq_fallback_warning(&plain, "unix:/s"), None);
    }
}

#[cfg(test)]
mod remote_swap_tests {
    use super::*;
    use std::io::{Read, Write};
    use xone_primitives::{AlgorithmId, Domain, Signer};
    use xone_signer::remote::{FencingToken, RemoteSigner, SignRequest};

    /// Read the whole request (headers, then `Content-Length` body bytes) so closing the
    /// socket with unread data cannot reset the connection and lose the reply.
    fn read_request(s: &mut impl Read) {
        let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
        loop {
            let n = s.read(&mut chunk).unwrap_or(0);
            if n == 0 {
                return;
            }
            buf.extend_from_slice(&chunk[..n]);
            if let Some(head) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                let len = String::from_utf8_lossy(&buf[..head])
                    .lines()
                    .find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("content-length")
                            .then(|| v.trim().parse::<usize>().ok())?
                    })
                    .unwrap_or(0);
                if buf.len() >= head + 4 + len {
                    return;
                }
            }
        }
    }

    /// A swap to a remote signer named without an address binds later replies to the one key
    /// `accounts()` listed: a signature that recovers to another key is refused.
    #[test]
    fn a_swap_without_an_address_refuses_a_reply_from_another_key() {
        let (held, other) = (
            LocalSigner::from_dev_seed("held").unwrap(),
            LocalSigner::from_dev_seed("other").unwrap(),
        );
        let e = swap_and_sign(held.address(), &other, Domain::VoteV2, B256::repeat_byte(7))
            .unwrap_err();
        assert!(e.contains("recovers"), "{e}");
    }

    /// A remote signer at 127.0.0.1 that answers health, `accounts()` with `held` and one sign request
    /// with `reply`; the sign result of a swap to it without an address.
    fn swap_and_sign(
        held: Address,
        reply: &LocalSigner,
        domain: Domain,
        digest: B256,
    ) -> Result<(), String> {
        let sig = Signer::sign(reply, domain, &digest).unwrap();
        let replies = [
            "{}".to_string(),
            format!("[\"{held}\"]"),
            serde_json::json!({
                "version": xone_signer::remote::ENVELOPE_VERSION,
                "algorithm": AlgorithmId::Secp256k1Keccak.id(),
                "domain": domain.tag(),
                "digest": digest,
                "signature": sig.bytes,
            })
            .to_string(),
        ];
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1/sign", listener.local_addr().unwrap());
        let h = std::thread::spawn(move || {
            for body in replies {
                let (mut s, _) = listener.accept().unwrap();
                s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                read_request(&mut s);
                s.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .unwrap();
            }
        });
        let load = SignerLoad {
            remote_timeout_ms: 2000,
            ..SignerLoad::default()
        };
        let (signer, remote, _) = load_runtime_signer(&url, None, &load).unwrap();
        assert_eq!(signer.address(), held);
        let r = remote
            .unwrap()
            .sign(&SignRequest {
                domain,
                digest,
                fence: FencingToken(1),
            })
            .map(|_| ())
            .map_err(|e| e.to_string());
        h.join().unwrap();
        r
    }

    // A swap to a remote signer named without an address, any held key, any key behind the reply,
    // any BFT domain and digest. The reply is taken only when it recovers to the key `accounts()` listed.
    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig {
            cases: 24,
            failure_persistence: None,
            ..proptest::prelude::ProptestConfig::default()
        })]
        #[test]
        fn a_swap_without_an_address_takes_only_replies_of_the_listed_key(
            held in "[a-z]{1,6}",
            other in "[a-z]{1,6}",
            same in proptest::prelude::any::<bool>(),
            domain in proptest::sample::select(vec![Domain::VoteV2, Domain::TimeoutV2, Domain::SealV2]),
            digest in proptest::prelude::any::<[u8; 32]>(),
        ) {
            let held_key = LocalSigner::from_dev_seed(&held).unwrap();
            let reply = if same { LocalSigner::from_dev_seed(&held) } else { LocalSigner::from_dev_seed(&other) }.unwrap();
            let r = swap_and_sign(held_key.address(), &reply, domain, B256::from(digest));
            if reply.address() == held_key.address() {
                proptest::prop_assert!(r.is_ok(), "{:?}", r);
            } else {
                proptest::prop_assert!(r.as_ref().is_err_and(|e| e.contains("recovers")), "{:?}", r);
            }
        }
    }
}

#[cfg(test)]
mod gossip_record_tests {
    use super::*;
    use xone_primitives::{Domain, Signer};

    fn timeout_by(seed: &str, round: u64) -> (BftMessage, Address) {
        let k = LocalSigner::from_dev_seed(seed).unwrap();
        let sig = Signer::sign(&k, Domain::SealV1, &timeout_digest(round, 0))
            .unwrap()
            .bytes;
        let a = Secp.recover(&timeout_digest(round, 0), &sig).unwrap();
        let t = xone_primitives::Timeout {
            round,
            signature: sig,
            gap_number: 0,
        };
        (BftMessage::Timeout(t), a)
    }

    /// A random signature recovers to a random address: it must reach neither the sightings nor the
    /// liveness book. A committee key still does, and so does a key `keep` names (our own).
    #[test]
    fn only_the_committee_and_our_key_are_recorded() {
        let pool = BftPool::new();
        let sights = Arc::new(std::sync::Mutex::new(HashMap::new()));
        let mut recovered = 0;
        for i in 0..10_000u32 {
            let mut sig = [0u8; 65];
            sig[..4].copy_from_slice(&i.to_be_bytes());
            sig[32] = 1;
            sig[64] = u8::try_from(i % 2).unwrap();
            let t = BftMessage::Timeout(xone_primitives::Timeout {
                round: 5,
                signature: Bytes::from(sig.to_vec()),
                gap_number: 0,
            });
            if let BftMessage::Timeout(x) = &t {
                recovered += usize::from(Secp.recover(&timeout_digest(5, 0), &x.signature).is_ok());
            }
            observe_bft_msg(
                &xone_chainspec::apothem(),
                &t,
                &pool,
                &sights,
                || None,
                |_| false,
            );
        }
        assert!(recovered > 1000, "the test needs recoverable signatures");
        assert!(sights.lock().unwrap().is_empty());
        assert!(pool.liveness().is_empty());

        let (mn_msg, mn) = timeout_by("masternode", 6);
        let (me_msg, me) = timeout_by("me", 7);
        observe_bft_msg(
            &xone_chainspec::apothem(),
            &mn_msg,
            &pool,
            &sights,
            || None,
            |a| *a == mn,
        );
        observe_bft_msg(
            &xone_chainspec::apothem(),
            &me_msg,
            &pool,
            &sights,
            || None,
            |a| *a == mn || *a == me,
        );
        let mut got: Vec<Address> = pool.liveness().iter().map(|o| o.address).collect();
        got.sort();
        let mut want = vec![mn, me];
        want.sort();
        assert_eq!(got, want);
        assert_eq!(sights.lock().unwrap().len(), 2);
    }

    /// The production filter (`Committee::keeps`, used by `Worker::sight_msg`): a head-epoch
    /// masternode and our own key outside the committee are kept, a stranger is not.
    #[test]
    fn the_production_filter_keeps_masternodes_and_our_key() {
        let net = xone_chainspec::Network::Apothem;
        let dir = std::env::temp_dir().join(format!("xone-gossip-keep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let core = Core::open(net.spec(), &net.genesis().unwrap(), &dir, 0).unwrap();
        let mn = Address::repeat_byte(0xAA);
        let me = Address::repeat_byte(0xEE);
        let stranger = Address::repeat_byte(0xDD);
        // ponytail: a genesis-only Core has no epoch switch, so the head-epoch set is seeded; the hist
        // read behind it is `HistChain::epoch`, covered by the epoch tests.
        let mut c = Committee {
            head: core.hist.read().tip().hash,
            set: HashSet::from([mn]),
        };
        assert!(c.keeps(&core, &me, &mn), "masternode");
        assert!(c.keeps(&core, &me, &me), "our key outside the committee");
        assert!(!c.keeps(&core, &me, &stranger), "stranger");
        let _ = std::fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod max_sign_txs_tests {
    use super::max_sign_txs;

    #[test]
    fn twice_the_masternode_set_or_256() {
        let mut spec = xone_chainspec::Network::Apothem.spec();
        spec.xdpos.max_masternodes_v2 = 0;
        assert_eq!(max_sign_txs(&spec), 256);
        spec.xdpos.max_masternodes_v2 = 108;
        assert_eq!(max_sign_txs(&spec), 216);
    }
}

#[cfg(test)]
mod relay_rule_tests {
    use super::*;

    fn peers() -> Peers {
        Peers::new(
            xone_net::peers::Config::new("relay", 51, B256::ZERO),
            secp256k1::SecretKey::from_secret_bytes([2; 32]).unwrap(),
        )
        .0
    }

    /// The relay is built for exactly the chains whose chain service feeds it ([`super::super::relays_bft`]).
    /// A genesis with Ethereum rules and an XDPoS V2 table (the Hive rpc-compat genesis) has no BFT intake, so a
    /// relay built for it would find its inbox disconnected and return, and the supervisor stops the node.
    #[test]
    fn the_relay_is_built_only_where_the_chain_service_feeds_it() {
        let apothem = xone_chainspec::Network::Apothem.spec();
        assert!(Relay::new(&apothem, peers()).is_some());
        let mut eth = apothem.clone();
        eth.ethereum_rules = true;
        assert!(eth.xdpos.v2.is_some());
        assert!(Relay::new(&eth, peers()).is_none());
        let mut v1 = apothem.clone();
        v1.xdpos.v2 = None;
        assert!(Relay::new(&v1, peers()).is_none());
        for spec in [&apothem, &eth, &v1] {
            assert_eq!(
                Relay::new(spec, peers()).is_some(),
                super::super::relays_bft(spec)
            );
        }
    }
}

#[cfg(test)]
mod quiet_rule_tests {
    use super::*;
    use xone_chainspec::Network;

    /// The one ADR-010 window rule the boot fence and the runtime swap share.
    #[test]
    fn the_quiet_window_is_the_network_minimum_raised_only() {
        let apothem = Network::Apothem.spec();
        let net2040 = Network::Net2040.spec();
        let devnet = Network::Devnet.spec();
        assert_eq!(effective_quiet(&apothem, None, false), 120);
        assert_eq!(effective_quiet(&net2040, None, false), 120);
        assert_eq!(effective_quiet(&devnet, None, false), 20);
        assert_eq!(effective_quiet(&net2040, Some(300), false), 300);
        assert_eq!(effective_quiet(&net2040, Some(0), false), 120);
        assert_eq!(effective_quiet(&net2040, Some(300), true), 0);
    }

    #[test]
    fn a_handover_is_below_the_window_or_none() {
        assert_eq!(handover_first(None, 120), None);
        assert_eq!(handover_first(Some(0), 120), Some(0));
        assert_eq!(handover_first(Some(30), 120), Some(30));
        assert_eq!(handover_first(Some(120), 120), None);
    }

    #[test]
    fn the_fence_is_wall_clock_millis_and_never_zero() {
        let before = u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();
        let xone_signer::remote::FencingToken(n) = fence_now();
        assert!(n >= 1 && n >= before && n - before < 5_000, "{n} {before}");
    }
}

#[cfg(all(test, unix))]
#[allow(clippy::unwrap_used)] // test code: a panic is the failure report
mod inline_password_keystore_tests {
    use super::*;

    #[test]
    fn remote_opts_defaults_and_overrides() {
        let (ms, retries, tls) = remote_opts(&Config::default());
        assert_eq!((ms, retries), (2000, 2));
        assert!(tls.ca_path.is_none() && tls.cert_path.is_none() && !tls.allow_http);
        let mut cfg = Config::default();
        cfg.mining.signer_timeout_ms = Some(750);
        cfg.mining.signer_retries = Some(5);
        cfg.mining.signer_tls_ca = Some("ca.pem".into());
        cfg.mining.signer_tls_cert = Some("c.pem".into());
        cfg.mining.signer_tls_key = Some("k.pem".into());
        cfg.mining.signer_tls_key_password = Some("kp".into());
        cfg.mining.signer_allow_http = true;
        cfg.mining.signer_token_file = Some("tok".into());
        let (ms, retries, tls) = remote_opts(&cfg);
        assert_eq!((ms, retries), (750, 5));
        assert_eq!(tls.policy, xone_signer::remote::Policy::Compatible);
        assert_eq!(tls.ca_path, Some("ca.pem".into()));
        assert_eq!(tls.cert_path, Some("c.pem".into()));
        assert_eq!(tls.key_path, Some("k.pem".into()));
        assert_eq!(tls.key_password_path, Some("kp".into()));
        assert_eq!(tls.token_path, Some("tok".into()));
        // a policy `Config::validate` would refuse fails closed to the strictest policy
        cfg.mining.signer_tls_policy = "unknown".into();
        assert_eq!(
            remote_opts(&cfg).2.policy,
            xone_signer::remote::Policy::PqOnly
        );
        assert!(tls.allow_http);
    }

    use std::os::unix::fs::PermissionsExt;

    /// The inline-password branch of a runtime swap applies the same file checks as boot.
    #[test]
    fn inline_password_swap_refuses_a_loose_keystore() {
        let dir = std::env::temp_dir().join(format!(
            "xone-inline-pw-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("key.hex");
        std::fs::write(&key, "11".repeat(32)).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        let pw = xone_signer::Password::new(b"inline-pw".to_vec());
        let acct = xone_signer::keystore_dir::import(
            &dir.join("ks"),
            &key,
            &pw,
            xone_signer::keystore_dir::Kdf::Light,
        )
        .unwrap();
        let load = SignerLoad::default();
        let ks = acct.path.to_str().unwrap();
        assert!(load_runtime_signer(ks, Some("inline-pw"), &load).is_ok());
        std::fs::set_permissions(&acct.path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let Err(e) = load_runtime_signer(ks, Some("inline-pw"), &load) else {
            panic!("a mode 0644 keystore must be refused")
        };
        assert!(e.contains("0600"), "{e}");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}

#[cfg(test)]
#[path = "producer_harness_tests.rs"]
mod harness_tests;

#[cfg(test)]
#[path = "producer_v1_harness_tests.rs"]
mod v1_harness_tests;

#[cfg(test)]
mod replay_tests {
    use super::*;

    fn pid(b: u8) -> PeerId {
        PeerId::repeat_byte(b)
    }

    /// A second copy of one message from the same peer within `REPLAY_WINDOW` is a replay; one from another
    /// peer, a later one (a signer's retry) and another message are not.
    #[test]
    fn a_peer_that_sends_an_unjudgeable_message_again_soon_is_replaying() {
        let mut r = Replays::default();
        let (a, b) = (pid(1), pid(2));
        let (h, other) = (B256::repeat_byte(7), B256::repeat_byte(8));
        let t0 = Instant::now();
        assert!(!r.replayed(a, h, t0));
        assert!(!r.replayed(b, h, t0), "another peer");
        assert!(!r.replayed(a, other, t0), "another message");
        assert!(r.replayed(a, h, t0 + Duration::from_millis(100)));
        assert!(r.replayed(a, h, t0 + Duration::from_millis(200)));
        // a retry one window after the last copy is not a replay
        let later = t0 + Duration::from_millis(200) + REPLAY_WINDOW;
        assert!(!r.replayed(a, h, later));
    }

    /// The pairs stay within `REPLAYS_KNOWN`; the oldest is dropped first.
    #[test]
    fn the_replay_record_stays_within_its_bound() {
        let mut r = Replays::default();
        let t0 = Instant::now();
        for i in 0..REPLAYS_KNOWN + 10 {
            let h = alloy_primitives::keccak256(i.to_be_bytes());
            assert!(!r.replayed(pid(1), h, t0));
        }
        assert_eq!(r.last.len(), REPLAYS_KNOWN);
        assert_eq!(r.order.len(), REPLAYS_KNOWN);
        let first = alloy_primitives::keccak256(0usize.to_be_bytes());
        assert!(
            !r.replayed(pid(1), first, t0),
            "the oldest pair was dropped"
        );
    }
}

/// H34: the producer's ADR-010 sighting (`sight_msg`, `head_sighting`) recovers the signer with
/// `Secp` over the classical digest. A hybrid vote, timeout or seal of our own key (ECDSA over
/// keccak256(M') || ML-DSA-65) must still be sighted, or a second process on the key never
/// restarts its quiet window in a PQ epoch.
#[cfg(all(test, feature = "pq-devnet"))]
mod hunt_h34 {
    use super::*;
    use xone_consensus::unit::{SafetyUnit, Sealer};
    use xone_consensus::v2::cert::{timeout_digest, timeout_payload, vote_digest, vote_payload};
    use xone_consensus::v2::hybrid::{PqKey, PqKeys};
    use xone_consensus::v2::safety::{Intent, Kind};
    use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};

    #[test]
    fn hunt_h34_hybrid_signatures_of_our_key_are_sighted() {
        let spec = xone_chainspec::Network::Qnet.spec();
        assert!(spec.pq_devnet(), "qnet schedules the PQ rows");
        let keys = PqKeys::new(
            &spec,
            PqKey::from_seed(&[1; 32]),
            PqKey::from_seed(&[2; 32]),
            PqKey::from_seed(&[3; 32]),
        )
        .expect("qnet takes ML-DSA-65 role keys");
        let d = tempfile::tempdir().unwrap();
        let mut unit = SafetyUnit::open_or_init(
            FileSafety::open(d.path()).unwrap(),
            ProdSigner::Local(LocalSigner::from_dev_seed("hunt-h34").unwrap()),
            0,
        )
        .unwrap();
        let me = unit.address();
        let gap = 150;

        // control: a classical vote of our key is sighted (the recover step of `sight_msg`)
        let i7 = BlockInfo {
            hash: B256::repeat_byte(0x42),
            round: 7,
            number: 200,
        };
        let c = unit
            .sign_payload(
                Intent::new(Kind::Vote, 7, vote_digest(&i7, gap)),
                &vote_payload(&i7, gap),
                None,
            )
            .unwrap();
        assert_eq!(c.bytes.len(), 65);
        assert_eq!(
            Secp.recover(&vote_digest(&i7, gap), &c.bytes).ok(),
            Some(me)
        );

        // the same key in a PQ epoch: what the node signs after `set_pq_active(true)`
        unit.set_pq_keys(keys);
        unit.set_pq_active(true);
        let i8 = BlockInfo {
            hash: B256::repeat_byte(0x43),
            round: 8,
            number: 201,
        };
        let v = unit
            .sign_payload(
                Intent::new(Kind::Vote, 8, vote_digest(&i8, gap)),
                &vote_payload(&i8, gap),
                None,
            )
            .unwrap();
        let t = unit
            .sign_payload(
                Intent::new(Kind::Timeout, 9, timeout_digest(9, gap)),
                &timeout_payload(9, gap),
                None,
            )
            .unwrap();
        let switch = spec.xdpos.v2.as_ref().unwrap().switch_block;
        let mut h = Header {
            number: switch + 300,
            extra_data: ExtraFieldsV2 {
                round: 10,
                quorum_cert: QuorumCert {
                    proposed_block_info: i8.clone(),
                    signatures: vec![],
                    gap_number: gap,
                },
            }
            .encode_extra()
            .into(),
            ..Header::default()
        };
        let sd = spec.v2_sig_hash(&h);
        let s = unit
            .sign_payload(Intent::new(Kind::Propose, 10, sd), sd.as_slice(), None)
            .unwrap();
        h.validator = s.bytes.clone();

        // exactly the calls the producer makes: `sight_msg` (and `observe_bft_msg`,
        // `signed_by_another_masternode`) for votes/timeouts, `head_sighting` for a head
        let vote_seen = pq_aware_signer(
            &spec,
            xone_primitives::Domain::VoteV2,
            &vote_digest(&i8, gap),
            &vote_payload(&i8, gap),
            &v.bytes,
            || None,
        );
        let timeout_seen = pq_aware_signer(
            &spec,
            xone_primitives::Domain::TimeoutV2,
            &timeout_digest(9, gap),
            &timeout_payload(9, gap),
            &t.bytes,
            || None,
        );
        let head_seen = head_sighting(&spec, &h, || None).map(|x| x.3);
        assert!(
            v.bytes.len() > 65 && t.bytes.len() > 65 && s.bytes.len() > 65,
            "hybrid"
        );
        assert_eq!(
            vote_seen,
            Some(me),
            "a hybrid vote of our key must be sighted"
        );
        assert_eq!(
            timeout_seen,
            Some(me),
            "a hybrid timeout of our key must be sighted"
        );
        assert_eq!(
            head_seen,
            Some(me),
            "a hybrid seal of our key must be sighted"
        );
    }
}
