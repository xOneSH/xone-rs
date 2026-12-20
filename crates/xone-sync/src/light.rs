//! Verified light-follow: headers and QCs from an explicit anchor, plus proof-checked
//! state and receipt responses. Light mode does not store full execution state, does not
//! produce blocks, and is not full validation.

use std::{collections::BTreeMap, fs, path::Path, path::PathBuf};

use alloy_primitives::{keccak256, Address, Bytes, B256};
use alloy_trie::{proof::verify_proof, Nibbles};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use xone_chainspec::{ChainSpec, ForkBlock, V2};
use xone_consensus::{
    v1::checkpoint::masternodes_of,
    v2::{
        cert, epoch_switch, gap_snapshot,
        masternodes::{calc, first_v2_block, leader, max_masternodes},
    },
};
use xone_primitives::{signer_cache, Header};

use crate::bootstrap::anchor::{check_penalties, penalty_minimum};

/// Version of the on-disk checkpoint record.
pub const CHECKPOINT_VERSION: u32 = 1;

/// A verified header (or the pinned anchor) kept so a restart can resume.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub version: u32,
    pub hash: B256,
    pub number: u64,
    pub parent_hash: B256,
    pub state_root: B256,
    pub receipt_root: B256,
    /// The masternodes of this block's epoch: the next QC is checked against them.
    pub masternodes: Vec<Address>,
    /// V2 round of this block (0 for the V2 switch block and for a record written before the QC parent binding).
    #[serde(default)]
    pub round: u64,
    /// Number of the epoch switch block of this block's epoch (the QC gap number derives from it).
    #[serde(default)]
    pub epoch_switch: u64,
}

impl Checkpoint {
    pub fn from_header(header: &Header, masternodes: Vec<Address>) -> Self {
        Self {
            version: CHECKPOINT_VERSION,
            hash: header.hash(),
            number: header.number,
            parent_hash: header.parent_hash,
            state_root: header.state_root,
            receipt_root: header.receipt_root,
            masternodes,
            round: 0,
            epoch_switch: 0,
        }
    }
}

/// The XDPoS V2 rules a light client checks headers with.
#[derive(Debug, Clone)]
struct Rules {
    v2: V2,
    epoch: u64,
    gap: u64,
    tip_upgrade_penalty: ForkBlock,
    /// The first epoch-switch block of the PQ readiness gate (`ChainSpec::pq_readiness`).
    pq_readiness_block: Option<u64>,
}

impl Rules {
    /// Whether the PQ readiness gate covers the epoch switch block `number`: its gap block's switch
    /// is at or after the gate's block, as `ChainSpec::pq_readiness_at_gap` decides.
    fn readiness_gated(&self, number: u64) -> bool {
        self.pq_readiness_block.is_some_and(|block| {
            gap_snapshot::gap_number(number, self.epoch, self.gap)
                .is_ok_and(|g| g.saturating_add(self.gap) >= block)
        })
    }
}

/// What a pool-derived switch's penalties are checked against: the `Penalties` of the switch that
/// opened the tip's epoch and the blocks each address mined since it. Known only when this session
/// saw that switch (or was seeded with the run from it); not kept across a restart.
#[derive(Debug, Clone, Default)]
struct EpochView {
    penalised: Vec<Address>,
    mined: BTreeMap<Address, u64>,
}

/// The list of the V2 switch block, from its own V1 checkpoint extraData: the first V2 block's list
/// is cut from it (`first_v2_block`) and its round-0 QC carries no signature, so a caller's list
/// must name the same set.
fn switch_block_list(header: &Header, given: &[Address]) -> Result<Vec<Address>, LightError> {
    let listed =
        masternodes_of(&header.extra_data).map_err(|e| LightError::Invalid(e.to_string()))?;
    if listed.is_empty() || !same_set(&listed, given) {
        return Err(LightError::Invalid(
            "the masternodes differ from the switch block's extraData".into(),
        ));
    }
    Ok(listed)
}

/// The masternodes of a V2 epoch switch header are its `validators`; `given` must be that set.
fn epoch_switch_list(header: &Header, given: &[Address]) -> Result<Vec<Address>, LightError> {
    let listed = addresses(&header.validators);
    if !same_set(&listed, given) {
        return Err(LightError::Invalid(
            "the masternodes differ from the anchor header's validators".into(),
        ));
    }
    Ok(listed)
}

fn same_set(a: &[Address], b: &[Address]) -> bool {
    let (mut a, mut b) = (a.to_vec(), b.to_vec());
    a.sort_unstable();
    b.sort_unstable();
    a == b
}

fn addresses(raw: &[u8]) -> Vec<Address> {
    raw.as_chunks::<20>()
        .0
        .iter()
        .copied()
        .map(Address::from)
        .collect()
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum LightError {
    #[error("wrong anchor: expected {expected}, got {got}")]
    WrongAnchor { expected: B256, got: B256 },
    #[error("header {hash} does not follow tip {tip}")]
    Unlinked { hash: B256, tip: B256 },
    #[error("invalid quorum certificate: {0}")]
    InvalidQc(String),
    #[error("invalid state proof")]
    InvalidStateProof,
    #[error("missing witness data")]
    MissingWitness,
    #[error("light mode cannot produce blocks")]
    ProductionForbidden,
    #[error("light mode is not full validation")]
    NotFullValidation,
    #[error("no checkpoint is installed")]
    NoCheckpoint,
    #[error("{0}")]
    Io(String),
    #[error("{0}")]
    Invalid(String),
    /// An epoch switch header whose masternode list nothing trusted vouches for: the list is
    /// signed only by its own leader, so a light client cannot tell it from a forged one. A switch
    /// under the PQ readiness gate is one too: its list depends on registry keys a light client
    /// does not hold, so a proven pool is not enough.
    #[error("epoch switch at block {0}: its masternode list cannot be verified without state (anchor at or above it, or use --follow.derive-pool)")]
    UnverifiedEpochSwitch(u64),
}

/// A light-follow session pinned to one explicit anchor hash.
#[derive(Debug)]
pub struct Light {
    dir: PathBuf,
    /// The operator-pinned starting hash. Every resume must still begin at this hash.
    anchor: B256,
    chain: Vec<Checkpoint>,
    /// The V2 rules of the chain. `apply_header` refuses every header until they are set with
    /// [`Light::with_spec`].
    rules: Option<Rules>,
    /// Nothing is written and only the tip is kept ([`Light::in_memory`]).
    memory: bool,
    /// The candidate pool of the next epoch switch, proven from the 0x88 state of its gap block
    /// ([`Light::trust_next_pool`]).
    next_pool: Option<Vec<Address>>,
    epoch_view: Option<EpochView>,
}

impl Light {
    /// Opens or creates the versioned store under `dir`. If a chain is already cached, its
    /// first hash must be `anchor`.
    pub fn open(dir: impl AsRef<Path>, anchor: B256) -> Result<Self, LightError> {
        let dir = dir.as_ref().join("light");
        fs::create_dir_all(&dir).map_err(|e| LightError::Io(e.to_string()))?;
        let mut light = Self {
            dir,
            anchor,
            chain: Vec::new(),
            rules: None,
            memory: false,
            next_pool: None,
            epoch_view: None,
        };
        if light.path().exists() {
            light.chain = load_chain(&light.path())?;
            match light.chain.first() {
                Some(first) if first.hash != anchor => {
                    return Err(LightError::WrongAnchor {
                        expected: anchor,
                        got: first.hash,
                    });
                }
                Some(_) => {}
                None => {}
            }
        }
        Ok(light)
    }

    /// A session that writes nothing and keeps only the tip, for a verifier that follows a long
    /// range once (`xone verify stateless`). The anchor is the first header given to
    /// [`Light::install_anchor`] or [`Light::install_at`].
    pub fn in_memory(anchor: B256) -> Self {
        Self {
            dir: PathBuf::new(),
            anchor,
            chain: Vec::new(),
            rules: None,
            memory: true,
            next_pool: None,
            epoch_view: None,
        }
    }

    /// Pins a header inside an epoch as the first one: the caller found its epoch's opening header
    /// (`epoch_switch` is its number) and took `masternodes` from it. Its hash must be the anchor.
    /// A V2 header (above the switch block) gives its round; the switch block itself has round 0.
    pub fn install_at(
        &mut self,
        header: &Header,
        masternodes: Vec<Address>,
        epoch_switch: u64,
    ) -> Result<(), LightError> {
        let hash = header.hash();
        if hash != self.anchor {
            return Err(LightError::WrongAnchor {
                expected: self.anchor,
                got: hash,
            });
        }
        let rules = self.rules.as_ref().ok_or_else(|| {
            LightError::Invalid("no XDPoS V2 rules: open the light client with_spec".into())
        })?;
        if header.number < rules.v2.switch_block {
            return Err(LightError::Invalid(
                "the header is before the V2 switch".into(),
            ));
        }
        let mut first = Checkpoint::from_header(header, masternodes);
        if header.number == rules.v2.switch_block {
            first.masternodes = switch_block_list(header, &first.masternodes)?;
        } else if header.number == epoch_switch {
            first.masternodes = epoch_switch_list(header, &first.masternodes)?;
        }
        first.epoch_switch = epoch_switch;
        if header.number > rules.v2.switch_block {
            first.round = header
                .extra_fields_v2()
                .map_err(|e| LightError::Invalid(e.to_string()))?
                .round;
        }
        self.epoch_view = (header.number == epoch_switch && header.number > rules.v2.switch_block)
            .then(|| EpochView {
                penalised: addresses(&header.penalties),
                mined: BTreeMap::new(),
            });
        self.chain.clear();
        self.chain.push(first);
        self.persist()
    }

    /// Gives the epoch of an anchor installed with [`Light::install_at`] inside it: the `opener`
    /// header (its epoch switch, linked by the caller) and the coinbases of the headers after it up
    /// to and including the anchor. A pool-derived switch ([`Light::trust_next_pool`]) needs them
    /// to check its penalties.
    pub fn seed_epoch(&mut self, opener: &Header, coinbases: impl IntoIterator<Item = Address>) {
        let mut view = EpochView {
            penalised: addresses(&opener.penalties),
            mined: BTreeMap::new(),
        };
        for c in coinbases {
            *view.mined.entry(c).or_default() += 1;
        }
        self.epoch_view = Some(view);
    }

    /// Sets the XDPoS V2 rules of the chain that `apply_header` checks (switch block, epoch,
    /// gap and certificate threshold per round).
    pub fn with_spec(mut self, spec: &ChainSpec) -> Result<Self, LightError> {
        let v2 =
            spec.xdpos.v2.clone().ok_or_else(|| {
                LightError::Invalid("the chain spec has no XDPoS V2 section".into())
            })?;
        if spec.xdpos.epoch == 0 {
            return Err(LightError::Invalid("the chain spec has epoch 0".into()));
        }
        self.rules = Some(Rules {
            v2,
            epoch: spec.xdpos.epoch,
            gap: spec.xdpos.gap,
            tip_upgrade_penalty: spec.tip_upgrade_penalty,
            pq_readiness_block: spec.pq_readiness.map(|r| r.block),
        });
        Ok(self)
    }

    fn path(&self) -> PathBuf {
        self.dir.join("checkpoints.v1.json")
    }

    /// Pins the first header. Its hash must be the configured anchor.
    pub fn install_anchor(
        &mut self,
        header: &Header,
        masternodes: Vec<Address>,
    ) -> Result<(), LightError> {
        let hash = header.hash();
        if hash != self.anchor {
            return Err(LightError::WrongAnchor {
                expected: self.anchor,
                got: hash,
            });
        }
        if let Some(first) = self.chain.first() {
            if first.hash != hash {
                return Err(LightError::WrongAnchor {
                    expected: first.hash,
                    got: hash,
                });
            }
            return Ok(());
        }
        let mut first = Checkpoint::from_header(header, masternodes);
        if let Some(r) = &self.rules {
            // The masternodes of a later epoch come from its switch header, so the anchor must
            // open an epoch: the V2 switch block, or a V2 epoch switch header that lists them.
            if header.number == r.v2.switch_block {
                first.masternodes = switch_block_list(header, &first.masternodes)?;
                first.epoch_switch = header.number;
            } else {
                let extra = header
                    .extra_fields_v2()
                    .map_err(|e| LightError::Invalid(e.to_string()))?;
                let (switch, _) =
                    epoch_switch::is_epoch_switch(&r.v2, r.epoch, header.number, Some(&extra))
                        .map_err(|e| LightError::Invalid(e.to_string()))?;
                if !switch {
                    return Err(LightError::Invalid(
                        "the anchor must be the V2 switch block or an epoch switch header".into(),
                    ));
                }
                first.masternodes = epoch_switch_list(header, &first.masternodes)?;
                first.round = extra.round;
                first.epoch_switch = header.number;
                self.epoch_view = Some(EpochView {
                    penalised: addresses(&header.penalties),
                    mined: BTreeMap::new(),
                });
            }
        }
        self.chain.push(first);
        self.persist()
    }

    /// Follows one header whose parent is the current tip, after verifying its V2 QC.
    ///
    /// The checks are those of the V2 header verifier that a header and its parent allow:
    /// - the QC certifies the tip (hash, number and round), a round-0 QC only when the tip is
    ///   the V2 switch block, the round of the header is above the QC round, the gap number is
    ///   the one of the tip's epoch, and a quorum of the tip's masternodes signed it;
    /// - an epoch switch header carries the masternodes of its epoch, and the next QC is checked
    ///   against them; any other header carries none and keeps the tip's list;
    /// - the header is signed by the leader of its round among those masternodes, as coinbase.
    ///
    /// The list of a switch header is signed only by the leader of that same list, so nothing in
    /// the header ties it to the old masternodes, and a light client has no state to derive it from
    /// candidates and penalties. It is accepted only when it is derived from a proven candidate
    /// pool ([`Light::trust_next_pool`]) or, for the first V2 block, the switch block's list
    /// cut to `maxMasternodes`; any other switch is [`LightError::UnverifiedEpochSwitch`].
    pub fn apply_header(&mut self, header: Header) -> Result<(), LightError> {
        let rules = self.rules.as_ref().ok_or_else(|| {
            LightError::Invalid("no XDPoS V2 rules: open the light client with_spec".into())
        })?;
        let tip = self.tip().ok_or(LightError::NoCheckpoint)?;
        if header.parent_hash != tip.hash || header.number != tip.number + 1 {
            return Err(LightError::Unlinked {
                hash: header.hash(),
                tip: tip.hash,
            });
        }
        let bad = |m: String| LightError::InvalidQc(m);
        let extra = header
            .extra_fields_v2()
            .map_err(|e| LightError::InvalidQc(e.to_string()))?;
        let qc = &extra.quorum_cert;
        let info = &qc.proposed_block_info;
        if info.hash != tip.hash || info.number != tip.number {
            return Err(bad(format!(
                "the QC certifies block {} {}, not the parent {} {}",
                info.number, info.hash, tip.number, tip.hash
            )));
        }
        if extra.round <= info.round {
            return Err(bad(format!(
                "round {} is not above the QC round {}",
                extra.round, info.round
            )));
        }
        if tip.number == rules.v2.switch_block {
            if info.round != 0 {
                return Err(bad(format!(
                    "the QC of the V2 switch block has round {}",
                    info.round
                )));
            }
        } else if info.round == 0 || info.round != tip.round {
            return Err(bad(format!(
                "the QC round {} is not the parent's round {}",
                info.round, tip.round
            )));
        }
        let cfg = rules
            .v2
            .config_at_round(info.round)
            .ok_or_else(|| bad(format!("no V2 config at round {}", info.round)))?;
        cert::verify_qc(qc, &tip.masternodes, cfg.cert_threshold)
            .map_err(|e| bad(e.to_string()))?;
        let base = tip.epoch_switch - tip.epoch_switch % rules.epoch;
        let gap = base.saturating_sub(rules.gap);
        if qc.gap_number != gap {
            return Err(bad(format!("gap number {} is not {gap}", qc.gap_number)));
        }

        let (switch, _) =
            epoch_switch::is_epoch_switch(&rules.v2, rules.epoch, header.number, Some(&extra))
                .map_err(|e| LightError::Invalid(e.to_string()))?;
        let masternodes = if switch {
            if header.validators.is_empty()
                || !header.validators.len().is_multiple_of(Address::len_bytes())
            {
                return Err(LightError::Invalid(
                    "an epoch switch header without a valid masternode list".into(),
                ));
            }
            let list = addresses(&header.validators);
            let want = if tip.number == rules.v2.switch_block {
                let max = max_masternodes(&rules.v2, extra.round)
                    .map_err(|e| LightError::Invalid(e.to_string()))?;
                first_v2_block(&tip.masternodes, max)
            } else if rules.readiness_gated(header.number) {
                // the gate leaves out pool members without a vote key in the gap block's registry
                // state (`xone_consensus::v2::readiness`): not derivable from the pool alone
                return Err(LightError::UnverifiedEpochSwitch(header.number));
            } else if let (Some(pool), Some(view)) = (&self.next_pool, &self.epoch_view) {
                // the penalties are the header's own (signed only by its leader): bound as PinChain
                // binds them, by the old list, the previous penalties and the blocks mined.
                // ponytail: the sign-tx comeback is not checked (needs the bodies)
                if !header.penalties.len().is_multiple_of(Address::len_bytes()) {
                    return Err(LightError::Invalid(
                        "an epoch switch header with a damaged penalty list".into(),
                    ));
                }
                let penalties = addresses(&header.penalties);
                // geth HookPenalty reads the config of the parent's round
                let minimum = penalty_minimum(
                    rules.tip_upgrade_penalty.is_active(header.number),
                    cfg.minimum_miner_block_per_epoch,
                );
                check_penalties(
                    &penalties,
                    &tip.masternodes,
                    &view.penalised,
                    &view.mined,
                    minimum,
                )
                .map_err(|why| {
                    LightError::Invalid(format!("epoch switch at block {}: {why}", header.number))
                })?;
                let max = max_masternodes(&rules.v2, extra.round)
                    .map_err(|e| LightError::Invalid(e.to_string()))?;
                calc(pool, &penalties, max)
            } else {
                return Err(LightError::UnverifiedEpochSwitch(header.number));
            };
            if list != want {
                return Err(LightError::Invalid(format!(
                    "epoch switch at block {} lists other masternodes than the trusted ones",
                    header.number
                )));
            }
            list
        } else {
            if !header.validators.is_empty() || !header.penalties.is_empty() {
                return Err(LightError::Invalid(
                    "a header that is not an epoch switch lists validators or penalties".into(),
                ));
            }
            tip.masternodes.clone()
        };
        let epoch_switch = if switch {
            header.number
        } else {
            tip.epoch_switch
        };

        if header.validator.len() != 65 {
            return Err(LightError::Invalid(format!(
                "validator signature of {} bytes",
                header.validator.len()
            )));
        }
        // as the node's `v2_seal_signer`: the high-S twin of a seal recovers the same leader
        // under another block hash
        if !cert::low_s(&header.validator) {
            return Err(LightError::Invalid("high-S validator signature".into()));
        }
        let signer = signer_cache::recover(&rules.v2.sig_hash(&header), &header.validator)
            .map_err(|e| LightError::Invalid(e.to_string()))?;
        let want = leader(extra.round, rules.epoch, &masternodes)
            .map_err(|e| LightError::Invalid(e.to_string()))?;
        if signer != want || signer != header.coinbase {
            return Err(LightError::Invalid(format!(
                "header signed by {signer}, coinbase {}, leader of round {} is {want}",
                header.coinbase, extra.round
            )));
        }

        let mut next = Checkpoint::from_header(&header, masternodes);
        next.round = extra.round;
        next.epoch_switch = epoch_switch;
        if switch {
            self.next_pool = None;
            self.epoch_view = Some(EpochView {
                penalised: addresses(&header.penalties),
                mined: BTreeMap::new(),
            });
        } else if let Some(view) = &mut self.epoch_view {
            *view.mined.entry(header.coinbase).or_default() += 1;
        }
        self.chain.push(next);
        if self.memory && self.chain.len() > 1 {
            self.chain.remove(0);
        }
        self.persist()
    }

    /// Sets the candidate pool (0x88 candidates by cap, largest first) of the next epoch switch,
    /// proven against the state root of its gap block. The switch header must then list the pool
    /// without the penalties it carries, cut to `maxMasternodes`, and the penalties must pass the
    /// checks of [`crate::bootstrap::PinChain`] against the epoch that ends, which this session
    /// must have followed from its switch (else the switch stays unverified).
    pub fn trust_next_pool(&mut self, pool: Vec<Address>) {
        self.next_pool = Some(pool);
    }

    pub fn tip(&self) -> Option<&Checkpoint> {
        self.chain.last()
    }

    pub fn anchor(&self) -> B256 {
        self.anchor
    }

    pub fn len(&self) -> usize {
        self.chain.len()
    }

    pub fn is_empty(&self) -> bool {
        self.chain.is_empty()
    }

    /// Light mode never produces blocks.
    pub fn production_allowed(&self) -> bool {
        false
    }

    /// Verifies an account (or exclusion) proof against `state_root`.
    pub fn verify_state_proof(
        &self,
        state_root: B256,
        address: Address,
        account_rlp: Option<&[u8]>,
        nodes: &[Bytes],
    ) -> Result<(), LightError> {
        verify_nodes(
            state_root,
            keccak256(address),
            account_rlp,
            nodes,
            LightError::InvalidStateProof,
        )
    }

    fn persist(&self) -> Result<(), LightError> {
        if self.memory {
            return Ok(());
        }
        let tmp = self.dir.join("checkpoints.v1.json.tmp");
        let body = serde_json::to_vec_pretty(&self.chain)
            .map_err(|e| LightError::Invalid(e.to_string()))?;
        fs::write(&tmp, body).map_err(|e| LightError::Io(e.to_string()))?;
        fs::rename(&tmp, self.path()).map_err(|e| LightError::Io(e.to_string()))
    }
}

fn load_chain(path: &Path) -> Result<Vec<Checkpoint>, LightError> {
    let raw = fs::read(path).map_err(|e| LightError::Io(e.to_string()))?;
    let chain: Vec<Checkpoint> =
        serde_json::from_slice(&raw).map_err(|e| LightError::Invalid(e.to_string()))?;
    if let Some(c) = chain.iter().find(|c| c.version != CHECKPOINT_VERSION) {
        return Err(LightError::Invalid(format!(
            "unsupported checkpoint version {}",
            c.version
        )));
    }
    Ok(chain)
}

fn verify_nodes(
    root: B256,
    hashed_key: B256,
    value: Option<&[u8]>,
    nodes: &[Bytes],
    invalid: LightError,
) -> Result<(), LightError> {
    if nodes.is_empty() {
        return Err(LightError::MissingWitness);
    }
    verify_proof(
        root,
        Nibbles::unpack(hashed_key),
        value.map(ToOwned::to_owned),
        nodes,
    )
    .map_err(|_| invalid)
}

/// JSON-RPC methods light mode will not serve as production or as full-state writes.
pub fn refuses_production(method: &str) -> bool {
    matches!(
        method,
        "miner_start"
            | "miner_stop"
            | "eth_sendTransaction"
            | "eth_sendRawTransaction"
            | "xdpos_sendRawTransaction"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{hex, Address, U256};
    use std::collections::BTreeMap;
    use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};
    use xone_state::trie::{account_proof, state_root_hashed, storage_root_hashed};
    use xone_state::Account;

    fn tmp() -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "xone-light-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("tmp");
        p
    }

    fn nodes() -> Vec<Address> {
        vec![Address::repeat_byte(1)]
    }

    fn with_qc(mut h: Header) -> Header {
        let extra = ExtraFieldsV2 {
            round: 0,
            quorum_cert: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: B256::ZERO,
                    round: 0,
                    number: h.number,
                },
                signatures: vec![],
                gap_number: 0,
            },
        };
        h.extra_data = extra.encode_extra().into();
        h
    }

    fn hdr(number: u64, parent: B256, state: B256, receipts: B256) -> Header {
        with_qc(Header {
            parent_hash: parent,
            number,
            state_root: state,
            receipt_root: receipts,
            gas_limit: 8_000_000,
            ..Header::default()
        })
    }

    #[test]
    fn wrong_anchor_is_refused() {
        let dir = tmp();
        let want = B256::repeat_byte(0x11);
        let mut light = Light::open(&dir, want).expect("open");
        let h = hdr(1, B256::ZERO, B256::ZERO, B256::ZERO);
        let got = h.hash();
        match light.install_anchor(&h, nodes()) {
            Err(LightError::WrongAnchor { expected, got: g }) => {
                assert_eq!(expected, want);
                assert_eq!(g, got);
            }
            other => panic!("{other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    // ---- V2 rules

    use k256::ecdsa::SigningKey;
    use xone_consensus::v2::cert::qc_digest;

    const SWITCH: u64 = 100;
    const EPOCH: u64 = 900;

    fn spec() -> ChainSpec {
        let mut spec = xone_chainspec::apothem();
        let mut configs = std::collections::BTreeMap::new();
        configs.insert(
            0,
            xone_chainspec::V2Config {
                cert_threshold: 0.667,
                max_masternodes: 18,
                ..xone_chainspec::V2Config::default()
            },
        );
        spec.xdpos.epoch = EPOCH;
        spec.xdpos.gap = 450;
        spec.xdpos.v2 = Some(V2 {
            switch_block: SWITCH,
            switch_epoch: 0,
            bal_seal_block: None,
            configs,
        });
        spec
    }

    fn key(i: u8) -> SigningKey {
        SigningKey::from_slice(&[i; 32]).expect("key")
    }

    fn addr(k: &SigningKey) -> Address {
        let p = k.verifying_key().to_encoded_point(false);
        Address::from_slice(&keccak256(&p.as_bytes()[1..])[12..])
    }

    fn sign(k: &SigningKey, digest: &B256) -> Bytes {
        let (sig, id) = k.sign_prehash_recoverable(digest.as_slice()).expect("sign");
        let mut v = sig.to_bytes().to_vec();
        v.push(id.to_byte());
        v.into()
    }

    fn set(range: std::ops::RangeInclusive<u8>) -> Vec<SigningKey> {
        range.map(key).collect()
    }

    fn addrs(keys: &[SigningKey]) -> Vec<Address> {
        keys.iter().map(addr).collect()
    }

    /// A V2 header on `parent` (a checkpoint-like view), its QC signed by `voters`, sealed by the
    /// leader of `round` in `epoch_keys`; `validators` set makes it an epoch switch header.
    #[allow(clippy::too_many_arguments, reason = "test builder")]
    fn v2_header(
        parent: &Header,
        parent_round: u64,
        round: u64,
        gap_number: u64,
        voters: &[SigningKey],
        epoch_keys: &[SigningKey],
        validators: Option<&[SigningKey]>,
    ) -> Header {
        let mut qc = QuorumCert {
            proposed_block_info: BlockInfo {
                hash: parent.hash(),
                round: parent_round,
                number: parent.number,
            },
            signatures: vec![],
            gap_number,
        };
        let digest = qc_digest(&qc);
        qc.signatures = voters.iter().map(|k| sign(k, &digest)).collect();
        let list = addrs(epoch_keys);
        let leader_addr = leader(round, EPOCH, &list).expect("leader");
        let leader_key = epoch_keys
            .iter()
            .find(|k| addr(k) == leader_addr)
            .expect("leader key");
        let mut h = Header {
            parent_hash: parent.hash(),
            number: parent.number + 1,
            gas_limit: 8_000_000,
            coinbase: leader_addr,
            difficulty: U256::from(1u64),
            extra_data: ExtraFieldsV2 {
                round,
                quorum_cert: qc,
            }
            .encode_extra()
            .into(),
            validators: validators.map_or_else(Bytes::new, |v| {
                addrs(v)
                    .iter()
                    .flat_map(|a| a.0)
                    .collect::<Vec<u8>>()
                    .into()
            }),
            ..Header::default()
        };
        h.validator = sign(leader_key, &h.v2_sig_hash());
        h
    }

    /// The V1 checkpoint at the switch: vanity, `keys`, seal.
    fn switch_block_of(keys: &[SigningKey]) -> Header {
        let mut extra = vec![0u8; 32];
        for x in addrs(keys) {
            extra.extend_from_slice(x.as_slice());
        }
        extra.extend_from_slice(&[0u8; 65]);
        Header {
            number: SWITCH,
            gas_limit: 8_000_000,
            extra_data: extra.into(),
            ..Header::default()
        }
    }

    fn switch_block() -> Header {
        switch_block_of(&set(1..=3))
    }

    #[test]
    fn switch_block_anchor_takes_only_its_extra_data_list() {
        let a = set(1..=3);
        let k = set(20..=20);
        let anchor = switch_block_of(&a);
        let mut light = Light::in_memory(anchor.hash())
            .with_spec(&spec())
            .expect("spec");
        assert!(matches!(
            light.install_anchor(&anchor, addrs(&k)),
            Err(LightError::Invalid(_))
        ));
        let mut b = addrs(&a);
        b.reverse();
        light.install_anchor(&anchor, b).expect("same set");
        assert_eq!(light.tip().map(|c| c.masternodes.clone()), Some(addrs(&a)));
        let empty = switch_block_of(&[]);
        let mut light = Light::in_memory(empty.hash())
            .with_spec(&spec())
            .expect("spec");
        assert!(light.install_anchor(&empty, vec![]).is_err());
    }

    #[test]
    fn switch_block_install_at_takes_only_its_extra_data_list() {
        let (a, k) = (set(1..=3), set(20..=20));
        let anchor = switch_block_of(&a);
        let mut light = Light::in_memory(anchor.hash())
            .with_spec(&spec())
            .expect("spec");
        assert!(matches!(
            light.install_at(&anchor, addrs(&k), SWITCH),
            Err(LightError::Invalid(_))
        ));
        let mut b = addrs(&a);
        b.reverse();
        light.install_at(&anchor, b, SWITCH).expect("same set");
        assert_eq!(light.tip().map(|c| c.masternodes.clone()), Some(addrs(&a)));
    }

    /// The anchor is the V2 switch block with list A; block 101 is the first V2 block (an epoch
    /// switch that lists A again, its QC for round 0), block 102 is a plain block.
    fn opened(dir: &Path) -> (Light, Vec<SigningKey>, Header, Header) {
        let a = set(1..=3);
        let anchor = switch_block();
        let mut light = Light::open(dir, anchor.hash())
            .expect("open")
            .with_spec(&spec())
            .expect("spec");
        light.install_anchor(&anchor, addrs(&a)).expect("anchor");
        let first = v2_header(&anchor, 0, 1, 0, &[], &a, Some(&a));
        light.apply_header(first.clone()).expect("first V2 block");
        let second = v2_header(&first, 1, 2, 0, &a, &a, None);
        light.apply_header(second.clone()).expect("second V2 block");
        (light, a, first, second)
    }

    #[test]
    fn no_rules_refuses_every_header() {
        let dir = tmp();
        let anchor = hdr(1, B256::ZERO, B256::ZERO, B256::ZERO);
        let mut light = Light::open(&dir, anchor.hash()).expect("open");
        light.install_anchor(&anchor, nodes()).expect("anchor");
        let child = hdr(2, anchor.hash(), B256::ZERO, B256::ZERO);
        assert!(matches!(
            light.apply_header(child),
            Err(LightError::Invalid(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn invalid_qc_is_refused() {
        let dir = tmp();
        let (mut light, a, _, second) = opened(&dir);
        let mut child = v2_header(&second, 2, 3, 0, &a, &a, None);
        child.extra_data = Bytes::from_static(&[2, 0xff]);
        assert!(matches!(
            light.apply_header(child),
            Err(LightError::InvalidQc(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round_zero_qc_without_signatures_after_the_switch_is_refused() {
        let dir = tmp();
        let (mut light, a, _, second) = opened(&dir);
        // before the QC parent binding a round-0 QC with no signature passed for any parent
        let forged = v2_header(&second, 0, 3, 0, &[], &a, None);
        assert!(matches!(
            light.apply_header(forged),
            Err(LightError::InvalidQc(_))
        ));
        assert_eq!(light.tip().map(|c| c.number), Some(SWITCH + 2));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn qc_for_another_block_is_refused() {
        let dir = tmp();
        let (mut light, a, first, second) = opened(&dir);
        // well signed, but it certifies block 101, not the parent 102
        let mut other = v2_header(&first, 1, 3, 0, &a, &a, None);
        other.parent_hash = second.hash();
        other.number = second.number + 1;
        let list = addrs(&a);
        let l = leader(3, EPOCH, &list).expect("leader");
        let k = a.iter().find(|k| addr(k) == l).expect("key");
        other.validator = sign(k, &other.v2_sig_hash());
        assert!(matches!(
            light.apply_header(other),
            Err(LightError::InvalidQc(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wrong_gap_number_or_signer_is_refused() {
        let dir = tmp();
        let (mut light, a, _, second) = opened(&dir);
        let gap = v2_header(&second, 2, 3, 7, &a, &a, None);
        assert!(matches!(
            light.apply_header(gap),
            Err(LightError::InvalidQc(_))
        ));
        let outsider = set(9..=9);
        let mut sealed = v2_header(&second, 2, 3, 0, &a, &a, None);
        sealed.validator = sign(&outsider[0], &sealed.v2_sig_hash());
        assert!(matches!(
            light.apply_header(sealed),
            Err(LightError::Invalid(_))
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn forged_epoch_switch_by_an_outsider_is_refused() {
        // a switch header listing only the attacker's key, sealed by that key as
        // the leader of its own list, with the real parent's QC
        let dir = tmp();
        let (mut light, a, _, second) = opened(&dir);
        let k = set(20..=20);
        let forged = v2_header(&second, 2, EPOCH, 0, &a, &k, Some(&k));
        let err = light.apply_header(forged.clone()).unwrap_err();
        assert!(matches!(err, LightError::UnverifiedEpochSwitch(_)));
        // the operator is told about options that exist, not a library method
        let msg = err.to_string();
        assert!(msg.contains("--follow.derive-pool"), "{msg}");
        assert!(msg.contains("anchor at or above"), "{msg}");
        assert!(!msg.contains("trust_next"), "{msg}");
        assert_eq!(light.tip().map(|c| c.number), Some(SWITCH + 2));

        // the first V2 block needs no QC signature: its list must still be the switch block's
        let anchor = switch_block();
        let mut fresh = Light::in_memory(anchor.hash())
            .with_spec(&spec())
            .expect("spec");
        fresh.install_anchor(&anchor, addrs(&a)).expect("anchor");
        let first = v2_header(&anchor, 0, 1, 0, &[], &k, Some(&k));
        assert!(matches!(
            fresh.apply_header(first),
            Err(LightError::Invalid(_))
        ));
        assert_eq!(fresh.tip().map(|c| c.number), Some(SWITCH));
        let _ = fs::remove_dir_all(&dir);
    }

    /// With a proven pool, a switch must list the pool without the header's penalties,
    /// cut to maxMasternodes; a forged list is still refused.
    #[test]
    fn epoch_switch_from_a_proven_pool_and_the_header_penalties() {
        let dir = tmp();
        let (mut light, a, _, second) = opened(&dir);
        let b = set(4..=6);
        let reseal = |mut h: Header, keys: &[SigningKey], penalised: &[Address]| {
            h.penalties = penalised
                .iter()
                .flat_map(|a| a.0)
                .collect::<Vec<u8>>()
                .into();
            let l = leader(EPOCH, EPOCH, &addrs(keys)).expect("leader");
            let k = keys.iter().find(|k| addr(k) == l).expect("key");
            h.validator = sign(k, &h.v2_sig_hash());
            h
        };
        // block 102 was mined by one of A: the other two mined none and must be penalised
        let idle: Vec<Address> = addrs(&a)
            .into_iter()
            .filter(|x| *x != second.coinbase)
            .collect();
        let pool: Vec<Address> = idle.iter().copied().chain(addrs(&b)).collect();
        light.trust_next_pool(pool);
        let k = set(20..=20);
        let forged = reseal(v2_header(&second, 2, EPOCH, 0, &a, &k, Some(&k)), &k, &[]);
        assert!(matches!(
            light.apply_header(forged),
            Err(LightError::Invalid(_))
        ));
        // the idle members are in the pool but not penalised: a list without them is not the derived one
        let unpenalised = reseal(v2_header(&second, 2, EPOCH, 0, &a, &b, Some(&b)), &b, &[]);
        assert!(matches!(
            light.apply_header(unpenalised),
            Err(LightError::Invalid(_))
        ));
        let switch = reseal(v2_header(&second, 2, EPOCH, 0, &a, &b, Some(&b)), &b, &idle);
        light.apply_header(switch).expect("derived switch");
        assert_eq!(light.tip().map(|c| c.masternodes.clone()), Some(addrs(&b)));
        assert!(light.next_pool.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A 0x88 candidate that penalises every other candidate and lists only itself
    /// signs its own switch as leader; the pool less those penalties seats it alone. The penalties
    /// name the active masternode and candidates outside the old list: refused.
    #[test]
    fn pool_switch_whose_penalties_drop_every_other_candidate_is_refused() {
        let dir = tmp();
        let (mut light, a, _, second) = opened(&dir);
        let (b, k) = (set(4..=6), set(20..=20));
        let others: Vec<Address> = addrs(&a).into_iter().chain(addrs(&b)).collect();
        light.trust_next_pool(others.iter().copied().chain(addrs(&k)).collect());
        let mut forged = v2_header(&second, 2, EPOCH, 0, &a, &k, Some(&k));
        forged.penalties = others.iter().flat_map(|x| x.0).collect::<Vec<u8>>().into();
        forged.validator = sign(&k[0], &forged.v2_sig_hash());
        match light.apply_header(forged) {
            Err(LightError::Invalid(e)) => assert!(e.contains("penalises"), "{e}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(light.tip().map(|c| c.number), Some(SWITCH + 2));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn epoch_switch_rotates_the_masternodes() {
        let dir = tmp();
        let (mut light, a, _, second) = opened(&dir);
        let b = set(4..=6);
        // round 900 opens epoch 1: the header lists B and is sealed by B's leader
        let switch = v2_header(&second, 2, EPOCH, 0, &a, &b, Some(&b));
        assert!(matches!(
            light.apply_header(switch.clone()),
            Err(LightError::UnverifiedEpochSwitch(n)) if n == switch.number
        ));
        // the switch is derived from the proven pool: A's idle members are penalised, B is seated
        let idle: Vec<Address> = addrs(&a)
            .into_iter()
            .filter(|x| *x != second.coinbase)
            .collect();
        light.trust_next_pool(idle.iter().copied().chain(addrs(&b)).collect());
        let mut switch = switch;
        switch.penalties = idle.iter().flat_map(|x| x.0).collect::<Vec<u8>>().into();
        let l = leader(EPOCH, EPOCH, &addrs(&b)).expect("leader");
        let k = b.iter().find(|k| addr(k) == l).expect("key");
        switch.validator = sign(k, &switch.v2_sig_hash());
        light.apply_header(switch.clone()).expect("epoch switch");
        assert_eq!(light.tip().map(|c| c.masternodes.clone()), Some(addrs(&b)));
        let gap = (switch.number - switch.number % EPOCH).saturating_sub(450);
        // a QC signed only by the removed members is refused
        let stale = v2_header(&switch, EPOCH, EPOCH + 1, gap, &a, &b, None);
        assert!(matches!(
            light.apply_header(stale),
            Err(LightError::InvalidQc(_))
        ));
        // a quorum of B is accepted after the change
        let next = v2_header(&switch, EPOCH, EPOCH + 1, gap, &b, &b, None);
        light.apply_header(next.clone()).expect("after the switch");

        let again = Light::open(&dir, switch_block().hash())
            .expect("reopen")
            .with_spec(&spec())
            .expect("spec");
        assert_eq!(again.len(), 5);
        assert_eq!(again.tip().map(|c| c.hash), Some(next.hash()));
        assert!(!again.production_allowed());
        match Light::open(&dir, B256::repeat_byte(0x22)) {
            Err(LightError::WrongAnchor { .. }) => {}
            other => panic!("{other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// A switch under the PQ readiness gate is not derived from the proven pool alone: its list
    /// leaves out pool members without a registry vote key, which a light client does not read. The
    /// same switch below the gate's block is derived as before.
    #[test]
    fn a_readiness_gated_switch_is_not_derived_from_the_pool() {
        let dir = tmp();
        let (light, a, _, second) = opened(&dir);
        let b = set(4..=6);
        let idle: Vec<Address> = addrs(&a)
            .into_iter()
            .filter(|x| *x != second.coinbase)
            .collect();
        let mut switch = v2_header(&second, 2, EPOCH, 0, &a, &b, Some(&b));
        switch.penalties = idle.iter().flat_map(|x| x.0).collect::<Vec<u8>>().into();
        let l = leader(EPOCH, EPOCH, &addrs(&b)).expect("leader");
        let k = b.iter().find(|k| addr(k) == l).expect("key");
        switch.validator = sign(k, &switch.v2_sig_hash());
        let pool: Vec<Address> = idle.iter().copied().chain(addrs(&b)).collect();
        let rule = |block: u64| xone_chainspec::PqReadiness {
            block,
            min_registered: None,
            floor: xone_chainspec::PqReadiness::DEFAULT_FLOOR,
            last_start_block: None,
        };
        let mut gated = spec();
        // the switch's gap block is 0, so a gate at block 450 covers it and one at 900 does not
        gated.pq_readiness = Some(rule(450));
        let mut light = light.with_spec(&gated).expect("spec");
        light.trust_next_pool(pool.clone());
        assert!(matches!(
            light.apply_header(switch.clone()),
            Err(LightError::UnverifiedEpochSwitch(n)) if n == switch.number
        ));
        gated.pq_readiness = Some(rule(EPOCH));
        let mut light = light.with_spec(&gated).expect("spec");
        light.trust_next_pool(pool);
        light.apply_header(switch).expect("below the gate");
        assert_eq!(light.tip().map(|c| c.masternodes.clone()), Some(addrs(&b)));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn high_s_twin_of_a_v2_seal_is_refused() {
        let dir = tmp();
        let (mut light, a, _, second) = opened(&dir);
        let honest = v2_header(&second, 2, 3, 0, &a, &a, None);
        let n = U256::from_be_slice(
            &hex::decode("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141")
                .expect("n"),
        );
        let mut sig = honest.validator.to_vec();
        let s = U256::from_be_slice(&sig[32..64]);
        sig[32..64].copy_from_slice(&(n - s).to_be_bytes::<32>());
        sig[64] ^= 1;
        let mut twin = honest.clone();
        twin.validator = sig.into();
        assert_ne!(twin.hash(), honest.hash());
        assert!(matches!(
            light.apply_header(twin),
            Err(LightError::Invalid(_))
        ));
        light.apply_header(honest).expect("the low-S seal");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn anchor_must_open_an_epoch() {
        let dir = tmp();
        let (_, a, _, second) = opened(&dir);
        let dir2 = tmp();
        let mut light = Light::open(&dir2, second.hash())
            .expect("open")
            .with_spec(&spec())
            .expect("spec");
        assert!(matches!(
            light.install_anchor(&second, addrs(&a)),
            Err(LightError::Invalid(_))
        ));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }

    fn acc(n: u64, bal: u64) -> Account {
        Account {
            nonce: n,
            balance: xone_primitives::WideBalance::from(U256::from(bal)),
            storage_root: storage_root_hashed([]),
            ..Account::default()
        }
    }

    #[test]
    fn state_proofs() {
        let dir = tmp();
        let addr = Address::repeat_byte(7);
        let mut accounts = BTreeMap::new();
        accounts.insert(keccak256(addr), acc(3, 99));
        let root = state_root_hashed(accounts.clone());
        let (maybe, proof_nodes): (Option<Account>, Vec<Bytes>) =
            account_proof(accounts, root, addr).expect("prove");
        let rlp = maybe.expect("present").rlp();

        let header = hdr(1, B256::ZERO, root, root);
        let mut light = Light::open(&dir, header.hash()).expect("open");
        light.install_anchor(&header, nodes()).expect("anchor");

        light
            .verify_state_proof(root, addr, Some(&rlp), &proof_nodes)
            .expect("state");
        // wrong root
        assert_eq!(
            light.verify_state_proof(B256::repeat_byte(1), addr, Some(&rlp), &proof_nodes),
            Err(LightError::InvalidStateProof)
        );
        // missing witness
        assert_eq!(
            light.verify_state_proof(root, addr, Some(&rlp), &[]),
            Err(LightError::MissingWitness)
        );
        assert!(refuses_production("eth_sendTransaction"));
        assert!(refuses_production("miner_start"));
        assert!(!refuses_production("eth_blockNumber"));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Install_at at a V2 epoch switch header takes only the header's validators.
    #[test]
    fn install_at_epoch_switch_anchor_takes_only_its_validators() {
        let dir = tmp();
        let (_, a, first, _) = opened(&dir);
        let k = set(20..=22);
        let mut light = Light::in_memory(first.hash())
            .with_spec(&spec())
            .expect("spec");
        let outsiders = light.install_at(&first, addrs(&k), first.number);
        let own = light.install_at(&first, addrs(&a), first.number);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            outsiders.is_err(),
            "install_at seated a list the header does not carry"
        );
        own.expect("the header's own validators");
    }
}
