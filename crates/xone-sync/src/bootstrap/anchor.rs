//! The bootstrap anchor: a snapshot manifest that binds the snapshot to a chain, a genesis, a
//! checkpoint, a state root and a set of validators, and the proof that the validators committed to
//! the checkpoint. [`verify_anchor`] is pure: the caller passes the clock and the pins.
//!
//! A hash of the manifest file proves the bytes. It proves neither the chain nor the validators.
//! The proof here is the epoch-switch header that lists the masternodes, the headers from it to the
//! checkpoint, and the quorum certificates (V2) or seals (V1) above the checkpoint. The masternode
//! set is read from that header. Nothing in a header proves that set was elected, so one pin
//! (the checkpoint hash, or the switch header hash) must come from outside the manifest
//! (`spec/bootstrap-anchor.md`, "What is still trusted").

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{Address, B256};
use alloy_rlp::{Decodable, RlpDecodable, RlpEncodable};
use xone_chainspec::{ChainSpec, V2};
use xone_consensus::v1::checkpoint::{addresses, masternodes_of};
use xone_consensus::v2::{
    cert::verify_qc,
    commit::{commit_blocks, Headers, Link},
    epoch_switch::of_header,
    gap_snapshot::gap_number,
    masternodes::{calc, max_masternodes},
    Error as V2Error,
};
use xone_primitives::{BlockInfo, Header};

/// The manifest format version. A reader refuses any other (ADR-005 section 12 states the rule for
/// the datadir; this is the same rule for the snapshot).
pub const FORMAT_VERSION: u16 = 1;

/// A checkpoint is committed by a 3-chain: the checkpoint, two more blocks, and the QC of the last
/// (`commitBlocks`, `utils.go:530-598`), so the proof ends three blocks above it.
const COMMIT_DEPTH: u64 = 3;

/// Where the validators come from: the header that lists them (the epoch-switch header in V2,
/// the epoch checkpoint in V1) and the list as that header gives it.
#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Provenance {
    pub switch_number: u64,
    pub switch_hash: B256,
    pub validators: Vec<Address>,
}

#[derive(Debug, Clone, PartialEq, Eq, RlpEncodable, RlpDecodable)]
pub struct Anchor {
    pub version: u16,
    pub chain_id: u64,
    pub genesis_hash: B256,
    /// The checkpoint, which is the pivot of the snapshot.
    pub number: u64,
    pub hash: B256,
    pub state_root: B256,
    /// Seconds since the epoch, and how long the manifest says it stays usable.
    pub created_at: u64,
    pub max_age: u64,
    pub provenance: Provenance,
    /// Contiguous, from the provenance header to the end of the proof: V2 up to three blocks
    /// above the checkpoint (their QCs are the certificates), V1 as many as the seals need.
    pub headers: Vec<Header>,
}

/// What the verifier brings: the clock, the pins, and its own cap on the age of a manifest.
#[derive(Debug, Clone, Copy)]
pub struct Context<'a> {
    pub now: u64,
    /// (number, hash) values known from outside the manifest, such as a release's checkpoint list
    /// or an operator flag.
    pub pins: &'a [(u64, B256)],
    pub max_age_cap: u64,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum AnchorError {
    #[error("manifest format version {found} is not supported (this build reads {supported})")]
    UnsupportedFormat { found: u16, supported: u16 },
    #[error("manifest encoding: {0}")]
    Encoding(#[from] alloy_rlp::Error),
    #[error("manifest is for chain {got}, this node runs chain {want}")]
    WrongChain { want: u64, got: u64 },
    #[error("manifest genesis {got} is not the genesis {want} of this chain")]
    WrongGenesis { want: B256, got: B256 },
    #[error("manifest is {age} s old, the limit is {max_age} s")]
    Stale { age: u64, max_age: u64 },
    #[error("manifest is dated {created_at}, after now ({now})")]
    FromFuture { created_at: u64, now: u64 },
    #[error("neither the checkpoint nor the validator header is pinned from outside the manifest")]
    NotPinned,
    #[error("the manifest has no headers")]
    EmptyProof,
    #[error("headers are not contiguous and linked at block {0}")]
    BrokenChain(u64),
    #[error("the validator header is not block {number} ({hash}) as the provenance says")]
    ProvenanceHeader { number: u64, hash: B256 },
    #[error("the validator list differs from the one in header {0}")]
    ProvenanceValidators(u64),
    #[error("the proof does not reach checkpoint {0}")]
    MissingCheckpoint(u64),
    #[error("header {got} is not the checkpoint {want}")]
    CheckpointHash { want: B256, got: B256 },
    #[error("state root {got} of the checkpoint header is not the manifest root {want}")]
    RootMismatch { want: B256, got: B256 },
    #[error("epoch switch {number}: {why}")]
    PinChainList { number: u64, why: String },
    #[error("block {0} is not an epoch switch")]
    NotEpochSwitch(u64),
    #[error("block {0} is an epoch switch inside the proof, whose certificates are of one epoch")]
    EpochSwitchInProof(u64),
    #[error("the proof ends at block {have}, it needs block {need}")]
    TooShort { have: u64, need: u64 },
    #[error("header {number}: {source}")]
    Extra {
        number: u64,
        source: xone_primitives::ExtraV2Error,
    },
    #[error("the QC of block {0} does not certify its parent")]
    QcBlockMismatch(u64),
    #[error("block {number} has round {round}, not above its parent's round {parent}")]
    RoundNotRising {
        number: u64,
        round: u64,
        parent: u64,
    },
    #[error("gap number {got} in a QC, the epoch's is {want}")]
    GapNumber { want: u64, got: u64 },
    #[error("no V2 config for round {0}")]
    NoConfig(u64),
    #[error("forged certificate: {0}")]
    ForgedCertificate(V2Error),
    #[error("{unique} distinct signers, {required} needed of {masternodes}")]
    UnderThreshold {
        unique: usize,
        required: usize,
        masternodes: usize,
    },
    #[error("the checkpoint is not committed by the 3-chain of the proof")]
    NotCommitted,
    #[error(transparent)]
    Consensus(V2Error),
    #[error("V1 checkpoint {0} is not an epoch checkpoint")]
    V1NotCheckpoint(u64),
    #[error("V1 anchor {0} is the epoch checkpoint or outside its epoch")]
    V1Position(u64),
    #[error("block {0} has no seal that recovers")]
    V1Seal(u64),
    #[error("block {number} is sealed by {signer}, who is not in the checkpoint list")]
    V1Unauthorised { number: u64, signer: Address },
    #[error("{distinct} distinct sealers above the checkpoint, {required} needed")]
    V1Depth { distinct: usize, required: usize },
}

impl Anchor {
    pub fn encode(&self) -> Vec<u8> {
        alloy_rlp::encode(self)
    }

    /// Decodes a manifest. The version is the first field and is read first, so a manifest of a
    /// later format is refused as such and not as an encoding error of its newer fields.
    pub fn decode(buf: &[u8]) -> Result<Self, AnchorError> {
        let mut head = buf;
        alloy_rlp::Header::decode(&mut head)?;
        let found = u16::decode(&mut head)?;
        if found != FORMAT_VERSION {
            return Err(AnchorError::UnsupportedFormat {
                found,
                supported: FORMAT_VERSION,
            });
        }
        Ok(alloy_rlp::decode_exact(buf)?)
    }

    /// The checkpoint (pivot) number of an encoded manifest, read without decoding its headers:
    /// the RPC asks for it on every request below the floor.
    pub fn number_of(buf: &[u8]) -> Result<u64, AnchorError> {
        let mut b = buf;
        alloy_rlp::Header::decode(&mut b)?;
        let found = u16::decode(&mut b)?;
        if found != FORMAT_VERSION {
            return Err(AnchorError::UnsupportedFormat {
                found,
                supported: FORMAT_VERSION,
            });
        }
        u64::decode(&mut b)?;
        B256::decode(&mut b)?;
        Ok(u64::decode(&mut b)?)
    }
}

/// Order: format, chain, genesis, freshness, pin, then the binding of the headers to the manifest
/// fields, then the certificates (V2) or seals (V1). The cheap refusals come first.
pub fn verify_anchor(spec: &ChainSpec, a: &Anchor, ctx: &Context<'_>) -> Result<(), AnchorError> {
    if a.version != FORMAT_VERSION {
        return Err(AnchorError::UnsupportedFormat {
            found: a.version,
            supported: FORMAT_VERSION,
        });
    }
    if a.chain_id != spec.chain_id {
        return Err(AnchorError::WrongChain {
            want: spec.chain_id,
            got: a.chain_id,
        });
    }
    if a.genesis_hash != spec.genesis_hash {
        return Err(AnchorError::WrongGenesis {
            want: spec.genesis_hash,
            got: a.genesis_hash,
        });
    }
    let age = ctx
        .now
        .checked_sub(a.created_at)
        .ok_or(AnchorError::FromFuture {
            created_at: a.created_at,
            now: ctx.now,
        })?;
    let max_age = a.max_age.min(ctx.max_age_cap);
    if age > max_age {
        return Err(AnchorError::Stale { age, max_age });
    }
    let p = &a.provenance;
    if !ctx
        .pins
        .iter()
        .any(|&pin| pin == (a.number, a.hash) || pin == (p.switch_number, p.switch_hash))
    {
        return Err(AnchorError::NotPinned);
    }

    let at = bind(a)?;
    match spec.xdpos.v2.as_ref().filter(|v| a.number > v.switch_block) {
        Some(v2) => v2_proof(spec, v2, a, at),
        None => v1_proof(spec, a, at),
    }
}

/// The headers are one linked run from the provenance header, and the manifest's checkpoint fields
/// are those of its header. Returns the index of the checkpoint.
fn bind(a: &Anchor) -> Result<usize, AnchorError> {
    let first = a.headers.first().ok_or(AnchorError::EmptyProof)?;
    let p = &a.provenance;
    if first.number != p.switch_number || first.hash() != p.switch_hash {
        return Err(AnchorError::ProvenanceHeader {
            number: p.switch_number,
            hash: p.switch_hash,
        });
    }
    for w in a.headers.windows(2) {
        if w[1].number != w[0].number.wrapping_add(1) || w[1].parent_hash != w[0].hash() {
            return Err(AnchorError::BrokenChain(w[1].number));
        }
    }
    let at = a
        .number
        .checked_sub(first.number)
        .and_then(|i| usize::try_from(i).ok())
        .ok_or(AnchorError::MissingCheckpoint(a.number))?;
    let cp = a
        .headers
        .get(at)
        .ok_or(AnchorError::MissingCheckpoint(a.number))?;
    let got = cp.hash();
    if got != a.hash {
        return Err(AnchorError::CheckpointHash { want: a.hash, got });
    }
    if cp.state_root != a.state_root {
        return Err(AnchorError::RootMismatch {
            want: a.state_root,
            got: cp.state_root,
        });
    }
    Ok(at)
}

/// The round of a V2 header; the V2 switch block is round 0 and has no V2 extra fields.
fn round_of(v2: &V2, h: &Header) -> Result<u64, AnchorError> {
    if h.number == v2.switch_block {
        return Ok(0);
    }
    h.extra_fields_v2()
        .map(|f| f.round)
        .map_err(|source| AnchorError::Extra {
            number: h.number,
            source,
        })
}

struct Run(Vec<Link>);

impl Headers for Run {
    fn link(&self, hash: B256) -> Option<Link> {
        self.0.iter().find(|l| l.hash == hash).copied()
    }
}

fn v2_proof(spec: &ChainSpec, v2: &V2, a: &Anchor, at: usize) -> Result<(), AnchorError> {
    let (e, g) = (spec.xdpos.epoch, spec.xdpos.gap);
    let sw = &a.headers[0];
    if !of_header(v2, e, sw).map_err(AnchorError::Consensus)?.0 {
        return Err(AnchorError::NotEpochSwitch(sw.number));
    }
    // In the first V2 epoch the switch header is the block above the V2 switch block: it carries
    // the list as `validators`. The V2 switch block is a V1 header and has none, so a proof that
    // starts on it is refused here.
    let set = addresses(&sw.validators);
    if set.is_empty() || set != a.provenance.validators {
        return Err(AnchorError::ProvenanceValidators(sw.number));
    }

    let need = a.number.saturating_add(COMMIT_DEPTH);
    let end =
        usize::try_from(need - sw.number).map_err(|_| AnchorError::MissingCheckpoint(a.number))?;
    if a.headers.len() <= end {
        return Err(AnchorError::TooShort {
            have: a.headers.last().map_or(0, |h| h.number),
            need,
        });
    }
    // The certificates above the checkpoint are signed by the masternodes of its epoch.
    for h in &a.headers[1..=end] {
        if of_header(v2, e, h).map_err(AnchorError::Consensus)?.0 {
            return Err(AnchorError::EpochSwitchInProof(h.number));
        }
    }
    let gap = gap_number(sw.number, e, g).map_err(AnchorError::Consensus)?;
    let mut links = Vec::with_capacity(end + 1);
    for (i, h) in a.headers[..=end].iter().enumerate() {
        links.push(Link {
            number: h.number,
            round: round_of(v2, h)?,
            hash: h.hash(),
            parent: h.parent_hash,
        });
        if i <= at {
            continue;
        }
        let qc = h
            .extra_fields_v2()
            .map_err(|source| AnchorError::Extra {
                number: h.number,
                source,
            })?
            .quorum_cert;
        let prev = &links[i - 1];
        let want = BlockInfo {
            hash: prev.hash,
            round: prev.round,
            number: prev.number,
        };
        if qc.proposed_block_info != want {
            return Err(AnchorError::QcBlockMismatch(h.number));
        }
        if qc.gap_number != gap {
            return Err(AnchorError::GapNumber {
                want: gap,
                got: qc.gap_number,
            });
        }
        let round = qc.proposed_block_info.round;
        let threshold = v2
            .config_at_round(round)
            .ok_or(AnchorError::NoConfig(round))?
            .cert_threshold;
        verify_qc(&qc, &set, threshold).map_err(|e| match e {
            V2Error::BelowThreshold {
                unique,
                required,
                masternodes,
            } => AnchorError::UnderThreshold {
                unique,
                required,
                masternodes,
            },
            other => AnchorError::ForgedCertificate(other),
        })?;
    }
    // The QC in the last header certifies the block two above the checkpoint: that commits it.
    let proposed = links[end - 1];
    let run = Run(links);
    match commit_blocks(&run, v2.switch_block, None, &proposed) {
        Ok(Some(c)) if c.hash == a.hash => Ok(()),
        Ok(_) => Err(AnchorError::NotCommitted),
        Err(e) => Err(AnchorError::Consensus(e)),
    }
}

/// The fewest blocks a masternode must mine in an epoch to escape the penalty (geth `HookPenalty`).
pub(crate) fn penalty_minimum(
    tip_upgrade_penalty: bool,
    minimum_miner_block_per_epoch: u64,
) -> u64 {
    if tip_upgrade_penalty {
        minimum_miner_block_per_epoch.max(1)
    } else {
        1
    }
}

/// The `Penalties` of an epoch switch, checked as far as headers show (geth `HookPenalty`): every
/// address of the old list `set`, and every address in `counts` (blocks mined since that switch), with fewer than `minimum` blocks
/// in the epoch that ends is penalised; no address with `minimum` or more is; and no address is
/// outside `set` and the `penalised` of the switch before (the comeback source).
pub(crate) fn check_penalties(
    penalties: &[Address],
    set: &[Address],
    penalised: &[Address],
    counts: &BTreeMap<Address, u64>,
    minimum: u64,
) -> Result<(), String> {
    let mined = |a: &Address| counts.get(a).copied().unwrap_or(0);
    if let Some(p) = penalties.iter().find(|p| mined(p) >= minimum) {
        return Err(format!(
            "penalises {p}, who mined {} blocks of the epoch that ends (minimum {minimum})",
            mined(p)
        ));
    }
    if let Some(p) = set
        .iter()
        .chain(counts.keys())
        .find(|a| mined(a) < minimum && !penalties.contains(a))
    {
        return Err(format!(
            "leaves out the penalty of {p}, who mined {} blocks of the epoch that ends (minimum {minimum})",
            mined(p)
        ));
    }
    if let Some(p) = penalties
        .iter()
        .find(|p| !set.contains(p) && !penalised.contains(p))
    {
        return Err(format!(
            "penalises {p}, in neither the old list nor the penalties of the switch before"
        ));
    }
    Ok(())
}

/// `--snap.pin-chain`: an operator pin of an older V2 epoch-switch header authenticates a newer
/// one through the linked header run between them. Started with the run from the pin's gap block
/// up to the pin, then fed every header above the pin, in order.
///
/// A switch header is certified only by its own new list, so the QC of its parent (signed by the
/// list before it) does not cover the list it names. Each switch on the way is therefore bound to
/// the chain the old list certified: its `Validators` must be geth `calcMasternodes` of the 0x88
/// pool of its gap block, proven by the caller against that gap header's state root (the gap header
/// is linked under the certified parent), less its `Penalties`, in pool order, cut at
/// `MaxMasternodes`. Its `Penalties` follow geth `HookPenalty` (`penalty::v2::penalties`) as far as
/// the headers show: they must name every address of the old list, and every address that mined,
/// with fewer blocks than the epoch minimum in the epoch that ends; and no address outside the old
/// list and the `Penalties` of the switch before (the comeback source). So a forged list cannot
/// drop an active masternode, keep an idle one, or drop a candidate the old list did not hold. Not
/// checked: which of the previous penalties stay penalised (the sign-tx comeback needs the bodies).
pub struct PinChain<'a> {
    spec: &'a ChainSpec,
    v2: &'a V2,
    last: Link,
    switch: (u64, B256),
    set: Vec<Address>,
    /// Blocks each address mined since the last switch (the switch not counted).
    mined: BTreeMap<Address, u64>,
    /// The `Penalties` of the last switch: the only addresses outside its list a switch may penalise.
    penalised: Vec<Address>,
    /// State roots of the walked headers that can be a gap block.
    roots: BTreeMap<u64, B256>,
    /// Epoch switches authenticated since the pin (the pin not counted).
    switches: u64,
}

impl<'a> PinChain<'a> {
    /// Starts at the pinned header, the last of `run`, which must be the pin and a V2 epoch switch
    /// with a list. `run` is the linked run up to it, from the pin's gap block (`N - N%epoch - gap`
    /// of switch `N`) or lower: V2 switch numbers are not epoch multiples, so the gap block of the
    /// next switch can lie below the pin, and its state root is only known from this run (the pin's
    /// hash commits to it).
    pub fn new(spec: &'a ChainSpec, pin: (u64, B256), run: &[Header]) -> Result<Self, AnchorError> {
        let v2 = spec.xdpos.v2.as_ref().ok_or(AnchorError::NoConfig(0))?;
        let h = run.last().ok_or(AnchorError::BrokenChain(pin.0))?;
        if let Some(w) = run
            .windows(2)
            .find(|w| w[1].number != w[0].number + 1 || w[1].parent_hash != w[0].hash())
        {
            return Err(AnchorError::BrokenChain(w[1].number));
        }
        if (h.number, h.hash()) != pin {
            return Err(AnchorError::ProvenanceHeader {
                number: pin.0,
                hash: pin.1,
            });
        }
        if h.number <= v2.switch_block
            || !of_header(v2, spec.xdpos.epoch, h)
                .map_err(AnchorError::Consensus)?
                .0
        {
            return Err(AnchorError::NotEpochSwitch(h.number));
        }
        let set = addresses(&h.validators);
        if set.is_empty() {
            return Err(AnchorError::ProvenanceValidators(h.number));
        }
        let mut c = Self {
            spec,
            v2,
            last: Link {
                number: h.number,
                round: round_of(v2, h)?,
                hash: pin.1,
                parent: h.parent_hash,
            },
            switch: pin,
            set,
            mined: BTreeMap::new(),
            penalised: addresses(&h.penalties),
            roots: BTreeMap::new(),
            switches: 0,
        };
        for h in run {
            c.keep_root(h);
        }
        Ok(c)
    }

    fn keep_root(&mut self, h: &Header) {
        let x = &self.spec.xdpos;
        if x.epoch != 0 && (h.number + x.gap).is_multiple_of(x.epoch) {
            self.roots.insert(h.number, h.state_root);
        }
    }

    /// The next header: it must link to the last one. An epoch switch must be certified by the
    /// list of the switch before it, and its list must be the one `pool` (the 0x88 candidates of
    /// gap block `g`, proven against the state root it is given) and its penalties seat.
    pub fn push(
        &mut self,
        h: &Header,
        pool: impl FnOnce(u64, B256) -> Result<Vec<Address>, String>,
    ) -> Result<(), AnchorError> {
        if h.number != self.last.number.wrapping_add(1) || h.parent_hash != self.last.hash {
            return Err(AnchorError::BrokenChain(h.number));
        }
        let link = Link {
            number: h.number,
            round: round_of(self.v2, h)?,
            hash: h.hash(),
            parent: h.parent_hash,
        };
        // geth `verifyHeader` refuses `round <= qc.round` (ErrRoundInvalid), so V2 rounds rise
        // along the chain. Without this a header could claim round 0 and the next switch's QC on
        // it would skip the signature threshold (`verifyQC` exempts round 0, the V2 switch block).
        if link.round <= self.last.round {
            return Err(AnchorError::RoundNotRising {
                number: h.number,
                round: link.round,
                parent: self.last.round,
            });
        }
        let (epoch, gap) = (self.spec.xdpos.epoch, self.spec.xdpos.gap);
        if !of_header(self.v2, epoch, h)
            .map_err(AnchorError::Consensus)?
            .0
        {
            *self.mined.entry(h.coinbase).or_default() += 1;
            self.keep_root(h);
            self.last = link;
            return Ok(());
        }
        let qc = h
            .extra_fields_v2()
            .map_err(|source| AnchorError::Extra {
                number: h.number,
                source,
            })?
            .quorum_cert;
        let want = BlockInfo {
            hash: self.last.hash,
            round: self.last.round,
            number: self.last.number,
        };
        if qc.proposed_block_info != want {
            return Err(AnchorError::QcBlockMismatch(h.number));
        }
        let qc_gap = gap_number(self.switch.0, epoch, gap).map_err(AnchorError::Consensus)?;
        if qc.gap_number != qc_gap {
            return Err(AnchorError::GapNumber {
                want: qc_gap,
                got: qc.gap_number,
            });
        }
        let cfg = self
            .v2
            .config_at_round(want.round)
            .ok_or(AnchorError::NoConfig(want.round))?;
        verify_qc(&qc, &self.set, cfg.cert_threshold).map_err(AnchorError::ForgedCertificate)?;

        // the parent is certified, so is every linked header below it: bind the new list to them
        let list = |why: String| AnchorError::PinChainList {
            number: h.number,
            why,
        };
        // geth HookPenalty reads the config of the parent's round (`engine_v2_hooks.go`), as
        // `epoch_switch` does (`parent_round`), not the switch's own
        let minimum = penalty_minimum(
            self.spec.tip_upgrade_penalty.is_active(h.number),
            cfg.minimum_miner_block_per_epoch,
        );
        let penalties = addresses(&h.penalties);
        check_penalties(&penalties, &self.set, &self.penalised, &self.mined, minimum)
            .map_err(list)?;
        let g = gap_number(h.number, epoch, gap).map_err(AnchorError::Consensus)?;
        let root = *self
            .roots
            .get(&g)
            .ok_or_else(|| list(format!("its gap block {g} is not in the walked headers")))?;
        let pool = pool(g, root).map_err(|e| list(format!("0x88 pool of gap block {g}: {e}")))?;
        let max = max_masternodes(self.v2, link.round).map_err(AnchorError::Consensus)?;
        let want_list = calc(&pool, &penalties, max);
        let set = addresses(&h.validators);
        if set.is_empty() || set != want_list {
            return Err(list(format!(
                "lists {} masternodes; the pool of gap block {g} less its {} penalties seats {}",
                set.len(),
                penalties.len(),
                want_list.len()
            )));
        }
        self.set = set;
        self.penalised = penalties;
        self.switch = (link.number, link.hash);
        self.switches += 1;
        self.mined.clear();
        // the next switch can share this gap block (two switches in one epoch-number window)
        self.roots.retain(|n, _| *n >= g);
        // a switch can itself be the gap block of the next one (`N % epoch == epoch - gap`)
        self.keep_root(h);
        self.last = link;
        Ok(())
    }

    /// The newest epoch-switch header the run has authenticated so far.
    pub fn switch(&self) -> (u64, B256) {
        self.switch
    }

    /// The epoch switches authenticated since the pin, the pin not counted.
    pub fn switches(&self) -> u64 {
        self.switches
    }
}

/// A [`walk_pins`] that reached the switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Walked {
    /// The pin the walk started from.
    pub pin: (u64, B256),
    /// The epoch switches walked from the pin to the switch, the switch counted, the pin not.
    pub epochs: u64,
}

/// What [`walk_pins`] reads from the peer that serves the headers.
pub trait PinSource {
    type Err;
    /// The header with this hash (at most one).
    fn by_hash(&mut self, hash: B256) -> Result<Vec<Header>, Self::Err>;
    /// Up to `amount` linked headers from block `from`.
    fn by_number(&mut self, from: u64, amount: u64) -> Result<Vec<Header>, Self::Err>;
    /// The 0x88 pool of gap block `gap`, proven against `root`.
    fn pool(&mut self, gap: u64, root: B256) -> Result<Vec<Address>, Self::Err>;
}

/// Why [`walk_pins`] stopped.
#[derive(Debug)]
pub enum PinWalk<E> {
    /// The source or the pool failed (not the serving peer's fault).
    Source(E),
    /// The serving peer served a pin run or a chain that fails.
    Peer(String),
}

/// `--snap.pin-chain`: walks from the newest of `pins` below `switch` up to the epoch switch
/// `switch` through [`PinChain`], and names the pin and the switches walked. `Ok(None)`: no pin below the switch is a V2 switch with a list
/// (the operator's matter). A pin the peer does not serve, or whose run from its gap block is
/// short or broken, is skipped for an older one, and is the peer's fault
/// ([`PinWalk::Peer`]) only when no pin walks; a walk that fails past the pin is the peer's
/// fault at once. `batch` is the headers asked per request.
pub fn walk_pins<S: PinSource>(
    spec: &ChainSpec,
    src: &mut S,
    pins: &[(u64, B256)],
    switch: (u64, B256),
    batch: u64,
) -> Result<Option<Walked>, PinWalk<S::Err>> {
    let mut from: Vec<(u64, B256)> = pins.iter().filter(|p| p.0 < switch.0).copied().collect();
    from.sort_unstable_by(|a, b| b.cmp(a));
    from.dedup();
    let mut fault = None;
    'pins: for pin in from {
        // from the pin's gap block: the gap block of the next switch can lie below the pin
        let mut n = gap_number(pin.0, spec.xdpos.epoch, spec.xdpos.gap)
            .map_err(|e| PinWalk::Peer(format!("gap block of pin {}: {e}", pin.0)))?;
        let mut short_run = |why: String| {
            let e = format!(
                "--snap.pin-chain: the run from the gap block of pin {} {}: {why}",
                pin.0, pin.1
            );
            eprintln!("snap: {e}; trying an older pin");
            fault = Some(e);
        };
        // the pin by its hash first: a peer that serves another header at its number is at fault
        let Some(top_pin) = src
            .by_hash(pin.1)
            .map_err(PinWalk::Source)?
            .into_iter()
            .next()
            .filter(|h| (h.number, h.hash()) == pin)
        else {
            short_run(
                "does not serve the pinned header by its hash (check the pin, or another peer has it)"
                    .into(),
            );
            continue;
        };
        let mut run: Vec<Header> = Vec::new();
        while n < pin.0 {
            let got = src
                .by_number(n, batch.min(pin.0 - n))
                .map_err(PinWalk::Source)?;
            if got.is_empty() {
                short_run(format!("no headers from {n}"));
                continue 'pins;
            }
            n += u64::try_from(got.len()).unwrap_or(u64::MAX);
            run.extend(got);
        }
        run.push(top_pin);
        // only a pinned header that is not a V2 switch with a list is the operator's matter
        let mut chain = match PinChain::new(spec, pin, &run) {
            Ok(c) => c,
            Err(e @ (AnchorError::BrokenChain(_) | AnchorError::ProvenanceHeader { .. })) => {
                short_run(e.to_string());
                continue;
            }
            Err(e) => {
                eprintln!(
                    "snap: --snap.pin-chain: pin {} {} not used: {e}",
                    pin.0, pin.1
                );
                continue;
            }
        };
        let fail = |e: String| {
            PinWalk::Peer(format!(
                "--snap.pin-chain from pin {} {}: {e}",
                pin.0, pin.1
            ))
        };
        n = pin.0 + 1;
        while n <= switch.0 {
            let got = src
                .by_number(n, batch.min(switch.0 - n + 1))
                .map_err(PinWalk::Source)?;
            if got.is_empty() {
                return Err(fail(format!("no headers from {n}")));
            }
            for h in &got {
                if h.number != n || n > switch.0 {
                    return Err(fail(format!("header {} where {n} was asked", h.number)));
                }
                // no state source, a pruned or unreachable RPC: the operator's, not the peer's
                let mut source = None;
                let r = chain.push(h, |g, root| {
                    src.pool(g, root).map_err(|e| {
                        source = Some(e);
                        "pool source failed".to_string()
                    })
                });
                if let Some(e) = source {
                    return Err(PinWalk::Source(e));
                }
                r.map_err(|e| fail(e.to_string()))?;
                n += 1;
            }
        }
        let got = chain.switch();
        if got != switch {
            return Err(fail(format!(
                "reaches switch {} {}, the pivot names {} {}",
                got.0, got.1, switch.0, switch.1
            )));
        }
        return Ok(Some(Walked {
            pin,
            epochs: chain.switches(),
        }));
    }
    fault.map_or(Ok(None), |e| Err(PinWalk::Peer(e)))
}

fn v1_proof(spec: &ChainSpec, a: &Anchor, at: usize) -> Result<(), AnchorError> {
    let e = spec.xdpos.epoch;
    let cp = &a.headers[0];
    if e == 0 || !cp.number.is_multiple_of(e) {
        return Err(AnchorError::V1NotCheckpoint(cp.number));
    }
    // A block of the epoch is sealed by the list in the epoch's checkpoint (`v1-snapshot.md`).
    let last = a.headers.last().map_or(0, |h| h.number);
    if at == 0 || last >= cp.number + e {
        return Err(AnchorError::V1Position(a.number));
    }
    let list =
        masternodes_of(&cp.extra_data).map_err(|_| AnchorError::ProvenanceValidators(cp.number))?;
    if list.is_empty() || list != a.provenance.validators {
        return Err(AnchorError::ProvenanceValidators(cp.number));
    }
    let mut distinct = BTreeSet::new();
    for (i, h) in a.headers.iter().enumerate().skip(1) {
        let signer = h.v1_signer().map_err(|_| AnchorError::V1Seal(h.number))?;
        if !list.contains(&signer) {
            return Err(AnchorError::V1Unauthorised {
                number: h.number,
                signer,
            });
        }
        if i >= at {
            distinct.insert(signer);
        }
    }
    // The same two-thirds as the V2 certificate, `ceil(2n / 3)` sealers, in integers. This is a
    // rule of the anchor, not of geth: V1 has no certificate and no finality.
    let required = (2 * list.len()).div_ceil(3);
    if distinct.len() < required {
        return Err(AnchorError::V1Depth {
            distinct: distinct.len(),
            required,
        });
    }
    Ok(())
}
