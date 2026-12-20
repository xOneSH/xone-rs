//! Seal and quorum-certificate checks on a run of headers from one trusted anchor.
//!
//! `xone verify stateless` executes blocks it fetched. Without this check a chain of headers that
//! links by parent hash but was never signed by the validators would pass. [`SealChain`] follows
//! the headers in order and refuses one the validators did not make:
//!
//! - V1 (below the V2 switch block), geth `verifySeal` through [`xone_consensus::v1::turn`]: the
//!   seal signer is a masternode of the block's epoch; it is not the creator of the parent block
//!   (with more than one masternode, outside a checkpoint); and the difficulty is the one the turn
//!   rule gives, `len - Hop(len, pre, cur)` over the parent epoch's list. The creator of the parent
//!   is recovered from the parent's own seal, so the rules need the headers only. geth also accepts
//!   a checkpoint sealed by a masternode that only the checkpoint's own list names; this check
//!   cannot tell that list from a forged one, so such a checkpoint gives `Ok(false)` (unchecked).
//!   Not checked: the M2 co-signature (double validation), the time rules, and that a checkpoint
//!   lists the masternodes a re-election gives. A checkpoint whose list names a masternode outside
//!   the old list, names one twice, keeps fewer than two distinct ones (unless the old list has
//!   one) or fewer than two thirds of the anchor epoch's distinct masternodes, also gives
//!   `Ok(false)`: else one old masternode key could list only keys it made, or a few colluding
//!   keys could narrow the list to themselves, and forge the rest. geth accepts a list that equals
//!   the snapshot signers minus penalties, falling back to the contract signers, and skips the
//!   check at four fixed heights; this check cannot derive that list. The floor is a bound, not
//!   that recomputation: a colluding set of roughly four ninths of the anchor epoch's keys can
//!   still form a V2 certificate of a list already narrowed to the floor (two thirds of two
//!   thirds); an exact-set rule would close it.
//! - V2: the checks of the light client ([`crate::light::Light::apply_header`]): the quorum
//!   certificate of the parent with a quorum of its epoch's masternodes, the round, the gap number,
//!   the epoch-switch list, and the leader's signature as coinbase.
//!
//! The masternodes come from the epoch's opening header, which is found by walking back from the
//! anchor by parent hash, so the anchor hash is the only value trusted. A V2 epoch switch header is
//! sealed by the leader of the list it carries, not by the old epoch's signers, and a light client
//! cannot derive the list from candidates and penalties: past the first V2 block (whose list is the
//! switch block's), a switch inside the range cannot be checked, so [`SealChain::check`] gives
//! `Ok(false)` and the headers from there on are unchecked. A new anchor at or above the switch
//! checks the next epoch.

use alloy_primitives::{Address, B256};
use xone_chainspec::ChainSpec;
use xone_consensus::{
    v1::{checkpoint::masternodes_of, turn},
    v2::{epoch_switch, gap_snapshot},
};
use xone_primitives::Header;

use crate::light::{Light, LightError};

/// Headers walked back from the anchor to find its epoch's opening header, at most.
const MAX_WALK: u64 = 4096;

enum State {
    V1 {
        masternodes: Vec<Address>,
        tip: (u64, B256),
        /// The creator of the tip (`None` for the genesis block).
        creator: Option<Address>,
        /// The fewest distinct masternodes a checkpoint list drawn from the old one may keep:
        /// two thirds of the anchor epoch's list, fixed when the check starts ([`narrowing_floor`]).
        floor: usize,
    },
    V2(Box<Light>),
}

/// The candidate pool of gap block `g` proven against its state root `root` (0x88 by cap).
pub type PoolSource = Box<dyn FnMut(u64, B256) -> Result<Vec<Address>, String>>;

/// Follows headers in block order from the anchor and checks each one's seal.
pub struct SealChain {
    spec: ChainSpec,
    epoch: u64,
    state: State,
    /// `--follow.derive-pool`: where a V2 epoch switch gets its pool ([`SealChain::derive_pool`]).
    pool: Option<PoolSource>,
    /// (number, state root) of the last gap blocks checked here, newest last.
    gap_roots: Vec<(u64, B256)>,
}

/// The fewest distinct masternodes a V1 checkpoint may keep from a list of `distinct` ones: two
/// thirds, rounded up, the same share the bootstrap anchor asks of distinct sealers. A list of
/// two or fewer keeps all of them.
///
/// geth accepts a list that equals the snapshot signers minus penalties, which this check cannot
/// derive. The floor does not replace that: it bounds how far a forged list can narrow. A
/// colluding set of roughly four ninths of the anchor epoch's keys can still form a V2
/// certificate of a list already narrowed to the floor (two thirds of two thirds); an
/// exact-set rule would close it.
fn narrowing_floor(distinct: usize) -> usize {
    if distinct <= 2 {
        distinct
    } else {
        (2 * distinct).div_ceil(3)
    }
}

/// How many different addresses `list` holds.
fn distinct_count(list: &[Address]) -> usize {
    let mut d = list.to_vec();
    d.sort_unstable();
    d.dedup();
    d.len()
}

/// The masternodes `h` opens an epoch with, `None` when it opens none: a V1 checkpoint block (its
/// extra data lists them), the V2 switch block (the same), or a V2 epoch switch header.
pub fn epoch_opened_by(spec: &ChainSpec, h: &Header) -> Result<Option<Vec<Address>>, String> {
    let epoch = spec.xdpos.epoch;
    if epoch == 0 {
        return Err("the chain spec has epoch 0".into());
    }
    match spec.xdpos.v2.as_ref() {
        Some(v2) if h.number > v2.switch_block => {
            let (switch, _) = epoch_switch::of_header(v2, epoch, h).map_err(|e| e.to_string())?;
            Ok(switch.then(|| {
                h.validators
                    .as_chunks::<20>()
                    .0
                    .iter()
                    .copied()
                    .map(Address::from)
                    .collect()
            }))
        }
        _ if h.number.is_multiple_of(epoch) => masternodes_of(&h.extra_data)
            .map(Some)
            .map_err(|e| format!("checkpoint block {}: {e}", h.number)),
        _ => Ok(None),
    }
}

impl SealChain {
    /// Starts at `anchor`. `fetch(n)` gives the header of block `n`; it is used to walk back from
    /// the anchor, and every header it gives must link to the one above it by hash.
    pub fn start(
        spec: &ChainSpec,
        anchor: &Header,
        fetch: &dyn Fn(u64) -> Result<Header, String>,
    ) -> Result<Self, String> {
        if spec.ethereum_rules {
            return Err("an Ethereum chain has no XDPoS seals".into());
        }
        if spec.xdpos.subnet {
            return Err("seal checks do not cover XDC subnets".into());
        }
        let epoch = spec.xdpos.epoch;
        let mut cur = anchor.clone();
        let mut walked = 0u64;
        // coinbases from the anchor down to the opener (not counted): the blocks mined in the epoch
        let mut coinbases = Vec::new();
        // The two newest gap blocks at or below the anchor: V2 switches drift above the gap offset
        // (Apothem: block % epoch near 770 against 450), so the first switch after the anchor has
        // its gap block behind the anchor, where `note_gap` never looks. They are ancestors of the
        // anchor, reached by the hash-linked walk, so trusting their roots adds no trust.
        let gap = spec.xdpos.gap;
        let top = (anchor.number + gap) / epoch.max(1);
        let wanted = [top, top.wrapping_sub(1)]
            .into_iter()
            .filter(|k| *k >= 1 && *k < u64::MAX)
            .map(|k| (k * epoch).saturating_sub(gap))
            .collect::<Vec<_>>();
        let mut gap_roots: Vec<(u64, B256)> = Vec::new();
        let mut note = |h: &Header| {
            if wanted.contains(&h.number) {
                gap_roots.insert(0, (h.number, h.state_root));
            }
        };
        let (opener, masternodes) = loop {
            note(&cur);
            if let Some(list) = epoch_opened_by(spec, &cur)? {
                break (cur.number, list);
            }
            coinbases.push(cur.coinbase);
            if cur.number == 0 || walked >= MAX_WALK {
                return Err(format!(
                    "no epoch opening header within {MAX_WALK} blocks below the anchor"
                ));
            }
            let parent = fetch(cur.number - 1)?;
            if parent.hash() != cur.parent_hash {
                return Err(format!(
                    "the header of block {} does not link to block {}",
                    parent.number, cur.number
                ));
            }
            cur = parent;
            walked += 1;
        };
        // the opener was noted by the loop; go on below it to the oldest wanted gap block
        let lowest = wanted.iter().copied().min().unwrap_or(0);
        let mut low = cur.clone();
        while low.number > lowest && low.number > 0 && walked < MAX_WALK {
            let parent = fetch(low.number - 1)?;
            if parent.hash() != low.parent_hash {
                return Err(format!(
                    "the header of block {} does not link to block {}",
                    parent.number, low.number
                ));
            }
            low = parent;
            walked += 1;
            note(&low);
        }
        if masternodes.is_empty() {
            return Err(format!(
                "the epoch opened at block {opener} lists no masternodes"
            ));
        }
        let v2_active = spec
            .xdpos
            .v2
            .as_ref()
            .is_some_and(|v| anchor.number >= v.switch_block);
        let state = if v2_active {
            let mut light = Light::in_memory(anchor.hash())
                .with_spec(spec)
                .map_err(|e| e.to_string())?;
            light
                .install_at(anchor, masternodes, opener)
                .map_err(|e| e.to_string())?;
            if opener != anchor.number
                && spec
                    .xdpos
                    .v2
                    .as_ref()
                    .is_some_and(|v| opener > v.switch_block)
            {
                light.seed_epoch(&cur, coinbases);
            }
            State::V2(Box::new(light))
        } else {
            let creator = (anchor.number != 0)
                .then(|| anchor.v1_signer())
                .transpose()
                .map_err(|e| format!("the anchor has no valid seal: {e}"))?;
            State::V1 {
                floor: narrowing_floor(distinct_count(&masternodes)),
                masternodes,
                tip: (anchor.number, anchor.hash()),
                creator,
            }
        };
        Ok(Self {
            spec: spec.clone(),
            epoch,
            state,
            pool: None,
            gap_roots: if v2_active { gap_roots } else { Vec::new() },
        })
    }

    /// A V2 epoch switch whose gap block was checked in this run is checked against the pool that
    /// `source` proves at that block, minus the penalties the switch header lists, cut to
    /// `maxMasternodes`. The penalties are taken from the header and bound as
    /// [`crate::bootstrap::PinChain`] binds them (old list, previous penalties, blocks mined in the
    /// epoch), not recomputed: the sign-tx comeback is not checked. Off unless asked for.
    pub fn derive_pool(mut self, source: PoolSource) -> Self {
        self.pool = Some(source);
        self
    }

    /// Checks `h`, whose parent must be the last header accepted: `Ok(true)` when it is sealed,
    /// `Ok(false)` when it is a V2 epoch switch whose list cannot be verified or a V1 checkpoint
    /// sealed by a creator outside the old epoch's list, or whose list the old one does not vouch
    /// for (a key outside it, a key named twice, fewer than two distinct ones unless the old list
    /// has one, or fewer than two thirds of the anchor epoch's distinct masternodes). A refused or
    /// unverified header is not accepted, so the headers after it cannot be checked.
    pub fn check(&mut self, h: &Header) -> Result<bool, String> {
        match &mut self.state {
            State::V2(light) => {
                let mut r = light.apply_header(h.clone());
                if let (Err(LightError::UnverifiedEpochSwitch(n)), Some(source)) =
                    (&r, self.pool.as_mut())
                {
                    let g = gap_snapshot::gap_number(*n, self.epoch, self.spec.xdpos.gap)
                        .map_err(|e| e.to_string())?;
                    if let Some((_, root)) = self.gap_roots.iter().find(|(m, _)| *m == g) {
                        match source(g, *root) {
                            Ok(pool) => {
                                light.trust_next_pool(pool);
                                r = light.apply_header(h.clone());
                            }
                            // not the header's fault: it stays unchecked
                            Err(e) => eprintln!("WARN seal check: the pool of gap block {g}: {e}"),
                        }
                    }
                }
                match r {
                    Ok(()) => {
                        self.note_gap(h);
                        Ok(true)
                    }
                    Err(LightError::UnverifiedEpochSwitch(_)) => Ok(false),
                    Err(e) => Err(e.to_string()),
                }
            }
            State::V1 {
                masternodes,
                tip,
                creator,
                floor,
            } => {
                if h.parent_hash != tip.1 || h.number != tip.0 + 1 {
                    return Err(format!(
                        "block {} does not follow the last checked block {}",
                        h.number, tip.0
                    ));
                }
                let signer = h
                    .v1_signer()
                    .map_err(|e| format!("block {} has no valid seal: {e}", h.number))?;
                let mut next = masternodes.clone();
                if h.number.is_multiple_of(self.epoch) {
                    // geth also lets a creator listed only by the checkpoint itself seal it, because
                    // it checks the list against the re-election; this check cannot, so a list that
                    // vouches for its own creator is not trusted
                    if !masternodes.contains(&signer) {
                        return Ok(false);
                    }
                    next = masternodes_of(&h.extra_data).map_err(|e| e.to_string())?;
                    if next.is_empty() {
                        return Err(format!(
                            "checkpoint block {} lists no masternodes",
                            h.number
                        ));
                    }
                    // geth checks the list against the snapshot signers minus penalties
                    // (`checkSignersOnCheckpoint`), which this check cannot derive. One old key
                    // could list only keys it made and seal the rest of the chain with them, and a
                    // few colluding old keys could narrow the list to themselves, so only a list
                    // drawn from the old one is trusted: it names no key twice (geth never writes
                    // one), at least two distinct masternodes (or the old epoch's only one), and
                    // at least the floor fixed from the anchor epoch's list. The floor is taken
                    // once, so successive checkpoints cannot narrow the list step by step.
                    let kept = distinct_count(&next);
                    let required = if masternodes.len() == 1 {
                        1
                    } else {
                        (*floor).max(2)
                    };
                    let drawn = next.iter().all(|a| masternodes.contains(a))
                        && kept == next.len()
                        && kept >= required;
                    if !drawn {
                        return Ok(false);
                    }
                }
                let bad =
                    |e: xone_consensus::verify::HeaderError| format!("block {}: {e}", h.number);
                // the turn rule reads the parent's epoch list, the creator rule both lists
                let want = turn::difficulty(masternodes, tip.0, *creator, signer).map_err(bad)?;
                turn::check_difficulty(h.difficulty.as_limbs()[0].cast_signed(), want)
                    .map_err(bad)?;
                turn::authorize(signer, masternodes, &next, *creator, h.number, self.epoch)
                    .map_err(bad)?;
                *creator = Some(signer);
                *masternodes = next;
                *tip = (h.number, h.hash());
                let at_switch = self
                    .spec
                    .xdpos
                    .v2
                    .as_ref()
                    .is_some_and(|v| v.switch_block == h.number);
                if at_switch {
                    let mut light = Light::in_memory(h.hash())
                        .with_spec(&self.spec)
                        .map_err(|e| e.to_string())?;
                    light
                        .install_anchor(h, masternodes.clone())
                        .map_err(|e| e.to_string())?;
                    self.state = State::V2(Box::new(light));
                }
                self.note_gap(h);
                Ok(true)
            }
        }
    }
}

impl SealChain {
    /// Keeps the state root of a checked gap block (`number + gap` opens an epoch) while a pool
    /// source is set: the last two, enough for the next switch.
    fn note_gap(&mut self, h: &Header) {
        if self.pool.is_some() && (h.number + self.spec.xdpos.gap).is_multiple_of(self.epoch) {
            self.gap_roots.push((h.number, h.state_root));
            if self.gap_roots.len() > 2 {
                self.gap_roots.remove(0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::{keccak256, Bytes, U256};
    use k256::ecdsa::SigningKey;
    use std::collections::BTreeMap;
    use xone_chainspec::V2;
    use xone_consensus::v1::turn;
    use xone_consensus::v2::{cert::qc_digest, masternodes::leader};
    use xone_primitives::{BlockInfo, ExtraFieldsV2, QuorumCert};

    const EPOCH: u64 = 10;
    const SWITCH: u64 = 20;

    fn spec(v2: bool) -> ChainSpec {
        let mut spec = xone_chainspec::apothem();
        spec.xdpos.epoch = EPOCH;
        spec.xdpos.gap = 5;
        spec.xdpos.v2 = v2.then(|| {
            let mut configs = BTreeMap::new();
            configs.insert(
                0,
                xone_chainspec::V2Config {
                    cert_threshold: 0.667,
                    max_masternodes: 18,
                    ..xone_chainspec::V2Config::default()
                },
            );
            V2 {
                switch_block: SWITCH,
                switch_epoch: 0,
                bal_seal_block: None,
                configs,
            }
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

    fn keys(r: std::ops::RangeInclusive<u8>) -> Vec<SigningKey> {
        r.map(key).collect()
    }

    fn addrs(k: &[SigningKey]) -> Vec<Address> {
        k.iter().map(addr).collect()
    }

    /// A V1 block on `parent`: a checkpoint (`listed`) when `number` is a multiple of the epoch.
    /// `epoch_list` is the parent's epoch list, which the difficulty is made from (the turn rule).
    /// `signer` seals it; `None` leaves the seal zero.
    fn v1_on(
        parent: Option<&Header>,
        number: u64,
        listed: &[SigningKey],
        epoch_list: &[SigningKey],
        signer: Option<&SigningKey>,
    ) -> Header {
        let mut extra = vec![0u8; 32];
        if number.is_multiple_of(EPOCH) {
            for a in addrs(listed) {
                extra.extend_from_slice(a.as_slice());
            }
        }
        extra.extend_from_slice(&[0u8; 65]);
        let parent_creator = parent
            .filter(|p| p.number != 0)
            .and_then(|p| p.v1_signer().ok());
        let difficulty = signer.map_or(1, |k| {
            turn::difficulty(
                &addrs(epoch_list),
                number.saturating_sub(1),
                parent_creator,
                addr(k),
            )
            .unwrap_or(1)
        });
        let mut h = Header {
            parent_hash: parent.map_or(B256::ZERO, Header::hash),
            number,
            gas_limit: 8_000_000,
            difficulty: U256::from(difficulty),
            extra_data: extra.into(),
            ..Header::default()
        };
        if let Some(k) = signer {
            let sig = sign(k, &h.seal_hash());
            let mut e = h.extra_data.to_vec();
            let n = e.len() - 65;
            e[n..].copy_from_slice(&sig);
            h.extra_data = e.into();
        }
        h
    }

    fn v1(
        parent: Option<&Header>,
        number: u64,
        list: &[SigningKey],
        signer: Option<&SigningKey>,
    ) -> Header {
        v1_on(parent, number, list, list, signer)
    }

    /// Blocks 0..=`to` of one epoch list `a`; block n is sealed by the one in turn, `a[(n-1) % len]`.
    fn v1_chain(a: &[SigningKey], to: u64) -> Vec<Header> {
        let mut out: Vec<Header> = Vec::new();
        for n in 0..=to {
            let who = usize::try_from(n.saturating_sub(1)).unwrap_or(0) % a.len();
            let h = v1(out.last(), n, a, Some(&a[who]));
            out.push(h);
        }
        out
    }

    fn fetcher(chain: &[Header]) -> impl Fn(u64) -> Result<Header, String> + '_ {
        move |n| {
            chain
                .get(usize::try_from(n).map_err(|e| e.to_string())?)
                .cloned()
                .ok_or_else(|| format!("no block {n}"))
        }
    }

    #[test]
    fn v1_follows_masternode_seals_from_a_mid_epoch_anchor() {
        let a = keys(1..=3);
        let chain = v1_chain(&a, 5);
        let mut sc = SealChain::start(&spec(false), &chain[3], &fetcher(&chain)).expect("start");
        // block 3 was sealed by a[2]: a[0] is in turn for block 4
        let next = v1(Some(&chain[3]), 4, &a, Some(&a[0]));
        sc.check(&next).expect("the masternode in turn sealed it");
        // out of turn is fine with the difficulty that says so: a[2] is two places after a[0]
        let after = v1(Some(&next), 5, &a, Some(&a[2]));
        assert_ne!(after.difficulty, next.difficulty);
        sc.check(&after)
            .expect("an out-of-turn masternode with its difficulty");
    }

    #[test]
    fn v1_refuses_a_header_sealed_by_an_outsider() {
        let a = keys(1..=3);
        let chain = v1_chain(&a, 3);
        let mut sc = SealChain::start(&spec(false), &chain[3], &fetcher(&chain)).expect("start");
        let outsider = key(9);
        let forged = v1(Some(&chain[3]), 4, &a, Some(&outsider));
        let e = sc.check(&forged).expect_err("forged");
        assert!(e.contains("not authorised"), "{e}");
    }

    #[test]
    fn v1_refuses_the_creator_of_the_parent_again() {
        let a = keys(1..=3);
        let chain = v1_chain(&a, 3);
        let mut sc = SealChain::start(&spec(false), &chain[3], &fetcher(&chain)).expect("start");
        // a[2] sealed block 3 and seals block 4 too, with the difficulty its turn gives
        let again = v1(Some(&chain[3]), 4, &a, Some(&a[2]));
        let e = sc.check(&again).expect_err("same creator twice");
        assert!(e.contains("not authorised"), "{e}");
        // at a checkpoint the same creator may seal again: block 9 by a[2] (8 % 3), block 10 by a[2]
        let long = v1_chain(&a, 9);
        let mut sc = SealChain::start(&spec(false), &long[9], &fetcher(&long)).expect("start");
        let cp = v1(Some(&long[9]), 10, &a, Some(&a[2]));
        sc.check(&cp).expect("a checkpoint may repeat the creator");
    }

    #[test]
    fn v1_refuses_a_difficulty_that_does_not_match_the_turn() {
        let a = keys(1..=3);
        let chain = v1_chain(&a, 3);
        let mut sc = SealChain::start(&spec(false), &chain[3], &fetcher(&chain)).expect("start");
        // a[1] is out of turn for block 4 but claims the in-turn difficulty (3)
        let mut h = v1(Some(&chain[3]), 4, &a, Some(&a[1]));
        h.difficulty = U256::from(3u64);
        let sig = sign(&a[1], &h.seal_hash());
        let mut e = h.extra_data.to_vec();
        let n = e.len() - 65;
        e[n..].copy_from_slice(&sig);
        h.extra_data = e.into();
        let e = sc.check(&h).expect_err("difficulty");
        assert!(e.contains("invalid difficulty"), "{e}");
    }

    #[test]
    fn v1_one_masternode_may_seal_every_block() {
        let a = keys(1..=1);
        let chain = v1_chain(&a, 4);
        let mut sc = SealChain::start(&spec(false), &chain[2], &fetcher(&chain)).expect("start");
        sc.check(&chain[3]).expect("block 3");
        sc.check(&chain[4]).expect("block 4 by the same creator");
    }

    #[test]
    fn v1_refuses_an_unsigned_header_that_links() {
        let a = keys(1..=3);
        let chain = v1_chain(&a, 3);
        let mut sc = SealChain::start(&spec(false), &chain[3], &fetcher(&chain)).expect("start");
        let unsigned = v1(Some(&chain[3]), 4, &a, None);
        assert_eq!(unsigned.parent_hash, chain[3].hash());
        let e = sc.check(&unsigned).expect_err("unsigned");
        assert!(e.contains("no valid seal"), "{e}");
        // a header too short to hold a seal
        let mut short = v1(Some(&chain[3]), 4, &a, Some(&a[0]));
        short.extra_data = Bytes::from_static(&[1, 2, 3]);
        assert!(sc.check(&short).is_err());
    }

    #[test]
    fn v1_refuses_a_header_that_skips_or_does_not_link() {
        let a = keys(1..=3);
        let chain = v1_chain(&a, 3);
        let mut sc = SealChain::start(&spec(false), &chain[3], &fetcher(&chain)).expect("start");
        let other = v1(Some(&chain[2]), 4, &a, Some(&a[0]));
        let e = sc.check(&other).expect_err("wrong parent");
        assert!(e.contains("does not follow"), "{e}");
    }

    #[test]
    fn v1_checkpoint_drops_masternodes() {
        let old = keys(1..=3);
        let new = [old[0].clone(), old[1].clone()];
        let chain = v1_chain(&old, 9);
        let mut sc = SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
        // the checkpoint drops old[2] (a penalty); the old set seals it
        let cp = v1_on(Some(&chain[9]), 10, &new, &old, Some(&old[0]));
        assert_eq!(sc.check(&cp), Ok(true));
        // the dropped one no longer seals; the new list does (the turn is read on it now)
        let stale = v1(Some(&cp), 11, &new, Some(&old[2]));
        assert!(sc.check(&stale).is_err());
        let ok = v1(Some(&cp), 11, &new, Some(&new[1]));
        sc.check(&ok).expect("listed masternode");
    }

    /// Two old keys that list only themselves hand the epoch (and a V2 quorum cut from it) to
    /// two colluders. geth drops only penalised masternodes, so this list is unchecked here.
    #[test]
    fn v1_checkpoint_naming_only_two_colluding_keys_is_unchecked() {
        let old = keys(1..=6);
        let chain = v1_chain(&old, 9);
        for pair in [
            [old[0].clone(), old[1].clone()],
            [old[4].clone(), old[5].clone()],
        ] {
            let mut sc =
                SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
            let cp = v1_on(Some(&chain[9]), 10, &pair, &old, Some(&old[0]));
            assert_eq!(sc.check(&cp), Ok(false), "two keys of six are not trusted");
            // the checkpoint was not accepted: the colluders' next block has no accepted parent
            let next = v1(Some(&cp), 11, &pair, Some(&pair[1]));
            assert!(sc.check(&next).is_err());
        }
    }

    /// geth writes a set of masternodes into a checkpoint, never one key twice, so a list that
    /// repeats a key is not trusted even when it keeps enough distinct ones.
    #[test]
    fn v1_checkpoint_repeating_a_key_is_unchecked() {
        let old = keys(1..=3);
        let chain = v1_chain(&old, 9);
        let lists = [
            vec![old[0].clone(), old[1].clone(), old[1].clone()],
            vec![
                old[0].clone(),
                old[0].clone(),
                old[1].clone(),
                old[2].clone(),
            ],
        ];
        for list in lists {
            let mut sc =
                SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
            let cp = v1_on(Some(&chain[9]), 10, &list, &old, Some(&old[0]));
            assert_eq!(sc.check(&cp), Ok(false), "a list that repeats a key");
        }
        // a two-key epoch: the floor is both keys, and a repeat of one of them is not trusted
        let old = keys(1..=2);
        let chain = v1_chain(&old, 9);
        for list in [
            vec![old[0].clone(), old[1].clone(), old[1].clone()],
            vec![old[0].clone(), old[0].clone(), old[1].clone()],
        ] {
            let mut sc =
                SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
            let cp = v1_on(Some(&chain[9]), 10, &list, &old, Some(&old[0]));
            assert_eq!(
                sc.check(&cp),
                Ok(false),
                "a repeated key of a two-key epoch"
            );
        }
    }

    /// A checkpoint may keep two thirds of the anchor epoch's masternodes, rounded up, and not
    /// one key fewer: the floor for 3, 4, 5, 6 and 9 masternodes is 2, 3, 4, 4 and 6.
    #[test]
    fn v1_checkpoint_may_narrow_exactly_to_the_floor_and_not_one_key_below() {
        for (count, floor) in [(3u8, 2usize), (4, 3), (5, 4), (6, 4), (9, 6)] {
            let old = keys(1..=count);
            let chain = v1_chain(&old, 9);
            let mut sc =
                SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
            let at = v1_on(Some(&chain[9]), 10, &old[..floor], &old, Some(&old[0]));
            assert_eq!(sc.check(&at), Ok(true), "{floor} of {count} is the floor");
            let mut sc =
                SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
            let below = v1_on(Some(&chain[9]), 10, &old[..floor - 1], &old, Some(&old[0]));
            assert_eq!(
                sc.check(&below),
                Ok(false),
                "{} of {count} is below the floor",
                floor - 1
            );
        }
    }

    /// The floor comes from the anchor epoch's list and stays: a second narrowing that is only a
    /// third smaller than the list before it, but below the floor of the first list, is refused.
    #[test]
    fn v1_checkpoint_narrowing_does_not_compound_across_epochs() {
        let old = keys(1..=9);
        let mid = old[..7].to_vec();
        let chain = v1_chain(&old, 9);
        let mut sc = SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
        // nine masternodes: the floor is six; the first checkpoint keeps seven
        let cp = v1_on(Some(&chain[9]), 10, &mid, &old, Some(&old[0]));
        assert_eq!(sc.check(&cp), Ok(true));
        // the epoch of seven goes on, each block by the masternode in turn
        let mut parent = cp;
        for n in 11..=19u64 {
            let who = usize::try_from(n - 10).unwrap_or(0) % mid.len();
            let h = v1(Some(&parent), n, &mid, Some(&mid[who]));
            assert_eq!(sc.check(&h), Ok(true), "block {n}");
            parent = h;
        }
        // five of seven is above two thirds of the list before it, below two thirds of nine
        let who = 10 % mid.len();
        let second = v1_on(Some(&parent), 20, &old[..5], &mid, Some(&mid[who]));
        assert_eq!(
            sc.check(&second),
            Ok(false),
            "below the anchor epoch's floor"
        );
    }

    #[test]
    fn v1_checkpoint_rotates_the_masternodes() {
        let old = keys(1..=3);
        let new = keys(4..=6);
        let chain = v1_chain(&old, 9);
        let mut sc = SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
        // the checkpoint lists the new set; the old set seals it. Without a trusted list the new
        // set cannot be told from a forged one
        let cp = v1_on(Some(&chain[9]), 10, &new, &old, Some(&old[0]));
        assert_eq!(sc.check(&cp), Ok(false), "an untrusted new list");
        // nothing after it is accepted
        let next = v1(Some(&cp), 11, &new, Some(&new[0]));
        assert!(sc.check(&next).is_err());
    }

    #[test]
    fn v1_checkpoint_one_old_key_cannot_hand_the_chain_to_its_own_keys() {
        let old = keys(1..=3);
        let forged = keys(7..=8);
        let chain = v1_chain(&old, 9);
        // old[0] alone seals a checkpoint listing only keys it made, then those keys seal on
        let cp = v1_on(Some(&chain[9]), 10, &forged, &old, Some(&old[0]));
        let mut sc = SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
        assert_eq!(sc.check(&cp), Ok(false), "a list of outsiders is unchecked");
        let next = v1(Some(&cp), 11, &forged, Some(&forged[0]));
        assert!(
            sc.check(&next).is_err(),
            "the continuation is not sealed ok"
        );
        // nor by listing only itself (or itself twice) from a larger old list
        for list in [vec![old[0].clone()], vec![old[0].clone(), old[0].clone()]] {
            let cp = v1_on(Some(&chain[9]), 10, &list, &old, Some(&old[0]));
            let mut sc =
                SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
            assert_eq!(sc.check(&cp), Ok(false));
        }
    }

    #[test]
    fn v1_checkpoint_sealed_by_a_creator_it_lists_itself_is_unchecked() {
        let old = keys(1..=3);
        let outsider = keys(9..=9);
        let chain = v1_chain(&old, 9);
        let mut sc = SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
        // the checkpoint lists only the outsider, who seals it with the difficulty of its place
        let cp = v1_on(Some(&chain[9]), 10, &outsider, &old, Some(&outsider[0]));
        assert_eq!(
            sc.check(&cp),
            Ok(false),
            "a self-vouching list is not trusted"
        );
        // it was not accepted: the outsider's next block has no accepted parent
        let next = v1(Some(&cp), 11, &outsider, Some(&outsider[0]));
        assert!(sc.check(&next).is_err());
    }

    /// One key of the old epoch seals a checkpoint that lists only keys it made; those keys then
    /// seal the next epoch. The checkpoint is unchecked, so the continuation is never `Ok(true)`.
    #[test]
    fn v1_checkpoint_by_one_old_masternode_listing_only_outsiders_is_unchecked() {
        let old = keys(1..=3);
        let forged = keys(9..=11);
        let chain = v1_chain(&old, 9);
        let mut sc = SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
        let cp = v1_on(Some(&chain[9]), 10, &forged, &old, Some(&old[0]));
        assert_eq!(
            sc.check(&cp),
            Ok(false),
            "a list only the checkpoint vouches for"
        );
        let mut parent = cp;
        for n in 11..=13 {
            let who = usize::try_from(n - 11).unwrap_or(0) % forged.len();
            let next = v1(Some(&parent), n, &forged, Some(&forged[who]));
            assert!(sc.check(&next).is_err(), "block {n} has no accepted parent");
            parent = next;
        }
        // a subset of the old list still gains a key: one old masternode alone
        let mut sc = SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
        let alone = v1_on(Some(&chain[9]), 10, &old[..1], &old, Some(&old[0]));
        assert_eq!(sc.check(&alone), Ok(false), "a narrowed list");
        // a list padded with the same old masternode is not the old set
        let mut sc = SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
        let padded = [key(1), key(1), key(1)];
        let padded_cp = v1_on(Some(&chain[9]), 10, &padded, &old, Some(&old[0]));
        assert_eq!(
            sc.check(&padded_cp),
            Ok(false),
            "a list padded with duplicates"
        );
    }

    /// A switch checkpoint that keeps fewer than the floor must not install the V2 light client
    /// or make that list the V2 quorum set; one that keeps exactly the floor does, and that list
    /// is the V2 set.
    #[test]
    fn v1_switch_checkpoint_below_the_floor_does_not_seed_the_v2_quorum() {
        let old = keys(1..=6);
        let chain = v1_chain(&old, 19);
        // three of six is below the floor of four: the switch is unchecked and V2 is not installed
        let mut sc = SealChain::start(&spec(true), &chain[19], &fetcher(&chain)).expect("start");
        let below = v1_on(Some(&chain[19]), SWITCH, &old[..3], &old, Some(&old[0]));
        assert_eq!(
            sc.check(&below),
            Ok(false),
            "three of six is below the floor"
        );
        assert!(matches!(sc.state, State::V1 { .. }), "V2 was not installed");
        let next = v1(Some(&below), SWITCH + 1, &old[..3], Some(&old[1]));
        assert!(
            sc.check(&next).is_err(),
            "the continuation has no accepted parent"
        );

        // four of six is the floor: the switch is accepted and the V2 quorum is those four keys
        let mut sc = SealChain::start(&spec(true), &chain[19], &fetcher(&chain)).expect("start");
        let listed = &old[..4];
        let at = v1_on(Some(&chain[19]), SWITCH, listed, &old, Some(&old[0]));
        assert_eq!(sc.check(&at), Ok(true), "four of six is the floor");
        assert!(matches!(sc.state, State::V2(_)), "V2 was installed");
        let list = addrs(listed);
        let leader1 = listed
            .iter()
            .find(|k| addr(k) == leader(1, EPOCH, &list).expect("leader"))
            .expect("key");
        let mut first = v2_block(&at, 0, 1, &[], listed, Some(leader1));
        first.validators = list.iter().flat_map(|x| x.0).collect::<Vec<u8>>().into();
        first.validator = sign(leader1, &first.v2_sig_hash());
        sc.check(&first).expect("the leader of the narrowed list");
        let leader2 = listed
            .iter()
            .find(|k| addr(k) == leader(2, EPOCH, &list).expect("leader"))
            .expect("key");
        // three signatures of four is a quorum of this list, not of the six the epoch started with
        let good = v2_block(&first, 1, 2, &listed[..3], listed, Some(leader2));
        assert!(sc.check(&good).expect("a quorum of the narrowed list"));
    }

    /// A refused checkpoint must not change the floor, the current list, the tip,
    /// the last creator, or the rest of the checker.
    #[test]
    fn v1_refused_checkpoint_leaves_the_state_unchanged() {
        let old = keys(1..=6);
        let chain = v1_chain(&old, 9);
        let mut sc = SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
        let before = v1_state(&sc);
        let cp = v1_on(Some(&chain[9]), 10, &old[..2], &old, Some(&old[0]));
        assert_eq!(sc.check(&cp), Ok(false), "two of six is below the floor");
        assert_eq!(v1_state(&sc), before, "nothing in the checker moved");
        // the next header is still judged from the same state
        let ok = v1_on(Some(&chain[9]), 10, &old, &old, Some(&old[0]));
        assert_eq!(sc.check(&ok), Ok(true), "the old list still applies");
    }

    type V1StateSnapshot = (
        Vec<Address>,
        (u64, B256),
        Option<Address>,
        usize,
        bool,
        Vec<(u64, B256)>,
    );

    fn v1_state(sc: &SealChain) -> V1StateSnapshot {
        match &sc.state {
            State::V1 {
                masternodes,
                tip,
                creator,
                floor,
            } => (
                masternodes.clone(),
                *tip,
                *creator,
                *floor,
                sc.pool.is_some(),
                sc.gap_roots.clone(),
            ),
            State::V2(_) => panic!("expected a V1 state"),
        }
    }

    /// The honest control: a checkpoint that lists the old epoch's masternodes, in another order,
    /// is accepted and the next epoch goes on with it.
    #[test]
    fn v1_checkpoint_with_the_old_masternodes_is_accepted() {
        let old = keys(1..=3);
        let chain = v1_chain(&old, 9);
        let mut sc = SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
        let reordered = [key(3), key(1), key(2)];
        let cp = v1_on(Some(&chain[9]), 10, &reordered, &old, Some(&old[0]));
        assert_eq!(sc.check(&cp), Ok(true));
        let next = v1(Some(&cp), 11, &reordered, Some(&reordered[0]));
        assert_eq!(sc.check(&next), Ok(true));
    }

    #[test]
    fn walk_back_refuses_a_chain_that_does_not_link() {
        let a = keys(1..=3);
        let mut chain = v1_chain(&a, 5);
        // block 2 is replaced by a different one: block 3's parent no longer matches
        chain[2] = v1(Some(&chain[1]), 2, &a, Some(&a[2]));
        let e = SealChain::start(&spec(false), &chain[5], &fetcher(&chain)).err();
        assert!(e.is_some_and(|e| e.contains("does not link")));
    }

    #[test]
    fn refuses_chains_without_xdpos_seals() {
        let a = keys(1..=1);
        let chain = v1_chain(&a, 1);
        let mut eth = spec(false);
        eth.ethereum_rules = true;
        assert!(SealChain::start(&eth, &chain[1], &fetcher(&chain)).is_err());
    }

    fn v2_block(
        parent: &Header,
        parent_round: u64,
        round: u64,
        voters: &[SigningKey],
        epoch_keys: &[SigningKey],
        seal_with: Option<&SigningKey>,
    ) -> Header {
        v2_block_gap(
            parent,
            parent_round,
            round,
            voters,
            epoch_keys,
            seal_with,
            SWITCH - SWITCH % EPOCH - 5,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn v2_block_gap(
        parent: &Header,
        parent_round: u64,
        round: u64,
        voters: &[SigningKey],
        epoch_keys: &[SigningKey],
        seal_with: Option<&SigningKey>,
        gap_number: u64,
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
            ..Header::default()
        };
        h.validator = seal_with.map_or_else(Bytes::new, |k| sign(k, &h.v2_sig_hash()));
        h
    }

    /// V1 blocks up to the switch block 20 (a checkpoint with list `a`, sealed by `a[0]`).
    fn through_switch(a: &[SigningKey]) -> Vec<Header> {
        v1_chain(a, SWITCH)
    }

    #[test]
    fn v1_to_v2_checks_the_leader_and_the_certificate() {
        let a = keys(1..=3);
        let chain = through_switch(&a);
        let mut sc = SealChain::start(&spec(true), &chain[18], &fetcher(&chain)).expect("start");
        sc.check(&chain[19]).expect("V1 block");
        sc.check(&chain[20]).expect("the switch block");
        let list = addrs(&a);
        let leader1 = a
            .iter()
            .find(|k| addr(k) == leader(1, EPOCH, &list).expect("leader"))
            .expect("key");
        // the first V2 block is an epoch switch listing `a` again; build it with its validators
        let mut first = v2_block(&chain[20], 0, 1, &[], &a, Some(leader1));
        first.validators = list.iter().flat_map(|x| x.0).collect::<Vec<u8>>().into();
        first.validator = sign(leader1, &first.v2_sig_hash());
        // forged: right link, signed by an outsider
        let mut forged = first.clone();
        forged.validator = sign(&key(9), &forged.v2_sig_hash());
        let e = sc.check(&forged).expect_err("forged");
        assert!(e.contains("leader of round 1"), "{e}");
        // unsigned: right link, no signature
        let mut unsigned = first.clone();
        unsigned.validator = Bytes::new();
        let e = sc.check(&unsigned).expect_err("unsigned");
        assert!(e.contains("signature of 0 bytes"), "{e}");
        sc.check(&first).expect("the leader's block");
        // a certificate without signatures from a quorum
        let leader2 = a
            .iter()
            .find(|k| addr(k) == leader(2, EPOCH, &list).expect("leader"))
            .expect("key");
        let weak = v2_block(&first, 1, 2, &[], &a, Some(leader2));
        let e = sc.check(&weak).expect_err("weak");
        assert!(e.contains("quorum certificate"), "{e}");
        let good = v2_block(&first, 1, 2, &a, &a, Some(leader2));
        assert!(sc.check(&good).expect("quorum certificate"));
        // an epoch switch listing an outsider, sealed by it as its own leader: not checkable
        let out = [key(9)];
        let mut switch = v2_block(&good, 2, EPOCH, &a, &out, Some(&out[0]));
        switch.validators = addr(&out[0]).0.to_vec().into();
        switch.validator = sign(&out[0], &switch.v2_sig_hash());
        assert_eq!(sc.check(&switch), Ok(false));
    }

    #[test]
    fn v2_anchor_walks_back_to_the_epoch_switch() {
        let a = keys(1..=3);
        let chain = through_switch(&a);
        let list = addrs(&a);
        let leader1 = a
            .iter()
            .find(|k| addr(k) == leader(1, EPOCH, &list).expect("leader"))
            .expect("key");
        let mut first = v2_block(&chain[20], 0, 1, &[], &a, Some(leader1));
        first.validators = list.iter().flat_map(|x| x.0).collect::<Vec<u8>>().into();
        first.validator = sign(leader1, &first.v2_sig_hash());
        let leader2 = a
            .iter()
            .find(|k| addr(k) == leader(2, EPOCH, &list).expect("leader"))
            .expect("key");
        let second = v2_block(&first, 1, 2, &a, &a, Some(leader2));
        let mut all = chain.clone();
        all.push(first);
        all.push(second.clone());
        // anchor inside the epoch: the walk back reaches the switch header (block 21 opens it)
        let mut sc = SealChain::start(&spec(true), &second, &fetcher(&all)).expect("start");
        let leader3 = a
            .iter()
            .find(|k| addr(k) == leader(3, EPOCH, &list).expect("leader"))
            .expect("key");
        let third = v2_block(&second, 2, 3, &a, &a, Some(leader3));
        sc.check(&third).expect("third");
        let mut forged = v2_block(&second, 2, 3, &a, &a, Some(&key(9)));
        forged.validator = sign(&key(9), &forged.v2_sig_hash());
        assert!(SealChain::start(&spec(true), &second, &fetcher(&all))
            .expect("restart")
            .check(&forged)
            .is_err());
    }

    /// With a pool source, an epoch switch is checked against the pool proven at its gap
    /// block (the source gets that block's state root) minus the header's penalties; without one
    /// it stays unchecked, and a forged list is refused.
    #[test]
    fn v2_switch_is_checked_against_the_pool_of_its_gap_block() {
        let a = keys(1..=3);
        let (b, x) = (keys(4..=6), keys(7..=7));
        let chain = through_switch(&a);
        let list = addrs(&a);
        let lead = |ks: &[SigningKey], r: u64| -> SigningKey {
            let l = leader(r, EPOCH, &addrs(ks)).expect("leader");
            ks.iter().find(|k| addr(k) == l).expect("key").clone()
        };
        let mut first = v2_block(&chain[20], 0, 1, &[], &a, None);
        first.validators = list.iter().flat_map(|x| x.0).collect::<Vec<u8>>().into();
        // x was penalised at the switch before, so the next one may penalise it again
        first.penalties = addr(&x[0]).0.to_vec().into();
        first.validator = sign(&lead(&a, 1), &first.v2_sig_hash());
        // blocks 22..=29, rounds 2..=9; block 25 is the gap block of the switch at block 30
        let mut v2 = vec![first];
        for r in 2..=9u64 {
            let p = v2.last().expect("parent");
            let mut h = v2_block(p, r - 1, r, &a, &a, None);
            h.state_root = keccak256(r.to_be_bytes());
            h.validator = sign(&lead(&a, r), &h.v2_sig_hash());
            v2.push(h);
        }
        let gap = v2.iter().find(|h| h.number == 25).expect("gap").clone();
        let switch_with = |ks: &[SigningKey], penalised: &[SigningKey]| {
            let mut s = v2_block(v2.last().expect("tip"), 9, EPOCH, &a, ks, None);
            s.validators = addrs(ks)
                .iter()
                .flat_map(|x| x.0)
                .collect::<Vec<u8>>()
                .into();
            s.penalties = addrs(penalised)
                .iter()
                .flat_map(|x| x.0)
                .collect::<Vec<u8>>()
                .into();
            s.validator = sign(&lead(ks, EPOCH), &s.v2_sig_hash());
            s
        };
        let run = |pool: Option<PoolSource>| {
            let mut sc =
                SealChain::start(&spec(true), &chain[18], &fetcher(&chain)).expect("start");
            if let Some(p) = pool {
                sc = sc.derive_pool(p);
            }
            sc.check(&chain[19]).expect("V1");
            sc.check(&chain[20]).expect("switch block");
            for h in &v2 {
                assert!(sc.check(h).expect("V2 block"));
            }
            sc
        };
        let switch = switch_with(&b, &x);
        assert_eq!(run(None).check(&switch), Ok(false));
        let pool: Vec<Address> = addrs(&x).into_iter().chain(addrs(&b)).collect();
        let source = |want: B256, pool: Vec<Address>| -> PoolSource {
            Box::new(move |g, root| {
                assert_eq!((g, root), (25, want));
                Ok(pool.clone())
            })
        };
        assert_eq!(
            run(Some(source(gap.state_root, pool.clone()))).check(&switch),
            Ok(true)
        );
        // from an anchor inside the epoch, the walk back gives the blocks mined since its switch
        let all: Vec<Header> = chain.iter().chain(&v2).cloned().collect();
        let mut sc = SealChain::start(&spec(true), &v2[2], &fetcher(&all))
            .expect("start")
            .derive_pool(source(gap.state_root, pool.clone()));
        for h in &v2[3..] {
            assert!(sc.check(h).expect("V2 block"));
        }
        assert_eq!(sc.check(&switch), Ok(true));
        // penalising a masternode that mined in the epoch is refused
        let e = run(Some(source(gap.state_root, pool.clone())))
            .check(&switch_with(&b, &[x[0].clone(), a[0].clone()]))
            .expect_err("active masternode penalised");
        assert!(e.contains("who mined"), "{e}");
        let out = [key(9)];
        assert!(run(Some(source(gap.state_root, pool)))
            .check(&switch_with(&out, &[]))
            .is_err());
    }

    /// Switches that sit above the gap offset (Apothem: block % epoch near 770, gap 450) leave the
    /// gap block of the first switch after an anchor behind the anchor: the walk back seeds it.
    #[test]
    fn v2_switches_after_an_anchor_have_their_gap_blocks_seeded() {
        let a = keys(1..=3);
        let list = addrs(&a);
        let mut all = through_switch(&a);
        // rounds skip two before block 28, so the switches fall at blocks 28, 38, 48, 58 (offset 8 above the gap 5)
        let round = |n: u64| if n <= 27 { n - 20 } else { n - 18 };
        let mut gap_number = 15;
        for n in 21..=59u64 {
            let (r, parent) = (round(n), all.last().expect("parent").clone());
            let pr = if n == 21 { 0 } else { round(n - 1) };
            let who = leader(r, EPOCH, &list).expect("leader");
            let k = a.iter().find(|k| addr(k) == who).expect("key");
            let voters = if n == 21 { &[][..] } else { &a[..] };
            let mut h = v2_block_gap(&parent, pr, r, voters, &a, Some(k), gap_number);
            if n == 21 || r % EPOCH == 0 {
                h.validators = list.iter().flat_map(|x| x.0).collect::<Vec<u8>>().into();
                h.validator = sign(k, &h.v2_sig_hash());
                if n != 21 {
                    gap_number = n - n % EPOCH - 5;
                }
            }
            all.push(h);
        }
        for (anchor, switches) in [(22usize, 4), (30, 3)] {
            let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
            let log = seen.clone();
            let (pool, roots) = (list.clone(), all.clone());
            let source: PoolSource = Box::new(move |g, root| {
                assert_eq!(root, roots[usize::try_from(g).expect("small")].state_root);
                log.borrow_mut().push(g);
                Ok(pool.clone())
            });
            let mut sc = SealChain::start(&spec(true), &all[anchor], &fetcher(&all))
                .expect("start")
                .derive_pool(source);
            for h in &all[anchor + 1..] {
                assert_eq!(sc.check(h), Ok(true), "block {}", h.number);
            }
            assert_eq!(seen.borrow().len(), switches);
        }
    }
}
