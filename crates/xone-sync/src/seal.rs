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
//!   lists the masternodes a re-election gives, so one masternode of the old epoch can seal a
//!   checkpoint with any list, the same trust V1 gives that masternode for any block it seals.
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
    v2::epoch_switch,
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
    },
    V2(Box<Light>),
}

/// Follows headers in block order from the anchor and checks each one's seal.
pub struct SealChain {
    spec: ChainSpec,
    epoch: u64,
    state: State,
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
                    .chunks_exact(20)
                    .map(Address::from_slice)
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
        let (opener, masternodes) = loop {
            if let Some(list) = epoch_opened_by(spec, &cur)? {
                break (cur.number, list);
            }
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
            State::V2(Box::new(light))
        } else {
            let creator = (anchor.number != 0)
                .then(|| anchor.v1_signer())
                .transpose()
                .map_err(|e| format!("the anchor has no valid seal: {e}"))?;
            State::V1 {
                masternodes,
                tip: (anchor.number, anchor.hash()),
                creator,
            }
        };
        Ok(Self {
            spec: spec.clone(),
            epoch,
            state,
        })
    }

    /// Checks `h`, whose parent must be the last header accepted: `Ok(true)` when it is sealed,
    /// `Ok(false)` when it is a V2 epoch switch whose list cannot be verified or a V1 checkpoint
    /// sealed by a creator outside the old epoch's list. A refused or
    /// unverified header is not accepted, so the headers after it cannot be checked.
    pub fn check(&mut self, h: &Header) -> Result<bool, String> {
        match &mut self.state {
            State::V2(light) => match light.apply_header(h.clone()) {
                Ok(()) => Ok(true),
                Err(LightError::UnverifiedEpochSwitch(_)) => Ok(false),
                Err(e) => Err(e.to_string()),
            },
            State::V1 {
                masternodes,
                tip,
                creator,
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
                Ok(true)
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
    fn v1_checkpoint_rotates_the_masternodes() {
        let old = keys(1..=3);
        let new = keys(4..=6);
        let chain = v1_chain(&old, 9);
        let mut sc = SealChain::start(&spec(false), &chain[9], &fetcher(&chain)).expect("start");
        // the checkpoint lists the new set; the old set seals it
        let cp = v1_on(Some(&chain[9]), 10, &new, &old, Some(&old[0]));
        sc.check(&cp).expect("checkpoint");
        // the old set no longer seals; the new one does (the turn is read on the new list now)
        let stale = v1(Some(&cp), 11, &new, Some(&old[1]));
        assert!(sc.check(&stale).is_err());
        let ok = v1(Some(&cp), 11, &new, Some(&new[0]));
        sc.check(&ok).expect("new masternode");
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
        let mut qc = QuorumCert {
            proposed_block_info: BlockInfo {
                hash: parent.hash(),
                round: parent_round,
                number: parent.number,
            },
            signatures: vec![],
            gap_number: SWITCH - SWITCH % EPOCH - 5,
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
}
