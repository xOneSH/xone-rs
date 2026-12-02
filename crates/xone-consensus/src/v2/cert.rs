//! Quorum and timeout certificates: which signatures count and how many are enough.
//!
//! geth `recoverUniqueSigners` (`engine_v2/utils.go:131-250`; `hasLowS` `:86`, the member check `:210`, byte-duplicate skip `:221`): every signature must recover, be in
//! low-S form and come from a masternode of the epoch, or the whole certificate is refused. Two
//! signatures that recover the same address count once (F-2026-19525: one key can make any number
//! of distinct valid signatures). The threshold gate is a float comparison,
//! `float64(unique) < float64(len(masternodes)) * certThreshold` (`utils.go:373`, `timeout.go:436`),
//! of the config at the round of the certificate.

use std::collections::{BTreeMap, BTreeSet};

use alloy_primitives::{keccak256, Address, Bytes, B256};
use alloy_rlp::RlpEncodable;
use xone_primitives::{ecrecover, BlockInfo, QuorumCert, TimeoutCert};

use super::Error;

/// geth `types.VoteForSign`: what a QC signature signs (`core/types/consensus_v2.go:228`).
#[derive(RlpEncodable)]
struct VoteForSign<'a> {
    proposed_block_info: &'a BlockInfo,
    gap_number: u64,
}

/// geth `types.TimeoutForSign` (`core/types/consensus_v2.go:239`).
#[derive(RlpEncodable)]
struct TimeoutForSign {
    round: u64,
    gap_number: u64,
}

/// geth `VoteSigHash` (`core/types/consensus_v2.go:233`): what a vote of `info` in the epoch of `gap` signs.
pub fn vote_digest(info: &BlockInfo, gap: u64) -> B256 {
    keccak256(alloy_rlp::encode(VoteForSign {
        proposed_block_info: info,
        gap_number: gap,
    }))
}

/// geth `TimeoutSigHash` (`core/types/consensus_v2.go:244`).
pub fn timeout_digest(round: u64, gap: u64) -> B256 {
    keccak256(alloy_rlp::encode(TimeoutForSign {
        round,
        gap_number: gap,
    }))
}

pub fn qc_digest(qc: &QuorumCert) -> B256 {
    vote_digest(&qc.proposed_block_info, qc.gap_number)
}

pub fn tc_digest(tc: &TimeoutCert) -> B256 {
    timeout_digest(tc.round, tc.gap_number)
}

/// How a signature becomes a signer. Production is [`Secp`]. The simulator (`sim/`) swaps in a hash
/// stand-in so that 10,000 seeds of many validators do not spend their time in ECDSA; every rule above
/// this seam is the real code.
pub trait Scheme {
    fn recover(&self, digest: &B256, sig: &[u8]) -> Result<Address, Error>;
}

/// geth `verifyMsgSignature` and `hasLowS`: secp256k1 recovery, then the low-S form.
#[derive(Debug, Clone, Copy, Default)]
pub struct Secp;

impl Scheme for Secp {
    fn recover(&self, digest: &B256, sig: &[u8]) -> Result<Address, Error> {
        let who = ecrecover(digest, sig).map_err(|_| Error::SignatureUnrecoverable)?;
        if !low_s(sig) {
            return Err(Error::SignatureHighS);
        }
        Ok(who)
    }
}

pub fn unique_signers_with<S: Scheme + ?Sized>(
    scheme: &S,
    digest: &B256,
    signatures: &[Bytes],
    masternodes: &[Address],
) -> Result<BTreeSet<Address>, Error> {
    let mut seen = BTreeSet::new();
    let mut signers = BTreeSet::new();
    for sig in signatures {
        if !seen.insert(sig) {
            continue;
        }
        let who = scheme.recover(digest, sig)?;
        if !masternodes.contains(&who) {
            return Err(Error::SignerNotMasternode(who));
        }
        signers.insert(who);
    }
    Ok(signers)
}

/// geth `hasLowS` (`utils.go:86-101`): `s` is at most half the curve order.
pub(crate) fn low_s(sig: &[u8]) -> bool {
    use k256::ecdsa::Signature;
    sig.get(..64)
        .and_then(|rs| Signature::from_slice(rs).ok())
        .is_some_and(|s| s.normalize_s().is_none())
}

/// The smallest signer count that passes `float64(count) < float64(n) * threshold`.
pub fn min_signers(masternodes: usize, threshold: f64) -> Result<usize, Error> {
    let n = u32::try_from(masternodes).map_err(|_| Error::TooMany(masternodes))?;
    let need = f64::from(n) * threshold;
    let mut k: u32 = 0;
    // past `n` no count can pass, so the search stops there
    while k <= n && f64::from(k) < need {
        k += 1;
    }
    usize::try_from(k).map_err(|_| Error::TooMany(masternodes))
}

fn check(unique: usize, masternodes: usize, threshold: f64) -> Result<(), Error> {
    let required = min_signers(masternodes, threshold)?;
    if unique < required {
        return Err(Error::BelowThreshold {
            unique,
            required,
            masternodes,
        });
    }
    Ok(())
}

/// geth `verifyQC` signature part (`utils.go:315`, threshold gate `:373`). `masternodes` are those of the epoch of the
/// QC's block, `threshold` the `certificateThreshold` of the config at the QC's round. A QC of round
/// 0 (the V2 switch block) passes the threshold with no signature, but every signature it carries
/// must still be valid. Gap number and block info are checked by the caller (header verifier).
pub fn verify_qc(qc: &QuorumCert, masternodes: &[Address], threshold: f64) -> Result<(), Error> {
    if masternodes.is_empty() {
        return Err(Error::NoMasternodes);
    }
    verify_qc_with(
        &Recovered::new(&qc_digest(qc), &qc.signatures, masternodes),
        qc,
        masternodes,
        threshold,
    )
}

/// [`Secp`] with the distinct signatures of one certificate recovered up front on worker threads, as
/// geth's `recoverUniqueSigners` does (`engine_v2/utils.go:147-150`). The checks then read the results
/// in signature order, so a certificate passes or fails with the error of the sequential loop.
///
/// The recovery goes in batches, in signature order, and stops after the first batch that holds a
/// signature that cannot be recovered or whose signer is not in `masternodes`: the certificate is then
/// refused whatever follows, so the rest is never recovered. A certificate full of bad signatures
/// costs one batch, not one recovery per signature (CertiK P3, signature bomb). A signature that was not
/// recovered here is recovered by the sequential loop when it reads it, so the verdict and the error
/// are those of the sequential loop in every case. A valid certificate is recovered in full.
struct Recovered<'a>(BTreeMap<&'a [u8], Result<Address, Error>>);

/// Signatures recovered per worker in one batch.
const BATCH_PER_WORKER: usize = 4;

impl<'a> Recovered<'a> {
    fn new(digest: &B256, signatures: &'a [Bytes], masternodes: &[Address]) -> Self {
        let mut seen = BTreeSet::new();
        let distinct: Vec<&[u8]> = signatures
            .iter()
            .map(|s| &s[..])
            .filter(|s| seen.insert(*s))
            .collect();
        let workers = xone_primitives::cpus::cpus().clamp(1, distinct.len().max(1));
        let mut out = BTreeMap::new();
        for batch in distinct.chunks(workers * BATCH_PER_WORKER) {
            let chunk = batch.len().div_ceil(workers).max(1);
            let done: Vec<(&[u8], Result<Address, Error>)> = std::thread::scope(|s| {
                let parts: Vec<_> = batch
                    .chunks(chunk)
                    .map(|part| {
                        s.spawn(move || {
                            part.iter()
                                .map(|sig| (*sig, Secp.recover(digest, sig)))
                                .collect::<Vec<_>>()
                        })
                    })
                    .collect();
                parts
                    .into_iter()
                    .flat_map(|p| p.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                    .collect()
            });
            let bad = done
                .iter()
                .any(|(_, r)| r.as_ref().map_or(true, |who| !masternodes.contains(who)));
            out.extend(done);
            if bad {
                break;
            }
        }
        Self(out)
    }
}

impl Scheme for Recovered<'_> {
    fn recover(&self, digest: &B256, sig: &[u8]) -> Result<Address, Error> {
        match self.0.get(sig) {
            Some(r) => r.clone(),
            None => Secp.recover(digest, sig),
        }
    }
}

pub fn verify_qc_with<S: Scheme + ?Sized>(
    scheme: &S,
    qc: &QuorumCert,
    masternodes: &[Address],
    threshold: f64,
) -> Result<(), Error> {
    if masternodes.is_empty() {
        return Err(Error::NoMasternodes);
    }
    let signers = unique_signers_with(scheme, &qc_digest(qc), &qc.signatures, masternodes)?;
    if qc.proposed_block_info.round > 0 {
        check(signers.len(), masternodes.len(), threshold)?;
    }
    Ok(())
}

/// What `verifyTC` reads besides the certificate.
#[derive(Debug, Clone, Copy)]
pub struct TcContext<'a> {
    /// Candidates of the gap snapshot at `tc.gap_number`: only a sanity check, but an empty snapshot
    /// refuses the TC (`timeout.go:383-394`).
    pub snapshot_candidates: usize,
    /// Masternodes of the epoch that holds the TC's round (geth `getTCEpochInfo`, `timeout.go:335`).
    pub masternodes: &'a [Address],
    /// `certificateThreshold` of the config at the TC's round.
    pub threshold: f64,
}

/// geth `verifyTC` (`timeout.go:373-465`, gate `:436`). There is no round-0 exemption: a TC with no signatures
/// fails the threshold.
pub fn verify_tc(tc: &TimeoutCert, ctx: &TcContext<'_>) -> Result<(), Error> {
    verify_tc_with(&Secp, tc, ctx)
}

pub fn verify_tc_with<S: Scheme + ?Sized>(
    scheme: &S,
    tc: &TimeoutCert,
    ctx: &TcContext<'_>,
) -> Result<(), Error> {
    if ctx.snapshot_candidates == 0 {
        return Err(Error::SnapshotEmpty);
    }
    if ctx.masternodes.is_empty() {
        return Err(Error::NoMasternodes);
    }
    let signers = unique_signers_with(scheme, &tc_digest(tc), &tc.signatures, ctx.masternodes)?;
    check(signers.len(), ctx.masternodes.len(), ctx.threshold)
}

/// geth `isBlankTC` (`utils.go:739`): the bootstrap TC a node holds before any timeout, round 0 and
/// no signature. The gap number is not looked at.
pub fn is_blank_tc(tc: &TimeoutCert) -> bool {
    tc.round == 0 && tc.signatures.is_empty()
}

/// The TC of a SyncInfo, `VerifySyncInfoMessage` (`utils.go:672-733`, blank TC `:714`): the blank bootstrap TC passes
/// unverified, every other TC goes through [`verify_tc`]. This is the only place geth accepts it.
pub fn verify_sync_info_tc(tc: &TimeoutCert, ctx: &TcContext<'_>) -> Result<(), Error> {
    verify_sync_info_tc_with(&Secp, tc, ctx)
}

pub fn verify_sync_info_tc_with<S: Scheme + ?Sized>(
    scheme: &S,
    tc: &TimeoutCert,
    ctx: &TcContext<'_>,
) -> Result<(), Error> {
    if is_blank_tc(tc) {
        return Ok(());
    }
    verify_tc_with(scheme, tc, ctx)
}

/// geth `rlp.DecodeBytes` into a TC: exactly one value, canonical integers, no extra element.
pub fn decode_tc(bytes: &[u8]) -> Result<TimeoutCert, Error> {
    Ok(alloy_rlp::decode_exact(bytes)?)
}

pub fn decode_qc(bytes: &[u8]) -> Result<QuorumCert, Error> {
    Ok(alloy_rlp::decode_exact(bytes)?)
}

#[cfg(test)]
mod tests {
    use k256::ecdsa::SigningKey;

    use super::*;

    fn key(n: u16) -> SigningKey {
        SigningKey::from_slice(&keccak256([b'c', n.to_be_bytes()[0], n.to_be_bytes()[1]])[..])
            .unwrap()
    }

    fn who(k: &SigningKey) -> Address {
        let point = k.verifying_key().to_encoded_point(false);
        Address::from_slice(&keccak256(&point.as_bytes()[1..])[12..])
    }

    fn sign(k: &SigningKey, digest: &B256) -> Bytes {
        let (sig, id) = k.sign_prehash_recoverable(digest.as_slice()).unwrap();
        let mut b = sig.to_bytes().to_vec();
        b.push(id.to_byte());
        b.into()
    }

    fn qc_of(sigs: Vec<Bytes>) -> QuorumCert {
        QuorumCert {
            proposed_block_info: BlockInfo {
                hash: B256::repeat_byte(9),
                round: 5,
                number: 50,
            },
            signatures: sigs,
            gap_number: 0,
        }
    }

    fn batch() -> usize {
        xone_primitives::cpus::cpus() * BATCH_PER_WORKER
    }

    /// CertiK P3: a certificate full of signatures of keys outside the epoch costs one batch of
    /// recoveries, not one per signature.
    #[test]
    fn a_certificate_of_bad_signatures_is_recovered_one_batch_deep() {
        let members: Vec<_> = (0..4).map(key).collect();
        let list: Vec<Address> = members.iter().map(who).collect();
        let mut qc = qc_of(vec![]);
        let digest = qc_digest(&qc);
        // 2,000 distinct valid signatures of keys that are not masternodes
        qc.signatures = (100..2100).map(|n| sign(&key(n), &digest)).collect();
        let r = Recovered::new(&digest, &qc.signatures, &list);
        assert!(
            r.0.len() <= batch().max(1) + batch(),
            "{} recovered",
            r.0.len()
        );
        assert!(matches!(
            verify_qc(&qc, &list, 0.667),
            Err(Error::SignerNotMasternode(_))
        ));
        // unrecoverable signatures stop it the same way
        qc.signatures = (0..2000u16)
            .map(|n| Bytes::from(vec![u8::try_from(n % 251).unwrap(); 65]))
            .collect();
        let r = Recovered::new(&digest, &qc.signatures, &list);
        assert!(r.0.len() <= batch(), "{} recovered", r.0.len());
        assert!(verify_qc(&qc, &list, 0.667).is_err());
    }

    /// The early stop changes no verdict: the error is the one of the sequential loop, wherever the bad
    /// signature sits, and a valid certificate is recovered in full.
    #[test]
    fn the_early_stop_keeps_the_verdict_of_the_sequential_loop() {
        let members: Vec<_> = (0..40).map(key).collect();
        let list: Vec<Address> = members.iter().map(who).collect();
        let outsider = key(999);
        let digest = qc_digest(&qc_of(vec![]));
        let good: Vec<Bytes> = members.iter().map(|k| sign(k, &digest)).collect();
        let bad_sig = Bytes::from(vec![1u8; 65]);
        let outside = sign(&outsider, &digest);
        let mut cases: Vec<Vec<Bytes>> = vec![good.clone(), vec![], good[..10].to_vec()];
        for at in [0, 1, 7, 8, 20, 39, 40] {
            for bad in [&bad_sig, &outside] {
                let mut v = good.clone();
                v.insert(at.min(v.len()), bad.clone());
                cases.push(v);
            }
        }
        let mut dup = good.clone();
        dup.extend(good.iter().cloned());
        cases.push(dup);
        for sigs in cases {
            let qc = qc_of(sigs);
            for threshold in [0.667, 1.0] {
                let want = verify_qc_with(&Secp, &qc, &list, threshold);
                assert_eq!(
                    verify_qc(&qc, &list, threshold),
                    want,
                    "{} sigs",
                    qc.signatures.len()
                );
            }
        }
        let full = qc_of(good.clone());
        let r = Recovered::new(&qc_digest(&full), &full.signatures, &list);
        assert_eq!(
            r.0.len(),
            good.len(),
            "a valid certificate is recovered in full"
        );
    }

    fn tc_of(sigs: Vec<Bytes>) -> TimeoutCert {
        TimeoutCert {
            round: 7,
            signatures: sigs,
            gap_number: 450,
        }
    }

    /// Hacken F-2026-19596: a timeout certificate counts only the active masternodes of its round's epoch.
    /// A penalised key is in the gap snapshot's pool (`snapshot_candidates`) but not in `masternodes`: its
    /// signature fails the certificate, and it never makes up a missing one.
    #[test]
    fn audit_f19596_a_penalised_signer_does_not_count_toward_a_timeout_certificate() {
        let active: Vec<_> = (0..6).map(key).collect();
        let list: Vec<Address> = active.iter().map(who).collect();
        let penalised = key(60);
        let digest = tc_digest(&tc_of(vec![]));
        let ctx = TcContext {
            snapshot_candidates: 7, // the pool: six active and the penalised one
            masternodes: &list,
            threshold: 0.667,
        };
        let sig = |k: &SigningKey| sign(k, &digest);
        // six masternodes need five signatures (4.002)
        let five: Vec<_> = active[..5].iter().map(sig).collect();
        assert_eq!(verify_tc(&tc_of(five.clone()), &ctx), Ok(()));
        let four: Vec<_> = active[..4].iter().map(sig).collect();
        assert!(matches!(
            verify_tc(&tc_of(four.clone()), &ctx),
            Err(Error::BelowThreshold { .. })
        ));
        // the penalised key is not a fifth signature
        let mut with_penalised = four;
        with_penalised.push(sig(&penalised));
        assert!(matches!(
            verify_tc(&tc_of(with_penalised), &ctx),
            Err(Error::SignerNotMasternode(_))
        ));
        // and does not spoil a certificate that already has enough by being sent beside it
        let mut mixed = five;
        mixed.push(sig(&penalised));
        assert!(matches!(
            verify_tc(&tc_of(mixed), &ctx),
            Err(Error::SignerNotMasternode(_))
        ));
    }
}
