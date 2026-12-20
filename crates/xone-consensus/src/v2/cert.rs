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
use xone_primitives::{signer_cache, BlockInfo, QuorumCert, TimeoutCert};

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
    keccak256(vote_payload(info, gap))
}

/// `rlp(VoteForSign)`, the bytes [`vote_digest`] hashes.
pub fn vote_payload(info: &BlockInfo, gap: u64) -> Vec<u8> {
    alloy_rlp::encode(VoteForSign {
        proposed_block_info: info,
        gap_number: gap,
    })
}

/// geth `TimeoutSigHash` (`core/types/consensus_v2.go:244`).
pub fn timeout_digest(round: u64, gap: u64) -> B256 {
    keccak256(timeout_payload(round, gap))
}

/// `rlp(TimeoutForSign)`, the bytes [`timeout_digest`] hashes.
pub fn timeout_payload(round: u64, gap: u64) -> Vec<u8> {
    alloy_rlp::encode(TimeoutForSign {
        round,
        gap_number: gap,
    })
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

/// geth `verifyMsgSignature` and `hasLowS`: secp256k1 recovery, then the low-S form. The recovery goes
/// through `signer_cache` (keyed by the exact digest and signature), so QC signatures the sender
/// workers recovered ahead of import are lookups here; the low-S and membership checks still run.
#[derive(Debug, Clone, Copy, Default)]
pub struct Secp;

impl Scheme for Secp {
    fn recover(&self, digest: &B256, sig: &[u8]) -> Result<Address, Error> {
        let who = signer_cache::recover(digest, sig).map_err(|_| Error::SignatureUnrecoverable)?;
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
pub fn low_s(sig: &[u8]) -> bool {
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
        &Recovered::new(&Secp, true, &qc_digest(qc), &qc.signatures, masternodes),
        qc,
        masternodes,
        threshold,
    )
}

/// [`verify_qc_with`] with the signatures of `qc` checked up front by `scheme` on worker threads,
/// as [`verify_qc`] does for [`Secp`]. The signer cache is not read: it holds [`Secp`] results only.
pub fn verify_qc_batched<S: Scheme + Sync>(
    scheme: &S,
    qc: &QuorumCert,
    masternodes: &[Address],
    threshold: f64,
) -> Result<(), Error> {
    verify_qc_with(
        &Recovered::new(scheme, false, &qc_digest(qc), &qc.signatures, masternodes),
        qc,
        masternodes,
        threshold,
    )
}

/// A [`Scheme`] (production: [`Secp`]) with the distinct signatures of one certificate recovered up front on worker threads, as
/// geth's `recoverUniqueSigners` does (`engine_v2/utils.go:147-150`). The checks then read the results
/// in signature order, so a certificate passes or fails with the error of the sequential loop.
///
/// The recovery goes in batches, in signature order, and stops after the first batch that holds a
/// signature that cannot be recovered or whose signer is not in `masternodes`: the certificate is then
/// refused whatever follows, so the rest is never recovered. A certificate full of bad signatures
/// costs one batch, not one recovery per signature (CertiK P3, signature bomb). A signature that was not
/// recovered here is recovered by the sequential loop when it reads it, so the verdict and the error
/// are those of the sequential loop in every case. A valid certificate is recovered in full.
struct Recovered<'a, S> {
    scheme: &'a S,
    out: BTreeMap<&'a [u8], Result<Address, Error>>,
}

/// Signatures recovered per worker in one batch.
pub const BATCH_PER_WORKER: usize = 4;

type Resolved<'a> = (&'a [u8], Result<Address, Error>);

/// Splits a batch into the signatures the signer cache holds (resolved as [`Secp::recover`]
/// resolves them, the high-s check included) and the ones it does not.
fn split_cached<'a>(digest: &B256, batch: &[&'a [u8]]) -> (Vec<Resolved<'a>>, Vec<&'a [u8]>) {
    let (mut hits, mut misses) = (Vec::new(), Vec::new());
    for &sig in batch {
        match signer_cache::get(digest, sig) {
            Some(who) if low_s(sig) => hits.push((sig, Ok(who))),
            Some(_) => hits.push((sig, Err(Error::SignatureHighS))),
            None => misses.push(sig),
        }
    }
    (hits, misses)
}

impl<'a, S: Scheme + Sync> Recovered<'a, S> {
    /// `cached`: resolve signer-cache hits under the [`Secp`] rule (true only for [`Secp`]).
    fn new(
        scheme: &'a S,
        cached: bool,
        digest: &B256,
        signatures: &'a [Bytes],
        masternodes: &[Address],
    ) -> Self {
        let mut seen = BTreeSet::new();
        let distinct: Vec<&[u8]> = signatures
            .iter()
            .map(|s| &s[..])
            .filter(|s| seen.insert(*s))
            .collect();
        let workers = xone_primitives::cpus::cpus().clamp(1, distinct.len().max(1));
        let mut out = BTreeMap::new();
        for batch in distinct.chunks(workers * BATCH_PER_WORKER) {
            // Cache hits resolve here, under the `Secp` rule; only the misses need worker threads.
            let (mut done, misses) = if cached {
                split_cached(digest, batch)
            } else {
                (Vec::new(), batch.to_vec())
            };
            if !misses.is_empty() {
                let chunk = misses.len().div_ceil(workers).max(1);
                done.extend(std::thread::scope(|s| {
                    let parts: Vec<_> = misses
                        .chunks(chunk)
                        .map(|part| {
                            s.spawn(move || {
                                part.iter()
                                    .map(|sig| (*sig, scheme.recover(digest, sig)))
                                    .collect::<Vec<_>>()
                            })
                        })
                        .collect();
                    parts
                        .into_iter()
                        .flat_map(|p| p.join().unwrap_or_else(|e| std::panic::resume_unwind(e)))
                        .collect::<Vec<_>>()
                }));
            }
            let bad = done
                .iter()
                .any(|(_, r)| r.as_ref().map_or(true, |who| !masternodes.contains(who)));
            out.extend(done);
            if bad {
                break;
            }
        }
        Self { scheme, out }
    }
}

impl<S: Scheme> Scheme for Recovered<'_, S> {
    fn recover(&self, digest: &B256, sig: &[u8]) -> Result<Address, Error> {
        match self.out.get(sig) {
            Some(r) => r.clone(),
            None => self.scheme.recover(digest, sig),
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

    /// The high-s twin of a signature: `s` negated, the recovery id flipped (it recovers the same key).
    fn high_s(sig: &[u8]) -> Bytes {
        use k256::ecdsa::Signature;
        let s = Signature::from_slice(&sig[..64]).unwrap();
        let hi = Signature::from_scalars(*s.r(), -*s.s().as_ref()).unwrap();
        let mut b = hi.to_bytes().to_vec();
        b.push(sig[64] ^ 1);
        b.into()
    }

    /// A signature in the signer cache is resolved on the calling thread (no worker for it), with
    /// the verdict of `Secp`, a cached high-s signature included; only the misses are left over.
    #[test]
    fn cached_signatures_resolve_without_workers_and_keep_the_secp_verdict() {
        let digest = B256::repeat_byte(0x5c);
        let (a, b, c) = (key(7001), key(7002), key(7003));
        let (sa, sb, sc) = (sign(&a, &digest), sign(&b, &digest), sign(&c, &digest));
        let hs = high_s(&sign(&key(7004), &digest));
        assert!(!low_s(&hs));
        // warm a, b and the high-s signature; c stays cold
        for s in [&sa, &sb, &hs] {
            signer_cache::recover(&digest, s).unwrap();
        }
        let all: Vec<&[u8]> = vec![&hs, &sa, &sc, &sb];
        let (hits, misses) = split_cached(&digest, &all);
        assert_eq!(misses, vec![&sc[..]]);
        for (sig, got) in &hits {
            assert_eq!(*got, Secp.recover(&digest, sig));
        }
        assert_eq!(hits[0].1, Err(Error::SignatureHighS));
        // an all-hit batch has no misses: `Recovered::new` spawns nothing
        let warm: Vec<&[u8]> = vec![&sa, &sb];
        let (hits, misses) = split_cached(&digest, &warm);
        assert!(misses.is_empty());
        assert_eq!(hits.len(), 2);
        // the full set, mixed and cached: same map as the sequential recovery, in any order
        let list: Vec<Address> = [&a, &b, &c].map(who).to_vec();
        let sigs = vec![hs.clone(), sa.clone(), sc.clone(), sb.clone()];
        let r = Recovered::new(&Secp, true, &digest, &sigs, &list);
        for s in &sigs {
            assert_eq!(r.out.get(&s[..]), Some(&Secp.recover(&digest, s)));
        }
        // a cached high-s signature is refused as the sequential loop refuses it, and is the
        // first error when it comes first
        let qc = QuorumCert {
            signatures: sigs,
            ..qc_of(vec![])
        };
        assert_eq!(
            unique_signers_with(
                &Recovered::new(&Secp, true, &digest, &qc.signatures, &list),
                &digest,
                &qc.signatures,
                &list
            ),
            Err(Error::SignatureHighS)
        );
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
        let r = Recovered::new(&Secp, true, &digest, &qc.signatures, &list);
        assert!(
            r.out.len() <= batch().max(1) + batch(),
            "{} recovered",
            r.out.len()
        );
        assert!(matches!(
            verify_qc(&qc, &list, 0.667),
            Err(Error::SignerNotMasternode(_))
        ));
        // unrecoverable signatures stop it the same way
        qc.signatures = (0..2000u16)
            .map(|n| Bytes::from(vec![u8::try_from(n % 251).unwrap(); 65]))
            .collect();
        let r = Recovered::new(&Secp, true, &digest, &qc.signatures, &list);
        assert!(r.out.len() <= batch(), "{} recovered", r.out.len());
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
        let r = Recovered::new(&Secp, true, &qc_digest(&full), &full.signatures, &list);
        assert_eq!(
            r.out.len(),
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
