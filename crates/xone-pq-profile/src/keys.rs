//! Signing keys of the three pairs. Library code for tests and for the later signer: it holds no
//! file, no keystore and no consensus type. A key never signs a message whose trailer does not
//! match its context (a kind's tag, or the proof of possession's), and a stateful key never calls the
//! library outside its leaf range.

use crate::msg::{trailer_ok, Kind, Msg36};
use fn_dsa::{
    sign_key_size, vrfy_key_size, DomainContext, KeyPairGenerator as _, KeyPairGenerator1024,
    KeyPairGenerator512, SigningKey as _, SigningKey1024, SigningKey512, FN_DSA_LOGN_1024,
    FN_DSA_LOGN_512, HASH_ID_RAW, SHAKE256,
};
use lean_xmss::{LeanXmssExpandedSecretKey, LeanXmssPublicKey};
use ml_dsa::{signature::rand_core::TryCryptoRng, ExpandedSigningKey, MlDsa65, SigningKey};
use std::sync::Mutex;

#[derive(Debug, PartialEq, Eq)]
pub enum SignError {
    /// The message trailer is not the kind's.
    Trailer,
    /// The leaf is outside the key's range (leanXMSS only). The library would panic.
    LeafOutsideRange { leaf: u32, first: u32, last: u32 },
    /// The library refused (a source of randomness that failed, or a context that is too long).
    Library,
}

/// A key of one pair. `leaf` is read by a stateful key and ignored by a stateless one.
pub trait PqSigningKey {
    /// Leaves this key may sign; `(0, u32::MAX)` for a stateless key.
    fn key_range(&self) -> (u32, u32);
    fn public_key(&self) -> Vec<u8>;
    fn sign(&self, leaf: u32, m: &Msg36, kind: Kind) -> Result<Vec<u8>, SignError> {
        if !trailer_ok(m, kind) {
            return Err(SignError::Trailer);
        }
        self.sign_raw(leaf, m, kind.tag())
    }
    /// Signs `m` with `ctx` as the ML-DSA context string. The trailer must match `ctx`: a kind's tag
    /// with that kind's trailer, or [`crate::pop::POP_TAG`] with [`crate::pop::POP_CODE`]. For the proof
    /// of possession of [`crate::pop`]; consensus code calls [`PqSigningKey::sign`].
    fn sign_raw(&self, leaf: u32, m: &Msg36, ctx: &[u8]) -> Result<Vec<u8>, SignError>;
}

/// Whether the trailer of `m` is the one `ctx` names (see [`PqSigningKey::sign_raw`]).
fn ctx_ok(m: &Msg36, ctx: &[u8]) -> bool {
    if ctx == crate::pop::POP_TAG {
        return m[35] == crate::pop::POP_CODE;
    }
    Kind::ALL
        .iter()
        .any(|k| k.tag() == ctx && trailer_ok(m, *k))
}

/// A leanXMSS key over a leaf range. Its public key is the specification's only when the range is
/// every leaf; a pruned key has another public parameter.
pub struct LeanKey {
    sk: LeanXmssExpandedSecretKey,
}

impl LeanKey {
    /// Hashes every one-time key of the range once. `None` for an empty range.
    pub fn pruned(seed: &[u8; 32], first: u32, last: u32) -> Option<Self> {
        LeanXmssExpandedSecretKey::pruned(seed, first..=last).map(|sk| Self { sk })
    }

    /// Loads a key from its seed, public key and the cache of [`LeanKey::cache`], skipping the
    /// per-leaf rebuild. `None` if the three do not match.
    pub fn from_cache(seed: &[u8; 32], public_key: &[u8], cache: &[u8]) -> Option<Self> {
        let pk = LeanXmssPublicKey::from_bytes(public_key.try_into().ok()?);
        LeanXmssExpandedSecretKey::from_cache_bytes(seed, &pk, cache).map(|sk| Self { sk })
    }

    pub fn cache(&self) -> Vec<u8> {
        self.sk.cache_to_bytes()
    }
}

impl PqSigningKey for LeanKey {
    fn key_range(&self) -> (u32, u32) {
        let r = self.sk.leaf_indices();
        (*r.start(), *r.end())
    }

    fn public_key(&self) -> Vec<u8> {
        self.sk.public_key().to_bytes().to_vec()
    }

    fn sign_raw(&self, leaf: u32, m: &Msg36, ctx: &[u8]) -> Result<Vec<u8>, SignError> {
        if !ctx_ok(m, ctx) {
            return Err(SignError::Trailer);
        }
        let (first, last) = self.key_range();
        if !(first..=last).contains(&leaf) {
            return Err(SignError::LeafOutsideRange { leaf, first, last });
        }
        Ok(lean_xmss::sign(&self.sk, m, leaf).to_bytes().to_vec())
    }
}

/// A 160-bit leanXMSS key over a leaf range (leanEthereum/leanVM#1182). As [`LeanKey`]; it signs the 36-byte
/// profile message as [`crate::pair::msg40`].
pub struct LeanKey160 {
    sk: lean_xmss_160::LeanXmssExpandedSecretKey,
}

impl LeanKey160 {
    /// Hashes every one-time key of the range once. `None` for an empty range.
    pub fn pruned(seed: &[u8; 32], first: u32, last: u32) -> Option<Self> {
        lean_xmss_160::LeanXmssExpandedSecretKey::pruned(seed, first..=last).map(|sk| Self { sk })
    }

    /// Loads a key from its seed, public key and the cache of [`LeanKey160::cache`]. `None` if the
    /// three do not match.
    pub fn from_cache(seed: &[u8; 32], public_key: &[u8], cache: &[u8]) -> Option<Self> {
        let pk = lean_xmss_160::LeanXmssPublicKey::from_bytes(public_key.try_into().ok()?);
        lean_xmss_160::LeanXmssExpandedSecretKey::from_cache_bytes(seed, &pk, cache)
            .map(|sk| Self { sk })
    }

    pub fn cache(&self) -> Vec<u8> {
        self.sk.cache_to_bytes()
    }

    /// [`LeanKey160::pruned`] on `threads` threads, resumable: the same key byte for byte (public key and cache).
    /// `progress` gets a [`LeanBuildProgress`] after each batch of `2^10`-leaf blocks and returns `false` to stop;
    /// its [`LeanBuildProgress::checkpoint`] bytes (public tree nodes) resume a later call as `checkpoint`. A
    /// checkpoint of another seed or range, or with a wrong node, is refused, and the finished key checks three
    /// paths against its root without signing.
    pub fn pruned_parallel(
        seed: &[u8; 32],
        first: u32,
        last: u32,
        threads: usize,
        checkpoint: Option<&[u8]>,
        progress: &mut dyn FnMut(&LeanBuildProgress<'_>) -> bool,
    ) -> Result<Self, LeanBuildError> {
        lean_xmss_160::LeanXmssExpandedSecretKey::pruned_parallel(
            seed,
            first..=last,
            threads,
            checkpoint,
            progress,
        )
        .map(|sk| Self { sk })
    }
}

/// The progress and the refusals of [`LeanKey160::pruned_parallel`].
pub use lean_xmss_160::{BuildError as LeanBuildError, BuildProgress as LeanBuildProgress};

impl PqSigningKey for LeanKey160 {
    fn key_range(&self) -> (u32, u32) {
        let r = self.sk.leaf_indices();
        (*r.start(), *r.end())
    }

    fn public_key(&self) -> Vec<u8> {
        self.sk.public_key().to_bytes().to_vec()
    }

    fn sign_raw(&self, leaf: u32, m: &Msg36, ctx: &[u8]) -> Result<Vec<u8>, SignError> {
        if !ctx_ok(m, ctx) {
            return Err(SignError::Trailer);
        }
        let (first, last) = self.key_range();
        if !(first..=last).contains(&leaf) {
            return Err(SignError::LeafOutsideRange { leaf, first, last });
        }
        Ok(lean_xmss_160::sign(&self.sk, &crate::pair::msg40(m), leaf)
            .to_bytes()
            .to_vec())
    }
}

/// An ML-DSA-65 key: pure ML-DSA, the kind's tag as the context string, hedged (fresh randomness
/// from the operating system on every call, so two signatures of one message differ).
pub struct MlDsaKey {
    sk: ExpandedSigningKey<MlDsa65>,
}

impl MlDsaKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let sk = SigningKey::<MlDsa65>::from_seed(&(*seed).into());
        Self {
            sk: sk.expanded_key().clone(),
        }
    }
}

impl PqSigningKey for MlDsaKey {
    fn key_range(&self) -> (u32, u32) {
        (0, u32::MAX)
    }

    fn public_key(&self) -> Vec<u8> {
        self.sk.verifying_key().encode().as_slice().to_vec()
    }

    fn sign_raw(&self, _leaf: u32, m: &Msg36, ctx: &[u8]) -> Result<Vec<u8>, SignError> {
        self.sign_with(m, ctx, &mut getrandom::SysRng)
    }
}

impl MlDsaKey {
    /// [`PqSigningKey::sign_raw`] with `rng` as the source of the hedge. A source that fails is
    /// [`SignError::Library`]: no signature, and no signature without fresh randomness.
    fn sign_with<R: TryCryptoRng + ?Sized>(
        &self,
        m: &Msg36,
        ctx: &[u8],
        rng: &mut R,
    ) -> Result<Vec<u8>, SignError> {
        if !ctx_ok(m, ctx) {
            return Err(SignError::Trailer);
        }
        let sig = self
            .sk
            .sign_randomized(m, ctx, rng)
            .map_err(|_| SignError::Library)?;
        Ok(sig.encode().as_slice().to_vec())
    }
}

/// SHAKE256 over a domain tag and a seed, as the random source `fn-dsa` reads: deterministic key
/// generation from a stored seed, and the signing nonce from fresh system randomness.
struct ShakeRng(SHAKE256);

impl ShakeRng {
    fn new(domain: &[u8], seed: &[u8]) -> Self {
        let mut sh = SHAKE256::new();
        sh.inject(domain);
        sh.inject(seed);
        sh.flip();
        Self(sh)
    }
}

impl fn_dsa::RngCore for ShakeRng {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0; 4];
        self.0.extract(&mut b);
        u32::from_le_bytes(b)
    }
    fn next_u64(&mut self) -> u64 {
        let mut b = [0; 8];
        self.0.extract(&mut b);
        u64::from_le_bytes(b)
    }
    fn fill_bytes(&mut self, dest: &mut [u8]) {
        self.0.extract(dest);
    }
    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fn_dsa::RngError> {
        self.0.extract(dest);
        Ok(())
    }
}

impl fn_dsa::CryptoRng for ShakeRng {}

/// A Falcon-512 profile key (`fn-dsa =0.4.0`, NIST category 1): 897-byte public key with
/// NTT coefficients, and a 666-byte padded signature with profile header `0x29`.
/// The kind's tag is the FN-DSA context. The library derives a representative from the key,
/// context and message, then maps SHAKE256 output to coefficients using little-endian words.
/// The operating system provides fresh randomness for each signature.
///
/// The key is derived from a 32-byte seed by `fn-dsa`'s key generation fed by SHAKE256: the derivation
/// belongs to the pinned `fn-dsa` version (the keystore pair check catches a change).
pub struct FalconKey {
    sk: Mutex<SigningKey512>,
    pk: Vec<u8>,
}

impl FalconKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_512)];
        let mut pk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_512)];
        KeyPairGenerator512::default().keygen(
            FN_DSA_LOGN_512,
            &mut ShakeRng::new(b"xone-pq/v1/falcon512-keygen", seed),
            &mut sk,
            &mut pk,
        );
        // the encoding keygen just wrote always decodes
        #[allow(clippy::expect_used)]
        let key = SigningKey512::decode(&sk).expect("fn-dsa decodes its own key");
        sk.fill(0);
        Self {
            sk: Mutex::new(key),
            pk,
        }
    }

    /// [`PqSigningKey::sign_raw`] with `fresh` as the randomness of the nonce seed. A source that fails is
    /// [`SignError::Library`]: no signature, and no signature without fresh randomness.
    fn sign_with(
        &self,
        m: &Msg36,
        ctx: &[u8],
        fresh: impl FnOnce(&mut [u8]) -> bool,
    ) -> Result<Vec<u8>, SignError> {
        if !ctx_ok(m, ctx) {
            return Err(SignError::Trailer);
        }
        let mut seed = [0u8; 40];
        if !fresh(&mut seed) {
            return Err(SignError::Library);
        }
        let mut sig = vec![0u8; crate::pair::FALCON512_SIG_SIZE];
        let mut sk = self.sk.lock().map_err(|_| SignError::Library)?;
        sk.sign(
            &mut ShakeRng::new(b"xone-pq/v1/falcon512-sign", &seed),
            &DomainContext(ctx),
            &HASH_ID_RAW,
            m,
            &mut sig,
        )
        .ok_or(SignError::Library)?;
        sig[0] = crate::pair::FALCON_SIG_HEADER;
        Ok(sig)
    }
}

impl PqSigningKey for FalconKey {
    fn key_range(&self) -> (u32, u32) {
        (0, u32::MAX)
    }

    fn public_key(&self) -> Vec<u8> {
        self.pk.clone()
    }

    fn sign_raw(&self, _leaf: u32, m: &Msg36, ctx: &[u8]) -> Result<Vec<u8>, SignError> {
        self.sign_with(m, ctx, |b| getrandom::fill(b).is_ok())
    }
}

/// A Falcon-1024 key (`fn-dsa`, NIST category 5): 1,793-byte public key, 1,280-byte padded signature with
/// the scheme table's header (`0x2a`, row `0x000a`). The same message, context strings, representative and
/// randomness as [`FalconKey`]; only the degree and the derivation labels differ, so a Falcon-512 seed and a
/// Falcon-1024 seed never give related keys.
pub struct Falcon1024Key {
    sk: Mutex<SigningKey1024>,
    pk: Vec<u8>,
}

impl Falcon1024Key {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut sk = vec![0u8; sign_key_size(FN_DSA_LOGN_1024)];
        let mut pk = vec![0u8; vrfy_key_size(FN_DSA_LOGN_1024)];
        KeyPairGenerator1024::default().keygen(
            FN_DSA_LOGN_1024,
            &mut ShakeRng::new(b"xone-pq/v1/falcon1024-keygen", seed),
            &mut sk,
            &mut pk,
        );
        // the encoding keygen just wrote always decodes
        #[allow(clippy::expect_used)]
        let key = SigningKey1024::decode(&sk).expect("fn-dsa decodes its own key");
        sk.fill(0);
        Self {
            sk: Mutex::new(key),
            pk,
        }
    }

    /// [`PqSigningKey::sign_raw`] with `fresh` as the randomness of the nonce seed (see [`FalconKey`]).
    fn sign_with(
        &self,
        m: &Msg36,
        ctx: &[u8],
        fresh: impl FnOnce(&mut [u8]) -> bool,
    ) -> Result<Vec<u8>, SignError> {
        if !ctx_ok(m, ctx) {
            return Err(SignError::Trailer);
        }
        let mut seed = [0u8; 40];
        if !fresh(&mut seed) {
            return Err(SignError::Library);
        }
        let mut sig = vec![0u8; crate::pair::FALCON1024_SIG_SIZE];
        let mut sk = self.sk.lock().map_err(|_| SignError::Library)?;
        sk.sign(
            &mut ShakeRng::new(b"xone-pq/v1/falcon1024-sign", &seed),
            &DomainContext(ctx),
            &HASH_ID_RAW,
            m,
            &mut sig,
        )
        .ok_or(SignError::Library)?;
        sig[0] = crate::pair::FALCON1024_SIG_HEADER;
        Ok(sig)
    }
}

impl PqSigningKey for Falcon1024Key {
    fn key_range(&self) -> (u32, u32) {
        (0, u32::MAX)
    }

    fn public_key(&self) -> Vec<u8> {
        self.pk.clone()
    }

    fn sign_raw(&self, _leaf: u32, m: &Msg36, ctx: &[u8]) -> Result<Vec<u8>, SignError> {
        self.sign_with(m, ctx, |b| getrandom::fill(b).is_ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::msg::TRAILER_MAGIC;
    use ml_dsa::signature::rand_core::TryRng;

    /// A source of randomness that always fails.
    struct NoEntropy;

    impl TryRng for NoEntropy {
        type Error = std::io::Error;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            Err(std::io::Error::other("no entropy"))
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            Err(std::io::Error::other("no entropy"))
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
            Err(std::io::Error::other("no entropy"))
        }
    }

    impl TryCryptoRng for NoEntropy {}

    fn vote_msg() -> Msg36 {
        let mut m = [0x33; 36];
        m[32..35].copy_from_slice(&TRAILER_MAGIC);
        m[35] = Kind::Vote.code();
        m
    }

    /// The 160-bit leanXMSS key: 40-byte public key, 2,264-byte signature that the 160-bit verifier
    /// takes at its leaf and the 144-bit one refuses, the leaf range enforced, and the tree cache
    /// opening the same key.
    #[test]
    fn lean160_signs_verifies_and_reopens_from_its_cache() {
        use crate::pair::PqPair;
        let k = LeanKey160::pruned(&[0x61; 32], 0, 7).unwrap();
        let pk = k.public_key();
        assert_eq!(pk.len(), 40);
        let m = vote_msg();
        let sig = k.sign(3, &m, Kind::Vote).unwrap();
        assert_eq!(sig.len(), 2_264);
        assert_eq!(
            PqPair::EcdsaLeanXmss160.verify(&pk, &m, Kind::Vote, &sig),
            Some(Some(3))
        );
        assert_eq!(
            PqPair::EcdsaLeanXmss.verify(&pk, &m, Kind::Vote, &sig),
            None
        );
        let mut other = m;
        other[0] ^= 1;
        assert_eq!(
            PqPair::EcdsaLeanXmss160.verify(&pk, &other, Kind::Vote, &sig),
            None
        );
        assert_eq!(
            k.sign(8, &m, Kind::Vote),
            Err(SignError::LeafOutsideRange {
                leaf: 8,
                first: 0,
                last: 7
            })
        );
        let again = LeanKey160::from_cache(&[0x61; 32], &pk, &k.cache()).unwrap();
        assert_eq!(again.public_key(), pk);
        assert_eq!(again.key_range(), (0, 7));
        assert!(LeanKey160::from_cache(&[0x62; 32], &pk, &k.cache()).is_none());
        // the 144-bit key of the same seed and range is another key
        assert_ne!(LeanKey::pruned(&[0x61; 32], 0, 7).unwrap().public_key(), pk);
    }

    /// The parallel build gives the key of `pruned` byte for byte (public key and cache) on aligned, unaligned and
    /// top-of-tree ranges; a build stopped half way resumes from its checkpoint to the same key, which signs at a
    /// block boundary and verifies; another seed's checkpoint is refused.
    #[test]
    fn lean160_parallel_build_is_the_pruned_key_and_resumes() {
        use crate::pair::PqPair;
        let seed = [0x63; 32];
        let quiet = &mut |_: &LeanBuildProgress<'_>| true;
        for (first, last, threads) in [
            (0, (1 << 12) - 1, 4),
            (1, 1 << 12, 3),
            (5_000, 9_100, 8),
            (u32::MAX - 2_047, u32::MAX, 2),
        ] {
            let old = LeanKey160::pruned(&seed, first, last).unwrap();
            let new =
                LeanKey160::pruned_parallel(&seed, first, last, threads, None, quiet).unwrap();
            assert_eq!(new.public_key(), old.public_key(), "{first}..={last}");
            assert_eq!(new.cache(), old.cache(), "{first}..={last}");
        }
        let (first, last) = (0, (1 << 14) + 7);
        let old = LeanKey160::pruned(&seed, first, last).unwrap();
        let mut saved = Vec::new();
        let mut half = |p: &LeanBuildProgress<'_>| {
            if p.done() * 2 >= p.total() {
                saved = p.checkpoint();
                return false;
            }
            true
        };
        assert_eq!(
            LeanKey160::pruned_parallel(&seed, first, last, 1, None, &mut half).err(),
            Some(LeanBuildError::Stopped)
        );
        let resumed =
            LeanKey160::pruned_parallel(&seed, first, last, 2, Some(&saved), quiet).unwrap();
        assert_eq!(resumed.public_key(), old.public_key());
        assert_eq!(resumed.cache(), old.cache());
        let m = vote_msg();
        for leaf in [1_023, 1_024, last] {
            let sig = resumed.sign(leaf, &m, Kind::Vote).unwrap();
            assert_eq!(
                PqPair::EcdsaLeanXmss160.verify(&old.public_key(), &m, Kind::Vote, &sig),
                Some(Some(leaf))
            );
        }
        assert_eq!(
            LeanKey160::pruned_parallel(&[0x64; 32], first, last, 2, Some(&saved), quiet).err(),
            Some(LeanBuildError::OtherKey)
        );
    }

    /// NIST ACVP does not test a failed source of randomness: the ML-DSA-65 key returns
    /// no signature then, and it checks the trailer before it asks for randomness.
    #[test]
    fn mldsa_failed_randomness_gives_no_signature() {
        let k = MlDsaKey::from_seed(&[0x60; 32]);
        let m = vote_msg();
        assert_eq!(
            k.sign_with(&m, Kind::Vote.tag(), &mut NoEntropy),
            Err(SignError::Library)
        );
        assert_eq!(
            k.sign_with(&m, Kind::Timeout.tag(), &mut NoEntropy),
            Err(SignError::Trailer)
        );
        // the operating system's source signs the same message
        assert!(k.sign(0, &m, Kind::Vote).is_ok_and(|s| s.len() == 3_309));
    }

    /// The Falcon-512 key: no signature from a failed source, the trailer checked before it is asked.
    #[test]
    fn falcon_failed_randomness_gives_no_signature() {
        let k = FalconKey::from_seed(&[0x60; 32]);
        let m = vote_msg();
        assert_eq!(
            k.sign_with(&m, Kind::Vote.tag(), |_| false),
            Err(SignError::Library)
        );
        assert_eq!(
            k.sign_with(&m, Kind::Timeout.tag(), |_| panic!("asked for randomness")),
            Err(SignError::Trailer)
        );
        assert!(k
            .sign(0, &m, Kind::Vote)
            .is_ok_and(|s| s.len() == 666 && s[0] == 0x29));
    }

    /// The Falcon-1024 key: the same refusals, a 1,280-byte signature with the `0x2a` header that verifies.
    #[test]
    fn falcon1024_failed_randomness_gives_no_signature() {
        let k = Falcon1024Key::from_seed(&[0x60; 32]);
        assert_eq!(k.public_key().len(), 1_793);
        let m = vote_msg();
        assert_eq!(
            k.sign_with(&m, Kind::Vote.tag(), |_| false),
            Err(SignError::Library)
        );
        assert_eq!(
            k.sign_with(&m, Kind::Timeout.tag(), |_| panic!("asked for randomness")),
            Err(SignError::Trailer)
        );
        let s = k.sign(0, &m, Kind::Vote).unwrap();
        assert!(s.len() == 1_280 && s[0] == 0x2a);
        let p = crate::pair::PqPair::EcdsaFalcon1024;
        assert_eq!(p.verify(&k.public_key(), &m, Kind::Vote, &s), Some(None));
        // a Falcon-512 verifier refuses it, and another kind's context refuses it
        assert_eq!(
            crate::pair::PqPair::EcdsaFalcon512.verify(&k.public_key(), &m, Kind::Vote, &s),
            None
        );
        let mut t = m;
        t[35] = Kind::Timeout.code();
        assert_eq!(p.verify(&k.public_key(), &t, Kind::Timeout, &s), None);
    }
}
