//! Verify-only leanXMSS-Keccak256-2L16, the scheme of reserved id `0x0006` (feature `pq-devnet`).
//!
//! The scheme is the one `docs/pq/algorithm-ids.md` binds `0x0006` to: Keccak-256 with Ethereum
//! padding, two layers of XMSS of height 16 over WOTS+C keys, a 32-byte public key (16-byte Merkle
//! root then 16-byte public parameter), a 2,404-byte signature and a 32-byte message. The pinned
//! references are EthLib `c4474ed4`, the leanVM specification note `4af2cddd` and leanVM `351f7ae4`.
//!
//! This follows the verify path of leanVM's `lean_xmss` crate at `351f7ae4`, step for step: the
//! tweakable hash `Th(P, A, M) = Truncate_16(Keccak-256(P | A | M))` with the 16-byte address
//! `[lo:4 | hi:3 | t + 32 step:1 | zero:8]`, the WOTS+C codeword test (the last six 2-bit digits
//! zero, the other 58 summing to 106), the chain walk and the Merkle path fold, on both layers.
//! It is written here, over `alloy_primitives::keccak256`, because only the lab crate
//! `xone-pq-profile` may take a leanVM git dependency, and that crate carries the different
//! 144-bit one-tree profile (36-byte key, 1,894-byte signature), not `0x0006`.
//!
//! Only verification is here. Signing and leaf management stay with the signer; the scheme is
//! stateful, and a leaf may be signed once.
//!
//! Side-channel note: verification reads only public inputs (public key, message, signature), so
//! its data-dependent branches and loop counts (the codeword test, the chain steps left per
//! digit, the path direction bits) reveal nothing secret. No secret key is handled here.

use alloy_primitives::keccak256;

/// Public key bytes: the 16-byte top root, then the 16-byte public parameter.
pub(crate) const PUBLIC_KEY_LEN: usize = 32;
/// Signature bytes: a 4-byte little-endian leaf index, then two 1,200-byte layer signatures.
pub(crate) const SIGNATURE_LEN: usize = 2_404;
/// The scheme signs exactly 32 bytes.
pub(crate) const MESSAGE_LEN: usize = 32;

/// Hash value, Merkle node and public parameter length, in bytes.
const N: usize = 16;
type Digest = [u8; N];

const RANDOMIZER_LEN: usize = 16;
const LEAF_INDEX_LEN: usize = 4;
/// `w`: digit size in bits.
const W: usize = 2;
/// The chains of a one-time key: 64 digest digits less the 6 ground to zero.
const V: usize = 58;
/// The sum the `V` digits of a codeword must have.
const TARGET_SUM: u32 = 106;
/// `2^w`: one more than the steps of a hash chain.
const CHAIN_LEN: usize = 1 << W;
/// Height of each layer's tree.
const LAYER_HEIGHT: usize = 16;
/// One layer's signature: randomizer, `V` chain values, `LAYER_HEIGHT` path nodes.
const LAYER_SIG_LEN: usize = RANDOMIZER_LEN + (V + LAYER_HEIGHT) * N;

// Hash types (the low five bits of the address byte 7).
const TWEAK_CHAIN: u8 = 1;
const TWEAK_LEAF: u8 = 2;
const TWEAK_NODE: u8 = 3;
const TWEAK_MSG: u8 = 12;
/// The top layer's flag in `hi`.
const TOP: u32 = 1 << 23;

const _: () = assert!(LEAF_INDEX_LEN + 2 * LAYER_SIG_LEN == SIGNATURE_LEN);

/// The 16-byte address of a hash call.
#[derive(Clone, Copy)]
struct Tweak {
    t: u8,
    step: u8,
    hi: u32,
    lo: u32,
}

fn tweak(t: u8, hi: u32, lo: u32) -> Tweak {
    Tweak { t, step: 0, hi, lo }
}

/// `hi` for `field` on `layer` (0 the bottom, 1 the top).
fn layer_hi(layer: u32, field: u32) -> u32 {
    field | layer.wrapping_mul(TOP)
}

fn address(tw: &Tweak) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&tw.lo.to_le_bytes());
    out[4..7].copy_from_slice(&tw.hi.to_le_bytes()[..3]);
    out[7] = tw.t | tw.step << 5;
    out
}

/// `Th(P, A, parts...)`, truncated to 16 bytes.
fn th(pp: &Digest, tw: &Tweak, parts: &[&[u8]]) -> Digest {
    let mut input = Vec::with_capacity(2 * N + parts.iter().map(|p| p.len()).sum::<usize>());
    input.extend_from_slice(pp);
    input.extend_from_slice(&address(tw));
    for p in parts {
        input.extend_from_slice(p);
    }
    let h = keccak256(&input);
    let mut out = [0u8; N];
    out.copy_from_slice(&h.as_slice()[..N]);
    out
}

fn digest_at(bytes: &[u8], i: usize) -> Option<Digest> {
    bytes.get(i * N..(i + 1) * N)?.try_into().ok()
}

/// One layer's signature, borrowed from the input.
struct LayerSig<'a> {
    randomizer: &'a [u8],
    chain_values: &'a [u8],
    path: &'a [u8],
}

impl<'a> LayerSig<'a> {
    fn read(bytes: &'a [u8]) -> Option<Self> {
        if bytes.len() != LAYER_SIG_LEN {
            return None;
        }
        Some(Self {
            randomizer: bytes.get(..RANDOMIZER_LEN)?,
            chain_values: bytes.get(RANDOMIZER_LEN..RANDOMIZER_LEN + V * N)?,
            path: bytes.get(RANDOMIZER_LEN + V * N..)?,
        })
    }
}

/// The digest key `e` on `layer` signs: `Th(P, A, M | R)`.
fn message_digest(pp: &Digest, layer: u32, e: u32, randomizer: &[u8], message: &[u8]) -> Digest {
    th(
        pp,
        &tweak(TWEAK_MSG, layer_hi(layer, 0), e),
        &[message, randomizer],
    )
}

/// The first `V` digits of `digest`, if it is a codeword: its digits past the `V`th are zero and
/// the others sum to `TARGET_SUM`.
fn codeword(digest: &Digest) -> Option<[u8; V]> {
    let d = u128::from_le_bytes(*digest);
    let low = u128::MAX / 3;
    let sum = (d & low).count_ones() + 2 * (d & !low).count_ones();
    if d >> (W * V) != 0 || sum != TARGET_SUM {
        return None;
    }
    Some(core::array::from_fn(|i| {
        u8::try_from((d >> (W * i)) & 3).unwrap_or(0)
    }))
}

/// The index of `leaf_index`'s one-time key on `layer`.
fn layer_index(leaf_index: u32, layer: u32) -> u32 {
    u32::try_from(
        u64::from(leaf_index) >> (usize::try_from(layer).unwrap_or(usize::MAX) * LAYER_HEIGHT),
    )
    .unwrap_or(u32::MAX)
}

/// One step of chain `i` of key `e` leaving position `from`.
fn chain_step(pp: &Digest, layer: u32, e: u32, i: usize, from: usize, value: Digest) -> Digest {
    let tw = Tweak {
        step: u8::try_from(from).unwrap_or(u8::MAX),
        ..tweak(TWEAK_CHAIN, layer_hi(layer, 0), e)
    };
    let idx = u128::try_from(i).unwrap_or(u128::MAX).to_le_bytes();
    th(pp, &tw, &[&value, &idx])
}

/// The Merkle leaf of a one-time key: `Th` over its `V` chain ends.
fn wots_leaf_hash(pp: &Digest, layer: u32, e: u32, ends: &[Digest; V]) -> Digest {
    th(
        pp,
        &tweak(TWEAK_LEAF, layer_hi(layer, 0), e),
        &[ends.as_flattened()],
    )
}

/// The parent at `level` and index `j` of `layer`.
fn node(pp: &Digest, layer: u32, level: usize, j: u32, children: &[Digest; 2]) -> Digest {
    th(
        pp,
        &tweak(
            TWEAK_NODE,
            layer_hi(layer, u32::try_from(level).unwrap_or(u32::MAX)),
            j,
        ),
        &[children.as_flattened()],
    )
}

/// The root that layer `layer`'s signature of `message` by key `e` reaches, or `None` if its
/// digest is not a codeword.
fn layer_root(
    pp: &Digest,
    layer: u32,
    e: u32,
    message: &[u8],
    sig: &LayerSig<'_>,
) -> Option<Digest> {
    let x = codeword(&message_digest(pp, layer, e, sig.randomizer, message))?;
    let mut ends = [[0u8; N]; V];
    for (i, (end, &digit)) in ends.iter_mut().zip(x.iter()).enumerate() {
        let mut value = digest_at(sig.chain_values, i)?;
        let start = usize::from(digit);
        for from in start..CHAIN_LEN - 1 {
            value = chain_step(pp, layer, e, i, from, value);
        }
        *end = value;
    }
    let mut current = wots_leaf_hash(pp, layer, e, &ends);
    for z in 0..LAYER_HEIGHT {
        let sibling = digest_at(sig.path, z)?;
        let children = if (e >> z) & 1 == 0 {
            [current, sibling]
        } else {
            [sibling, current]
        };
        current = node(pp, layer, z + 1, e >> (z + 1), &children);
    }
    Some(current)
}

/// Verifies a leanXMSS-Keccak256-2L16 (`0x0006`) signature. A public key that is not 32 bytes, a
/// signature that is not 2,404 bytes, or a message that is not 32 bytes does not verify. The leaf
/// index carried by the signature is bound into the verification; the proof-of-possession rule
/// (leaf 0) is the registry's check, not this one.
pub(crate) fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(msg)) = (
        <&[u8; PUBLIC_KEY_LEN]>::try_from(pk),
        <&[u8; MESSAGE_LEN]>::try_from(msg),
    ) else {
        return false;
    };
    if sig.len() != SIGNATURE_LEN {
        return false;
    }
    let Some(leaf_bytes) = sig
        .get(..LEAF_INDEX_LEN)
        .and_then(|b| <[u8; 4]>::try_from(b).ok())
    else {
        return false;
    };
    let leaf_index = u32::from_le_bytes(leaf_bytes);
    let (Some(bottom), Some(top)) = (
        sig.get(LEAF_INDEX_LEN..LEAF_INDEX_LEN + LAYER_SIG_LEN)
            .and_then(LayerSig::read),
        sig.get(LEAF_INDEX_LEN + LAYER_SIG_LEN..)
            .and_then(LayerSig::read),
    ) else {
        return false;
    };
    let mut root = [0u8; N];
    root.copy_from_slice(&pk[..N]);
    let mut pp = [0u8; N];
    pp.copy_from_slice(&pk[N..]);

    let Some(bottom_root) = layer_root(&pp, 0, layer_index(leaf_index, 0), msg, &bottom) else {
        return false;
    };
    layer_root(&pp, 1, layer_index(leaf_index, 1), &bottom_root, &top)
        .is_some_and(|top_root| top_root == root)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ETHLIB: &str = include_str!("../tests/data/ethlib.tsv");

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn ethlib_verify_cases_give_their_outputs() {
        let mut seen = 0;
        for row in ETHLIB.lines().filter(|l| l.starts_with("verify\t")) {
            let c: Vec<&str> = row.split('\t').collect();
            let (pk, msg, sig) = (hex(c[5]), hex(c[4]), hex(c[6]));
            let want = c[7] == "true";
            assert_eq!(verify(&pk, &msg, &sig), want, "{}", c[1]);
            seen += 1;
        }
        assert_eq!(seen, 6);
    }
}
