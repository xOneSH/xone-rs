//! Pure-Rust verifier for 160-bit leanXMSS (`0x0016`, `leanEthereum/leanVM#1182`, feature `pq-devnet`).
//!
//! Parameters: single XMSS tree of height `h = 32` over WOTS+C keys with `n = 20` bytes (160-bit),
//! `w = 4` (`W = 2` bits/digit), `v = 80` chains, target digit sum `T = 160`, 40-byte public key
//! (`merkle_root[20] || public_param[20]`), 2,264-byte signature (`leaf_index_le[4] || randomizer[20]
//! || chain_values[80*20] || path[32*20]`), and 40-byte message (32-byte EVM digests and 36-byte
//! consensus messages are right-zero-padded to 40 bytes, matching `xone-pq-profile::pair::msg40`).
//!
//! Side-channel note: all inputs are public on-chain calldata; no secret key is handled here.

use alloy_primitives::keccak256;

pub(crate) const PUBLIC_KEY_LEN: usize = 40;
pub(crate) const SIGNATURE_LEN: usize = 2_264;
pub(crate) const MESSAGE_LEN: usize = 40;

const N: usize = 20;
type Digest = [u8; N];

const LEAF_INDEX_LEN: usize = 4;
const RANDOMIZER_LEN: usize = N;
const W_BITS: usize = 2;
const CHAIN_LEN: usize = 1 << W_BITS; // 4
const V: usize = 8 * N / W_BITS; // 80
const TARGET_SUM: usize = 160;
const LOG_LIFETIME: usize = 32;

const ADRS_LEN: usize = 22;
const ADRS_CHAIN: u8 = 0;
const ADRS_WOTS_PK: u8 = 1;
const ADRS_TREE: u8 = 2;

const CONTEXT: [u8; 18] = *b"leanXMSS:h32w4T160";
const FRAME: [u8; 20] = {
    let mut out = [0u8; 20];
    out[1] = 18;
    let mut k = 0;
    while k < 18 {
        out[2 + k] = CONTEXT[k];
        k += 1;
    }
    out
};

const _: () = assert!(LEAF_INDEX_LEN + RANDOMIZER_LEN + V * N + LOG_LIFETIME * N == SIGNATURE_LEN);

#[inline]
fn adrs(typ: u8, keypair: u32, word2: u32, word3: u32) -> [u8; ADRS_LEN] {
    let mut out = [0u8; ADRS_LEN];
    out[9] = typ;
    out[10..14].copy_from_slice(&keypair.to_be_bytes());
    out[14..18].copy_from_slice(&word2.to_be_bytes());
    out[18..22].copy_from_slice(&word3.to_be_bytes());
    out
}

#[inline]
fn th(pp: &Digest, a: &[u8; ADRS_LEN], payload: &[u8]) -> Digest {
    let mut buf = Vec::with_capacity(N + ADRS_LEN + payload.len());
    buf.extend_from_slice(pp);
    buf.extend_from_slice(a);
    buf.extend_from_slice(payload);
    let h = keccak256(&buf);
    let mut out = [0u8; N];
    out.copy_from_slice(&h[..N]);
    out
}

#[inline]
fn th_fixed<const L: usize>(pp: &Digest, a: &[u8; ADRS_LEN], payload: &[u8; L]) -> Digest {
    let mut buf = [0u8; 128];
    let total = N + ADRS_LEN + L;
    debug_assert!(total <= buf.len());
    buf[..N].copy_from_slice(pp);
    buf[N..N + ADRS_LEN].copy_from_slice(a);
    buf[N + ADRS_LEN..total].copy_from_slice(payload);
    let h = keccak256(&buf[..total]);
    let mut out = [0u8; N];
    out.copy_from_slice(&h[..N]);
    out
}

fn codeword(digest: &[u8; 32]) -> Option<[u8; V]> {
    let digits: [u8; V] = core::array::from_fn(|i| (digest[i / 4] >> (6 - 2 * (i % 4))) & 3);
    let sum: usize = digits.iter().map(|&d| usize::from(d)).sum();
    (sum == TARGET_SUM).then_some(digits)
}

/// Verify a 160-bit leanXMSS signature (`0x0016`).
/// Accepts a 40-byte message directly, or a 32-byte (EVM) / 36-byte (consensus) message
/// right-zero-padded to 40 bytes.
pub(crate) fn verify(pk: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    if pk.len() != PUBLIC_KEY_LEN || sig.len() != SIGNATURE_LEN {
        return false;
    }
    let mut msg40 = [0u8; MESSAGE_LEN];
    match msg.len() {
        32 | 36 | 40 => msg40[..msg.len()].copy_from_slice(msg),
        _ => return false,
    }

    let mut root = [0u8; N];
    let mut pp = [0u8; N];
    root.copy_from_slice(&pk[..N]);
    pp.copy_from_slice(&pk[N..]);

    let leaf_index = u32::from_le_bytes([sig[0], sig[1], sig[2], sig[3]]);
    let mut randomizer = [0u8; RANDOMIZER_LEN];
    randomizer.copy_from_slice(&sig[4..4 + RANDOMIZER_LEN]);

    // Message digest: Keccak-256(R || P || root || FRAME || M || BE32(e))
    let mut d_in = [0u8; RANDOMIZER_LEN + N + N + 20 + MESSAGE_LEN + LEAF_INDEX_LEN];
    let mut at = 0;
    for part in [
        &randomizer[..],
        &pp[..],
        &root[..],
        &FRAME[..],
        &msg40[..],
        &leaf_index.to_be_bytes()[..],
    ] {
        d_in[at..at + part.len()].copy_from_slice(part);
        at += part.len();
    }
    let digest = keccak256(d_in);
    let Some(digits) = codeword(&digest.0) else {
        return false;
    };

    // Walk remaining WOTS+C chain steps for all V = 80 chains.
    let chains_off = 4 + RANDOMIZER_LEN;
    let mut ends = [0u8; V * N];
    for (i, &digit) in digits.iter().enumerate() {
        let mut cur = [0u8; N];
        let start_off = chains_off + i * N;
        cur.copy_from_slice(&sig[start_off..start_off + N]);
        let start = usize::from(digit);
        let i_u32 = u32::try_from(i).unwrap_or(0);
        for j in start..(CHAIN_LEN - 1) {
            let j_u32 = u32::try_from(j).unwrap_or(0);
            cur = th_fixed(&pp, &adrs(ADRS_CHAIN, leaf_index, i_u32, j_u32), &cur);
        }
        ends[i * N..(i + 1) * N].copy_from_slice(&cur);
    }

    // One-time public key (Merkle leaf)
    let mut cur = th(&pp, &adrs(ADRS_WOTS_PK, leaf_index, 0, 0), &ends);

    // Fold height-32 Merkle authentication path
    let path_off = chains_off + V * N;
    let mut pair = [0u8; 2 * N];
    for z in 0..LOG_LIFETIME {
        let sib_off = path_off + z * N;
        let sib = &sig[sib_off..sib_off + N];
        if ((leaf_index >> z) & 1) == 0 {
            pair[..N].copy_from_slice(&cur);
            pair[N..].copy_from_slice(sib);
        } else {
            pair[..N].copy_from_slice(sib);
            pair[N..].copy_from_slice(&cur);
        }
        let level = u32::try_from(z + 1).unwrap_or(0);
        let node_idx = (leaf_index >> z) >> 1;
        cur = th_fixed(&pp, &adrs(ADRS_TREE, 0, level, node_idx), &pair);
    }

    cur == root
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::hex;

    const KAT_PK: &str =
        "30ed5c5a14710eca14ddc0a77df082904ab2866cd51bffa9da54cf6007577347797c61bff50f23c9";
    const KAT_SIG: &str = "197ec3a53b410865e75c6826e736488ec479a0fe1ca6c84bf14fea6e9b42720a6931dbd8372ff288bf7f352f1cad14ff1e78572bc8732be51d64833ec3508724c4a60718d15e7ca4746d9bb25df0c05ae4fd42458c0c6fd2b128bfc96e070ac336a9fa331090b7b2db69bb17fcf9d8eef0b186ea84d7fd6768a6020c7eb206080667f9693a625482fb1ea2e015bf50d074b82929d15c3923d32541366a7dd99aff7bb126976165968a3bb617d8d379319ab19cdfa8d35448dcba42cf9287831433e3435dd1108356aa40c8285c915827348b5426ee4ab2933d6b8fb16a467202ecd55dac8c8284747cdc780fe903721e929e660a5bfb84c3c4f38718087ede86ab39c69c670670b3d0aa120095736802040eb5b3d98322611cf9f9b43fc91b6e675e26e78b5e898277c4cac0f2da0ddfc47d3660b485f4ca0502028a073a275e3557552f71c8c9e8400ac105c1bbce18e51d64081f944ca1e7e10b9a9cd17f1fbf6a9b5475e892022c92ef6f25e8a419286d487e41ded65aace9d9706af08913335327e1dcacafde3b1bbac70af01eadfca72d2a123516da82ebc0f31cf1a5ef6252dc3ebed78af3b681a5242e0edd0978fbe09afc9167367a15ebd229ae5e665c5c5b84e9b320b93dccf9bcf2e2ff6693ed5d0c9066e58578c08cce6aa1b8b81d70e5fa1f84fda06967421660cc87658c0ef09e34ebffbf1a15f7407e52ba70e325ec0b5ab0961dbcc8d604503bff0b550b8b2b19a84d360c5a1d77f214b4c3792d1c90fb0ffd44f5fda9a38161ca9743bf137bed394932b0821a5ca7b5467ffe0a742c25b6087932cf9fa45ef1e3a465f4c5a81fe5a44321bdb59a9795cb673384a4f2a1f439498da6d9a0a7331c3edfaa6f43d17726d1b535c62156b466421bba3cf438806c64e6e6b153ad74ce2e7075c8a72a31c0839621e645de94bd2fe1ad9f39116b10ff6ba2df88735462c491f2500d9240ceb0b04a718b944e3d28760eb6e588e62b5b8d72909b355ed4096453be5db7e11b14747de4b49c47706bcab9c72eef39545ee008f569bb96e77e2651664340d3d655af1926b8d144b0c9b28704d8990e8fe86db7bf99c2c74629db2422776e22d1d3fcfb6880c21a91c464ea4b75b800095a146ab393c3e826f125e9c1a926a3692993dd64ac3645b1deefcac5deef3ebf72fa66f8275a088b26161e646e47dcc93cbb6b7433e5d91bc54af2553822aa41d39cc48772dc6ff26c431ef373b22aa362ab85edcc8ac44f09a08f25eaf95aba898a66a0fa31e6dfadbd66401cad6087c1f3aeeb2b86a6c812266160aacbc5ed9077b1a3f541fa282ca40382cacf47ce003b679019c4b97192b979f21ed21c7d800f91c3605532f159785c714ff91f3d50004af27b4dbfdae81800eb0975b825e4e5ac01046c0ad8141bf0d4050d1a2a33ac4160144e84ba010c0a5b78430665392ae4ebc540da4d190fc52a4e0837ef634abdcf77399adeb327556616e9654dc24f806a31960ce00a0e407c104ab2f795515c34de26dd15336e4b516bd456ef44956c45a5be13673b54e1309612bd6dc5887d7ecf2f6377b78fca0dd6b517599885083f934f583bb36cab1fee4b33faac5a12b90292de391cc4794fbe4fc767c87112351da71f4dd2bb14d2741d8434a3bc5378620b334e3cae34005e825e6c1ab3793d6d546028f8b578f7d6ccce4348173f99b44d05daa21b236bf571fd0b434e3bb577f3f79ec5cd734e1f031a7c5509cc613561cf88a3496a17cef93d0c8e753e56da787ad082e9e0bbd3957fa6aa40af2607312e51b80a52891794a7a593210320ecf3884bbad49c83ec731173a9f3bdb3f1e76aeceadaa49cf390b3f35b4092d915659e235dfb008286cffcf224ef680cd2b7e2aa8b05cd4a0f524ec1d7625bd65eddd233d206887bc2bc31510c579828737051314e24d17d7945e743715a9312d53360d64d96e482794141a2126946400fc1460b181ce7065b50a1f623218991c390d2b607e549567ef5893d25ad39953e16bb5151ed9e544c782925bfb193eaab0202ee61b4f60dbd7a2fdca512e8e15a30d17c7e3730fcf779fb0530b65b9768150351ab37f10955e8c98e133c85e0457736c43e68f00442418e8f5c38014bc47220b6753d2608963b9fdc5036ce521b64af5fb5efffd6277b76763d8229a3c4d3d1865fa9dc62395be395bee5756c275e970f27c1d2e7e510f53923bdd388990499ef1504e3961df9507130705e70dea7837959dc7078bcb526975373e078e6af74866be67a3941875680c2bb834e8aa3eed1b88d1120f9e44ba27ef59e6ea0a3d5d3fc47fe4c157c1889974781326c7912db9918297258a5973e867561ce8ef730df0f875e94e2e98317e3b0227c2c6ab944c06d3442079cab067da41bacf419616bc40d3d410955e9f960fa29bbb36a6a8ecf1762eeba3360a4382dc7a35ab9036db13809869a6d934be795b630385d6cba0ce2f38059575113d3ba2076db9d7316ab46072f40fd205d8c3d89900bc4e6ebf49662e992c6d661dc9350ac5a411cdeb8f3a6b5ba34bf038453e2b846b7167840de70290000000000000000000000000000000000fe7da13d84f49fd118dbad6791c4d39e289e0c47b662b402917680493ca18fc6b92a869af303f7384a40876851e35298d986b29e3359d16e8455b2fc7f4aa340d56b98f63501e95101cd73feef3a681dee52e823b27da01001a843630902c875913de7db1f43df40bddd01618b5df577187103e2aa686ad75b822936c0bf3516c491257bb652d80f1284b72fff3d21d8a708cbf9840d3d73c09c3a83f1f709474c486d620bb76ca625d542417110f8b123599b2ad1fad0ff8b3e7b4d3629c2535a1cb7543b21deaec453bc28a0b84a119368eebfbc62aab04b19b94aed91c7afa14134be6e953291c534a4f835fdea8e02deb63b776291da897c02e876765dfe22fc682715c026fab153993f7934dc4d9a199d12c3de3b88755ed70f9dda6b77e6056cc52f339dd6fde957ff92d0c43edf7ba79c1bfa24c6b242a573f3c29a4b092ad38f825882348e03b280982ed674b822b09795d9ecf5ac7ad62feeb9d4a693c91112b01d7ba154390b8cb793fedca89cee552a5d95e53deb129f2dc47685d03c10c0f392d0a1a0d18479f833bec59775511fbf79b19e834179a7d8ed1c8696ffed66";

    #[test]
    fn upstream_leanvm_160_kat_verifies_and_rejects_tampering() {
        let pk = hex::decode(KAT_PK).expect("valid pk hex");
        let sig = hex::decode(KAT_SIG).expect("valid sig hex");
        let msg: [u8; 40] = core::array::from_fn(|i| u8::try_from((7 * i + 3) & 0xff).unwrap_or(0));
        assert!(verify(&pk, &msg, &sig), "upstream 160-bit KAT must verify");

        let mut bad_msg = msg;
        bad_msg[0] ^= 1;
        assert!(!verify(&pk, &bad_msg, &sig));

        let mut bad_sig = sig.clone();
        bad_sig[100] ^= 1;
        assert!(!verify(&pk, &msg, &bad_sig));

        let mut bad_pk = pk.clone();
        bad_pk[0] ^= 1;
        assert!(!verify(&bad_pk, &msg, &sig));

        // Wrong lengths rejected cleanly
        assert!(!verify(&pk[..39], &msg, &sig));
        assert!(!verify(&pk, &msg[..31], &sig));
        assert!(!verify(&pk, &msg, &sig[..SIGNATURE_LEN - 1]));
    }
}
