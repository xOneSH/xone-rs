//! Keccak-256 of many independent inputs.
//!
//! [`keccak256_many`] returns the same bytes as [`alloy_primitives::keccak256`] on every input.
//! On x86_64, when the CPU has AVX2, groups of four inputs share one permutation. Every other
//! input, and every other machine, uses the one-lane hash. Keccak-f[1600] here is the FIPS 202
//! permutation (theta, the rho/pi cycle, chi, iota); the padding is the Keccak pad `10*1` with
//! domain byte `0x01`, which is what `keccak256` uses.

use alloy_primitives::{keccak256, B256};

#[cfg(target_arch = "x86_64")]
mod avx2;

/// One rate block of Keccak-256 (136 bytes) from `msg` at `offset`, and whether this block
/// finishes the message. A block that is full still leaves the padding block for the next call.
pub(crate) fn take_block(msg: &[u8], offset: usize) -> ([u8; 136], usize, bool) {
    let mut block = [0u8; 136];
    let rest = msg.len().saturating_sub(offset);
    if rest >= 136 {
        block.copy_from_slice(&msg[offset..offset + 136]);
        return (block, offset + 136, false);
    }
    block[..rest].copy_from_slice(&msg[offset..]);
    block[rest] ^= 0x01;
    block[135] ^= 0x80;
    (block, msg.len(), true)
}

/// The Keccak-256 of each input, in order. Groups of four use AVX2 when the CPU has it.
pub fn keccak256_many(inputs: &[&[u8]]) -> Vec<B256> {
    #[cfg(target_arch = "x86_64")]
    if std::is_x86_feature_detected!("avx2") {
        return avx2::many(inputs);
    }
    inputs.iter().copied().map(keccak256).collect()
}

/// How many AVX2 groups [`keccak256_many`] has hashed in this process. A test uses it to see
/// that the four-lane path ran. It stays zero when the CPU has no AVX2.
pub fn lane_batches() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        avx2::BATCHES.load(std::sync::atomic::Ordering::Relaxed)
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rho offsets of the 24-cycle that starts at lane 1 (lane 0 is not rotated). FIPS 202.
    const RHO: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    /// Pi step as a cycle of lane indexes. FIPS 202.
    const PI: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];

    fn permute(a: &mut [u64; 25]) {
        for &rc in &RC {
            let mut c = [0u64; 5];
            for x in 0..5 {
                for y in 0..5 {
                    c[x] ^= a[5 * y + x];
                }
            }
            for x in 0..5 {
                let t = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
                for y in 0..5 {
                    a[5 * y + x] ^= t;
                }
            }
            let mut last = a[1];
            for x in 0..24 {
                let j = PI[x];
                let tmp = a[j];
                a[j] = last.rotate_left(RHO[x]);
                last = tmp;
            }
            for y in 0..5 {
                let base = 5 * y;
                let row = [a[base], a[base + 1], a[base + 2], a[base + 3], a[base + 4]];
                for x in 0..5 {
                    a[base + x] = row[x] ^ (!row[(x + 1) % 5] & row[(x + 2) % 5]);
                }
            }
            a[0] ^= rc;
        }
    }

    fn xor_block(state: &mut [u64; 25], block: &[u8; 136]) {
        for i in 0..17 {
            let mut b = [0u8; 8];
            b.copy_from_slice(&block[i * 8..i * 8 + 8]);
            state[i] ^= u64::from_le_bytes(b);
        }
    }

    fn squeeze(state: &[u64; 25]) -> B256 {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[i * 8..i * 8 + 8].copy_from_slice(&state[i].to_le_bytes());
        }
        B256::from(out)
    }

    /// The one-lane sponge with the same padding as the four-lane path. The tests compare it
    /// with `keccak256` so a wrong round shows up before the AVX2 transcription is blamed.
    fn keccak256_scalar(msg: &[u8]) -> B256 {
        let mut state = [0u64; 25];
        let mut offset = 0;
        loop {
            let (block, next, done) = take_block(msg, offset);
            xor_block(&mut state, &block);
            permute(&mut state);
            if done {
                break;
            }
            offset = next;
        }
        squeeze(&state)
    }

    #[test]
    fn scalar_sponge_matches_keccak256_on_every_length_up_to_three_blocks() {
        assert_eq!(keccak256_scalar(b""), keccak256(b""));
        assert_eq!(keccak256_scalar(b"abc"), keccak256(b"abc"));
        for n in 0..400 {
            let msg: Vec<u8> = (0..n).map(|i| u8::try_from(i % 251).unwrap_or(0)).collect();
            assert_eq!(keccak256_scalar(&msg), keccak256(&msg), "len {n}");
        }
    }

    #[test]
    fn four_lanes_match_keccak256_for_mixed_lengths() {
        let samples: [&[u8]; 12] = [
            b"",
            b"a",
            b"abc",
            &[0x5a; 1],
            &[0x11; 135],
            &[0x22; 136],
            &[0x33; 137],
            &[0x44; 200],
            &[0x55; 271],
            &[0x66; 272],
            &[0x77; 273],
            &[0x88; 1000],
        ];
        let got = keccak256_many(&samples);
        for (i, s) in samples.iter().enumerate() {
            assert_eq!(got[i], keccak256(*s), "sample {i} len {}", s.len());
        }
        let mut bag: Vec<Vec<u8>> = Vec::new();
        let mut state = 0x1234_5678_u64;
        for n in 0u32..64 {
            state = state
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                .wrapping_add(u64::from(n));
            let len = usize::try_from(state % 500).unwrap_or(0);
            bag.push(
                (0..len)
                    .map(|i| u8::try_from((state >> (i % 8)) & 0xff).unwrap_or(0))
                    .collect(),
            );
        }
        let refs: Vec<&[u8]> = bag.iter().map(Vec::as_slice).collect();
        let got = keccak256_many(&refs);
        assert_eq!(got.len(), refs.len());
        for (i, s) in refs.iter().enumerate() {
            assert_eq!(got[i], keccak256(*s), "random {i}");
        }
        // three leftovers after the groups of four, plus a single input
        assert_eq!(keccak256_many(&[b"zz"]), vec![keccak256(b"zz")]);
        assert_eq!(keccak256_many(&[]), Vec::<B256>::new());
    }

    /// Local timing of one-lane and four-lane hashes. Not a block-import replay: it only
    /// times the hash of independent buffers. Run with `--ignored` in release.
    #[test]
    #[ignore = "timing only; cargo test -p xone-keccak --release lane_timing -- --ignored --nocapture"]
    fn lane_timing() {
        let time_len = |len: usize| {
            // distinct buffers: the one-lane hash keeps a global cache, and a repeated
            // buffer would time the cache instead of Keccak
            let bag: Vec<Vec<u8>> = (0..4096u32)
                .map(|n| {
                    let mut v = vec![0u8; len];
                    v[..4].copy_from_slice(&n.to_le_bytes());
                    v
                })
                .collect();
            let refs: Vec<&[u8]> = bag.iter().map(Vec::as_slice).collect();
            let once = |f: fn(&[&[u8]])| {
                let t = std::time::Instant::now();
                for _ in 0..20 {
                    f(&refs);
                }
                t.elapsed()
            };
            let scalar = once(|xs| {
                for x in xs {
                    std::hint::black_box(keccak256(x));
                }
            });
            let lanes = once(|xs| {
                std::hint::black_box(keccak256_many(xs));
            });
            eprintln!(
                "len {len}: scalar {scalar:?} lanes {lanes:?} inputs {}",
                refs.len()
            );
        };
        time_len(64);
        time_len(80);
        time_len(200);
    }
}
