//! Four Keccak-f[1600] permutations in the lanes of AVX2. Each lane is one independent
//! message. A lane that has already been padded is restored after later permutations, so a
//! short message beside a long one is not hashed again.
#![allow(unsafe_code)]

use std::sync::atomic::AtomicU64;

use alloy_primitives::{keccak256, B256};

use crate::take_block;

/// Groups of four passed to the AVX2 permutation.
pub(crate) static BATCHES: AtomicU64 = AtomicU64::new(0);

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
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

pub(crate) fn many(inputs: &[&[u8]]) -> Vec<B256> {
    let mut out = Vec::with_capacity(inputs.len());
    let mut i = 0;
    while i + 4 <= inputs.len() {
        // The caller checked AVX2. `hash4` runs the permutation.
        let four = unsafe { hash4([inputs[i], inputs[i + 1], inputs[i + 2], inputs[i + 3]]) };
        out.extend(four);
        BATCHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        i += 4;
    }
    while i < inputs.len() {
        out.push(keccak256(inputs[i]));
        i += 1;
    }
    out
}

fn xor_lane(state: &mut [[u64; 4]; 25], lane: usize, block: &[u8; 136]) {
    for i in 0..17 {
        let mut b = [0u8; 8];
        b.copy_from_slice(&block[i * 8..i * 8 + 8]);
        state[i][lane] ^= u64::from_le_bytes(b);
    }
}

fn squeeze(state: &[[u64; 4]; 25], lane: usize) -> B256 {
    let mut out = [0u8; 32];
    for i in 0..4 {
        out[i * 8..i * 8 + 8].copy_from_slice(&state[i][lane].to_le_bytes());
    }
    B256::from(out)
}

/// Rotate each 64-bit lane left. `n` is one of the Keccak rho offsets, or 1 (the theta
/// rotate). The immediate shift is what the CPU actually runs; a variable shift was slower
/// than the one-lane hash on the same inputs.
///
/// # Safety
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
unsafe fn rotl(x: std::arch::x86_64::__m256i, n: u32) -> std::arch::x86_64::__m256i {
    use std::arch::x86_64::{_mm256_or_si256, _mm256_slli_epi64, _mm256_srli_epi64};
    macro_rules! by {
        ($n:literal) => {
            _mm256_or_si256(_mm256_slli_epi64(x, $n), _mm256_srli_epi64(x, 64 - $n))
        };
    }
    match n {
        1 => by!(1),
        2 => by!(2),
        3 => by!(3),
        6 => by!(6),
        8 => by!(8),
        10 => by!(10),
        14 => by!(14),
        15 => by!(15),
        18 => by!(18),
        20 => by!(20),
        21 => by!(21),
        25 => by!(25),
        27 => by!(27),
        28 => by!(28),
        36 => by!(36),
        39 => by!(39),
        41 => by!(41),
        43 => by!(43),
        44 => by!(44),
        45 => by!(45),
        55 => by!(55),
        56 => by!(56),
        61 => by!(61),
        62 => by!(62),
        _ => x,
    }
}

/// # Safety
/// The CPU must support AVX2. [`crate::keccak256_many`] checks that before calling [`many`].
#[target_feature(enable = "avx2")]
unsafe fn hash4(msgs: [&[u8]; 4]) -> [B256; 4] {
    let mut state = [[0u64; 4]; 25];
    let mut offset = [0usize; 4];
    let mut finished = [false; 4];
    loop {
        let mut absorb = [false; 4];
        for lane in 0..4 {
            if finished[lane] {
                continue;
            }
            let (block, next, done) = take_block(msgs[lane], offset[lane]);
            xor_lane(&mut state, lane, &block);
            offset[lane] = next;
            finished[lane] = done;
            absorb[lane] = true;
        }
        if absorb == [false; 4] {
            break;
        }
        let snap = state;
        permute(&mut state);
        for lane in 0..4 {
            if absorb[lane] {
                continue;
            }
            for i in 0..25 {
                state[i][lane] = snap[i][lane];
            }
        }
        if finished == [true; 4] {
            break;
        }
    }
    [
        squeeze(&state, 0),
        squeeze(&state, 1),
        squeeze(&state, 2),
        squeeze(&state, 3),
    ]
}

/// # Safety
/// The CPU must support AVX2.
#[target_feature(enable = "avx2")]
unsafe fn permute(a: &mut [[u64; 4]; 25]) {
    use std::arch::x86_64::{
        __m256i, _mm256_andnot_si256, _mm256_loadu_si256, _mm256_set1_epi64x, _mm256_storeu_si256,
        _mm256_xor_si256,
    };

    let mut s: [__m256i; 25] = [_mm256_set1_epi64x(0); 25];
    for i in 0..25 {
        s[i] = _mm256_loadu_si256(a[i].as_ptr().cast());
    }
    for &rc in &RC {
        let mut c = [_mm256_set1_epi64x(0); 5];
        for x in 0..5 {
            c[x] = s[x];
            for y in 1..5 {
                c[x] = _mm256_xor_si256(c[x], s[5 * y + x]);
            }
        }
        let mut d = [_mm256_set1_epi64x(0); 5];
        for x in 0..5 {
            let rot = rotl(c[(x + 1) % 5], 1);
            d[x] = _mm256_xor_si256(c[(x + 4) % 5], rot);
        }
        for y in 0..5 {
            for x in 0..5 {
                s[5 * y + x] = _mm256_xor_si256(s[5 * y + x], d[x]);
            }
        }
        let mut last = s[1];
        for x in 0..24 {
            let j = PI[x];
            let tmp = s[j];
            s[j] = rotl(last, RHO[x]);
            last = tmp;
        }
        for y in 0..5 {
            let base = 5 * y;
            let row = [s[base], s[base + 1], s[base + 2], s[base + 3], s[base + 4]];
            for x in 0..5 {
                let mixed = _mm256_andnot_si256(row[(x + 1) % 5], row[(x + 2) % 5]);
                s[base + x] = _mm256_xor_si256(row[x], mixed);
            }
        }
        let rc = _mm256_set1_epi64x(i64::from_ne_bytes(rc.to_ne_bytes()));
        s[0] = _mm256_xor_si256(s[0], rc);
    }
    for i in 0..25 {
        _mm256_storeu_si256(a[i].as_mut_ptr().cast(), s[i]);
    }
}
