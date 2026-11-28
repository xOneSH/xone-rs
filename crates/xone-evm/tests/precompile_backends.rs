//! #2598: 0x01 (ECRECOVER) runs on libsecp256k1 and 0x0b-0x11 (BLS12-381) on blst, through revm's
//! `secp256k1` and `blst` features. This test proves the switch changes no consensus result:
//!
//! - ECRECOVER: libsecp256k1 against revm's k256 path (both compiled in) on the same inputs.
//! - every backend-sensitive precompile: the digest of (status, gas, output) over a fixed corpus
//!   equals `tests/data/precompile_backends.txt`, recorded on the previous backends (k256 and
//!   arkworks) before the switch. `UPDATE_GOLDEN=1` rewrites it; only do that on a reviewed
//!   corpus change, never to make a backend change pass.
//!
//! A halt is compared by kind only (it burns all gas whatever its reason), so the digest takes
//! `Success`, `Revert` or `Halt`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use alloy_primitives::{hex, keccak256, Address, B256, B512};
use revm::precompile::PrecompileStatus;
use xone_chainspec::Network;
use xone_evm::{
    precompiles::{row, PrecompileRow},
    spec::rules,
};

fn prague_row() -> PrecompileRow {
    let spec = Network::Net2040.spec();
    let n = 18_000; // pragueBlock
    let r = rules(&spec, n).expect("prague rules");
    row(&spec, &r, n)
}

/// xorshift64*: a fixed corpus without a dependency.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next().to_le_bytes()[0]).collect()
    }
}

fn addr(n: u8) -> Address {
    let mut a = [0u8; 20];
    a[19] = n;
    Address::from(a)
}

/// A 64-byte EIP-2537 field element from a 48-byte big-endian value.
fn fp(hex48: &str) -> Vec<u8> {
    let mut v = vec![0u8; 16];
    v.extend(hex::decode(hex48).unwrap());
    v
}

fn g1_gen() -> Vec<u8> {
    let mut v = fp("17f1d3a73197d7942695638c4fa9ac0fc3688c4f9774b905a14e3a3f171bac586c55e83ff97a1aeffb3af00adb22c6bb");
    v.extend(fp("08b3f481e3aaa0f1a09e30ed741d8ae4fcf5e095d5d00af600db18cb2c04b3edd03cc744a2888ae40caa232946c5e7e1"));
    v
}

fn g2_gen() -> Vec<u8> {
    let mut v = fp("024aa2b2f08f0a91260805272dc51051c6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8");
    v.extend(fp("13e02b6052719f607dacd3a088274f65596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e"));
    v.extend(fp("0ce5d527727d6e118cc9cdc6da2e351aadfd9baa8cbdd3a76d429a695160d12c923ac9cc3baca289e193548608b82801"));
    v.extend(fp("0606c4a02ea734cc32acd2b02bc28b99cb3e287e85a763af267492ab572e99ab3f370d275cec1da1aaa9075ff05f79be"));
    v
}

/// A field element below p (the top 48-byte limb starts below 0x1a).
fn small_fp(r: &mut Rng) -> Vec<u8> {
    let mut v = vec![0u8; 16];
    let mut b = r.bytes(48);
    b[0] %= 0x1a;
    v.extend(b);
    v
}

struct Digest {
    rows: Vec<(u8, Vec<u8>)>,
}

impl Digest {
    /// Runs `input` on precompile `n`; returns its output when it succeeded.
    fn run(&mut self, row: &PrecompileRow, n: u8, input: &[u8]) -> Option<Vec<u8>> {
        let r = row
            .run(&addr(n), input)
            .expect("precompile is active at Prague");
        let mut rec = Vec::new();
        let out = match r {
            Ok(o) => {
                let tag = match o.status {
                    PrecompileStatus::Success => 0u8,
                    PrecompileStatus::Revert => 1,
                    PrecompileStatus::Halt(_) => 2,
                };
                rec.push(tag);
                rec.extend(o.gas_used.to_be_bytes());
                if tag != 2 {
                    rec.extend(o.bytes.iter());
                }
                (tag == 0).then(|| o.bytes.to_vec())
            }
            Err(_) => {
                rec.push(3);
                None
            }
        };
        self.rows.push((n, rec));
        out
    }

    fn by_precompile(&self) -> String {
        let mut s = String::new();
        for n in [0x01u8, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11] {
            let mut buf = Vec::new();
            let mut count = 0;
            for (k, rec) in &self.rows {
                if *k == n {
                    count += 1;
                    buf.extend(u32::try_from(rec.len()).unwrap().to_be_bytes());
                    buf.extend(rec);
                }
            }
            s.push_str(&format!("0x{n:02x} {count} {:x}\n", keccak256(&buf)));
        }
        s
    }
}

fn corpus() -> Digest {
    let row = prague_row();
    let mut d = Digest { rows: vec![] };
    let mut r = Rng(0x2598_2598_2598_2598);
    // ECRECOVER: random r, s, v in {27, 28, other}; about half of the r values are on the curve
    for i in 0..400 {
        let mut input = r.bytes(32);
        input.extend([0u8; 31]);
        input.push(match i % 5 {
            0 => 29,
            k => 27 + u8::from(k % 2 == 1),
        });
        input.extend(r.bytes(64));
        if i % 37 == 0 {
            input.truncate(100);
        }
        d.run(&row, 0x01, &input);
    }
    // G1 points k*G from G1MSM, then G1ADD and multi-point MSM over them
    let mut g1 = vec![vec![0u8; 128]];
    for _ in 0..24 {
        let mut input = g1_gen();
        input.extend(r.bytes(32));
        if let Some(p) = d.run(&row, 0x0c, &input) {
            g1.push(p);
        }
    }
    let mut g2 = vec![vec![0u8; 256]];
    for _ in 0..12 {
        let mut input = g2_gen();
        input.extend(r.bytes(32));
        if let Some(p) = d.run(&row, 0x0e, &input) {
            g2.push(p);
        }
    }
    for i in 0..g1.len() {
        let j = (i * 7 + 3) % g1.len();
        d.run(&row, 0x0b, &[g1[i].clone(), g1[j].clone()].concat());
        let k = (2 + i % 4).min(g1.len());
        let mut msm = Vec::new();
        for p in g1.iter().skip(i).take(k) {
            msm.extend(p);
            msm.extend(r.bytes(32));
        }
        if !msm.is_empty() {
            d.run(&row, 0x0c, &msm);
        }
    }
    for i in 0..g2.len() {
        let j = (i * 5 + 1) % g2.len();
        d.run(&row, 0x0d, &[g2[i].clone(), g2[j].clone()].concat());
        let mut msm = g2[i].clone();
        msm.extend(r.bytes(32));
        msm.extend(&g2[j]);
        msm.extend(r.bytes(32));
        d.run(&row, 0x0e, &msm);
    }
    // pairing checks: 1 to 3 pairs, plus e(aG1, G2) * e(-...) is not built: random pairs give 0
    for i in 0..10 {
        let mut input = Vec::new();
        for k in 0..(1 + i % 3) {
            input.extend(&g1[(i + k) % g1.len()]);
            input.extend(&g2[(i * 3 + k) % g2.len()]);
        }
        d.run(&row, 0x0f, &input);
    }
    // map to curve
    for _ in 0..40 {
        d.run(&row, 0x10, &small_fp(&mut r));
        let input = [small_fp(&mut r), small_fp(&mut r)].concat();
        d.run(&row, 0x11, &input);
    }
    // malformed: random bytes of the right and wrong lengths, an fp at or above p
    for (n, len) in [
        (0x0b, 256),
        (0x0c, 160),
        (0x0d, 512),
        (0x0e, 288),
        (0x0f, 384),
        (0x10, 64),
        (0x11, 128),
    ] {
        for extra in [0usize, 1] {
            d.run(&row, n, &r.bytes(len + extra));
        }
        let mut high = vec![0xffu8; len];
        for chunk in high.chunks_mut(64) {
            chunk[..16].fill(0);
        }
        d.run(&row, n, &high);
    }
    d
}

#[test]
fn ecrecover_libsecp256k1_equals_k256() {
    use revm::precompile::secp256k1::{bitcoin_secp256k1, k256};
    let mut r = Rng(7);
    let mut ok = 0;
    for _ in 0..2000 {
        let sig = B512::from_slice(&r.bytes(64));
        let msg = B256::from_slice(&r.bytes(32));
        for recid in 0..2u8 {
            let a = k256::ecrecover(&sig, recid, &msg).ok();
            let b = bitcoin_secp256k1::ecrecover(&sig, recid, &msg).ok();
            assert_eq!(a, b, "sig {sig} recid {recid} msg {msg}");
            ok += usize::from(a.is_some());
        }
    }
    assert!(ok > 1000, "too few recoverable inputs: {ok}");
}

#[test]
#[allow(clippy::disallowed_methods)] // UPDATE_GOLDEN, as UPDATE_DOCS elsewhere
fn precompile_outputs_equal_the_pre_switch_golden() {
    let got = corpus().by_precompile();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/precompile_backends.txt"
    );
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::write(path, &got).unwrap();
        return;
    }
    let want = std::fs::read_to_string(path).unwrap();
    assert_eq!(got, want, "a precompile backend changed a consensus result");
}

/// Per-call time of 0x01, a one-point G1MSM and a two-pair pairing check.
/// `cargo test --release -p xone-evm --test precompile_backends -- --ignored --nocapture`.
#[test]
#[ignore = "timing, run by hand"]
fn backend_timing() {
    let row = prague_row();
    let mut r = Rng(11);
    let time = |n: u8, input: &[u8], iters: u32| {
        let t = std::time::Instant::now();
        for _ in 0..iters {
            std::hint::black_box(row.run(&addr(n), std::hint::black_box(input)));
        }
        t.elapsed().as_nanos() / u128::from(iters)
    };
    let mut ec = r.bytes(32);
    ec.extend([0u8; 31]);
    ec.push(27);
    ec.extend(
        hex::decode("e8f3cc2a7a1b8f55aa6b2c3d9c8e1f4b6a3d2c1b0a99887766554433221100ff").unwrap(),
    );
    ec.extend(r.bytes(32));
    let mut msm = g1_gen();
    msm.extend(r.bytes(32));
    let mut pair = Vec::new();
    for _ in 0..2 {
        pair.extend(g1_gen());
        pair.extend(g2_gen());
    }
    println!(
        "ecrecover {} ns, g1msm(1) {} ns, pairing(2) {} ns",
        time(0x01, &ec, 2000),
        time(0x0c, &msm, 500),
        time(0x0f, &pair, 50)
    );
}
