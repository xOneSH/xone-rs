#![allow(clippy::unwrap_used, clippy::expect_used, clippy::as_conversions)]
//! P5, history seed client (`history_seed::fetch_from_seeds`):
//! a seeded generator makes one chunk of a fetch fail the way a dying or lying seed does (the
//! connection ends after k body bytes, one byte flips, extra bytes follow, the body never
//! starts). After the failed fetch the datadir must hold no `.part` file and only chunks with
//! their pinned digest; a clean retry from a good seed then installs every chunk. Revert checks:
//! skip the keccak check before the install and a flipped chunk lands in the datadir; skip the
//! `.part` removal on a failed download and the partial file stays.
//!
//! `XONE_P5_SEED_SEQS` sets the number of sequences (default 24), `XONE_P5_SEED` the first seed.

use std::{
    fs,
    io::{Read, Write},
    net::{Shutdown, TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
};

use alloy_primitives::{keccak256, B256};
use xone_node::history_seed::{
    build_manifest, chunk_pin_lines, fetch_from_seeds, parse_chunk_pins, serve_dir, Manifest,
    PinRef,
};
use xone_node::Service;

#[allow(clippy::disallowed_methods)]
fn env(k: &str, d: u64) -> u64 {
    std::env::var(k)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(d)
}

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (z ^ (z >> 31)) % n.max(1)
    }
}

fn pin() -> PinRef {
    PinRef {
        number: 900,
        hash: B256::repeat_byte(0x11),
    }
}

/// Two files per segment, so the lower one is closed and served.
fn write_source(root: &Path) {
    for seg in ["headers", "bodies", "receipts"] {
        let d = root.join(seg);
        fs::create_dir_all(&d).unwrap();
        for i in 0..2u64 {
            let mut body = vec![i as u8; 300 + 7 * i as usize];
            body.extend_from_slice(seg.as_bytes());
            fs::write(d.join(format!("{:010}.seg", i * 100_000)), body).unwrap();
        }
    }
}

#[derive(Clone, Copy)]
enum Fault {
    Truncate(usize),
    Flip(usize),
    Extra,
    NoBody,
}

/// A seed that serves the real manifest and the real chunks, except chunk `bad` with `fault`.
fn faulty_seed(
    root: PathBuf,
    manifest: Manifest,
    bad: String,
    fault: Fault,
) -> (String, Arc<AtomicBool>, thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let h = thread::spawn(move || {
        for c in l.incoming() {
            if flag.load(Ordering::SeqCst) {
                break;
            }
            let Ok(mut c) = c else { break };
            let mut buf = [0u8; 4096];
            let n = c.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let path = req.split_whitespace().nth(1).unwrap_or("").to_string();
            let body: Vec<u8> = if path == "/manifest" {
                serde_json::to_vec(&manifest).unwrap()
            } else {
                let rest = path.trim_start_matches("/chunk/");
                let (seg, name) = rest.split_once('/').unwrap();
                let mut b = fs::read(root.join(seg).join(name)).unwrap();
                if path.ends_with(&bad) {
                    let real = b.len();
                    match fault {
                        Fault::Truncate(k) => b.truncate(k.min(b.len().saturating_sub(1))),
                        Fault::Flip(k) => {
                            let i = k % b.len();
                            b[i] ^= 0x80;
                        }
                        Fault::Extra => b.extend_from_slice(b"extra"),
                        Fault::NoBody => b.clear(),
                    }
                    // the head still claims the real length, as a seed that dies mid-reply does
                    let _ = write!(
                        c,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        real
                    );
                    let _ = c.write_all(&b);
                    let _ = c.shutdown(Shutdown::Both);
                    continue;
                }
                b
            };
            let _ = write!(
                c,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = c.write_all(&body);
            let _ = c.shutdown(Shutdown::Both);
        }
    });
    (url, stop, h)
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in fs::read_dir(dir).into_iter().flatten().flatten() {
        if e.file_type().unwrap().is_dir() {
            walk(&e.path(), out);
        } else {
            out.push(e.path());
        }
    }
}

fn check_dest(dest: &Path, m: &Manifest, src: &Path, ctx: &str) {
    let mut files = Vec::new();
    walk(dest, &mut files);
    for f in files {
        let name = f.file_name().unwrap().to_str().unwrap();
        assert!(name.ends_with(".seg"), "{ctx}: orphan file {}", f.display());
        let seg = f.parent().unwrap().file_name().unwrap().to_str().unwrap();
        let ch = m
            .chunks
            .iter()
            .find(|c| c.segment == seg && format!("{:010}.seg", c.first) == name)
            .unwrap_or_else(|| panic!("{ctx}: {} is not in the manifest", f.display()));
        assert_eq!(
            keccak256(fs::read(&f).unwrap()),
            ch.keccak,
            "{ctx}: {} holds bytes that are not the pinned chunk",
            f.display()
        );
        assert_eq!(
            fs::read(&f).unwrap(),
            fs::read(src.join(seg).join(name)).unwrap()
        );
    }
}

fn one(seed: u64) {
    let mut r = Rng(seed);
    let tmp = std::env::temp_dir().join(format!("xone-p5-seed-{}-{seed}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let (src, dest) = (tmp.join("src"), tmp.join("dest"));
    fs::create_dir_all(&dest).unwrap();
    write_source(&src);
    let m = build_manifest(&src, pin()).unwrap();
    let cp = parse_chunk_pins(&chunk_pin_lines(&m)).unwrap();
    let pins = vec![(900, B256::repeat_byte(0x11))];
    let ctx = format!("seed {seed}");

    let c = &m.chunks[r.below(m.chunks.len() as u64) as usize];
    let bad = format!("{:010}.seg", c.first);
    let fault = match r.below(4) {
        0 => Fault::Truncate(r.below(c.bytes) as usize),
        1 => Fault::Flip(r.below(c.bytes) as usize),
        2 => Fault::Extra,
        _ => Fault::NoBody,
    };
    let (url, stop, h) = faulty_seed(src.clone(), m.clone(), bad, fault);
    let res = fetch_from_seeds(std::slice::from_ref(&url), &pins, &cp, &dest);
    let err = res
        .err()
        .unwrap_or_else(|| panic!("{ctx}: a faulty chunk was accepted"));
    if matches!(fault, Fault::Extra) {
        // only the reply cap refuses this before the hash check
        let msg = err.to_string();
        assert!(msg.contains("larger than"), "{ctx}: cap not hit: {msg}");
    }
    check_dest(&dest, &m, &src, &ctx);
    stop.store(true, Ordering::SeqCst);
    let _ = TcpStream::connect(url.trim_start_matches("http://"));
    h.join().unwrap();

    // restart: a good seed completes the import, and the committed chunks are kept
    let (mut good, gurl) = serve_dir(src.clone(), pin(), "127.0.0.1:0").unwrap();
    fetch_from_seeds(&[gurl], &pins, &cp, &dest).unwrap();
    good.stop();
    let mut files = Vec::new();
    walk(&dest, &mut files);
    assert_eq!(
        files.len(),
        m.chunks.len(),
        "{ctx}: chunks missing after retry"
    );
    check_dest(&dest, &m, &src, &ctx);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn a_seed_that_fails_mid_chunk_leaves_only_pinned_chunks_and_a_retry_completes() {
    let first = env("XONE_P5_SEED", 1);
    for s in first..first + env("XONE_P5_SEED_SEQS", 24) {
        one(s);
    }
}
