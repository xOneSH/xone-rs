//! Lab tool for `SHA256SUMS.pq.sig` (SLH-DSA-SHA2-128s). Research only; see `release_sig.rs`.
//!
//! ```text
//! pqrelsig keygen --out DIR            # DIR/lab.pk.hex, DIR/lab.sk.hex (throwaway lab key)
//! pqrelsig sign   --sk FILE --sums SHA256SUMS --out SHA256SUMS.pq.sig
//! pqrelsig verify --pk FILE --sums SHA256SUMS --sig SHA256SUMS.pq.sig   # exit 0 = valid
//! ```
//! Full release check (AND rule): `gpg --verify SHA256SUMS.sig SHA256SUMS && pqrelsig verify ...`.

#[path = "../release_sig.rs"]
mod release_sig;

use alloy_primitives::hex;
use std::{fs, process::exit};

fn arg(args: &[String], name: &str) -> String {
    let i = args.iter().position(|a| a == name);
    i.and_then(|i| args.get(i + 1)).cloned().unwrap_or_else(|| {
        eprintln!("missing {name}");
        exit(2)
    })
}

fn read_hex(path: &str) -> Vec<u8> {
    hex::decode(fs::read_to_string(path).expect("read key").trim()).expect("hex key")
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("keygen") => {
            let dir = arg(&args, "--out");
            fs::create_dir_all(&dir).expect("mkdir");
            let (pk, sk) = release_sig::keygen();
            fs::write(format!("{dir}/lab.pk.hex"), hex::encode(pk)).expect("write pk");
            fs::write(format!("{dir}/lab.sk.hex"), hex::encode(sk)).expect("write sk");
        }
        Some("sign") => {
            let sums = fs::read(arg(&args, "--sums")).expect("read sums");
            let sig =
                release_sig::sign(&read_hex(&arg(&args, "--sk")), &sums).unwrap_or_else(|e| {
                    eprintln!("{e}");
                    exit(1)
                });
            fs::write(arg(&args, "--out"), sig).expect("write sig");
        }
        Some("verify") => {
            let sums = fs::read(arg(&args, "--sums")).expect("read sums");
            let sig = fs::read(arg(&args, "--sig")).unwrap_or_default();
            if !release_sig::verify(&read_hex(&arg(&args, "--pk")), &sums, &sig) {
                eprintln!("pq signature INVALID");
                exit(1);
            }
            println!("pq signature valid");
        }
        _ => {
            eprintln!("usage: pqrelsig keygen|sign|verify (see source header)");
            exit(2);
        }
    }
}
