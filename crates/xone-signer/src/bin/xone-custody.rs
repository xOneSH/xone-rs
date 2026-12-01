//! `xone-custody`: reference custody service for the remote-signer envelope, PKCS#11 backend.
//!
//! xone-custody --listen 127.0.0.1:9000 --state-dir DIR --pkcs11.module LIB.so \
//!   --pkcs11.slot 0 --pkcs11.label NAME --pkcs11.pin-file FILE [--address 0x..]
//!
//! Plain HTTP, loopback only: put a TLS terminator in front for any other host.

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;

use xone_signer::custody::{pkcs11::Pkcs11Key, serve, Custody};

fn need<T>(o: Option<T>, n: &str) -> Result<T, String> {
    o.ok_or(format!("{n} is required"))
}

fn run() -> Result<(), String> {
    let mut a = std::env::args().skip(1);
    let (mut listen, mut state, mut module, mut slot, mut label, mut pin, mut addr) = (
        "127.0.0.1:9000".to_string(),
        None,
        None,
        0u64,
        None,
        None,
        None,
    );
    while let Some(flag) = a.next() {
        let v = a.next().ok_or(format!("{flag} needs a value"))?;
        match flag.as_str() {
            "--listen" => listen = v,
            "--state-dir" => state = Some(PathBuf::from(v)),
            "--pkcs11.module" => module = Some(PathBuf::from(v)),
            "--pkcs11.slot" => slot = v.parse().map_err(|_| "bad --pkcs11.slot")?,
            "--pkcs11.label" => label = Some(v),
            "--pkcs11.pin-file" => pin = Some(PathBuf::from(v)),
            "--address" => addr = Some(v.parse().map_err(|_| "bad --address")?),
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    let l = TcpListener::bind(&listen).map_err(|e| format!("{listen}: {e}"))?;
    if !l
        .local_addr()
        .map_err(|e| e.to_string())?
        .ip()
        .is_loopback()
    {
        return Err("non-loopback listen needs TLS, which this build does not have".into());
    }
    let key = Pkcs11Key::open(
        &need(module, "--pkcs11.module")?,
        slot,
        &need(label, "--pkcs11.label")?,
        &need(pin, "--pkcs11.pin-file")?,
        addr,
    )?;
    let c = Custody::open(key, need(state, "--state-dir")?).map_err(|e| e.to_string())?;
    serve(Arc::new(c), l).map_err(|e| e.to_string())
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xone-custody: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
