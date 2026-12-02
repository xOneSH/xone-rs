//! Pieces shared by the cloud KMS backends (`aws-kms`, `gcp-kms`): SPKI and DER signature
//! parsing, endpoint parsing, and one HTTP round trip over the repo TLS client.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use alloy_primitives::Address;
use rustls::pki_types::ServerName;
use rustls::{ClientConnection, StreamOwned};

const TIMEOUT: Duration = Duration::from_secs(10);

/// DER `SubjectPublicKeyInfo` of an `ECC_SECG_P256K1` key (what `GetPublicKey` returns) to
/// its address. The fixed 23-byte header is `id-ecPublicKey` + `secp256k1` + BIT STRING.
pub fn address_from_spki(der: &[u8]) -> Result<Address, String> {
    const HEAD: [u8; 23] = [
        0x30, 0x56, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05,
        0x2b, 0x81, 0x04, 0x00, 0x0a, 0x03, 0x42, 0x00,
    ];
    if der.len() != 88 || der[..23] != HEAD {
        return Err("KMS public key is not an uncompressed secp256k1 SPKI".into());
    }
    crate::remote::address_from_secp(&der[23..]).map_err(|e| e.to_string())
}

/// `r || s` from a DER `ECDSA-Sig-Value` (`SEQUENCE { INTEGER r, INTEGER s }`).
pub fn rs_from_der(der: &[u8]) -> Result<[u8; 64], String> {
    let bad = || "KMS signature is not a DER ECDSA signature".to_string();
    // every length here is below 128 for secp256k1: single-byte form only
    let [0x30, n, rest @ ..] = der else {
        return Err(bad());
    };
    if usize::from(*n) != rest.len() {
        return Err(bad());
    }
    let mut out = [0u8; 64];
    let mut rest = rest;
    for half in out.chunks_mut(32) {
        let [0x02, l, tail @ ..] = rest else {
            return Err(bad());
        };
        let l = usize::from(*l);
        if l == 0 || l > tail.len() || tail[0] & 0x80 != 0 {
            return Err(bad());
        }
        let mut int = &tail[..l];
        while int.len() > 1 && int[0] == 0 {
            int = &int[1..];
        }
        if int.len() > 32 {
            return Err(bad());
        }
        half[32 - int.len()..].copy_from_slice(int);
        rest = &tail[l..];
    }
    if rest.is_empty() {
        Ok(out)
    } else {
        Err(bad())
    }
}

/// `(tls, host, port)` of an `http(s)://host[:port]` URL; `http://` only to loopback.
pub fn parse_endpoint(url: &str, what: &str) -> Result<(bool, String, u16), String> {
    let (tls, rest) = match url.split_once("://") {
        Some(("https", r)) => (true, r),
        Some(("http", r)) => (false, r),
        _ => return Err(format!("{what} endpoint must be http:// or https://")),
    };
    let rest = rest.trim_end_matches('/');
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (
            h,
            p.parse().map_err(|_| format!("bad {what} endpoint port"))?,
        ),
        None => (rest, if tls { 443 } else { 80 }),
    };
    if !tls && !crate::remote::is_loopback(host) {
        return Err(format!("plain http {what} endpoint is for loopback only"));
    }
    Ok((tls, host.into(), port))
}

/// Send `req`, read the whole reply (at most 1 MiB).
pub fn round_trip(tls: bool, host: &str, port: u16, req: &[u8]) -> Result<Vec<u8>, String> {
    let io = |e: std::io::Error| e.to_string();
    let addr = (host, port)
        .to_socket_addrs()
        .map_err(io)?
        .next()
        .ok_or("KMS host does not resolve")?;
    let tcp = TcpStream::connect_timeout(&addr, TIMEOUT).map_err(io)?;
    tcp.set_read_timeout(Some(TIMEOUT)).map_err(io)?;
    tcp.set_write_timeout(Some(TIMEOUT)).map_err(io)?;
    let mut buf = Vec::new();
    if tls {
        let cfg = crate::remote::client_config(&crate::remote::TlsOptions::default())?;
        let name = ServerName::try_from(host.to_string()).map_err(|e| e.to_string())?;
        let conn = ClientConnection::new(cfg, name).map_err(|e| e.to_string())?;
        let mut s = StreamOwned::new(conn, tcp);
        s.write_all(req).map_err(io)?;
        // a missing close_notify ends the read with an error; Content-Length checks the body
        let _ = s.take(1 << 20).read_to_end(&mut buf);
    } else {
        let mut s = tcp;
        s.write_all(req).map_err(io)?;
        s.take(1 << 20).read_to_end(&mut buf).map_err(io)?;
    }
    Ok(buf)
}
