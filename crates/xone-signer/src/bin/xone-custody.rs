//! `xone-custody`: reference custody service for the remote-signer envelope.
//!
//! xone-custody --state-dir DIR [--listen unix:PATH | --listen HOST:PORT] [--auth-token-file F] \
//!   (--pkcs11.module LIB.so --pkcs11.slot 0 --pkcs11.label NAME --pkcs11.pin-file FILE [--address 0x..]
//!    | --aws-kms.key-id ID --aws-kms.region R [--aws-kms.endpoint URL] [--aws-kms.credentials-file F]
//!    | --gcp-kms.key-version projects/../cryptoKeyVersions/N [--gcp-kms.token-file F] [--gcp-kms.endpoint URL]
//!    | --software-key-file FILE --chain-id N)
//!   [--tls-cert F --tls-key F --tls-client-ca F [--tls-policy compatible|tls13|pq-only|mlkem1024]] [--init-fence]
//!
//! Callers are authenticated. The default listener is `unix:<state-dir>/custody.sock`, mode 0600
//! in a 0700 directory owned by the service user. A plain TCP listener must be loopback and needs
//! `--auth-token-file` (mode 0600; the node sends it with `--signer.token-file`). With the three
//! `--tls-*` files the listener speaks TLS and requires a client certificate signed by the client
//! CA (mutual TLS); only then may it listen on a non-loopback address, and a token is optional.
//! `--tls-policy` defaults to `compatible`, which keeps TLS 1.2 and classical groups.
//! `tls13` serves TLS 1.3 only. `pq-only` and `mlkem1024` additionally require
//! `X25519MLKEM768` or `MLKEM1024`, respectively. The negotiated group is logged at debug.
//! Whoever passes this check can get any digest signed: the domain is not part of what is signed.
//!
//! The state directory must hold the fence file of the key (`fence-<address>`). It is written
//! on the first start only when `--init-fence` is given; without the flag a missing file is
//! refused, since a lost state directory would otherwise restart at fence 0.
//!
//! Logs go to stderr, one text line per event at `info` and above (accept errors, the
//! connection cap, HSM re-logins). No digest, key, PIN or token is ever logged. `--software-key-file` is for tests and development and is refused
//! for chain ids 50 and 1. The binary is built only with the `pkcs11` feature (the PKCS#11
//! flags); the AWS KMS flags also need the `aws-kms` feature (credentials from AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY and optional
//! AWS_SESSION_TOKEN, or a 0600 `NAME=value` file); the Google Cloud KMS flags need `gcp-kms`
//! (OAuth2 token from a 0600 file, GOOGLE_OAUTH_ACCESS_TOKEN, or the GCE metadata server).

use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::Arc;

use xone_signer::custody::{
    bind_unix, check_fence_file, serve_tls, serve_unix, tls_server_config, Custody, KeyBackend,
    SoftKey,
};
use xone_signer::remote::Policy;
use xone_signer::token::BearerToken;

fn need<T>(o: Option<T>, n: &str) -> Result<T, String> {
    o.ok_or(format!("{n} is required"))
}

fn hsm(
    m: Option<PathBuf>,
    slot: u64,
    label: Option<String>,
    pin: Option<PathBuf>,
    addr: Option<alloy_primitives::Address>,
) -> Result<xone_signer::custody::pkcs11::Pkcs11Key, String> {
    xone_signer::custody::pkcs11::Pkcs11Key::open(
        &need(m, "--pkcs11.module")?,
        slot,
        &need(label, "--pkcs11.label")?,
        &need(pin, "--pkcs11.pin-file")?,
        addr,
    )
}

/// `--aws-kms.*`: key id, region, endpoint, credentials file.
type Kms = (
    Option<String>,
    Option<String>,
    Option<String>,
    Option<PathBuf>,
);

#[cfg(feature = "aws-kms")]
fn kms(
    (id, region, endpoint, creds): Kms,
) -> Result<xone_signer::custody::aws_kms::AwsKmsKey, String> {
    use xone_signer::custody::aws_kms::{AwsKmsKey, Credentials};
    let c = match creds {
        Some(f) => Credentials::from_file(&f)?,
        None => Credentials::from_env()?,
    };
    AwsKmsKey::open(
        c,
        &need(region, "--aws-kms.region")?,
        &need(id, "--aws-kms.key-id")?,
        endpoint.as_deref(),
    )
}

#[cfg(not(feature = "aws-kms"))]
fn kms(_: Kms) -> Result<SoftKey, String> {
    Err("--aws-kms.* needs a build with --features aws-kms".into())
}

/// `--gcp-kms.*`: key version, token file, endpoint.
type Gcp = (Option<String>, Option<PathBuf>, Option<String>);

#[cfg(feature = "gcp-kms")]
fn gcp((name, tok, endpoint): Gcp) -> Result<xone_signer::custody::gcp_kms::GcpKmsKey, String> {
    use xone_signer::custody::gcp_kms::{Auth, GcpKmsKey};
    GcpKmsKey::open(
        Auth::new(tok),
        &need(name, "--gcp-kms.key-version")?,
        endpoint.as_deref(),
    )
}

#[cfg(not(feature = "gcp-kms"))]
fn gcp(_: Gcp) -> Result<SoftKey, String> {
    Err("--gcp-kms.* needs a build with --features gcp-kms".into())
}

fn run() -> Result<(), String> {
    let mut a = std::env::args().skip(1);
    let (mut listen, mut state, mut module, mut slot, mut label, mut pin, mut addr) =
        (None::<String>, None, None, 0u64, None, None, None);
    let (mut soft, mut chain, mut cert, mut key, mut ca) = (None, None, None, None, None);
    let mut aws: Kms = (None, None, None, None);
    let mut g: Gcp = (None, None, None);
    let mut token_file: Option<PathBuf> = None;
    let mut init_fence = false;
    let mut policy = Policy::default();
    while let Some(flag) = a.next() {
        if flag == "--init-fence" {
            init_fence = true;
            continue;
        }
        let (flag, v) = if let Some(value) = flag.strip_prefix("--tls-policy=") {
            ("--tls-policy", value.to_owned())
        } else {
            (
                flag.as_str(),
                a.next().ok_or(format!("{flag} needs a value"))?,
            )
        };
        match flag {
            "--listen" => listen = Some(v),
            "--auth-token-file" => token_file = Some(PathBuf::from(v)),
            "--state-dir" => state = Some(PathBuf::from(v)),
            "--pkcs11.module" => module = Some(PathBuf::from(v)),
            "--pkcs11.slot" => slot = v.parse().map_err(|_| "bad --pkcs11.slot")?,
            "--pkcs11.label" => label = Some(v),
            "--pkcs11.pin-file" => pin = Some(PathBuf::from(v)),
            "--aws-kms.key-id" => aws.0 = Some(v),
            "--aws-kms.region" => aws.1 = Some(v),
            "--aws-kms.endpoint" => aws.2 = Some(v),
            "--aws-kms.credentials-file" => aws.3 = Some(PathBuf::from(v)),
            "--gcp-kms.key-version" => g.0 = Some(v),
            "--gcp-kms.token-file" => g.1 = Some(PathBuf::from(v)),
            "--gcp-kms.endpoint" => g.2 = Some(v),
            "--address" => addr = Some(v.parse().map_err(|_| "bad --address")?),
            "--software-key-file" => soft = Some(PathBuf::from(v)),
            "--chain-id" => chain = Some(v.parse::<u64>().map_err(|_| "bad --chain-id")?),
            "--tls-cert" => cert = Some(PathBuf::from(v)),
            "--tls-key" => key = Some(PathBuf::from(v)),
            "--tls-client-ca" => ca = Some(PathBuf::from(v)),
            "--tls-policy" => {
                policy = v
                    .parse()
                    .map_err(|why| format!("--tls-policy {v:?}: {why}"))?;
            }
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    let tls = match (&cert, &key, &ca) {
        (None, None, None) if policy != Policy::Compatible => {
            return Err("--tls-policy needs --tls-cert, --tls-key and --tls-client-ca".into())
        }
        (None, None, None) => None,
        (Some(c), Some(k), Some(a)) => Some(tls_server_config(c, k, a, policy)?),
        _ => return Err("--tls-cert, --tls-key and --tls-client-ca go together".into()),
    };
    let state = need(state, "--state-dir")?;
    let token = token_file
        .as_deref()
        .map(BearerToken::from_file)
        .transpose()?;
    let listen = listen.unwrap_or_else(|| format!("unix:{}", state.join("custody.sock").display()));
    let l = if let Some(p) = listen.strip_prefix("unix:") {
        if tls.is_some() {
            return Err("--tls-* files do not apply to a unix: listener".into());
        }
        L::Unix(PathBuf::from(p))
    } else {
        let l = TcpListener::bind(&listen).map_err(|e| format!("{listen}: {e}"))?;
        if tls.is_none() {
            if !l
                .local_addr()
                .map_err(|e| e.to_string())?
                .ip()
                .is_loopback()
            {
                return Err(
                    "non-loopback listen needs --tls-cert, --tls-key and --tls-client-ca".into(),
                );
            }
            if token.is_none() {
                return Err(
                    "a plain TCP --listen needs --auth-token-file (or use the default unix: socket, or mutual TLS)"
                        .into(),
                );
            }
            tracing::warn!(
                listen = %listen,
                "custody: TCP listener speaks plain HTTP; keep it on loopback and put a TLS terminator in front for a remote node"
            );
        }
        if tls.is_some()
            && !l
                .local_addr()
                .map_err(|e| e.to_string())?
                .ip()
                .is_loopback()
        {
            tracing::warn!(
                listen = %listen,
                "custody: mutual TLS listener on a non-loopback address; any holder of a certificate from --tls-client-ca can get any digest signed"
            );
        }
        L::Tcp(l, tls)
    };
    if let Some(f) = soft {
        eprintln!("xone-custody: SOFTWARE KEY, tests and development only");
        let k = SoftKey::open(&f, need(chain, "--chain-id")?)?;
        go(k, state, l, token, init_fence)
    } else if aws.0.is_some() || aws.1.is_some() {
        go(kms(aws)?, state, l, token, init_fence)
    } else if g.0.is_some() || g.1.is_some() {
        go(gcp(g)?, state, l, token, init_fence)
    } else {
        go(
            hsm(module, slot, label, pin, addr)?,
            state,
            l,
            token,
            init_fence,
        )
    }
}

/// Where to listen: a bound TCP socket (with optional mutual TLS), or a Unix socket path that is
/// bound only after the state directory exists.
enum L {
    Tcp(TcpListener, Option<Arc<rustls::ServerConfig>>),
    Unix(PathBuf),
}

fn go<B: KeyBackend + 'static>(
    k: B,
    state: PathBuf,
    l: L,
    token: Option<BearerToken>,
    init_fence: bool,
) -> Result<(), String> {
    check_fence_file(&state, k.address(), init_fence).map_err(|e| e.to_string())?;
    // Opens the state directory (created 0700) before a socket is bound inside it.
    let c = Arc::new(Custody::open_with_token(k, state, token).map_err(|e| e.to_string())?);
    match l {
        L::Tcp(l, tls) => serve_tls(c, l, tls),
        L::Unix(p) => serve_unix(c, bind_unix(&p)?),
    }
    .map_err(|e| e.to_string())
}

/// Text lines on stderr at `info` and above, like the `xone` binary; no colour codes.
fn init_logger() {
    let _ = tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_max_level(tracing::Level::INFO)
        .with_target(false)
        .try_init();
}

fn main() -> std::process::ExitCode {
    init_logger();
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xone-custody: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
