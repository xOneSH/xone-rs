//! Metrics push to a Prometheus Pushgateway and to InfluxDB.
//!
//! A pusher thread renders the same [`Snapshot`] as `/metrics` and sends it with one HTTP `PUT`
//! to `<url>/metrics/job/<job>` every interval. One request at a time, 5 s socket timeouts; a
//! failure is counted in `xone_metrics_push_failures_total` and never blocks the node. `http://` or `https://`,
//! and no credentials in the URL (they would land in the config dump).

use std::{
    fmt::Write as _,
    io::{Read, Write},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use super::metrics::{encode, MetricsSource};
use crate::lifecycle::{Service, ServiceError};

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug)]
pub struct PushCfg {
    /// `http(s)://host:port[/prefix]` of the Pushgateway.
    pub url: String,
    pub job: String,
    pub interval: Duration,
}

/// Where one push goes (shared telemetry URL type; the path already ends in `/metrics/job/<job>`).
pub type Target = super::wire::Target;

/// Parses the push URL. Refuses a URL with no scheme, userinfo, a query or fragment, and an
/// empty or odd job.
pub fn target(url: &str, job: &str) -> Result<Target, String> {
    if !url.contains("://") {
        return Err("metrics.push.url: use http:// or https://".into());
    }
    if url.contains('?') || url.contains('#') {
        return Err("metrics.push.url: no query or fragment".into());
    }
    if job.is_empty()
        || !job
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("metrics.push.job: use letters, digits, '_', '-' or '.'".into());
    }
    let mut t = super::wire::parse_target(url, ["https", "http"], "")
        .map_err(|e| format!("metrics.push.url: {e}"))?;
    t.path = format!("{}/metrics/job/{job}", t.path.trim_end_matches('/'));
    Ok(t)
}

/// The pushed text: the `/metrics` page plus the pusher's own failure counter.
pub fn body(src: &dyn MetricsSource, failures: u64) -> String {
    let mut o = encode(&src.snapshot());
    let _ = writeln!(
        o,
        "# HELP xone_metrics_push_failures_total Metrics pushes that failed.\n# TYPE xone_metrics_push_failures_total counter\nxone_metrics_push_failures_total {failures}"
    );
    o
}

/// Ok when the reply starts with a 2xx status line (`HTTP/1.x 2xx`); `what` names the peer.
fn check_2xx(s: &mut impl Read, what: &str) -> std::io::Result<()> {
    let mut head = [0u8; 12];
    s.read_exact(&mut head)?;
    if head.starts_with(b"HTTP/1.") && head.get(9) == Some(&b'2') {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "{what} refused: {}",
            String::from_utf8_lossy(&head)
        )))
    }
}

/// One `PUT`; Ok on a 2xx status.
pub fn push_once(t: &Target, body: &str) -> std::io::Result<()> {
    // plain http:// was always allowed for the Pushgateway (it carries no credentials)
    let (mut s, ctl) = super::wire::connect(t, true, TIMEOUT)?;
    ctl.set_read_timeout(Some(TIMEOUT))?;
    ctl.set_write_timeout(Some(TIMEOUT))?;
    let req = format!(
        "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        t.path,
        t.authority(),
        body.len()
    );
    s.write_all(req.as_bytes())?;
    s.write_all(body.as_bytes())?;
    check_2xx(&mut s, "push")
}

pub struct Pusher {
    target: Target,
    interval: Duration,
    src: Arc<dyn MetricsSource>,
    stop: Arc<AtomicBool>,
    failures: Arc<AtomicU64>,
    th: Option<JoinHandle<()>>,
}

impl Pusher {
    pub fn new(cfg: &PushCfg, src: Arc<dyn MetricsSource>) -> Result<Self, String> {
        Ok(Self {
            target: target(&cfg.url, &cfg.job)?,
            interval: cfg.interval.max(Duration::from_secs(1)),
            src,
            stop: Arc::default(),
            failures: Arc::default(),
            th: None,
        })
    }

    /// Failed pushes so far.
    pub fn failures(&self) -> Arc<AtomicU64> {
        self.failures.clone()
    }
}

impl Service for Pusher {
    fn name(&self) -> &str {
        "metrics-push"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        let (t, every, src, stop, failures) = (
            self.target.clone(),
            self.interval,
            self.src.clone(),
            self.stop.clone(),
            self.failures.clone(),
        );
        let th = thread::Builder::new()
            .name("metrics-push".into())
            .spawn(move || {
                let mut next = Instant::now();
                while !stop.load(SeqCst) {
                    if Instant::now() >= next {
                        next = Instant::now() + every;
                        if let Err(e) = push_once(&t, &body(&*src, failures.load(SeqCst))) {
                            failures.fetch_add(1, SeqCst);
                            tracing::debug!(target: "metrics", "push to {}: {e}", t.host);
                        }
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            })
            .map_err(|e| ServiceError(e.to_string()))?;
        self.th = Some(th);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, SeqCst);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

/// InfluxDB write target: v1 `POST /write?db=<database>` (basic auth), or v2
/// `POST /api/v2/write?org=<org>&bucket=<bucket>` with `Authorization: Token`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfluxTarget {
    /// `http://` or `https://` endpoint; its path is not used.
    pub to: super::wire::Target,
    pub database: String,
    pub username: Option<String>,
    pub tags: String,
    /// InfluxDB v2: (organization, bucket).
    pub v2: Option<(String, String)>,
}

/// the InfluxDB v2 settings; the token is read from `token_file`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfluxV2 {
    pub organization: String,
    pub bucket: String,
    pub token_file: std::path::PathBuf,
}

/// Percent-encodes a query value (RFC 3986 unreserved characters kept).
fn query(v: &str) -> String {
    let mut o = String::new();
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            o.push(char::from(b));
        } else {
            let _ = write!(o, "%{b:02X}");
        }
    }
    o
}

/// The request head of one write. `secret` is the v1 password or the v2 token.
pub fn influx_request(t: &InfluxTarget, secret: Option<&str>, body_len: usize) -> String {
    let path = match &t.v2 {
        Some((org, bucket)) => format!(
            "/api/v2/write?org={}&bucket={}&precision=ns",
            query(org),
            query(bucket)
        ),
        None => format!("/write?db={}", t.database),
    };
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {body_len}\r\nConnection: close\r\n",
        t.to.authority()
    );
    match (&t.v2, &t.username, secret) {
        (Some(_), _, Some(token)) => {
            req.push_str("Authorization: Token ");
            req.push_str(token);
            req.push_str("\r\n");
        }
        (None, Some(user), Some(pass)) => {
            let raw = format!("{user}:{pass}");
            req.push_str("Authorization: Basic ");
            req.push_str(&base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                raw.as_bytes(),
            ));
            req.push_str("\r\n");
        }
        _ => {}
    }
    req.push_str("\r\n");
    req
}

/// Parses an InfluxDB endpoint (`http://` or `https://host:port`, no credentials in the URL).
pub fn influx_target(
    endpoint: &str,
    database: &str,
    username: Option<&str>,
    tags: &str,
) -> Result<InfluxTarget, String> {
    if database.is_empty()
        || !database
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("metrics.influxdb.database: use letters, digits, '_', '-' or '.'".into());
    }
    if !(endpoint.starts_with("http://") || endpoint.starts_with("https://")) {
        return Err("metrics.influxdb.endpoint: use http:// or https://".into());
    }
    let to = super::wire::parse_target(endpoint, ["https", "http"], "/")
        .map_err(|e| format!("metrics.influxdb.endpoint: {e}"))?;
    Ok(InfluxTarget {
        to,
        database: database.to_owned(),
        username: username.filter(|s| !s.is_empty()).map(ToOwned::to_owned),
        tags: tags.to_owned(),
        v2: None,
    })
}

/// Prometheus text exposition to Influx line protocol (`measurement[,tags] value=<n>`).
pub fn influx_lines(prom: &str, extra_tags: &str) -> String {
    let mut out = String::new();
    for line in prom.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name_labels, value)) = line.rsplit_once(' ') else {
            continue;
        };
        let (name, labels) = match name_labels.split_once('{') {
            Some((n, rest)) => (n, rest.trim_end_matches('}').replace('"', "")),
            None => (name_labels, String::new()),
        };
        let mut tags = String::new();
        if !labels.is_empty() {
            tags.push_str(&labels);
        }
        if !extra_tags.is_empty() {
            if !tags.is_empty() {
                tags.push(',');
            }
            tags.push_str(extra_tags);
        }
        if tags.is_empty() {
            let _ = writeln!(out, "{name} value={value}");
        } else {
            let _ = writeln!(out, "{name},{tags} value={value}");
        }
    }
    out
}

/// One `POST /write?db=...`; optional basic auth from a password loaded from a file (never logged).
pub fn push_influx(t: &InfluxTarget, password: Option<&str>, body: &str) -> std::io::Result<()> {
    // plaintext was already allowed or refused at start (`guard_secret_in_clear`)
    let (mut s, ctl) = super::wire::connect(&t.to, true, TIMEOUT)?;
    ctl.set_read_timeout(Some(TIMEOUT))?;
    ctl.set_write_timeout(Some(TIMEOUT))?;
    let req = influx_request(t, password, body.len());
    s.write_all(req.as_bytes())?;
    s.write_all(body.as_bytes())?;
    check_2xx(&mut s, "influx")
}

/// A second pusher that writes Influx line protocol. Same bounds as the Pushgateway path.
pub struct InfluxPusher {
    target: InfluxTarget,
    /// `--metrics.influxdb.allow-plaintext` (default false: refuse a remote http:// credential).
    pub allow_plaintext: bool,
    password: Option<String>,
    interval: Duration,
    src: Arc<dyn MetricsSource>,
    stop: Arc<AtomicBool>,
    failures: Arc<AtomicU64>,
    th: Option<JoinHandle<()>>,
}

impl InfluxPusher {
    pub fn new(
        endpoint: &str,
        database: &str,
        username: Option<&str>,
        password_file: Option<&std::path::Path>,
        tags: &str,
        interval: Duration,
        src: Arc<dyn MetricsSource>,
    ) -> Result<Self, String> {
        let password = match password_file {
            Some(p) => Some(crate::services::rpc::read_secret_text(
                "metrics.influxdb.password",
                p,
            )?),
            None => None,
        };
        if password.as_ref().is_some_and(|s| s.is_empty()) {
            return Err("metrics.influxdb.password: file is empty".into());
        }
        Ok(Self {
            target: influx_target(endpoint, database, username, tags)?,
            password,
            allow_plaintext: false,
            interval: interval.max(Duration::from_secs(1)),
            src,
            stop: Arc::default(),
            failures: Arc::default(),
            th: None,
        })
    }

    /// InfluxDB v2: token auth (from a one-line file) plus organization and bucket.
    pub fn new_v2(
        endpoint: &str,
        database: &str,
        tags: &str,
        v: &InfluxV2,
        interval: Duration,
        src: Arc<dyn MetricsSource>,
    ) -> Result<Self, String> {
        let token =
            crate::services::rpc::read_secret_text("metrics.influxdb.token", &v.token_file)?;
        if token.is_empty() || token.contains(['\r', '\n']) {
            return Err("metrics.influxdb.token: the file must hold one token".into());
        }
        if v.organization.is_empty() || v.bucket.is_empty() {
            return Err(
                "metrics.influxdbv2: --metrics.influxdb.organization and --metrics.influxdb.bucket are required"
                    .into(),
            );
        }
        let mut target = influx_target(endpoint, database, None, tags)?;
        target.v2 = Some((v.organization.clone(), v.bucket.clone()));
        Ok(Self {
            target,
            password: Some(token),
            allow_plaintext: false,
            interval: interval.max(Duration::from_secs(1)),
            src,
            stop: Arc::default(),
            failures: Arc::default(),
            th: None,
        })
    }
}

impl Service for InfluxPusher {
    fn name(&self) -> &str {
        "metrics-influx"
    }

    fn start(&mut self) -> Result<(), ServiceError> {
        if self.password.is_some() && !self.target.to.tls {
            crate::endpoints::guard_secret_in_clear(
                "metrics.influxdb",
                &self.target.to.authority(),
                self.allow_plaintext,
            )
            .map_err(ServiceError)?;
        }
        let (t, pass, every, src, stop, failures) = (
            self.target.clone(),
            self.password.clone(),
            self.interval,
            self.src.clone(),
            self.stop.clone(),
            self.failures.clone(),
        );
        let th = thread::Builder::new()
            .name("metrics-influx".into())
            .spawn(move || {
                let mut next = Instant::now();
                while !stop.load(SeqCst) {
                    if Instant::now() >= next {
                        next = Instant::now() + every;
                        let text = influx_lines(&body(&*src, failures.load(SeqCst)), &t.tags);
                        if let Err(e) = push_influx(&t, pass.as_deref(), &text) {
                            failures.fetch_add(1, SeqCst);
                            tracing::debug!(target: "metrics", "influx push to {}: {e}", t.to.host);
                        }
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            })
            .map_err(|e| ServiceError(e.to_string()))?;
        self.th = Some(th);
        Ok(())
    }

    fn stop(&mut self) {
        self.stop.store(true, SeqCst);
        if let Some(t) = self.th.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn influx_lines_carry_labels_and_extra_tags() {
        let prom = "# HELP x 1\n# TYPE x gauge\nx{version=\"v1\"} 1\ny 2\n";
        let s = influx_lines(prom, "host=n1");
        assert!(s.contains("x,version=v1,host=n1 value=1\n"), "{s}");
        assert!(s.contains("y,host=n1 value=2\n"), "{s}");
    }

    #[test]
    fn influx_endpoint_refuses_credentials_in_the_url() {
        let e = influx_target("http://user:pass@127.0.0.1:8086", "xone", None, "").unwrap_err();
        assert!(e.contains("userinfo"), "{e}");
    }

    /// a v2 write goes to /api/v2/write with org, bucket and a token header; v1 is unchanged.
    #[test]
    fn influx_v2_requests_use_the_token_org_and_bucket() {
        let mut t = influx_target("http://127.0.0.1:8086", "xone", Some("u"), "").unwrap();
        let v1 = influx_request(&t, Some("pw"), 5);
        assert!(v1.starts_with("POST /write?db=xone HTTP/1.1\r\n"), "{v1}");
        assert!(v1.contains("Authorization: Basic dTpwdw==\r\n"), "{v1}");
        t.v2 = Some(("my org".into(), "xone/metrics".into()));
        let v2 = influx_request(&t, Some("tok"), 5);
        assert!(
            v2.starts_with(
                "POST /api/v2/write?org=my%20org&bucket=xone%2Fmetrics&precision=ns HTTP/1.1\r\n"
            ),
            "{v2}"
        );
        assert!(
            v2.contains("Authorization: Token tok\r\n") && !v2.contains("Basic"),
            "{v2}"
        );
    }

    #[test]
    fn influx_v2_needs_a_token_file_an_org_and_a_bucket() {
        let d = std::env::temp_dir().join(format!("xone-influx-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("token");
        std::fs::write(&f, "tok\n").unwrap();
        // a token file other users can read is refused, as the JWT file is
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        struct Empty;
        impl MetricsSource for Empty {
            fn snapshot(&self) -> crate::observe::metrics::Snapshot {
                crate::observe::metrics::Snapshot::default()
            }
        }
        let src: Arc<dyn MetricsSource> = Arc::new(Empty);
        let v = |org: &str, file: &std::path::Path| InfluxV2 {
            organization: org.into(),
            bucket: "b".into(),
            token_file: file.to_path_buf(),
        };
        let wide = InfluxPusher::new_v2(
            "http://127.0.0.1:8086",
            "xone",
            "",
            &v("o", &f),
            Duration::from_secs(10),
            src.clone(),
        );
        assert!(wide.err().is_some_and(|e| e.contains("chmod 600")));
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        let ok = InfluxPusher::new_v2(
            "http://127.0.0.1:8086",
            "xone",
            "",
            &v("o", &f),
            Duration::from_secs(10),
            src.clone(),
        )
        .unwrap();
        assert_eq!(ok.password.as_deref(), Some("tok"));
        assert!(InfluxPusher::new_v2(
            "http://127.0.0.1:8086",
            "xone",
            "",
            &v("", &f),
            Duration::from_secs(10),
            src.clone()
        )
        .is_err());
        assert!(InfluxPusher::new_v2(
            "http://127.0.0.1:8086",
            "xone",
            "",
            &v("o", &d.join("none")),
            Duration::from_secs(10),
            src
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A credential to a remote `http://` Influx is refused at start unless
    /// `--metrics.influxdb.allow-plaintext` is given (off by default, as is the pprof one);
    /// `https://` is a TLS target.
    #[test]
    fn influx_credential_over_remote_http_is_refused_without_the_opt_in() {
        struct Empty;
        impl MetricsSource for Empty {
            fn snapshot(&self) -> crate::observe::metrics::Snapshot {
                crate::observe::metrics::Snapshot::default()
            }
        }
        let mut p = InfluxPusher {
            target: influx_target("http://203.0.113.9:8086", "xone", Some("u"), "").unwrap(),
            allow_plaintext: crate::config::Config::default()
                .metrics_push
                .influx_allow_plaintext,
            password: Some("pw".into()),
            interval: Duration::from_secs(10),
            src: Arc::new(Empty),
            stop: Arc::default(),
            failures: Arc::default(),
            th: None,
        };
        let e = p.start().unwrap_err();
        assert!(
            e.0.contains("--metrics.influxdb.allow-plaintext"),
            "{}",
            e.0
        );
        assert!(p.th.is_none());
        let t = influx_target("https://influx.example.org", "xone", None, "").unwrap();
        assert!(t.to.tls && t.to.port == 443);
        assert!(influx_target("influx.example.org:8086", "xone", None, "").is_err());
    }

    #[test]
    fn b64_matches_a_known_vector() {
        assert_eq!(
            base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                b"Aladdin:open sesame"
            ),
            "QWxhZGRpbjpvcGVuIHNlc2FtZQ=="
        );
    }

    #[test]
    fn pushgateway_target_uses_the_shared_parser() {
        let t = target("http://gw.example:9091/", "xone-1").unwrap();
        assert_eq!(
            (t.host.as_str(), t.port, t.tls),
            ("gw.example", 9091, false)
        );
        assert_eq!(t.path, "/metrics/job/xone-1");
        let t = target("http://gw.example/pre/", "j").unwrap();
        assert_eq!((t.port, t.path.as_str()), (80, "/pre/metrics/job/j"));
        assert_eq!(t.authority(), "gw.example");
        let t = target("https://gw.example", "j").unwrap();
        assert!(t.tls && t.port == 443, "{t:?}");
        assert!(target("http://gw.example", "bad job").is_err());
        assert!(target("http://gw.example", "").is_err());
        for bad in [
            "http://gw/x?a=1",
            "http://gw/#f",
            "gw.example:9091",
            "ftp://gw",
            "http://u:p@gw",
        ] {
            assert!(target(bad, "j").is_err(), "{bad}");
        }
    }

    #[test]
    fn status_line_must_be_2xx() {
        assert!(check_2xx(&mut &b"HTTP/1.1 202 Accepted"[..], "push").is_ok());
        let e = check_2xx(&mut &b"HTTP/1.1 500 Internal"[..], "push").unwrap_err();
        assert!(e.to_string().contains("push refused"), "{e}");
    }
}
