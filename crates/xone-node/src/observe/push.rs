//! Metrics push to a Prometheus Pushgateway and to InfluxDB.
//!
//! A pusher thread renders the same [`Snapshot`] as `/metrics` and sends it with one HTTP `PUT`
//! to `<url>/metrics/job/<job>` every interval. One request at a time, 5 s socket timeouts; a
//! failure is counted in `xone_metrics_push_failures_total` and never blocks the node. Plain
//! `http://` only, and no credentials in the URL (they would land in the config dump).

use std::{
    fmt::Write as _,
    io::{Read, Write},
    net::{TcpStream, ToSocketAddrs},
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
    /// `http://host:port[/prefix]` of the Pushgateway.
    pub url: String,
    pub job: String,
    pub interval: Duration,
}

/// Where one push goes: the socket address text (`host:port`) and the request path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub path: String,
}

/// Parses the push URL. Refuses another scheme, userinfo, a query and an empty or odd job.
pub fn target(url: &str, job: &str) -> Result<Target, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("metrics.push.url: only http:// is supported")?;
    if rest.contains('@') {
        return Err("metrics.push.url: credentials in the URL are not accepted".into());
    }
    if rest.contains('?') || rest.contains('#') {
        return Err("metrics.push.url: no query or fragment".into());
    }
    if job.is_empty()
        || !job
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        return Err("metrics.push.job: use letters, digits, '_', '-' or '.'".into());
    }
    let (hostport, prefix) = match rest.find('/') {
        Some(i) => (&rest[..i], rest[i..].trim_end_matches('/')),
        None => (rest, ""),
    };
    if hostport.is_empty() {
        return Err("metrics.push.url: no host".into());
    }
    let host = if hostport
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
    {
        hostport.to_owned()
    } else {
        format!("{hostport}:80")
    };
    Ok(Target {
        host,
        path: format!("{prefix}/metrics/job/{job}"),
    })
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

/// One `PUT`; Ok on a 2xx status.
pub fn push_once(t: &Target, body: &str) -> std::io::Result<()> {
    let addr = t
        .host
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::other("no address for the push host"))?;
    let mut s = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    let req = format!(
        "PUT {} HTTP/1.1\r\nHost: {}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        t.path,
        t.host,
        body.len()
    );
    s.write_all(req.as_bytes())?;
    s.write_all(body.as_bytes())?;
    let mut head = [0u8; 12];
    s.read_exact(&mut head)?;
    // "HTTP/1.1 2xx"
    if head.starts_with(b"HTTP/1.") && head.get(9) == Some(&b'2') {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "push refused: {}",
            String::from_utf8_lossy(&head)
        )))
    }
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
    pub host: String,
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
        t.host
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
            req.push_str(&b64(&raw));
            req.push_str("\r\n");
        }
        _ => {}
    }
    req.push_str("\r\n");
    req
}

/// Parses an InfluxDB HTTP endpoint (`http://host:port` only, no credentials in the URL).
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
    let t = target(endpoint, "influx")?;
    Ok(InfluxTarget {
        host: t.host,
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
    let addr = t
        .host
        .to_socket_addrs()?
        .next()
        .ok_or_else(|| std::io::Error::other("no address for the Influx host"))?;
    let mut s = TcpStream::connect_timeout(&addr, TIMEOUT)?;
    s.set_read_timeout(Some(TIMEOUT))?;
    s.set_write_timeout(Some(TIMEOUT))?;
    let req = influx_request(t, password, body.len());
    s.write_all(req.as_bytes())?;
    s.write_all(body.as_bytes())?;
    let mut head = [0u8; 12];
    s.read_exact(&mut head)?;
    if head.starts_with(b"HTTP/1.") && head.get(9) == Some(&b'2') {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "influx refused: {}",
            String::from_utf8_lossy(&head)
        )))
    }
}

fn b64(s: &str) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let b = s.as_bytes();
    let mut o = String::new();
    let mut i = 0;
    while i < b.len() {
        let n = (b.len() - i).min(3);
        let mut v = 0u32;
        for j in 0..n {
            v |= u32::from(b[i + j]) << (16 - 8 * j);
        }
        o.push(T[(v >> 18) as usize] as char);
        o.push(T[((v >> 12) & 63) as usize] as char);
        o.push(if n > 1 {
            T[((v >> 6) & 63) as usize] as char
        } else {
            '='
        });
        o.push(if n > 2 {
            T[(v & 63) as usize] as char
        } else {
            '='
        });
        i += n;
    }
    o
}

/// A second pusher that writes Influx line protocol. Same bounds as the Pushgateway path.
pub struct InfluxPusher {
    target: InfluxTarget,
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
        if self.password.is_some() {
            crate::endpoints::warn_secret_in_clear("metrics.influxdb", &self.target.host);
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
                            tracing::debug!(target: "metrics", "influx push to {}: {e}", t.host);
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
        assert!(e.contains("credentials"), "{e}");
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

    #[test]
    fn b64_matches_a_known_vector() {
        assert_eq!(b64("Aladdin:open sesame"), "QWxhZGRpbjpvcGVuIHNlc2FtZQ==");
    }
}
