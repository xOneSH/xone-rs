//! UPnP IGD and NAT-PMP helpers for `--nat`. Codecs and parsers are pure so
//! a fake gateway can drive them; the probe talks to the network with short timeouts and
//! never blocks the node start.

use std::{
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpStream, UdpSocket},
    time::{Duration, Instant},
};

/// SSDP multicast address (`239.255.255.250:1900`).
pub const SSDP: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900));
/// NAT-PMP gateway port.
pub const PMP_PORT: u16 = 5351;

const MSEARCH: &[u8] = b"M-SEARCH * HTTP/1.1\r\n\
HOST: 239.255.255.250:1900\r\n\
MAN: \"ssdp:discover\"\r\n\
MX: 2\r\n\
ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\
\r\n";

/// How `--nat` should probe the local gateway.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Prefer {
    /// Try UPnP, then NAT-PMP, then give up (the pong tracker may still run).
    Auto,
    Upnp,
    Pmp {
        gateway: Option<Ipv4Addr>,
    },
}

/// The lease asked for on each port mapping, NAT-PMP and UPnP.
pub const LEASE_S: u32 = 3600;

/// An external address learned from a gateway, whose TCP and UDP ports it mapped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mapped {
    pub ip: IpAddr,
    pub source: &'static str,
    /// The shortest lease the gateway granted; `None` for a permanent mapping.
    pub lease: Option<Duration>,
}

/// When to repeat the probe so the mappings do not lapse: half of the granted lease, at least
/// one second. `None` for a permanent mapping.
pub fn renew_after(m: &Mapped) -> Option<Duration> {
    m.lease.map(|l| (l / 2).max(Duration::from_secs(1)))
}

/// NAT-PMP "external address" request (version 0, opcode 0).
pub fn pmp_external_request() -> [u8; 2] {
    [0, 0]
}

/// NAT-PMP "external address" response. `None` when the packet is short, the wrong opcode, or
/// a non-zero result code.
pub fn parse_pmp_external(buf: &[u8]) -> Option<Ipv4Addr> {
    if buf.len() < 12 || buf[0] != 0 || buf[1] != 128 {
        return None;
    }
    if u16::from_be_bytes([buf[2], buf[3]]) != 0 {
        return None;
    }
    Some(Ipv4Addr::new(buf[8], buf[9], buf[10], buf[11]))
}

/// NAT-PMP map request: opcode 1 (UDP) or 2 (TCP).
pub fn pmp_map_request(udp: bool, private: u16, public: u16, lifetime: u32) -> [u8; 12] {
    let mut b = [0u8; 12];
    b[1] = if udp { 1 } else { 2 };
    b[4..6].copy_from_slice(&private.to_be_bytes());
    b[6..8].copy_from_slice(&public.to_be_bytes());
    b[8..12].copy_from_slice(&lifetime.to_be_bytes());
    b
}

/// NAT-PMP map response to a request for `udp` and `public`: the granted lifetime in
/// seconds. `None` when the packet is short, answers another opcode, has a non-zero result code,
/// or maps another public port (the node advertises its own port).
pub fn parse_pmp_map(buf: &[u8], udp: bool, public: u16) -> Option<u32> {
    let op = if udp { 129 } else { 130 };
    if buf.len() < 16 || buf[0] != 0 || buf[1] != op {
        return None;
    }
    if u16::from_be_bytes([buf[2], buf[3]]) != 0 {
        return None;
    }
    if u16::from_be_bytes([buf[10], buf[11]]) != public {
        return None;
    }
    Some(u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]))
}

/// Parse the default IPv4 gateway out of a `/proc/net/route` listing (Linux).
pub fn parse_proc_net_route(text: &str) -> Option<Ipv4Addr> {
    for line in text.lines().skip(1) {
        let mut cols = line.split_whitespace();
        let _iface = cols.next()?;
        let dest = cols.next()?;
        let gateway = cols.next()?;
        if dest != "00000000" {
            continue;
        }
        let n = u32::from_str_radix(gateway, 16).ok()?;
        // the file is little-endian hex
        return Some(Ipv4Addr::from(n.to_le_bytes()));
    }
    None
}

/// The default IPv4 gateway, when `/proc/net/route` is readable.
pub fn default_gateway() -> Option<Ipv4Addr> {
    parse_proc_net_route(&std::fs::read_to_string("/proc/net/route").ok()?)
}

/// `LOCATION` header of an SSDP HTTP-like response.
pub fn parse_ssdp_location(resp: &str) -> Option<String> {
    for line in resp.lines() {
        let line = line.trim();
        let Some(rest) = line
            .strip_prefix("LOCATION:")
            .or_else(|| line.strip_prefix("Location:"))
            .or_else(|| line.strip_prefix("location:"))
        else {
            continue;
        };
        let v = rest.trim();
        if !v.is_empty() {
            return Some(v.to_owned());
        }
    }
    None
}

/// Control URL of the first WANIPConnection / WANPPPConnection service in an IGD description,
/// with the name of the service that matched (the SOAP calls must name the same service).
/// Relative URLs are resolved against `base` (the device description URL).
pub fn parse_control_url(xml: &str, base: &str) -> Option<(String, &'static str)> {
    let lower = xml.to_ascii_lowercase();
    for service in ["WANIPConnection", "WANPPPConnection"] {
        let Some(some) = lower.find(&service.to_ascii_lowercase()) else {
            continue;
        };
        let rest = &xml[some..];
        let rest_l = &lower[some..];
        let Some(start) = rest_l.find("<controlurl>") else {
            continue;
        };
        let Some(end) = rest_l.find("</controlurl>") else {
            continue;
        };
        if end <= start {
            continue;
        }
        let url = rest[start + "<controlURL>".len()..end].trim();
        if url.is_empty() {
            continue;
        }
        return Some((resolve(base, url), service));
    }
    None
}

fn resolve(base: &str, url: &str) -> String {
    if url.contains("://") {
        return url.to_owned();
    }
    if url.starts_with('/') {
        if let Some(scheme) = base.find("://") {
            let after = &base[scheme + 3..];
            let host = after.split('/').next().unwrap_or(after);
            return format!("{}://{host}{url}", &base[..scheme]);
        }
    }
    let dir = base.rsplit_once('/').map(|(d, _)| d).unwrap_or(base);
    format!("{dir}/{url}")
}

/// `NewExternalIPAddress` of a GetExternalIPAddress SOAP response.
pub fn parse_external_ip_soap(xml: &str) -> Option<Ipv4Addr> {
    let lower = xml.to_ascii_lowercase();
    let start = lower.find("<newexternalipaddress>")?;
    let end = lower.find("</newexternalipaddress>")?;
    if end <= start {
        return None;
    }
    xml[start + "<NewExternalIPAddress>".len()..end]
        .trim()
        .parse()
        .ok()
}

fn soap_get_external(svc: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:GetExternalIPAddress xmlns:u=\"urn:schemas-upnp-org:service:{svc}:1\"></u:GetExternalIPAddress></s:Body>\
</s:Envelope>"
    )
}

/// Probe the local gateway and map the TCP and UDP ports. Returns quickly (`timeout`) and never
/// panics on a missing gateway. A gateway that refuses a mapping gives `None`: the node
/// does not advertise an address whose port is closed. Call it again after [`renew_after`].
pub fn probe(prefer: Prefer, tcp: u16, udp: u16, timeout: Duration) -> Option<Mapped> {
    match prefer {
        Prefer::Upnp => probe_upnp(tcp, udp, timeout),
        Prefer::Pmp { gateway } => probe_pmp(gateway, tcp, udp, timeout),
        Prefer::Auto => {
            probe_upnp(tcp, udp, timeout).or_else(|| probe_pmp(None, tcp, udp, timeout))
        }
    }
}

fn probe_pmp(gateway: Option<Ipv4Addr>, tcp: u16, udp: u16, timeout: Duration) -> Option<Mapped> {
    let gw = gateway.or_else(default_gateway)?;
    pmp_at(
        SocketAddr::V4(SocketAddrV4::new(gw, PMP_PORT)),
        tcp,
        udp,
        timeout,
    )
}

/// NAT-PMP against the gateway at `dest`: its external address, then a mapping of each port, each
/// of which must be granted.
fn pmp_at(dest: SocketAddr, tcp: u16, udp: u16, timeout: Duration) -> Option<Mapped> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    sock.set_write_timeout(Some(timeout)).ok()?;
    sock.send_to(&pmp_external_request(), dest).ok()?;
    let mut buf = [0u8; 16];
    // only the gateway's answer counts
    let n = recv_only_from(&sock, dest, &mut buf, timeout)?;
    let ip = parse_pmp_external(&buf[..n]).filter(|ip| advertisable(*ip))?;
    let mut lease = u32::MAX;
    for (is_udp, port) in [(true, udp), (false, tcp)] {
        sock.send_to(&pmp_map_request(is_udp, port, port, LEASE_S), dest)
            .ok()?;
        let n = recv_only_from(&sock, dest, &mut buf, timeout)?;
        lease = lease.min(parse_pmp_map(&buf[..n], is_udp, port)?);
    }
    // a lifetime of 0 is a deletion, not a grant
    if lease == 0 {
        return None;
    }
    Some(Mapped {
        ip: IpAddr::V4(ip),
        source: "nat-pmp",
        lease: Some(Duration::from_secs(u64::from(lease))),
    })
}

/// SOAP body of an `AddPortMapping` for `port`/`proto` to `client`, with `lease` seconds (0 is
/// permanent).
fn soap_add_mapping(svc: &str, port: u16, proto: &str, client: IpAddr, lease: u32) -> String {
    format!(
        "<?xml version=\"1.0\"?>\
<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\
<s:Body><u:AddPortMapping xmlns:u=\"urn:schemas-upnp-org:service:{svc}:1\">\
<NewRemoteHost></NewRemoteHost><NewExternalPort>{port}</NewExternalPort><NewProtocol>{proto}</NewProtocol>\
<NewInternalPort>{port}</NewInternalPort><NewInternalClient>{client}</NewInternalClient>\
<NewEnabled>1</NewEnabled><NewPortMappingDescription>xone</NewPortMappingDescription>\
<NewLeaseDuration>{lease}</NewLeaseDuration></u:AddPortMapping></s:Body></s:Envelope>"
    )
}

/// Whether a SOAP answer is an `AddPortMappingResponse` (a fault is not).
pub fn add_mapping_ok(xml: &str) -> bool {
    let l = xml.to_ascii_lowercase();
    l.contains("addportmappingresponse") && !l.contains("fault")
}

/// Map the TCP and UDP ports through the UPnP `control` URL. The lease is [`LEASE_S`]; when the
/// gateway refuses either (error 725: only permanent leases), both are asked again with 0.
/// `Some(None)` is a permanent mapping.
fn upnp_map(
    control: &str,
    svc: &str,
    client: IpAddr,
    tcp: u16,
    udp: u16,
    timeout: Duration,
) -> Option<Option<Duration>> {
    let add = |port: u16, proto: &str, lease: u32| {
        http_post(
            control,
            &soap_add_mapping(svc, port, proto, client, lease),
            "text/xml; charset=\"utf-8\"",
            &format!("\"urn:schemas-upnp-org:service:{svc}:1#AddPortMapping\""),
            timeout,
        )
        .is_some_and(|b| add_mapping_ok(&b))
    };
    let both = |lease: u32| add(tcp, "TCP", lease) && add(udp, "UDP", lease);
    if both(LEASE_S) {
        return Some(Some(Duration::from_secs(u64::from(LEASE_S))));
    }
    // both permanent, so neither lapses unrenewed
    both(0).then_some(None)
}

/// Whether a gateway's external address can be advertised: not unspecified, loopback, private,
/// link-local, shared (100.64.0.0/10, a gateway behind carrier NAT), multicast, broadcast or
/// reserved. Such an answer (double NAT, no uplink) is no mapping.
fn advertisable(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_unspecified()
        || o[0] == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || (o[0] == 100 && o[1] & 0xc0 == 64)
        || ip.is_multicast()
        || o[0] >= 240)
}

/// The description URL of an SSDP answer from `from`, or None for a datagram to skip: the
/// sender must be a LAN host and the URL must be on that host.
fn ssdp_answer(datagram: &[u8], from: IpAddr) -> Option<String> {
    let lan = match from {
        IpAddr::V4(a) => a.is_private() || a.is_link_local(),
        IpAddr::V6(_) => false,
    };
    let l = parse_ssdp_location(std::str::from_utf8(datagram).ok()?)?;
    (lan && url_is_on(&l, from)).then_some(l)
}

/// The local address the node uses toward `gw`, for `NewInternalClient`.
fn local_ip_toward(gw: IpAddr) -> Option<IpAddr> {
    let s = UdpSocket::bind("0.0.0.0:0").ok()?;
    s.connect(SocketAddr::new(gw, 9)).ok()?;
    Some(s.local_addr().ok()?.ip())
}

fn probe_upnp(tcp: u16, udp: u16, timeout: Duration) -> Option<Mapped> {
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;
    sock.set_write_timeout(Some(timeout)).ok()?;
    sock.send_to(MSEARCH, SSDP).ok()?;
    // the first SSDP answer from a LAN host whose description URL is on that host; a stray or
    // off-LAN datagram is skipped, not the end of the probe
    let end = Instant::now() + timeout;
    let mut buf = [0u8; 2048];
    let (location, from) = loop {
        let left = end.checked_duration_since(Instant::now())?;
        if left.is_zero() {
            return None;
        }
        sock.set_read_timeout(Some(left)).ok()?;
        let (n, from) = sock.recv_from(&mut buf).ok()?;
        if let Some(l) = ssdp_answer(&buf[..n], from.ip()) {
            break (l, from);
        }
    };
    let desc = http_get(&location, timeout)?;
    let (control, svc) = parse_control_url(&desc, &location)?;
    if !url_is_on(&control, from.ip()) {
        return None;
    }
    let body = http_post(
        &control,
        &soap_get_external(svc),
        "text/xml; charset=\"utf-8\"",
        &format!("\"urn:schemas-upnp-org:service:{svc}:1#GetExternalIPAddress\""),
        timeout,
    )?;
    let ip = parse_external_ip_soap(&body).filter(|ip| advertisable(*ip))?;
    // a learned address without an open port is not advertised
    let client = local_ip_toward(from.ip())?;
    let lease = upnp_map(&control, svc, client, tcp, udp, timeout)?;
    Some(Mapped {
        ip: IpAddr::V4(ip),
        source: "upnp",
        lease,
    })
}

/// Waits up to `timeout` for a datagram from `from`; others are dropped.
fn recv_only_from(
    sock: &UdpSocket,
    from: SocketAddr,
    buf: &mut [u8],
    timeout: Duration,
) -> Option<usize> {
    let end = Instant::now() + timeout;
    loop {
        let left = end.checked_duration_since(Instant::now())?;
        if left.is_zero() {
            return None;
        }
        sock.set_read_timeout(Some(left)).ok()?;
        let (n, who) = sock.recv_from(buf).ok()?;
        if who == from {
            return Some(n);
        }
    }
}

/// Whether the http URL's host is the address `ip`.
fn url_is_on(url: &str, ip: IpAddr) -> bool {
    parse_http_url(url)
        .and_then(|u| u.host.parse::<IpAddr>().ok())
        .is_some_and(|h| h == ip)
}

/// The most read from a gateway's HTTP answer.
const MAX_HTTP: usize = 64 * 1024;

struct Url {
    host: String,
    port: u16,
    path: String,
}

fn parse_http_url(url: &str) -> Option<Url> {
    let rest = url.strip_prefix("http://")?;
    let (hostport, path) = rest.split_once('/').unwrap_or((rest, ""));
    let path = format!("/{}", path);
    let (host, port) = if let Some((h, p)) = hostport.rsplit_once(':') {
        (h.trim_matches(['[', ']']).to_owned(), p.parse().ok()?)
    } else {
        (hostport.to_owned(), 80)
    };
    Some(Url { host, port, path })
}

fn http_get(url: &str, timeout: Duration) -> Option<String> {
    http_exchange(url, "GET", None, None, None, timeout)
}

fn http_post(
    url: &str,
    body: &str,
    content_type: &str,
    soapaction: &str,
    timeout: Duration,
) -> Option<String> {
    http_exchange(
        url,
        "POST",
        Some(body),
        Some(content_type),
        Some(soapaction),
        timeout,
    )
}

fn http_exchange(
    url: &str,
    method: &str,
    body: Option<&str>,
    content_type: Option<&str>,
    soapaction: Option<&str>,
    timeout: Duration,
) -> Option<String> {
    let u = parse_http_url(url)?;
    let mut stream = TcpStream::connect_timeout(
        &SocketAddr::new(
            // a hostname is skipped: the probe does no DNS (gateways are usually IPs)
            u.host.parse().ok()?,
            u.port,
        ),
        timeout,
    )
    .ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    let len = body.map(|b| b.len()).unwrap_or(0);
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\nContent-Length: {len}\r\n",
        path = u.path,
        host = u.host,
        port = u.port,
    );
    if let Some(ct) = content_type {
        req.push_str("Content-Type: ");
        req.push_str(ct);
        req.push_str("\r\n");
    }
    if let Some(sa) = soapaction {
        req.push_str("SOAPAction: ");
        req.push_str(sa);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }
    stream.write_all(req.as_bytes()).ok()?;
    // at most MAX_HTTP bytes, and one total deadline, not one per read
    let end = Instant::now() + timeout;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let left = end.checked_duration_since(Instant::now())?;
        if left.is_zero() {
            return None;
        }
        stream.set_read_timeout(Some(left)).ok()?;
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(k) => {
                raw.extend_from_slice(&chunk[..k]);
                if raw.len() > MAX_HTTP {
                    return None;
                }
            }
            Err(_) => return None,
        }
    }
    let out = String::from_utf8(raw).ok()?;
    let body = out
        .split("\r\n\r\n")
        .nth(1)
        .or_else(|| out.split("\n\n").nth(1))?;
    Some(body.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a stray, off-LAN or off-host SSDP datagram is skipped; the real answer is taken.
    #[test]
    fn ssdp_stray_datagrams_are_skipped() {
        let gw: IpAddr = "192.168.1.1".parse().unwrap();
        let ok = b"HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:5000/desc.xml\r\n\r\n";
        assert_eq!(ssdp_answer(b"junk", gw), None);
        assert_eq!(ssdp_answer(ok, "8.8.8.8".parse().unwrap()), None);
        assert_eq!(ssdp_answer(ok, "192.168.1.9".parse().unwrap()), None);
        assert_eq!(
            ssdp_answer(ok, gw).as_deref(),
            Some("http://192.168.1.1:5000/desc.xml")
        );
    }

    use proptest::strategy::Strategy as _;

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(2_000))]

        /// The answer is taken only from a LAN IPv4 host whose description URL names that
        /// same host; every other pair of source and URL host is dropped.
        #[test]
        fn ssdp_answer_needs_a_lan_source_and_a_url_on_that_source(
            from in proptest::prop_oneof![
                proptest::prelude::any::<[u8; 4]>(),
                (0u8..=255, 0u8..=255, 0u8..=255).prop_map(|(a, b, c)| [10, a, b, c]),
                (16u8..=31, 0u8..=255, 0u8..=255).prop_map(|(a, b, c)| [172, a, b, c]),
                (0u8..=255, 0u8..=255).prop_map(|(a, b)| [192, 168, a, b]),
                (0u8..=255, 0u8..=255).prop_map(|(a, b)| [169, 254, a, b]),
            ],
            host in proptest::prelude::any::<[u8; 4]>(),
            same in proptest::prelude::any::<bool>(),
            port in proptest::prelude::any::<u16>(),
        ) {
            let host = if same { from } else { host };
            let (from, host) = (std::net::Ipv4Addr::from(from), std::net::Ipv4Addr::from(host));
            let dg = format!("HTTP/1.1 200 OK\r\nLOCATION: http://{host}:{port}/d.xml\r\n\r\n");
            let got = ssdp_answer(dg.as_bytes(), IpAddr::V4(from));
            let expect = (from.is_private() || from.is_link_local()) && from == host;
            proptest::prop_assert_eq!(got.is_some(), expect, "{} says {}", from, host);
        }
    }

    /// a datagram from another socket is dropped; the gateway's is taken.
    #[test]
    fn only_the_gateway_answer_is_read() {
        let me = UdpSocket::bind("127.0.0.1:0").unwrap();
        let gw = UdpSocket::bind("127.0.0.1:0").unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = me.local_addr().unwrap();
        other.send_to(b"forged", at).unwrap();
        gw.send_to(b"real", at).unwrap();
        let mut buf = [0u8; 16];
        let n = recv_only_from(
            &me,
            gw.local_addr().unwrap(),
            &mut buf,
            Duration::from_secs(2),
        );
        assert_eq!(n.map(|n| &buf[..n]), Some(&b"real"[..]));
        other.send_to(b"forged", at).unwrap();
        let t0 = Instant::now();
        let n = recv_only_from(
            &me,
            gw.local_addr().unwrap(),
            &mut buf,
            Duration::from_millis(300),
        );
        assert!(n.is_none());
        assert!(t0.elapsed() < Duration::from_secs(2));
        assert!(url_is_on(
            "http://192.168.1.1:5000/desc.xml",
            "192.168.1.1".parse().unwrap()
        ));
        assert!(!url_is_on(
            "http://10.9.9.9:5000/desc.xml",
            "192.168.1.1".parse().unwrap()
        ));
    }

    /// a server that sends without end is cut at the cap within the deadline.
    #[test]
    fn an_endless_http_answer_is_bounded() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                let junk = [b'x'; 8192];
                while s.write_all(&junk).is_ok() {}
            }
        });
        let t0 = Instant::now();
        let r = http_get(&format!("http://{addr}/"), Duration::from_secs(2));
        assert!(r.is_none());
        assert!(t0.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn pmp_external_response_round_trips() {
        let mut buf = [0u8; 12];
        buf[1] = 128;
        buf[8..12].copy_from_slice(&[203, 0, 113, 9]);
        assert_eq!(
            parse_pmp_external(&buf),
            Some(Ipv4Addr::new(203, 0, 113, 9))
        );
        buf[2] = 0;
        buf[3] = 1; // result != 0
        assert_eq!(parse_pmp_external(&buf), None);
        assert_eq!(pmp_external_request(), [0, 0]);
        let map = pmp_map_request(true, 30303, 30303, 3600);
        assert_eq!(map[1], 1);
        assert_eq!(&map[4..8], &[0x76, 0x5f, 0x76, 0x5f]);
    }

    /// A NAT-PMP map reply for `udp`/`port` with `code` and `life`.
    fn map_reply(udp: bool, port: u16, code: u16, life: u32) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[1] = if udp { 129 } else { 130 };
        b[2..4].copy_from_slice(&code.to_be_bytes());
        b[8..10].copy_from_slice(&port.to_be_bytes());
        b[10..12].copy_from_slice(&port.to_be_bytes());
        b[12..16].copy_from_slice(&life.to_be_bytes());
        b
    }

    /// A fake NAT-PMP gateway on loopback: answers the external-address request with 203.0.113.9
    /// and each map request with `code` and `life`. Returns its address.
    fn fake_pmp(code: u16, life: u32) -> SocketAddr {
        fake_pmp_ext([203, 0, 113, 9], code, life)
    }

    fn fake_pmp_ext(ext: [u8; 4], code: u16, life: u32) -> SocketAddr {
        let gw = UdpSocket::bind("127.0.0.1:0").unwrap();
        let at = gw.local_addr().unwrap();
        std::thread::spawn(move || {
            gw.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut b = [0u8; 16];
            while let Ok((n, from)) = gw.recv_from(&mut b) {
                let reply: Vec<u8> = match (n, b[1]) {
                    (2, 0) => {
                        let mut r = vec![0u8; 12];
                        r[1] = 128;
                        r[8..12].copy_from_slice(&ext);
                        r
                    }
                    (12, op @ (1 | 2)) => {
                        let port = u16::from_be_bytes([b[6], b[7]]);
                        map_reply(op == 1, port, code, life).to_vec()
                    }
                    _ => continue,
                };
                let _ = gw.send_to(&reply, from);
            }
        });
        at
    }

    /// a granted mapping reports its lease and is renewed at half of it; a refused one
    /// (non-zero result code) or a lifetime of 0 is no mapping.
    #[test]
    fn pmp_mapping_is_checked_and_renewed_at_half_the_lease() {
        let t = Duration::from_secs(2);
        let m = pmp_at(fake_pmp(0, 120), 30303, 30304, t).unwrap();
        assert_eq!(m.ip, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)));
        assert_eq!(m.lease, Some(Duration::from_secs(120)));
        assert_eq!(renew_after(&m), Some(Duration::from_secs(60)));
        assert_eq!(pmp_at(fake_pmp(2, 120), 30303, 30304, t), None);
        assert_eq!(pmp_at(fake_pmp(0, 0), 30303, 30304, t), None);
        // an external address that is not public is no mapping
        for ext in [
            [0, 0, 0, 0],
            [10, 1, 2, 3],
            [192, 168, 1, 1],
            [100, 64, 0, 1],
            [127, 0, 0, 1],
        ] {
            assert_eq!(
                pmp_at(fake_pmp_ext(ext, 0, 120), 30303, 30304, t),
                None,
                "{ext:?}"
            );
        }
        // the parser: opcode, result code and public port are checked
        assert_eq!(parse_pmp_map(&map_reply(true, 1, 0, 7), true, 1), Some(7));
        assert_eq!(parse_pmp_map(&map_reply(true, 1, 0, 7), false, 1), None);
        assert_eq!(parse_pmp_map(&map_reply(true, 1, 3, 7), true, 1), None);
        assert_eq!(parse_pmp_map(&map_reply(true, 2, 0, 7), true, 1), None);
        assert_eq!(
            parse_pmp_map(&map_reply(true, 1, 0, 7)[..12], true, 1),
            None
        );
        let permanent = Mapped {
            lease: None,
            ..m.clone()
        };
        assert_eq!(renew_after(&permanent), None);
        let tiny = Mapped {
            lease: Some(Duration::from_secs(1)),
            ..m
        };
        assert_eq!(renew_after(&tiny), Some(Duration::from_secs(1)));
    }

    /// UPnP AddPortMapping against a fake control URL; a fault is a refusal, and a gateway
    /// that only takes permanent leases gets one.
    #[test]
    fn upnp_add_port_mapping_is_sent_and_checked() {
        use std::net::TcpListener;
        let serve = |answer: fn(&str) -> &'static str| {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = l.local_addr().unwrap();
            std::thread::spawn(move || {
                for mut s in l.incoming().flatten() {
                    let mut b = vec![0u8; 8192];
                    let n = s.read(&mut b).unwrap_or(0);
                    let req = String::from_utf8_lossy(&b[..n]).to_string();
                    let body = answer(&req);
                    let _ = write!(
                        s,
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                }
            });
            format!("http://{addr}/ctl")
        };
        let ok = "<s:Envelope><s:Body><u:AddPortMappingResponse/></s:Body></s:Envelope>";
        let fault = "<s:Envelope><s:Body><s:Fault><errorCode>725</errorCode></s:Fault></s:Body></s:Envelope>";
        assert!(add_mapping_ok(ok) && !add_mapping_ok(fault));
        let client = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 5));
        let t = Duration::from_secs(2);
        let leased = serve(|req| {
            if req.contains("AddPortMapping") && req.contains("<NewInternalClient>192.168.1.5<") {
                "<u:AddPortMappingResponse/>"
            } else {
                "<s:Fault/>"
            }
        });
        assert_eq!(
            upnp_map(&leased, "WANIPConnection", client, 30303, 30304, t),
            Some(Some(Duration::from_secs(u64::from(LEASE_S))))
        );
        let permanent_only = serve(|req| {
            if req.contains("<NewLeaseDuration>0<") {
                "<u:AddPortMappingResponse/>"
            } else {
                "<s:Fault><errorCode>725</errorCode></s:Fault>"
            }
        });
        assert_eq!(
            upnp_map(&permanent_only, "WANIPConnection", client, 30303, 30304, t),
            Some(None)
        );
        let refuses = serve(|_| "<s:Fault><errorCode>718</errorCode></s:Fault>");
        assert_eq!(
            upnp_map(&refuses, "WANIPConnection", client, 30303, 30304, t),
            None
        );
    }

    #[test]
    fn proc_net_route_reads_the_default_gateway() {
        let text = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
eth0\t0000A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";
        // 0101A8C0 little-endian -> 192.168.1.1
        assert_eq!(
            parse_proc_net_route(text),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn ssdp_and_soap_parsers_accept_typical_igd_payloads() {
        let ssdp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nLOCATION: http://192.168.1.1:1900/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n";
        assert_eq!(
            parse_ssdp_location(ssdp).as_deref(),
            Some("http://192.168.1.1:1900/rootDesc.xml")
        );
        let xml = r#"<root><device><serviceList>
<service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/upnp/control/WANIPConn1</controlURL>
</service>
</serviceList></device></root>"#;
        assert_eq!(
            parse_control_url(xml, "http://192.168.1.1:1900/rootDesc.xml"),
            Some((
                "http://192.168.1.1:1900/upnp/control/WANIPConn1".to_owned(),
                "WANIPConnection"
            ))
        );
        let soap = r#"<s:Envelope><s:Body><u:GetExternalIPAddressResponse>
<NewExternalIPAddress>198.51.100.20</NewExternalIPAddress>
</u:GetExternalIPAddressResponse></s:Body></s:Envelope>"#;
        assert_eq!(
            parse_external_ip_soap(soap),
            Some(Ipv4Addr::new(198, 51, 100, 20))
        );
    }

    #[test]
    fn a_ppp_only_gateway_gets_ppp_soap() {
        let xml = r#"<root><device><serviceList>
<service>
<serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>
<controlURL>/ctl/PPPConn</controlURL>
</service>
</serviceList></device></root>"#;
        let (url, svc) = parse_control_url(xml, "http://10.0.0.1:5000/desc.xml").unwrap();
        assert_eq!(url, "http://10.0.0.1:5000/ctl/PPPConn");
        assert_eq!(svc, "WANPPPConnection");
        let urn = "urn:schemas-upnp-org:service:WANPPPConnection:1";
        assert!(soap_get_external(svc).contains(urn));
        let add = soap_add_mapping(svc, 30303, "TCP", IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        assert!(add.contains(urn) && !add.contains("WANIPConnection"));
    }

    #[test]
    fn probe_times_out_on_a_closed_gateway() {
        // no IGD on this loopback; a short timeout must return None, not hang
        let t0 = std::time::Instant::now();
        let r = probe(
            Prefer::Pmp {
                gateway: Some(Ipv4Addr::new(127, 0, 0, 1)),
            },
            30303,
            30303,
            Duration::from_millis(150),
        );
        assert!(r.is_none());
        assert!(t0.elapsed() < Duration::from_secs(2));
    }
}
