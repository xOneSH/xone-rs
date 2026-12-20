//! NAT gateway replies: NAT-PMP packets, the SSDP LOCATION header, the IGD description and the
//! SOAP external-address reply (`xone-net` `nat.rs`). These come from any host on the LAN. Every
//! accepted value is the one the packet or text carries. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_net::nat;

fuzz_target!(|data: &[u8]| {
    if let Some(ip) = nat::parse_pmp_external(data) {
        assert_eq!(data[..4], [0, 128, 0, 0]);
        assert_eq!(ip.octets(), data[8..12]);
    }
    for udp in [false, true] {
        if let Some(life) = nat::parse_pmp_map(data, udp, 30303) {
            assert_eq!(data[..4], [0, if udp { 129 } else { 130 }, 0, 0]);
            assert_eq!(data[10..12], 30303u16.to_be_bytes());
            assert_eq!(life.to_be_bytes(), data[12..16]);
        }
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if nat::parse_proc_net_route(s).is_some() {
        assert!(s
            .lines()
            .skip(1)
            .any(|l| l.split_whitespace().nth(1) == Some("00000000")));
    }
    if let Some(loc) = nat::parse_ssdp_location(s) {
        assert!(!loc.is_empty() && loc == loc.trim() && s.contains(loc.as_str()));
    }
    if let Some(ip) = nat::parse_external_ip_soap(s) {
        assert!(s.contains(&ip.to_string()));
    }
    for base in ["http://192.168.1.1:1900/rootDesc.xml", "x", ""] {
        if let Some((url, _)) = nat::parse_control_url(s, base) {
            assert!(!url.is_empty());
        }
    }
});
