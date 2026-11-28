//! NAT gateway replies: NAT-PMP packets, the SSDP LOCATION header, the IGD description and the
//! SOAP external-address reply (`xone-net` `nat.rs`). These come from any host on the LAN. Nothing
//! may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_net::nat;

fuzz_target!(|data: &[u8]| {
    let _ = nat::parse_pmp_external(data);
    for udp in [false, true] {
        let _ = nat::parse_pmp_map(data, udp, 30303);
    }
    let Ok(s) = std::str::from_utf8(data) else { return };
    let _ = nat::parse_proc_net_route(s);
    let _ = nat::parse_ssdp_location(s);
    let _ = nat::parse_external_ip_soap(s);
    for base in ["http://192.168.1.1:1900/rootDesc.xml", "x", ""] {
        let _ = nat::parse_control_url(s, base);
    }
});
