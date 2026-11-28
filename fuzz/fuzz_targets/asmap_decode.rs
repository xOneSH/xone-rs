//! An operator-supplied asmap file (`xone-net` `asmap.rs`): an accepted map must answer every
//! address without panicking or looping. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_net::asmap::{group, AsMap};

fuzz_target!(|data: &[u8]| {
    let Ok(map) = AsMap::from_bytes(data) else { return };
    let probes: [std::net::IpAddr; 4] = [
        [1, 1, 1, 1].into(),
        [255, 255, 255, 255].into(),
        std::net::Ipv6Addr::LOCALHOST.into(),
        std::net::Ipv6Addr::from(u128::MAX).into(),
    ];
    for ip in probes {
        let _ = map.asn(ip);
        let _ = group(Some(&map), ip);
    }
});
