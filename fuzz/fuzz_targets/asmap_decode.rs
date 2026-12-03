//! An operator-supplied asmap file (`xone-net` `asmap.rs`): an accepted map must answer every
//! address without panicking or looping, the same answer twice, and only swap a
//! counted address's prefix group for its ASN. Nothing may panic.
#![no_main]
use libfuzzer_sys::fuzz_target;
use xone_net::asmap::{group, AsMap, Group};

fuzz_target!(|data: &[u8]| {
    let Ok(map) = AsMap::from_bytes(data) else {
        return;
    };
    let probes: [std::net::IpAddr; 4] = [
        [1, 1, 1, 1].into(),
        [255, 255, 255, 255].into(),
        std::net::Ipv6Addr::LOCALHOST.into(),
        std::net::Ipv6Addr::from(u128::MAX).into(),
    ];
    for ip in probes {
        let asn = map.asn(ip);
        assert_eq!(asn, map.asn(ip));
        assert_ne!(asn, Some(0), "0 means not covered");
        // the map only replaces the prefix group of a counted address, never adds or drops one
        let (with, without) = (group(Some(&map), ip), group(None, ip));
        assert_eq!(with.is_some(), without.is_some());
        if let (Some(g), Some(a)) = (with, asn) {
            assert_eq!(g, Group::Asn(a));
        }
    }
});
