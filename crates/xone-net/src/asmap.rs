//! #2312 `--p2p.asmap <file>`: autonomous-system numbers for peer diversity, in the Bitcoin Core
//! asmap format (`src/util/asmap.cpp`): a bit-packed program over the 128 bits of the address
//! (IPv4 as `::ffff:a.b.c.d`) that returns an ASN. With a map loaded, the inbound cap per network
//! prefix counts peers per ASN instead; an address the map does not cover keeps its prefix.

use std::net::IpAddr;

/// Largest map file accepted (the published maps are a few MiB).
pub const MAX_FILE: usize = 64 << 20;

const INVALID: u32 = u32::MAX;
const TYPE_BITS: &[u8] = &[0, 0, 1];
const ASN_BITS: &[u8] = &[15, 16, 17, 18, 19, 20, 21, 22, 23, 24];
const MATCH_BITS: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8];
const JUMP_BITS: &[u8] = &[
    5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29,
    30,
];

/// A loaded map: one bit per entry, least significant bit of each file byte first.
#[derive(Debug, Clone)]
pub struct AsMap {
    bits: Vec<bool>,
}

/// The group a peer counts in: its ASN when the map covers it, else its prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Group {
    Asn(u32),
    Prefix([u8; 7]),
}

fn decode(bits: &[bool], pos: &mut usize, minval: u32, sizes: &[u8]) -> u32 {
    let mut val = minval;
    for (i, &size) in sizes.iter().enumerate() {
        let more = if i + 1 != sizes.len() {
            let Some(&b) = bits.get(*pos) else {
                return INVALID;
            };
            *pos += 1;
            b
        } else {
            false
        };
        if more {
            val = val.saturating_add(1u32 << size);
        } else {
            for k in 0..size {
                let Some(&b) = bits.get(*pos) else {
                    return INVALID;
                };
                *pos += 1;
                val = val.saturating_add(u32::from(b) << (size - 1 - k));
            }
            return val;
        }
    }
    INVALID
}

fn ip_bits(ip: IpAddr) -> [bool; 128] {
    let bytes = match ip {
        IpAddr::V4(a) => a.to_ipv6_mapped().octets(),
        IpAddr::V6(a) => a.octets(),
    };
    let mut out = [false; 128];
    for (i, b) in out.iter_mut().enumerate() {
        *b = (bytes[i / 8] >> (7 - i % 8)) & 1 == 1;
    }
    out
}

impl AsMap {
    pub fn from_bytes(data: &[u8]) -> Result<Self, String> {
        if data.is_empty() || data.len() > MAX_FILE {
            return Err(format!(
                "asmap: size {} is not in 1..={MAX_FILE}",
                data.len()
            ));
        }
        let bits = data
            .iter()
            .flat_map(|byte| (0..8).map(move |k| (byte >> k) & 1 == 1))
            .collect();
        let m = Self { bits };
        // a well-formed map answers every address, if only with "not covered"
        let probes: [IpAddr; 3] = [
            [1, 1, 1, 1].into(),
            [203, 0, 113, 1].into(),
            "2001:db8::1".parse().map_err(|_| "asmap: probe")?,
        ];
        if probes.iter().any(|p| m.interpret(&ip_bits(*p)) == INVALID) {
            return Err("asmap: the file is not an asmap".into());
        }
        Ok(m)
    }

    pub fn load(path: &std::path::Path) -> Result<Self, String> {
        let data = std::fs::read(path).map_err(|e| format!("asmap {}: {e}", path.display()))?;
        Self::from_bytes(&data)
    }

    /// Bitcoin Core `Interpret`: the ASN, 0 for an address the map does not cover, INVALID for a
    /// malformed program.
    fn interpret(&self, ip: &[bool; 128]) -> u32 {
        let bits = &self.bits;
        let end = bits.len();
        let mut pos = 0usize;
        let mut left = 128usize;
        let mut default = 0u32;
        while pos < end {
            match decode(bits, &mut pos, 0, TYPE_BITS) {
                0 => {
                    let asn = decode(bits, &mut pos, 1, ASN_BITS);
                    return asn;
                }
                1 => {
                    let jump = decode(bits, &mut pos, 17, JUMP_BITS);
                    if jump == INVALID || left == 0 {
                        return INVALID;
                    }
                    let jump = usize::try_from(jump).unwrap_or(usize::MAX);
                    if jump >= end - pos {
                        return INVALID;
                    }
                    if ip[128 - left] {
                        pos += jump;
                    }
                    left -= 1;
                }
                2 => {
                    let m = decode(bits, &mut pos, 2, MATCH_BITS);
                    if m == INVALID {
                        return INVALID;
                    }
                    let len = usize::try_from(31 - m.leading_zeros()).unwrap_or(0);
                    if left < len {
                        return INVALID;
                    }
                    for k in 0..len {
                        if ip[128 - left] != ((m >> (len - 1 - k)) & 1 == 1) {
                            return default;
                        }
                        left -= 1;
                    }
                }
                3 => {
                    default = decode(bits, &mut pos, 1, ASN_BITS);
                    if default == INVALID {
                        return INVALID;
                    }
                }
                _ => return INVALID,
            }
        }
        INVALID
    }

    /// The ASN of `ip`; None when the map does not cover it.
    pub fn asn(&self, ip: IpAddr) -> Option<u32> {
        match self.interpret(&ip_bits(ip)) {
            0 | INVALID => None,
            a => Some(a),
        }
    }
}

/// The group of `ip`: its ASN when `map` covers it, else its discv4 prefix (/24, /48). None for a
/// loopback, private or link-local address, which is never counted.
pub fn group(map: Option<&AsMap>, ip: IpAddr) -> Option<Group> {
    let net = crate::discv4::subnet(ip)?;
    Some(match map.and_then(|m| m.asn(ip)) {
        Some(a) => Group::Asn(a),
        None => Group::Prefix(net),
    })
}

/// Builds asmap programs, for tests here and in the peers module.
#[cfg(test)]
pub(crate) mod build {
    pub fn push(out: &mut Vec<bool>, val: u32, minval: u32, sizes: &[u8]) {
        let mut v = val - minval;
        for (i, &size) in sizes.iter().enumerate() {
            let last = i + 1 == sizes.len();
            if !last {
                if v >= 1 << size {
                    out.push(true);
                    v -= 1 << size;
                    continue;
                }
                out.push(false);
            }
            for k in 0..size {
                out.push((v >> (size - 1 - k)) & 1 == 1);
            }
            return;
        }
    }

    pub fn bytes(bits: &[bool]) -> Vec<u8> {
        bits.chunks(8)
            .map(|c| {
                c.iter()
                    .enumerate()
                    .fold(0u8, |a, (k, &b)| a | (u8::from(b) << k))
            })
            .collect()
    }

    /// IPv4 with a first bit 0 (0.0.0.0/1) is `low`, with a first bit 1 is `high`; IPv6 outside
    /// `::ffff:0:0/96` is not covered.
    pub fn two_asns(low: u32, high: u32) -> Vec<u8> {
        let mut b = vec![];
        let prefix: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];
        for byte in prefix {
            b.extend([true, true, false]); // MATCH
            push(&mut b, 256 + u32::from(byte), 2, super::MATCH_BITS);
        }
        let mut ret_low = vec![false]; // RETURN
        push(&mut ret_low, low, 1, super::ASN_BITS);
        b.extend([true, false]); // JUMP over RETURN low
        push(
            &mut b,
            u32::try_from(ret_low.len()).unwrap_or(0),
            17,
            super::JUMP_BITS,
        );
        b.extend(ret_low);
        b.push(false);
        push(&mut b, high, 1, super::ASN_BITS);
        bytes(&b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn a_map_with_two_asns_answers_and_falls_back() {
        let m = AsMap::from_bytes(&build::two_asns(100, 64_512)).unwrap();
        assert_eq!(m.asn(ip("1.2.3.4")), Some(100));
        assert_eq!(m.asn(ip("100.64.0.1")), Some(100));
        assert_eq!(m.asn(ip("203.0.113.9")), Some(64_512));
        assert_eq!(m.asn(ip("2001:db8::1")), None, "not covered");
        assert_eq!(group(Some(&m), ip("1.2.3.4")), Some(Group::Asn(100)));
        assert_eq!(
            group(Some(&m), ip("2001:db8:1::1")),
            group(None, ip("2001:db8:1::2"))
        );
        assert_eq!(
            group(Some(&m), ip("10.0.0.1")),
            None,
            "private is never counted"
        );
    }

    #[test]
    fn an_empty_or_garbage_file_is_refused() {
        assert!(AsMap::from_bytes(&[]).is_err());
        assert!(AsMap::from_bytes(&[0xff; 4]).is_err());
    }
}
