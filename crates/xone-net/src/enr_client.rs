//! The EIP-7636 `client` entry of a node record: our own value is built in [`crate::discv4`]; this
//! module reads a peer's. The value is self-declared and unauthenticated, so the decoder is bounded
//! and lenient: a malformed or oversized entry is treated as no entry and never fails the record.
//! The metric label is capped to a fixed set, so a peer cannot grow a series by naming itself.

/// The longest raw RLP value of a `client` entry that is read, in bytes.
pub const MAX_VALUE_LEN: usize = 96;

/// The most items of the `client` list: `ClientName, Version, BuildVersion`.
pub const MAX_ITEMS: usize = 3;

/// The longest single item that is read, in bytes.
pub const MAX_ITEM_LEN: usize = 32;

/// The longest name, in characters, that is matched against [`LABELS`].
pub const MAX_LABEL_LEN: usize = 16;

/// The client names that get a metric label of their own; any other name is `other`.
pub const LABELS: [&str; 17] = [
    "geth",
    "nethermind",
    "besu",
    "erigon",
    "reth",
    "ethrex",
    "nimbus",
    "nimbus-eth1",
    "xone",
    "xdc",
    "openethereum",
    "parity",
    "akula",
    "silkworm",
    "ethereumjs",
    "py-evm",
    "other",
];

/// The name and version a peer declared. The optional build element is read but dropped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientEntry {
    pub name: String,
    pub version: String,
}

/// Reads a raw RLP `client` value: a list of two or three strings, at most [`MAX_VALUE_LEN`] bytes in
/// all and [`MAX_ITEM_LEN`] each, each valid UTF-8 and printable ASCII, the name not empty. Anything
/// else (an oversize value, a wrong RLP shape, a fourth item, trailing bytes) is `None`.
pub fn parse(raw: &[u8]) -> Option<ClientEntry> {
    if raw.len() > MAX_VALUE_LEN {
        return None;
    }
    let mut b = raw;
    let head = alloy_rlp::Header::decode(&mut b).ok()?;
    if !head.list || head.payload_length != b.len() {
        return None;
    }
    let mut items: Vec<&str> = Vec::with_capacity(MAX_ITEMS);
    while !b.is_empty() {
        if items.len() == MAX_ITEMS {
            return None;
        }
        let s = alloy_rlp::Header::decode_bytes(&mut b, false).ok()?;
        if s.len() > MAX_ITEM_LEN {
            return None;
        }
        let s = std::str::from_utf8(s).ok()?;
        if !s.bytes().all(|c| c.is_ascii_graphic() || c == b' ') {
            return None;
        }
        items.push(s);
    }
    match items.as_slice() {
        [name, version, ..] if !name.is_empty() => Some(ClientEntry {
            name: (*name).to_owned(),
            version: (*version).to_owned(),
        }),
        _ => None,
    }
}

/// The index in [`LABELS`] of a peer's declared name: the name lowercased, cut to ASCII letters,
/// digits and `-` and to [`MAX_LABEL_LEN`] characters, then matched exactly; `other` when nothing matches.
pub fn label(name: &str) -> usize {
    let clean: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .map(|c| c.to_ascii_lowercase())
        .take(MAX_LABEL_LEN)
        .collect();
    LABELS[..LABELS.len() - 1]
        .iter()
        .position(|l| *l == clean)
        .unwrap_or(LABELS.len() - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(items: &[&[u8]]) -> Vec<u8> {
        alloy_rlp::encode(items.to_vec())
    }

    fn entry(name: &str, version: &str) -> ClientEntry {
        ClientEntry {
            name: name.into(),
            version: version.into(),
        }
    }

    /// the two values of the EIP-7636 test cases decode; the build element is dropped.
    #[test]
    fn the_values_of_the_eip_text_parse() {
        assert_eq!(
            parse(&list(&[b"Geth", b"1.10.0"])),
            Some(entry("Geth", "1.10.0"))
        );
        assert_eq!(
            parse(&list(&[b"Nethermind", b"1.9.53", b"7fcb567"])),
            Some(entry("Nethermind", "1.9.53"))
        );
    }

    /// a value over the byte limit, an item over the item limit and a fourth item are ignored.
    #[test]
    fn oversize_values_are_ignored() {
        let long = [b'a'; MAX_ITEM_LEN + 1];
        assert_eq!(parse(&list(&[b"geth", &long])), None);
        let ok = [b'a'; MAX_ITEM_LEN];
        assert!(parse(&list(&[b"geth", &ok])).is_some());
        let big = vec![b'a'; MAX_VALUE_LEN];
        assert_eq!(parse(&list(&[b"geth", &big, &big, &big])), None);
        assert_eq!(parse(&[0xf8u8; MAX_VALUE_LEN + 1]), None);
        assert_eq!(parse(&list(&[b"a", b"b", b"c", b"d"])), None, "extra items");
        assert_eq!(parse(&list(&[b"a", b"b", b"c", b"d", b"e"])), None);
    }

    /// a value that is not valid UTF-8, or not printable ASCII, is ignored.
    #[test]
    fn values_that_are_not_text_are_ignored() {
        assert_eq!(parse(&list(&[b"geth", &[0xff, 0xfe]])), None, "not UTF-8");
        assert_eq!(
            parse(&list(&[b"g\xc3\xa9th", b"1"])),
            None,
            "UTF-8, not ASCII"
        );
        assert_eq!(parse(&list(&[b"ge\nth", b"1"])), None, "control byte");
        assert_eq!(parse(&list(&[b"ge\0th", b"1"])), None, "NUL");
    }

    /// a wrong RLP shape is ignored: a string, a nested list, one item, none, an empty name, a
    /// truncated list, trailing bytes, or a list header that claims more than the value holds.
    #[test]
    fn wrong_shapes_are_ignored() {
        assert_eq!(parse(&[]), None, "empty");
        assert_eq!(parse(&[0xc0]), None, "empty list");
        assert_eq!(
            parse(&alloy_rlp::encode(b"xone".as_slice())),
            None,
            "string"
        );
        assert_eq!(parse(&list(&[b"xone"])), None, "one item");
        assert_eq!(parse(&list(&[b"", b"1"])), None, "empty name");
        assert_eq!(parse(&list(&[b"xone", b""])), Some(entry("xone", "")));
        let nested = alloy_rlp::encode(vec![vec![b"x".as_slice()], vec![b"y".as_slice()]]);
        assert_eq!(parse(&nested), None, "nested lists");
        let mut v = list(&[b"xone", b"1.0"]);
        v.push(0x80);
        assert_eq!(parse(&v), None, "trailing bytes");
        let mut v = list(&[b"xone", b"1.0"]);
        v.pop();
        assert_eq!(parse(&v), None, "truncated");
        assert_eq!(
            parse(&[0xf8, 0xff, 0x80]),
            None,
            "claims more than it holds"
        );
        assert_eq!(parse(&[0xff; 12]), None);
    }

    /// random bytes over a fixed seed, and random cuts and flips of a valid value, never panic and
    /// only ever give an entry that holds the limits.
    #[test]
    fn random_bytes_never_panic_and_hold_the_limits() {
        let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut next = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let byte = |v: u64| u8::try_from(v & 0xff).unwrap();
        let below = |v: u64, n: usize| usize::try_from(v % u64::try_from(n).unwrap()).unwrap();
        let valid = list(&[b"Nethermind", b"1.9.53", b"7fcb567"]);
        let mut some = 0;
        for i in 0..20_000u32 {
            let mut v: Vec<u8> = if i.is_multiple_of(2) {
                let n = below(next(), 200);
                (0..n).map(|_| byte(next())).collect()
            } else {
                let mut v = valid.clone();
                for _ in 0..=(next() % 3) {
                    let at = below(next(), v.len());
                    v[at] = byte(next());
                }
                if next().is_multiple_of(4) {
                    v.truncate(below(next(), v.len() + 1));
                }
                v
            };
            if next().is_multiple_of(8) {
                v.extend((0..(next() % 120)).map(|_| byte(next())));
            }
            if let Some(e) = parse(&v) {
                some += 1;
                assert!(v.len() <= MAX_VALUE_LEN);
                assert!(!e.name.is_empty());
                assert!(e.name.len() <= MAX_ITEM_LEN && e.version.len() <= MAX_ITEM_LEN);
                assert!(e
                    .name
                    .bytes()
                    .chain(e.version.bytes())
                    .all(|c| c.is_ascii_graphic() || c == b' '));
            }
        }
        assert!(some > 0, "the loop reaches the accepting path");
        assert_eq!(parse(&valid), Some(entry("Nethermind", "1.9.53")));
    }

    /// the label is one of 16 known names or `other`, matched after cleaning, never the raw string.
    #[test]
    fn labels_are_capped_to_the_known_names() {
        assert_eq!(LABELS.len(), 17);
        assert_eq!(LABELS[16], "other");
        for (i, l) in LABELS[..16].iter().enumerate() {
            assert_eq!(label(l), i, "{l}");
            assert_eq!(label(&l.to_uppercase()), i, "case");
        }
        assert_eq!(label("Geth"), 0);
        assert_eq!(label("n!e#thermind"), 1, "cleaned");
        assert_eq!(label("nimbus-eth1"), 7);
        let long = "geth".repeat(40);
        for other in [
            "",
            "unknown",
            "geth2",
            "xone/v1",
            "nimbus-eth1-extra",
            long.as_str(),
        ] {
            assert_eq!(label(other), 16, "{other:?}");
        }
        assert_eq!(label(&format!("{}{}", "g".repeat(MAX_LABEL_LEN), "x")), 16);
        let mut x: u64 = 7;
        for _ in 0..2_000 {
            x = x
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            let s: String = (0..(x % 40))
                .map(|i| char::from(u8::try_from((x >> (i % 50)) & 0xff).unwrap() | 0x20))
                .collect();
            assert!(label(&s) < LABELS.len());
        }
    }
}
