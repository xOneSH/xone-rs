//! Stable identifiers for common startup failures (#721). The message itself is printed as
//! before; a second line names the identifier and the section of docs/ops/errors.md with the
//! recovery steps. Exit statuses do not change. Identifiers are never renamed or reused.

/// `(identifier, short cause, phrases that select it)`, the most specific first.
const IDS: &[(&str, &str, &[&str])] = &[
    (
        "XONE-E001",
        "invalid configuration",
        &[
            "invalid value `",
            "is for a --dev chain only",
            "refused without --dev",
        ],
    ),
    (
        "XONE-E002",
        "the datadir is used by another xone",
        &["is in use by another process (locked)"],
    ),
    (
        "XONE-E003",
        "the datadir belongs to another chain",
        &[
            "datadir was initialised for chain",
            "does not match the genesis chain id",
        ],
    ),
    (
        "XONE-E004",
        "the segment tree does not match the datadir",
        &["segment tree "],
    ),
    (
        "XONE-E005",
        "out of disk space",
        &[
            "out of free space",
            "No space left on device",
            "os error 28",
            "bytes free < ",
        ],
    ),
    (
        "XONE-E006",
        "permission denied",
        &[
            "Permission denied",
            "os error 13",
            "Read-only file system",
            "os error 30",
        ],
    ),
    (
        "XONE-E007",
        "a port is already taken or the address is not local",
        &[
            "Address already in use",
            "os error 98",
            "os error 48",
            "Cannot assign requested address",
            "os error 99",
        ],
    ),
    (
        "XONE-E008",
        "a network name or peer address cannot be reached",
        &[
            "failed to lookup address",
            "Name or service not known",
            "Temporary failure in name resolution",
            "Network is unreachable",
        ],
    ),
];

/// The identifier and cause of a failure message, if it is one of the documented ones.
pub fn classify(msg: &str) -> Option<(&'static str, &'static str)> {
    IDS.iter()
        .find(|(_, _, p)| p.iter().any(|p| msg.contains(p)))
        .map(|(id, why, _)| (*id, *why))
}

/// Prints `xone: <msg>` and, for a documented failure, the line naming its identifier.
pub fn report(msg: &str) {
    eprintln!("xone: {msg}");
    if let Some((id, why)) = classify(msg) {
        eprintln!(
            "xone: [{id}] {why}; recovery: docs/ops/errors.md#{}",
            id.to_ascii_lowercase()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn representative_failures_have_stable_identifiers() {
        let cases = [
            ("invalid value `x` for `cache`: a number", "XONE-E001"),
            ("the datadir is in use by another process (locked)", "XONE-E002"),
            ("datadir was initialised for chain 50 (genesis 0x1); refusing to use it for chain 51 (genesis 0x2)", "XONE-E003"),
            ("segment tree /d/static: it belongs to another datadir; pass --datadir.ancient", "XONE-E004"),
            ("the datadir filesystem is out of free space (disk watermark exit line)", "XONE-E005"),
            ("/var/lib/xone: Permission denied (os error 13)", "XONE-E006"),
            ("service `rpc` failed to start: 127.0.0.1:8545: Address already in use (os error 98)", "XONE-E007"),
            ("bootnode x.example: failed to lookup address information", "XONE-E008"),
        ];
        for (m, id) in cases {
            assert_eq!(classify(m).map(|c| c.0), Some(id), "{m}");
        }
        assert_eq!(classify("something else"), None);
        // every identifier has its section in docs/ops/errors.md
        let doc = include_str!("../../../docs/ops/errors.md");
        for (id, _, _) in IDS {
            assert!(doc.contains(&format!("## {id}")), "{id} undocumented");
        }
    }
}
