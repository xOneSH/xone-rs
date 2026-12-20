//! `xone tasks [TOPIC]`: help grouped by what a new operator wants to do, with working
//! examples and the guide for the details. The generated flag reference (`xone --help`,
//! docs/cli/flags.md) stays the authority for each flag; every example here is parsed against the
//! current CLI by a test, and each topic fits an 80x24 terminal.

use std::process::ExitCode;

use clap::ArgMatches;

pub struct Topic {
    pub name: &'static str,
    pub title: &'static str,
    pub status: &'static str,
    pub examples: &'static [(&'static str, &'static str)],
    pub guides: &'static [&'static str],
}

pub const TOPICS: &[Topic] = &[
    Topic {
        name: "first-follower",
        title: "Run a first follower node on Apothem (testnet)",
        status: "Apothem follow: working. Mainnet (chain 50): NOT QUALIFIED for any role.",
        examples: &[
            ("xone doctor", "host limits; exit 1 names the failing one"),
            (
                "xone --network apothem --datadir ./apothem-data checkconfig",
                "starts nothing",
            ),
            (
                "xone --network apothem --datadir ./apothem-data --http",
                "run; RPC on :8545",
            ),
            (
                "xone sync-status --rpc http://127.0.0.1:8545 --count 3",
                "progress, why stuck",
            ),
            (
                "xone wait-ready --network apothem --timeout 600",
                "exit 0 when usable",
            ),
        ],
        guides: &["docs/ops/first-node.md", "docs/ops/apothem-follow.md"],
    },
    Topic {
        name: "dev-chain",
        title: "Start a disposable local chain for application development",
        status: "Development only: chain 1337 with a public, well-known test key.",
        examples: &[
            ("xone --dev --http", "single-node chain, funded dev account"),
            (
                "xone wallet-info --rpc http://127.0.0.1:8545",
                "wallet descriptor",
            ),
        ],
        guides: &["docs/ops/first-mint-local.md"],
    },
    Topic {
        name: "private-network",
        title: "Generate a private XDPoS network",
        status: "Private networks: working for follow, sync and archive.",
        examples: &[(
            "xone network init --out ./net --masternodes 4 --treasury 0x<your-address>",
            "genesis, configs, keys",
        )],
        guides: &["docs/ops/first-follow.md"],
    },
    Topic {
        name: "accounts",
        title: "Create and inspect keystore accounts",
        status: "Signing on public networks needs the owner's approval first.",
        examples: &[
            (
                "xone account new --datadir ./data --password pw.txt",
                "new encrypted key",
            ),
            ("xone account list --datadir ./data", "addresses and files"),
            (
                "xone account roles --datadir ./data",
                "node identities; no secret",
            ),
        ],
        guides: &["docs/ops/keys.md"],
    },
    Topic {
        name: "snapshot",
        title: "Start from a verified state snapshot",
        status: "Snapshots: working; verify against pins before import.",
        examples: &[
            (
                "xone snapshot verify --in snap.xsnap --pins pins.txt --network apothem",
                "touches no datadir",
            ),
            (
                "xone snapshot import --datadir ./data2 --in snap.xsnap --pins pins.txt",
                "into an empty datadir",
            ),
        ],
        guides: &["docs/ops/snapshot.md"],
    },
    Topic {
        name: "disk",
        title: "See where disk space goes",
        status: "Read-only; safe beside a running node.",
        examples: &[
            (
                "xone db stats --datadir ./apothem-data",
                "per-table entries and size",
            ),
            (
                "xone db usage --datadir ./apothem-data",
                "all node disk use",
            ),
        ],
        guides: &["docs/ops/disk-state.md"],
    },
    Topic {
        name: "peers",
        title: "Find out why the node has no peers",
        status: "Read-only checks.",
        examples: &[(
            "xone p2p check --network apothem --datadir ./apothem-data",
            "seeds and static peers",
        )],
        guides: &["docs/ops/apothem-follow.md", "docs/ops/troubleshooting.md"],
    },
];

pub fn render(t: &Topic) -> String {
    let mut o = format!("{}\n{}\n\n", t.title, t.status);
    for (cmd, what) in t.examples {
        o.push_str(&format!("  {cmd}\n      {what}\n"));
    }
    o.push_str(&format!(
        "\nGuide: {}\nAll flags: xone --help, docs/cli/flags.md\n",
        t.guides.join(", ")
    ));
    o
}

pub fn index() -> String {
    let mut o = String::from("Task help. Run `xone tasks TOPIC`:\n\n");
    for t in TOPICS {
        o.push_str(&format!("  {:<16} {}\n", t.name, t.title));
    }
    o
}

pub fn tasks(m: &ArgMatches) -> ExitCode {
    match m.get_one::<String>("topic") {
        None => print!("{}", index()),
        Some(n) => match TOPICS.iter().find(|t| t.name == n.as_str()) {
            Some(t) => print!("{}", render(t)),
            None => {
                eprint!("xone tasks: unknown topic {n}\n{}", index());
                return ExitCode::from(2);
            }
        },
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_example_parses_and_every_topic_fits_a_terminal() {
        for t in TOPICS {
            for (cmd, _) in t.examples {
                let argv: Vec<&str> = cmd.split_whitespace().collect();
                if let Err(e) = crate::flags::command().try_get_matches_from(&argv) {
                    panic!("{}: `{cmd}` does not parse: {e}", t.name);
                }
            }
            let r = render(t);
            assert!(
                r.lines().count() <= 24,
                "{}: {} lines",
                t.name,
                r.lines().count()
            );
            for l in r.lines() {
                assert!(l.chars().count() <= 80, "{}: line too long: {l}", t.name);
            }
            for g in t.guides {
                let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../..")
                    .join(g);
                assert!(p.exists(), "{}: missing guide {g}", t.name);
            }
        }
        assert!(index().lines().count() <= 24);
        let first = render(TOPICS.first().unwrap_or_else(|| panic!("no topics")));
        assert!(first.contains("NOT QUALIFIED"));
    }
}
