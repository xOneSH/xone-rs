//! Nothing from the PQ lab may enter a shipping build. The shipping binary is
//! `bin/xone`; its dependency tree must contain neither the lab crate nor any PQ library,
//! and no workspace member may depend on the lab.

use std::process::Command;

/// Crate-name prefixes of the lab and of every PQ library registered in docs/pq/implementations.md.
/// Keep these prefixes equal to the checks in ci/check-release-tree.sh.
const FORBIDDEN: &[&str] = &[
    "pq-lab",
    "eip8483-reg",
    "xone-pq-profile",
    "keccak256",
    "ml-dsa",
    "ml-kem",
    "slh-dsa",
    "fips203",
    "fips204",
    "fips205",
    "pqcrypto",
    "fn-dsa",
    "oqs",
    "libcrux",
    "pqc_",
    "lean_xmss",
    "lean_vm",
    "lean_sphincs",
    "leansig",
    "xmss",
];

/// Crate names (without versions) printed by `cargo tree`, one per line.
fn tree(args: &[&str]) -> Vec<String> {
    let out = Command::new(env!("CARGO"))
        .args(["tree", "--locked", "--prefix", "none", "--format", "{p}"])
        .args(args)
        .output()
        .expect("cargo tree runs");
    assert!(
        out.status.success(),
        "cargo tree {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    text.lines()
        .filter_map(|l| l.split_whitespace().next())
        .map(String::from)
        .collect()
}

fn forbidden(names: &[String]) -> Vec<&String> {
    names
        .iter()
        .filter(|n| FORBIDDEN.iter().any(|p| n.starts_with(p)))
        .collect()
}

#[test]
fn shipping_binary_has_no_lab_or_pq_crate() {
    for edges in ["normal", "normal,build"] {
        let names = tree(&["-p", "xone", "--edges", edges]);
        assert!(
            names.iter().any(|n| n == "xone"),
            "tree for xone is empty: {names:?}"
        );
        assert_eq!(forbidden(&names), Vec::<&String>::new(), "edges {edges}");
    }
}

/// Positive control: the check above is not vacuous, the lab tree does contain PQ crates.
#[test]
fn control_lab_tree_contains_pq_crates() {
    let names = tree(&["-p", "pq-lab", "--edges", "normal"]);
    for want in ["pq-lab", "ml-dsa", "fips204", "fips205"] {
        assert!(
            names.iter().any(|n| n == want),
            "{want} missing from the lab tree"
        );
    }
}

/// Positive control for the profile crate: its tree does hold the pinned leanVM library, so the
/// shipping check above would catch it if a shipping crate reached it.
#[test]
fn control_profile_tree_contains_lean_xmss() {
    let names = tree(&["-p", "xone-pq-profile", "--edges", "normal"]);
    for want in ["xone-pq-profile", "lean_xmss", "keccak256"] {
        assert!(
            names.iter().any(|n| n == want),
            "{want} missing from the profile tree"
        );
    }
}

/// Every edge to the profile crate is optional and sits behind the `pq-profiles-lab` feature, and none
/// reaches the `xone` binary's default tree. In a default resolve no workspace member shows as a
/// dependent (an optional edge that no enabled feature turns on is not in the tree); the manifests say
/// `optional = true` for each edge; and the lab feature turns the edge on, so the inverse tree then
/// does name its dependent (positive control).
#[test]
fn only_optional_edges_behind_pq_profiles_lab_and_none_in_the_default_tree() {
    let names = tree(&["--workspace", "--edges", "all", "-i", "xone-pq-profile"]);
    assert!(
        !names.is_empty() && names.iter().all(|n| n == "xone-pq-profile"),
        "{names:?}"
    );
    let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates");
    for entry in std::fs::read_dir(crates).unwrap() {
        let manifest = entry.unwrap().path().join("Cargo.toml");
        let Ok(text) = std::fs::read_to_string(&manifest) else {
            continue;
        };
        if text.contains("name = \"xone-pq-profile\"") {
            continue;
        }
        for line in text.lines().filter(|l| {
            let l = l.trim_start();
            l.starts_with("xone-pq-profile")
                && l.contains('=')
                && !l.starts_with("xone-pq-profile/")
        }) {
            assert!(
                line.contains("optional = true"),
                "{}: {line}",
                manifest.display()
            );
        }
    }
    let on = tree(&[
        "-p",
        "xone-consensus",
        "--features",
        "pq-profiles-lab",
        "--edges",
        "normal",
        "-i",
        "xone-pq-profile",
    ]);
    assert!(on.iter().any(|n| n == "xone-consensus"), "{on:?}");
}

/// With the feature on, the signer's own tree reaches the profile crate only through `xone-signer`
/// (its keystore row and pair check). The consensus crate has its own optional edge, checked above.
#[test]
fn only_the_signer_has_an_optional_edge_to_the_profile_crate() {
    let names = tree(&[
        "-p",
        "xone-signer",
        "--features",
        "pq-profiles-lab",
        "--edges",
        "all",
        "-i",
        "xone-pq-profile",
    ]);
    assert!(names.iter().any(|n| n == "xone-signer"), "{names:?}");
    assert!(
        names
            .iter()
            .all(|n| n == "xone-pq-profile" || n == "xone-signer"),
        "{names:?}"
    );
}

/// No workspace member (any edge kind) depends on the lab: its inverse tree names only the lab
/// (cargo also prints a "feature default" line for it, hence all() and not equality).
#[test]
fn nothing_depends_on_the_lab() {
    let names = tree(&["--workspace", "--edges", "all", "-i", "pq-lab"]);
    assert!(
        !names.is_empty() && names.iter().all(|n| n == "pq-lab"),
        "{names:?}"
    );
}

/// The leanVM lab is a separate workspace. `cargo tree` cannot see it, so this is a text check
/// of the root manifest and lockfile. The one crate that may hold the pinned leanVM git
/// dependency is `xone-pq-profile` (optional, not a default member); the lab tool `eip8483-reg` (same rev,
/// signs the EIP-8483 proof of possession) has its own workspace and lockfile: the lockfile may name
/// `lean_xmss` and `lean_vm` only as a package and as a dependency of that crate.
#[test]
fn leanvm_lab_is_outside_the_workspace_lockfile() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    assert!(
        !manifest.contains("labs/pq/leanvm"),
        "labs/pq/leanvm must not be a workspace member"
    );
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).unwrap();
    // `lean_xmss` may be a package here, but only `xone-pq-profile` may list it as a dependency.
    for block in lock.split("[[package]]").skip(1) {
        let name = block
            .lines()
            .find_map(|l| l.strip_prefix("name = \""))
            .and_then(|l| l.strip_suffix('"'))
            .unwrap_or("");
        let uses_lean = block.lines().any(|l| l.trim().starts_with("\"lean_xmss"));
        assert!(
            !uses_lean || name == "xone-pq-profile",
            "{name} depends on lean_xmss in the root lockfile"
        );
    }
    assert!(
        !lock.contains("name = \"lean_vm\""),
        "lean_vm must not appear in the root lockfile"
    );
}

/// `rlpx-pq` (the vendored ecies copy and the BEP-708 handshake in `xone-net`) is a
/// default-off feature: the shipping binary's `xone-net` must not have it enabled, so the default
/// build keeps unmodified reth-ecies. `{f}` prints the features enabled for each crate.
#[test]
fn shipping_binary_does_not_enable_rlpx_pq() {
    let out = Command::new(env!("CARGO"))
        .args([
            "tree", "--locked", "--prefix", "none", "--format", "{p} {f}",
        ])
        .args(["-p", "xone", "--edges", "normal,build"])
        .output()
        .expect("cargo tree runs");
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let net: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("xone-net "))
        .collect();
    assert!(!net.is_empty(), "xone-net missing from the tree");
    assert!(
        // the part after the `(path)` is the feature list; the path may itself say rlpx-pq
        net.iter()
            .all(|l| !l.rsplit(") ").next().unwrap_or("").contains("rlpx-pq")),
        "rlpx-pq is enabled in the default build: {net:?}"
    );
}

/// `xone-executor`'s `pq-devnet` feature (type 0x50 decode behind the `pq_tx` rules flag)
/// is not enabled in the shipping binary.
#[test]
fn shipping_binary_does_not_enable_executor_pq_devnet() {
    let out = Command::new(env!("CARGO"))
        .args([
            "tree", "--locked", "--prefix", "none", "--format", "{p} {f}",
        ])
        .args(["-p", "xone", "--edges", "normal,build"])
        .output()
        .expect("cargo tree runs");
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let exec: Vec<&str> = text
        .lines()
        .filter(|l| l.starts_with("xone-executor ") || l.starts_with("xone-evm "))
        .collect();
    assert!(
        exec.len() >= 2,
        "xone-executor or xone-evm missing: {exec:?}"
    );
    assert!(
        exec.iter()
            .all(|l| !l.rsplit(") ").next().unwrap_or("").contains("pq-devnet")),
        "pq-devnet is enabled in the default build: {exec:?}"
    );
}

/// The lab feature `pq-profiles-lab` (signature profile verification and signing) is not enabled on any
/// crate of the shipping binary's tree. Its edge to `xone-pq-profile` is already refused above; this checks
/// the feature itself, which also gates code that has no library edge (the signing unit, the producer).
#[test]
fn shipping_binary_does_not_enable_pq_profiles_lab() {
    let out = Command::new(env!("CARGO"))
        .args([
            "tree", "--locked", "--prefix", "none", "--format", "{p} {f}",
        ])
        .args(["-p", "xone", "--edges", "normal,build"])
        .output()
        .expect("cargo tree runs");
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    for krate in [
        "xone-consensus ",
        "xone-builder ",
        "xone-node ",
        "xone-signer ",
        "xone-chainspec ",
        "xone-primitives ",
    ] {
        let rows: Vec<&str> = text.lines().filter(|l| l.starts_with(krate)).collect();
        assert!(!rows.is_empty(), "{krate}missing from the tree");
        assert!(
            rows.iter().all(|l| !l
                .rsplit(") ")
                .next()
                .unwrap_or("")
                .contains("pq-profiles-lab")),
            "pq-profiles-lab is enabled in the default build: {rows:?}"
        );
    }
}

/// The EIP-8483 lab tool has its own workspace and lockfile (the public tree leaves it out): the root manifest
/// lists it only under `exclude`, and the root lockfile has no package of it.
#[test]
fn the_eip8483_tool_is_outside_the_root_workspace() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest = std::fs::read_to_string(root.join("Cargo.toml")).unwrap();
    let members: String = manifest
        .lines()
        .filter(|l| l.starts_with("members") || l.starts_with("default-members"))
        .collect();
    assert!(
        !members.contains("eip8483-reg"),
        "eip8483-reg is a workspace member"
    );
    assert!(
        manifest.contains("exclude = [\"labs/pq/eip8483-reg\"]"),
        "the root manifest does not exclude eip8483-reg"
    );
    let lock = std::fs::read_to_string(root.join("Cargo.lock")).unwrap();
    assert!(
        !lock.contains("name = \"eip8483-reg\""),
        "the root lockfile names eip8483-reg"
    );
}

/// `xone pq profile-keygen` makes secret lab keys; a default build must not have it. Every mention of
/// the command in the binary's sources sits right after a `pq-profiles-lab` cfg line. (Source check:
/// a build of the default binary is not run here.)
#[test]
fn profile_keygen_is_compiled_only_with_the_lab_feature() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../bin/xone/src");
    let cfg = "#[cfg(feature = \"pq-profiles-lab\")]";
    for (file, needle) in [
        ("cmd/mod.rs", "mod pq_profile_keygen;"),
        ("cmd/pq.rs", "Some((\"profile-keygen\", s))"),
        ("flags.rs", "fn pq_lab(c: Command) -> Command {"),
    ] {
        let text = std::fs::read_to_string(src.join(file)).unwrap();
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let at: Vec<usize> = (0..lines.len())
            .filter(|&i| lines[i].contains(needle))
            .collect();
        assert!(!at.is_empty(), "{file}: {needle} missing");
        // flags.rs also has the not(...) twin that returns the command unchanged
        assert!(
            at.iter().any(|&i| i > 0 && lines[i - 1] == cfg),
            "{file}: {needle} is not gated"
        );
        if file == "flags.rs" {
            assert_eq!(text.matches("\"profile-keygen\"").count(), 1);
        }
    }
}
