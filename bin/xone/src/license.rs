//! `xone license` (#532): the project licence and the dependency notices of this build, both
//! compiled into the binary so the command works offline in a packaged install.

/// The licence text at the repository root, as built.
pub const LICENSE: &str = include_str!("../../../LICENSE");
/// Attribution and the separately licensed components (repository `NOTICE`).
pub const NOTICE: &str = include_str!("../../../NOTICE");
/// The LGPL-3.0-or-later component linked by default (XDCx privacy precompiles): its notice and
/// the licence texts that must accompany a binary that includes it.
#[cfg(not(xone_no_xdcx_privacy))]
const LGPL_COMPONENT: &str = concat!(
    include_str!("../../../crates/xone-xdcx-precompiles/NOTICE"),
    "\n\n",
    include_str!("../../../crates/xone-xdcx-precompiles/COPYING.LESSER"),
    "\n\n",
    include_str!("../../../crates/xone-xdcx-precompiles/COPYING"),
);
#[cfg(xone_no_xdcx_privacy)]
const LGPL_COMPONENT: &str =
    "This build leaves out the LGPL-3.0-or-later xone-xdcx-precompiles component.\n";
/// The lockfile this binary was built from: every dependency with its exact version and source.
const LOCK: &str = include_str!("../../../Cargo.lock");
/// The workspace's SPDX expression (`Cargo.toml` `license`).
pub const SPDX: &str = env!("CARGO_PKG_LICENSE");

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub version: String,
    /// `None` for a workspace crate; else the registry or git source.
    pub source: Option<String>,
    pub checksum: Option<String>,
}

/// The `[[package]]` entries of a Cargo.lock (format v3 and v4).
pub fn packages(lock: &str) -> Vec<Package> {
    let mut out = Vec::new();
    let mut cur: Option<Package> = None;
    for line in lock.lines() {
        let line = line.trim();
        if line == "[[package]]" {
            out.extend(cur.take());
            cur = Some(Package::default());
            continue;
        }
        if line.starts_with('[') {
            out.extend(cur.take());
            continue;
        }
        let (Some(p), Some((k, v))) = (cur.as_mut(), line.split_once(" = ")) else {
            continue;
        };
        let Some(v) = v.strip_prefix('"').and_then(|v| v.strip_suffix('"')) else {
            continue;
        };
        match k {
            "name" => p.name = v.to_owned(),
            "version" => p.version = v.to_owned(),
            "source" => p.source = Some(v.to_owned()),
            "checksum" => p.checksum = Some(v.to_owned()),
            _ => {}
        }
    }
    out.extend(cur);
    out
}

/// The licence header and text.
pub fn license(stamp: &str) -> String {
    format!(
        "{stamp}\nLicense: {SPDX}\n\n{LICENSE}\n\n{NOTICE}\n\n\
         ==== Separately licensed component: crates/xone-xdcx-precompiles ====\n\n{LGPL_COMPONENT}"
    )
}

/// The dependency notices: one line per third-party package of the build lockfile, with the
/// source and checksum that identify it; each package's own licence ships in its source.
pub fn notices(stamp: &str) -> String {
    let all = packages(LOCK);
    let third: Vec<&Package> = all.iter().filter(|p| p.source.is_some()).collect();
    let mut s = format!(
        "{stamp}\nThird-party packages of the build lockfile: {} (plus {} workspace crates under {SPDX}).\nEach package's licence and notice files ship in its source, identified below by version, source and checksum.\n\n",
        third.len(),
        all.len() - third.len()
    );
    for p in third {
        s.push_str(&format!(
            "{} {} {} {}\n",
            p.name,
            p.version,
            p.source.as_deref().unwrap_or(""),
            p.checksum.as_deref().unwrap_or("-")
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_embedded_lockfile_and_licence_are_the_repository_ones() {
        assert!(LICENSE.contains("GNU AFFERO GENERAL PUBLIC LICENSE"));
        assert!(LICENSE.contains("Version 3, 19 November 2007"));
        assert!(NOTICE.contains("commercial license"));
        assert_eq!(SPDX, "AGPL-3.0-or-later");
        let p = packages(LOCK);
        assert!(p.iter().any(|x| x.name == "xone" && x.source.is_none()));
        let revm = p
            .iter()
            .find(|x| x.name == "revm")
            .expect("revm in the lockfile");
        assert!(revm
            .source
            .as_deref()
            .is_some_and(|s| s.starts_with("registry+")));
        assert_eq!(revm.checksum.as_deref().map(str::len), Some(64));
    }

    #[test]
    fn lockfile_entries_parse() {
        let lock = "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"ab\"\ndependencies = [\n \"b\",\n]\n\n[[package]]\nname = \"b\"\nversion = \"0.1.0\"\n";
        let p = packages(lock);
        assert_eq!(p.len(), 2);
        assert_eq!((p[0].name.as_str(), p[0].version.as_str()), ("a", "1.0.0"));
        assert_eq!(p[0].checksum.as_deref(), Some("ab"));
        assert_eq!((p[1].name.as_str(), p[1].source.is_none()), ("b", true));
    }
}
