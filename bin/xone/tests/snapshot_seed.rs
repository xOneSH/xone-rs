//! CLI path for `snapshot import --seed` (a follow-up to binding seeded history chunks to the pins): a populated datadir is refused
//! before any chunk is written, and a failed seed into a fresh datadir leaves no marker or db
//! files it created.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

use xone_chainspec::Network;
use xone_node::{
    datadir,
    services::core::Core,
    snapshot::{ensure_empty_datadir, ImportDatadirError},
    Config, Profile,
};

fn xone(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{e}"))
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xone-cli-seed-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    d
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn pins(dir: &Path) -> PathBuf {
    let p = dir.join("pins");
    std::fs::write(
        &p,
        "900 0x1111111111111111111111111111111111111111111111111111111111111111\n",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    p
}

fn populate_apothem(datadir: &Path) {
    let cfg = Config {
        datadir: datadir.to_owned(),
        profile: Profile::of(Network::Apothem),
        ..Default::default()
    };
    datadir::prepare_chain(&cfg).unwrap_or_else(|e| panic!("{e}"));
    let net = Network::Apothem;
    let _core = Core::open(
        net.spec(),
        &net.genesis().unwrap_or_else(|e| panic!("{e}")),
        &datadir.join("xone"),
        100,
    )
    .unwrap_or_else(|e| panic!("{e}"));
}

/// The `ensure_empty_datadir` call on the `snapshot import --seed` CLI path refuses a datadir
/// that already holds a chain, and does not remove that chain.
#[test]
fn seed_import_refuses_a_populated_datadir() {
    let dir = scratch("populated");
    let data = dir.join("data");
    populate_apothem(&data);
    assert!(matches!(
        ensure_empty_datadir(&data),
        Err(ImportDatadirError::NotEmpty)
    ));
    let marker = data.join(datadir::MARKER);
    assert!(marker.exists());
    let pins = pins(&dir);
    let d = data.to_str().unwrap_or_default();
    let o = xone(&[
        "snapshot",
        "import",
        "--datadir",
        d,
        "--network",
        "apothem",
        "--seed",
        "http://127.0.0.1:1",
        "--pins",
        pins.to_str().unwrap_or_default(),
    ]);
    assert!(
        !o.status.success(),
        "populated datadir must be refused: {}",
        err(&o)
    );
    assert!(err(&o).contains("already holds a chain"), "{}", err(&o));
    assert!(marker.exists(), "the existing chain marker must stay");
    assert!(data.join("xone").exists(), "the existing store must stay");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A failed `--seed` into a fresh datadir removes the chain marker and db files this run
/// created, and never a file that was already there.
#[test]
fn failed_seed_into_a_fresh_datadir_cleans_up_what_it_created() {
    let dir = scratch("fresh");
    let data = dir.join("data");
    std::fs::create_dir_all(&data).unwrap_or_else(|e| panic!("{e}"));
    let keep = data.join("keep-me.txt");
    std::fs::write(&keep, b"prior").unwrap_or_else(|e| panic!("{e}"));
    let pins = pins(&dir);
    let d = data.to_str().unwrap_or_default();
    let o = xone(&[
        "snapshot",
        "import",
        "--datadir",
        d,
        "--network",
        "apothem",
        "--seed",
        "http://127.0.0.1:1",
        "--pins",
        pins.to_str().unwrap_or_default(),
    ]);
    assert!(!o.status.success(), "seed must fail: {}", err(&o));
    assert_eq!(std::fs::read(&keep).unwrap_or_default(), b"prior");
    assert!(
        !data.join(datadir::MARKER).exists(),
        "chain marker left behind"
    );
    assert!(
        !data.join("xone").exists(),
        "db directory left behind: {:?}",
        walk(&data)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = vec![root.to_owned()];
    if let Ok(rd) = std::fs::read_dir(root) {
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                out.extend(walk(&p));
            } else {
                out.push(p);
            }
        }
    }
    out
}
