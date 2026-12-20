//! the official Hive `ethereum/graphql` chain imports through Shanghai (block 33)
//! and Cancun (block 34).

use std::{
    path::{Path, PathBuf},
    process::Command,
};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/vectors/hive/graphql")
        .join(name)
}

#[test]
fn hive_graphql_chain_imports_through_cancun() {
    import_chain(None);
}

/// `xone import` obeys `--exec.backend`: the same chain on evm2 runs transactions or system
/// calls there, and on revm none. An import that ignores the flag reports no evm2 counters.
/// A build without `evm2-backend` refuses `--exec.backend evm2`.
#[cfg(feature = "evm2-backend")]
#[test]
fn import_runs_on_the_engine_exec_backend_names() {
    let evm2 = import_chain(Some("evm2"));
    assert!(evm2.contains("exec.backend evm2:"), "{evm2}");
    assert!(
        !evm2.contains("0 transaction(s) on evm2, 0 on revm, 0 system call(s)"),
        "{evm2}"
    );
    let revm = import_chain(Some("revm"));
    assert!(!revm.contains("exec.backend evm2:"), "{revm}");
}

fn import_chain(backend: Option<&str>) -> String {
    let genesis = fixture("genesis.json");
    let chain = fixture("testBlockchain.blocks");
    assert!(genesis.is_file(), "{}", genesis.display());
    assert!(chain.is_file(), "{}", chain.display());

    let dir = std::env::temp_dir().join(format!(
        "xone-hive-graphql-import-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("workdir");
    let datadir = dir.join("data");

    let xone = env!("CARGO_BIN_EXE_xone");
    let init = Command::new(xone)
        .args([
            "--datadir",
            datadir.to_str().unwrap(),
            "--override.genesis",
            genesis.to_str().unwrap(),
            "init",
            genesis.to_str().unwrap(),
        ])
        .output()
        .expect("init");
    assert!(
        init.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let import = Command::new(xone)
        .args([
            "--datadir",
            datadir.to_str().unwrap(),
            "--override.genesis",
            genesis.to_str().unwrap(),
        ])
        .args(backend.into_iter().flat_map(|b| ["--exec.backend", b]))
        .args(["import", chain.to_str().unwrap()])
        .output()
        .expect("import");
    let stdout = String::from_utf8_lossy(&import.stdout);
    let stderr = String::from_utf8_lossy(&import.stderr);
    assert!(
        import.status.success(),
        "import failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("imported 34 blocks") || stderr.contains("imported 34 blocks"),
        "expected 34 imported blocks:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        stdout.contains("head 34") || stderr.contains("head 34"),
        "expected head 34:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
    stdout.into_owned()
}
