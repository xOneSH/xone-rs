//! `xone db recover` after an unclean stop of a group-commit (`SafeNoSync`) store.

use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

use xone_db::mdbx::{Env, T};

const WRITER: &str = "XONE_DB_RECOVER_WRITER";

fn xone(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{e}"))
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xone-recover-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

/// In a child process: commit to `chain.mdbx` without fsync, then die without closing it.
fn write_and_die(chain: &Path) -> ! {
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open_with(chain, &names, false).unwrap();
    for i in 0u32..64 {
        let tx = env.write().unwrap();
        tx.put(T::Meta, &i.to_be_bytes(), &[7; 512]).unwrap();
        tx.commit().unwrap();
    }
    std::process::abort();
}

#[test]
fn unclean_stop_hints_then_recover_reopens_without_sync() {
    if let Some(chain) = std::env::var_os(WRITER) {
        write_and_die(Path::new(&chain));
    }
    let dir = scratch("unclean");
    let chain = dir.join("xone/chain.mdbx");
    let me = std::env::current_exe().unwrap();
    let st = Command::new(me)
        .args([
            "--exact",
            "unclean_stop_hints_then_recover_reopens_without_sync",
        ])
        .env(WRITER, &chain)
        .output()
        .unwrap();
    assert!(!st.status.success(), "the writer must die uncleanly");
    let d = dir.to_str().unwrap();

    let o = xone(&["db", "stats", "--datadir", d]);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("xone db recover --datadir"),
        "no hint: {}",
        text(&o)
    );

    let dat = || std::fs::metadata(chain.join("mdbx.dat")).unwrap().len();
    let len = dat();
    let o = xone(&["db", "recover", "--datadir", d]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("recovered"), "{}", text(&o));
    // the file keeps its size and the node's maximum (MDBX defaults would shrink and re-cap it)
    assert_eq!(dat(), len);
    let max = Env::open_read_only(&chain).unwrap().size().unwrap().0;
    assert_eq!(max, xone_db::mdbx::DEFAULT_MAX_SIZE as u64);

    let o = xone(&["db", "stats", "--datadir", d]);
    assert!(o.status.success(), "{}", text(&o));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recover_refuses_a_locked_datadir() {
    let dir = scratch("locked");
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    drop(Env::open(&dir.join("xone/chain.mdbx"), &names).unwrap());
    let _node = xone_db::segments::OsDir::open(&dir.join("xone")).unwrap();
    let o = xone(&["db", "recover", "--datadir", dir.to_str().unwrap()]);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("is the node running"), "{}", text(&o));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn recover_refuses_an_empty_chain_directory() {
    let dir = scratch("empty");
    std::fs::create_dir_all(dir.join("xone/chain.mdbx")).unwrap();
    let o = xone(&["db", "recover", "--datadir", dir.to_str().unwrap()]);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(text(&o).contains("no chain database"), "{}", text(&o));
    assert!(!dir.join("xone/chain.mdbx/mdbx.dat").exists());
    let _ = std::fs::remove_dir_all(&dir);
}
