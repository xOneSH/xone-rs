//! Tools that open `chain.mdbx` refuse a datadir whose schema is newer than this build reads,
//! and leave it untouched: an older build would read a table layout it does not know
//! through the wrong shape, and `compact` would then delete the original.

use std::{
    path::PathBuf,
    process::{Command, Output},
};

use xone_db::mdbx::{Env, KNOWN_SCHEMA, T};

/// The header of a preimage file (`PREIMAGE_MAGIC` in `cmd/db.rs`); the file has no records.
const PREIMAGE_MAGIC: &[u8] = b"XPREIMG1";

fn xone(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{e}"))
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xone-newer-schema-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// Names and sizes of the files of a directory, to see that nothing changed.
fn listing(dir: &std::path::Path) -> Vec<(String, u64)> {
    let mut v: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| {
            let e = e.unwrap();
            (
                e.file_name().to_string_lossy().into_owned(),
                e.metadata().unwrap().len(),
            )
        })
        .collect();
    v.sort();
    v
}

/// A datadir whose `chain.mdbx` holds one `Meta` row and the schema marker row `row` (any bytes).
fn datadir_raw(name: &str, row: &[u8]) -> PathBuf {
    let d = scratch(name);
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&d.join("xone/chain.mdbx"), &names).unwrap();
    let tx = env.write().unwrap();
    tx.put(T::Meta, b"gen", &[1]).unwrap();
    tx.put(T::Meta, b"schema", row).unwrap();
    tx.commit().unwrap();
    d
}

/// A datadir whose `chain.mdbx` holds one `Meta` row and the schema marker `schema`.
fn datadir(name: &str, schema: u64) -> PathBuf {
    datadir_raw(name, &schema.to_le_bytes())
}

/// The refusal names the schema it found.
fn refused_for_schema(o: &Output, what: &str) {
    assert!(!o.status.success(), "{what}: {}", text(o));
    assert!(
        text(o).contains(&format!("schema {}", KNOWN_SCHEMA + 1)),
        "{what}: {}",
        text(o)
    );
}

#[test]
fn compact_and_copy_refuse_a_newer_schema_and_leave_chain_mdbx_as_it_is() {
    let d = datadir("newer", KNOWN_SCHEMA + 1);
    let ds = d.to_str().unwrap();
    let store = d.join("xone");
    let before = listing(&store.join("chain.mdbx"));

    let o = xone(&["db", "compact", "--datadir", ds]);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains(&format!("schema {}", KNOWN_SCHEMA + 1)),
        "{}",
        text(&o)
    );
    assert!(store.join("chain.mdbx").exists());
    assert!(!store.join("chain.mdbx.old").exists());
    assert!(!store.join("chain.mdbx.compact").exists());
    assert!(!store.join("compact-swap").exists());

    let to = scratch("newer-to");
    let o = xone(&["db", "copy", "--datadir", ds, "--to", to.to_str().unwrap()]);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains(&format!("schema {}", KNOWN_SCHEMA + 1)),
        "{}",
        text(&o)
    );
    assert!(!to.exists(), "no destination was created");

    assert_eq!(
        listing(&store.join("chain.mdbx")),
        before,
        "the database was not touched"
    );
    for p in [d, to] {
        let _ = std::fs::remove_dir_all(p);
    }
}

#[test]
fn compact_and_copy_do_not_refuse_the_schema_this_build_reads() {
    let d = datadir("known", KNOWN_SCHEMA);
    let o = xone(&["db", "compact", "--datadir", d.to_str().unwrap()]);
    assert!(!text(&o).contains("newer than"), "{}", text(&o));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn compact_code_analyze_code_recover_orphans_and_metadata_refuse_a_newer_schema() {
    let d = datadir("tools-newer", KNOWN_SCHEMA + 1);
    let ds = d.to_str().unwrap();
    let store = d.join("xone");
    let before = listing(&store.join("chain.mdbx"));

    // each of these opens chain.mdbx and must stop with the schema, changing nothing
    for args in [
        &["db", "compact-code", "--datadir", ds][..],
        &["db", "analyze-code", "--datadir", ds][..],
        &["db", "recover", "--datadir", ds][..],
        &["db", "orphans", "--datadir", ds][..],
        &["db", "metadata", "--datadir", ds][..],
        &["db", "stats", "--datadir", ds][..],
    ] {
        let o = xone(args);
        assert!(!o.status.success(), "{}: {}", args[1], text(&o));
        assert!(
            text(&o).contains(&format!("schema {}", KNOWN_SCHEMA + 1)),
            "{}: {}",
            args[1],
            text(&o)
        );
        assert_eq!(
            listing(&store.join("chain.mdbx")),
            before,
            "{} touched the database",
            args[1]
        );
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// `db analyze-code` is deprecated: on a datadir this build reads it warns, succeeds and
/// leaves `chain.mdbx` as it is.
#[test]
fn analyze_code_is_a_deprecated_no_op() {
    let d = datadir("analyze-known", KNOWN_SCHEMA);
    let chain = d.join("xone/chain.mdbx");
    let before = listing(&chain);
    let o = xone(&["db", "analyze-code", "--datadir", d.to_str().unwrap()]);
    assert!(o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("deprecated and does nothing"),
        "{}",
        text(&o)
    );
    assert_eq!(listing(&chain), before, "analyze-code touched the database");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn compact_code_does_not_refuse_the_schema_this_build_reads() {
    let d = datadir("tools-known", KNOWN_SCHEMA);
    let o = xone(&["db", "compact-code", "--datadir", d.to_str().unwrap()]);
    assert!(!text(&o).contains("newer than"), "{}", text(&o));
    let o = xone(&["db", "metadata", "--datadir", d.to_str().unwrap()]);
    assert!(!text(&o).contains("newer than"), "{}", text(&o));
    let _ = std::fs::remove_dir_all(&d);
}

/// `db copy --online` (a hot copy through `compact_from`): refused before the destination
/// exists, and the source is untouched.
#[test]
fn copy_online_refuses_a_newer_schema_and_creates_nothing() {
    let d = datadir("online-newer", KNOWN_SCHEMA + 1);
    let ds = d.to_str().unwrap();
    let chain = d.join("xone/chain.mdbx");
    let before = listing(&chain);
    let to = scratch("online-newer-to");
    let o = xone(&[
        "db",
        "copy",
        "--online",
        "--datadir",
        ds,
        "--to",
        to.to_str().unwrap(),
    ]);
    refused_for_schema(&o, "copy --online");
    assert!(!to.exists(), "no destination was created");
    assert_eq!(listing(&chain), before, "the database was not touched");
    for p in [d, to] {
        let _ = std::fs::remove_dir_all(p);
    }
}

/// `db stage-run` is deprecated: it exits 1 with the deprecation text and makes no copy.
#[test]
fn stage_run_is_deprecated_and_makes_no_copy() {
    let d = datadir("stage-newer", KNOWN_SCHEMA + 1);
    let copy = scratch("stage-newer-copy");
    let o = xone(&[
        "db",
        "stage-run",
        "--datadir",
        d.to_str().unwrap(),
        "--copy",
        copy.to_str().unwrap(),
        "--stage",
        "execution",
        "--from",
        "1",
        "--to",
        "2",
    ]);
    assert!(!o.status.success(), "{}", text(&o));
    assert!(
        text(&o).contains("deprecated and has no effect"),
        "{}",
        text(&o)
    );
    assert!(!copy.exists(), "no copy was made");
    for p in [d, copy] {
        let _ = std::fs::remove_dir_all(p);
    }
}

/// `db preimages import` writes to the datadir: a file with a good header is refused, and the
/// database is untouched.
#[test]
fn preimages_import_refuses_a_newer_schema_and_writes_nothing() {
    let d = datadir("preimg-newer", KNOWN_SCHEMA + 1);
    let chain = d.join("xone/chain.mdbx");
    let before = listing(&chain);
    let file = std::env::temp_dir().join(format!("xone-newer-preimg-{}.bin", std::process::id()));
    std::fs::write(&file, PREIMAGE_MAGIC).unwrap();
    let o = xone(&[
        "db",
        "preimages",
        "import",
        "--datadir",
        d.to_str().unwrap(),
        "--in",
        file.to_str().unwrap(),
    ]);
    refused_for_schema(&o, "preimages import");
    assert_eq!(listing(&chain), before, "the database was not touched");
    let _ = std::fs::remove_file(&file);
    let _ = std::fs::remove_dir_all(&d);
}

/// `db orphans` is read-only but does not go through `open_chain_ro`: it refuses on its own.
#[test]
fn orphans_refuses_a_newer_schema() {
    let d = datadir("orphans-newer", KNOWN_SCHEMA + 1);
    let chain = d.join("xone/chain.mdbx");
    let before = listing(&chain);
    for extra in [&[][..], &["--code"][..]] {
        let mut args = vec!["db", "orphans", "--datadir", d.to_str().unwrap()];
        args.extend_from_slice(extra);
        refused_for_schema(&xone(&args), "orphans");
    }
    assert_eq!(listing(&chain), before, "the database was not touched");
    let _ = std::fs::remove_dir_all(&d);
}

/// A marker that is present but not 8 bytes, or is 0, is refused by the destructive tools the
/// way the node open (`parse_schema`) refuses it, and nothing is created. The read-only tools
/// still open the datadir.
#[test]
fn a_malformed_schema_marker_is_refused_by_compact_and_copy() {
    for (name, row) in [
        ("short", &[6u8, 0, 0][..]),
        ("long", &[6u8, 0, 0, 0, 0, 0, 0, 0, 0][..]),
        ("zero", &[0u8; 8][..]),
    ] {
        let d = datadir_raw(&format!("bad-{name}"), row);
        let ds = d.to_str().unwrap();
        let chain = d.join("xone/chain.mdbx");
        let before = listing(&chain);
        let to = scratch(&format!("bad-{name}-to"));
        for args in [
            vec!["db", "compact", "--datadir", ds],
            vec!["db", "copy", "--datadir", ds, "--to", to.to_str().unwrap()],
            vec![
                "db",
                "copy",
                "--online",
                "--datadir",
                ds,
                "--to",
                to.to_str().unwrap(),
            ],
            vec!["db", "compact-code", "--datadir", ds],
            vec!["db", "analyze-code", "--datadir", ds],
        ] {
            let o = xone(&args);
            assert!(!o.status.success(), "{name} {}: {}", args[1], text(&o));
            assert!(
                text(&o).contains("schema marker this build does not accept"),
                "{name} {}: {}",
                args[1],
                text(&o)
            );
        }
        assert!(!to.exists(), "{name}: no destination was created");
        assert_eq!(
            listing(&chain),
            before,
            "{name}: the database was not touched"
        );
        // a read-only tool is not blocked by it
        let o = xone(&["db", "orphans", "--datadir", ds]);
        assert!(
            !text(&o).contains("schema marker this build does not accept"),
            "{name}: {}",
            text(&o)
        );
        for p in [d, to] {
            let _ = std::fs::remove_dir_all(p);
        }
    }
}
