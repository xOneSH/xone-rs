use std::process::ExitCode;

use clap::ArgMatches;

use super::{evm2_note, fail, import_file, peak_rss_kib, scratch};

/// `xone import --verify-only <file>`: the geth `importChain` shape (`cmd/geth/chaincmd.go:365`) on a
/// temporary datadir from the network's genesis (the subcommand's `--network`, or the global
/// `--override.genesis`), removed afterwards. Same validation and executor as an import into the
/// datadir; nothing is kept.
pub fn import(m: &ArgMatches, top: &ArgMatches) -> ExitCode {
    let run = || -> Result<String, String> {
        // `_dir` is dropped after `core`: the store closes before the directory goes
        let (_dir, core) = scratch(m, top)?;
        let path = m.get_one::<String>("file").map_or("", String::as_str);
        let (done, secs) = import_file(&core, path)?;
        let (n, hash) = core.head();
        Ok(format!(
            "imported {done} blocks in {secs:.1}s ({:.0} blocks/s), head {n} {hash}, peak RSS {} MiB{}",
            done as f64 / secs.max(1e-9),
            peak_rss_kib().map_or_else(|| "?".into(), |k| (k / 1024).to_string()),
            evm2_note(),
        ))
    };
    match run() {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// `xone import <file>` into the datadir: the blocks above the datadir's head, each through
/// `Core::import` (header rules, execution, durable commit), as the follower imports them.
pub fn import_datadir(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    let run = || -> Result<String, String> {
        let (out, done) = import_into_datadir(m, cfg)?;
        // the import's `Core` is dropped: its last blocks are steady and the datadir lock is free
        if done > 0 && !m.get_flag("no-compact") {
            compact_after_import(cfg);
        }
        Ok(out)
    };
    match run() {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// Compacts `chain.mdbx` after a successful `xone import`. The import already succeeded and is
/// committed, so a skip or a failure here is a warning and never changes the exit code; an
/// interrupted swap is finished or undone at the next start (`autocompact::repair`).
fn compact_after_import(cfg: &xone_node::Config) {
    use xone_node::autocompact::{after_import, AfterImport, MIN_RECLAIM_BYTES};
    let store = cfg.datadir.join("xone");
    let free = match xone_node::diskguard::space(&store) {
        Ok((_, available)) => available,
        Err(e) => {
            eprintln!("db: compaction after import skipped: free space unknown: {e}");
            return;
        }
    };
    match after_import(&store, free, MIN_RECLAIM_BYTES) {
        Ok(AfterImport::Compacted {
            before,
            after,
            message,
        }) => eprintln!(
            "db: compacted after import: chain.mdbx {before} -> {after} bytes ({message}); --no-compact skips this"
        ),
        Ok(AfterImport::Skipped(why)) => eprintln!("db: compaction after import skipped: {why}"),
        Err(e) => eprintln!(
            "db: compaction after import failed, database unchanged or repaired at the next start: {e}"
        ),
    }
}

/// The import of `xone import <file>` into the datadir; the `Core` is dropped on return. Gives
/// the summary line and the blocks imported.
fn import_into_datadir(m: &ArgMatches, cfg: &xone_node::Config) -> Result<(String, u64), String> {
    let core = super::datadir_bulk(cfg)?;
    let path = m.get_one::<String>("file").map_or("", String::as_str);
    let (done, secs) = super::import_file(&core, path)?;
    let (n, hash) = core.head();
    Ok((
        format!(
            "imported {done} blocks in {secs:.1}s ({:.0} blocks/s) into {}, head {n} {hash}, peak RSS {} MiB{}",
            done as f64 / secs.max(1e-9),
            cfg.datadir.display(),
            peak_rss_kib().map_or_else(|| "?".into(), |k| (k / 1024).to_string()),
            evm2_note(),
        ),
        done,
    ))
}
