use std::{fs, path::Path, process::ExitCode};

use clap::ArgMatches;
use xone_node::services::core::Core;

use super::{fail, import_file, scratch};

/// `xone export <file> [from] [to] --input <blockfile>`: the geth `exportChain` shape
/// (`cmd/geth/chaincmd.go:445`). The input file is imported into a temporary datadir as
/// `import --verify-only` imports it, the range is written from there, and the datadir is removed.
/// Without `from` and `to` the whole chain is written.
pub fn export(m: &ArgMatches, top: &ArgMatches) -> ExitCode {
    let run = || -> Result<String, String> {
        // `_dir` is dropped after `core`: the store closes before the directory goes
        let (_dir, core) = scratch(m, top)?;
        let input = m.get_one::<String>("input").map_or("", String::as_str);
        import_file(&core, input)?;
        let (first, last, path) = write_range(m, &core, true)?;
        Ok(format!(
            "exported {} blocks, {first}..={last}, to {path}",
            last - first + 1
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

/// `xone export <file> [from] [to]` from the datadir: its canonical blocks as stored, without
/// re-execution. A block the datadir does not hold (below a minimal node's floor) is an error.
pub fn export_datadir(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    let run = || -> Result<String, String> {
        let core = super::datadir(cfg)?;
        let (first, last, path) = write_range(m, &core, false)?;
        Ok(format!(
            "exported {} blocks, {first}..={last}, from {} to {path}",
            last - first + 1,
            cfg.datadir.display()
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

/// Writes blocks `[from]..=[to]` (default: genesis to head) of `core` to the subcommand's file.
/// Gives the range and the path. `geth_range`: the empty-range message of the `--input` form.
fn write_range(
    m: &ArgMatches,
    core: &Core,
    geth_range: bool,
) -> Result<(u64, u64, String), String> {
    let head = core.head().0;
    let num = |k: &str, d: u64| {
        m.get_one::<String>(k)
            .map_or(Ok(d), |v| v.parse::<u64>().map_err(|e| format!("{k}: {e}")))
    };
    let (first, last) = (num("from", 0)?, num("to", head)?);
    if first > last {
        return Err(if geth_range {
            format!("export failed: first ({first}) is greater than last ({last})")
        } else {
            format!("export range {first}..={last} is empty")
        });
    }
    if last > head {
        return Err(format!("block number {last} larger than head block {head}"));
    }
    let path = m.get_one::<String>("file").map_or("", String::as_str);
    // Written to a hidden sibling, flushed and synced, then renamed over `path`.
    let tmp = temp_path(path);
    // `.gz`: a gzip archive, as geth writes it
    let gz = xone_sync::archive::is_gz_name(Path::new(path));
    let mut w = open_partial(&tmp, gz)?;
    let written = (|| -> Result<(), String> {
        let mut parent = None;
        for n in first..=last {
            let (header, hash) = {
                let h = core.hist.read();
                let hash = h
                    .hash_at(n)
                    .ok_or_else(|| format!("block {n} is not held"))?;
                let header = h
                    .header_at(n)
                    .map(std::borrow::Cow::into_owned)
                    .ok_or_else(|| format!("header of block {n} is not held"))?;
                (header, hash)
            };
            if parent.is_some_and(|p| p != header.parent_hash) {
                return Err(format!("block {n} does not link to block {}", n - 1));
            }
            let body = core
                .body(n, hash)
                .ok_or_else(|| format!("body of block {n} is not held"))?;
            parent = Some(hash);
            std::io::Write::write_all(&mut w, &xone_sync::export::encode_block(&header, &body))
                .map_err(|e| format!("{path}: {e}"))?;
        }
        Ok(())
    })();
    if let Err(e) = written {
        drop(w);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = w.finish() {
        let _ = fs::remove_file(&tmp);
        return Err(format!("{path}: {e}"));
    }
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("{path}: {e}")
    })?;
    Ok((first, last, path.to_owned()))
}

/// a stale partial file (or a link at its name) is removed, then the partial file is
/// created new, so the export does not write through a link it did not make.
fn open_partial(tmp: &str, gz: bool) -> Result<xone_sync::archive::BlockWriter, String> {
    match fs::remove_file(tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{tmp}: {e}")),
    }
    xone_sync::archive::create_new_block_file_as(Path::new(tmp), gz)
        .map_err(|e| format!("{tmp}: {e}"))
}

/// The sibling file the export is written to before it replaces `path`. An existing
/// file at `path` stays unchanged until the export has been completely written and synced.
fn temp_path(path: &str) -> String {
    let p = Path::new(path);
    let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("export");
    let tmp = format!(".{name}.partial");
    match p.parent().filter(|d| !d.as_os_str().is_empty()) {
        Some(dir) => dir.join(tmp).to_string_lossy().into_owned(),
        None => tmp,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// a link at the partial name is removed, not written through.
    #[test]
    fn audit_gap1335_a_link_at_the_partial_name_is_not_followed() {
        let d = std::env::temp_dir().join(format!("xone-gap1335-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let victim = d.join("victim");
        fs::write(&victim, b"keep").unwrap();
        let tmp = d.join(".chain.rlp.partial");
        std::os::unix::fs::symlink(&victim, &tmp).unwrap();
        let mut w = open_partial(tmp.to_str().unwrap(), false).unwrap();
        std::io::Write::write_all(&mut w, b"blocks").unwrap();
        w.finish().unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert!(!fs::symlink_metadata(&tmp).unwrap().file_type().is_symlink());
        assert_eq!(fs::read(&tmp).unwrap(), b"blocks");
        let _ = fs::remove_dir_all(&d);
    }

    /// whatever stands at the partial name (link to a file, dangling link, link to a directory, old
    /// file) for plain and gzip output: the partial file is made new and the link target is untouched.
    #[test]
    fn whatever_stands_at_the_partial_name_is_replaced_not_followed() {
        use std::os::unix::fs::symlink;
        for gz in [false, true] {
            for kind in 0..4u8 {
                let d = tempfile::tempdir().unwrap();
                let victim = d.path().join("victim");
                fs::write(&victim, b"keep").unwrap();
                let sub = d.path().join("subdir");
                fs::create_dir(&sub).unwrap();
                let tmp = d.path().join(temp_path("chain.rlp"));
                match kind {
                    0 => symlink(&victim, &tmp).unwrap(),
                    1 => symlink(d.path().join("missing"), &tmp).unwrap(),
                    2 => symlink(&sub, &tmp).unwrap(),
                    _ => fs::write(&tmp, b"stale").unwrap(),
                }
                let mut w = open_partial(tmp.to_str().unwrap(), gz)
                    .unwrap_or_else(|e| panic!("gz {gz} kind {kind}: {e}"));
                std::io::Write::write_all(&mut w, b"blocks").unwrap();
                w.finish().unwrap();
                assert_eq!(fs::read(&victim).unwrap(), b"keep", "gz {gz} kind {kind}");
                assert!(!d.path().join("missing").exists());
                assert!(!fs::symlink_metadata(&tmp).unwrap().file_type().is_symlink());
            }
        }
    }

    #[test]
    fn temp_path_is_a_hidden_sibling() {
        assert_eq!(temp_path("chain.rlp"), ".chain.rlp.partial");
        assert_eq!(
            temp_path("/tmp/out/chain.rlp"),
            "/tmp/out/.chain.rlp.partial"
        );
    }
}
