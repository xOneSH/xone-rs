//! `xone snapshot export` and `xone snapshot import` on a node datadir. The
//! snapshot logic is `xone_sync::bootstrap`; this is the part that knows the files of the node:
//! the segment files and `head.json`, the state checkpoint with the codes, the V1 snapshot, the gap
//! pools and the sign transactions, and the anchor file (`services::store`).
//!
//! The datadir is `<datadir>/xone`, as for `xone start`. An export opens it as the node would,
//! replays what is above the newest checkpoint, and reads the snapshot from the opened chain. An
//! import writes the state checkpoint first and `head.json` last: a datadir exists when `head.json`
//! does.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, ErrorKind, Read, Write},
    path::{Path, PathBuf},
};

use alloy_primitives::{keccak256, Bytes, B256, U256};
use xone_chainspec::{ChainSpec, Genesis, Network};
use xone_sync::{
    bootstrap::{
        export::{export, Exported, Params},
        import::{import_into_tables, verify, Config, ImportError, Imported, Staging},
        manifest::{default_at, parse_pins, Side, SignRow},
        Context,
    },
    store::Store,
};

use crate::services::{
    core::{Core, CoreError, RETENTION},
    store::{self, load, save_ckpt, Ckpt},
};

/// The files of an interrupted import: a prefix of the snapshot file made of whole chunks.
pub struct FileStaging(pub PathBuf);

impl Staging for FileStaging {
    fn len(&self) -> u64 {
        fs::metadata(&self.0).map_or(0, |m| m.len())
    }
    fn reader(&self) -> std::io::Result<Box<dyn Read + '_>> {
        Ok(Box::new(File::open(&self.0)?))
    }
    fn append(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let mut f = OpenOptions::new().create(true).append(true).open(&self.0)?;
        f.write_all(bytes)?;
        f.sync_all()
    }
    fn truncate(&mut self, len: u64) -> std::io::Result<()> {
        if len == 0 {
            return match fs::remove_file(&self.0) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
                _ => Ok(()),
            };
        }
        let f = OpenOptions::new().write(true).open(&self.0)?;
        f.set_len(len)?;
        f.sync_all()
    }
}

/// Publishes `src` at `dst`. A same-filesystem move is a rename; a cross-device move
/// copies to `dst.part`, verifies every byte, renames onto `dst`, then removes `src`.
/// A failure leaves `dst` (and `src`) untouched and removes a partial `dst.part`.
pub fn promote_file(src: &Path, dst: &Path) -> io::Result<()> {
    promote_file_inner(src, dst, false)
}

fn promote_file_inner(src: &Path, dst: &Path, force_copy: bool) -> io::Result<()> {
    if src == dst {
        return Ok(());
    }
    if !force_copy {
        match fs::rename(src, dst) {
            Ok(()) => return Ok(()),
            Err(e) if crosses_devices(&e) => {}
            Err(e) => return Err(e),
        }
    }
    let part = PathBuf::from(format!("{}.part", dst.display()));
    let copied = (|| -> io::Result<()> {
        let mut inp = File::open(src)?;
        let mut out = File::create(&part)?;
        io::copy(&mut inp, &mut out)?;
        out.sync_all()?;
        drop(out);
        if !files_identical(src, &part)? {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "copy of the staging file did not match the source",
            ));
        }
        fs::rename(&part, dst)?;
        Ok(())
    })();
    if copied.is_err() {
        let _ = fs::remove_file(&part);
        return copied;
    }
    fs::remove_file(src)
}

fn crosses_devices(e: &io::Error) -> bool {
    e.kind() == ErrorKind::CrossesDevices || e.raw_os_error() == Some(18)
}

fn files_identical(a: &Path, b: &Path) -> io::Result<bool> {
    if fs::metadata(a)?.len() != fs::metadata(b)?.len() {
        return Ok(false);
    }
    let mut fa = File::open(a)?;
    let mut fb = File::open(b)?;
    let (mut ba, mut bb) = ([0u8; 8192], [0u8; 8192]);
    loop {
        let na = fa.read(&mut ba)?;
        let nb = fb.read(&mut bb)?;
        if na != nb || ba[..na] != bb[..nb] {
            return Ok(false);
        }
        if na == 0 {
            return Ok(true);
        }
    }
}

/// The export anchor: `--at`, or the default proof-bearing head, plus its hash and state root.
pub fn anchor_of(
    spec: &ChainSpec,
    genesis: &Genesis,
    datadir: &Path,
    at: Option<u64>,
) -> Result<(u64, B256, B256), String> {
    use xone_sync::chain::ChainRead;
    let core = open_core(spec, genesis, &datadir.join("xone"))?;
    let (head, _) = core.chain.head();
    let at = match at {
        Some(a) => a,
        None => {
            let committed = core.chain.committed().map(|l| l.number);
            let reader = core.chain.reader();
            let header = |n: u64| reader.header(reader.canonical_hash(n)?);
            default_at(spec, &header, head, committed).map_err(|e| e.to_string())?
        }
    };
    let reader = core.chain.reader();
    let hash = reader
        .canonical_hash(at)
        .ok_or_else(|| format!("no canonical hash for block {at}"))?;
    let header = reader
        .header(hash)
        .ok_or_else(|| format!("no header for block {at}"))?;
    Ok((at, hash, header.state_root))
}

/// The network a datadir was made for, from its chain marker.
pub fn network_of(datadir: &Path) -> Result<Network, String> {
    let m = crate::datadir::marker(datadir).map_err(|e| e.to_string())?;
    Network::ALL
        .into_iter()
        .find(|n| n.spec().chain_id == m.chain_id)
        .ok_or_else(|| format!("chain id {} has no built-in network", m.chain_id))
}

pub(crate) fn open_core(spec: &ChainSpec, genesis: &Genesis, dir: &Path) -> Result<Core, String> {
    // `dir` is `<datadir>/xone`; the datadir records a disk-state mode
    let disk = dir.parent().is_some_and(crate::config::recorded_state_disk);
    match Core::open_full(spec.clone(), genesis, dir, 0, false, false, disk) {
        Err(CoreError::Anchored) => {
            Core::open_full(spec.clone(), genesis, dir, 0, true, false, disk)
        }
        r => r,
    }
    .map_err(|e| e.to_string())
}

/// What a node's history says about the V1 snapshot, pools, codes and signs, for the pivot `at`.
pub(crate) fn side_of(core: &Core, at: u64) -> Result<Side, String> {
    let h = core.hist.read();
    let mut side = Side {
        codes: h.codes.clone(),
        ..Side::default()
    };
    if let Some(s) = h.snaps.get(&at) {
        side.signers = s.get_signers();
        side.recents = s.recents.clone();
    } else if core
        .spec
        .xdpos
        .v2
        .as_ref()
        .is_none_or(|v| at <= v.switch_block)
    {
        return Err(format!("no V1 signer snapshot of block {at} in memory"));
    }
    side.gaps = h
        .gaps
        .iter()
        .map(|(n, g)| (*n, g.candidates.clone()))
        .collect();
    for b in h
        .blocks
        .iter()
        .filter(|b| b.header.number <= at && !b.signs.is_empty())
    {
        side.signs.insert(
            b.header.number,
            b.signs
                .iter()
                .map(|s| SignRow {
                    sender: s.sender,
                    signed: s.signed,
                    ok: s.ok,
                })
                .collect(),
        );
    }
    Ok(side)
}

/// Writes an anchored snapshot of the datadir's own state into `out` (no local staging file).
/// `at` defaults to the latest block that has a proof: the latest committed epoch switch on V2,
/// the highest sealed block on V1. The opened core holds the datadir lock.
pub fn export_datadir_to(
    spec: &ChainSpec,
    genesis: &Genesis,
    datadir: &Path,
    out: &mut impl Write,
    at: Option<u64>,
    now: u64,
    max_age: u64,
) -> Result<Exported, String> {
    let core = open_core(spec, genesis, &datadir.join("xone"))?;
    let (head, _) = core.chain.head();
    let at = match at {
        Some(a) => a,
        None => {
            let committed = core.chain.committed().map(|l| l.number);
            let reader = core.chain.reader();
            let header = |n: u64| {
                use xone_sync::chain::ChainRead;
                reader.header(reader.canonical_hash(n)?)
            };
            default_at(spec, &header, head, committed).map_err(|e| e.to_string())?
        }
    };
    let side = side_of(&core, at)?;
    core.chain
        .with_store(|s| {
            export(
                spec,
                s,
                &side,
                &Params {
                    at,
                    now,
                    max_age,
                    chunk_bytes: 1 << 20,
                },
                out,
            )
        })
        .map_err(|e| e.to_string())
}

/// The block a snapshot of the running node is taken at: the latest block with a proof (the
/// latest committed epoch switch on V2, the highest sealed block on V1).
pub fn proof_block(core: &Core) -> Result<u64, String> {
    let (head, _) = core.chain.head();
    let committed = core.chain.committed().map(|l| l.number);
    let reader = core.chain.reader();
    let header = |n: u64| {
        use xone_sync::chain::ChainRead;
        reader.header(reader.canonical_hash(n)?)
    };
    default_at(&core.spec, &header, head, committed).map_err(|e| e.to_string())
}

/// an anchored snapshot of a running node at `at`, written to `out` without holding the
/// chain lock for the export. A disk-state store is read through one MDBX read transaction; a
/// memory-state store has the anchor's state rows copied under the lock first (a short hold, and
/// memory for one copy of the state), then the export runs on the copy.
pub fn export_running(
    core: &Core,
    at: u64,
    out: &mut impl Write,
    now: u64,
    max_age: u64,
) -> Result<Exported, String> {
    let side = side_of(core, at)?;
    let hash = {
        use xone_sync::chain::ChainRead;
        core.chain
            .reader()
            .canonical_hash(at)
            .ok_or_else(|| format!("block {at} is not canonical"))?
    };
    let rows =
        core.chain
            .with_store(|s| -> Result<Option<xone_sync::store::StateRows>, String> {
                if s.disk_state() {
                    return Ok(None);
                }
                let mut rows = xone_sync::store::StateRows {
                    accounts: Vec::new(),
                    storage: Vec::new(),
                };
                s.walk_hashed_accounts(hash, &mut |h, a| rows.accounts.push((h, a)))
                    .map_err(|e| format!("state of block {at}: {e:?}"))?;
                s.walk_hashed_slots(hash, &mut |a, k, v| rows.storage.push((a, k, v)))
                    .map_err(|e| format!("state of block {at}: {e:?}"))?;
                Ok(Some(rows))
            })?;
    let src = core
        .store_reader()
        .detached_export(rows)
        .map_err(|e| e.to_string())?;
    export(
        &core.spec,
        &src,
        &side,
        &Params {
            at,
            now,
            max_age,
            chunk_bytes: 1 << 20,
        },
        out,
    )
    .map_err(|e| e.to_string())
}

/// Writes an anchored snapshot of the datadir's own state to `out` (through `out.part`, renamed
/// when complete). `at` defaults to the latest block that has a proof: the latest committed epoch
/// switch on V2, the highest sealed block on V1.
pub fn export_datadir(
    spec: &ChainSpec,
    genesis: &Genesis,
    datadir: &Path,
    out: &Path,
    at: Option<u64>,
    now: u64,
    max_age: u64,
) -> Result<Exported, String> {
    let part = PathBuf::from(format!("{}.part", out.display()));
    let file = File::create(&part).map_err(|e| format!("{}: {e}", part.display()))?;
    let mut w = BufWriter::new(file);
    let made = (|| {
        let done = export_datadir_to(spec, genesis, datadir, &mut w, at, now, max_age)?;
        let f = w.into_inner().map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        promote_file(&part, out).map_err(|e| format!("{}: {e}", out.display()))?;
        Ok(done)
    })();
    if made.is_err() {
        // a snapshot that cannot be made leaves nothing behind: the streamed export may have written
        // chunks before it found the missing code or gap
        let _ = fs::remove_file(&part);
    }
    made
}

/// Verifies `input` against `pins_file` and installs it as the datadir's whole content. Any
/// refusal leaves the datadir without `head.json`; an interruption leaves `snapshot.part` for the
/// next run (in `staging` when given, named for the datadir, so that a large download buffer can sit
/// on another filesystem; the install itself never reads it again).
/// next run. `max_age_cap` is the verifier's limit on the age of a manifest.
#[allow(clippy::too_many_arguments)]
pub fn import_datadir(
    spec: &ChainSpec,
    datadir: &Path,
    input: &Path,
    pins_file: Option<&Path>,
    now: u64,
    max_age_cap: u64,
    staging: Option<&Path>,
) -> Result<Imported, ImportDatadirError> {
    let dir = datadir.join("xone");
    let pins = match pins_file {
        Some(p) => parse_pins(
            &fs::read_to_string(p)
                .map_err(|e| ImportDatadirError::Io(format!("{}: {e}", p.display())))?,
        )
        .map_err(|e| ImportDatadirError::Io(format!("{}: {e}", p.display())))?,
        None => vec![],
    };
    fs::create_dir_all(&dir)
        .map_err(|e| ImportDatadirError::Io(format!("{}: {e}", dir.display())))?;
    let mut store = store::open(&dir, RETENTION, None, true)
        .map_err(|e| ImportDatadirError::Io(e.to_string()))?;
    if load(&store)
        .map_err(|e| ImportDatadirError::Io(e.to_string()))?
        .is_some()
    {
        return Err(ImportDatadirError::NotEmpty);
    }
    let cfg = Config {
        spec,
        ctx: Context {
            now,
            pins: &pins,
            max_age_cap,
        },
        retention: RETENTION,
    };
    let mut file = File::open(input)
        .map_err(|e| ImportDatadirError::Io(format!("{}: {e}", input.display())))?;
    let mut stage = FileStaging(match staging {
        None => dir.join("snapshot.part"),
        Some(s) => {
            fs::create_dir_all(s)
                .map_err(|e| ImportDatadirError::Io(format!("{}: {e}", s.display())))?;
            // one file per datadir: two imports into different datadirs do not share a prefix
            let id = keccak256(
                fs::canonicalize(datadir)
                    .unwrap_or_else(|_| datadir.to_owned())
                    .to_string_lossy()
                    .as_bytes(),
            );
            s.join(format!("snapshot-{}.part", &id.to_string()[2..14]))
        }
    });
    let v = import_into_tables(&cfg, &mut file, &mut stage, &store.env())?;
    if !v.side.codes.is_empty() {
        store
            .put_codes(v.side.codes.iter().map(|(h, c)| (*h, c.clone())))
            .map_err(|e| ImportDatadirError::Import(ImportError::Store(e)))?;
    }
    install(
        &dir,
        &mut store,
        v.anchor.number,
        v.anchor.hash,
        U256::ZERO,
        &v.side,
        v.install,
    )
    .map_err(|e| match e {
        InstallError::Io(e) => ImportDatadirError::Io(e),
        InstallError::Store(e) => ImportDatadirError::Import(ImportError::Store(e)),
    })?;
    stage
        .truncate(0)
        .map_err(|e| ImportDatadirError::Io(e.to_string()))?;
    Ok(Imported {
        anchor: v.anchor,
        side: v.side,
        stats: v.stats,
    })
}

/// Refuses a datadir that already holds a chain, the check `import_datadir` makes, for callers
/// that write into the datadir before the import (`snapshot import --seed`). It writes no
/// chunk and installs nothing.
pub fn ensure_empty_datadir(datadir: &Path) -> Result<(), ImportDatadirError> {
    let dir = datadir.join("xone");
    fs::create_dir_all(&dir)
        .map_err(|e| ImportDatadirError::Io(format!("{}: {e}", dir.display())))?;
    let store = store::open(&dir, RETENTION, None, true)
        .map_err(|e| ImportDatadirError::Io(e.to_string()))?;
    if load(&store)
        .map_err(|e| ImportDatadirError::Io(e.to_string()))?
        .is_some()
    {
        return Err(ImportDatadirError::NotEmpty);
    }
    Ok(())
}

/// Paths currently under `datadir` (files and directories, symlinks not followed). Used to
/// revert only the files a failed `--seed` into a fresh datadir created.
pub fn list_datadir_paths(datadir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    fn walk(p: &Path, out: &mut Vec<PathBuf>) {
        let Ok(meta) = fs::symlink_metadata(p) else {
            return;
        };
        out.push(p.to_owned());
        if meta.is_dir() && !meta.file_type().is_symlink() {
            if let Ok(rd) = fs::read_dir(p) {
                for e in rd.flatten() {
                    walk(&e.path(), out);
                }
            }
        }
    }
    if fs::symlink_metadata(datadir).is_ok() {
        walk(datadir, &mut out);
    }
    out
}

/// Removes files and directories under `datadir` that were not in `before`. Pre-existing paths
/// are left untouched. Directories are removed only when empty after the new files are gone.
pub fn revert_created_paths(datadir: &Path, before: &[PathBuf]) {
    let prior: std::collections::HashSet<&PathBuf> = before.iter().collect();
    let mut now = list_datadir_paths(datadir);
    now.sort_by_key(|p| std::cmp::Reverse(p.components().count()));
    for p in now {
        if prior.contains(&p) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            let _ = fs::remove_dir(&p);
        } else {
            let _ = fs::remove_file(&p);
        }
    }
}

/// What `snapshot verify` read: the anchor and the counts of a snapshot that passed every check.
pub struct VerifiedSnapshot {
    pub anchor: xone_sync::bootstrap::anchor::Anchor,
    pub stats: xone_sync::bootstrap::import::Stats,
}

/// Runs the checks of `import_datadir` (pins, anchor, chunk checksums, trailer, proofs, state
/// root) on `input` and installs nothing: no datadir is read or written. The verifier needs a
/// staging file for the chunks it has read; it is `snapshot-verify-<pid>.part` in `staging_dir`
/// and is removed on every path.
pub fn verify_snapshot(
    spec: &ChainSpec,
    input: &Path,
    pins_file: &Path,
    staging_dir: &Path,
    now: u64,
    max_age_cap: u64,
) -> Result<VerifiedSnapshot, ImportDatadirError> {
    let text = fs::read_to_string(pins_file)
        .map_err(|e| ImportDatadirError::Io(format!("{}: {e}", pins_file.display())))?;
    let pins = parse_pins(&text)
        .map_err(|e| ImportDatadirError::Io(format!("{}: {e}", pins_file.display())))?;
    let cfg = Config {
        spec,
        ctx: Context {
            now,
            pins: &pins,
            max_age_cap,
        },
        retention: RETENTION,
    };
    let mut file = File::open(input)
        .map_err(|e| ImportDatadirError::Io(format!("{}: {e}", input.display())))?;
    fs::create_dir_all(staging_dir)
        .map_err(|e| ImportDatadirError::Io(format!("{}: {e}", staging_dir.display())))?;
    let mut stage =
        FileStaging(staging_dir.join(format!("snapshot-verify-{}.part", std::process::id())));
    let _ = stage.truncate(0); // a leftover of a crashed run of the same pid
    let v = verify(&cfg, &mut file, &mut stage);
    let _ = stage.truncate(0);
    let v = v?;
    Ok(VerifiedSnapshot {
        anchor: v.anchor,
        stats: v.stats,
    })
}

#[derive(Debug, thiserror::Error)]
pub enum InstallError {
    #[error("{0}")]
    Io(String),
    #[error("store: {0}")]
    Store(xone_sync::store::StoreError),
}

/// Writes a verified pivot into the empty datadir `dir`: the state checkpoint of the pivot first,
/// then the store in one commit (`Store::install_snapshot`). The one install path of `snapshot
/// import` and of `--syncmode snap` (`spec/bootstrap/snap-install.md`).
pub fn install(
    dir: &Path,
    store: &mut store::NodeStore,
    number: u64,
    hash: B256,
    td: U256,
    side: &Side,
    install: xone_sync::store::Install,
) -> Result<(), InstallError> {
    let flat = &install.state;
    // with disk state the rows go to the tables only: the checkpoint holds the rest
    let rows = !store.disk_state();
    let mut ck = Ckpt {
        number,
        hash,
        accounts: vec![],
        storage: vec![],
        haccounts: flat
            .accounts
            .iter()
            .filter(|_| rows)
            .map(|(a, x)| {
                (
                    *a,
                    x.nonce,
                    Bytes::from(x.balance.to_be_bytes()),
                    x.code_hash,
                )
            })
            .collect(),
        hstorage: if rows { flat.storage.clone() } else { vec![] },
        codes: if rows {
            side.codes.clone()
        } else {
            std::collections::BTreeMap::new()
        },
        signers: side.signers.clone(),
        recents: side.recents.clone(),
        signs: side
            .signs
            .iter()
            .map(|(n, r)| (*n, r.iter().map(|s| (s.sender, s.signed, s.ok)).collect()))
            .collect(),
        gaps: side.gaps.iter().map(|(n, c)| (*n, c.clone())).collect(),
        // the signs of the window, which covers every consensus read of the retained range
        signs_from: 0,
        // the total difficulty at the anchor, when the source gave it (snap: the peer's Status);
        // 0 is unknown (a snapshot file carries none)
        td,
    };
    ck.gaps.sort();
    save_ckpt(dir, &ck).map_err(|e| InstallError::Io(e.to_string()))?;
    // with disk state the checkpoint holds no codes (above) and `Core::code` reads the store, so
    // the codes go to the store's code table; the snap path wrote them already (a re-put)
    if !rows {
        store
            .put_codes(side.codes.iter().map(|(h, c)| (*h, c.clone())))
            .map_err(InstallError::Store)?;
    }
    store.install_snapshot(install).map_err(InstallError::Store)
}

#[derive(Debug, thiserror::Error)]
pub enum ImportDatadirError {
    #[error("the datadir already holds a chain: a snapshot is imported into an empty datadir")]
    NotEmpty,
    #[error("{0}")]
    Io(String),
    #[error(transparent)]
    Import(#[from] ImportError),
}

/// A hash for the operator's log.
pub fn short(h: B256) -> String {
    let s = h.to_string();
    format!("{}..{}", &s[..10], &s[s.len() - 6..])
}

#[cfg(test)]
mod promote_tests {
    use super::{files_identical, promote_file, promote_file_inner};
    use std::{fs, path::PathBuf};

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-promote-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn same_volume_rename_moves_the_file() {
        let d = scratch("rename");
        let src = d.join("src");
        let dst = d.join("dst");
        fs::write(&src, b"payload").unwrap();
        promote_file(&src, &dst).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"payload");
        assert!(!src.exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn copy_verify_rename_publishes_and_removes_the_source() {
        let d = scratch("copy");
        let src = d.join("src");
        let dst = d.join("dst");
        fs::write(&src, b"across-volume-payload").unwrap();
        promote_file_inner(&src, &dst, true).unwrap();
        assert_eq!(fs::read(&dst).unwrap(), b"across-volume-payload");
        assert!(!src.exists());
        assert!(!d.join("dst.part").exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn failed_copy_leaves_an_existing_destination_and_the_source() {
        let d = scratch("fail");
        let src = d.join("src");
        let dst = d.join("dst");
        fs::write(&src, b"new").unwrap();
        fs::write(&dst, b"keep").unwrap();
        // dest path is a directory named dst — rename of the .part onto it fails
        fs::remove_file(&dst).unwrap();
        fs::create_dir(&dst).unwrap();
        let err = promote_file_inner(&src, &dst, true).unwrap_err();
        let _ = err;
        assert_eq!(fs::read(&src).unwrap(), b"new");
        assert!(dst.is_dir());
        assert!(!PathBuf::from(format!("{}.part", dst.display())).exists());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn files_identical_detects_a_mismatch() {
        let d = scratch("ident");
        fs::write(d.join("a"), b"aaa").unwrap();
        fs::write(d.join("b"), b"aab").unwrap();
        assert!(!files_identical(&d.join("a"), &d.join("b")).unwrap());
        fs::write(d.join("b"), b"aaa").unwrap();
        assert!(files_identical(&d.join("a"), &d.join("b")).unwrap());
        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod seed_cleanup_tests {
    use super::{list_datadir_paths, revert_created_paths};
    use std::{fs, path::PathBuf};

    fn scratch(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("xone-seed-revert-{}-{}", name, std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn revert_created_paths_removes_only_what_this_run_added() {
        let d = scratch("keep");
        let keep = d.join("keep-me.txt");
        fs::write(&keep, b"prior").unwrap();
        let before = list_datadir_paths(&d);
        fs::create_dir_all(d.join("xone")).unwrap();
        fs::write(d.join("xone-chain.json"), b"{}").unwrap();
        fs::write(d.join("xone").join("chain.mdbx"), b"db").unwrap();
        revert_created_paths(&d, &before);
        assert_eq!(fs::read(&keep).unwrap(), b"prior");
        assert!(!d.join("xone-chain.json").exists());
        assert!(!d.join("xone").exists());
        let _ = fs::remove_dir_all(&d);
    }
}
