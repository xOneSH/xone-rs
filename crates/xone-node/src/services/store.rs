//! The node's store: [`MdbxStore`] over `<datadir>/xone/` (ADR-005): `chain.mdbx` (state, indexes,
//! changesets, the manifest), `static/{headers,bodies,receipts}/` (CRC-32C segment frames, 100,000
//! blocks per file), `journal/`, and `state/ckpt-<number>.bin` (compact binary, `ckpt_bin`; older nodes wrote `.json.gz`, still read), the state checkpoints of the
//! replay harness that carry what the node's in-memory history needs beyond the store (V1 snapshots,
//! deployed code, sign transactions, V2 gap pools).
//!
//! A restart loads the newest checkpoint, reads the headers of the history's window below it and the
//! bodies of the blocks above it, unwinds the store to it and replays them through `Chain::insert`, so
//! that nothing stored is trusted without being verified and executed again. Below the window the
//! history reads headers, `TxLookup`, `ConsensusEpoch` and `ConsensusSnapshot` from the store
//! (`hist.rs`); bodies and receipts below the memory window are read when asked for ([`records`]).

use std::{
    collections::BTreeMap,
    fs::{self, File},
    path::{Path, PathBuf},
};

use alloy_primitives::{Address, Bytes, B256, U256};
use flate2::read::GzDecoder;
use serde::{Deserialize, Serialize};
use xone_consensus::verify::Body;

use super::ckpt_bin;
use xone_db::segments::{OsDir, BLOCKS_PER_FILE};
use xone_primitives::{Header, WideBalance};
use xone_state::{Account, FlatRead, FlatWrite, MemFlat};
use xone_sync::{
    mdbx::{Config, MdbxStore},
    store::Store,
};

/// The node's store: real MDBX, real files.
pub type NodeStore = MdbxStore<OsDir>;

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct FileError(pub String);

fn io<T>(what: &Path, r: std::io::Result<T>) -> Result<T, FileError> {
    r.map_err(|e| FileError(format!("{}: {e}", what.display())))
}

/// Opens (or creates) the store of `<dir>`: takes the datadir lock and opens MDBX, with group commit
/// for `Some` (`xone_sync::mdbx::Config::group_commit`). Reconciliation is `Chain::open`'s or
/// `resume`'s.
pub fn open(
    dir: &Path,
    retention: u64,
    group_commit: Option<std::time::Duration>,
    disk_state: bool,
) -> Result<NodeStore, FileError> {
    open_tuned(
        dir,
        retention,
        group_commit,
        disk_state,
        xone_sync::mdbx::diskflat::DEFAULT_CACHE_MB,
        0,
        xone_db::mdbx::Geometry::default(),
        xone_db::segments::DEFAULT_CHUNK_BYTES,
        xone_sync::mdbx::Preimages::All,
        xone_db::ReadAhead::Auto,
    )
}

/// [`open`] with the MDBX map geometry of `--db.max-size` and `--db.growth-step`, checked against
/// the database on disk before it is opened.
#[allow(
    clippy::too_many_arguments,
    reason = "each parameter is one `--db.*` or `--sync.*` flag the caller already holds"
)]
pub fn open_tuned(
    dir: &Path,
    retention: u64,
    group_commit: Option<std::time::Duration>,
    disk_state: bool,
    cache_mb: u32,
    trie_cache_mb: u32,
    geometry: xone_db::mdbx::Geometry,
    chunk_bytes: u64,
    preimages: xone_sync::mdbx::Preimages,
    readahead: xone_db::ReadAhead,
) -> Result<NodeStore, FileError> {
    geometry.validate().map_err(FileError)?;
    geometry
        .check_existing(&dir.join("chain.mdbx"))
        .map_err(FileError)?;
    if dir.join("head.json").exists() {
        return Err(FileError(format!(
            "{} holds the file store of an older build; it cannot be opened (remove the datadir and sync again)",
            dir.display()
        )));
    }
    let seg = io(dir, OsDir::open(dir))?;
    MdbxStore::open(
        &dir.join("chain.mdbx"),
        seg,
        Config {
            retention,
            per_file: BLOCKS_PER_FILE,
            max_chunk_bytes: chunk_bytes,
            preimages,
            readahead,
            group_commit,
            disk_state,
            cache_mb,
            trie_cache_mb,
            geometry,
        },
    )
    .map_err(|e| FileError(format!("{}: {e}", dir.display())))
}

/// What a start-up reads from the store: the head, checked against its stored header, and the first
/// block held. Headers, bodies and receipts stay in the store.
pub struct Loaded {
    pub number: u64,
    pub hash: B256,
    /// The first block held: 1 for a node that followed from genesis, else the first retained header of an
    /// imported snapshot otherwise.
    pub first: u64,
    /// Bodies below this block are not held ([`records`] gives empty ones).
    pub bodies_from: u64,
    /// Receipts below this block are not held ([`records`] gives empty ones). Pruned apart from the
    /// bodies, so it can sit above `bodies_from`.
    pub receipts_from: u64,
    /// The manifest of the snapshot the datadir was made from.
    pub anchor: Option<Bytes>,
}

impl Loaded {
    /// The first block whose body and receipts are both held.
    pub fn records_from(&self) -> u64 {
        self.bodies_from.max(self.receipts_from)
    }
}

/// Reads the committed head back. `None` for a store that holds nothing.
pub fn load(store: &NodeStore) -> Result<Option<Loaded>, FileError> {
    let Some(m) = store.manifest() else {
        return Ok(None);
    };
    let anchor = store.anchor();
    let (h_from, bodies_from, receipts_from) = (
        m.entries[0].first_block,
        m.entries[1].first_block,
        m.entries[2].first_block,
    );
    // a full node whose headers were pruned (`--history.bodies`) starts at its first retained one
    let first = if anchor.is_some() || h_from > 1 {
        h_from
    } else {
        1
    };
    let (number, hash) = store.head();
    let head = store
        .canonical_header(number)
        .map_err(|e| FileError(e.to_string()))?;
    if head.as_ref().map(Header::hash) != Some(hash) {
        return Err(FileError(
            "the last stored header is not the head of the manifest".into(),
        ));
    }
    Ok(Some(Loaded {
        number,
        hash,
        first,
        bodies_from,
        receipts_from,
        anchor,
    }))
}

/// Body and receipts of stored block `n`; an empty body below `bodies_from` and empty receipts
/// below `receipts_from`. The two are pruned apart: a restart from a checkpoint reads the memory
/// window below it, where the receipts may already be gone while the bodies are held.
pub fn records(store: &NodeStore, l: &Loaded, n: u64) -> Result<(Body, Vec<Bytes>), FileError> {
    if n < l.bodies_from && n < l.receipts_from {
        return Ok((Body::default(), vec![]));
    }
    let missing = || FileError(format!("block {n} is missing from the store"));
    let e = |e: xone_sync::store::StoreError| FileError(e.to_string());
    if n >= l.bodies_from && n >= l.receipts_from {
        let (_, body, receipts) = store.canonical_block(n).map_err(e)?.ok_or_else(missing)?;
        return Ok((body, receipts));
    }
    let hash = store
        .canonical_header(n)
        .map_err(e)?
        .ok_or_else(missing)?
        .hash();
    Ok(if n < l.receipts_from {
        (
            store
                .reader()
                .body(n, hash)
                .map_err(e)?
                .ok_or_else(missing)?,
            vec![],
        )
    } else {
        (
            Body::default(),
            store
                .reader()
                .receipts(n, hash)
                .map_err(e)?
                .ok_or_else(missing)?,
        )
    })
}

/// The state checkpoint of the replay harness (`conformance/harness/src/replay.rs`), plus the V2 gap
/// pools. `signs` are the sign transactions of each block as its own execution saw them.
#[derive(Serialize, Deserialize)]
pub struct Ckpt {
    pub number: u64,
    pub hash: B256,
    /// Rows keyed by address and slot: the form of checkpoints written before the hashed-key store,
    /// and of the replay harness. Read, no longer written by the node.
    pub accounts: Vec<(Address, u64, Bytes, B256)>,
    pub storage: Vec<(Address, B256, U256)>,
    /// Rows keyed by `keccak(address)` and `keccak(slot)` (ADR-005 amendment 2026-11-12): the node's
    /// checkpoints, which a snap-synced datadir can write without any preimage.
    #[serde(default)]
    pub haccounts: Vec<(B256, u64, Bytes, B256)>,
    #[serde(default)]
    pub hstorage: Vec<(B256, B256, U256)>,
    pub codes: BTreeMap<B256, Bytes>,
    pub signers: Vec<Address>,
    pub recents: BTreeMap<u64, Address>,
    pub signs: BTreeMap<u64, Vec<(Address, B256, bool)>>,
    #[serde(default)]
    pub gaps: Vec<(u64, Vec<Address>)>,
    /// The first block whose sign transactions `signs` holds (the history's window); 0 for all.
    #[serde(default)]
    pub signs_from: u64,
    /// Total difficulty at `number` (0 for a checkpoint of an imported snapshot).
    #[serde(default)]
    pub td: U256,
}

impl Ckpt {
    /// The flat state of the rows, taken out: each list is freed once it is in.
    pub fn flat(&mut self) -> MemFlat {
        let mut f = MemFlat::default();
        for (a, nonce, bal, code_hash) in std::mem::take(&mut self.accounts) {
            f.set_account(
                a,
                Some(Account {
                    nonce,
                    balance: WideBalance::from_be_bytes(&bal),
                    code_hash,
                    ..Default::default()
                }),
            );
        }
        for (a, k, v) in std::mem::take(&mut self.storage) {
            f.set_slot(a, k, v);
        }
        for (h, nonce, bal, code_hash) in std::mem::take(&mut self.haccounts) {
            f.set_hashed_account(
                h,
                Some(Account {
                    nonce,
                    balance: WideBalance::from_be_bytes(&bal),
                    code_hash,
                    ..Default::default()
                }),
            );
        }
        for (h, k, v) in std::mem::take(&mut self.hstorage) {
            f.set_hashed_slot(h, k, v);
        }
        f
    }

    /// A checkpoint without state rows: the node's own, with `--state.disk` (the rows are in the store).
    pub fn without_state(number: u64, hash: B256) -> Self {
        Self::of_flat(number, hash, &MemFlat::default())
    }

    /// The tables of `flat`, with the parts the caller owns left empty.
    pub fn of_flat(number: u64, hash: B256, flat: &impl FlatRead) -> Self {
        // rows straight from the live state: no intermediate list of accounts
        let haccounts: Vec<_> = flat
            .hashed_accounts()
            .map(|(h, x)| {
                (
                    h,
                    x.nonce,
                    Bytes::from(x.balance.to_be_bytes()),
                    x.code_hash,
                )
            })
            .collect();
        Self {
            number,
            hash,
            accounts: vec![],
            storage: vec![],
            hstorage: haccounts
                .iter()
                .flat_map(|(h, ..)| flat.hashed_slots(*h).map(|(k, v)| (*h, k, v)))
                .collect(),
            haccounts,
            codes: BTreeMap::new(),
            signers: vec![],
            recents: BTreeMap::new(),
            signs: BTreeMap::new(),
            gaps: vec![],
            signs_from: 0,
            td: U256::ZERO,
        }
    }
}

fn ckpt_dir(dir: &Path) -> PathBuf {
    dir.join("state")
}

pub fn save_ckpt(dir: &Path, c: &Ckpt) -> Result<(), FileError> {
    save_ckpt_with(dir, c, |c, w| ckpt_bin::write_file(c, w))
}

/// [`save_ckpt`] with the byte writer given: the crash harness (P5) passes one that fails
/// after `k` bytes, the write index of a kill inside the file write.
#[doc(hidden)]
pub fn save_ckpt_with(
    dir: &Path,
    c: &Ckpt,
    write: impl FnOnce(&Ckpt, &mut std::io::BufWriter<File>) -> std::io::Result<()>,
) -> Result<(), FileError> {
    let d = ckpt_dir(dir);
    io(&d, fs::create_dir_all(&d))?;
    let tmp = d.join("ckpt.tmp");
    let f = io(&tmp, File::create(&tmp))?;
    let mut w = std::io::BufWriter::new(f);
    io(&tmp, write(c, &mut w))?;
    let f = io(&tmp, w.into_inner().map_err(|e| e.into_error()))?;
    io(&tmp, f.sync_all())?;
    let to = d.join(format!("ckpt-{:08}.bin", c.number));
    io(&to, fs::rename(&tmp, &to))?;
    // the rename is durable before an older file of the same block, or any file, is dropped
    io(&d, io(&d, File::open(&d))?.sync_all())
}

/// The block of a checkpoint file name and whether it is the binary form: `ckpt-<n>.bin` (written
/// the compact versioned form) or `ckpt-<n>.json.gz` (older nodes, still read).
fn ckpt_name(name: &str) -> Option<(u64, bool)> {
    let r = name.strip_prefix("ckpt-")?;
    match r.strip_suffix(".bin") {
        Some(n) => Some((n.parse().ok()?, true)),
        None => Some((r.strip_suffix(".json.gz")?.parse().ok()?, false)),
    }
}

/// Removes the state checkpoints below `number` (`Core::checkpoint` says which are kept).
pub fn drop_ckpts_below(dir: &Path, number: u64) {
    if let Ok(rd) = fs::read_dir(ckpt_dir(dir)) {
        for e in rd.filter_map(Result::ok) {
            let name = e.file_name().to_string_lossy().into_owned();
            if ckpt_name(&name).is_some_and(|(n, _)| n < number) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

/// Highest durable checkpoint block number at or below `upto` (`ckpt-<n>.bin` or `.json.gz`),
/// without reading file contents.
pub fn latest_ckpt_number(dir: &Path, upto: u64) -> Option<u64> {
    fs::read_dir(ckpt_dir(dir))
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|e| ckpt_name(&e.file_name().to_string_lossy()).map(|(n, _)| n))
        .filter(|n| *n <= upto)
        .max()
}

/// The newest checkpoint at or below `upto` that `ok` accepts (it is of this chain).
pub fn load_ckpt(dir: &Path, upto: u64, ok: impl Fn(&Ckpt) -> bool) -> Option<Ckpt> {
    find_ckpt(dir, upto, ok).ok().flatten()
}

/// [`load_ckpt`] that says why a file is not used: each file that cannot be read (opened, or of a
/// version, digest or length the reader refuses) is logged, and with no usable checkpoint the
/// newest such file is the error. A downgrade, a permission or one damaged file then stops the
/// start with its name, not with a replay from genesis or a message about retention.
pub fn find_ckpt(
    dir: &Path,
    upto: u64,
    ok: impl Fn(&Ckpt) -> bool,
) -> Result<Option<Ckpt>, String> {
    let cdir = ckpt_dir(dir);
    let rd = match fs::read_dir(&cdir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", cdir.display())),
    };
    let mut files: Vec<_> = rd
        .filter_map(Result::ok)
        .filter_map(|e| {
            let (n, bin) = ckpt_name(&e.file_name().to_string_lossy())?;
            (n <= upto).then(|| ((n, bin), e.path()))
        })
        .collect();
    // newest block first; at one block the binary file before the legacy one
    files.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut unread = None;
    for ((_, bin), f) in &files {
        let read = || -> Result<Ckpt, String> {
            let file = File::open(f).map_err(|e| e.to_string())?;
            if *bin {
                Ok(ckpt_bin::read_file(std::io::BufReader::new(file))?)
            } else {
                serde_json::from_reader(GzDecoder::new(file)).map_err(|e| e.to_string())
            }
        };
        match read() {
            Ok(c) if c.number <= upto && ok(&c) => return Ok(Some(c)),
            Ok(_) => {}
            Err(e) => {
                let why = format!("{}: {e}", f.display());
                eprintln!("xone-node: state checkpoint not readable, skipped: {why}");
                unread.get_or_insert(why);
            }
        }
    }
    match unread {
        None => Ok(None),
        Some(why) => Err(format!(
            "no usable state checkpoint; the newest unreadable one is {why} (move it aside to start without it)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use flate2::{write::GzEncoder, Compression};

    use super::*;

    fn sample(number: u64) -> Ckpt {
        // a wide balance (40 bytes) and the consensus metadata of each list
        let wide = Bytes::from(vec![0xAB; 40]);
        let addr = |i: u8| Address::repeat_byte(i);
        let h = |i: u8| B256::repeat_byte(i);
        Ckpt {
            number,
            hash: h(9),
            accounts: vec![(addr(1), 7, wide.clone(), h(2))],
            storage: vec![(addr(1), h(3), U256::from(5))],
            haccounts: (0..200u8)
                .map(|i| (h(i), u64::from(i), Bytes::from(vec![i; 32]), h(i ^ 1)))
                .collect(),
            hstorage: (0..400u16)
                .map(|i| {
                    (
                        h(1),
                        B256::from(U256::from(i)),
                        U256::from(i) * U256::from(1_000_003u64),
                    )
                })
                .collect(),
            codes: BTreeMap::from([(h(4), Bytes::from(vec![0x60; 300]))]),
            signers: vec![addr(5), addr(6)],
            recents: BTreeMap::from([(number - 1, addr(5))]),
            signs: BTreeMap::from([(number, vec![(addr(5), h(7), true), (addr(6), h(8), false)])]),
            gaps: vec![(900, vec![addr(5), addr(6)])],
            signs_from: 3,
            td: U256::MAX,
        }
    }

    fn same(a: &Ckpt, b: &Ckpt) -> bool {
        serde_json::to_vec(a).unwrap() == serde_json::to_vec(b).unwrap()
    }

    fn scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-ckpt-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn legacy(dir: &Path, c: &Ckpt) {
        let d = ckpt_dir(dir);
        fs::create_dir_all(&d).unwrap();
        let f = File::create(d.join(format!("ckpt-{:08}.json.gz", c.number))).unwrap();
        let mut z = GzEncoder::new(f, Compression::fast());
        z.write_all(&serde_json::to_vec(c).unwrap()).unwrap();
        z.finish().unwrap();
    }

    #[test]
    fn the_binary_form_round_trips_wide_values_and_refuses_every_damage() {
        let c = sample(1000);
        let bin = ckpt_bin::encode(&c);
        assert!(same(&ckpt_bin::decode(&bin).unwrap(), &c));
        let json = serde_json::to_vec(&c).unwrap();
        let mut z = GzEncoder::new(Vec::new(), Compression::fast());
        z.write_all(&json).unwrap();
        let gz = z.finish().unwrap();
        println!(
            "checkpoint of the fixture: binary {} bytes, json {} bytes, json.gz {} bytes",
            bin.len(),
            json.len(),
            gz.len()
        );
        assert!(bin.len() < json.len());
        let t = std::time::Instant::now();
        for _ in 0..20 {
            std::hint::black_box(ckpt_bin::decode(&ckpt_bin::encode(&c)).unwrap());
        }
        let tb = t.elapsed() / 20;
        let t = std::time::Instant::now();
        for _ in 0..20 {
            let mut z = GzEncoder::new(Vec::new(), Compression::fast());
            z.write_all(&serde_json::to_vec(&c).unwrap()).unwrap();
            let gz = z.finish().unwrap();
            let back: Ckpt = serde_json::from_reader(GzDecoder::new(&gz[..])).unwrap();
            std::hint::black_box(back);
        }
        println!(
            "encode+decode: binary {tb:?}, json.gz {:?}",
            t.elapsed() / 20
        );
        // every damage is refused: a flipped byte anywhere, a cut at any length, extra bytes
        for i in (0..bin.len()).step_by(7) {
            let mut b = bin.clone();
            b[i] ^= 1;
            assert!(ckpt_bin::decode(&b).is_err(), "flip at {i}");
        }
        for n in (0..bin.len()).step_by(13) {
            assert!(ckpt_bin::decode(&bin[..n]).is_err(), "cut at {n}");
        }
        let mut more = bin.clone();
        more.push(0);
        assert!(ckpt_bin::decode(&more).is_err());
        // the file form: smaller than the plain form, read back, and refused when damaged
        let file = ckpt_bin::encode_file(&c);
        println!(
            "checkpoint file: {} bytes (plain binary {}, json.gz {})",
            file.len(),
            bin.len(),
            gz.len()
        );
        assert!(file.len() < bin.len());
        assert!(same(&ckpt_bin::read_file(&file[..]).unwrap(), &c));
        assert_eq!(
            ckpt_bin::read_file(&bin[..]).err(),
            Some("not a checkpoint"),
            "the plain form is refused"
        );
        for i in (0..file.len()).step_by(11) {
            let mut b = file.clone();
            b[i] ^= 1;
            // a flip in the gzip header's time or OS field changes no content: when a read
            // succeeds it is the original
            if let Ok(x) = ckpt_bin::read_file(&b[..]) {
                assert!(same(&x, &c), "file flip at {i} read as other content");
            }
        }
        for n in (0..file.len()).step_by(17) {
            assert!(ckpt_bin::read_file(&file[..n]).is_err(), "file cut at {n}");
        }
        // an unknown version is refused, not misread
        let mut v2 = bin;
        v2[3] = 2;
        assert!(ckpt_bin::decode(&v2).is_err());
    }

    #[test]
    fn a_node_loads_legacy_checkpoints_and_prefers_the_binary_one_at_a_block() {
        let dir = scratch("load");
        legacy(&dir, &sample(100));
        // only a legacy file: it loads
        let got = load_ckpt(&dir, u64::MAX, |_| true).unwrap();
        assert!(same(&got, &sample(100)));
        // a binary file of a newer block wins
        save_ckpt(&dir, &sample(200)).unwrap();
        assert_eq!(load_ckpt(&dir, u64::MAX, |_| true).unwrap().number, 200);
        // `upto` skips the newer one
        assert_eq!(load_ckpt(&dir, 150, |_| true).unwrap().number, 100);
        // at one block the binary file is the one read
        let mut other = sample(100);
        other.td = U256::from(1);
        save_ckpt(&dir, &other).unwrap();
        assert_eq!(load_ckpt(&dir, 150, |_| true).unwrap().td, U256::from(1));
        // dropping below 200 removes both forms
        drop_ckpts_below(&dir, 200);
        assert_eq!(load_ckpt(&dir, u64::MAX, |_| true).unwrap().number, 200);
        assert!(load_ckpt(&dir, 199, |_| true).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A kill while a checkpoint is written leaves `ckpt.tmp`, never a half `ckpt-<n>.bin`; and a
    /// torn binary file is skipped for the older checkpoint.
    #[test]
    fn a_torn_binary_checkpoint_falls_back_to_the_older_one() {
        let dir = scratch("torn");
        save_ckpt(&dir, &sample(100)).unwrap();
        save_ckpt(&dir, &sample(200)).unwrap();
        let p = ckpt_dir(&dir).join("ckpt-00000200.bin");
        let raw = fs::read(&p).unwrap();
        fs::write(&p, &raw[..raw.len() / 2]).unwrap();
        assert_eq!(load_ckpt(&dir, u64::MAX, |_| true).unwrap().number, 100);
        // the temporary file of an interrupted write is not a checkpoint
        fs::write(ckpt_dir(&dir).join("ckpt.tmp"), b"half").unwrap();
        assert_eq!(load_ckpt(&dir, u64::MAX, |_| true).unwrap().number, 100);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A checkpoint the reader refuses (a newer version after a downgrade) is named when no
    /// other one is usable, never taken as "no checkpoint".
    #[test]
    fn an_unreadable_checkpoint_is_named_when_none_is_usable() {
        let dir = scratch("unreadable");
        assert!(matches!(find_ckpt(&dir, u64::MAX, |_| true), Ok(None)));
        save_ckpt(&dir, &sample(100)).unwrap();
        save_ckpt(&dir, &sample(200)).unwrap();
        let p = ckpt_dir(&dir).join("ckpt-00000200.bin");
        let mut raw = fs::read(&p).unwrap();
        raw[3] = 0xEE;
        fs::write(&p, &raw).unwrap();
        // an older usable file is still taken
        assert_eq!(
            find_ckpt(&dir, u64::MAX, |_| true).unwrap().unwrap().number,
            100
        );
        // a file of another chain is skipped without blame; the unreadable one is the error
        let Err(e) = find_ckpt(&dir, u64::MAX, |c| c.number != 100) else {
            panic!("an unreadable checkpoint must be the error")
        };
        assert!(e.contains("ckpt-00000200.bin"), "{e}");
        // above `upto` it is not read at all
        assert!(matches!(
            find_ckpt(&dir, 150, |c| c.number != 100),
            Ok(None)
        ));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_write_file_matches_encode_file_and_reads_via_read_file() {
        let dir = scratch("stream");
        let c = sample(300);
        let mut streamed = Vec::new();
        ckpt_bin::write_file(&c, &mut streamed).unwrap();
        assert_eq!(streamed, ckpt_bin::encode_file(&c));
        assert!(same(
            &ckpt_bin::read_file(std::io::Cursor::new(&streamed)).unwrap(),
            &c
        ));
        save_ckpt(&dir, &c).unwrap();
        let loaded = load_ckpt(&dir, u64::MAX, |_| true).unwrap();
        assert!(same(&loaded, &c));
        assert_eq!(latest_ckpt_number(&dir, 250), None);
        save_ckpt(&dir, &sample(100)).unwrap();
        save_ckpt(&dir, &sample(200)).unwrap();
        assert_eq!(latest_ckpt_number(&dir, 150), Some(100));
        assert_eq!(latest_ckpt_number(&dir, 300), Some(300));
        let _ = fs::remove_dir_all(&dir);
    }

    proptest::proptest! {
        #![proptest_config(proptest::prelude::ProptestConfig::with_cases(48))]

        /// The streaming writer and the buffer encoder give the same bytes, the reader returns the
        /// checkpoint, and no cut of the file is read as a checkpoint (a torn write is never loaded).
        #[test]
        fn the_checkpoint_file_round_trips_and_no_cut_of_it_is_read(
            n in 1u64..120,
            cut in proptest::prelude::any::<proptest::sample::Index>(),
        ) {
            let c = sample(n);
            let mut streamed = Vec::new();
            ckpt_bin::write_file(&c, &mut streamed).unwrap();
            proptest::prop_assert_eq!(&streamed, &ckpt_bin::encode_file(&c));
            proptest::prop_assert!(same(
                &ckpt_bin::read_file(std::io::Cursor::new(&streamed)).unwrap(),
                &c
            ));
            let k = cut.index(streamed.len());
            proptest::prop_assert!(
                ckpt_bin::read_file(std::io::Cursor::new(&streamed[..k])).is_err(),
                "a cut at {k} of {} was read",
                streamed.len()
            );
        }
    }
}
