//! `xone db` maintenance: `stats`, `inspect`, `get`, `compact`, plus inspect-trie, unwind,
//! and the later commands. `inspect`/`get`/`stats` open the environment read-only and run beside
//! a node; `compact` takes the datadir lock and must run while the node is stopped.
//! `<datadir>/xone/chain.mdbx` and the file sizes of `static/{headers,bodies,receipts}`,
//! `journal/` and `state/`. The environment is opened read-only, so it runs beside a node.

use std::{
    fmt::Write as _,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use alloy_rlp::Decodable;
use clap::ArgMatches;
use xone_db::mdbx::{self, Env, TableStat, T};

use super::fail;

pub(super) fn human(b: u64) -> String {
    const U: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b;
    let mut i = 0;
    while v >= 1024 * 10 && i + 1 < U.len() {
        v /= 1024;
        i += 1;
    }
    format!("{v} {}", U.get(i).unwrap_or(&"B"))
}

/// (files, bytes) under `dir`, recursively; a missing directory is (0, 0).
fn du(dir: &Path) -> (u64, u64) {
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, 0);
    };
    let (mut files, mut bytes) = (0u64, 0u64);
    for e in rd.flatten() {
        match e.file_type() {
            Ok(t) if t.is_dir() => {
                let (f, b) = du(&e.path());
                files += f;
                bytes = bytes.saturating_add(b);
            }
            Ok(t) if t.is_file() => {
                files += 1;
                bytes = bytes.saturating_add(e.metadata().map_or(0, |m| m.len()));
            }
            _ => {}
        }
    }
    (files, bytes)
}

/// The report for the store directory `xone` (`<datadir>/xone`).
pub fn stats_report(store: &Path) -> Result<String, String> {
    let path = store.join("chain.mdbx");
    if !path.exists() {
        return Err(format!("{}: no chain database", path.display()));
    }
    let env = open_chain_ro(&path)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let mut o = String::new();
    let _ = writeln!(o, "chain.mdbx: {}", path.display());
    let _ = writeln!(
        o,
        "{:<20} {:>14} {:>5} {:>10} {:>12} {:>10} {:>12}",
        "Table", "Entries", "Depth", "Branch", "Leaf", "Overflow", "Size"
    );
    let mut total = TableStat::default();
    for t in T::ALL {
        let s = match rd.stat_in(t.name()) {
            Ok(s) => s,
            // a table a later build added: a datadir no build has opened since has none yet
            Err(_) if t == T::BlockAccessLists || t == T::Witnesses => continue,
            Err(e) => return Err(format!("{}: {e}", t.name())),
        };
        let _ = writeln!(
            o,
            "{:<20} {:>14} {:>5} {:>10} {:>12} {:>10} {:>12}",
            t.name(),
            s.entries,
            s.depth,
            s.branch_pages,
            s.leaf_pages,
            s.overflow_pages,
            human(s.bytes())
        );
        total.entries = total.entries.saturating_add(s.entries);
        total.branch_pages = total.branch_pages.saturating_add(s.branch_pages);
        total.leaf_pages = total.leaf_pages.saturating_add(s.leaf_pages);
        total.overflow_pages = total.overflow_pages.saturating_add(s.overflow_pages);
        total.page_size = s.page_size;
    }
    let _ = writeln!(
        o,
        "{:<20} {:>14} {:>5} {:>10} {:>12} {:>10} {:>12}",
        "Total",
        total.entries,
        "",
        total.branch_pages,
        total.leaf_pages,
        total.overflow_pages,
        human(total.bytes())
    );
    drop(rd);
    let (map, used) = env.size().map_err(|e| e.to_string())?;
    let _ = writeln!(
        o,
        "page size {} B, used {} of map {} (freelist and meta pages included)",
        total.page_size,
        human(used),
        human(map)
    );
    let _ = writeln!(
        o,
        "freelist {} (reclaimable by xone db compact)\n",
        human(env.freelist_bytes().map_err(|e| e.to_string())?)
    );
    let _ = writeln!(o, "{:<20} {:>8} {:>12}", "Directory", "Files", "Size");
    for d in [
        "static/headers",
        "static/bodies",
        "static/receipts",
        "journal",
        "state",
    ] {
        let (f, b) = du(&store.join(d));
        let _ = writeln!(o, "{d:<20} {f:>8} {:>12}", human(b));
    }
    Ok(o)
}

/// Disk use under one path: files, apparent bytes (file lengths) and allocated bytes
/// (blocks on disk, so a sparse MDBX map counts what it really holds), and the first entry that
/// could not be read.
#[derive(Debug, Default, PartialEq)]
pub struct Usage {
    pub files: u64,
    pub apparent: u64,
    pub allocated: u64,
    pub unreadable: Option<String>,
}

fn allocated(m: &fs::Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        m.blocks().saturating_mul(512)
    }
    #[cfg(not(unix))]
    {
        m.len()
    }
}

/// `None`: the path does not exist.
pub fn usage(p: &Path) -> Option<Usage> {
    let m = fs::symlink_metadata(p).ok()?;
    let mut u = Usage::default();
    walk(p, &m, &mut u);
    Some(u)
}

fn walk(p: &Path, m: &fs::Metadata, u: &mut Usage) {
    if m.is_file() {
        u.files += 1;
        u.apparent = u.apparent.saturating_add(m.len());
        u.allocated = u.allocated.saturating_add(allocated(m));
    } else if m.is_dir() {
        match fs::read_dir(p) {
            Ok(rd) => {
                for e in rd {
                    match e.and_then(|e| Ok((e.path(), e.metadata()?))) {
                        Ok((q, qm)) => walk(&q, &qm, u),
                        Err(e) => {
                            u.unreadable.get_or_insert(format!("{}: {e}", p.display()));
                        }
                    }
                }
            }
            Err(e) => {
                u.unreadable.get_or_insert(format!("{}: {e}", p.display()));
            }
        }
    }
}

/// The `db usage` report: one line per path, a total of what exists.
pub fn usage_report(paths: &[(String, PathBuf)]) -> String {
    let mut o = String::new();
    let _ = writeln!(
        o,
        "{:<16} {:>8} {:>12} {:>12}  Path",
        "Part", "Files", "Apparent", "Allocated"
    );
    let (mut a, mut b) = (0u64, 0u64);
    for (name, p) in paths {
        match usage(p) {
            None => {
                let _ = writeln!(
                    o,
                    "{name:<16} {:>8} {:>12} {:>12}  {} (missing)",
                    "-",
                    "-",
                    "-",
                    p.display()
                );
            }
            Some(u) => {
                let _ = writeln!(
                    o,
                    "{name:<16} {:>8} {:>12} {:>12}  {}{}",
                    u.files,
                    human(u.apparent),
                    human(u.allocated),
                    p.display(),
                    u.unreadable
                        .map_or(String::new(), |e| format!(" (incomplete: {e})"))
                );
                if name != "chain.mdbx" && !name.starts_with("  ") {
                    a = a.saturating_add(u.apparent);
                    b = b.saturating_add(u.allocated);
                }
            }
        }
    }
    let _ = writeln!(
        o,
        "{:<16} {:>8} {:>12} {:>12}",
        "Total",
        "",
        human(a),
        human(b)
    );
    o
}

/// `xone db diff`: compares the rows of two chain databases, table by table, and streams
/// each difference as one JSON line. Both environments are opened read-only and each is read in
/// one MDBX read transaction, so each side is one coherent snapshot even while a node writes it.
/// Rows are read in pages of `DIFF_PAGE` from each side and merged by key, so memory does not
/// grow with the table size. Nothing is written to either side.
pub mod diff {
    use super::*;
    use serde_json::json;
    use xone_db::mdbx::Rd;

    pub const DIFF_PAGE: usize = 1024;
    /// Bytes of a value shown in a difference line; longer values are cut and their length given.
    const SHOWN: usize = 64;

    pub struct Opts {
        pub tables: Vec<T>,
        pub from: Vec<u8>,
        pub to: Option<Vec<u8>>,
        pub max_diffs: u64,
    }

    #[derive(Debug, Default, PartialEq)]
    pub struct Summary {
        pub compared: u64,
        pub changed: u64,
        pub missing: u64,
        pub extra: u64,
        pub truncated: bool,
    }

    pub fn hex(b: &[u8]) -> String {
        alloy_primitives::hex::encode(b)
    }

    pub fn unhex(s: &str) -> Result<Vec<u8>, String> {
        parse_hex(s)
    }

    fn shown(v: &[u8]) -> String {
        hex(v.get(..SHOWN).unwrap_or(v))
    }

    type Row = (Vec<u8>, Vec<u8>);

    /// Pages of one table, in key order.
    struct Pages<'a, 'e> {
        rd: &'a Rd<'e>,
        t: T,
        to: Option<&'a [u8]>,
        buf: std::vec::IntoIter<Row>,
        next: Option<Vec<u8>>,
    }

    impl<'a, 'e> Pages<'a, 'e> {
        fn new(rd: &'a Rd<'e>, t: T, from: &[u8], to: Option<&'a [u8]>) -> Self {
            Pages {
                rd,
                t,
                to,
                buf: Vec::new().into_iter(),
                next: Some(from.to_vec()),
            }
        }

        fn next_row(&mut self) -> Result<Option<Row>, String> {
            if let Some(r) = self.buf.next() {
                return Ok(Some(r));
            }
            let Some(at) = self.next.take() else {
                return Ok(None);
            };
            let rows = self
                .rd
                .range_limit(self.t, &at, self.to, DIFF_PAGE)
                .map_err(|e| format!("{}: {e}", self.t.name()))?;
            if rows.len() == DIFF_PAGE {
                self.next = rows.last().map(|(k, _)| [k.as_slice(), &[0]].concat());
            }
            self.buf = rows.into_iter();
            Ok(self.buf.next())
        }
    }

    /// The identity of one side: (schema row, genesis hash, committed head row), hex.
    pub fn identity(rd: &Rd<'_>) -> Result<[String; 3], String> {
        let g = |t: T, k: &[u8]| -> Result<String, String> {
            Ok(rd
                .get(t, k)
                .map_err(|e| e.to_string())?
                .map_or_else(|| "absent".into(), |v| hex(&v)))
        };
        Ok([
            g(T::Meta, b"schema")?,
            g(T::CanonicalHeaders, &0u64.to_be_bytes())?,
            g(T::Meta, b"committed")?,
        ])
    }

    /// Compares `left` with `right` (`<datadir>/xone/chain.mdbx` each) and writes JSON lines to
    /// `out`. Err: unreadable input. Ok(None): the two are different chains or schemas (an
    /// incompatibility line was written, nothing compared).
    pub fn run(
        left: &Path,
        right: &Path,
        o: &Opts,
        out: &mut dyn std::io::Write,
    ) -> Result<Option<Summary>, String> {
        let open = |p: &Path| {
            let f = p.join("xone").join("chain.mdbx");
            if !f.exists() {
                return Err(format!("{}: no chain database", f.display()));
            }
            super::open_chain_ro(&f)
        };
        let canon = |p: &Path| fs::canonicalize(p.join("xone").join("chain.mdbx")).ok();
        if canon(left).is_some() && canon(left) == canon(right) {
            return Err("--left and --right are the same database; compare a copy".into());
        }
        let (le, re) = (open(left)?, open(right)?);
        let (lr, rr) = (
            le.read().map_err(|e| e.to_string())?,
            re.read().map_err(|e| e.to_string())?,
        );
        let (li, ri) = (identity(&lr)?, identity(&rr)?);
        let w = |out: &mut dyn std::io::Write, v: serde_json::Value| {
            writeln!(out, "{v}").map_err(|e| e.to_string())
        };
        w(
            out,
            json!({"kind": "sides", "left": {"path": left.display().to_string(), "schema": li[0], "genesis": li[1], "committed": li[2]},
                      "right": {"path": right.display().to_string(), "schema": ri[0], "genesis": ri[1], "committed": ri[2]}}),
        )?;
        for (i, what) in [(0, "schema"), (1, "genesis")] {
            if li.get(i) != ri.get(i) {
                w(
                    out,
                    json!({"kind": "incompatible", "field": what, "left": li[i], "right": ri[i]}),
                )?;
                return Ok(None);
            }
        }
        let mut s = Summary::default();
        let mut diffs = 0u64;
        'tables: for &t in &o.tables {
            let (mut a, mut b) = (
                Pages::new(&lr, t, &o.from, o.to.as_deref()),
                Pages::new(&rr, t, &o.from, o.to.as_deref()),
            );
            let (mut x, mut y) = (a.next_row()?, b.next_row()?);
            loop {
                let line = match (&x, &y) {
                    (None, None) => break,
                    (Some((k, v)), Some((k2, v2))) if k == k2 => {
                        s.compared += 1;
                        let d = (v != v2).then(|| {
                            s.changed += 1;
                            json!({"kind": "changed", "table": t.name(), "key": hex(k),
                                   "left": shown(v), "left_len": v.len(), "right": shown(v2), "right_len": v2.len()})
                        });
                        x = a.next_row()?;
                        y = b.next_row()?;
                        d
                    }
                    (Some((k, v)), Some((k2, _))) if k < k2 => {
                        s.compared += 1;
                        s.missing += 1;
                        let d = json!({"kind": "missing_right", "table": t.name(), "key": hex(k), "left": shown(v), "left_len": v.len()});
                        x = a.next_row()?;
                        Some(d)
                    }
                    (Some((k, v)), None) => {
                        s.compared += 1;
                        s.missing += 1;
                        let d = json!({"kind": "missing_right", "table": t.name(), "key": hex(k), "left": shown(v), "left_len": v.len()});
                        x = a.next_row()?;
                        Some(d)
                    }
                    (_, Some((k2, v2))) => {
                        s.compared += 1;
                        s.extra += 1;
                        let d = json!({"kind": "extra_right", "table": t.name(), "key": hex(k2), "right": shown(v2), "right_len": v2.len()});
                        y = b.next_row()?;
                        Some(d)
                    }
                };
                if let Some(d) = line {
                    if diffs >= o.max_diffs {
                        s.truncated = true;
                        break 'tables;
                    }
                    diffs += 1;
                    w(out, d)?;
                }
            }
        }
        w(
            out,
            json!({"kind": "summary", "rows_compared": s.compared, "changed": s.changed, "missing_right": s.missing,
                      "extra_right": s.extra, "truncated": s.truncated, "max_diffs": o.max_diffs}),
        )?;
        Ok(Some(s))
    }

    pub fn cmd(s: &ArgMatches) -> ExitCode {
        let p = |n: &str| PathBuf::from(s.get_one::<String>(n).map_or("", String::as_str));
        let tables = match s.get_many::<String>("table") {
            None => T::ALL.to_vec(),
            Some(names) => {
                let mut v = Vec::new();
                for n in names {
                    match T::ALL.iter().find(|t| t.name() == n) {
                        Some(t) => v.push(*t),
                        None => return fail(format!("db diff: unknown table {n}")),
                    }
                }
                v
            }
        };
        let key = |n: &str| s.get_one::<String>(n).map(|h| unhex(h)).transpose();
        let (from, to) = match (key("from"), key("to")) {
            (Ok(f), Ok(t)) => (f.unwrap_or_default(), t),
            (Err(e), _) | (_, Err(e)) => return fail(format!("db diff: {e}")),
        };
        let max_diffs = s
            .get_one::<String>("max-diffs")
            .and_then(|n| n.parse().ok())
            .unwrap_or(100);
        let o = Opts {
            tables,
            from,
            to,
            max_diffs,
        };
        let mut out = std::io::stdout().lock();
        match run(&p("left"), &p("right"), &o, &mut out) {
            Ok(None) => ExitCode::from(3),
            Ok(Some(s)) if s.changed + s.missing + s.extra == 0 && !s.truncated => {
                ExitCode::SUCCESS
            }
            Ok(Some(_)) => ExitCode::from(1),
            Err(e) => fail(format!("db diff: {e}")),
        }
    }
}

/// `xone db changes`: JSON lines of the changes, then `{"summary": ...}`.
pub fn changes_report(store: &Path, q: &ChangesQuery) -> Result<String, String> {
    use xone_sync::mdbx::history::{account_changes, storage_changes};
    let path = store.join("chain.mdbx");
    if !path.exists() {
        return Err(format!("{}: no chain database", path.display()));
    }
    let env = open_chain_ro(&path)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let mut o = String::new();
    let acct = |a: &Option<xone_state::Account>| match a {
        None => serde_json::Value::Null,
        Some(a) => serde_json::json!({
            "nonce": a.nonce,
            "balance": format!("{:#x}", a.balance.low()),
            "wideBalance": a.balance.is_wide(),
            "storageRoot": a.storage_root,
            "codeHash": a.code_hash,
        }),
    };
    let (n, source, truncated) = match q.slot {
        Some(slot) => {
            let c = storage_changes(&rd, q.address, slot, q.from, q.to, q.limit)?;
            for x in &c.changes {
                let line = serde_json::json!({"block": x.block, "before": format!("{:#x}", x.before), "after": format!("{:#x}", x.after)});
                let _ = writeln!(o, "{line}");
            }
            (c.changes.len(), c.source, c.truncated)
        }
        None => {
            let c = account_changes(&rd, q.address, q.from, q.to, q.limit)?;
            for x in &c.changes {
                let line = serde_json::json!({"block": x.block, "before": acct(&x.before), "after": acct(&x.after)});
                let _ = writeln!(o, "{line}");
            }
            (c.changes.len(), c.source, c.truncated)
        }
    };
    let summary =
        serde_json::json!({"summary": {"changes": n, "source": source, "truncated": truncated}});
    let _ = writeln!(o, "{summary}");
    Ok(o)
}

/// What `xone db changes` asks.
pub struct ChangesQuery {
    pub address: alloy_primitives::Address,
    pub slot: Option<alloy_primitives::B256>,
    pub from: u64,
    pub to: u64,
    pub limit: usize,
}

fn changes_cmd(s: &ArgMatches) -> ExitCode {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let q = (|| {
        let num = |n: &str| -> Result<Option<u64>, String> {
            s.get_one::<String>(n)
                .map(|v| {
                    v.parse::<u64>()
                        .map_err(|_| format!("--{n}: not a block number: {v}"))
                })
                .transpose()
        };
        Ok::<_, String>(ChangesQuery {
            address: s
                .get_one::<String>("address")
                .map(|a| {
                    a.parse()
                        .map_err(|_| format!("--address: not an address: {a}"))
                })
                .transpose()?
                .ok_or("--address is required")?,
            slot: s
                .get_one::<String>("slot")
                .map(|v| {
                    let h = v.strip_prefix("0x").unwrap_or(v);
                    alloy_primitives::U256::from_str_radix(h, 16)
                        .map(|u| alloy_primitives::B256::from(u.to_be_bytes::<32>()))
                        .map_err(|_| format!("--slot: not a 32-byte hex slot: {v}"))
                })
                .transpose()?,
            from: num("from")?.unwrap_or(0),
            to: num("to")?.unwrap_or(u64::MAX),
            limit: s
                .get_one::<String>("limit")
                .map_or(Ok(100), |v| v.parse::<usize>())
                .map_err(|_| "--limit: not a number".to_owned())?,
        })
    })();
    let q = match q {
        Ok(q) if q.from <= q.to => q,
        Ok(_) => return fail("db changes: --from is above --to"),
        Err(e) => return fail(format!("db changes: {e}")),
    };
    match changes_report(&datadir.join("xone"), &q) {
        Ok(r) => {
            print!("{r}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db changes: {e}")),
    }
}

/// What `xone db inspect-trie` found.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TrieShape {
    /// Account-trie `(nodes, bytes)` by depth in nibbles (the root is depth 0).
    pub account_depths: Vec<(u64, u64)>,
    pub storage_nodes: u64,
    pub storage_bytes: u64,
    /// Contracts with a storage trie.
    pub storage_tries: u64,
    /// Deepest storage-trie node, in nibbles.
    pub storage_max_depth: usize,
    /// `(keccak(address), nodes, bytes, max depth)`, largest bytes first.
    pub top: Vec<(alloy_primitives::B256, u64, u64, usize)>,
    /// Both tries by node kind: what the values hold.
    pub kinds: NodeKinds,
}

/// `TrieNodes` values by node kind. Bytes are value bytes (the node RLP), keys apart.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NodeKinds {
    pub leaf: (u64, u64),
    pub ext: (u64, u64),
    pub branch: (u64, u64),
    /// Values that are not one of the three (an empty value or a bad RLP list).
    pub other: (u64, u64),
    /// Branch children by reference: a 32-byte hash, inline (an embedded node under 32 bytes), empty.
    pub child_hash: u64,
    pub child_inline: u64,
    pub child_empty: u64,
    /// Key bytes of all rows.
    pub key_bytes: u64,
}

/// The kind of a node RLP and, for a branch, its children `(hash, inline, empty)`.
fn node_kind(v: &[u8]) -> Option<(u8, [u64; 3])> {
    let mut b = v;
    let h = alloy_rlp::Header::decode(&mut b).ok()?;
    if !h.list {
        return None;
    }
    let mut body = b.get(..h.payload_length)?;
    let mut items = 0usize;
    let mut kids = [0u64; 3];
    let mut first = None;
    while !body.is_empty() {
        let ih = alloy_rlp::Header::decode(&mut body).ok()?;
        let item = body.get(..ih.payload_length)?;
        if items == 0 {
            first = Some((ih.list, item.first().copied()));
        }
        if items < 16 {
            match (ih.list, ih.payload_length) {
                (false, 32) => kids[0] += 1,
                (false, 0) => kids[2] += 1,
                _ => kids[1] += 1,
            }
        }
        body = &body[ih.payload_length..];
        items += 1;
    }
    match items {
        17 => Some((2, kids)),
        // hex-prefix flag: 0x2_ / 0x3_ is a leaf, 0x0_ / 0x1_ an extension
        2 => match first {
            Some((false, Some(f))) if f >> 4 >= 2 => Some((0, [0; 3])),
            Some((false, Some(_))) => Some((1, [0; 3])),
            _ => None,
        },
        _ => None,
    }
}

/// Streams the `TrieNodes` table (`0 || path` account nodes, `1 || keccak(address) || path`
/// storage nodes; the path packed, `xone_state::pathpack`, or one byte per nibble in an older
/// datadir; the depth is its nibbles either way) in pages: only the current contract's counters and the `top` ranking
/// are held, so memory does not grow with the state.
pub fn trie_shape(store: &Path, top: usize) -> Result<TrieShape, String> {
    use alloy_primitives::B256;
    let path = store.join("chain.mdbx");
    if !path.exists() {
        return Err(format!("{}: no chain database", path.display()));
    }
    let env = open_chain_ro(&path)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let mut s = TrieShape::default();
    let mut cur: Option<(B256, u64, u64, usize)> = None;
    let rank = |s: &mut TrieShape, c: (B256, u64, u64, usize)| {
        s.storage_tries += 1;
        if top == 0 {
            return;
        }
        if s.top.len() < top || s.top.last().is_some_and(|l| c.2 > l.2) {
            let at = s.top.partition_point(|x| x.2 >= c.2);
            s.top.insert(at, c);
            s.top.truncate(top);
        }
    };
    let depth = |k: &[u8], owner: usize| {
        xone_state::pathpack::unpack_packed(k).map_or(k.len() - owner, |(_, n)| n.len())
    };
    rd.scan_pages(T::TrieNodes, &[], None, 4096, |k, v| {
        let bytes = (k.len() + v.len()) as u64;
        let vb = v.len() as u64;
        s.kinds.key_bytes += k.len() as u64;
        let slot = match node_kind(v) {
            Some((0, _)) => &mut s.kinds.leaf,
            Some((1, _)) => &mut s.kinds.ext,
            Some((_, c)) => {
                s.kinds.child_hash += c[0];
                s.kinds.child_inline += c[1];
                s.kinds.child_empty += c[2];
                &mut s.kinds.branch
            }
            None => &mut s.kinds.other,
        };
        slot.0 += 1;
        slot.1 += vb;
        match k.first() {
            Some(0) => {
                let d = depth(k, 1);
                if s.account_depths.len() <= d {
                    s.account_depths.resize(d + 1, (0, 0));
                }
                s.account_depths[d].0 += 1;
                s.account_depths[d].1 += bytes;
            }
            Some(1) if k.len() >= 33 => {
                let who = B256::from_slice(&k[1..33]);
                let d = depth(k, 33);
                if cur.is_some_and(|c| c.0 != who) {
                    if let Some(c) = cur.take() {
                        rank(&mut s, c);
                    }
                }
                let c = cur.get_or_insert((who, 0, 0, 0));
                c.1 += 1;
                c.2 += bytes;
                c.3 = c.3.max(d);
                s.storage_nodes += 1;
                s.storage_bytes += bytes;
                s.storage_max_depth = s.storage_max_depth.max(d);
            }
            _ => {}
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    if let Some(c) = cur.take() {
        rank(&mut s, c);
    }
    Ok(s)
}

fn trie_shape_text(s: &TrieShape) -> String {
    let mut o = String::new();
    let (n, b) = s
        .account_depths
        .iter()
        .fold((0, 0), |a, x| (a.0 + x.0, a.1 + x.1));
    let _ = writeln!(o, "account trie: {n} nodes, {b} bytes");
    let _ = writeln!(o, "{:>6} {:>14} {:>14}", "depth", "nodes", "bytes");
    for (d, (n, b)) in s.account_depths.iter().enumerate() {
        let _ = writeln!(o, "{d:>6} {n:>14} {b:>14}");
    }
    let _ = writeln!(
        o,
        "storage tries: {} contracts, {} nodes, {} bytes, deepest node at {} nibbles",
        s.storage_tries, s.storage_nodes, s.storage_bytes, s.storage_max_depth
    );
    let k = &s.kinds;
    let _ = writeln!(o, "node values by kind (key bytes {}):", k.key_bytes);
    for (name, (n, b)) in [
        ("leaf", k.leaf),
        ("extension", k.ext),
        ("branch", k.branch),
        ("other", k.other),
    ] {
        let _ = writeln!(o, "{name:>10} {n:>14} nodes {b:>16} bytes");
    }
    let _ = writeln!(
        o,
        "branch children: {} by hash, {} inline, {} empty",
        k.child_hash, k.child_inline, k.child_empty
    );
    if !s.top.is_empty() {
        let _ = writeln!(
            o,
            "{:<66} {:>12} {:>14} {:>6}",
            "keccak(address)", "nodes", "bytes", "depth"
        );
        for (h, n, b, d) in &s.top {
            let _ = writeln!(o, "{h:<66} {n:>12} {b:>14} {d:>6}");
        }
    }
    o
}

fn inspect_trie_cmd(s: &ArgMatches) -> ExitCode {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let Ok(top) = s
        .get_one::<String>("top")
        .map_or(Ok(20), |v| v.parse::<usize>())
    else {
        return fail("db inspect-trie: --top: not a number");
    };
    match trie_shape(&datadir.join("xone"), top) {
        Ok(t) if s.get_flag("json") => {
            let j = serde_json::json!({
                "accountDepths": t.account_depths.iter().map(|(n, b)| serde_json::json!({"nodes": n, "bytes": b})).collect::<Vec<_>>(),
                "storage": {"tries": t.storage_tries, "nodes": t.storage_nodes, "bytes": t.storage_bytes, "maxDepth": t.storage_max_depth},
                "top": t.top.iter().map(|(h, n, b, d)| serde_json::json!({"hashedAddress": h, "nodes": n, "bytes": b, "maxDepth": d})).collect::<Vec<_>>(),
            });
            println!("{j}");
            ExitCode::SUCCESS
        }
        Ok(t) => {
            print!("{}", trie_shape_text(&t));
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db inspect-trie: {e}")),
    }
}

/// Header of a preimage file: then records `len u8 || preimage`, `len` 20 or 32.
pub const PREIMAGE_MAGIC: &[u8; 8] = b"XPREIMG1";

/// What [`export_preimages`] or [`import_preimages`] did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PreimageCount {
    pub written: u64,
    /// Import: already present with the same preimage.
    pub duplicates: u64,
}

/// Streams the `Preimages` table to `out` in pages, checking every row's key is the keccak of
/// its value; a row that is not is an error (nothing is skipped silently).
pub fn export_preimages(store: &Path, out: &mut impl Write) -> Result<PreimageCount, String> {
    let path = store.join("chain.mdbx");
    if !path.exists() {
        return Err(format!("{}: no chain database", path.display()));
    }
    let env = open_chain_ro(&path)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    out.write_all(PREIMAGE_MAGIC).map_err(|e| e.to_string())?;
    let mut c = PreimageCount::default();
    let mut bad = None;
    rd.scan_pages(T::Preimages, &[], None, 4096, |k, v| {
        if bad.is_some() {
            return Ok(());
        }
        if !matches!(v.len(), 20 | 32) || alloy_primitives::keccak256(v).as_slice() != k {
            bad = Some(format!(
                "Preimages row {} does not hash to its key",
                alloy_primitives::hex::encode(k)
            ));
            return Ok(());
        }
        if let Err(e) = out
            .write_all(&[v.len() as u8])
            .and_then(|()| out.write_all(v))
        {
            bad = Some(e.to_string());
        }
        c.written += 1;
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    match bad {
        Some(e) => Err(e),
        None => Ok(c),
    }
}

/// Reads a file of [`export_preimages`] into the `Preimages` table, committing every 10 000
/// records. Each preimage is keyed by its own keccak, so a record cannot name a wrong key; a
/// record of another length, a truncated file or a different header is refused. A preimage
/// already present is counted as a duplicate and left as it is.
pub fn import_preimages(store: &Path, input: &mut impl Read) -> Result<PreimageCount, String> {
    let path = store.join("chain.mdbx");
    if !path.exists() {
        return Err(format!("{}: no chain database", path.display()));
    }
    let mut magic = [0u8; 8];
    input
        .read_exact(&mut magic)
        .map_err(|_| "not a preimage file: no header".to_owned())?;
    if &magic != PREIMAGE_MAGIC {
        return Err("not a preimage file (or another version): bad header".into());
    }
    mdbx::refuse_newer_schema(&path)?;
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&path, &names).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut c = PreimageCount::default();
    let mut w = env.write().map_err(|e| e.to_string())?;
    let mut batch = 0u32;
    let mut buf = [0u8; 32];
    let mut at = 0u64;
    loop {
        let mut len = [0u8; 1];
        match input.read(&mut len) {
            Ok(0) => break,
            Ok(_) => {}
            Err(e) => return Err(e.to_string()),
        }
        let n = usize::from(len[0]);
        if !matches!(n, 20 | 32) {
            return Err(format!("record {at}: preimage length {n}, not 20 or 32"));
        }
        input
            .read_exact(&mut buf[..n])
            .map_err(|_| format!("record {at}: truncated"))?;
        let pre = &buf[..n];
        let h = alloy_primitives::keccak256(pre);
        match w
            .get(T::Preimages, h.as_slice())
            .map_err(|e| e.to_string())?
        {
            Some(v) if v == pre => c.duplicates += 1,
            Some(_) => {
                return Err(format!(
                    "Preimages row {h} holds another value: damaged datadir"
                ));
            }
            None => {
                w.put(T::Preimages, h.as_slice(), pre)
                    .map_err(|e| e.to_string())?;
                c.written += 1;
                batch += 1;
            }
        }
        at += 1;
        if batch >= 10_000 {
            w.commit().map_err(|e| e.to_string())?;
            w = env.write().map_err(|e| e.to_string())?;
            batch = 0;
        }
    }
    w.commit().map_err(|e| e.to_string())?;
    Ok(c)
}

fn preimages_cmd(s: &ArgMatches) -> ExitCode {
    let datadir = |m: &ArgMatches| {
        m.get_one::<String>("datadir")
            .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from)
            .join("xone")
    };
    let r = match s.subcommand() {
        Some(("export", m)) => {
            let file = m.get_one::<String>("out").expect("required");
            fs::File::create(file)
                .map_err(|e| format!("{file}: {e}"))
                .and_then(|f| {
                    let mut w = std::io::BufWriter::new(f);
                    let c = export_preimages(&datadir(m), &mut w)?;
                    w.flush().map_err(|e| e.to_string())?;
                    Ok(format!("exported {} preimages to {file}", c.written))
                })
        }
        Some(("import", m)) => {
            let file = m.get_one::<String>("in").expect("required");
            fs::File::open(file)
                .map_err(|e| format!("{file}: {e}"))
                .and_then(|f| import_preimages(&datadir(m), &mut std::io::BufReader::new(f)))
                .map(|c| {
                    format!(
                        "imported {} preimages ({} already present)",
                        c.written, c.duplicates
                    )
                })
        }
        _ => Err("a subcommand is required".into()),
    };
    match r {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db preimages: {e}")),
    }
}

fn parse_hex(s: &str) -> Result<Vec<u8>, String> {
    let s = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if s.is_empty() {
        return Ok(Vec::new());
    }
    alloy_primitives::hex::decode(s).map_err(|e| format!("hex: {e}"))
}

fn hex_of(b: &[u8]) -> String {
    format!("0x{}", alloy_primitives::hex::encode(b))
}

fn store_path(s: &ArgMatches) -> PathBuf {
    s.get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from)
        .join("xone")
}

fn open_ro(store: &Path) -> Result<Env, String> {
    let path = store.join("chain.mdbx");
    if !path.exists() {
        return Err(format!("{}: no chain database", path.display()));
    }
    open_chain_ro(&path)
}

/// Read-only open of `chain.mdbx` after refusing a schema this build does not read. A marker
/// that is malformed is not refused here, so `db get Meta schema` can still show it.
fn open_chain_ro(path: &Path) -> Result<Env, String> {
    mdbx::refuse_newer_schema_read_only(path)?;
    Env::open_read_only(path).map_err(|e| format!("{}: {e}", path.display()))
}

const CHECKSUM_PAGE: usize = 1024;

/// Fold `key` and `value` into `acc` (keccak256 of length-prefixed key, value, then acc).
fn fold_row(acc: &mut [u8; 32], key: &[u8], value: &[u8]) {
    let mut buf = Vec::with_capacity(16 + key.len() + value.len() + 32);
    buf.extend_from_slice(&(key.len() as u64).to_be_bytes());
    buf.extend_from_slice(key);
    buf.extend_from_slice(&(value.len() as u64).to_be_bytes());
    buf.extend_from_slice(value);
    buf.extend_from_slice(acc);
    *acc = *alloy_primitives::keccak256(&buf);
}

struct Checksum {
    table: String,
    rows: u64,
    from: Option<Vec<u8>>,
    to: Option<Vec<u8>>,
    keccak256: [u8; 32],
    committed: Option<String>,
    committed_block: Option<u64>,
    truncated: bool,
}

fn checksum_table(
    rd: &mdbx::Rd<'_>,
    table: T,
    from: &[u8],
    to: Option<&[u8]>,
    limit: Option<u64>,
) -> Result<Checksum, String> {
    let committed = rd.get(T::Meta, b"committed").map_err(|e| e.to_string())?;
    let committed_block = committed
        .as_deref()
        .and_then(xone_sync::mdbx::codec::dec_link)
        .map(|l| l.number);
    let committed = committed.as_deref().map(hex_of);
    let mut acc = [0u8; 32];
    let mut n = 0u64;
    let mut first = None;
    let mut last = None;
    let mut at = from.to_vec();
    let mut truncated = false;
    loop {
        let page = rd
            .range_limit(table, &at, to, CHECKSUM_PAGE)
            .map_err(|e| e.to_string())?;
        if page.is_empty() {
            break;
        }
        for (k, v) in &page {
            if limit.is_some_and(|l| n >= l) {
                truncated = true;
                break;
            }
            if table == T::HashedStorages && v.len() < 32 {
                // the same slot value in either form folds the same
                let mut w = vec![0u8; 32 - v.len()];
                w.extend_from_slice(v);
                fold_row(&mut acc, k, &w);
            } else {
                fold_row(&mut acc, k, v);
            }
            if first.is_none() {
                first = Some(k.clone());
            }
            last = Some(k.clone());
            n += 1;
        }
        if truncated || page.len() < CHECKSUM_PAGE {
            break;
        }
        at = [page.last().unwrap().0.as_slice(), &[0]].concat();
    }
    Ok(Checksum {
        table: table.name().to_owned(),
        rows: n,
        from: first,
        to: last,
        keccak256: acc,
        committed,
        committed_block,
        truncated,
    })
}

fn checksum_cmd(s: &ArgMatches) -> ExitCode {
    match checksum_run(s) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db checksum: {e}")),
    }
}

fn checksum_run(s: &ArgMatches) -> Result<String, String> {
    let table = s.get_one::<String>("table").ok_or("--table is required")?;
    let t = T::from_name(table).ok_or_else(|| format!("unknown table {table}"))?;
    let from = s
        .get_one::<String>("from")
        .map(|p| parse_hex(p))
        .transpose()?
        .unwrap_or_default();
    let to = s
        .get_one::<String>("to")
        .map(|p| parse_hex(p))
        .transpose()?;
    let limit = s
        .get_one::<String>("limit")
        .map(|v| v.parse::<u64>().map_err(|_| "--limit: not a number"))
        .transpose()?;
    let env = open_ro(&store_path(s))?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let c = checksum_table(&rd, t, &from, to.as_deref(), limit)?;
    Ok(serde_json::json!({
        "table": c.table,
        "rows": c.rows,
        "from": c.from.as_deref().map(hex_of),
        "to": c.to.as_deref().map(hex_of),
        "keccak256": hex_of(&c.keccak256),
        "committed": c.committed,
        "committed_block": c.committed_block,
        "truncated": c.truncated,
    })
    .to_string())
}

/// `xone db inspect --datadir <dir> --table <name> [--prefix 0x..] [--limit n]`
fn inspect_cmd(s: &ArgMatches) -> ExitCode {
    match inspect_run(s) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(format!("db inspect: {e}")),
    }
}

fn inspect_run(s: &ArgMatches) -> Result<(), String> {
    let table = s.get_one::<String>("table").ok_or("--table is required")?;
    if T::from_name(table).is_none() {
        return Err(format!("unknown table {table}"));
    }
    let prefix = s
        .get_one::<String>("prefix")
        .map(|p| parse_hex(p))
        .transpose()?
        .unwrap_or_default();
    let limit = s
        .get_one::<String>("limit")
        .map(|v| v.parse::<usize>().map_err(|_| "--limit: not a number"))
        .transpose()?
        .unwrap_or(100);
    let env = open_ro(&store_path(s))?;
    let rows = mdbx::inspect(&env, table, &prefix, limit).map_err(|e| e.to_string())?;
    for (k, v) in &rows {
        println!("{}\t{}", hex_of(k), hex_of(v));
    }
    eprintln!("{} row(s)", rows.len());
    Ok(())
}

/// `xone db get --datadir <dir> --table <name> --key 0x..`
fn get_cmd(s: &ArgMatches) -> ExitCode {
    match get_run(s) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(format!("db get: {e}")),
    }
}

fn get_run(s: &ArgMatches) -> Result<(), String> {
    let table = s.get_one::<String>("table").ok_or("--table is required")?;
    let t = T::from_name(table).ok_or_else(|| format!("unknown table {table}"))?;
    let key = parse_hex(s.get_one::<String>("key").ok_or("--key is required")?)?;
    let env = open_ro(&store_path(s))?;
    let rd = env.read().map_err(|e| e.to_string())?;
    match rd.get(t, &key).map_err(|e| e.to_string())? {
        Some(v) => {
            println!("{}", hex_of(&v));
            Ok(())
        }
        None => Err("not found".into()),
    }
}

/// `xone db compact-history --datadir <dir>`: freeze closed XSEG chunks.
fn compact_history_cmd(s: &ArgMatches) -> ExitCode {
    match compact_history_run(s) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db compact-history: {e}")),
    }
}

fn compact_history_run(s: &ArgMatches) -> Result<String, String> {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let cfg = xone_node::Config {
        datadir,
        ..xone_node::Config::default()
    };
    let core = super::datadir(&cfg)?;
    let n = core.freeze_history().map_err(|e| e.to_string())?;
    Ok(format!("froze {n} closed segment chunk(s)"))
}

/// `xone db compact-code --datadir <dir>`: compress large Bytecodes rows.
fn compact_code_cmd(s: &ArgMatches) -> ExitCode {
    match compact_code_run(s) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db compact-code: {e}")),
    }
}

fn compact_code_run(s: &ArgMatches) -> Result<String, String> {
    use xone_sync::mdbx::coderec;
    let store = store_path(s);
    let src = store.join("chain.mdbx");
    if !src.exists() {
        return Err(format!("{}: no chain database", src.display()));
    }
    let _lock = xone_db::segments::OsDir::open(&store).map_err(|e| {
        format!(
            "{}: {e} (is the node running? compact-code needs the node stopped)",
            store.display()
        )
    })?;
    mdbx::refuse_newer_schema(&src)?;
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&src, &names).map_err(|e| format!("{}: {e}", src.display()))?;
    let mut total = coderec::ConvertReport::default();
    let mut from = Vec::<u8>::new();
    let page_sz = 10_000usize;
    loop {
        let tx = env.write().map_err(|e| e.to_string())?;
        let raw = tx
            .range_limit(T::Bytecodes, &from, None, page_sz)
            .map_err(|e| e.to_string())?;
        if raw.is_empty() {
            break;
        }
        let n = raw.len();
        let last = raw.last().map(|(k, _)| k.clone()).unwrap_or_default();
        let page: Vec<(alloy_primitives::B256, Vec<u8>)> = raw
            .into_iter()
            .filter_map(|(k, v)| Some((alloy_primitives::B256::try_from(k.as_slice()).ok()?, v)))
            .collect();
        let r = coderec::convert_rows(page, page_sz, |h, row| {
            let _ = tx.put(T::Bytecodes, h.as_slice(), &row);
        });
        tx.commit().map_err(|e| e.to_string())?;
        total.converted += r.converted;
        total.unchanged += r.unchanged;
        total.damaged += r.damaged;
        total.bytes_before += r.bytes_before;
        total.bytes_after += r.bytes_after;
        total.consumed += r.consumed;
        from = [last.as_slice(), &[0]].concat();
        if n < page_sz {
            break;
        }
    }
    Ok(format!(
        "converted {} row(s), left {}, damaged {}; bytes {} -> {}",
        total.converted, total.unchanged, total.damaged, total.bytes_before, total.bytes_after
    ))
}

/// `xone db recover --datadir <dir>`: let MDBX finish its recovery after an unclean stop, so the
/// read-only commands open chain.mdbx again. Takes the datadir lock; no sync, no replay.
fn recover_cmd(s: &ArgMatches) -> ExitCode {
    match recover_run(s) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db recover: {e}")),
    }
}

fn recover_run(s: &ArgMatches) -> Result<String, String> {
    let store = store_path(s);
    let src = store.join("chain.mdbx");
    if !src.join("mdbx.dat").exists() {
        return Err(format!("{}: no chain database", src.display()));
    }
    let len = std::fs::metadata(src.join("mdbx.dat"))
        .map_err(|e| format!("{}: {e}", src.display()))?
        .len();
    let g = recover_geometry(len);
    // the RW open and the lock files need writable space: on a full filesystem MDBX dies of SIGBUS
    let (_, free) = xone_node::diskguard::space(&store)
        .map_err(|e| format!("{}: reading free space: {e}", store.display()))?;
    let need = u64::try_from(g.growth_step).unwrap_or(u64::MAX);
    if free < need {
        return Err(format!(
            "{}: {free} bytes free, recover needs at least {need}: free some space first",
            store.display()
        ));
    }
    let _lock = xone_db::segments::OsDir::open(&store).map_err(|e| {
        let hint = if e.kind() == std::io::ErrorKind::WouldBlock {
            " (is the node running? recover needs the node stopped)"
        } else {
            ""
        };
        format!("{}: {e}{hint}", store.display())
    })?;
    // a readable newer schema is refused; a damaged file still goes to recover
    mdbx::refuse_newer_schema_if_readable(&src)?;
    mdbx::recover(&src, g).map_err(|e| format!("{}: {e}", src.display()))?;
    let env = open_ro(&store)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let head = rd
        .get(T::Meta, xone_db::MANIFEST_KEY)
        .map_err(|e| e.to_string())?
        .and_then(|b| xone_db::Manifest::decode(&b).ok())
        .map_or_else(
            || "no manifest".to_string(),
            |m| format!("head {} {}", m.head_number, m.head_hash),
        );
    Ok(format!(
        "{}: recovered to the last commit MDBX kept ({head})",
        src.display()
    ))
}

/// The geometry `db recover` opens with: the node's default, with the maximum raised to fit a
/// larger `mdbx.dat` (rounded up to the growth step). A non-default `--db.max-size` or
/// `--db.growth-step` is re-applied by the node on its next start.
fn recover_geometry(dat_len: u64) -> mdbx::Geometry {
    let g = mdbx::Geometry::default();
    let step = u64::try_from(g.growth_step).unwrap_or(u64::MAX);
    let fit = usize::try_from(dat_len.div_ceil(step).saturating_mul(step)).unwrap_or(usize::MAX);
    mdbx::Geometry {
        max_size: g.max_size.max(fit),
        ..g
    }
}

/// `xone db compact --datadir <dir>`: rewrite chain.mdbx without free pages. Takes the datadir lock.
fn compact_cmd(s: &ArgMatches) -> ExitCode {
    match compact_run(s) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db compact: {e}")),
    }
}

fn compact_run(s: &ArgMatches) -> Result<String, String> {
    let store = store_path(s);
    if s.get_flag("if-due") {
        let interval = s
            .get_one::<String>("interval")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(xone_node::autocompact::DEFAULT_INTERVAL_SECS);
        if !xone_node::autocompact::is_due(&store, interval) {
            return Ok("compaction is not due".into());
        }
    }
    let src = store.join("chain.mdbx");
    if !src.exists() {
        return Err(format!("{}: no chain database", src.display()));
    }
    // exclusive: a running node holds this lock
    let _lock = xone_db::segments::OsDir::open(&store).map_err(|e| {
        format!(
            "{}: {e} (is the node running? compact needs the node stopped)",
            store.display()
        )
    })?;
    xone_node::autocompact::run(&store, s.get_flag("keep-old"))
}

/// Tables the node refills or does not need: `db clear` accepts only these.
const CLEARABLE: [T; 6] = [
    T::CodeAnalysis,
    T::LogIndex,
    T::SelectiveReceipts,
    T::TxStateHist,
    T::Witnesses,
    T::Rewards,
];

/// `xone db clear <table> --yes --datadir <dir>`: empty one optional table.
fn clear_cmd(s: &ArgMatches) -> ExitCode {
    let table = s.get_one::<String>("table").map_or("", String::as_str);
    match clear_run(&store_path(s), table, s.get_flag("yes")) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db clear: {e}")),
    }
}

fn clear_run(store: &Path, table: &str, yes: bool) -> Result<String, String> {
    let t = T::from_name(table)
        .filter(|t| CLEARABLE.contains(t))
        .ok_or_else(|| {
            let ok: Vec<&str> = CLEARABLE.iter().map(|t| t.name()).collect();
            format!("{table:?} cannot be cleared; allowed: {}", ok.join(", "))
        })?;
    let src = store.join("chain.mdbx");
    if !src.exists() {
        return Err(format!("{}: no chain database", src.display()));
    }
    // exclusive: a running node holds this lock
    let _lock = xone_db::segments::OsDir::open(store).map_err(|e| {
        format!(
            "{}: {e} (is the node running? clear needs the node stopped)",
            store.display()
        )
    })?;
    mdbx::refuse_newer_schema(&src)?;
    let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&src, &names).map_err(|e| format!("{}: {e}", src.display()))?;
    let rows = env
        .read()
        .and_then(|r| r.entries(t))
        .map_err(|e| e.to_string())?;
    if !yes {
        return Err(format!(
            "would clear {rows} row(s) of {}; pass --yes to do it",
            t.name()
        ));
    }
    let w = env.write().map_err(|e| e.to_string())?;
    if t == T::LogIndex {
        // with its coverage row, and a rebuild on the next start
        xone_sync::mdbx::clear_log_index(&w)
    } else {
        w.clear(t)
    }
    .map_err(|e| e.to_string())?;
    w.commit().map_err(|e| e.to_string())?;
    Ok(format!("cleared {rows} row(s) of {}", t.name()))
}

/// The chain data under `<datadir>/xone` that `db drop --chain-data` removes. Anything not named
/// here stays: the signer safety record, key-manager state, evidence, `LOCK`, and the keystore,
/// node key, config and chain marker outside `xone/`.
const CHAIN_DATA: [&str; 11] = [
    "chain.mdbx",
    "chain.mdbx.compact",
    "chain.mdbx.old",
    "compact-work",
    "static",
    xone_db::segments::ID_FILE,
    "journal",
    "quarantine",
    "state",
    "otsindex",
    "tracestore",
];

/// `xone db drop --chain-data --yes --datadir <dir>`: remove the chain data, keep keys and config.
fn drop_cmd(s: &ArgMatches) -> ExitCode {
    // clap requires --chain-data, the only drop there is
    match drop_run(&store_path(s), s.get_flag("yes")) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db drop: {e}")),
    }
}

fn drop_run(store: &Path, yes: bool) -> Result<String, String> {
    let moved = store.join(xone_db::segments::STATIC_PATH_FILE);
    if moved.exists() {
        return Err(format!(
            "{}: the segment tree is outside the datadir (--datadir.ancient); remove it by hand",
            moved.display()
        ));
    }
    if !store.exists() {
        return Err(format!("{}: no chain data", store.display()));
    }
    // exclusive: a running node holds this lock
    let lock = xone_db::segments::OsDir::open(store).map_err(|e| {
        format!(
            "{}: {e} (is the node running? drop needs the node stopped)",
            store.display()
        )
    })?;
    let found: Vec<PathBuf> = CHAIN_DATA
        .iter()
        .map(|n| store.join(n))
        .filter(|p| p.symlink_metadata().is_ok())
        .collect();
    let list = found
        .iter()
        .map(|p| p.display().to_string())
        .collect::<Vec<_>>()
        .join("\n  ");
    if !yes {
        return Err(format!("would remove:\n  {list}\npass --yes to do it"));
    }
    for p in &found {
        let r = if p.is_dir() && !p.is_symlink() {
            fs::remove_dir_all(p)
        } else {
            fs::remove_file(p)
        };
        r.map_err(|e| format!("{}: {e}", p.display()))?;
    }
    drop(lock);
    Ok(format!("removed:\n  {list}"))
}

fn be_u64(b: &[u8]) -> Option<u64> {
    let b: [u8; 8] = b.try_into().ok()?;
    Some(u64::from_be_bytes(b))
}

fn copy_identity(
    store: &Path,
) -> Result<
    (
        u64,
        alloy_primitives::B256,
        u64,
        alloy_primitives::B256,
        u32,
    ),
    String,
> {
    let env = open_ro(store)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    copy_identity_rd(&rd)
}

#[allow(clippy::type_complexity)]
fn copy_identity_rd(
    rd: &xone_db::mdbx::Rd<'_>,
) -> Result<
    (
        u64,
        alloy_primitives::B256,
        u64,
        alloy_primitives::B256,
        u32,
    ),
    String,
> {
    use alloy_primitives::B256;
    let genesis = rd
        .get(T::CanonicalHeaders, &0u64.to_be_bytes())
        .map_err(|e| e.to_string())?
        .and_then(|v| (v.len() == 32).then(|| B256::from_slice(&v)))
        .ok_or_else(|| "no genesis canonical header in the copy source".to_string())?;
    let (head, head_hash) = rd
        .last(T::CanonicalHeaders)
        .map_err(|e| e.to_string())?
        .and_then(|(k, v)| {
            let n = be_u64(&k)?;
            (v.len() == 32).then(|| (n, B256::from_slice(&v)))
        })
        .ok_or_else(|| "no head canonical header in the copy source".to_string())?;
    let schema = rd
        .get(T::Meta, b"schema")
        .map_err(|e| e.to_string())?
        .and_then(|v| {
            v.get(..8)
                .and_then(|b| b.try_into().ok())
                .map(u64::from_le_bytes)
                .map(|n| n as u32)
        })
        .unwrap_or(0);
    Ok((0, genesis, head, head_hash, schema))
}

fn copy_one(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(p) = dst.parent() {
        fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
    }
    fs::copy(src, dst).map_err(|e| format!("{} -> {}: {e}", src.display(), dst.display()))?;
    Ok(())
}

fn copy_run(s: &ArgMatches) -> Result<String, String> {
    use xone_db::copymanifest;
    let src_store = store_path(s);
    if !src_store.join("chain.mdbx").exists() {
        return Err(format!(
            "{}: no chain database",
            src_store.join("chain.mdbx").display()
        ));
    }
    // a schema this build does not read is not copied, and nothing is created for it
    mdbx::refuse_newer_schema(&src_store.join("chain.mdbx"))?;
    let online = s.get_flag("online");
    let _lock = if online {
        None
    } else {
        Some(xone_db::segments::OsDir::open(&src_store).map_err(|e| {
            format!(
                "{}: {e} (is the node running? copy needs the node stopped, or --online)",
                src_store.display()
            )
        })?)
    };
    let dest_root = PathBuf::from(
        s.get_one::<String>("to")
            .ok_or_else(|| "missing --to".to_string())?,
    );
    let dest = dest_root.join("xone");
    if dest.exists() {
        let empty = fs::read_dir(&dest)
            .map_err(|e| format!("{}: {e}", dest.display()))?
            .next()
            .is_none();
        if !empty {
            return Err(format!("{} is not empty", dest.display()));
        }
    } else {
        fs::create_dir_all(&dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    }
    let chain_id = s
        .get_one::<String>("chain-id")
        .map(|x| x.parse::<u64>().map_err(|e| format!("--chain-id: {e}")))
        .transpose()?
        .unwrap_or(0);
    if online {
        return copy_online(&src_store, &dest, &dest_root, chain_id);
    }
    let (_, genesis, head, head_hash, schema) = copy_identity(&src_store)?;
    // compact chain.mdbx for a coherent, lock-free dest environment
    let src_db = src_store.join("chain.mdbx");
    let dst_db = dest.join("chain.mdbx");
    if dst_db.exists() {
        let _ = fs::remove_dir_all(&dst_db);
        let _ = fs::remove_file(&dst_db);
    }
    mdbx::compact(&src_db, &dst_db).map_err(|e| e.to_string())?;
    // copy every other non-custody file
    for name in copymanifest::list_files(&src_store).map_err(|e| e.to_string())? {
        if name == "chain.mdbx" || name.starts_with("chain.mdbx/") {
            continue;
        }
        copy_one(&src_store.join(&name), &dest.join(&name))?;
    }
    let m = copymanifest::manifest_of(&dest, chain_id, genesis, head, head_hash, schema)
        .map_err(|e| e.to_string())?;
    copymanifest::write_manifest(&dest, &m).map_err(|e| e.to_string())?;
    Ok(format!(
        "copied {} file(s) to {} (head {head}, schema {schema}); destination has no custody keys and can be opened as a follower",
        m.files.len(),
        dest_root.display()
    ))
}

/// `db copy --online`: a hot copy beside a running node. One read transaction of
/// chain.mdbx (read-only, no lock) fixes the copy point: the database is compacted from it, and
/// its manifest bounds the segment files, so only closed files and the active file cut to the
/// manifest length are copied; files the node starts after that point and the commit journal are
/// left out. The copy opens at the manifest's head.
fn copy_online(src: &Path, dest: &Path, dest_root: &Path, chain_id: u64) -> Result<String, String> {
    use xone_db::{copymanifest, segments as sg};
    let env = open_ro(src)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let (_, genesis, _, _, schema) = copy_identity_rd(&rd)?;
    let m = rd
        .get(T::Meta, xone_db::MANIFEST_KEY)
        .map_err(|e| e.to_string())?
        .and_then(|b| xone_db::Manifest::decode(&b).ok())
        .ok_or("no manifest in chain.mdbx")?;
    let static_root = sg::static_root_of(src).map_err(|e| e.to_string())?;
    if static_root != src.join("static") {
        return Err(format!(
            "segments live outside the datadir ({}): --online copies <datadir>/xone only",
            static_root.display()
        ));
    }
    mdbx::compact_from(&rd, &dest.join("chain.mdbx")).map_err(|e| e.to_string())?;
    let names = copymanifest::list_files(src).map_err(|e| e.to_string())?;
    // per segment: the chunk holding the manifest's last block, and its committed length
    let active: Vec<(String, Option<(u64, u64)>)> = m
        .entries
        .iter()
        .map(|e| {
            let dir = format!("{}/", sg::seg_dir(e.segment));
            let first = names
                .iter()
                .filter_map(|n| {
                    n.strip_prefix(&dir)?
                        .strip_suffix(".seg")?
                        .parse::<u64>()
                        .ok()
                })
                .filter(|f| e.len > 0 && *f <= e.last_block)
                .max();
            (dir, first.map(|f| (f, e.len)))
        })
        .collect();
    let (mut whole, mut cut, mut left) = (0usize, 0usize, 0usize);
    for name in &names {
        if name == "chain.mdbx" || name.starts_with("chain.mdbx/") || name.starts_with("journal/") {
            continue;
        }
        let seg = active.iter().find_map(|(dir, a)| {
            let f = name
                .strip_prefix(dir.as_str())?
                .strip_suffix(".seg")?
                .parse::<u64>()
                .ok()?;
            Some((f, *a))
        });
        match seg {
            None => copy_one(&src.join(name), &dest.join(name))?,
            Some((f, Some((af, _)))) if f < af => {
                copy_one(&src.join(name), &dest.join(name))?;
                whole += 1;
            }
            Some((f, Some((af, len)))) if f == af => {
                copy_one(&src.join(name), &dest.join(name))?;
                fs::OpenOptions::new()
                    .write(true)
                    .open(dest.join(name))
                    .and_then(|f| f.set_len(len))
                    .map_err(|e| format!("{name}: {e}"))?;
                cut += 1;
            }
            Some(_) => left += 1,
        }
    }
    drop(rd);
    let cm = copymanifest::manifest_of(dest, chain_id, genesis, m.head_number, m.head_hash, schema)
        .map_err(|e| e.to_string())?;
    copymanifest::write_manifest(dest, &cm).map_err(|e| e.to_string())?;
    Ok(format!(
        "copied {} file(s) to {} online at head {} (schema {schema}): {whole} closed segment file(s), {cut} active cut to the manifest, {left} newer left out; no custody keys",
        cm.files.len(),
        dest_root.display(),
        m.head_number
    ))
}

fn copy_cmd(s: &ArgMatches) -> ExitCode {
    match copy_run(s) {
        Ok(m) => {
            println!("{m}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db copy: {e}")),
    }
}

fn verify_copy_run(s: &ArgMatches) -> Result<String, String> {
    use xone_db::copymanifest;
    let store = store_path(s);
    let m = copymanifest::verify_dir(&store).map_err(|e| e.to_string())?;
    Ok(format!(
        "copy ok: {} file(s), head {}, genesis 0x{}",
        m.files.len(),
        m.head,
        alloy_primitives::hex::encode(m.genesis)
    ))
}

/// `db backup --from <copy> --to <adapter.toml> [--part-mb n]`.
fn backup_cmd(s: &ArgMatches) -> ExitCode {
    let run = || -> Result<String, String> {
        let get = |k: &str| s.get_one::<String>(k).map_or("", String::as_str);
        let a = super::db_backup::Adapter::load(Path::new(get("to")))?;
        let mb: usize = s.get_one::<String>("part-mb").map_or(Ok(64), |v| {
            v.parse().map_err(|_| "--part-mb: not a number".to_owned())
        })?;
        if mb == 0 || mb > 4096 {
            return Err("--part-mb: 1 to 4096".into());
        }
        // a new private directory; an existing one (left by someone else) is refused
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.subsec_nanos());
        let tmp =
            std::env::temp_dir().join(format!("xone-db-backup-{}-{nanos:09}", std::process::id()));
        let mut dir = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
        dir.create(&tmp)
            .map_err(|e| format!("{}: {e}", tmp.display()))?;
        let (files, sent, skipped) =
            super::db_backup::backup(Path::new(get("from")), &a, mb << 20, &tmp)?;
        Ok(format!(
            "backup done: {files} files, {sent} parts sent, {skipped} parts already stored"
        ))
    };
    match run() {
        Ok(m) => {
            println!("{m}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db backup: {e}")),
    }
}

/// `db restore --from <adapter.toml> --to <dir>`.
fn restore_cmd(s: &ArgMatches) -> ExitCode {
    let run = || -> Result<String, String> {
        let get = |k: &str| s.get_one::<String>(k).map_or("", String::as_str);
        let a = super::db_backup::Adapter::load(Path::new(get("from")))?;
        let n = super::db_backup::restore(&a, Path::new(get("to")))?;
        Ok(format!(
            "restore done: {n} files, copy verified; start a follower with --datadir {}",
            get("to")
        ))
    };
    match run() {
        Ok(m) => {
            println!("{m}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db restore: {e}")),
    }
}

fn verify_copy_cmd(s: &ArgMatches) -> ExitCode {
    match verify_copy_run(s) {
        Ok(m) => {
            println!("{m}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db verify-copy: {e}")),
    }
}

fn analyze_code_cmd(s: &ArgMatches) -> ExitCode {
    match analyze_code_run(s) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db analyze-code: {e}")),
    }
}

/// Deprecated: the node never read the stored jumpdest analysis, so there is nothing to
/// write. The command keeps its checks (chain database present, node stopped, schema this build
/// reads) and then writes nothing; old `CodeAnalysis` rows stay and are ignored.
fn analyze_code_run(s: &ArgMatches) -> Result<String, String> {
    let store = store_path(s);
    let src = store.join("chain.mdbx");
    if !src.exists() {
        return Err(format!("{}: no chain database", src.display()));
    }
    let _lock = xone_db::segments::OsDir::open(&store).map_err(|e| {
        format!(
            "{}: {e} (is the node running? analyze-code needs the node stopped)",
            store.display()
        )
    })?;
    mdbx::refuse_newer_schema(&src)?;
    eprintln!(
        "xone db analyze-code is deprecated and does nothing: the node analyses code when it loads it and never read the stored analysis"
    );
    Ok("analyzed code: nothing to do".to_owned())
}

/// `xone db metadata`: what a datadir holds, read-only (works while the node runs).
/// Every value the datadir does not record is `null` in JSON and `unknown` in text.
pub fn metadata(datadir: &Path) -> Result<serde_json::Value, String> {
    use serde_json::{json, Value};
    let store = datadir.join("xone");
    let marker: Option<Value> = fs::read(datadir.join(xone_node::datadir::MARKER))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok());
    let chain_id = marker.as_ref().and_then(|m| m["chain_id"].as_u64());
    let network = chain_id.map(|c| match c {
        1 => "ethereum mainnet",
        11_155_111 => "sepolia",
        560_048 => "hoodi",
        50 => "xdc mainnet",
        51 => "apothem",
        _ => "custom",
    });
    let env = open_ro(&store)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let meta = |k: &[u8]| rd.get(T::Meta, k).ok().flatten();
    let le8 = |b: Vec<u8>| {
        <[u8; 8]>::try_from(b.as_slice())
            .ok()
            .map(u64::from_le_bytes)
    };
    let be8 = |b: Vec<u8>| {
        <[u8; 8]>::try_from(b.as_slice())
            .ok()
            .map(u64::from_be_bytes)
    };
    let committed = meta(b"committed").and_then(|b| xone_sync::mdbx::codec::dec_link(&b));
    let manifest = meta(xone_db::MANIFEST_KEY).and_then(|b| xone_db::Manifest::decode(&b).ok());
    let hash32 = |b: Vec<u8>| (b.len() == 32).then(|| format!("0x{}", hex_of(&b)));
    let segments: Value = manifest.as_ref().map_or(Value::Null, |m| {
        m.entries
            .iter()
            .map(|e| {
                (
                    format!("{:?}", e.segment).to_lowercase(),
                    if e.len > 0 {
                        json!({"first": e.first_block, "last": e.last_block})
                    } else {
                        Value::Null
                    },
                )
            })
            .collect::<serde_json::Map<_, _>>()
            .into()
    });
    // read from the open transaction: a second Env on the same file in one process is refused
    let stages: serde_json::Map<String, Value> = xone_sync::store::Stage::ALL
        .iter()
        .map(|st| {
            let v = rd
                .get(T::Stages, st.name().as_bytes())
                .ok()
                .flatten()
                .and_then(be8);
            (st.name().to_owned(), json!(v))
        })
        .collect();
    let gcmode = meta(b"gcmode");
    Ok(json!({
        "datadir": datadir.display().to_string(),
        "chain_id": chain_id,
        "network": network,
        "genesis_hash": marker.as_ref().and_then(|m| m["genesis_hash"].as_str().map(str::to_owned)),
        "schema": meta(b"schema").and_then(le8),
        "head": manifest.as_ref().map(|m| json!({"number": m.head_number, "hash": m.head_hash.to_string()})),
        "committed": committed.map(|l| json!({"number": l.number, "hash": l.hash.to_string()})),
        "finalized_hash": meta(b"engine-finalized").and_then(hash32),
        "safe_hash": meta(b"engine-safe").and_then(hash32),
        "stages": stages,
        "gcmode": if gcmode.as_deref() == Some(b"archive") { "archive" } else if committed.is_some() || manifest.is_some() { "full" } else { "unknown" },
        "state_history": meta(b"state_history").and_then(be8),
        "tx_index_floor": meta(b"tx_pruned_to").and_then(be8),
        "segments": segments,
        "static_dir": fs::canonicalize(store.join("static")).ok().map(|p| p.display().to_string()),
    }))
}

/// The text form of [`metadata`]: `key: value` lines, nested objects dotted, `unknown` for null.
pub fn metadata_text(v: &serde_json::Value) -> String {
    fn walk(o: &mut String, prefix: &str, v: &serde_json::Value) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    let key = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    walk(o, &key, x);
                }
            }
            serde_json::Value::Null => {
                let _ = writeln!(o, "{prefix}: unknown");
            }
            serde_json::Value::String(s) => {
                let _ = writeln!(o, "{prefix}: {s}");
            }
            x => {
                let _ = writeln!(o, "{prefix}: {x}");
            }
        }
    }
    let mut o = String::new();
    walk(&mut o, "", v);
    o
}

/// `xone db segments ls|verify`: every frozen history file with its first and last block,
/// size and format version; `verify` reads each frame, checks its CRC-32C and that each header
/// hashes to the canonical hash in chain.mdbx. Read-only and lock-free (works while the node
/// runs). Returns the report and whether every file is whole.
pub fn segments(datadir: &Path, verify: bool) -> Result<(serde_json::Value, bool), String> {
    use serde_json::json;
    use xone_db::{segments as sg, Segment};
    let store = datadir.join("xone");
    let root = sg::static_root_of(&store).map_err(|e| e.to_string())?;
    let env = if verify { Some(open_ro(&store)?) } else { None };
    let rd = env
        .as_ref()
        .map(Env::read)
        .transpose()
        .map_err(|e| e.to_string())?;
    let (mut files, mut whole, mut frames) = (vec![], true, 0u64);
    for s in Segment::ALL {
        let name = sg::seg_dir(s).trim_start_matches("static/");
        let mut paths: Vec<PathBuf> = match fs::read_dir(root.join(name)) {
            Ok(d) => d
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.extension().is_some_and(|x| x == "seg"))
                .collect(),
            Err(_) => continue,
        };
        paths.sort();
        let active = paths.len().saturating_sub(1);
        for (i, p) in paths.iter().enumerate() {
            let c = sg::check_file(p, verify, |n, payload| {
                if s != Segment::Headers {
                    return None;
                }
                let want = rd
                    .as_ref()?
                    .get(T::CanonicalHeaders, &n.to_be_bytes())
                    .ok()
                    .flatten()?;
                let Some(h) = xone_sync::mdbx::codec::dec_header(payload) else {
                    return Some(format!("block {n}: the header does not decode"));
                };
                (h.hash().as_slice() != want.as_slice()).then(|| {
                    format!(
                        "block {n}: header hash {} is not the canonical {}",
                        hex_of(h.hash().as_slice()),
                        hex_of(&want)
                    )
                })
            })
            .map_err(|e| format!("{}: {e}", p.display()))?;
            let mut bad = c.bad.as_ref().map(|(o, w)| format!("offset {o}: {w}"));
            if bad.is_none() && verify && c.tail > 0 && i != active {
                bad = Some(format!("torn tail of {} bytes in a closed file", c.tail));
            }
            whole &= bad.is_none();
            frames += c.frames;
            files.push(json!({
                "segment": name,
                "file": p.display().to_string(),
                "version": c.chunk_first.map(|_| xone_db::FORMAT_VERSION),
                "chunk_first": c.chunk_first,
                "first": c.first,
                "last": c.last,
                "frames": c.frames,
                "size": c.size,
                "tail": c.tail,
                "active": i == active,
                "bad": bad,
            }));
        }
    }
    Ok((
        json!({"root": root.display().to_string(), "verified": verify, "frames": frames, "whole": whole, "files": files}),
        whole,
    ))
}

fn segments_cmd(s: &ArgMatches) -> ExitCode {
    let Some((op, a)) = s.subcommand() else {
        eprintln!("xone db segments: ls or verify");
        return ExitCode::from(2);
    };
    let datadir = a
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let (v, whole) = match segments(&datadir, op == "verify") {
        Ok(r) => r,
        Err(e) => {
            eprintln!("xone db segments {op}: {e}");
            return ExitCode::FAILURE;
        }
    };
    if a.get_flag("json") {
        println!("{v}");
    } else {
        let opt =
            |x: &serde_json::Value| x.as_u64().map_or_else(|| "-".to_owned(), |n| n.to_string());
        println!(
            "{:<9} {:>12} {:>12} {:>9} {:>12} {:>3}  file",
            "segment", "first", "last", "frames", "bytes", "ver"
        );
        for f in v["files"].as_array().into_iter().flatten() {
            println!(
                "{:<9} {:>12} {:>12} {:>9} {:>12} {:>3}  {}{}{}",
                f["segment"].as_str().unwrap_or_default(),
                opt(&f["first"]),
                opt(&f["last"]),
                opt(&f["frames"]),
                opt(&f["size"]),
                opt(&f["version"]),
                f["file"].as_str().unwrap_or_default(),
                if f["active"].as_bool() == Some(true) {
                    " (active)"
                } else {
                    ""
                },
                f["bad"]
                    .as_str()
                    .map_or_else(String::new, |b| format!("\n  BAD: {b}")),
            );
        }
        if op == "verify" {
            println!(
                "{} frames checked: {}",
                v["frames"],
                if whole {
                    "every file is whole"
                } else {
                    "bad frames found"
                }
            );
        }
    }
    if whole {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// The header of block `n` read straight from the frozen header files (no store lock), for the
/// offline commands.
fn segment_header(store: &Path, n: u64) -> Result<Option<xone_db::Header>, String> {
    use xone_db::{segments as sg, Segment};
    let dir = sg::static_root_of(store)
        .map_err(|e| e.to_string())?
        .join(sg::seg_dir(Segment::Headers).trim_start_matches("static/"));
    let mut files: Vec<(u64, PathBuf)> = fs::read_dir(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter_map(|p| {
            let first = p.file_stem()?.to_str()?.parse::<u64>().ok()?;
            (p.extension()? == "seg" && first <= n).then_some((first, p))
        })
        .collect();
    files.sort();
    for (_, p) in files.iter().rev() {
        let mut found = None;
        sg::check_file(p, true, |b, payload| {
            if b == n {
                found = xone_sync::mdbx::codec::dec_header(payload);
                return Some("found".into());
            }
            None
        })
        .map_err(|e| format!("{}: {e}", p.display()))?;
        if found.is_some() {
            return Ok(found);
        }
    }
    Ok(None)
}

/// What [`dump`] wrote: accounts, and the hashed key to pass as `--start` when `--limit` stopped it.
pub struct Dumped {
    pub accounts: u64,
    pub next: Option<alloy_primitives::B256>,
}

/// `xone db dump`: the head state as geth `dump --iterative` JSONL (the `init-state` input):
/// `{"root": …}`, then one account per line in hashed-key order with balance, nonce, root,
/// codeHash, code and storage, keyed by address and slot where the preimage is stored, else by
/// the hashed `key` (as geth does). One read transaction of chain.mdbx, read-only.
pub fn dump(
    datadir: &Path,
    out: &mut dyn Write,
    start: alloy_primitives::B256,
    limit: u64,
    code: bool,
    storage: bool,
    preimages_required: bool,
) -> Result<Dumped, String> {
    use serde_json::{json, Map, Value};
    let store = datadir.join("xone");
    let env = open_ro(&store)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let db = |e: xone_db::mdbx::MdbxError| e.to_string();
    // the published head: the manifest names it (the committed link may be absent at genesis)
    let m = rd
        .get(T::Meta, xone_db::MANIFEST_KEY)
        .map_err(db)?
        .and_then(|b| xone_db::Manifest::decode(&b).ok())
        .ok_or("no manifest in chain.mdbx")?;
    let head = (m.head_number, m.head_hash);
    let header = segment_header(&store, head.0)?.ok_or_else(|| {
        format!(
            "header of the head block {} not in the segment files",
            head.0
        )
    })?;
    if header.hash() != head.1 {
        return Err(format!(
            "head header hash differs from the manifest at {}",
            head.0
        ));
    }
    let hex = hex_of;
    let w = |out: &mut dyn Write, v: &Value| writeln!(out, "{v}").map_err(|e| e.to_string());
    w(
        out,
        &json!({"root": header.state_root, "number": head.0, "hash": head.1}),
    )?;
    let pre = |h: &[u8]| rd.get(T::Preimages, h).ok().flatten();
    let (mut from, mut n) = (start.to_vec(), 0u64);
    loop {
        let page = rd
            .range_limit(T::HashedAccounts, &from, None, 1024)
            .map_err(db)?;
        if page.is_empty() {
            return Ok(Dumped {
                accounts: n,
                next: None,
            });
        }
        for (k, v) in &page {
            if n == limit {
                return Ok(Dumped {
                    accounts: n,
                    next: Some(alloy_primitives::B256::from_slice(k)),
                });
            }
            let a = xone_sync::mdbx::codec::dec_account(v)
                .ok_or_else(|| format!("account {} does not decode", hex(k)))?;
            let mut line = Map::new();
            let mut missing: Option<String> = None;
            line.insert(
                "balance".into(),
                a.balance.to_u256().map_or_else(
                    || json!(hex(&a.balance.to_be_bytes())),
                    |b| json!(b.to_string()),
                ),
            );
            line.insert("nonce".into(), json!(a.nonce));
            line.insert("root".into(), json!(a.storage_root));
            line.insert("codeHash".into(), json!(a.code_hash));
            if code && a.code_hash != alloy_primitives::KECCAK256_EMPTY {
                if let Some(rec) = rd.get(T::Bytecodes, a.code_hash.as_slice()).map_err(db)? {
                    let c = xone_sync::mdbx::coderec::decode(&a.code_hash, &rec)
                        .map_err(|e| format!("code {}: {e:?}", a.code_hash))?;
                    line.insert("code".into(), json!(hex(&c)));
                }
            }
            if storage {
                let mut st = Map::new();
                rd.scan_prefix(T::HashedStorages, k, 4096, |sk, sv| {
                    let slot = &sk[32..];
                    let found = pre(slot).filter(|p| p.len() == 32);
                    if found.is_none() && preimages_required {
                        missing = Some(format!("slot {} of account {}", hex(slot), hex(k)));
                    }
                    let key = found.map_or_else(|| hex(slot), |p| hex(&p));
                    st.insert(key, json!(hex(sv)));
                    Ok(())
                })
                .map_err(db)?;
                if !st.is_empty() {
                    line.insert("storage".into(), Value::Object(st));
                }
            }
            match pre(k).filter(|p| p.len() == 20) {
                Some(addr) => line.insert("address".into(), json!(hex(&addr))),
                None if preimages_required => {
                    return Err(format!(
                        "account {} has no stored address (preimage)",
                        hex(k)
                    ))
                }
                None => line.insert("key".into(), json!(hex(k))),
            };
            if let Some(m) = missing {
                return Err(format!("{m} has no stored slot key (preimage)"));
            }
            w(out, &Value::Object(line))?;
            n += 1;
        }
        let Some((last, _)) = page.last() else {
            unreachable!()
        };
        from = last.clone();
        from.push(0);
    }
}

/// `xone db bloat`: a synthetic state for `xone bench cold-sload`.
fn bloat_cmd(s: &ArgMatches) -> ExitCode {
    let num = |k: &str| -> Result<u64, String> {
        let v = s.get_one::<String>(k).map_or("0", String::as_str);
        v.parse::<u64>().map_err(|e| format!("--{k} {v}: {e}"))
    };
    let plan = match (|| {
        Ok::<_, String>(xone_node::bloat::Plan {
            accounts: num("accounts")?,
            slots_per_account: num("slots-per-account")?,
            seed: num("seed")?,
            gas_limit: num("gas-limit")?,
        })
    })() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("xone db bloat: {e}");
            return ExitCode::from(2);
        }
    };
    let datadir = PathBuf::from(s.get_one::<String>("datadir").expect("required"));
    match xone_node::bloat::write(&plan, &datadir) {
        Ok((hash, took)) => {
            println!(
                "{}",
                serde_json::json!({
                    "genesis": hash,
                    "accounts": plan.accounts,
                    "slots": plan.accounts * plan.slots_per_account,
                    "seconds": took.as_secs_f64(),
                })
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xone db bloat: {e}");
            ExitCode::from(1)
        }
    }
}

fn dump_cmd(s: &ArgMatches) -> ExitCode {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let start = match s
        .get_one::<String>("start")
        .map(|v| v.parse::<alloy_primitives::B256>())
        .transpose()
    {
        Ok(v) => v.unwrap_or_default(),
        Err(_) => {
            eprintln!("xone db dump: --start: a 32-byte 0x hash");
            return ExitCode::from(2);
        }
    };
    let Ok(limit) = s
        .get_one::<String>("limit")
        .map_or("0", String::as_str)
        .parse::<u64>()
    else {
        eprintln!("xone db dump: --limit: a whole number");
        return ExitCode::from(2);
    };
    let mut out: Box<dyn Write> = match s.get_one::<String>("out") {
        Some(p) => match fs::File::create(p) {
            Ok(f) => Box::new(std::io::BufWriter::new(f)),
            Err(e) => {
                eprintln!("xone db dump: {p}: {e}");
                return ExitCode::FAILURE;
            }
        },
        None => Box::new(std::io::BufWriter::new(std::io::stdout().lock())),
    };
    let limit = if limit == 0 { u64::MAX } else { limit };
    match dump(
        &datadir,
        &mut *out,
        start,
        limit,
        !s.get_flag("nocode"),
        !s.get_flag("nostorage"),
        false,
    ) {
        Ok(d) => {
            let _ = out.flush();
            match d.next {
                Some(k) => eprintln!("xone db dump: {} accounts; next: --start {k}", d.accounts),
                None => eprintln!("xone db dump: {} accounts; done", d.accounts),
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xone db dump: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `db trie-stored`: how `TrieNodes` is stored, not only what it reads back as.
fn trie_stored_cmd(s: &ArgMatches) -> ExitCode {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    match trie_stored(&datadir.join("xone").join("chain.mdbx")) {
        Ok(v) => {
            println!("{v}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db trie-stored: {e}")),
    }
}

fn trie_stored(path: &Path) -> Result<serde_json::Value, String> {
    let env = open_chain_ro(path)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let dup = rd.trie_nodes_dup().map_err(|e| e.to_string())?;
    let (rows, packed, bytes) = rd.trie_nodes_stored().map_err(|e| e.to_string())?;
    Ok(serde_json::json!({
        "dupSort": dup,
        "rows": rows,
        "packedBranches": packed,
        "storedValueBytes": bytes,
    }))
}

fn metadata_cmd(s: &ArgMatches) -> ExitCode {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    match metadata(&datadir) {
        Ok(v) if s.get_flag("json") => {
            println!("{v}");
            ExitCode::SUCCESS
        }
        Ok(v) => {
            print!("{}", metadata_text(&v));
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xone db metadata: {e}");
            ExitCode::FAILURE
        }
    }
}

pub fn db(m: &ArgMatches) -> ExitCode {
    if let Some(("backup", s)) = m.subcommand() {
        return backup_cmd(s);
    }
    if let Some(("restore", s)) = m.subcommand() {
        return restore_cmd(s);
    }
    if let Some(("inspect", s)) = m.subcommand() {
        return inspect_cmd(s);
    }
    if let Some(("trie-stored", s)) = m.subcommand() {
        return trie_stored_cmd(s);
    }
    if let Some(("metadata", s)) = m.subcommand() {
        return metadata_cmd(s);
    }
    if let Some(("dump", s)) = m.subcommand() {
        return dump_cmd(s);
    }
    if let Some(("bloat", s)) = m.subcommand() {
        return bloat_cmd(s);
    }
    if let Some(("segments", s)) = m.subcommand() {
        return segments_cmd(s);
    }
    if let Some(("checksum", s)) = m.subcommand() {
        return checksum_cmd(s);
    }
    if let Some(("get", s)) = m.subcommand() {
        return get_cmd(s);
    }
    if let Some(("compact-history", s)) = m.subcommand() {
        return compact_history_cmd(s);
    }
    if let Some(("compact", s)) = m.subcommand() {
        return compact_cmd(s);
    }
    if let Some(("copy", s)) = m.subcommand() {
        return copy_cmd(s);
    }
    if let Some(("verify-copy", s)) = m.subcommand() {
        return verify_copy_cmd(s);
    }
    if let Some(("recover", s)) = m.subcommand() {
        return recover_cmd(s);
    }
    if let Some(("clear", s)) = m.subcommand() {
        return clear_cmd(s);
    }
    if let Some(("drop", s)) = m.subcommand() {
        return drop_cmd(s);
    }
    if let Some(("compact-code", s)) = m.subcommand() {
        return compact_code_cmd(s);
    }
    if let Some(("analyze-code", s)) = m.subcommand() {
        return analyze_code_cmd(s);
    }
    if let Some(("prune", s)) = m.subcommand() {
        return prune_cmd(s);
    }
    if let Some(("preimages", s)) = m.subcommand() {
        return preimages_cmd(s);
    }
    if let Some(("inspect-trie", s)) = m.subcommand() {
        return inspect_trie_cmd(s);
    }
    if let Some(("diff", s)) = m.subcommand() {
        return diff::cmd(s);
    }
    if let Some(("changes", s)) = m.subcommand() {
        return changes_cmd(s);
    }
    if let Some(("usage", s)) = m.subcommand() {
        let datadir = s
            .get_one::<String>("datadir")
            .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
        let store = datadir.join("xone");
        // the datadir total, then its parts (indented, already inside the total), then the
        // trees outside it
        let mut paths = vec![("datadir".to_owned(), datadir.clone())];
        for d in ["chain.mdbx", "static", "journal", "state"] {
            paths.push((format!("  {d}"), store.join(d)));
        }
        if let Some(a) = s.get_one::<String>("ancient") {
            paths.push(("ancient".into(), PathBuf::from(a)));
        }
        for p in s.get_many::<String>("path").into_iter().flatten() {
            paths.push(("extra".into(), PathBuf::from(p)));
        }
        print!("{}", usage_report(&paths));
        return ExitCode::SUCCESS;
    }
    if let Some(("orphans", s)) = m.subcommand() {
        return super::orphans::run(s);
    }
    if let Some(("unwind", s)) = m.subcommand() {
        return unwind_cmd(s);
    }
    if let Some(("reconstruct", s)) = m.subcommand() {
        return reconstruct_cmd(s);
    }
    if let Some(("stage-run", s)) = m.subcommand() {
        return stage_run_cmd(s);
    }
    if let Some(("ots-index", s)) = m.subcommand() {
        return ots_index_cmd(s);
    }
    if let Some(("scrub", s)) = m.subcommand() {
        return scrub_cmd(s);
    }
    if let Some(("shadow-replay", s)) = m.subcommand() {
        return shadow_replay_cmd(s);
    }
    if let Some(("re-execute", s)) = m.subcommand() {
        return re_execute_cmd(s);
    }
    if let Some(("reward-backfill", s)) = m.subcommand() {
        return reward_backfill_cmd(s);
    }
    if let Some(("verify-history", s)) = m.subcommand() {
        return verify_history_cmd(s);
    }
    if let Some(("verify-state", s)) = m.subcommand() {
        return verify_state_cmd(s);
    }
    if let Some(("repair-trie", s)) = m.subcommand() {
        return repair_trie_cmd(s);
    }
    let Some(("stats", s)) = m.subcommand() else {
        return fail("db: a subcommand is required");
    };
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    match stats_report(&datadir.join("xone")) {
        Ok(r) => {
            print!("{r}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// Deprecated: the node never writes stage checkpoints (it imports through
/// `Core::import_run`), so every stage was refused or ran zero steps, after copying the whole
/// datadir. The command now stops before it reads or copies anything.
fn stage_run_cmd(_: &ArgMatches) -> ExitCode {
    fail(STAGE_RUN_DEPRECATED.to_owned())
}

const STAGE_RUN_DEPRECATED: &str = "xone db stage-run is deprecated and has no effect: the node never writes stage checkpoints, so no stage can run on a copy; nothing was copied";

/// stored blocks under a candidate spec; findings as JSON lines, then a summary.
fn shadow_replay_cmd(s: &ArgMatches) -> ExitCode {
    let r = (|| -> Result<xone_node::shadow::Summary, String> {
        let num = |k: &str| -> Result<u64, String> {
            s.get_one::<String>(k)
                .ok_or(format!("--{k} is required"))?
                .parse()
                .map_err(|_| format!("--{k}: not a number"))
        };
        let datadir = s
            .get_one::<String>("datadir")
            .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
        let cfg = xone_node::Config {
            datadir,
            override_genesis: s.get_one::<String>("genesis").map(PathBuf::from),
            chainspec: s.get_one::<String>("chainspec").map(PathBuf::from),
            ..xone_node::Config::default()
        };
        let core = super::datadir(&cfg)?;
        let path = s
            .get_one::<String>("candidate")
            .ok_or("--candidate is required")?;
        let json = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
        let cand = xone_node::shadow::load_candidate(&json, core.spec.chain_id)?;
        let mut sum = xone_node::shadow::run(&core, &cand, num("from")?, num("to")?)?;
        if let Some(path) = s.get_one::<String>("expect") {
            let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
            xone_node::shadow::Expectations::parse(&text)
                .map_err(|e| format!("{path}: {e}"))?
                .apply(&mut sum.findings);
        }
        if let Some(out) = s.get_one::<String>("out") {
            let all: Vec<_> = sum.findings.iter().map(|f| f.json()).collect();
            let body = serde_json::to_string_pretty(&serde_json::json!({
                "findings": all,
                "summary": sum.json()["summary"],
            }))
            .map_err(|e| e.to_string())?;
            std::fs::write(out, body).map_err(|e| format!("{out}: {e}"))?;
        }
        Ok(sum)
    })();
    match r {
        Ok(sum) => {
            for f in &sum.findings {
                println!("{}", f.json());
            }
            println!("{}", sum.json());
            if s.get_flag("fail-on-unexplained") && sum.unexplained() > 0 {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => fail(format!("db shadow-replay: {e}")),
    }
}

/// `db ots-index build`: the `--ots.index` database brought to cover block 1 to the head.
fn ots_index_cmd(s: &ArgMatches) -> ExitCode {
    let Some(("build", s)) = s.subcommand() else {
        return fail("db ots-index: a subcommand is required");
    };
    match ots_index_build(s, &mut std::io::stderr()) {
        Ok(line) => {
            println!("{line}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db ots-index build: {e}")),
    }
}

/// Progress goes to `err`, at most one line every two seconds and one at the end.
fn ots_index_build(s: &ArgMatches, err: &mut dyn std::io::Write) -> Result<String, String> {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let frames = s.get_flag("ots.index.frames");
    let cfg = xone_node::Config {
        datadir: datadir.clone(),
        override_genesis: s.get_one::<String>("genesis").map(PathBuf::from),
        chainspec: s.get_one::<String>("chainspec").map(PathBuf::from),
        ..xone_node::Config::default()
    };
    let core = super::datadir(&cfg)?;
    let head = core.head().0;
    let start = std::time::Instant::now();
    let mut last = start;
    let (idx, n) = xone_node::ots_index::build_offline(
        &core,
        frames,
        s.get_flag("rebuild"),
        &datadir,
        |done, total| {
            if done == total || last.elapsed() >= std::time::Duration::from_secs(2) {
                last = std::time::Instant::now();
                let _ = writeln!(
                    err,
                    "ots-index build: {done}/{total} blocks ({}%), {:.0} s",
                    (done * 100).checked_div(total).unwrap_or(100),
                    start.elapsed().as_secs_f64()
                );
            }
        },
    )?;
    let (lo, hi) = idx.covered().unwrap_or((0, 0));
    Ok(format!(
        "ots-index build: {n} blocks written; the index covers blocks {lo} to {hi} of head {head}; call frames {}",
        if frames { "on" } else { "off" }
    ))
}

fn re_execute_cmd(s: &ArgMatches) -> ExitCode {
    match re_execute(s) {
        Ok(bad) => {
            for b in &bad {
                println!("{}", b.json());
            }
            println!("{}", serde_json::json!({"summary": {"bad": bad.len()}}));
            if bad.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => fail(format!("db re-execute: {e}")),
    }
}

fn re_execute(s: &ArgMatches) -> Result<Vec<xone_node::re_execute::Bad>, String> {
    let num = |k: &str, d: Option<u64>| -> Result<u64, String> {
        match s.get_one::<String>(k) {
            Some(v) => v.parse().map_err(|_| format!("--{k}: not a number")),
            None => d.ok_or(format!("--{k} is required")),
        }
    };
    let (from, to) = (num("from", None)?, num("to", None)?);
    let tasks = num("tasks", Some(4))? as usize;
    let chunk = num("chunk", Some(5000))?;
    if from == 0 || from > to {
        return Err("--from must be at least 1 and not above --to".into());
    }
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let mut cfg = xone_node::Config {
        datadir,
        override_genesis: s.get_one::<String>("genesis").map(PathBuf::from),
        chainspec: s.get_one::<String>("chainspec").map(PathBuf::from),
        ..xone_node::Config::default()
    };
    if cfg.override_genesis.is_none() {
        datadir_chain(s, &mut cfg)?;
    }
    let core = super::datadir(&cfg)?;
    let (head, _) = core.head();
    if to > head {
        return Err(format!("block {to} is above the current head {head}"));
    }
    Ok(xone_node::re_execute::run(
        &core,
        from,
        to,
        tasks,
        chunk,
        s.get_flag("keep-going"),
    ))
}

fn verify_history_cmd(s: &ArgMatches) -> ExitCode {
    match verify_history(s) {
        Ok(r) => {
            for b in &r.bad {
                println!("{}", b.json());
            }
            println!(
                "{}",
                serde_json::json!({"summary": {
                    "checked": r.checked,
                    "pruned_skipped": r.pruned,
                    "bad": r.bad_total,
                    "listed": r.bad.len(),
                }})
            );
            if r.bad_total == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => fail(format!("db verify-history: {e}")),
    }
}

fn verify_history(s: &ArgMatches) -> Result<xone_node::verify_history::Report, String> {
    let num = |k: &str, d: Option<u64>| -> Result<Option<u64>, String> {
        match s.get_one::<String>(k) {
            Some(v) => v
                .parse()
                .map(Some)
                .map_err(|_| format!("--{k}: not a number")),
            None => Ok(d),
        }
    };
    let from = num("from", Some(0))?.unwrap_or(0);
    let threads = num("threads", Some(4))?.unwrap_or(4) as usize;
    let chunk = num("chunk", Some(2000))?.unwrap_or(2000);
    let limit = num("limit", Some(20))?.unwrap_or(20) as usize;
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let mut cfg = xone_node::Config {
        datadir,
        override_genesis: s.get_one::<String>("genesis").map(PathBuf::from),
        chainspec: s.get_one::<String>("chainspec").map(PathBuf::from),
        ..xone_node::Config::default()
    };
    if cfg.override_genesis.is_none() {
        datadir_chain(s, &mut cfg)?;
    }
    let core = super::datadir(&cfg)?;
    let (head, _) = core.head();
    let to = num("to", Some(head))?.unwrap_or(head);
    if from > to {
        return Err("--from must not be above --to".into());
    }
    if to > head {
        return Err(format!("block {to} is above the current head {head}"));
    }
    Ok(xone_node::verify_history::run(
        &core.spec, &core, from, to, threads, chunk, limit,
    ))
}

fn reward_backfill_cmd(s: &ArgMatches) -> ExitCode {
    let run = || -> Result<xone_node::reward_backfill::Report, String> {
        let num = |k: &str| {
            s.get_one::<String>(k)
                .map(|v| v.parse::<u64>().map_err(|_| format!("--{k}: not a number")))
                .transpose()
        };
        let datadir = s
            .get_one::<String>("datadir")
            .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
        // the datadir's own gcmode, so a pruned datadir reaches the refusal and not a mode clash
        let gcmode = metadata(&datadir)?["gcmode"]
            .as_str()
            .unwrap_or("full")
            .to_string();
        let mut cfg = xone_node::Config {
            datadir,
            override_genesis: s.get_one::<String>("genesis").map(PathBuf::from),
            chainspec: s.get_one::<String>("chainspec").map(PathBuf::from),
            ..xone_node::Config::default()
        };
        cfg.sync.gcmode = gcmode;
        let core = super::datadir(&cfg)?;
        let head = core.head().0;
        let (from, to) = (num("from")?.unwrap_or(1), num("to")?.unwrap_or(head));
        if from > to || to > head {
            return Err(format!(
                "--from must not be above --to, and --to not above the head {head}"
            ));
        }
        xone_node::reward_backfill::run(&core, from, to, s.get_flag("overwrite"))
    };
    match run() {
        Ok(r) => {
            println!(
                "reward-backfill: {} rows written, {} existing rows kept",
                r.written, r.skipped
            );
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db reward-backfill: {e}")),
    }
}

fn verify_state_cmd(s: &ArgMatches) -> ExitCode {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    match verify_state(&datadir.join("xone")) {
        Ok((msg, ok)) => {
            println!("{msg}");
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => fail(e),
    }
}

/// The head state root recomputed from the flat state tables (the routine snap sync checks its
/// pivot with) against the head header's; `true` when they match.
fn verify_state(dir: &Path) -> Result<(String, bool), String> {
    let path = dir.join("chain.mdbx");
    let segs = xone_db::segments::Segs::new(
        xone_db::segments::OsDir::open(dir).map_err(|e| e.to_string())?,
        xone_db::segments::BLOCKS_PER_FILE,
    );
    let head = xone_sync::mdbx::stored_head_header(&path, &segs)
        .map_err(|e| format!("{}: {e:?}", path.display()))?
        .ok_or("no committed block in the store")?;
    let env = open_ro(dir)?;
    let got = xone_sync::mdbx::snapstate::SnapState::state_root_of(&env).map_err(|e| e.0)?;
    let ok = got == head.state_root;
    let word = if ok { "matches" } else { "MISMATCH" };
    Ok((
        format!(
            "verify-state: block {}: header {:#x}, computed {got:#x}: {word}",
            head.number, head.state_root
        ),
        ok,
    ))
}

fn scrub_cmd(s: &ArgMatches) -> ExitCode {
    match scrub_datadir(s) {
        Ok((msg, bad)) => {
            println!("{msg}");
            if bad {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => fail(e),
    }
}

fn scrub_datadir(s: &ArgMatches) -> Result<(String, bool), String> {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let err_limit: usize = match s.get_one::<String>("limit") {
        Some(t) => t.parse().map_err(|_| "--limit: not a number".to_owned())?,
        None => 20,
    }
    .max(1);
    let path = datadir.join("xone").join("chain.mdbx");
    let env = open_chain_ro(&path)?;
    let rd = env.read().map_err(|e| e.to_string())?;
    let mut errors = Vec::new();
    let mut accounts = 0u64;
    let mut slots = 0u64;
    rd.scan_pages(T::HashedAccounts, &[], None, 1024, |k, v| {
        accounts += 1;
        if k.len() != 32 {
            errors.push(format!("HashedAccounts key length {} (want 32)", k.len()));
        } else if xone_state::Account::decode(&mut &v[..]).is_err() {
            errors.push(format!(
                "HashedAccounts {} is not a valid account",
                k.iter().map(|b| format!("{b:02x}")).collect::<String>()
            ));
        }
        Ok(())
    })
    .map_err(|e| e.to_string())?;
    if errors.len() < err_limit {
        rd.scan_pages(T::HashedStorages, &[], None, 1024, |k, v| {
            slots += 1;
            if k.len() != 64 {
                errors.push(format!("HashedStorages key length {} (want 64)", k.len()));
            } else if v.is_empty() || v.len() > 32 {
                // 32 bytes, or leading zeros stripped (a snap download writes them so)
                errors.push(format!(
                    "HashedStorages {} value length {} (want 1 to 32)",
                    k.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                    v.len()
                ));
            }
            Ok(())
        })
        .map_err(|e| e.to_string())?;
    }
    errors.truncate(err_limit);
    let mut msg = format!("scrub: {accounts} accounts, {slots} storage rows");
    if errors.is_empty() {
        msg.push_str("; ok");
        Ok((msg, false))
    } else {
        msg.push_str(&format!(
            "; {} error(s):\n{}",
            errors.len(),
            errors.join("\n")
        ));
        Ok((msg, true))
    }
}

fn repair_trie_cmd(s: &ArgMatches) -> ExitCode {
    match repair_trie_run(s) {
        Ok((report, bad)) => {
            println!("{report}");
            if bad {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(e) => fail(format!("db repair-trie: {e}")),
    }
}

fn repair_trie_run(s: &ArgMatches) -> Result<(serde_json::Value, bool), String> {
    use xone_sync::mdbx::trierows;
    let store = store_path(s);
    let path = store.join("chain.mdbx");
    if !path.exists() {
        return Err(format!("{}: no chain database", path.display()));
    }
    let workers = match s.get_one::<String>("workers") {
        Some(t) => t
            .parse::<usize>()
            .map_err(|_| "--workers: not a number".to_owned())?
            .max(1),
        None => trierows::workers(),
    };
    // a child of --scratch, never the named directory itself: that one is the operator's and is
    // only ever created, not removed
    let scratch = s
        .get_one::<String>("scratch")
        .map_or(store.clone(), PathBuf::from)
        .join(format!("xone-repair-trie-{}.tmp", std::process::id()));
    // exclusive: a running node holds this lock; the segments read the head header through it
    let lock = xone_db::segments::OsDir::open(&store).map_err(|e| {
        format!(
            "{}: {e} (is the node running? repair-trie needs the node stopped)",
            store.display()
        )
    })?;
    let segs = xone_db::segments::Segs::new(lock, xone_db::segments::BLOCKS_PER_FILE);
    let head = xone_sync::mdbx::stored_head_header(&path, &segs)
        .map_err(|e| format!("{}: {e:?}", path.display()))?
        .ok_or("no committed block in the store")?;
    mdbx::refuse_newer_schema(&path)?;
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    let env = Env::open(&path, &names).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut r = repair_trie(
        &env,
        &scratch,
        head.state_root,
        workers,
        s.get_flag("repair"),
    )?;
    let bad = !r.memory_state && !r.root_ok || (!r.repaired && r.wrong + r.missing + r.stale > 0);
    r.block = head.number;
    Ok((r.json(), bad))
}

#[derive(Default)]
struct TrieRepair {
    block: u64,
    /// no `trieroot` marker and no `TrieNodes` row: the node keeps the trie in memory
    /// (`--state.disk` off, the XDC default), so there is nothing to check
    memory_state: bool,
    root: alloy_primitives::B256,
    root_ok: bool,
    wrong: u64,
    missing: u64,
    stale: u64,
    rows: u64,
    repaired: bool,
    first: Vec<String>,
    secs: f64,
}

impl TrieRepair {
    fn json(&self) -> serde_json::Value {
        serde_json::json!({
            "block": self.block, "memory_state": self.memory_state, "root": format!("{:#x}", self.root), "root_ok": self.root_ok,
            "rows": self.rows, "wrong": self.wrong, "missing": self.missing, "stale": self.stale,
            "repaired": self.repaired, "first": self.first, "secs": self.secs,
        })
    }
}

/// One table of `env` in key order, a page per read transaction (no transaction is held across
/// pages, so the caller may write between them).
type Row = (Vec<u8>, Vec<u8>);

struct Pages<'a> {
    env: &'a Env,
    t: T,
    buf: std::vec::IntoIter<Row>,
    from: Option<Vec<u8>>,
}

impl<'a> Pages<'a> {
    // small in tests, so the page continuation inside one owner's rows runs there too
    const PAGE: usize = if cfg!(test) { 7 } else { 4096 };
    fn new(env: &'a Env, t: T) -> Self {
        Self {
            env,
            t,
            buf: Vec::new().into_iter(),
            from: Some(Vec::new()),
        }
    }
    fn next(&mut self) -> Result<Option<Row>, String> {
        loop {
            if let Some(r) = self.buf.next() {
                return Ok(Some(r));
            }
            let Some(from) = self.from.take() else {
                return Ok(None);
            };
            let rows = self
                .env
                .read()
                .and_then(|rd| rd.range_limit(self.t, &from, None, Self::PAGE))
                .map_err(|e| e.to_string())?;
            if rows.len() == Self::PAGE {
                self.from = rows.last().map(|(k, _)| [k.as_slice(), &[0]].concat());
            }
            self.buf = rows.into_iter();
        }
    }
}

/// Rebuilds the trie rows of the hashed state of `env` in a scratch database at `scratch` and
/// merge-compares them with the stored `TrieNodes`. With `repair`, and only when the rebuilt
/// root is `want` (the head header's), rewrites the differing rows in bounded batches; the
/// `trieroot` marker is taken away while it writes, so a node started mid-repair rebuilds.
// ponytail: the scratch copy costs disk the size of the hashed state; build in place per
// account range if that is too much on mainnet
fn repair_trie(
    env: &Env,
    scratch: &Path,
    want: alloy_primitives::B256,
    workers: usize,
    repair: bool,
) -> Result<TrieRepair, String> {
    use xone_sync::mdbx::trierows::TRIEROOT_KEY;
    let e = |e: mdbx::MdbxError| e.to_string();
    let started = std::time::Instant::now();
    let (marker, empty, schema, paths) = {
        let rd = env.read().map_err(e)?;
        (
            rd.get(T::Meta, TRIEROOT_KEY).map_err(e)?,
            rd.is_empty(T::TrieNodes).map_err(e)?,
            rd.get(T::Meta, b"schema").map_err(e)?,
            rd.get(T::Meta, b"triepaths").map_err(e)?,
        )
    };
    if marker.is_none() && empty {
        return Ok(TrieRepair {
            memory_state: true,
            ..TrieRepair::default()
        });
    }
    // the node reads TrieNodes rows only of schema 5 or 6 with packed path keys
    // (`OpenError::TrieLayout`, `migrate_packed_paths`); rows of another layout are not
    // compared or rewritten here
    let v = schema
        .as_deref()
        .and_then(|b| <[u8; 8]>::try_from(b).ok())
        .map(u64::from_le_bytes);
    if !empty && (!matches!(v, Some(5 | 6)) || paths.as_deref() != Some(&[2])) {
        return Err(format!(
            "TrieNodes rows of schema {} {} path keys: not the layout this build compares; \
             start the node of this build once (it migrates or refuses them); nothing written",
            v.unwrap_or(1),
            if paths.as_deref() == Some(&[2]) {
                "with packed"
            } else {
                "with legacy"
            },
        ));
    }
    let _ = fs::remove_dir_all(scratch);
    if let Some(p) = scratch.parent() {
        fs::create_dir_all(p).map_err(|err| format!("{}: {err}", p.display()))?;
    }
    let r = repair_trie_in(
        env,
        scratch,
        want,
        workers,
        repair,
        marker.is_some(),
        started,
    );
    let _ = fs::remove_dir_all(scratch);
    r
}

fn repair_trie_in(
    env: &Env,
    scratch: &Path,
    want: alloy_primitives::B256,
    workers: usize,
    repair: bool,
    had_marker: bool,
    started: std::time::Instant,
) -> Result<TrieRepair, String> {
    use xone_sync::mdbx::trierows::{rebuild_parallel, TRIEROOT_KEY};
    // small in tests, so the mid-stream flush runs there too
    const BATCH: usize = if cfg!(test) { 5 } else { 10_000 };
    let e = |e: mdbx::MdbxError| e.to_string();
    let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
    let tmp = std::sync::Arc::new(
        Env::open(scratch, &names).map_err(|err| format!("{}: {err}", scratch.display()))?,
    );
    for t in [T::HashedAccounts, T::HashedStorages] {
        let mut src = Pages::new(env, t);
        let mut w = tmp.write().map_err(e)?;
        let mut n = 0usize;
        while let Some((k, v)) = src.next()? {
            w.put(t, &k, &v).map_err(e)?;
            n += 1;
            if n.is_multiple_of(BATCH * 10) {
                w.commit().map_err(e)?;
                w = tmp.write().map_err(e)?;
            }
        }
        w.commit().map_err(e)?;
    }
    let root = rebuild_parallel(&tmp, workers).map_err(e)?;
    let mut r = TrieRepair {
        root,
        root_ok: root == want,
        ..TrieRepair::default()
    };
    if repair && !r.root_ok {
        return Err(format!(
            "the hashed state gives root {root:#x}, the head header {want:#x}: the flat state is \
             wrong, not only the trie rows; nothing written"
        ));
    }
    if repair && had_marker {
        let w = env.write().map_err(e)?;
        w.del(T::Meta, TRIEROOT_KEY).map_err(e)?;
        w.commit().map_err(e)?;
    }
    // (key, Some(row) to write | None to delete)
    let mut fixes: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
    let flush = |fixes: &mut Vec<(Vec<u8>, Option<Vec<u8>>)>| -> Result<(), String> {
        if repair && !fixes.is_empty() {
            let w = env.write().map_err(e)?;
            for (k, v) in fixes.iter() {
                match v {
                    Some(v) => w.put(T::TrieNodes, k, v),
                    None => w.del(T::TrieNodes, k),
                }
                .map_err(e)?;
            }
            w.commit().map_err(e)?;
        }
        fixes.clear();
        Ok(())
    };
    let (mut derived, mut stored) = (
        Pages::new(&tmp, T::TrieNodes),
        Pages::new(env, T::TrieNodes),
    );
    let (mut d, mut s) = (derived.next()?, stored.next()?);
    loop {
        let kind = match (&d, &s) {
            (None, None) => break,
            (Some(x), Some(y)) if x.0 == y.0 => {
                let kind = (x.1 != y.1).then_some("wrong");
                if kind.is_some() {
                    fixes.push((x.0.clone(), Some(x.1.clone())));
                }
                r.rows += 1;
                d = derived.next()?;
                s = stored.next()?;
                kind
            }
            (Some(x), y) if y.as_ref().is_none_or(|y| x.0 < y.0) => {
                fixes.push((x.0.clone(), Some(x.1.clone())));
                r.rows += 1;
                d = derived.next()?;
                Some("missing")
            }
            (_, Some(y)) => {
                fixes.push((y.0.clone(), None));
                s = stored.next()?;
                Some("stale")
            }
            (Some(_), None) => unreachable!("taken by the arm above"),
        };
        if let Some(kind) = kind {
            match kind {
                "wrong" => r.wrong += 1,
                "missing" => r.missing += 1,
                _ => r.stale += 1,
            }
            if r.first.len() < 20 {
                let k = &fixes.last().map(|f| f.0.clone()).unwrap_or_default();
                r.first
                    .push(format!("{kind} {}", alloy_primitives::hex::encode(k)));
            }
        }
        if fixes.len() >= BATCH {
            flush(&mut fixes)?;
        }
    }
    flush(&mut fixes)?;
    if repair {
        // the rows are now exactly those of the head root: mark them, also when an interrupted
        // heal had left no marker, so the next start does not rebuild them again
        let w = env.write().map_err(e)?;
        w.put(T::Meta, TRIEROOT_KEY, root.as_slice()).map_err(e)?;
        w.commit().map_err(e)?;
        r.repaired = true;
    }
    r.secs = started.elapsed().as_secs_f64();
    Ok(r)
}

#[cfg(test)]
mod tests {
    #[test]
    fn clear_empties_an_optional_table_only_with_yes() {
        let dir = tempfile::tempdir().expect("temporary datadir");
        let store = dir.path().join("xone");
        fs::create_dir_all(&store).unwrap();
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&store.join("chain.mdbx"), &names).unwrap();
        let w = env.write().unwrap();
        w.put(T::Witnesses, b"k", b"v").unwrap();
        w.put(T::Bytecodes, b"k", b"v").unwrap();
        w.put(T::Meta, b"logindex", b"m").unwrap();
        w.put(T::LogIndex, b"k", b"v").unwrap();
        w.commit().unwrap();
        drop(env);
        let n = |t| {
            let env = Env::open(&store.join("chain.mdbx"), &names).unwrap();
            let r = env.read().unwrap();
            r.entries(t).unwrap()
        };
        // canonical table: refused; no --yes: nothing written
        assert!(clear_run(&store, "Bytecodes", true)
            .unwrap_err()
            .contains("cannot be cleared"));
        assert!(clear_run(&store, "Witnesses", false)
            .unwrap_err()
            .contains("--yes"));
        assert_eq!((n(T::Witnesses), n(T::Bytecodes)), (1, 1));
        assert_eq!(
            clear_run(&store, "Witnesses", true).unwrap(),
            "cleared 1 row(s) of Witnesses"
        );
        assert_eq!((n(T::Witnesses), n(T::Bytecodes)), (0, 1));
        // the log index takes its coverage row with it
        clear_run(&store, "LogIndex", true).unwrap();
        assert_eq!((n(T::LogIndex), n(T::Meta)), (0, 0));
        // a held datadir lock (a running node): refused
        let _lock = xone_db::segments::OsDir::open(&store).unwrap();
        assert!(clear_run(&store, "Rewards", true)
            .unwrap_err()
            .contains("node running"));
    }

    #[test]
    fn drop_chain_data_keeps_keys_and_config_only_with_yes() {
        let _no_spawn = crate::no_spawns_during_test();
        let dir = tempfile::tempdir().expect("temporary datadir");
        let dd = dir.path();
        let store = dd.join("xone");
        fs::create_dir_all(&store).unwrap();
        let names: Vec<&str> = T::ALL.iter().map(|t| t.name()).collect();
        drop(Env::open(&store.join("chain.mdbx"), &names).unwrap());
        drop(xone_db::segments::OsDir::open(&store).unwrap());
        fs::create_dir_all(store.join("state")).unwrap();
        fs::create_dir_all(store.join("safety")).unwrap();
        fs::create_dir_all(dd.join("keystore")).unwrap();
        let kept = [
            dd.join("keystore").join("key.json"),
            dd.join("nodekey"),
            dd.join("config.toml"),
            dd.join(xone_node::datadir::MARKER),
            store.join("safety").join("safety.rec"),
            store.join("key-manager.json"),
        ];
        for p in &kept {
            fs::write(p, b"keep").unwrap();
        }
        // a held datadir lock (a running node): refused
        let held = xone_db::segments::OsDir::open(&store).unwrap();
        assert!(drop_run(&store, true).unwrap_err().contains("node running"));
        drop(held);
        // no --yes: lists, removes nothing
        let e = drop_run(&store, false).unwrap_err();
        assert!(e.contains("chain.mdbx") && e.contains("--yes"), "{e}");
        assert!(store.join("chain.mdbx").exists());
        drop_run(&store, true).unwrap();
        for n in ["chain.mdbx", "static", "state", "journal", "segments.id"] {
            assert!(!store.join(n).exists(), "{n} left behind");
        }
        for p in &kept {
            assert_eq!(fs::read(p).unwrap(), b"keep", "{} lost", p.display());
        }
        // the datadir opens again as a fresh one
        drop(xone_db::segments::OsDir::open(&store).unwrap());
    }

    #[test]
    fn recover_geometry_fits_a_datadir_over_the_default_maximum() {
        use xone_db::mdbx::{DEFAULT_GROWTH_STEP, DEFAULT_MAX_SIZE};
        assert_eq!(super::recover_geometry(1 << 20).max_size, DEFAULT_MAX_SIZE);
        let big = (DEFAULT_MAX_SIZE as u64) * 3 + 1;
        let g = super::recover_geometry(big);
        assert_eq!(
            g.max_size as u64,
            (DEFAULT_MAX_SIZE as u64) * 3 + DEFAULT_GROWTH_STEP as u64
        );
        assert_eq!(g.growth_step, DEFAULT_GROWTH_STEP);
        g.validate().unwrap();
    }

    proptest::proptest! {
        /// any datadir length up to 8 TiB: the recover geometry holds the whole file, never drops
        /// below the default maximum, and is valid.
        #[test]
        fn recover_geometry_always_holds_the_whole_datadir(len in 0u64..(1 << 43)) {
            use xone_db::mdbx::DEFAULT_MAX_SIZE;
            let g = super::recover_geometry(len);
            proptest::prop_assert!(g.max_size as u64 >= len);
            proptest::prop_assert!(g.max_size >= DEFAULT_MAX_SIZE);
            proptest::prop_assert!(g.validate().is_ok());
        }
    }

    use super::*;

    /// `repair_trie`: a corrupted, a deleted and a stale `TrieNodes` row are each reported and
    /// nothing is written without `repair`; a repair against another header root writes
    /// nothing; a repair restores the rows a rebuild gives, and the marker.
    #[test]
    fn repair_trie_reports_and_fixes_wrong_missing_and_stale_rows() {
        use alloy_primitives::{keccak256, U256};
        use xone_sync::mdbx::trierows::TRIEROOT_KEY;
        let dir = std::env::temp_dir().join(format!("xone-repairtrie-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&dir.join("chain.mdbx"), &names).expect("open");
        let scratch = dir.join("scratch");
        let w = env.write().expect("write");
        for i in 0u64..300 {
            let ha = keccak256(i.to_be_bytes());
            let a = xone_state::Account {
                nonce: i,
                ..xone_state::Account::default()
            };
            w.put(T::HashedAccounts, ha.as_slice(), &a.rlp())
                .expect("put");
            if i % 50 == 0 {
                for j in 1u64..40 {
                    let k = [ha.as_slice(), keccak256(j.to_be_bytes()).as_slice()].concat();
                    let v = U256::from(j).to_be_bytes_trimmed_vec();
                    w.put(T::HashedStorages, &k, &v).expect("put");
                }
            }
        }
        w.commit().expect("commit");
        let rows = |env: &Env| env.read().unwrap().range(T::TrieNodes, &[], None).unwrap();

        // no marker and no row: a memory-state datadir; nothing rebuilt, nothing written
        let r = repair_trie(&env, &scratch, Default::default(), 2, true).expect("memory");
        assert!(r.memory_state && !r.repaired && r.rows == 0, "{}", r.json());
        assert!(
            !scratch.exists(),
            "no scratch database for a memory-state datadir"
        );
        assert!(env
            .read()
            .unwrap()
            .get(T::Meta, TRIEROOT_KEY)
            .unwrap()
            .is_none());

        // the operator's --scratch directory and its files are kept; only the child goes
        fs::create_dir_all(&scratch).unwrap();
        fs::write(scratch.join("keep"), b"x").unwrap();
        let w = env.write().expect("write");
        w.put(T::Meta, TRIEROOT_KEY, &[0; 32]).expect("put");
        w.put(T::Meta, b"schema", &6u64.to_le_bytes()).expect("put");
        w.put(T::Meta, b"triepaths", &[2]).expect("put");
        w.commit().expect("commit");

        // an empty TrieNodes: every row missing; the repair writes them all
        let r = repair_trie(&env, &scratch.join("x"), Default::default(), 2, false).expect("check");
        let root = r.root;
        assert_eq!(fs::read(scratch.join("keep")).unwrap(), b"x");
        assert!(!scratch.join("x").exists(), "the scratch child is removed");
        assert!(r.missing > 300 && r.wrong + r.stale == 0, "{}", r.json());
        assert!(rows(&env).is_empty(), "the check wrote");
        let r = repair_trie(&env, &scratch.join("a"), root, 2, true).expect("repair");
        assert!(r.repaired && r.root_ok);
        let good = rows(&env);
        assert_eq!(good.len() as u64, r.missing);
        let r = repair_trie(&env, &scratch.join("b"), root, 2, false).expect("clean");
        assert_eq!((r.wrong, r.missing, r.stale), (0, 0, 0));

        // damage: one row changed, one deleted, one stale row added
        let w = env.write().unwrap();
        w.put(T::TrieNodes, &good[3].0, &[0xc0]).unwrap();
        w.del(T::TrieNodes, &good[good.len() - 2].0).unwrap();
        let stale = xone_state::pathpack::pack_key_nibs(&[0], &[0xf; 7]);
        assert!(good.iter().all(|(k, _)| *k != stale));
        w.put(T::TrieNodes, &stale, &[0xc1, 0x80]).unwrap();
        w.commit().unwrap();
        let damaged = rows(&env);
        let r = repair_trie(&env, &scratch.join("c"), root, 2, false).expect("check");
        assert_eq!((r.wrong, r.missing, r.stale), (1, 1, 1), "{}", r.json());
        assert_eq!(r.first.len(), 3);
        assert_eq!(rows(&env), damaged, "the check wrote");

        // another header root: refused, nothing written
        let bad = alloy_primitives::B256::repeat_byte(9);
        assert!(repair_trie(&env, &scratch.join("d"), bad, 2, true).is_err());
        assert_eq!(rows(&env), damaged);

        // rows of an older layout (schema 4, or legacy path keys): refused, nothing written
        for (k, v) in [
            (&b"schema"[..], &4u64.to_le_bytes()[..]),
            (b"triepaths", &[1][..]),
        ] {
            let w = env.write().unwrap();
            let was = w.get(T::Meta, k).unwrap().unwrap();
            w.put(T::Meta, k, v).unwrap();
            w.commit().unwrap();
            assert!(repair_trie(&env, &scratch.join("o"), root, 2, true).is_err());
            assert!(repair_trie(&env, &scratch.join("o"), root, 2, false).is_err());
            assert_eq!(rows(&env), damaged);
            let w = env.write().unwrap();
            w.put(T::Meta, k, &was).unwrap();
            w.commit().unwrap();
        }

        // an interrupted heal took the marker away: the repair writes it back
        let w = env.write().unwrap();
        w.del(T::Meta, TRIEROOT_KEY).unwrap();
        w.commit().unwrap();
        let r = repair_trie(&env, &scratch.join("e"), root, 1, true).expect("repair");
        assert_eq!((r.wrong, r.missing, r.stale), (1, 1, 1));
        assert_eq!(rows(&env), good);
        let marker = env.read().unwrap().get(T::Meta, TRIEROOT_KEY).unwrap();
        assert_eq!(marker.as_deref(), Some(root.as_slice()));
        let _ = fs::remove_dir_all(&dir);
    }

    /// `db scrub --limit` refuses a non-number, as every other `--limit` does; it used
    /// to scan with 20.
    #[test]
    fn scrub_limit_must_be_a_number() {
        let datadir = tempfile::tempdir().expect("temporary datadir");
        let datadir = datadir.path().to_str().expect("UTF-8 datadir");
        let numbers_with_letters = ('0'..='9').flat_map(|digit| {
            ('A'..='Z')
                .flat_map(move |letter| [format!("{digit}{letter}"), format!("{letter}{digit}")])
        });
        let outside_usize = format!("{}0", usize::MAX);
        for limit in numbers_with_letters.chain([outside_usize]) {
            let m = crate::flags::command().get_matches_from([
                "xone",
                "db",
                "scrub",
                "--limit",
                &limit,
                "--datadir",
                datadir,
            ]);
            let (_, s) = m.subcommand().expect("db");
            let (_, s) = s.subcommand().expect("scrub");
            assert_eq!(
                scrub_datadir(s).err().as_deref(),
                Some("--limit: not a number"),
                "limit {limit:?}"
            );
        }
    }

    /// `db verify-history` reads the range arguments before it checks anything: a number that is
    /// not a number, a range that is backwards and a range above the head are refused.
    #[test]
    fn verify_history_refuses_a_bad_range() {
        let d = std::env::temp_dir().join(format!("xone-dbvhist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        xone_node::datadir::init(&d, xone_chainspec::Network::Apothem.genesis_json()).unwrap();
        let dir = d.to_str().unwrap();
        let run = |args: &[&str]| -> Result<xone_node::verify_history::Report, String> {
            let m = crate::flags::command().get_matches_from(
                ["xone", "db", "verify-history"]
                    .iter()
                    .chain(args)
                    .chain(&["--datadir", dir]),
            );
            let (_, s) = m.subcommand().expect("db");
            let ("verify-history", s) = s.subcommand().expect("sub") else {
                panic!("not verify-history")
            };
            verify_history(s)
        };
        assert_eq!(
            run(&["--from", "x"]).err().as_deref(),
            Some("--from: not a number")
        );
        assert_eq!(
            run(&["--from", "2", "--to", "1"]).err().as_deref(),
            Some("--from must not be above --to")
        );
        assert_eq!(
            run(&["--from", "1", "--to", "1"]).err().as_deref(),
            Some("block 1 is above the current head 0")
        );
        // the datadir is Apothem: another network is refused
        let other = run(&["--from", "1", "--to", "1", "--network", "mainnet"]);
        assert!(other
            .unwrap_err()
            .contains("refusing to use it for chain 50"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn an_ethereum_datadir_is_recognised_from_its_marker() {
        use xone_chainspec::EthereumNetwork;
        let base = std::env::temp_dir().join(format!("xone-dbethnet-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        for net in EthereumNetwork::ALL {
            let d = base.join(net.name());
            xone_node::datadir::init(&d, net.genesis_json()).unwrap();
            assert_eq!(super::ethereum_network_of(&d), Some(net));
        }
        // an XDC datadir and an empty one stay XDC
        let x = base.join("xdc");
        xone_node::datadir::init(&x, xone_chainspec::Network::Mainnet.genesis_json()).unwrap();
        assert_eq!(super::ethereum_network_of(&x), None);
        assert_eq!(super::ethereum_network_of(&base.join("none")), None);
        let _ = std::fs::remove_dir_all(&base);
    }

    /// `db unwind` and `db re-execute` open an Apothem datadir as Apothem (from its marker or
    /// `--network apothem`); they used to build a mainnet config and refuse chain 51.
    /// `--network mainnet` on it is still refused.
    #[test]
    fn unwind_and_re_execute_open_an_apothem_datadir_as_apothem() {
        let _no_spawn = crate::no_spawns_during_test();
        let d = std::env::temp_dir().join(format!("xone-dbapothem-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        xone_node::datadir::init(&d, xone_chainspec::Network::Apothem.genesis_json()).unwrap();
        let dir = d.to_str().unwrap();
        let run = |args: &[&str]| -> Result<String, String> {
            let m = crate::flags::command()
                .get_matches_from(["xone", "db"].iter().chain(args).chain(&["--datadir", dir]));
            let (_, s) = m.subcommand().expect("db");
            match s.subcommand().expect("sub") {
                ("unwind", s) => unwind_datadir(s),
                (_, s) => re_execute(s).map(|b| format!("{} bad", b.len())),
            }
        };
        for extra in [&[][..], &["--network", "apothem"]] {
            let unwind = [&["unwind", "--to", "0"][..], extra].concat();
            assert!(run(&unwind).unwrap().starts_with("head is already 0"));
            let rex = [&["re-execute", "--from", "1", "--to", "1"][..], extra].concat();
            assert_eq!(
                run(&rex).err().as_deref(),
                Some("block 1 is above the current head 0")
            );
        }
        for cmd in [
            &["unwind", "--to", "0", "--network", "mainnet"][..],
            &[
                "re-execute",
                "--from",
                "1",
                "--to",
                "1",
                "--network",
                "mainnet",
            ],
        ] {
            let e = run(cmd).unwrap_err();
            assert!(e.contains("51") && e.contains("50"), "{e}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn preimages_round_trip_with_duplicates_and_damage_refused() {
        let base = std::env::temp_dir().join(format!("xone-dbpre-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let (a, b) = (base.join("a"), base.join("b"));
        let pres: [&[u8]; 2] = [&[0x11; 20], &[0x22; 32]];
        for d in [&a, &b] {
            let env = Env::open(&d.join("chain.mdbx"), &names).expect("open");
            let w = env.write().expect("write");
            if d == &a {
                for p in pres {
                    w.put(T::Preimages, alloy_primitives::keccak256(p).as_slice(), p)
                        .expect("put");
                }
            } else {
                w.put(
                    T::Preimages,
                    alloy_primitives::keccak256(pres[0]).as_slice(),
                    pres[0],
                )
                .expect("put");
            }
            w.commit().expect("commit");
        }
        let mut file = Vec::new();
        assert_eq!(export_preimages(&a, &mut file).expect("export").written, 2);
        let c = import_preimages(&b, &mut &file[..]).expect("import");
        assert_eq!((c.written, c.duplicates), (1, 1));
        let mut again = Vec::new();
        export_preimages(&b, &mut again).expect("export");
        assert_eq!(again, file);
        let mut cut = file.clone();
        cut.pop();
        assert!(import_preimages(&b, &mut &cut[..])
            .unwrap_err()
            .contains("truncated"));
        assert!(import_preimages(&b, &mut &b"XPREIMG9"[..]).is_err());
        let _ = fs::remove_dir_all(&base);
    }

    /// the depth of a packed key is its nibbles, not its byte length.
    #[test]
    fn node_kind_reads_leaf_extension_and_branch() {
        // [0x20 (even leaf path), 0x0102]
        assert_eq!(node_kind(&[0xc4, 0x20, 0x82, 1, 2]), Some((0, [0; 3])));
        // [0x00 (even extension path), 0x80]
        assert_eq!(node_kind(&[0xc3, 0x00, 0x81, 0x80]), Some((1, [0; 3])));
        // 17 empty items
        let mut b = vec![0xd1];
        b.extend([0x80; 17]);
        assert_eq!(node_kind(&b), Some((2, [0, 0, 16])));
        // a hash child, an inline child ([0x20, 0x01]) and 14 empty, then an empty value
        let mut body = vec![0xa0];
        body.extend([7u8; 32]);
        body.extend([0xc2, 0x20, 0x01]);
        body.extend([0x80; 15]);
        let mut b = vec![0xc0 + u8::try_from(body.len()).unwrap()];
        b.extend(body);
        assert_eq!(node_kind(&b), Some((2, [1, 1, 14])));
        assert_eq!(node_kind(&[0x80]), None);
        assert_eq!(node_kind(&[0xc1, 0x80]), None);
        assert_eq!(node_kind(&[]), None);
    }

    #[test]
    fn trie_shape_reads_the_depth_of_packed_keys() {
        use xone_state::pathpack::pack_key_nibs;
        let dir = std::env::temp_dir().join(format!("xone-dbtriep-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&dir.join("chain.mdbx"), &names).expect("open");
            let w = env.write().expect("write");
            for nibs in [vec![], vec![1u8], vec![1, 2, 3, 4, 5, 6, 7]] {
                w.put(T::TrieNodes, &pack_key_nibs(&[0], &nibs), &[0xc0; 10])
                    .expect("put");
            }
            let owner = [&[1u8][..], &[0x44; 32]].concat();
            w.put(T::TrieNodes, &pack_key_nibs(&owner, &[9; 40]), &[0xc0; 20])
                .expect("put");
            w.commit().expect("commit");
        }
        let s = trie_shape(&dir, 1).expect("shape");
        assert_eq!(s.account_depths.len(), 8);
        assert_eq!(
            (
                s.account_depths[0].0,
                s.account_depths[1].0,
                s.account_depths[7].0
            ),
            (1, 1, 1)
        );
        assert_eq!((s.storage_nodes, s.storage_max_depth), (1, 40));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trie_shape_counts_a_known_trie() {
        use alloy_primitives::B256;
        let dir = std::env::temp_dir().join(format!("xone-dbtrie-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let (big, small) = (B256::repeat_byte(0xbb), B256::repeat_byte(0x11));
        {
            // legacy one-byte-per-nibble keys: the unique-key layout of an older datadir
            let env = Env::open_unique_trie_nodes(&dir.join("chain.mdbx"), &names).expect("open");
            let w = env.write().expect("write");
            // account trie: root, two children at depth 1
            for k in [vec![0u8], vec![0, 1], vec![0, 2]] {
                w.put(T::TrieNodes, &k, &[0xc0; 10]).expect("put");
            }
            for (who, n) in [(big, 3u8), (small, 1)] {
                for i in 0..n {
                    let k = [&[1u8][..], who.as_slice(), &vec![i; usize::from(i)]].concat();
                    w.put(T::TrieNodes, &k, &[0xc0; 20]).expect("put");
                }
            }
            w.commit().expect("commit");
        }
        let s = trie_shape(&dir, 1).expect("shape");
        assert_eq!(s.account_depths, vec![(1, 11), (2, 24)]);
        assert_eq!(
            (s.storage_tries, s.storage_nodes, s.storage_max_depth),
            (2, 4, 2)
        );
        assert_eq!(s.top.len(), 1);
        assert_eq!((s.top[0].0, s.top[0].1), (big, 3));
        assert!(trie_shape_text(&s).contains("account trie: 3 nodes"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_reads_a_fixture_datadir() {
        let dir = std::env::temp_dir().join(format!("xone-dbmeta-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("xone")).unwrap();
        fs::write(
            dir.join(xone_node::datadir::MARKER),
            r#"{"chain_id":51,"genesis_hash":"0xabc"}"#,
        )
        .unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&dir.join("xone").join("chain.mdbx"), &names).expect("open");
            let w = env.write().expect("write");
            w.put(T::Meta, b"schema", &3u64.to_le_bytes()).unwrap();
            let link = xone_consensus::v2::commit::Link {
                number: 42,
                round: 0,
                hash: alloy_primitives::B256::repeat_byte(0x42),
                parent: alloy_primitives::B256::repeat_byte(0x41),
            };
            w.put(
                T::Meta,
                b"committed",
                &xone_sync::mdbx::codec::enc_link(&link),
            )
            .unwrap();
            w.put(T::Meta, b"state_history", &90_000u64.to_be_bytes())
                .unwrap();
            w.commit().expect("commit");
        }
        let v = metadata(&dir).expect("metadata");
        assert_eq!(v["chain_id"], 51);
        assert_eq!(v["network"], "apothem");
        assert_eq!(v["genesis_hash"], "0xabc");
        assert_eq!(v["schema"], 3);
        assert_eq!(v["committed"]["number"], 42);
        assert_eq!(v["state_history"], 90_000);
        assert_eq!(v["gcmode"], "full");
        let t = metadata_text(&v);
        assert!(t.contains("network: apothem\n"), "{t}");
        assert!(t.contains("committed.number: 42\n"), "{t}");
        assert!(t.contains("finalized_hash: unknown\n"), "{t}");
        assert!(metadata(&dir.join("missing")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn slot_changes_from_the_archive_index() {
        use alloy_primitives::{keccak256, Address, B256};
        let dir = std::env::temp_dir().join(format!("xone-dbchanges-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let (a, slot) = (Address::repeat_byte(0x52), B256::with_last_byte(4));
        let key = [keccak256(a).as_slice(), keccak256(slot).as_slice()].concat();
        {
            let env = Env::open(&dir.join("chain.mdbx"), &names).expect("open");
            let w = env.write().expect("write");
            for (m, prior) in [(5u64, 1u8), (9, 2)] {
                w.put(
                    T::StorageHistory,
                    &[&key[..], &m.to_be_bytes()].concat(),
                    &[prior],
                )
                .expect("put");
            }
            w.put(T::HashedStorages, &key, &[3]).expect("put");
            w.commit().expect("commit");
        }
        let q = |from, to, limit| ChangesQuery {
            address: a,
            slot: Some(slot),
            from,
            to,
            limit,
        };
        let r = changes_report(&dir, &q(0, u64::MAX, 100)).expect("report");
        let lines: Vec<serde_json::Value> = r
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(
            lines[0],
            serde_json::json!({"block": 5, "before": "0x1", "after": "0x2"})
        );
        assert_eq!(
            lines[1],
            serde_json::json!({"block": 9, "before": "0x2", "after": "0x3"})
        );
        assert_eq!(lines[2]["summary"]["source"], "history");
        let r = changes_report(&dir, &q(6, u64::MAX, 100)).expect("report");
        assert!(
            r.starts_with(r#"{"after":"0x3","before":"0x2","block":9}"#)
                || r.contains(r#""block":9"#),
            "{r}"
        );
        assert_eq!(r.lines().count(), 2, "{r}");
        let r = changes_report(&dir, &q(0, 6, 100)).expect("report");
        assert!(
            r.contains(r#""after":"0x2""#) && r.lines().count() == 2,
            "{r}"
        );
        let r = changes_report(&dir, &q(0, u64::MAX, 1)).expect("report");
        assert!(r.contains(r#""truncated":true"#), "{r}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stats_of_a_small_store() {
        let dir = std::env::temp_dir().join(format!("xone-dbstats-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        {
            let env = Env::open(&dir.join("chain.mdbx"), &names).expect("open");
            let w = env.write().expect("write");
            for i in 0u32..10 {
                w.put(T::CanonicalHeaders, &i.to_be_bytes(), &[1u8; 32])
                    .expect("put");
            }
            w.commit().expect("commit");
        }
        fs::create_dir_all(dir.join("static/headers")).expect("dir");
        fs::write(dir.join("static/headers/00000.seg"), [0u8; 1000]).expect("seg");
        let r = stats_report(&dir).expect("report");
        let line = |name: &str| {
            r.lines()
                .find(|l| l.split_whitespace().next() == Some(name))
                .map(|l| l.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
                .unwrap_or_else(Vec::new)
        };
        assert_eq!(
            line("CanonicalHeaders").get(1).map(String::as_str),
            Some("10"),
            "{r}"
        );
        assert_eq!(line("Total").get(1).map(String::as_str), Some("10"), "{r}");
        assert_eq!(
            line("static/headers").get(1).map(String::as_str),
            Some("1"),
            "{r}"
        );
        assert_eq!(
            line("static/headers").get(2).map(String::as_str),
            Some("1000"),
            "{r}"
        );
        assert!(stats_report(&dir.join("none")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod usage_tests {
    use super::*;

    #[test]
    fn sparse_files_missing_and_external_paths_are_reported() {
        let d = std::env::temp_dir().join(format!("xone-usage-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("dd/xone")).unwrap_or_else(|e| panic!("{e}"));
        // a 64 MiB sparse map holding almost nothing
        let f = fs::File::create(d.join("dd/xone/chain.mdbx")).unwrap_or_else(|e| panic!("{e}"));
        f.set_len(64 << 20).unwrap_or_else(|e| panic!("{e}"));
        let u = usage(&d.join("dd/xone/chain.mdbx")).unwrap_or_else(|| panic!("missing"));
        assert_eq!(u.apparent, 64 << 20);
        assert!(u.allocated < u.apparent, "{u:?}");
        assert!(usage(&d.join("nope")).is_none());
        let r = usage_report(&[
            ("datadir".into(), d.join("dd")),
            ("extra".into(), d.join("nope")),
        ]);
        assert!(r.contains("(missing)") && r.contains("64 MiB"), "{r}");
        let _ = fs::remove_dir_all(&d);
    }
}

#[cfg(test)]
mod diff_tests {
    use super::{diff::*, *};

    fn store(dir: &Path, rows: &[(T, Vec<u8>, Vec<u8>)]) {
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&dir.join("xone/chain.mdbx"), &names).unwrap_or_else(|e| panic!("{e}"));
        let w = env.write().unwrap_or_else(|e| panic!("{e}"));
        for (t, k, v) in rows {
            w.put(*t, k, v).unwrap_or_else(|e| panic!("{e}"));
        }
        w.commit().unwrap_or_else(|e| panic!("{e}"));
    }

    fn base(n: u32) -> Vec<(T, Vec<u8>, Vec<u8>)> {
        let mut r = vec![
            (T::Meta, b"schema".to_vec(), 2u64.to_le_bytes().to_vec()),
            (
                T::CanonicalHeaders,
                0u64.to_be_bytes().to_vec(),
                vec![0xaa; 32],
            ),
        ];
        for i in 0..n {
            r.push((T::PlainAccounts, i.to_be_bytes().to_vec(), vec![1; 8]));
        }
        r
    }

    fn opts() -> Opts {
        Opts {
            tables: T::ALL.to_vec(),
            from: vec![],
            to: None,
            max_diffs: 100,
        }
    }

    fn go(l: &Path, r: &Path, o: &Opts) -> (Option<Summary>, String) {
        let mut out = Vec::new();
        let s = run(l, r, o, &mut out).unwrap_or_else(|e| panic!("{e}"));
        (s, String::from_utf8(out).unwrap_or_default())
    }

    #[test]
    fn identical_changed_missing_extra_and_incompatible() {
        let d = std::env::temp_dir().join(format!("xone-dbdiff-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        // more rows than one page, so the merge crosses page boundaries on both sides
        let n = u32::try_from(DIFF_PAGE * 3 + 7).unwrap_or(0);
        store(&d.join("a"), &base(n));
        store(&d.join("b"), &base(n));
        let file = d.join("a/xone/chain.mdbx/mdbx.dat");
        let before = fs::read(&file).unwrap_or_else(|e| panic!("{e}"));
        let (s, _) = go(&d.join("a"), &d.join("b"), &opts());
        assert_eq!(
            s.map(|s| (s.compared, s.changed + s.missing + s.extra)),
            Some((u64::from(n) + 2, 0))
        );

        let mut c = base(n);
        c.retain(|(t, k, _)| !(*t == T::PlainAccounts && k == &2000u32.to_be_bytes().to_vec()));
        c.push((T::PlainAccounts, 5u32.to_be_bytes().to_vec(), vec![2; 8]));
        c.push((T::PlainAccounts, (n + 1).to_be_bytes().to_vec(), vec![3; 8]));
        store(&d.join("c"), &c);
        let (s, out) = go(&d.join("a"), &d.join("c"), &opts());
        let s = s.unwrap_or_default();
        assert_eq!((s.changed, s.missing, s.extra), (1, 1, 1), "{out}");
        assert!(
            out.lines().any(|l| l.contains(r#""kind":"changed""#)
                && l.contains(r#""key":"00000005""#)
                && l.contains(r#""right":"0202020202020202""#)),
            "{out}"
        );
        assert!(
            out.contains(&format!("\"key\":\"{}\"", hex(&2000u32.to_be_bytes()))),
            "{out}"
        );
        assert!(
            out.contains("missing_right") && out.contains("extra_right"),
            "{out}"
        );

        // a key range and a diff limit
        let o = Opts {
            tables: vec![T::PlainAccounts],
            from: 6u32.to_be_bytes().to_vec(),
            to: Some(2000u32.to_be_bytes().to_vec()),
            max_diffs: 100,
        };
        assert_eq!(
            go(&d.join("a"), &d.join("c"), &o)
                .0
                .map(|s| s.changed + s.missing + s.extra),
            Some(0)
        );
        let o = Opts {
            max_diffs: 1,
            ..opts()
        };
        let (s, out) = go(&d.join("a"), &d.join("c"), &o);
        assert!(s.is_some_and(|s| s.truncated), "{out}");
        assert_eq!(
            out.lines().filter(|l| l.contains("\"table\"")).count(),
            1,
            "{out}"
        );

        let mut other = base(1);
        other[1].2 = vec![0xbb; 32];
        store(&d.join("other"), &other);
        let (s, out) = go(&d.join("a"), &d.join("other"), &opts());
        assert!(s.is_none() && out.contains(r#""field":"genesis""#), "{out}");
        assert!(run(&d.join("a"), &d.join("none"), &opts(), &mut Vec::new()).is_err());
        assert!(
            fs::read(&file).unwrap_or_default() == before,
            "input changed"
        );
        let _ = fs::remove_dir_all(&d);
    }
}

/// `xone db prune --datadir <dir> [--network name | --chain name] [--history.bodies n]
/// [--history.receipts n]`.
fn prune_cmd(s: &ArgMatches) -> ExitCode {
    match prune_datadir(s) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(format!("db prune: {e}")),
    }
}

/// The chain `db prune`, `db unwind` and `db re-execute` open the datadir as: `--chain` (a built-in Ethereum network),
/// `--network` (a built-in XDC network), else the network the datadir's chain marker records.
/// A datadir with no marker needs one of the flags. The marker check at open still refuses a
/// datadir of another chain.
fn datadir_chain(s: &ArgMatches, cfg: &mut xone_node::Config) -> Result<(), String> {
    let xdc = |n: xone_chainspec::Network| {
        xone_node::Profile::of(n).ok_or_else(|| format!("{}: no built-in profile", n.name()))
    };
    if let Some(c) = s.get_one::<String>("chain") {
        cfg.ethereum_chain = Some(
            c.parse::<xone_chainspec::EthereumNetwork>()
                .map_err(|e| e.to_string())?,
        );
    } else if let Some(n) = s.get_one::<String>("network") {
        cfg.profile = Some(xdc(n
            .parse::<xone_chainspec::Network>()
            .map_err(|e| e.to_string())?)?);
    } else if let Some(eth) = ethereum_network_of(&cfg.datadir) {
        cfg.ethereum_chain = Some(eth);
    } else {
        cfg.profile = Some(xdc(xone_node::snapshot::network_of(&cfg.datadir)?)?);
    }
    Ok(())
}

fn prune_datadir(s: &ArgMatches) -> Result<String, String> {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let parse = |k: &str| -> Result<u64, String> {
        match s.get_one::<String>(k) {
            None => Ok(0),
            Some(v) => v.parse::<u64>().map_err(|_| format!("--{k}: not a number")),
        }
    };
    let bodies = parse("history.bodies")?;
    let receipts = parse("history.receipts")?;
    let logs = parse("history.logs")?;
    let headers_below = parse("test.headers-below")?;
    if bodies == 0 && receipts == 0 && headers_below == 0 {
        return Err("set --history.bodies and/or --history.receipts (0 keeps that class)".into());
    }
    let mut cfg = xone_node::Config {
        datadir,
        ..xone_node::Config::default()
    };
    datadir_chain(s, &mut cfg)?;
    cfg.sync.body_history = bodies;
    cfg.sync.receipt_history = receipts;
    cfg.sync.log_history = logs;
    let core = super::datadir_opts(&cfg)?;
    let before = core.held().map(|h| (h.bodies_from, h.receipts_from));
    if bodies != 0 || receipts != 0 {
        core.prune_history(0).map_err(|e| e.to_string())?;
    }
    if headers_below != 0 {
        prune_headers_below(&core, headers_below)?;
    }
    let after = core
        .held()
        .map(|h| (h.bodies_from, h.receipts_from, h.logs_from));
    let store = store_path(s);
    let _ = xone_node::autocompact::note_work(&store);
    Ok(format!(
        "pruned bodies/receipts {:?} -> {:?}",
        before, after
    ))
}

/// Test hook (`--test.headers-below n`, hidden): deletes the headers below block `n`, and the
/// bodies, receipts and state diffs up to block `n`, regardless of the consensus window, so the restart of a node whose canonical row of
/// block 0 is gone (the genesis is then checked against the chain marker) can be reached
/// on a short chain such as the 1800-block Apothem fixture. It writes a state checkpoint of the
/// head first, so the restart replays no block. The datadir may not follow the chain
/// after this; refused on XDC mainnet (chain 50) and Ethereum mainnet (chain 1).
fn prune_headers_below(core: &xone_node::services::core::Core, n: u64) -> Result<(), String> {
    use xone_sync::store::Store as _;
    let chain_id = core.spec.chain_id;
    if chain_id == 50 || chain_id == 1 {
        return Err(format!(
            "--test.headers-below is a test hook and is refused for chain id {chain_id}"
        ));
    }
    let (head, _) = core.head();
    if n > head {
        return Err(format!("--test.headers-below {n} is above the head {head}"));
    }
    // a state checkpoint of the head first: the restart then starts there and replays nothing
    // (a replay from an older checkpoint verifies blocks against the headers this deletes)
    core.checkpoint().map_err(|e| e.to_string())?;
    // records (bodies, receipts, state diffs) go up to and including block n: the state base
    // (the block below the first diff) must keep its header
    let records = n.saturating_add(1).min(head);
    core.chain
        .with_store_mut(|st| {
            st.set_prune_budget(None);
            st.prune(n, records)
        })
        .map_err(|e| e.to_string())?;
    core.hist.write().prune(n, records, records, 0);
    Ok(())
}

// `xone db unwind --datadir <dir> --to <n>`: roll the stopped node's head back
// to block `n` using [`xone_node::services::core::Core::unwind_to`]. Refuses to go below
// the committed block; requires the datadir lock (the node must be stopped).

fn reconstruct_cmd(s: &ArgMatches) -> ExitCode {
    match reconstruct_datadir(s) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn reconstruct_datadir(s: &ArgMatches) -> Result<String, String> {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let from = s
        .get_one::<String>("from")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| "--from: not a number".to_owned())
        })
        .transpose()?
        .unwrap_or(0);
    let batch = s
        .get_one::<String>("batch")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| "--batch: not a number".to_owned())
        })
        .transpose()?
        .unwrap_or(xone_node::reconstruct::DEFAULT_BATCH);
    let cfg = xone_node::Config {
        datadir: datadir.clone(),
        ..xone_node::Config::default()
    };
    let store = datadir.join("xone");
    // Core::open takes the datadir lock (the node must be stopped).
    let core = super::datadir(&cfg)?;
    let (head, _) = core.head();
    let to = s
        .get_one::<String>("to")
        .map(|v| {
            v.parse::<u64>()
                .map_err(|_| "--to: not a number".to_owned())
        })
        .transpose()?
        .unwrap_or(head);
    if to > head {
        return Err(format!("block {to} is above the current head {head}"));
    }
    let mut hist = xone_node::reconstruct::Scan::from_core(&core, to)?;
    let f = xone_node::reconstruct::run(&mut hist, &store, from, to, batch)
        .map_err(|e| e.to_string())?;
    Ok(format!(
        "reconstructed historical state through block {} (root {}); frontier at {}",
        f.at,
        f.root,
        xone_node::reconstruct::Frontier::path(&store).display()
    ))
}

fn unwind_cmd(s: &ArgMatches) -> ExitCode {
    match unwind_datadir(s) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

/// The built-in Ethereum network whose chain id and official genesis hash the datadir's marker
/// records; `None` for an XDC or private datadir, or one with no marker yet.
fn ethereum_network_of(datadir: &std::path::Path) -> Option<xone_chainspec::EthereumNetwork> {
    let m = xone_node::datadir::marker(datadir).ok()?;
    xone_chainspec::EthereumNetwork::ALL.into_iter().find(|n| {
        n.chain_id() == m.chain_id && n.official_genesis_hash().to_string() == m.genesis_hash
    })
}

fn unwind_datadir(s: &ArgMatches) -> Result<String, String> {
    let datadir = s
        .get_one::<String>("datadir")
        .map_or_else(|| xone_node::Config::default().datadir, PathBuf::from);
    let to = s
        .get_one::<String>("to")
        .ok_or("--to is required")?
        .parse::<u64>()
        .map_err(|_| "--to: not a number")?;
    let mut cfg = xone_node::Config {
        datadir,
        ..xone_node::Config::default()
    };
    datadir_chain(s, &mut cfg)?;
    let core = super::datadir(&cfg)?;
    let (head, hash) = core.head();
    if to > head {
        return Err(format!(
            "block {to} is above the current head {head} ({hash})"
        ));
    }
    if to == head {
        return Ok(format!("head is already {head} {hash}; nothing unwound"));
    }
    let dropped = core.unwind_to(to).map_err(|e| e.to_string())?;
    let (now, now_hash) = core.head();
    Ok(format!(
        "unwound head {head} {hash} -> {now} {now_hash}; {} block(s) removed",
        dropped.len()
    ))
}

#[cfg(test)]
mod checksum_tests {
    use super::*;
    use xone_db::mdbx::Env;

    #[test]
    fn the_same_rows_hash_the_same_and_a_change_is_visible() {
        let dir = std::env::temp_dir().join(format!(
            "xone-db-checksum-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let names: Vec<_> = T::ALL.iter().map(|t| t.name()).collect();
        let env = Env::open(&dir.join("chain.mdbx"), &names).expect("open");
        let w = env.write().expect("write");
        w.put(T::HashedAccounts, &[0x01], &[0xaa]).unwrap();
        w.put(T::HashedAccounts, &[0x02], &[0xbb]).unwrap();
        w.commit().unwrap();
        let rd = env.read().unwrap();
        let a = checksum_table(&rd, T::HashedAccounts, &[], None, None).unwrap();
        let b = checksum_table(&rd, T::HashedAccounts, &[], None, None).unwrap();
        assert_eq!(a.rows, 2);
        assert_eq!(a.keccak256, b.keccak256);
        assert_eq!(a.from.as_deref(), Some(&[0x01][..]));
        assert_eq!(a.to.as_deref(), Some(&[0x02][..]));
        assert!(!a.truncated);
        drop(rd);
        let w = env.write().expect("write");
        w.put(T::HashedAccounts, &[0x02], &[0xcc]).unwrap();
        w.commit().unwrap();
        let rd = env.read().unwrap();
        let c = checksum_table(&rd, T::HashedAccounts, &[], None, None).unwrap();
        assert_eq!(c.rows, 2);
        assert_ne!(c.keccak256, a.keccak256);
        let one = checksum_table(&rd, T::HashedAccounts, &[], None, Some(1)).unwrap();
        assert_eq!(one.rows, 1);
        assert!(one.truncated);
        assert_ne!(one.keccak256, c.keccak256);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
