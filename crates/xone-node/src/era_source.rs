//! #2623: era1 / EraE files as a block source of the Engine API backfill (`--era.path`,
//! `--era.url`).
//!
//! The backfill asks for the bodies of walked headers. For a block in an epoch file of the
//! directory or the mirror (8192 blocks per file), the source loads that file once, verifies it
//! as `xone import-era` / `import-erae` do, and serves each body whose block hash equals the
//! walked header at that height. A missing file, a file that fails a check, or a hash on another
//! branch leaves the block to the peers; a failing epoch is logged once and not tried again.
//! A mirror file is downloaded into `<datadir>/xone/era-cache` against the mirror's checksum
//! list (no checksum: not used) and deleted once read.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

use alloy_primitives::B256;
use xone_consensus::verify::Body;
use xone_sync::{era1, erae};

use crate::{
    era_history::{ERA, MAINNET_GENESIS},
    fetch::{self, Checksum},
};

static BLOCKS: AtomicU64 = AtomicU64::new(0);
static FAILURES: AtomicU64 = AtomicU64::new(0);

/// `xone_era_blocks_total`: bodies the backfill took from era files.
pub fn blocks() -> u64 {
    BLOCKS.load(Relaxed)
}

/// `xone_era_file_failures_total`: epoch files that were missing a checksum, failed to download
/// or failed a check.
pub fn failures() -> u64 {
    FAILURES.load(Relaxed)
}

/// The sha256 of `name` in a checksum list: `<sha> <name>` lines are matched by name; a list of
/// bare digests is in the name order of the whole listing (`all`), as the mirrors publish it.
pub fn checksum_for(sums: &str, all: &[String], name: &str) -> Option<Checksum> {
    let parse =
        |h: &str| Checksum::parse(&format!("sha256:{}", h.trim().trim_start_matches("0x"))).ok();
    let lines: Vec<&str> = sums.lines().filter(|l| !l.trim().is_empty()).collect();
    if lines.iter().any(|l| l.split_whitespace().count() > 1) {
        return lines.iter().find_map(|l| {
            let mut w = l.split_whitespace();
            let h = w.next()?;
            (w.next()?.trim_start_matches('*') == name).then(|| parse(h))?
        });
    }
    let i = all.iter().position(|n| n == name)?;
    lines.get(i).and_then(|l| parse(l))
}

/// The largest index page or checksum file read from a mirror; both are read whole into memory
/// (GAP-1328).
const MAX_LISTING: u64 = fetch::Kind::Listing.default_max();

/// Names an index page links that `is_file` accepts, sorted, and the mirror's checksums file
/// named `sums_name` (none when the mirror has no such file). Both are downloaded into `tmp`.
pub fn listing_files(
    base: &str,
    tmp: &Path,
    is_file: fn(&str) -> bool,
    sums_name: &str,
) -> Result<(Vec<String>, Option<String>), String> {
    fs::create_dir_all(tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let index = tmp.join("index.html");
    let _ = fs::remove_file(&index);
    fetch::download_max(base, &index, None, MAX_LISTING)?;
    let html = fs::read_to_string(&index).map_err(|e| e.to_string())?;
    let mut names: Vec<String> = html
        .split("href=\"")
        .skip(1)
        .filter_map(|s| s.split('"').next())
        .filter(|n| is_file(n))
        .map(str::to_string)
        .collect();
    names.sort();
    names.dedup();
    let sums = tmp.join(sums_name);
    let _ = fs::remove_file(&sums);
    let sums = fetch::download_max(&format!("{base}{sums_name}"), &sums, None, MAX_LISTING)
        .ok()
        .and_then(|_| fs::read_to_string(&sums).ok());
    Ok((names, sums))
}

fn is_era1(n: &str) -> bool {
    n.ends_with(".era1") && !n.contains('/')
}

fn is_erae(n: &str) -> bool {
    erae::is_erae_name(n) && !n.contains('/')
}

/// The epoch of an era1 / EraE file name (`<network>-<epoch>-...`).
pub fn epoch_of(name: &str) -> Option<u64> {
    if !is_era1(name) && !is_erae(name) {
        return None;
    }
    name.split('-').nth(1)?.parse().ok()
}

enum Origin {
    Dir(PathBuf),
    Url {
        base: String,
        cache: PathBuf,
        /// Every listed name (the order bare-digest lists follow) and the checksum list.
        all: Vec<String>,
        sums: String,
    },
}

/// One epoch's verified blocks by number: the block hash and the body not yet served.
type Loaded = HashMap<u64, (B256, Body)>;

pub struct EraSource {
    origin: Origin,
    files: BTreeMap<u64, String>,
    mainnet: bool,
    loaded: Option<(u64, Loaded)>,
    failed: HashSet<u64>,
}

impl EraSource {
    /// A directory source: its era1 / EraE files by epoch.
    pub fn dir(dir: &Path, genesis: B256) -> Result<Self, String> {
        let mut files = BTreeMap::new();
        for e in fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let Some(name) = e.ok().and_then(|e| e.file_name().into_string().ok()) else {
                continue;
            };
            if let Some(ep) = epoch_of(&name) {
                files.entry(ep).or_insert(name);
            }
        }
        Ok(Self::new(Origin::Dir(dir.to_path_buf()), files, genesis))
    }

    /// A mirror source: the files its index lists, with the mirror's checksum list
    /// (`checksums.txt` for era1, `checksums_sha256.txt` for EraE). `cache` holds a file while it
    /// is read.
    pub fn url(url: &str, cache: &Path, genesis: B256) -> Result<Self, String> {
        if !fetch::is_url(url) {
            return Err(format!("{url}: an https URL (or http on a loopback host)"));
        }
        let base = format!("{}/", url.trim_end_matches('/'));
        let idx = cache.join(".index");
        let (mut all, mut sums) = listing_files(&base, &idx, is_era1, "checksums.txt")?;
        if all.is_empty() {
            (all, sums) = listing_files(&base, &idx, is_erae, "checksums_sha256.txt")?;
        }
        let _ = fs::remove_dir_all(&idx);
        if all.is_empty() {
            return Err(format!("{url}: the index lists no era1 or EraE file"));
        }
        let files = all
            .iter()
            .filter_map(|n| epoch_of(n).map(|e| (e, n.clone())))
            .collect();
        let origin = Origin::Url {
            base,
            cache: cache.to_path_buf(),
            all,
            sums: sums.unwrap_or_default(),
        };
        Ok(Self::new(origin, files, genesis))
    }

    fn new(origin: Origin, files: BTreeMap<u64, String>, genesis: B256) -> Self {
        Self {
            origin,
            files,
            mainnet: genesis == MAINNET_GENESIS,
            loaded: None,
            failed: HashSet::new(),
        }
    }

    /// The highest block number an epoch file of this source may hold.
    pub fn last_epoch(&self) -> Option<u64> {
        self.files.keys().next_back().copied()
    }

    /// The bodies of `wanted` (number, walked hash) this source holds, in request order. The rest
    /// are left to peers.
    pub fn bodies(&mut self, wanted: &[(u64, B256)]) -> Vec<(B256, Body)> {
        let mut out = Vec::new();
        for &(n, hash) in wanted {
            let ep = n / ERA;
            if self.loaded.as_ref().map(|(e, _)| *e) != Some(ep) {
                if self.failed.contains(&ep) || !self.files.contains_key(&ep) {
                    continue;
                }
                match self.load(ep) {
                    Ok(m) => self.loaded = Some((ep, m)),
                    Err(e) => {
                        FAILURES.fetch_add(1, Relaxed);
                        self.failed.insert(ep);
                        self.loaded = None;
                        eprintln!("engine-sync: era epoch {ep}: {e}; its blocks come from peers");
                        continue;
                    }
                }
            }
            let Some((_, m)) = self.loaded.as_mut() else {
                continue;
            };
            if m.get(&n).is_some_and(|(h, _)| *h == hash) {
                if let Some((_, body)) = m.remove(&n) {
                    BLOCKS.fetch_add(1, Relaxed);
                    out.push((hash, body));
                }
            }
        }
        out
    }

    fn load(&self, ep: u64) -> Result<Loaded, String> {
        let name = self.files.get(&ep).ok_or("no file")?;
        let (raw, sums) = match &self.origin {
            Origin::Dir(dir) => {
                let raw = fs::read(dir.join(name)).map_err(|e| format!("{name}: {e}"))?;
                let sums = fs::read_to_string(dir.join("checksums_sha256.txt")).ok();
                (raw, sums)
            }
            Origin::Url {
                base,
                cache,
                all,
                sums,
            } => {
                let sum = checksum_for(sums, all, name)
                    .ok_or_else(|| format!("{name}: no checksum in the mirror's list"))?;
                fs::create_dir_all(cache).map_err(|e| format!("{}: {e}", cache.display()))?;
                let dest = cache.join(name);
                // GAP-1332: the file is read whole into memory, so the era maximum applies
                // even when the mirror declares a length
                let got = fetch::download_max(
                    &format!("{base}{name}"),
                    &dest,
                    Some(&sum),
                    fetch::Kind::Era.default_max(),
                );
                let raw = got.and_then(|_| fs::read(&dest).map_err(|e| e.to_string()));
                let _ = fs::remove_file(&dest);
                (raw.map_err(|e| format!("{name}: {e}"))?, None)
            }
        };
        let blocks = if is_era1(name) {
            verified_era1(&raw, name, self.mainnet)?
        } else {
            verified_erae(&raw, name, sums.as_deref())?
        };
        let mut m = HashMap::new();
        for (header, body) in blocks {
            if header.number / ERA != ep {
                return Err(format!(
                    "{name}: block {} is not in epoch {ep}",
                    header.number
                ));
            }
            m.insert(header.number, (header.hash(), body));
        }
        Ok(m)
    }
}

type Parts = Vec<(xone_primitives::Header, Body)>;

/// The checks of `xone import-era`: layout, links, total difficulty, the accumulator root
/// against the name and, for a full mainnet epoch, the built-in roots.
fn verified_era1(raw: &[u8], name: &str, mainnet: bool) -> Result<Parts, String> {
    let e = era1::read(raw).map_err(|e| format!("{name}: {e}"))?;
    era1::verify(&e).map_err(|e| format!("{name}: {e}"))?;
    let full = u64::try_from(e.blocks.len()).is_ok_and(|n| n == ERA);
    let builtin = (mainnet && full).then(era1::mainnet_accumulators);
    era1::check_known(&e, name, builtin.as_deref()).map_err(|e| format!("{name}: {e}"))?;
    e.blocks
        .iter()
        .map(|b| era1::parts_of(b).map_err(|e| format!("{name}: {e}")))
        .collect()
}

/// The checks of `xone import-erae`: sha256 against the directory's list when it has one, layout,
/// links, and total difficulty and accumulator when present.
fn verified_erae(raw: &[u8], name: &str, sums: Option<&str>) -> Result<Parts, String> {
    if let Some(sums) = sums {
        let want = erae::checksum_for(sums, name)
            .ok_or_else(|| format!("{name}: no checksum in the list"))?;
        let got = erae::sha256_hex(raw);
        if got != want {
            return Err(format!("{name}: checksum {got} does not match {want}"));
        }
    }
    let e = erae::read(raw).map_err(|e| format!("{name}: {e}"))?;
    erae::verify(&e).map_err(|e| format!("{name}: {e}"))?;
    e.blocks
        .iter()
        .map(|b| erae::parts_of(b).map_err(|e| format!("{name}: {e}")))
        .collect()
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::io::{BufRead, BufReader, Write};

    use super::*;
    use xone_primitives::Header;

    /// Post-merge blocks `start..start + n` with empty bodies, linked by parent hash.
    fn chain(start: u64, n: u64) -> Vec<erae::Block> {
        let mut out: Vec<erae::Block> = Vec::new();
        for i in 0..n {
            let mut h = Header {
                number: start + i,
                gas_limit: 5000,
                timestamp: 1_700_000_000 + i,
                ethereum_layout: true,
                ..Header::default()
            };
            if let Some(p) = out.last() {
                h.parent_hash = p.header.hash();
            }
            let header_rlp = alloy_rlp::encode(&h);
            out.push(erae::Block {
                header: h,
                header_rlp,
                body_rlp: vec![0xc2, 0xc0, 0xc0],
                slim_receipts_rlp: vec![0xc0],
                total_difficulty: None,
            });
        }
        out
    }

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-era-src-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn wanted(blocks: &[erae::Block]) -> Vec<(u64, B256)> {
        blocks
            .iter()
            .map(|b| (b.header.number, b.header.hash()))
            .collect()
    }

    #[test]
    fn a_directory_serves_the_walked_blocks_and_leaves_the_rest_to_peers() {
        let dir = scratch("dir");
        let blocks = chain(2 * ERA, 4);
        let name = erae::file_name("hoodi", 2, blocks[3].header.hash());
        fs::write(dir.join(&name), erae::write(&blocks).unwrap()).unwrap();
        let mut src = EraSource::dir(&dir, B256::ZERO).unwrap();
        assert_eq!(src.last_epoch(), Some(2));
        let mut want = wanted(&blocks);
        // another branch at height 2, and a block of an epoch with no file
        want[2].1 = B256::repeat_byte(7);
        want.push((3 * ERA, B256::repeat_byte(8)));
        let got: Vec<B256> = src.bodies(&want).into_iter().map(|(h, _)| h).collect();
        assert_eq!(got, vec![want[0].1, want[1].1, want[3].1]);
        // a body is served once; a refused block is asked of peers again
        assert!(src.bodies(&want[..1]).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_corrupted_file_falls_back_to_peers_and_is_not_read_again() {
        let dir = scratch("bad");
        let mut blocks = chain(ERA, 3);
        // a broken parent link fails verification
        blocks[2].header.parent_hash = B256::repeat_byte(1);
        blocks[2].header_rlp = alloy_rlp::encode(&blocks[2].header);
        let name = erae::file_name("hoodi", 1, blocks[2].header.hash());
        fs::write(dir.join(&name), erae::write(&blocks).unwrap()).unwrap();
        let mut src = EraSource::dir(&dir, B256::ZERO).unwrap();
        let before = failures();
        assert!(src.bodies(&wanted(&blocks)).is_empty());
        assert!(src.bodies(&wanted(&blocks)).is_empty());
        assert_eq!(failures() - before, 1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A loopback mirror serving `files` (name, body) and an index linking them.
    fn mirror(files: Vec<(String, Vec<u8>)>) -> String {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", l.local_addr().unwrap());
        std::thread::spawn(move || {
            for s in l.incoming().flatten() {
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut path = String::new();
                loop {
                    let mut line = String::new();
                    if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if let Some(p) = line.strip_prefix("GET ") {
                        path = p.split(' ').next().unwrap_or("/").to_owned();
                    }
                }
                let name = path.trim_start_matches('/');
                let body = if name.is_empty() {
                    let links: String = files
                        .iter()
                        .map(|(n, _)| format!("<a href=\"{n}\">{n}</a>\n"))
                        .collect();
                    Some(links.into_bytes())
                } else {
                    files
                        .iter()
                        .find(|(n, _)| n == name)
                        .map(|(_, b)| b.clone())
                };
                let mut s = s;
                let _ = match body {
                    Some(b) => s
                        .write_all(
                            format!(
                                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                b.len()
                            )
                            .as_bytes(),
                        )
                        .and_then(|()| s.write_all(&b)),
                    None => s.write_all(
                        b"HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                    ),
                };
            }
        });
        url
    }

    #[test]
    fn a_mirror_file_is_used_only_with_a_matching_checksum() {
        let cache = scratch("url");
        let (a, b) = (chain(0, 3), chain(ERA, 3));
        let (raw_a, raw_b) = (erae::write(&a).unwrap(), erae::write(&b).unwrap());
        let (na, nb) = (
            erae::file_name("hoodi", 0, a[2].header.hash()),
            erae::file_name("hoodi", 1, b[2].header.hash()),
        );
        // epoch 1 has no checksum line: peers serve it
        let sums = erae::checksum_line(&raw_a, &na);
        let url = mirror(vec![
            (na, raw_a),
            (nb, raw_b),
            ("checksums_sha256.txt".into(), sums.into_bytes()),
        ]);
        let mut src = EraSource::url(&url, &cache, B256::ZERO).unwrap();
        assert_eq!(src.bodies(&wanted(&a)).len(), 3);
        assert!(src.bodies(&wanted(&b)).is_empty());
        // the downloaded file is not kept
        let left = fs::read_dir(&cache).map_or(0, Iterator::count);
        assert_eq!(left, 0);
        let _ = fs::remove_dir_all(&cache);
    }
}
