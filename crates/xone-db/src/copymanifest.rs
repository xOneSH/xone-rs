//! Manifest of a physical chain-data copy (first part). The copy itself (MDBX copy plus the
//! matching immutable-segment generation) is not here. This module fixes what a finished copy must
//! carry and how a reader proves it complete: a versioned, checksummed list of files with their
//! lengths and keccak256 digests, the chain identity, the head and the schema. The manifest is
//! written last, so a copy without it, or with a manifest that does not verify, is incomplete.
//!
//! No key material belongs in a copy: a file name that looks like custody (`nodekey`, `keystore`,
//! `safety`, `jwt.hex`, `.password`) is refused when the manifest is built.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;

use alloy_primitives::{keccak256, B256};

pub const COPY_FORMAT: u32 = 1;
const MAGIC: &[u8; 8] = b"XONECOPY";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyFile {
    pub name: String,
    pub len: u64,
    pub digest: B256,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyManifest {
    pub chain_id: u64,
    pub genesis: B256,
    pub head: u64,
    pub head_hash: B256,
    pub schema: u32,
    pub files: Vec<CopyFile>,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CopyError {
    #[error("file name {0:?} is custody material or not a plain relative name")]
    Name(String),
    #[error("truncated or malformed manifest")]
    Malformed,
    #[error("unknown manifest format {0}")]
    Format(u32),
    #[error("manifest checksum does not match")]
    Checksum,
    #[error("file {0} is missing from the copy")]
    Missing(String),
    #[error("file {0} has length {got}, manifest says {want}", got = .1, want = .2)]
    Length(String, u64, u64),
    #[error("file {0} differs from the manifest digest")]
    Digest(String),
    #[error("{0}")]
    Io(String),
}

/// Whether this relative path is custody material, a lock, or not a plain name.
pub fn skip_copy_name(n: &str) -> bool {
    let low = n.to_ascii_lowercase();
    !name_ok(n)
        || n == "COPY.manifest"
        || low.ends_with(".lock")
        || low.contains("-lock")
        || low.rsplit('/').next() == Some("lock")
}

fn io_err(e: impl ToString) -> CopyError {
    CopyError::Io(e.to_string())
}

/// Length and keccak256 of a file, streamed.
pub fn hash_file(path: &Path) -> Result<(u64, B256), CopyError> {
    let mut f = File::open(path).map_err(|e| io_err(format!("{}: {e}", path.display())))?;
    let mut h = alloy_primitives::Keccak256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut len = 0u64;
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| io_err(format!("{}: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        len = len.saturating_add(n as u64);
    }
    Ok((len, h.finalize()))
}

/// Relative file paths under `dir`, files only, custody and locks omitted.
pub fn list_files(dir: &Path) -> Result<Vec<String>, CopyError> {
    let mut out = Vec::new();
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) -> Result<(), CopyError> {
        let rd = fs::read_dir(dir).map_err(|e| io_err(format!("{}: {e}", dir.display())))?;
        for e in rd {
            let e = e.map_err(|e| io_err(e.to_string()))?;
            let p = e.path();
            let rel = p
                .strip_prefix(base)
                .map_err(|_| io_err(format!("{}: not under copy root", p.display())))?;
            let name = rel.to_string_lossy().replace("\\", "/");
            let ft = e.file_type().map_err(|e| io_err(e.to_string()))?;
            if ft.is_dir() {
                if skip_copy_name(&name) {
                    continue;
                }
                walk(base, &p, out)?;
            } else if ft.is_file() && !skip_copy_name(&name) {
                out.push(name);
            }
        }
        Ok(())
    }
    if dir.is_dir() {
        walk(dir, dir, &mut out)?;
    }
    out.sort();
    Ok(out)
}

pub const MANIFEST_NAME: &str = "COPY.manifest";

/// Writes `COPY.manifest` last, after the listed files are already in `dir`.
pub fn write_manifest(dir: &Path, m: &CopyManifest) -> Result<(), CopyError> {
    let path = dir.join(MANIFEST_NAME);
    let mut f = File::create(&path).map_err(|e| io_err(format!("{}: {e}", path.display())))?;
    f.write_all(&m.encode())
        .map_err(|e| io_err(format!("{}: {e}", path.display())))?;
    f.sync_all()
        .map_err(|e| io_err(format!("{}: {e}", path.display())))?;
    Ok(())
}

pub fn load_manifest(dir: &Path) -> Result<CopyManifest, CopyError> {
    let path = dir.join(MANIFEST_NAME);
    let b = fs::read(&path).map_err(|e| io_err(format!("{}: {e}", path.display())))?;
    CopyManifest::decode(&b)
}

/// Checks every file named by the manifest in `dir`.
pub fn verify_dir(dir: &Path) -> Result<CopyManifest, CopyError> {
    let m = load_manifest(dir)?;
    m.verify(|name| {
        let p = dir.join(name);
        hash_file(&p).ok()
    })?;
    Ok(m)
}

/// Builds a manifest from the files already present in `dir`.
pub fn manifest_of(
    dir: &Path,
    chain_id: u64,
    genesis: B256,
    head: u64,
    head_hash: B256,
    schema: u32,
) -> Result<CopyManifest, CopyError> {
    let mut files = Vec::new();
    for name in list_files(dir)? {
        let (len, digest) = hash_file(&dir.join(&name))?;
        files.push(CopyFile { name, len, digest });
    }
    CopyManifest::new(CopyManifest {
        chain_id,
        genesis,
        head,
        head_hash,
        schema,
        files,
    })
}

fn name_ok(n: &str) -> bool {
    let low = n.to_ascii_lowercase();
    !n.is_empty()
        && !n.starts_with('/')
        && !n.split('/').any(|p| p.is_empty() || p == "." || p == "..")
        && n.len() <= 255
        && ![
            "nodekey",
            "keystore",
            "safety",
            "jwt.hex",
            ".password",
            "miner.password",
        ]
        .iter()
        .any(|w| low.contains(w))
}

impl CopyManifest {
    /// Refuses a custody-looking name before anything is encoded.
    pub fn new(mut m: CopyManifest) -> Result<Self, CopyError> {
        if let Some(f) = m.files.iter().find(|f| !name_ok(&f.name)) {
            return Err(CopyError::Name(f.name.clone()));
        }
        m.files.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(m)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut v = MAGIC.to_vec();
        v.extend_from_slice(&COPY_FORMAT.to_le_bytes());
        v.extend_from_slice(&self.chain_id.to_le_bytes());
        v.extend_from_slice(self.genesis.as_slice());
        v.extend_from_slice(&self.head.to_le_bytes());
        v.extend_from_slice(self.head_hash.as_slice());
        v.extend_from_slice(&self.schema.to_le_bytes());
        v.extend_from_slice(
            &u32::try_from(self.files.len())
                .unwrap_or(u32::MAX)
                .to_le_bytes(),
        );
        for f in &self.files {
            v.extend_from_slice(
                &u16::try_from(f.name.len())
                    .unwrap_or(u16::MAX)
                    .to_le_bytes(),
            );
            v.extend_from_slice(f.name.as_bytes());
            v.extend_from_slice(&f.len.to_le_bytes());
            v.extend_from_slice(f.digest.as_slice());
        }
        let sum = keccak256(&v);
        v.extend_from_slice(sum.as_slice());
        v
    }

    pub fn decode(b: &[u8]) -> Result<Self, CopyError> {
        let body_len = b.len().checked_sub(32).ok_or(CopyError::Malformed)?;
        let (body, sum) = b.split_at(body_len);
        if keccak256(body).as_slice() != sum {
            return Err(CopyError::Checksum);
        }
        let mut c = Cur(body);
        if c.take(8)? != MAGIC {
            return Err(CopyError::Malformed);
        }
        let fmt = c.u32()?;
        if fmt != COPY_FORMAT {
            return Err(CopyError::Format(fmt));
        }
        let (chain_id, genesis, head, head_hash, schema) =
            (c.u64()?, c.b256()?, c.u64()?, c.b256()?, c.u32()?);
        let n = c.u32()?;
        let mut files = Vec::new();
        for _ in 0..n {
            let l = usize::from(c.u16()?);
            let name = String::from_utf8(c.take(l)?.to_vec()).map_err(|_| CopyError::Malformed)?;
            if !name_ok(&name) {
                return Err(CopyError::Name(name));
            }
            files.push(CopyFile {
                name,
                len: c.u64()?,
                digest: c.b256()?,
            });
        }
        if !c.0.is_empty() {
            return Err(CopyError::Malformed);
        }
        Ok(Self {
            chain_id,
            genesis,
            head,
            head_hash,
            schema,
            files,
        })
    }

    /// Checks a copy against the manifest. `read(name)` returns the file's length and digest, or
    /// `None` when absent. The first problem is returned; none means the copy is complete.
    pub fn verify(&self, read: impl Fn(&str) -> Option<(u64, B256)>) -> Result<(), CopyError> {
        for f in &self.files {
            let (len, digest) = read(&f.name).ok_or_else(|| CopyError::Missing(f.name.clone()))?;
            if len != f.len {
                return Err(CopyError::Length(f.name.clone(), len, f.len));
            }
            if digest != f.digest {
                return Err(CopyError::Digest(f.name.clone()));
            }
        }
        Ok(())
    }
}

struct Cur<'a>(&'a [u8]);

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], CopyError> {
        let (a, b) = (
            self.0.get(..n).ok_or(CopyError::Malformed)?,
            self.0.get(n..).ok_or(CopyError::Malformed)?,
        );
        self.0 = b;
        Ok(a)
    }
    fn u16(&mut self) -> Result<u16, CopyError> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().map_err(|_| CopyError::Malformed)?,
        ))
    }
    fn u32(&mut self) -> Result<u32, CopyError> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| CopyError::Malformed)?,
        ))
    }
    fn u64(&mut self) -> Result<u64, CopyError> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| CopyError::Malformed)?,
        ))
    }
    fn b256(&mut self) -> Result<B256, CopyError> {
        Ok(B256::from_slice(self.take(32)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn sample() -> (CopyManifest, HashMap<String, Vec<u8>>) {
        let files: HashMap<String, Vec<u8>> = [
            ("chain.mdbx".to_string(), vec![1u8; 100]),
            ("static/headers.0".to_string(), vec![2u8; 50]),
        ]
        .into();
        let m = CopyManifest::new(CopyManifest {
            chain_id: 51,
            genesis: B256::repeat_byte(9),
            head: 1234,
            head_hash: B256::repeat_byte(8),
            schema: 3,
            files: files
                .iter()
                .map(|(n, d)| CopyFile {
                    name: n.clone(),
                    len: u64::try_from(d.len()).unwrap(),
                    digest: keccak256(d),
                })
                .collect(),
        })
        .unwrap();
        (m, files)
    }

    fn reader(f: &HashMap<String, Vec<u8>>) -> impl Fn(&str) -> Option<(u64, B256)> + '_ {
        move |n| {
            f.get(n)
                .map(|d| (u64::try_from(d.len()).unwrap(), keccak256(d)))
        }
    }

    /// The streamed digest is the one-shot keccak256 of the bytes, across the 64 KiB read
    /// boundary, so a manifest written before the hasher change still verifies.
    #[test]
    fn hash_file_is_the_keccak256_of_the_whole_file() {
        let dir = std::env::temp_dir().join(format!("xone-db-hash-file-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for len in [0usize, 1, 64 * 1024, 64 * 1024 + 1, 200_003] {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let p = dir.join(format!("f{len}"));
            std::fs::write(&p, &data).unwrap();
            assert_eq!(
                hash_file(&p).unwrap(),
                (u64::try_from(len).unwrap(), keccak256(&data))
            );
        }
        assert_eq!(
            hash_file(&dir.join("f0")).unwrap().1,
            alloy_primitives::b256!(
                "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
            )
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn round_trip_and_complete_copy_verifies() {
        let (m, files) = sample();
        assert_eq!(CopyManifest::decode(&m.encode()).unwrap(), m);
        assert_eq!(m.verify(reader(&files)), Ok(()));
    }

    #[test]
    fn an_incomplete_or_altered_copy_is_named() {
        let (m, mut files) = sample();
        files.get_mut("chain.mdbx").unwrap()[3] ^= 1;
        assert_eq!(
            m.verify(reader(&files)),
            Err(CopyError::Digest("chain.mdbx".into()))
        );
        files.get_mut("chain.mdbx").unwrap().push(0);
        assert!(matches!(
            m.verify(reader(&files)),
            Err(CopyError::Length(..))
        ));
        files.remove("chain.mdbx");
        assert_eq!(
            m.verify(reader(&files)),
            Err(CopyError::Missing("chain.mdbx".into()))
        );
    }

    #[test]
    fn truncation_and_flipped_bytes_never_decode() {
        let (m, _) = sample();
        let b = m.encode();
        for n in 0..b.len() {
            assert!(CopyManifest::decode(&b[..n]).is_err(), "cut at {n}");
        }
        for i in 0..b.len() {
            let mut x = b.clone();
            x[i] ^= 1;
            assert!(CopyManifest::decode(&x).is_err(), "flip at {i}");
        }
    }

    #[test]
    fn custody_and_path_escape_names_are_refused() {
        for n in [
            "nodekey",
            "keystore/UTC--1",
            "datadir/safety/record",
            "jwt.hex",
            "../x",
            "/abs",
            "a//b",
            "",
        ] {
            let e = CopyManifest::new(CopyManifest {
                chain_id: 1,
                genesis: B256::ZERO,
                head: 0,
                head_hash: B256::ZERO,
                schema: 1,
                files: vec![CopyFile {
                    name: n.into(),
                    len: 0,
                    digest: B256::ZERO,
                }],
            });
            assert!(matches!(e, Err(CopyError::Name(_))), "{n}");
        }
    }
}
