//! Capped, permissioned write of a standard-trace JSON array under the datadir.
//!
//! `debug_standardTraceBlockToFile` and `debug_standardTraceBadBlockToFile` stream each
//! transaction into one file as it is produced, so the block is never held twice in memory
//! and a file cannot grow without a bound.

use crate::types::RpcError;
use serde_json::Value;
use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    time::SystemTime,
};

/// Maximum number of generated standard-trace files kept in a traces directory.
pub const MAX_TRACE_FILES: usize = 16;

/// File size cap as a multiple of `limits.response_bytes` (a block trace can exceed one RPC reply).
pub const FILE_CAP_FACTOR: usize = 16;

/// Byte cap for a standard-trace file written under the datadir.
pub fn file_cap(response_bytes: usize) -> usize {
    response_bytes.saturating_mul(FILE_CAP_FACTOR)
}

/// Refuse a stem that could escape the traces directory, or that is empty or contains a NUL byte.
pub fn check_stem(stem: &str) -> Result<(), RpcError> {
    if stem.is_empty()
        || stem.contains('\0')
        || stem.contains('/')
        || stem.contains('\\')
        || stem.contains("..")
    {
        return Err(RpcError::invalid_params("invalid trace file stem"));
    }
    Ok(())
}

/// A file name this node emits for `debug_standardTrace*ToFile`:
/// `0x{64 lowercase hex}-{block number}.json`, or the same with a `-bad` suffix.
pub fn is_generated_trace_name(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".json") else {
        return false;
    };
    let stem = stem.strip_suffix("-bad").unwrap_or(stem);
    let Some((hash, number)) = stem.split_once('-') else {
        return false;
    };
    is_block_hash_hex(hash) && !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
}

fn is_block_hash_hex(s: &str) -> bool {
    let Some(hex) = s.strip_prefix("0x") else {
        return false;
    };
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn too_large() -> RpcError {
    RpcError::new(-32003, "trace file too large")
}

fn io_err(e: io::Error) -> RpcError {
    RpcError::server(e.to_string())
}

/// Streaming JSON array of per-transaction traces, bounded by `cap` bytes.
pub struct TraceJsonArray<W: Write> {
    writer: W,
    cap: usize,
    written: usize,
    first: bool,
}

impl<W: Write> TraceJsonArray<W> {
    /// Start an array. `cap` must be at least 2 (`[]`).
    pub fn new(mut writer: W, cap: usize) -> Result<Self, RpcError> {
        if cap < 2 {
            return Err(too_large());
        }
        writer.write_all(b"[").map_err(io_err)?;
        Ok(Self {
            writer,
            cap,
            written: 1,
            first: true,
        })
    }

    /// Append one transaction's already-encoded trace. Errors if the file would exceed `cap`
    /// (counting the closing `]`).
    pub fn append(&mut self, v: &Value) -> Result<(), RpcError> {
        let mut piece = Vec::new();
        if !self.first {
            piece.push(b',');
        }
        serde_json::to_writer(&mut piece, v).map_err(|e| RpcError::server(e.to_string()))?;
        let next = self.written.saturating_add(piece.len()).saturating_add(1);
        if next > self.cap {
            return Err(too_large());
        }
        self.writer.write_all(&piece).map_err(io_err)?;
        self.written += piece.len();
        self.first = false;
        Ok(())
    }

    /// Close the array, flush, and return the inner writer.
    pub fn finish(mut self) -> Result<W, RpcError> {
        self.writer.write_all(b"]").map_err(io_err)?;
        self.written = self.written.saturating_add(1);
        if self.written > self.cap {
            return Err(too_large());
        }
        self.writer.flush().map_err(io_err)?;
        Ok(self.writer)
    }
}

/// On-disk writer: `create_new`, mode 0600, auto-removes a partial file unless [`Self::finish`] succeeds.
pub struct TraceFileWriter {
    path: PathBuf,
    inner: Option<TraceJsonArray<BufWriter<File>>>,
    finished: bool,
}

impl TraceFileWriter {
    /// Create `<dir>/<stem>.json`. An existing regular file of the same name is replaced; a
    /// symlink or other file type is refused. Older generated standard-trace files in `dir`
    /// are pruned first.
    pub fn create(dir: &Path, stem: &str, cap: usize) -> Result<Self, RpcError> {
        check_stem(stem)?;
        fs::create_dir_all(dir).map_err(io_err)?;
        let path = dir.join(format!("{stem}.json"));
        remove_existing_regular(&path)?;
        prune_trace_files(dir, MAX_TRACE_FILES.saturating_sub(1))?;
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path).map_err(io_err)?;
        let inner = TraceJsonArray::new(BufWriter::new(file), cap).inspect_err(|_| {
            let _ = fs::remove_file(&path);
        })?;
        Ok(Self {
            path,
            inner: Some(inner),
            finished: false,
        })
    }

    /// Append one transaction's trace, refusing a file that would pass `cap`.
    pub fn append(&mut self, v: &Value) -> Result<(), RpcError> {
        self.inner
            .as_mut()
            .ok_or_else(|| RpcError::internal("trace file writer is closed"))?
            .append(v)
    }

    /// Flush and return the path. A later drop will not delete the file.
    pub fn finish(mut self) -> Result<String, RpcError> {
        let inner = self
            .inner
            .take()
            .ok_or_else(|| RpcError::internal("trace file writer is closed"))?;
        match inner.finish() {
            Ok(mut w) => {
                w.flush().map_err(io_err)?;
                w.get_ref().sync_all().map_err(|e| {
                    let _ = fs::remove_file(&self.path);
                    io_err(e)
                })?;
                self.finished = true;
                Ok(self.path.display().to_string())
            }
            Err(e) => {
                let _ = fs::remove_file(&self.path);
                self.finished = true;
                Err(e)
            }
        }
    }
}

impl Drop for TraceFileWriter {
    fn drop(&mut self) {
        if !self.finished {
            self.inner.take();
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Write a finished body with `create_new` and mode 0600, pruning older files first.
pub fn write_body(dir: &Path, stem: &str, body: &[u8]) -> Result<String, RpcError> {
    check_stem(stem)?;
    fs::create_dir_all(dir).map_err(io_err)?;
    let path = dir.join(format!("{stem}.json"));
    remove_existing_regular(&path)?;
    prune_trace_files(dir, MAX_TRACE_FILES.saturating_sub(1))?;
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&path).map_err(io_err)?;
    if let Err(e) = file.write_all(body).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&path);
        return Err(io_err(e));
    }
    Ok(path.display().to_string())
}

/// Drop the oldest generated standard-trace files in `dir` until at most `keep` remain.
/// Other files, including `*.json` names this node did not generate, are left untouched.
pub fn prune_trace_files(dir: &Path, keep: usize) -> Result<(), RpcError> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io_err(e)),
    };
    let mut files: Vec<(SystemTime, PathBuf)> = Vec::new();
    for ent in rd {
        let ent = ent.map_err(io_err)?;
        let path = ent.path();
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_generated_trace_name(name) {
            continue;
        }
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_err(e)),
        };
        if !meta.is_file() {
            continue;
        }
        let mtime = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        files.push((mtime, path));
    }
    if files.len() <= keep {
        return Ok(());
    }
    files.sort_by_key(|(t, _)| *t);
    let drop_n = files.len() - keep;
    for (_, path) in files.into_iter().take(drop_n) {
        fs::remove_file(&path).map_err(io_err)?;
    }
    Ok(())
}

fn remove_existing_regular(path: &Path) -> Result<(), RpcError> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => fs::remove_file(path).map_err(io_err),
        Ok(_) => Err(RpcError::server(
            "trace path exists and is not a regular file",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(io_err(e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;

    fn tmp_dir() -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "xone-trace-file-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&p).expect("tmp");
        p
    }

    #[test]
    fn a_stem_with_a_path_separator_is_refused() {
        for stem in ["../escape", "a/b", "a\\b", "foo..bar/baz"] {
            let e = check_stem(stem).unwrap_err();
            assert!(
                e.message.contains("invalid trace file stem"),
                "{stem}: {e:?}"
            );
        }
        check_stem("0xabc-1").unwrap();
        // ".." alone is a path component, not a hash stem we would emit, and is refused.
        let e = check_stem("..").unwrap_err();
        assert!(e.message.contains("invalid trace file stem"), "{e:?}");
    }

    #[test]
    fn a_stem_that_is_empty_or_contains_nul_is_refused() {
        for stem in ["", "\0", "0xabc\0-1", "foo\0bar"] {
            let e = check_stem(stem).unwrap_err();
            assert!(
                e.message.contains("invalid trace file stem"),
                "{stem:?}: {e:?}"
            );
        }
        let dir = tmp_dir();
        let err = match TraceFileWriter::create(&dir, "", 16) {
            Err(e) => e,
            Ok(_) => panic!("empty stem must be refused"),
        };
        assert!(err.message.contains("invalid trace file stem"), "{err:?}");
        assert!(
            !dir.join(".json").exists(),
            "an empty stem must not create .json"
        );
        let err = write_body(&dir, "\0", b"[]").unwrap_err();
        assert!(err.message.contains("invalid trace file stem"), "{err:?}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn generated_trace_names_match_the_stems_the_handlers_emit() {
        let hash = format!("0x{:064x}", 0xabc_u128);
        assert!(is_generated_trace_name(&format!("{hash}-100.json")));
        assert!(is_generated_trace_name(&format!("{hash}-0-bad.json")));
        assert!(!is_generated_trace_name(&format!("{hash}-100.JSON")));
        assert!(!is_generated_trace_name(&format!("{hash}-100.json.bak")));
        assert!(!is_generated_trace_name("notes.json"));
        assert!(!is_generated_trace_name("new-block.json"));
        assert!(!is_generated_trace_name(&format!("{hash}-100-extra.json")));
        assert!(!is_generated_trace_name(".json"));
        assert!(!is_generated_trace_name(&format!(
            "0x{:064X}-100.json",
            0xabc_u128
        )));
    }

    #[test]
    fn memory_array_refuses_a_value_that_would_pass_the_cap() {
        let mut w = TraceJsonArray::new(Vec::new(), 16).unwrap();
        // start is `[` (1 byte); the cap counts a closing `]`. A 20-char JSON string
        // is 22 bytes quoted, so 1+22+1 exceeds 16. `"a"` is 3 bytes (1+3+1=5).
        let err = w.append(&json!("abcdefghijklmnopqrst")).unwrap_err();
        assert_eq!(err.code, -32003);
        w.append(&json!("a")).unwrap();
        let body = w.finish().unwrap();
        assert_eq!(body, br#"["a"]"#);
    }

    #[test]
    fn create_uses_create_new_and_0600_and_replaces_a_regular_file() {
        let dir = tmp_dir();
        let path = dir.join("block-1.json");
        fs::write(&path, b"old").unwrap();
        let mut w = TraceFileWriter::create(&dir, "block-1", 64).unwrap();
        w.append(&json!({"gas": 1})).unwrap();
        let got = w.finish().unwrap();
        assert_eq!(Path::new(&got), path.as_path());
        let body = fs::read(&path).unwrap();
        assert_eq!(body, br#"[{"gas":1}]"#);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "mode {mode:#o}");
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn append_stops_at_the_cap_and_removes_the_partial_file() {
        let dir = tmp_dir();
        let mut w = TraceFileWriter::create(&dir, "busy-1", 8).unwrap();
        let err = w.append(&json!("12345678")).unwrap_err();
        assert_eq!(err.code, -32003);
        assert!(err.message.contains("trace file too large"), "{err:?}");
        drop(w);
        assert!(
            !dir.join("busy-1.json").exists(),
            "partial file must be removed"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_keeps_only_the_newest_files() {
        let dir = tmp_dir();
        for i in 0..MAX_TRACE_FILES {
            let p = dir.join(generated_name(u64::try_from(i).unwrap()));
            fs::write(&p, b"[]").unwrap();
            let t = SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(u64::try_from(i).unwrap() + 1);
            let _ = filetime_set(&p, t);
        }
        let stem = generated_stem(100);
        let mut w = TraceFileWriter::create(&dir, &stem, 16).unwrap();
        w.append(&json!(1)).unwrap();
        w.finish().unwrap();
        let mut names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names.len(), MAX_TRACE_FILES, "{names:?}");
        assert!(names.contains(&format!("{stem}.json")), "{names:?}");
        assert!(
            !dir.join(generated_name(0)).exists(),
            "oldest generated file must be pruned: {names:?}"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn prune_leaves_files_that_do_not_match_the_generated_name_pattern() {
        let dir = tmp_dir();
        let foreign = ["notes.json", "operator-copy.json", "readme.txt", ".json"];
        // Give foreign files an older mtime than the generated traces so a
        // prune that ranked every *.json would delete them first.
        let old = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1);
        for name in foreign {
            let p = dir.join(name);
            fs::write(&p, b"keep").unwrap();
            let _ = filetime_set(&p, old);
        }
        for i in 0..MAX_TRACE_FILES {
            let p = dir.join(generated_name(u64::try_from(i).unwrap()));
            fs::write(&p, b"[]").unwrap();
            let t = SystemTime::UNIX_EPOCH
                + std::time::Duration::from_secs(u64::try_from(i).unwrap() + 10);
            let _ = filetime_set(&p, t);
        }
        prune_trace_files(&dir, MAX_TRACE_FILES).unwrap();
        for name in foreign {
            let body = fs::read(dir.join(name)).unwrap();
            assert_eq!(body, b"keep", "{name} must not be pruned or rewritten");
        }
        for i in 0..MAX_TRACE_FILES {
            assert!(
                dir.join(generated_name(u64::try_from(i).unwrap())).exists(),
                "generated {i} must be kept"
            );
        }
        fs::remove_dir_all(&dir).unwrap();
    }

    fn generated_stem(n: u64) -> String {
        format!("0x{n:064x}-{n}")
    }

    fn generated_name(n: u64) -> String {
        format!("{}.json", generated_stem(n))
    }

    fn filetime_set(path: &Path, t: SystemTime) -> std::io::Result<()> {
        // libc utimes via filetime is not a crate dep; use std::fs::File + set_modified.
        fs::File::open(path)?.set_modified(t)
    }
}
