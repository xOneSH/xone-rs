//! One durable file write for every file the node replaces in place.

use std::{fs, io, path::Path};

/// Writes `bytes` to `path` through a sibling temporary file `.<file>.xone-tmp`: write, fsync the
/// file, rename over `path`, fsync the directory. After a power loss `path` holds the old or the
/// new content, never an empty or torn file. The temporary file is removed on error. The parent
/// directory must exist.
pub fn write_durable(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a file path"))?;
    let tmp = dir.join(format!(".{}.xone-tmp", name.to_string_lossy()));
    let r = (|| {
        use io::Write;
        let mut f = fs::File::create(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        fs::File::open(dir)?.sync_all()
    })();
    if r.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Dir(std::path::PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let d = std::env::temp_dir().join(format!("xone-fsutil-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            Dir(d)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn writes_overwrites_and_leaves_no_temp_file() {
        let d = Dir::new("overwrite");
        let p = d.path().join("a.toml");
        write_durable(&p, b"one").unwrap();
        write_durable(&p, b"two").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        let names: Vec<_> = fs::read_dir(d.path()).unwrap().flatten().collect();
        assert_eq!(names.len(), 1, "{names:?}");
    }

    #[test]
    fn names_that_share_a_stem_do_not_collide() {
        let d = Dir::new("stem");
        let (a, b) = (d.path().join("a.toml"), d.path().join("a.toml.new"));
        write_durable(&a, b"A").unwrap();
        write_durable(&b, b"B").unwrap();
        assert_eq!(
            (fs::read(&a).unwrap(), fs::read(&b).unwrap()),
            (b"A".to_vec(), b"B".to_vec())
        );
    }

    #[test]
    fn a_failed_write_keeps_the_old_file_and_removes_the_temp_file() {
        let d = Dir::new("fail");
        let p = d.path().join("a.json");
        write_durable(&p, b"old").unwrap();
        // the target is now a non-empty directory: the rename fails after the temp file is written
        let q = d.path().join("dir");
        fs::create_dir_all(q.join("x")).unwrap();
        assert!(write_durable(&q, b"new").is_err());
        assert_eq!(fs::read(&p).unwrap(), b"old");
        assert!(!d.path().join(".dir.xone-tmp").exists());
        // a missing parent fails without creating anything
        assert!(write_durable(&d.path().join("no/such/f"), b"x").is_err());
    }
}
