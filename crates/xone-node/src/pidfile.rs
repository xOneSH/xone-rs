//! An operator-selected PID file: written atomically at start, removed only by the
//! process that created it on a clean stop, and left behind after a crash.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

/// A PID file this process created. Dropping it removes the file when the contents still name us.
#[derive(Debug)]
pub struct PidFile {
    path: PathBuf,
    pid: u32,
}

impl PidFile {
    /// The checks of [`Self::create`] with no write: a symbolic link, a non-regular file, a
    /// missing parent directory and a file that still names a running process are refused.
    pub fn check(path: &Path) -> Result<(), String> {
        if path.as_os_str().is_empty() {
            return Err("path is empty".into());
        }
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        if !parent.is_dir() {
            return Err(format!(
                "{}: parent directory does not exist",
                path.display()
            ));
        }
        if let Ok(meta) = path.symlink_metadata() {
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "{}: refusing to follow a symbolic link",
                    path.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!("{}: not a regular file", path.display()));
            }
            if let Some(existing) = read_pid(path)? {
                if existing != current_pid() && pid_alive(existing) {
                    return Err(format!(
                        "{}: already owned by running process {existing}",
                        path.display()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validates `path` (see [`Self::check`]) and writes the current process id.
    pub fn create(path: &Path) -> Result<Self, String> {
        Self::check(path)?;
        let pid = current_pid();
        let tmp = tmp_path(path);
        // remove whatever is at the temp name (a link itself, not its target), then
        // create it only if nothing is there, so the open never follows a link placed in between.
        match fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(format!("{}: {e}", tmp.display())),
        }
        {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
            writeln!(f, "{pid}").map_err(|e| format!("{}: {e}", tmp.display()))?;
            f.sync_all()
                .map_err(|e| format!("{}: {e}", tmp.display()))?;
        }
        fs::rename(&tmp, path).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            format!("{}: {e}", path.display())
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            pid,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PidFile {
    fn drop(&mut self) {
        // Only unlink the file we wrote, and only if it still names this process.
        if self
            .path
            .symlink_metadata()
            .map(|m| m.file_type().is_symlink())
            .unwrap_or(true)
        {
            return;
        }
        if read_pid(&self.path).ok().flatten() == Some(self.pid) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn tmp_path(path: &Path) -> PathBuf {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("xone.pid");
    path.with_file_name(format!(".{name}.tmp"))
}

fn current_pid() -> u32 {
    std::process::id()
}

fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    Path::new("/proc").join(pid.to_string()).exists()
}

fn read_pid(path: &Path) -> Result<Option<u32>, String> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let t = text.trim();
    if t.is_empty() {
        return Ok(None);
    }
    t.parse::<u32>()
        .map(Some)
        .map_err(|_| format!("{}: not a process id", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::process::{Command, Stdio};
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn dir() -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "xone-pidfile-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn writes_the_current_pid_and_removes_it_on_drop() {
        let d = dir();
        let p = d.join("xone.pid");
        let f = PidFile::create(&p).unwrap_or_else(|e| panic!("{e}"));
        let text = fs::read_to_string(&p).unwrap();
        assert_eq!(text.trim(), std::process::id().to_string());
        drop(f);
        assert!(!p.exists(), "clean stop removes the file");
    }

    /// a link at the temp name is removed, not written through.
    #[test]
    fn audit_gap1339_a_link_at_the_temp_name_is_not_followed() {
        let d = dir();
        let victim = d.join("victim");
        fs::write(&victim, b"keep").unwrap();
        let p = d.join("xone.pid");
        symlink(&victim, tmp_path(&p)).unwrap();
        let f = PidFile::create(&p).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert!(!p.symlink_metadata().unwrap().file_type().is_symlink());
        drop(f);
        let _ = fs::remove_dir_all(&d);
    }

    /// whatever stands at the temp name (a link to a file, a dangling link, a link to a directory,
    /// an old regular file, at any mode) for generated pid file names: the pid file is made, the
    /// link target is never written and no link is left at the final name.
    #[test]
    fn whatever_stands_at_the_temp_name_is_replaced_not_followed() {
        use std::os::unix::fs::PermissionsExt;
        for name in ["xone.pid", "a", "x y.pid", "n.1", "..dots", "ünï.pid"] {
            for kind in 0..4u8 {
                for mode in [0o000, 0o400, 0o600, 0o644, 0o777] {
                    let d = dir();
                    let victim = d.join("victim");
                    fs::write(&victim, b"keep").unwrap();
                    fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
                    let sub = d.join("subdir");
                    fs::create_dir(&sub).unwrap();
                    let p = d.join(name);
                    let t = tmp_path(&p);
                    match kind {
                        0 => symlink(&victim, &t).unwrap(),
                        1 => symlink(d.join("missing"), &t).unwrap(),
                        2 => symlink(&sub, &t).unwrap(),
                        _ => {
                            fs::write(&t, b"old").unwrap();
                            fs::set_permissions(&t, fs::Permissions::from_mode(mode)).unwrap();
                        }
                    }
                    let f = PidFile::create(&p).unwrap_or_else(|e| panic!("{name} {kind}: {e}"));
                    assert_eq!(fs::read(&victim).unwrap(), b"keep", "{name} {kind}");
                    assert!(!d.join("missing").exists(), "{name} {kind}");
                    assert!(!p.symlink_metadata().unwrap().file_type().is_symlink());
                    assert_eq!(
                        fs::read_to_string(&p).unwrap().trim(),
                        std::process::id().to_string()
                    );
                    drop(f);
                    let _ = fs::remove_dir_all(&d);
                }
            }
        }
    }

    #[test]
    fn refuses_a_symbolic_link() {
        let d = dir();
        let target = d.join("real");
        fs::write(&target, b"x").unwrap();
        let p = d.join("xone.pid");
        symlink(&target, &p).unwrap();
        let e = PidFile::create(&p).unwrap_err();
        assert!(e.contains("symbolic link"), "{e}");
        assert!(p.symlink_metadata().unwrap().file_type().is_symlink());
    }

    #[test]
    fn refuses_a_file_owned_by_a_running_process() {
        let d = dir();
        let p = d.join("xone.pid");
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("sleep");
        fs::write(&p, format!("{}\n", child.id())).unwrap();
        let e = PidFile::create(&p).unwrap_err();
        let _ = child.kill();
        let _ = child.wait();
        assert!(e.contains("already owned"), "{e}");
    }

    #[test]
    fn replaces_a_stale_file_from_a_dead_process() {
        let d = dir();
        let p = d.join("xone.pid");
        fs::write(&p, "999999\n").unwrap();
        let f = PidFile::create(&p).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            fs::read_to_string(&p).unwrap().trim(),
            std::process::id().to_string()
        );
        drop(f);
        assert!(!p.exists());
    }

    #[test]
    fn leaves_the_file_when_not_dropped() {
        let d = dir();
        let p = d.join("xone.pid");
        let f = PidFile::create(&p).unwrap_or_else(|e| panic!("{e}"));
        std::mem::forget(f);
        assert_eq!(
            fs::read_to_string(&p).unwrap().trim(),
            std::process::id().to_string()
        );
        let _ = fs::remove_file(&p);
    }

    #[test]
    fn refuses_a_missing_parent_directory() {
        let d = dir();
        let p = d.join("no-such-dir").join("xone.pid");
        let e = PidFile::create(&p).unwrap_err();
        assert!(e.contains("parent directory"), "{e}");
    }
}
