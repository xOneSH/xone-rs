//! Read a secret file through one open handle: type and mode are checked on the handle
//! that is read (no check-then-open race).

use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FileError {
    #[error("{}: mode {mode:o} is wider than 0600", .path.display())]
    Permissions { path: PathBuf, mode: u32 },
    #[error("{}: i/o error: {kind}", .path.display())]
    Io { path: PathBuf, kind: io::ErrorKind },
    #[error("{}: not a regular file, or larger than {max} bytes", .path.display())]
    Unusable { path: PathBuf, max: u64 },
}

/// Reads `path` (at most `max` bytes), refusing anything but a regular file of mode 0600 or
/// narrower. There is no override.
pub fn read_secret_file(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>, FileError> {
    let io_err = |e: io::Error| FileError::Io {
        path: path.to_owned(),
        kind: e.kind(),
    };
    let file = File::open(path).map_err(io_err)?;
    let md = file.metadata().map_err(io_err)?;
    if !md.is_file() || md.len() > max {
        return Err(FileError::Unusable {
            path: path.to_owned(),
            max,
        });
    }
    let mode = md.permissions().mode() & 0o7777;
    if mode & 0o177 != 0 {
        return Err(FileError::Permissions {
            path: path.to_owned(),
            mode,
        });
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max + 1).read_to_end(&mut buf).map_err(io_err)?;
    if u64::try_from(buf.len()).map_or(true, |n| n > max) {
        return Err(FileError::Unusable {
            path: path.to_owned(),
            max,
        });
    }
    Ok(buf)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a panic is the failure report
mod tests {
    use super::*;
    use std::io::Write;

    /// a file of exactly `max` bytes is read whole (the read is bounded at `max + 1`).
    #[test]
    fn a_file_of_exactly_max_bytes_is_read_whole() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        let mut f = File::create(&path).unwrap();
        f.write_all(&[7u8; 64]).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(read_secret_file(&path, 64).unwrap().len(), 64);
        assert!(read_secret_file(&path, 63).is_err());
    }

    /// any group or other bit refuses the file, whatever else the mode holds; 0600 and 0400 pass.
    #[test]
    fn any_bit_outside_0600_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        std::fs::write(&path, [7u8; 8]).unwrap();
        for mode in [
            0o601, 0o602, 0o604, 0o610, 0o620, 0o640, 0o644, 0o660, 0o700, 0o666,
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(
                    read_secret_file(&path, 64),
                    Err(FileError::Permissions { .. })
                ),
                "{mode:o}"
            );
        }
        for mode in [0o600, 0o400] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(read_secret_file(&path, 64).is_ok(), "{mode:o}");
        }
    }
}
