//! Bearer token shared by the custody service and the remote-signer client.
//!
//! The token is read once from a file through [`crate::secure_file`] (mode 0600, checked on
//! the open handle), held in zeroizing memory, compared in constant time, and never printed:
//! `Debug` shows `<redacted>` and errors name the file, not its contents.

use std::path::Path;

use zeroize::Zeroizing;

/// Shortest token accepted, in bytes after trimming (32 random bytes hex-encoded is 64).
pub const MIN_TOKEN_LEN: usize = 32;
/// Largest token file read.
const MAX_TOKEN_FILE: u64 = 4096;

/// A bearer token read from a 0600 file.
#[derive(Clone)]
pub struct BearerToken(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for BearerToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BearerToken(<redacted>)")
    }
}

impl BearerToken {
    /// First line of `path`, trimmed. Refused if the file is wider than 0600, empty, not
    /// printable ASCII, or shorter than [`MIN_TOKEN_LEN`].
    pub fn from_file(path: &Path) -> Result<Self, String> {
        let raw = crate::secure_file::read_secret_file(path, None, MAX_TOKEN_FILE)
            .map_err(|e| format!("token file: {e}"))?;
        let line = raw
            .split(|b| *b == b'\n')
            .next()
            .ok_or_else(|| format!("token file {}: empty", path.display()))?;
        let line = line.trim_ascii();
        if line.len() < MIN_TOKEN_LEN {
            return Err(format!(
                "token file {}: the token must be at least {MIN_TOKEN_LEN} bytes",
                path.display()
            ));
        }
        if !line.iter().all(|b| b.is_ascii_graphic()) {
            return Err(format!(
                "token file {}: the token must be printable ASCII with no spaces",
                path.display()
            ));
        }
        Ok(Self(Zeroizing::new(line.to_vec())))
    }

    /// Constant-time comparison with a presented token (only the length leaks).
    pub fn matches(&self, presented: &[u8]) -> bool {
        if presented.len() != self.0.len() {
            return false;
        }
        let diff = self
            .0
            .iter()
            .zip(presented)
            .fold(0u8, |acc, (a, b)| acc | (a ^ b));
        std::hint::black_box(diff) == 0
    }

    /// `Authorization: Bearer <token>\r\n`, in zeroizing memory.
    pub(crate) fn header_line(&self) -> Zeroizing<String> {
        let mut s = Zeroizing::new(String::with_capacity(self.0.len() + 24));
        s.push_str("Authorization: Bearer ");
        // printable ASCII was checked in from_file
        s.extend(self.0.iter().map(|b| char::from(*b)));
        s.push_str("\r\n");
        s
    }

    #[cfg(test)]
    pub(crate) fn from_bytes_for_test(b: &[u8]) -> Self {
        Self(Zeroizing::new(b.to_vec()))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code: a panic is the failure report
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    fn write(dir: &Path, name: &str, body: &[u8], mode: u32) -> std::path::PathBuf {
        let p = dir.join(name);
        std::fs::File::create(&p).unwrap().write_all(body).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    }

    #[test]
    fn token_file_rules_and_redaction() {
        let dir = tempfile::tempdir().unwrap();
        let good = "a".repeat(40);
        let p = write(
            dir.path(),
            "ok",
            format!("{good}\nsecond line\n").as_bytes(),
            0o600,
        );
        let t = BearerToken::from_file(&p).unwrap();
        assert!(t.matches(good.as_bytes()));
        assert!(!t.matches(&good.as_bytes()[1..]));
        assert!(!t.matches("b".repeat(40).as_bytes()));
        let dbg = format!("{t:?}");
        assert!(!dbg.contains(&good), "{dbg}");
        assert_eq!(
            t.header_line().as_str(),
            format!("Authorization: Bearer {good}\r\n")
        );
        // wider than 0600
        let wide = write(dir.path(), "wide", good.as_bytes(), 0o644);
        let e = BearerToken::from_file(&wide).unwrap_err();
        assert!(e.contains("0600") && !e.contains(&good), "{e}");
        // too short
        let short = write(dir.path(), "short", b"abc\n", 0o600);
        assert!(BearerToken::from_file(&short).is_err());
        // inner space
        let sp = write(
            dir.path(),
            "space",
            format!("{} {}", "a".repeat(20), "b".repeat(20)).as_bytes(),
            0o600,
        );
        let e = BearerToken::from_file(&sp).unwrap_err();
        assert!(!e.contains("aaaa"), "{e}");
    }
}
