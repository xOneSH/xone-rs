//! Build and sign an EIP-1459 DNS tree from a list of `enr:` records.
//! Publishing the TXT records the tool prints is the remaining operator step.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "the binary turns errors into a message and an exit code"
)]

use std::{
    fs,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    process::ExitCode,
};

use xone_net::enrtree::{build_signed_tree, public_key, tree_url, zone_file};

fn main() -> ExitCode {
    match run(std::env::args().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("xone-enrtree: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: Vec<String>) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("gen-key") => gen_key(args.get(1).map(Path::new)),
        Some("build") => build(&args[1..]),
        Some("-h" | "--help") | None => {
            help();
            Ok(())
        }
        Some(other) => Err(format!(
            "unknown command {other:?}. Use gen-key or build. See --help."
        )),
    }
}

fn help() {
    eprintln!(
        "\
xone-enrtree — generate and sign an EIP-1459 DNS tree

  xone-enrtree gen-key [KEY.HEX]
      Write a new 32-byte signing key as hex. Keep this file with the release keys.

  xone-enrtree build --nodes NODES --key KEY.HEX --domain DOMAIN [--seq N] [--links LINKS] [--out DIR]
      Read `enr:` records (one per line; blank lines and # comments are skipped),
      sign a tree, and write a zone file. Publishing those TXT records is the only
      remaining human step. The feature stays opt-in (`xone --discovery.dns <url>`).

See docs/ops/dns-discovery.md.
"
    );
}

fn gen_key(path: Option<&Path>) -> Result<(), String> {
    let mut secret = [0u8; 32];
    FileUrandom
        .read_exact(&mut secret)
        .map_err(|e| format!("reading /dev/urandom: {e}"))?;
    if secret.iter().all(|&b| b == 0) {
        return Err("refusing an all-zero key from /dev/urandom".into());
    }
    let pk = public_key(&secret).map_err(|e| e.to_string())?;
    let hex = secret
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let text = format!("{hex}\n");
    match path {
        Some(p) => {
            write_key(p, &text)?;
            eprintln!("wrote key to {}", p.display());
        }
        None => io::stdout()
            .write_all(text.as_bytes())
            .map_err(|e| format!("stdout: {e}"))?,
    }
    eprintln!("enrtree URL key: {}", tree_url(&pk, "DOMAIN"));
    Ok(())
}

struct FileUrandom;
impl Read for FileUrandom {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        fs::File::open("/dev/urandom")?.read(buf)
    }
}

fn build(args: &[String]) -> Result<(), String> {
    let mut nodes = None;
    let mut key = None;
    let mut domain = None;
    let mut seq = 1u64;
    let mut links = None;
    let mut out = None;
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let need = |n: &str, i: usize| -> Result<String, String> {
            args.get(i + 1)
                .cloned()
                .ok_or_else(|| format!("{n} needs a value"))
        };
        match a {
            "--nodes" => nodes = Some(need(a, i)?),
            "--key" => key = Some(need(a, i)?),
            "--domain" => domain = Some(need(a, i)?),
            "--seq" => {
                seq = need(a, i)?
                    .parse()
                    .map_err(|_| " --seq needs a non-negative integer".to_string())?;
            }
            "--links" => links = Some(need(a, i)?),
            "--out" => out = Some(PathBuf::from(need(a, i)?)),
            "-h" | "--help" => {
                help();
                return Ok(());
            }
            other => return Err(format!("unknown flag {other:?}. See --help.")),
        }
        i += 2;
    }
    let nodes = nodes.ok_or("missing --nodes")?;
    let key = key.ok_or("missing --key")?;
    let domain = domain.ok_or("missing --domain")?;
    let secret = read_key(Path::new(&key))?;
    let enrs = read_lines(Path::new(&nodes), "enr:")?;
    let link_list = match links {
        Some(p) => read_lines(Path::new(&p), "enrtree://")?,
        None => vec![],
    };
    if enrs.is_empty() {
        eprintln!("xone-enrtree: warning: node list is empty; the tree has no ENR leaves");
    }
    let tree =
        build_signed_tree(&enrs, &link_list, seq, &secret, &domain).map_err(|e| e.to_string())?;
    let zone = zone_file(&tree, &domain);
    match out {
        Some(dir) => {
            fs::create_dir_all(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
            write_file(&dir.join("url.txt"), format!("{}\n", tree.url))?;
            write_file(&dir.join("zone.txt"), zone)?;
            eprintln!("url: {}", tree.url);
            eprintln!(
                "wrote {} and {}",
                dir.join("url.txt").display(),
                dir.join("zone.txt").display()
            );
        }
        None => {
            println!("; url {}", tree.url);
            print!("{zone}");
        }
    }
    Ok(())
}

fn write_file(path: &Path, text: String) -> Result<(), String> {
    fs::write(path, text).map_err(|e| format!("writing {}: {e}", path.display()))
}

/// A new owner-only (0600) file; an existing path, a symlink included, is refused.
fn write_key(path: &Path, text: &str) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("writing {}: {e}", path.display()))?;
    f.write_all(text.as_bytes())
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("writing {}: {e}", path.display()))
}

fn read_key(path: &Path) -> Result<[u8; 32], String> {
    use std::os::unix::fs::PermissionsExt;
    let mut f = fs::File::open(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let mode = f
        .metadata()
        .map_err(|e| format!("reading {}: {e}", path.display()))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        return Err(format!(
            "{} has mode {:o}: users other than its owner can read or write it; run chmod 600 on it",
            path.display(),
            mode & 0o7777
        ));
    }
    let mut raw = String::new();
    f.read_to_string(&mut raw)
        .map_err(|e| format!("reading {}: {e}", path.display()))?;
    let hex: String = raw
        .trim()
        .strip_prefix("0x")
        .unwrap_or(raw.trim())
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("{} is not 32 bytes of hex", path.display()));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| format!("{} is not 32 bytes of hex", path.display()))?;
    }
    Ok(out)
}

fn read_lines(path: &Path, prefix: &str) -> Result<Vec<String>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !line.starts_with(prefix) {
            return Err(format!(
                "{}:{}: expected a line starting with {prefix}",
                path.display(),
                i + 1
            ));
        }
        out.push(line.to_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// the key file is new, 0600 and never written through a symlink; a wider
    /// key file is refused on read.
    #[test]
    fn key_file_is_owner_only_and_never_follows_a_symlink() {
        let d = std::env::temp_dir().join(format!("xone-enrtree-key-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let k = d.join("tree.key");
        let hex = format!("{}\n", "11".repeat(32));
        write_key(&k, &hex).unwrap();
        assert_eq!(
            fs::metadata(&k).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(read_key(&k).unwrap(), [0x11; 32]);
        assert!(write_key(&k, &hex).is_err());
        let target = d.join("victim");
        let link = d.join("link.key");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(write_key(&link, &hex).is_err());
        assert!(!target.exists());
        fs::set_permissions(&k, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_key(&k).unwrap_err().contains("chmod 600"));
        let _ = fs::remove_dir_all(&d);
    }

    /// for generated key file names and for every kind of thing already at the name (a file at any
    /// mode, a link to a file, a dangling link, a link to a directory) a write is refused and
    /// writes nothing through the name; a free name gets a 0600 file; a read of any mode with a
    /// group or other bit is refused.
    #[test]
    fn key_file_write_and_read_hold_for_generated_names_and_modes() {
        use std::os::unix::fs::symlink;
        let d = std::env::temp_dir().join(format!("xone-enrtree-keyp-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let victim = d.join("victim");
        fs::write(&victim, "keep").unwrap();
        let sub = d.join("sub");
        fs::create_dir(&sub).unwrap();
        let hex = format!("{}\n", "22".repeat(32));
        for name in ["tree.key", "a", "x y.key", "..dots", "ünï.key"] {
            for kind in 0..5u8 {
                let k = d.join(name);
                let _ = fs::remove_file(&k);
                match kind {
                    0 => {}
                    1 => symlink(&victim, &k).unwrap(),
                    2 => symlink(d.join("missing"), &k).unwrap(),
                    3 => symlink(&sub, &k).unwrap(),
                    _ => fs::write(&k, "old").unwrap(),
                }
                let r = write_key(&k, &hex);
                assert_eq!(r.is_ok(), kind == 0, "{name} {kind}");
                assert_eq!(
                    fs::read_to_string(&victim).unwrap(),
                    "keep",
                    "{name} {kind}"
                );
                assert!(!d.join("missing").exists(), "{name} {kind}");
                if kind == 0 {
                    assert_eq!(
                        fs::metadata(&k).unwrap().permissions().mode() & 0o777,
                        0o600
                    );
                }
                if kind == 0 || kind == 4 {
                    for mode in 0..0o1000u32 {
                        fs::set_permissions(&k, fs::Permissions::from_mode(mode)).unwrap();
                        let ok = fs::File::open(&k).is_ok();
                        let r = read_key(&k);
                        if mode & 0o077 != 0 && ok {
                            assert!(r.is_err(), "{name} {mode:o}");
                        }
                        if kind == 0 && mode & 0o077 == 0 && mode & 0o400 != 0 {
                            assert!(r.is_ok(), "{name} {mode:o}: owner-only key refused");
                        }
                    }
                }
                let _ = fs::set_permissions(&k, fs::Permissions::from_mode(0o600));
                let _ = fs::remove_file(&k);
            }
        }
        let _ = fs::remove_dir_all(&d);
    }
}
