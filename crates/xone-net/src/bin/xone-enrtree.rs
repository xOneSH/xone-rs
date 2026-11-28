//! Build and sign an EIP-1459 DNS tree from a list of `enr:` records.
//! Publishing the TXT records the tool prints is the remaining operator step (#1159).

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
            if p.exists() {
                return Err(format!("{} already exists", p.display()));
            }
            fs::write(p, text).map_err(|e| format!("writing {}: {e}", p.display()))?;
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

fn read_key(path: &Path) -> Result<[u8; 32], String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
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
