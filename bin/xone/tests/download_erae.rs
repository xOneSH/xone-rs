//! #2382: `xone download-erae` and `import-erae --remote-url` against a local mirror: two files
//! verified, a wrong checksum refused, an interrupted download resumed, a noproofs fixture
//! imported, and a proofs-profile file refused.

use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn xone(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xone"))
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{e}"))
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("xone-dlerae-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap_or_else(|e| panic!("{e}"));
    d
}

fn sha(dir: &Path, body: &[u8]) -> String {
    let f = dir.join("sum.tmp");
    std::fs::write(&f, body).unwrap_or_else(|e| panic!("{e}"));
    let h = xone_node::fetch::Checksum::of_path(&f)
        .unwrap_or_else(|e| panic!("{e}"))
        .hex();
    let _ = std::fs::remove_file(&f);
    h.trim_start_matches("sha256:").to_owned()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// A mirror on loopback serving `files` (path, body) with Range support. Returns its URL.
fn mirror(files: Vec<(String, Vec<u8>)>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap_or_else(|e| panic!("{e}"));
    let url = format!(
        "http://{}",
        l.local_addr().unwrap_or_else(|e| panic!("{e}"))
    );
    std::thread::spawn(move || {
        for s in l.incoming().flatten() {
            let mut r = BufReader::new(s.try_clone().unwrap_or_else(|e| panic!("{e}")));
            let (mut path, mut from) = (String::new(), 0usize);
            loop {
                let mut line = String::new();
                if r.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(p) = line.strip_prefix("GET ") {
                    path = p.split(' ').next().unwrap_or("/").to_owned();
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                    from = v.trim().trim_end_matches('-').parse().unwrap_or(0);
                }
            }
            let mut s = s;
            let Some((_, body)) = files.iter().find(|(p, _)| *p == path) else {
                let _ = write!(
                    s,
                    "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                continue;
            };
            let head = if from > 0 && from < body.len() {
                format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {from}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len() - 1,
                    body.len(),
                    body.len() - from
                )
            } else if from >= body.len() && from > 0 {
                format!("HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", body.len())
            } else {
                from = 0;
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                )
            };
            let _ = s.write_all(head.as_bytes());
            if from < body.len() {
                let _ = s.write_all(&body[from..]);
            }
        }
    });
    url
}

fn site(dir: &Path, sums: Option<String>) -> (String, Vec<u8>, Vec<u8>) {
    let (a, b) = (vec![7u8; 5000], vec![9u8; 7000]);
    let na = "mainnet-00000-aabbccdd-noproofs.ere";
    let nb = "mainnet-00001-bbccddee-noproofs.ere";
    let sums = sums.unwrap_or_else(|| format!("{}  {na}\n{}  {nb}\n", sha(dir, &a), sha(dir, &b)));
    let index = format!(r#"<a href="{na}">a</a> <a href="{nb}">b</a>"#);
    let url = mirror(vec![
        ("/".into(), index.into_bytes()),
        ("/checksums_sha256.txt".into(), sums.into_bytes()),
        (format!("/{na}"), a.clone()),
        (format!("/{nb}"), b.clone()),
    ]);
    (url, a, b)
}

#[test]
fn two_files_are_downloaded_and_verified_and_a_range_picks_one() {
    let d = scratch("ok");
    let (url, a, b) = site(&d, None);
    let out_dir = d.join("erae");
    let o = xone(&["download-erae", &url, out_dir.to_str().unwrap_or_default()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        std::fs::read(out_dir.join("mainnet-00000-aabbccdd-noproofs.ere")).ok(),
        Some(a)
    );
    assert_eq!(
        std::fs::read(out_dir.join("mainnet-00001-bbccddee-noproofs.ere")).ok(),
        Some(b)
    );
    assert!(out_dir.join("checksums_sha256.txt").exists());

    let one = d.join("one");
    let o = xone(&[
        "download-erae",
        &url,
        one.to_str().unwrap_or_default(),
        "--epoch",
        "1",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!one.join("mainnet-00000-aabbccdd-noproofs.ere").exists());
    assert!(one.join("mainnet-00001-bbccddee-noproofs.ere").exists());

    let blk = d.join("blk");
    let o = xone(&[
        "download-erae",
        &url,
        blk.to_str().unwrap_or_default(),
        "--block",
        "8192..9000",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!blk.join("mainnet-00000-aabbccdd-noproofs.ere").exists());
    assert!(blk.join("mainnet-00001-bbccddee-noproofs.ere").exists());
}

#[test]
fn a_wrong_checksum_is_refused_and_a_partial_file_resumes() {
    let d = scratch("bad");
    let na = "mainnet-00000-aabbccdd-noproofs.ere";
    let wrong = format!("{}  {na}\n", "00".repeat(32));
    let (url, a, _) = site(&d, Some(wrong));
    let out_dir = d.join("erae");
    let o = xone(&[
        "download-erae",
        &url,
        out_dir.to_str().unwrap_or_default(),
        "--epoch",
        "0",
    ]);
    assert!(!o.status.success(), "a wrong checksum must fail");
    let o = xone(&[
        "download-erae",
        &url,
        out_dir.to_str().unwrap_or_default(),
        "--epoch",
        "1",
    ]);
    assert!(!o.status.success(), "a file without a checksum is refused");
    let pins = d.join("pins.txt");
    std::fs::write(&pins, format!("{}  {na}\n", sha(&d, &a))).unwrap_or_else(|e| panic!("{e}"));
    let part = d.join("resume");
    std::fs::create_dir_all(&part).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(part.join(na), &a[..2500]).unwrap_or_else(|e| panic!("{e}"));
    let o = xone(&[
        "download-erae",
        &url,
        part.to_str().unwrap_or_default(),
        "--epoch",
        "0",
        "--checksums",
        pins.to_str().unwrap_or_default(),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(std::fs::read(part.join(na)).ok(), Some(a));
}

/// Append a Portal `Proof` entry (`0x0b`) so `erae::read` classifies the file as proofs-profile.
fn with_proof(raw: &[u8]) -> Vec<u8> {
    let mut v = raw.to_vec();
    v.extend_from_slice(&0x0bu16.to_le_bytes());
    v.extend_from_slice(&4u32.to_le_bytes());
    v.extend_from_slice(&[0, 0]);
    v.extend_from_slice(&[0, 0, 0, 0]);
    v
}

fn serve_dir(dir: &Path, files: &[(&str, Vec<u8>)], sums: &str) -> String {
    let index = files
        .iter()
        .map(|(n, _)| format!(r#"<a href="{n}">{n}</a>"#))
        .collect::<Vec<_>>()
        .join(" ");
    let mut served = vec![
        ("/".into(), index.into_bytes()),
        ("/checksums_sha256.txt".into(), sums.as_bytes().to_vec()),
    ];
    for (n, body) in files {
        served.push((format!("/{n}"), body.clone()));
    }
    let _ = dir;
    mirror(served)
}

fn export_first20(dir: &Path) -> (PathBuf, String, Vec<u8>) {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../crates/xone-node/tests/fixtures/era1/mainnet-00000-first20.era1");
    let src = dir.join("src");
    let data = dir.join("data");
    let back = dir.join("back");
    std::fs::create_dir_all(&src).unwrap_or_else(|e| panic!("{e}"));
    std::fs::copy(&fixture, src.join("mainnet-00000-first20.era1"))
        .unwrap_or_else(|e| panic!("{e}"));
    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        data.to_str().unwrap_or_default(),
        "import-era",
        src.to_str().unwrap_or_default(),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        data.to_str().unwrap_or_default(),
        "export-erae",
        back.to_str().unwrap_or_default(),
        "--from",
        "0",
        "--to",
        "19",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let name = std::fs::read_dir(&back)
        .unwrap_or_else(|e| panic!("{e}"))
        .flatten()
        .filter_map(|e| e.file_name().to_str().map(str::to_string))
        .find(|n| n.ends_with("-noproofs.ere"))
        .unwrap_or_else(|| panic!("no .ere in {}", back.display()));
    let raw = std::fs::read(back.join(&name)).unwrap_or_else(|e| panic!("{e}"));
    (back, name, raw)
}

#[test]
fn a_local_mirror_imports_and_a_proofs_file_is_refused() {
    let d = scratch("imp");
    let (back, name, raw) = export_first20(&d);
    let sums = format!("{}  {name}\n", sha(&d, &raw));
    let url = serve_dir(&back, &[(&name, raw.clone())], &sums);

    let fresh = d.join("fresh");
    let dest = d.join("pulled");
    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        fresh.to_str().unwrap_or_default(),
        "import-erae",
        dest.to_str().unwrap_or_default(),
        "--remote-url",
        &url,
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out(&o).contains("imported 19 blocks"), "{}", out(&o));
    assert!(out(&o).contains("head 19 "), "{}", out(&o));

    let via_dl = d.join("via-dl");
    let store = d.join("dl-data");
    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        store.to_str().unwrap_or_default(),
        "download-erae",
        &url,
        via_dl.to_str().unwrap_or_default(),
        "--import",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out(&o).contains("imported 19 blocks"), "{}", out(&o));

    let proofs = with_proof(&raw);
    let pname = name.replace("-noproofs.ere", "-proofs.ere");
    let psums = format!("{}  {pname}\n", sha(&d, &proofs));
    let purl = serve_dir(&back, &[(&pname, proofs)], &psums);
    let bad = d.join("proofs-data");
    let pdest = d.join("proofs-dir");
    let o = xone(&[
        "--chain",
        "mainnet",
        "--datadir",
        bad.to_str().unwrap_or_default(),
        "import-erae",
        pdest.to_str().unwrap_or_default(),
        "--remote-url",
        &purl,
    ]);
    assert!(!o.status.success(), "an unverified proofs file must fail");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("proof-profile") || err.contains("noproofs"),
        "{err}"
    );
}
