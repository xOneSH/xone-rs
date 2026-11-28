//! #2302: `xone download-era` against a local mirror: two files verified, a wrong checksum refused,
//! an interrupted download resumed.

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
    let d = std::env::temp_dir().join(format!("xone-dlera-{name}-{}", std::process::id()));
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
    let sums = sums.unwrap_or_else(|| {
        format!(
            "{}  mainnet-00000-aa.era1\n{}  mainnet-00001-bb.era1\n",
            sha(dir, &a),
            sha(dir, &b)
        )
    });
    let index = r#"<a href="mainnet-00000-aa.era1">a</a> <a href="mainnet-00001-bb.era1">b</a>"#;
    let url = mirror(vec![
        ("/".into(), index.as_bytes().to_vec()),
        ("/checksums.txt".into(), sums.into_bytes()),
        ("/mainnet-00000-aa.era1".into(), a.clone()),
        ("/mainnet-00001-bb.era1".into(), b.clone()),
    ]);
    (url, a, b)
}

#[test]
fn two_files_are_downloaded_and_verified_and_a_range_picks_one() {
    let d = scratch("ok");
    let (url, a, b) = site(&d, None);
    let out = d.join("era");
    let o = xone(&["download-era", &url, out.to_str().unwrap_or_default()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        std::fs::read(out.join("mainnet-00000-aa.era1")).ok(),
        Some(a)
    );
    assert_eq!(
        std::fs::read(out.join("mainnet-00001-bb.era1")).ok(),
        Some(b)
    );
    let one = d.join("one");
    let o = xone(&[
        "download-era",
        &url,
        one.to_str().unwrap_or_default(),
        "--block",
        "8192..9000",
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!one.join("mainnet-00000-aa.era1").exists());
    assert!(one.join("mainnet-00001-bb.era1").exists());
}

#[test]
fn a_wrong_checksum_is_refused_and_a_partial_file_resumes() {
    let d = scratch("bad");
    let wrong = format!("{}  mainnet-00000-aa.era1\n", "00".repeat(32));
    let (url, a, _) = site(&d, Some(wrong));
    let out = d.join("era");
    let o = xone(&[
        "download-era",
        &url,
        out.to_str().unwrap_or_default(),
        "--epoch",
        "0",
    ]);
    assert!(!o.status.success(), "a wrong checksum must fail");
    let o = xone(&[
        "download-era",
        &url,
        out.to_str().unwrap_or_default(),
        "--epoch",
        "1",
    ]);
    assert!(!o.status.success(), "a file without a checksum is refused");
    // resume: a pinned list, and the first half of the file already on disk
    let pins = d.join("pins.txt");
    std::fs::write(&pins, format!("{}  mainnet-00000-aa.era1\n", sha(&d, &a)))
        .unwrap_or_else(|e| panic!("{e}"));
    let part = d.join("resume");
    std::fs::create_dir_all(&part).unwrap_or_else(|e| panic!("{e}"));
    std::fs::write(part.join("mainnet-00000-aa.era1"), &a[..2500])
        .unwrap_or_else(|e| panic!("{e}"));
    let o = xone(&[
        "download-era",
        &url,
        part.to_str().unwrap_or_default(),
        "--epoch",
        "0",
        "--checksums",
        pins.to_str().unwrap_or_default(),
    ]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(
        std::fs::read(part.join("mainnet-00000-aa.era1")).ok(),
        Some(a)
    );
}
