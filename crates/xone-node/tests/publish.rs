#![allow(clippy::unwrap_used, clippy::expect_used)]
//! #712: stream a snapshot to a local object store and import it from the immutable URL.

mod common;

use std::{
    collections::{BTreeMap, HashMap},
    io::{Read, Write},
    net::TcpListener,
    sync::{atomic::AtomicBool, Arc, Mutex},
    thread,
    time::Duration,
};

use common::{parts, scratch, vectors};
use xone_chainspec::Network;
use xone_node::{
    fetch,
    publish::{publish_datadir, Creds, StoreCfg},
    services::core::{now, Core},
    snapshot::import_datadir,
};

const AT: u64 = 100;
const DAY: u64 = 86_400;

struct Obj {
    bytes: Vec<u8>,
}
struct Upload {
    key: String,
    parts: BTreeMap<u32, Vec<u8>>,
}
struct Mock {
    objects: HashMap<String, Obj>,
    uploads: HashMap<String, Upload>,
    next: u32,
}

fn serve(m: Arc<Mutex<Mock>>) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    thread::spawn(move || {
        for s in l.incoming().flatten() {
            let _ = handle(s, &m);
        }
    });
    format!("http://{addr}")
}

fn handle(mut s: std::net::TcpStream, m: &Arc<Mutex<Mock>>) -> std::io::Result<()> {
    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 8192];
    let split = loop {
        let n = s.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
    };
    let head = String::from_utf8_lossy(&buf[..split]).into_owned();
    let mut body = buf[split + 4..].to_vec();
    if let Some(len) = head.lines().find_map(|l| {
        l.split_once(':').and_then(|(k, v)| {
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
    }) {
        while body.len() < len {
            let n = s.read(&mut tmp)?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(len);
    }
    let req = head.split("\r\n").next().unwrap_or("");
    let mut it = req.split_whitespace();
    let method = it.next().unwrap_or("");
    let pathq = it.next().unwrap_or("");
    let (path, query) = pathq.split_once('?').unwrap_or((pathq, ""));
    let (status, out) = dispatch(m, method, path, query, body);
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nETag: \"p\"\r\nConnection: close\r\n\r\n",
        out.len()
    );
    s.write_all(resp.as_bytes())?;
    s.write_all(&out)?;
    Ok(())
}

fn percent_decode(s: &str) -> String {
    let mut out = Vec::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) =
                u8::from_str_radix(std::str::from_utf8(&b[i + 1..i + 3]).unwrap_or(""), 16)
            {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn dispatch(
    m: &Arc<Mutex<Mock>>,
    method: &str,
    path: &str,
    query: &str,
    body: Vec<u8>,
) -> (u16, Vec<u8>) {
    let path = percent_decode(path);
    let key = path
        .trim_start_matches('/')
        .split_once('/')
        .map_or("", |(_, rest)| rest)
        .to_owned();
    let q: HashMap<&str, &str> = query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|s| s.split_once('=').unwrap_or((s, "")))
        .collect();
    let mut g = m.lock().unwrap();
    if method == "POST" && q.contains_key("uploads") {
        g.next += 1;
        let id = format!("up-{}", g.next);
        g.uploads.insert(
            id.clone(),
            Upload {
                key: key.clone(),
                parts: BTreeMap::new(),
            },
        );
        return (
            200,
            format!("<InitiateMultipartUploadResult><UploadId>{id}</UploadId></InitiateMultipartUploadResult>")
                .into_bytes(),
        );
    }
    if method == "PUT" && q.contains_key("uploadId") {
        let id = percent_decode(q.get("uploadId").copied().unwrap_or(""));
        let part: u32 = q
            .get("partNumber")
            .copied()
            .unwrap_or("0")
            .parse()
            .unwrap_or(0);
        if let Some(u) = g.uploads.get_mut(&id) {
            u.parts.insert(part, body);
            return (200, Vec::new());
        }
        return (404, b"no upload".to_vec());
    }
    if method == "POST" && q.contains_key("uploadId") {
        let id = percent_decode(q.get("uploadId").copied().unwrap_or(""));
        let Some(u) = g.uploads.remove(&id) else {
            return (404, b"no upload".to_vec());
        };
        let mut bytes = Vec::new();
        for (_, p) in u.parts {
            bytes.extend(p);
        }
        g.objects.insert(u.key, Obj { bytes });
        return (200, b"<CompleteMultipartUploadResult/>".to_vec());
    }
    if method == "DELETE" && q.contains_key("uploadId") {
        let id = percent_decode(q.get("uploadId").copied().unwrap_or(""));
        g.uploads.remove(&id);
        return (204, Vec::new());
    }
    if method == "PUT" {
        g.objects.insert(key, Obj { bytes: body });
        return (200, Vec::new());
    }
    if method == "GET" {
        return match g.objects.get(&key) {
            Some(o) => (200, o.bytes.clone()),
            None => (404, b"missing".to_vec()),
        };
    }
    if method == "DELETE" {
        g.objects.remove(&key);
        return (204, Vec::new());
    }
    (400, b"unsupported".to_vec())
}

#[test]
#[ignore = "Core::open currently returns mdbx Invalid argument on this runner (same as txpool_reorg); run with --ignored where the store opens"]
fn publish_streams_an_importable_xsnap_without_a_local_archive() {
    let net = Network::Apothem;
    let (spec, genesis) = (net.spec(), net.genesis().unwrap());
    let blocks = vectors(120);
    let full = scratch("publish-full");
    let core = Core::open(spec.clone(), &genesis, &full.join("xone"), 100).unwrap();
    for b in &blocks[1..=120] {
        let (h, body) = parts(b);
        core.import(h, body, now()).unwrap();
    }
    drop(core);

    let mock = Arc::new(Mutex::new(Mock {
        objects: HashMap::new(),
        uploads: HashMap::new(),
        next: 0,
    }));
    let ep = serve(mock.clone());
    let cfg = StoreCfg {
        endpoint: ep,
        bucket: "snaps".into(),
        prefix: "xone".into(),
        region: "us-east-1".into(),
        path_style: true,
        part_bytes: xone_node::publish::MIN_PART_BYTES,
        creds: Creds::new("AKIA".into(), "secret".into(), None).unwrap(),
        allow_insecure_http: false,
    };
    let cancel = AtomicBool::new(false);
    let published = publish_datadir(&spec, &genesis, &full, Some(AT), now(), DAY, &cfg, &cancel)
        .expect("publish");
    assert_eq!(published.exported.at, AT);
    assert_eq!(published.exported.hash, blocks[AT as usize].header.hash());
    assert_eq!(
        published.exported.state_root,
        blocks[AT as usize].header.state_root
    );
    assert!(
        !full.join("snapshot.xsnap").exists() && !full.join("snapshot.xsnap.part").exists(),
        "publisher must not write a second local archive"
    );
    assert!(
        mock.lock().unwrap().uploads.is_empty(),
        "unclosed multipart"
    );

    let catalog = &published.catalog;
    assert_eq!(catalog.network, "apothem");
    assert_eq!(catalog.anchor.number, AT);
    assert!(!format!("{catalog:?}").contains("secret"));
    assert!(!catalog.archive.url.contains("keystore"));

    let dest = scratch("publish-fetch").join("in.xsnap");
    let sum = fetch::Checksum::parse(&catalog.archive.digest).unwrap();
    fetch::download(&catalog.archive.url, &dest, Some(&sum)).expect("fetch immutable url");

    let pins = full.join("pins.txt");
    std::fs::write(
        &pins,
        format!("{AT} {}\n", blocks[AT as usize].header.hash()),
    )
    .unwrap();
    let min = scratch("publish-min");
    let done = import_datadir(&spec, &min, &dest, Some(&pins), now(), 7 * DAY, None).unwrap();
    assert_eq!(done.anchor.hash, published.exported.hash);
    assert_eq!(done.anchor.state_root, published.exported.state_root);

    let _ = std::fs::remove_dir_all(&full);
    let _ = std::fs::remove_dir_all(&min);
}
