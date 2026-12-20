//! `xone db backup --from <copy> --to <adapter.toml>` and `xone db restore --from <adapter.toml>
//! --to <dir>`: a chain-data copy made by `xone db copy` sent to any object store through
//! operator commands, as Aptos `command_adapter`. No cloud SDK is linked: the adapter file names
//! shell commands, and each gets the local file in `$FILE` and the object name in `$NAME`
//! (environment variables, never pasted into the command text).
//!
//! ```toml
//! put  = 'aws s3 cp "$FILE" "s3://bucket/xone/$NAME"'
//! get  = 'aws s3 cp "s3://bucket/xone/$NAME" "$FILE"'
//! list = 'aws s3 ls --recursive s3://bucket/xone/parts/'   # optional: enables resume
//! ```
//!
//! Each file of the copy is cut into parts of `--part-mb` (64 MiB). A part is stored once as
//! `parts/<sha256>`, so an interrupted upload resumes by skipping the parts `list` shows. The
//! backup manifest `MANIFEST.json` (each file's size and part digests) goes last. Restore fetches
//! each part, checks its sha256 before it writes a byte, rebuilds the files and runs the copy
//! check (`db verify-copy`). A changed byte stops the restore.

use std::{
    collections::HashSet,
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path},
    process::Command,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use xone_db::copymanifest;

use crate::GuardedSpawn;

/// The adapter file.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adapter {
    pub put: String,
    pub get: String,
    #[serde(default)]
    pub list: Option<String>,
}

impl Adapter {
    pub fn load(path: &Path) -> Result<Self, String> {
        let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
        toml::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
    }

    fn run(&self, what: &str, cmd: &str, file: &Path, name: &str) -> Result<String, String> {
        let o = Command::new("sh")
            .arg("-c")
            .arg(cmd)
            .env("FILE", file)
            .env("NAME", name)
            .guarded_output()
            .map_err(|e| format!("{what} {name}: {e}"))?;
        if !o.status.success() {
            return Err(format!(
                "{what} {name}: adapter command failed ({}): {}",
                o.status,
                String::from_utf8_lossy(&o.stderr).trim()
            ));
        }
        Ok(String::from_utf8_lossy(&o.stdout).into_owned())
    }

    /// The last path component of every object `list` prints; empty without `list`.
    fn existing(&self) -> Result<HashSet<String>, String> {
        let Some(cmd) = &self.list else {
            return Ok(HashSet::new());
        };
        let out = self.run("list", cmd, Path::new(""), "")?;
        Ok(out
            .split_whitespace()
            .filter_map(|w| w.rsplit('/').next())
            .map(str::to_owned)
            .collect())
    }
}

/// `MANIFEST.json`.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub version: u32,
    pub part_bytes: u64,
    pub files: Vec<Entry>,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    /// Relative to `<datadir>/xone`, `/`-separated.
    pub path: String,
    pub size: u64,
    /// sha256 of each part, hex.
    pub parts: Vec<String>,
}

pub const MANIFEST: &str = "MANIFEST.json";

fn hex(b: &[u8]) -> String {
    alloy_primitives::hex::encode(b)
}

/// The files a backup sends: those the verified copy manifest lists, and the manifest itself
/// (anything else in the directory, such as a node key added after the copy, stays out).
fn files(m: &copymanifest::CopyManifest) -> Vec<String> {
    let mut out: Vec<String> = m.files.iter().map(|f| f.name.clone()).collect();
    out.push(copymanifest::MANIFEST_NAME.to_owned());
    out.sort();
    out.dedup();
    out
}

/// A part object name: the sha256 of the part, 64 lowercase hex digits.
fn is_digest(h: &str) -> bool {
    h.len() == 64
        && h.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Uploads the copy at `from` (a datadir made by `db copy`). Returns (files, parts sent, parts
/// already stored).
pub fn backup(
    from: &Path,
    a: &Adapter,
    part_bytes: usize,
    tmp: &Path,
) -> Result<(usize, usize, usize), String> {
    let store = from.join("xone");
    let verified = copymanifest::verify_dir(&store).map_err(|e| {
        format!(
            "{}: not a verified copy ({e}); make one with `xone db copy`",
            from.display()
        )
    })?;
    fs::create_dir_all(tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let mut have = a.existing()?;
    let (mut sent, mut skipped) = (0, 0);
    let mut entries = Vec::new();
    let mut buf = vec![0u8; part_bytes.max(1)];
    let part = tmp.join("part");
    for rel in files(&verified) {
        let mut f = File::open(store.join(&rel)).map_err(|e| format!("{rel}: {e}"))?;
        let (mut size, mut parts) = (0u64, Vec::new());
        loop {
            let n = read_full(&mut f, &mut buf).map_err(|e| format!("{rel}: {e}"))?;
            if n == 0 && !parts.is_empty() {
                break;
            }
            let h = hex(&Sha256::digest(&buf[..n]));
            if have.contains(&h) {
                skipped += 1;
            } else {
                fs::write(&part, &buf[..n]).map_err(|e| e.to_string())?;
                a.run("put", &a.put, &part, &format!("parts/{h}"))?;
                have.insert(h.clone());
                sent += 1;
            }
            size += u64::try_from(n).unwrap_or(u64::MAX);
            parts.push(h);
            if n < buf.len() {
                break;
            }
        }
        entries.push(Entry {
            path: rel,
            size,
            parts,
        });
    }
    let m = Manifest {
        version: 1,
        part_bytes: u64::try_from(part_bytes).unwrap_or(u64::MAX),
        files: entries,
    };
    let mf = tmp.join(MANIFEST);
    fs::write(
        &mf,
        serde_json::to_vec_pretty(&m).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    a.run("put", &a.put, &mf, MANIFEST)?;
    let _ = fs::remove_dir_all(tmp);
    Ok((m.files.len(), sent, skipped))
}

fn read_full(f: &mut File, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// A manifest path that stays inside the datadir.
fn safe(rel: &str) -> bool {
    !rel.is_empty()
        && Path::new(rel)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

/// Rebuilds the copy into `to` (new or empty) and checks it as `db verify-copy` does. Returns the
/// number of files.
pub fn restore(a: &Adapter, to: &Path) -> Result<usize, String> {
    if to.exists()
        && fs::read_dir(to)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        return Err(format!("{}: not empty", to.display()));
    }
    let store = to.join("xone");
    let tmp = to.join(".restore");
    fs::create_dir_all(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
    let mf = tmp.join(MANIFEST);
    a.run("get", &a.get, &mf, MANIFEST)?;
    let m: Manifest = serde_json::from_slice(&fs::read(&mf).map_err(|e| e.to_string())?)
        .map_err(|e| format!("{MANIFEST}: {e}"))?;
    if m.version != 1 {
        return Err(format!("{MANIFEST}: unknown version {}", m.version));
    }
    let part = tmp.join("part");
    for e in &m.files {
        if !safe(&e.path) {
            return Err(format!("{MANIFEST}: refused path {:?}", e.path));
        }
        if let Some(h) = e.parts.iter().find(|h| !is_digest(h)) {
            return Err(format!("{MANIFEST}: refused part name {h:?} in {}", e.path));
        }
        let dest = store.join(&e.path);
        if let Some(d) = dest.parent() {
            fs::create_dir_all(d).map_err(|err| format!("{}: {err}", d.display()))?;
        }
        let mut out = File::create(&dest).map_err(|err| format!("{}: {err}", dest.display()))?;
        let mut size = 0u64;
        for h in &e.parts {
            let _ = fs::remove_file(&part);
            a.run("get", &a.get, &part, &format!("parts/{h}"))?;
            let bytes = fs::read(&part).map_err(|err| err.to_string())?;
            if hex(&Sha256::digest(&bytes)) != *h {
                return Err(format!(
                    "{}: part {h} does not match its sha256; restore stopped",
                    e.path
                ));
            }
            out.write_all(&bytes).map_err(|err| err.to_string())?;
            size += u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        }
        out.sync_all().map_err(|err| err.to_string())?;
        if size != e.size {
            return Err(format!(
                "{}: {size} bytes, manifest says {}",
                e.path, e.size
            ));
        }
    }
    let _ = fs::remove_dir_all(&tmp);
    copymanifest::verify_dir(&store).map_err(|e| format!("restored copy does not verify: {e}"))?;
    Ok(m.files.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloy_primitives::B256;
    use std::path::PathBuf;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("xone-dbbackup-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    /// A copy datadir with two files and a valid COPY.manifest.
    fn copy(root: &Path) -> PathBuf {
        let c = root.join("copy");
        let s = c.join("xone");
        fs::create_dir_all(s.join("seg")).unwrap();
        fs::write(s.join("chain.mdbx"), vec![3u8; 2500]).unwrap();
        fs::write(s.join("seg/000001.seg"), b"segment").unwrap();
        let m =
            copymanifest::manifest_of(&s, 51, B256::repeat_byte(1), 10, B256::repeat_byte(2), 1)
                .unwrap();
        copymanifest::write_manifest(&s, &m).unwrap();
        c
    }

    /// A local-directory adapter with a put counter, like `ops/backup-adapters/local.toml`.
    fn local(root: &Path) -> Adapter {
        let store = root.join("store");
        fs::create_dir_all(store.join("parts")).unwrap();
        let s = store.display();
        Adapter {
            put: format!("mkdir -p \"$(dirname \"{s}/$NAME\")\" && cp \"$FILE\" \"{s}/$NAME\" && echo x >> \"{s}/../puts\""),
            get: format!("cp \"{s}/$NAME\" \"$FILE\""),
            list: Some(format!("ls \"{s}/parts\"")),
        }
    }

    #[test]
    fn a_round_trip_restores_a_copy_that_verifies_and_a_rerun_sends_nothing_new() {
        let d = dir("rt");
        let c = copy(&d);
        let a = local(&d);
        let (files, sent, skipped) = backup(&c, &a, 1000, &d.join("tmp")).unwrap();
        assert_eq!(files, 3, "two files and COPY.manifest");
        assert!(
            sent >= 4 && skipped == 1,
            "2500 bytes in 1000-byte parts: two equal parts stored once"
        );
        // resume: everything is already stored
        let (_, sent2, skipped2) = backup(&c, &a, 1000, &d.join("tmp")).unwrap();
        assert_eq!((sent2, skipped2), (0, sent + skipped));
        let r = d.join("restored");
        assert_eq!(restore(&a, &r).unwrap(), 3);
        assert_eq!(
            fs::read(r.join("xone/chain.mdbx")).unwrap(),
            vec![3u8; 2500]
        );
        assert!(restore(&a, &r).is_err(), "a non-empty target is refused");
    }

    #[test]
    fn a_changed_byte_stops_the_restore_and_a_non_copy_is_refused() {
        let d = dir("bad");
        let c = copy(&d);
        let a = local(&d);
        backup(&c, &a, 1 << 20, &d.join("tmp")).unwrap();
        let parts = d.join("store/parts");
        let victim = fs::read_dir(&parts)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let mut b = fs::read(&victim).unwrap();
        b[0] ^= 1;
        fs::write(&victim, b).unwrap();
        let e = restore(&a, &d.join("r")).unwrap_err();
        assert!(e.contains("does not match its sha256"), "{e}");
        fs::remove_file(c.join("xone").join(copymanifest::MANIFEST_NAME)).unwrap();
        assert!(backup(&c, &a, 1 << 20, &d.join("tmp"))
            .unwrap_err()
            .contains("not a verified copy"));
        let broken = Adapter {
            put: "exit 3".into(),
            get: "exit 3".into(),
            list: None,
        };
        assert!(restore(&broken, &d.join("r2"))
            .unwrap_err()
            .contains("adapter command failed"));
        assert!(!safe("../x") && !safe("/etc/x") && safe("seg/a"));
    }

    /// every generated part name that is not 64 lowercase hex digits (wrong length, upper case,
    /// a path, a dot, empty, a digest with a tail) stops the restore before any part is fetched.
    #[test]
    fn restore_refuses_every_generated_part_name_that_is_not_a_digest() {
        let d = dir("gap1334p");
        let c = copy(&d);
        let a = local(&d);
        backup(&c, &a, 1 << 20, &d.join("tmp")).unwrap();
        let hex = "0123456789abcdef";
        let mut names: Vec<String> = ["", ".", "..", "../../x", "/etc/passwd", "a/b", "x y"]
            .map(String::from)
            .to_vec();
        for n in [1usize, 32, 63, 65, 128] {
            names.push(hex.chars().cycle().take(n).collect());
        }
        let ok: String = hex.chars().cycle().take(64).collect();
        names.push(ok.to_uppercase());
        names.push(format!("{ok}/"));
        names.push(format!("{ok}.part"));
        names.push(format!("../{}", &ok[3..]));
        names.push(format!("g{}", &ok[1..]));
        for (i, name) in names.iter().enumerate() {
            let m = Manifest {
                version: 1,
                part_bytes: 1 << 20,
                files: vec![Entry {
                    path: "chain.mdbx".into(),
                    size: 1,
                    parts: vec![ok.clone(), name.clone()],
                }],
            };
            fs::write(
                d.join("store").join(MANIFEST),
                serde_json::to_vec(&m).unwrap(),
            )
            .unwrap();
            let gets = d.join(format!("gets{i}"));
            let counting = Adapter {
                put: a.put.clone(),
                get: format!("echo x >> \"{}\"; {}", gets.display(), a.get),
                list: None,
            };
            let e = restore(&counting, &d.join(format!("r{i}"))).unwrap_err();
            assert!(e.contains("refused part name"), "{name:?}: {e}");
            assert_eq!(
                fs::read_to_string(&gets).unwrap().lines().count(),
                1,
                "{name:?}"
            );
        }
    }

    /// a file the copy manifest does not list is not uploaded, and a part name that is
    /// not a sha256 digest stops the restore before the adapter runs.
    #[test]
    fn audit_gap1334_only_manifest_files_are_sent_and_part_names_are_checked() {
        let d = dir("gap1334");
        let c = copy(&d);
        fs::write(c.join("xone/nodekey"), b"secret").unwrap();
        fs::create_dir_all(c.join("xone/safety")).unwrap();
        fs::write(c.join("xone/safety/safety.rec"), b"rec").unwrap();
        let a = local(&d);
        let (files, _, _) = backup(&c, &a, 1 << 20, &d.join("tmp")).unwrap();
        assert_eq!(
            files, 3,
            "two files and COPY.manifest, no nodekey or safety record"
        );
        let stored: Vec<Vec<u8>> = fs::read_dir(d.join("store/parts"))
            .unwrap()
            .map(|e| fs::read(e.unwrap().path()).unwrap())
            .collect();
        assert!(!stored.iter().any(|b| b == b"secret" || b == b"rec"));

        let m = Manifest {
            version: 1,
            part_bytes: 1 << 20,
            files: vec![Entry {
                path: "chain.mdbx".into(),
                size: 1,
                parts: vec!["../../x".into()],
            }],
        };
        fs::write(
            d.join("store").join(MANIFEST),
            serde_json::to_vec(&m).unwrap(),
        )
        .unwrap();
        let gets = d.join("gets");
        let counting = Adapter {
            put: a.put.clone(),
            get: format!("echo x >> \"{}\"; {}", gets.display(), a.get),
            list: None,
        };
        let e = restore(&counting, &d.join("r")).unwrap_err();
        assert!(e.contains("refused part name"), "{e}");
        assert_eq!(
            fs::read_to_string(&gets).unwrap().lines().count(),
            1,
            "only the manifest was fetched"
        );
        assert!(is_digest(&"a".repeat(64)) && !is_digest(&"A".repeat(64)) && !is_digest("ab"));
        let _ = fs::remove_dir_all(&d);
    }

    /// P5: an upload killed at its k-th `put`, for every k. The store then holds only whole
    /// parts (each named by its own sha256) and no `MANIFEST.json` (it goes last), so a restore
    /// refuses and never builds from a half upload. A rerun sends exactly the parts that are missing
    /// and the restore is then byte for byte the copy. Mutations: manifest first, no resume.
    #[test]
    fn p5_an_upload_failing_between_puts_leaves_no_manifest_and_a_rerun_completes_it() {
        let d = dir("p5kill");
        let c = copy(&d);
        let (_, sent, skipped) = backup(&c, &local(&d.join("clean")), 1000, &d.join("t0")).unwrap();
        let total = sent + 1; // parts and the manifest
        for k in 0..total {
            let root = d.join(format!("k{k}"));
            fs::create_dir_all(&root).unwrap();
            let mut a = local(&root);
            let n = root.join("n");
            a.put = format!(
                "n=$(cat \"{n}\" 2>/dev/null || echo 0); n=$((n+1)); echo $n > \"{n}\"; [ $n -le {k} ] || exit 1; {}",
                a.put,
                n = n.display()
            );
            assert!(backup(&c, &a, 1000, &root.join("t")).is_err(), "k {k}");
            let store = root.join("store");
            assert!(
                !store.join(MANIFEST).exists(),
                "k {k}: manifest before the parts"
            );
            let parts: Vec<_> = fs::read_dir(store.join("parts")).unwrap().collect();
            assert_eq!(parts.len(), k, "k {k}");
            for p in parts {
                let p = p.unwrap();
                let h = hex(&Sha256::digest(fs::read(p.path()).unwrap()));
                assert_eq!(p.file_name().to_string_lossy(), h, "k {k}: a part is whole");
            }
            assert!(
                restore(&a, &root.join("r0")).is_err(),
                "k {k}: restore of a half upload"
            );
            // the rerun, with every put allowed
            let a = local(&root);
            let (_, s2, k2) = backup(&c, &a, 1000, &root.join("t")).unwrap();
            assert_eq!((s2, k2), (sent - k, k + skipped), "k {k}: resume");
            restore(&a, &root.join("r1")).unwrap();
            assert_eq!(
                fs::read(root.join("r1/xone/chain.mdbx")).unwrap(),
                vec![3u8; 2500]
            );
        }
    }
}
