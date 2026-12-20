//! `xone pq profile-keygen` (lab builds only, `pq-profiles-lab`): the fresh keys of the profile smoke
//! run (`labs/pq/profile-smoke/README.md`). Every secret comes from the operating system, never a
//! fixed seed. Files are 0600, directories 0700, and only public data is printed.

use std::fs;
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::Path;

use alloy_primitives::hex;
use clap::ArgMatches;
use serde_json::{json, Value};
use xone_signer::keystore_dir::{parse_hex_key, Kdf};
use xone_signer::pq_keystore::{
    self, PairCheck as _, ProfilePairCheck, FALCON_1024_ID, FALCON_512_ID, LEAN_XMSS_144_ID,
    LEAN_XMSS_160_ID,
};
use xone_signer::Password;

const ML_DSA_65_ID: u16 = 0x0002;

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut b = [0u8; N];
    fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| format!("no system randomness: {e}"))?;
    Ok(b)
}

fn write_secret(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn mkdir(path: &Path) -> Result<(), String> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| format!("{}: {e}", path.display()))
}

pub fn profile_keygen(m: &ArgMatches) -> Result<(), String> {
    let num = |k: &str| -> Result<u64, String> {
        m.get_one::<String>(k)
            .ok_or(format!("--{k} is required"))?
            .parse::<u64>()
            .map_err(|_| format!("--{k}: not a number"))
    };
    let pair = m.get_one::<String>("pair").ok_or("--pair is required")?;
    let n = num("validators")?;
    let out = Path::new(m.get_one::<String>("out").ok_or("--out is required")?);
    let (leaves, first) = (num("leaves")?, num("first-leaf")?);
    let chain_id = num("chain-id")?;
    let profile_id = u32::try_from(num("profile-id")?).map_err(|_| "--profile-id: below 2^32")?;
    let keysets = num("keysets")?;
    if !(1..=16).contains(&keysets) {
        return Err("--keysets: 1 to 16".into());
    }
    let bind = Bind {
        chain_id,
        profile_id,
        keysets,
    };
    let jobs = usize::try_from(num("jobs")?).map_err(|_| "--jobs: too large")?;
    if !(1..=64).contains(&jobs) {
        return Err("--jobs: 1 to 64".into());
    }
    let key_threads =
        usize::try_from(num("key-threads")?).map_err(|_| "--key-threads: too large")?;
    if !(1..=256).contains(&key_threads) {
        return Err("--key-threads: 1 to 256".into());
    }
    let opts = Opts {
        jobs,
        key_threads,
        resume: m.get_flag("resume"),
        stop_after: None,
    };
    let rows = generate_with(pair, n, out, leaves, first, bind, Kdf::Standard, opts)?;
    for r in &rows {
        println!("{r}");
    }
    println!(
        "{}: {n} validators, pair {pair}; manifest.json is public, the rest is secret",
        out.display()
    );
    Ok(())
}

/// What a proof of possession is bound to: the chain id and the genesis row's profile id; and how many
/// key sets per validator: set 1 is `pq-profile-key.json` and `manifest.json`, set `k > 1` is
/// `pq-profile-key-v<k>.json` and `manifest-v<k>.json`, each key over the same leaf range (a later key
/// set restarts the leaf count with its own `originRound`).
#[derive(Clone, Copy)]
struct Bind {
    chain_id: u64,
    profile_id: u32,
    keysets: u64,
}

/// The leanXMSS row range `[first, last]` of `--first-leaf` and `--leaves`: leaf 0 is the proof of
/// possession, so `first` is at least 1, and the last leaf is at most `2^32 - 1`. With `first` 1 and
/// `2^32 - 1` leaves the key covers every leaf index, `[0, 2^32 - 1]`: the specification's key, not a
/// pruned one.
fn lean_range(first: u64, leaves: u64) -> Result<(u32, u32), String> {
    let refused =
        || "--first-leaf at least 1, --leaves at least 1, and every leaf below 2^32".to_string();
    if first < 1 || leaves < 1 {
        return Err(refused());
    }
    let last = first
        .checked_add(leaves - 1)
        .filter(|l| *l <= u64::from(u32::MAX))
        .ok_or_else(refused)?;
    Ok((u32::try_from(first).map_err(|_| refused())?, last as u32))
}

/// How keys are built: `jobs` keys at once; a leanxmss160 key on `key_threads` threads (the same key for any
/// count); with `resume`, the seeds and the build progress stay in `--out` until the key files are written, so a
/// run that stops can be continued with the same keys.
#[derive(Clone, Copy)]
struct Opts {
    jobs: usize,
    key_threads: usize,
    resume: bool,
    /// Tests only: stop each leanxmss160 build once this many nodes of its cached level are done.
    stop_after: Option<usize>,
}

impl Opts {
    #[cfg(test)]
    fn jobs(jobs: usize) -> Self {
        Self {
            jobs,
            key_threads: 1,
            resume: false,
            stop_after: None,
        }
    }
}

/// The public settings of a resumable run, in `--out`: a run that continues must ask for the same ones.
const RESUME_FILE: &str = "resume.json";

/// How often a resumable build writes its progress file: a stop loses at most this much work.
const SAVE_EVERY: std::time::Duration = std::time::Duration::from_secs(300);

fn resume_record(pair: &str, n: u64, leaves: u64, first: u64, bind: Bind) -> Value {
    json!({
        "pair": pair,
        "validators": n,
        "leaves": leaves,
        "firstLeaf": first,
        "chainId": bind.chain_id,
        "profileId": bind.profile_id,
        "keysets": bind.keysets,
    })
}

/// Writes the README layout into `out` and returns the manifest rows. A directory that is not empty
/// is refused. On a failure after the first write, `out` is removed again. `jobs` keys are built at
/// once, one thread each.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn generate(
    pair: &str,
    n: u64,
    out: &Path,
    leaves: u64,
    first: u64,
    bind: Bind,
    kdf: Kdf,
    jobs: usize,
) -> Result<Vec<Value>, String> {
    generate_with(pair, n, out, leaves, first, bind, kdf, Opts::jobs(jobs))
}

/// [`generate`] with the build options of [`Opts`]. With `opts.resume` a directory that holds the
/// `resume.json` of an earlier resumable run with the same settings is continued (same password, validator
/// keys and leanXMSS seeds, each build from its progress file), and `out` is kept on a failure.
#[allow(clippy::too_many_arguments)]
fn generate_with(
    pair: &str,
    n: u64,
    out: &Path,
    leaves: u64,
    first: u64,
    bind: Bind,
    kdf: Kdf,
    opts: Opts,
) -> Result<Vec<Value>, String> {
    if !matches!(
        pair,
        "leanxmss" | "leanxmss160" | "mldsa65" | "falcon512" | "falcon1024"
    ) {
        return Err("--pair: leanxmss, leanxmss160, mldsa65, falcon512 or falcon1024".into());
    }
    let lean = matches!(pair, "leanxmss" | "leanxmss160");
    if !(1..=1000).contains(&n) {
        return Err("--validators: 1 to 1000".into());
    }
    if lean {
        lean_range(first, leaves)?;
    }
    if (opts.resume || opts.key_threads > 1) && pair != "leanxmss160" {
        return Err("--key-threads above 1 and --resume are for --pair leanxmss160 only".into());
    }
    let record = resume_record(pair, n, leaves, first, bind);
    let continuing = opts.resume && out.join(RESUME_FILE).is_file();
    if continuing {
        let stored: Value = fs::read(out.join(RESUME_FILE))
            .map_err(|e| format!("{RESUME_FILE}: {e}"))
            .and_then(|b| serde_json::from_slice(&b).map_err(|e| format!("{RESUME_FILE}: {e}")))?;
        if stored != record {
            return Err(format!(
                "--resume: {} was started with other settings ({stored})",
                out.display()
            ));
        }
        eprintln!("{}: continuing the resumable run", out.display());
    } else {
        if out.exists()
            && fs::read_dir(out)
                .map_err(|e| format!("--out: {e}"))?
                .next()
                .is_some()
        {
            return Err(format!("--out {}: not empty", out.display()));
        }
        mkdir(out)?;
        if opts.resume {
            fs::write(out.join(RESUME_FILE), record.to_string())
                .map_err(|e| format!("{RESUME_FILE}: {e}"))?;
        }
    }
    let r = write_all(pair, n, out, leaves, first, bind, kdf, opts, continuing);
    match (&r, opts.resume) {
        (Err(_), false) => {
            let _ = fs::remove_dir_all(out);
        }
        (Err(e), true) => {
            return Err(format!(
                "{e} ({} is kept: run the same command with --resume to continue)",
                out.display()
            ));
        }
        (Ok(_), true) => {
            let _ = fs::remove_file(out.join(RESUME_FILE));
        }
        (Ok(_), false) => {}
    }
    r
}

/// One key to build: validator `i`, key set `k`, its fresh secret and the validator's address.
struct Job {
    i: u64,
    k: u64,
    address: String,
    address_bytes: [u8; 20],
    id: u16,
    row_pair: xone_chainspec::PqPair,
    secret: Vec<u8>,
    range: Option<[u32; 2]>,
}

/// What a built key gives: its public key, its proof of possession and, for leanXMSS, its tree cache.
struct Built {
    public_key: Vec<u8>,
    pop: Vec<u8>,
    cache: Option<Vec<u8>>,
}

/// Builds the key of `job` once and takes the public key, the proof of possession and the tree cache
/// from that one build: a leanXMSS key over every leaf hashes 2^32 one-time keys, so it is not built a
/// second time for a pair check. A stateless key is still pair checked against [`ProfilePairCheck`].
fn build(job: &Job, bind: Bind, opts: Opts, out: &Path) -> Result<Built, String> {
    use xone_consensus::v2::profile_sign::key_from_secret;
    use xone_pq_profile::keys::{LeanKey, PqSigningKey};
    let (key, cache): (Box<dyn PqSigningKey + Send>, Option<Vec<u8>>) =
        if job.id == LEAN_XMSS_144_ID || job.id == LEAN_XMSS_160_ID {
            let seed: [u8; 32] = job
                .secret
                .get(..32)
                .and_then(|b| b.try_into().ok())
                .ok_or("leanXMSS seed")?;
            let last: [u8; 4] = job
                .secret
                .get(36..40)
                .and_then(|b| b.try_into().ok())
                .ok_or("leanXMSS range")?;
            let last = u32::from_be_bytes(last);
            if job.id == LEAN_XMSS_160_ID {
                let k = build_lean160(job, &seed, last, opts, out)?;
                let c = k.cache();
                (Box::new(k), Some(c))
            } else {
                let k = LeanKey::pruned(&seed, 0, last).ok_or("empty leaf range")?;
                let c = k.cache();
                (Box::new(k), Some(c))
            }
        } else {
            let pk = ProfilePairCheck
                .public_key(job.id, &job.secret)
                .ok_or("the key pair check refused a fresh secret")?;
            let k =
                key_from_secret(job.row_pair, job.id, &job.secret).map_err(|e| e.to_string())?;
            if k.public_key() != pk {
                return Err("the key pair check refused a fresh secret".into());
            }
            (k, None)
        };
    let pop = xone_pq_profile::pop::sign_pop(
        key.as_ref(),
        bind.chain_id,
        bind.profile_id,
        &job.address_bytes,
    )
    .map_err(|e| format!("proof of possession: {e:?}"))?;
    // the end check of a 160-bit key: the proof of possession signs at leaf 0, which the row never hands out
    if job.id == LEAN_XMSS_160_ID
        && !xone_pq_profile::pop::verify_pop(
            xone_pq_profile::pair::PqPair::EcdsaLeanXmss160,
            bind.chain_id,
            bind.profile_id,
            &job.address_bytes,
            &key.public_key(),
            &pop,
        )
    {
        return Err("the proof of possession of a new key does not verify".into());
    }
    Ok(Built {
        public_key: key.public_key(),
        pop,
        cache,
    })
}

/// The progress file and the seed file of key set `k` of a resumable run, beside its keystore file.
fn resume_file_names(k: u64) -> (String, String) {
    let (_, cache) = key_file_names(k);
    (
        format!("{cache}.progress"),
        cache.replace(".cache", ".seed"),
    )
}

/// Writes `bytes` to `path` through a temporary file and a rename (0600), so a stop leaves the old or the new file.
fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("tmp");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .and_then(|()| fs::rename(&tmp, path))
        .map_err(|e| format!("{}: {e}", path.display()))
}

/// The 160-bit key of `job` over `[0, last]` on `opts.key_threads` threads, the key of
/// [`LeanKey160::pruned`] byte for byte. Prints its progress (whole percents) to stderr. With `opts.resume` it
/// starts from the progress file of an earlier run when there is one, and writes the file every
/// [`SAVE_EVERY`].
fn build_lean160(
    job: &Job,
    seed: &[u8; 32],
    last: u32,
    opts: Opts,
    out: &Path,
) -> Result<xone_pq_profile::keys::LeanKey160, String> {
    use xone_pq_profile::keys::{LeanBuildProgress, LeanKey160};
    let label = format!("v{} key set {}", job.i, job.k);
    let file = out
        .join(format!("v{}", job.i))
        .join(resume_file_names(job.k).0);
    let checkpoint = match fs::read(&file) {
        Ok(b) if opts.resume => Some(b),
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(format!("{}: {e}", file.display()))
        }
        _ => None,
    };
    let start = std::time::Instant::now();
    let (mut shown, mut saved, mut failed) = (None, start, None);
    let mut progress = |p: &LeanBuildProgress<'_>| -> bool {
        let pct = p.done() * 100 / p.total().max(1);
        if shown != Some(pct) {
            shown = Some(pct);
            eprintln!(
                "{label}: {pct}% ({} of {} blocks of 1,024 leaves, {:.0} s)",
                p.done(),
                p.total(),
                start.elapsed().as_secs_f64()
            );
        }
        let stop = opts.stop_after.is_some_and(|s| p.done() >= s);
        if opts.resume && (stop || saved.elapsed() >= SAVE_EVERY) {
            saved = std::time::Instant::now();
            if let Err(e) = write_atomic(&file, &p.checkpoint()) {
                failed = Some(e);
                return false;
            }
        }
        !stop
    };
    let key = LeanKey160::pruned_parallel(
        seed,
        0,
        last,
        opts.key_threads,
        checkpoint.as_deref(),
        &mut progress,
    );
    if let Some(e) = failed {
        return Err(e);
    }
    key.map_err(|e| format!("{label}: leanXMSS build: {e:?}"))
}

/// [`build`] of every job, `threads` at once, results in the order of `jobs`.
fn build_all(jobs: &[Job], bind: Bind, opts: Opts, out: &Path) -> Vec<Result<Built, String>> {
    let threads = opts.jobs;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    let next = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<Result<Built, String>>>> =
        jobs.iter().map(|_| Mutex::new(None)).collect();
    std::thread::scope(|s| {
        for _ in 0..threads.clamp(1, jobs.len().max(1)) {
            s.spawn(|| loop {
                let j = next.fetch_add(1, Ordering::Relaxed);
                let Some(job) = jobs.get(j) else { break };
                let r = build(job, bind, opts, out);
                if let Some(slot) = slots.get(j) {
                    *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
                }
            });
        }
    });
    slots
        .into_iter()
        .map(|m| {
            m.into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .unwrap_or_else(|| Err("a key build did not finish".into()))
        })
        .collect()
}

/// The file names of key set `k`: the keystore file and, for leanXMSS, its tree cache beside it
/// (the node opens `<file>.cache` when it is there).
fn key_file_names(k: u64) -> (String, String) {
    if k == 1 {
        ("pq-profile-key.json".into(), "pq-profile-key.cache".into())
    } else {
        (
            format!("pq-profile-key-v{k}.json"),
            format!("pq-profile-key-v{k}.cache"),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn write_all(
    pair: &str,
    n: u64,
    out: &Path,
    leaves: u64,
    first: u64,
    bind: Bind,
    kdf: Kdf,
    opts: Opts,
    continuing: bool,
) -> Result<Vec<Value>, String> {
    use xone_chainspec::PqPair;
    let pw = if continuing {
        Password::new(fs::read(out.join("password")).map_err(|e| format!("password: {e}"))?)
    } else {
        let pw_text = hex::encode(random::<32>()?);
        write_secret(&out.join("password"), pw_text.as_bytes())?;
        Password::new(pw_text.into_bytes())
    };
    let mut jobs: Vec<Job> = Vec::new();
    for i in 0..n {
        let dir = out.join(format!("v{i}"));
        let address = if continuing {
            let vk = fs::read(dir.join("validator.key"))
                .map_err(|e| format!("v{i}/validator.key: {e}"))?;
            parse_hex_key(&vk)
                .map_err(|_| format!("v{i}/validator.key: not a validator key"))?
                .1
        } else {
            mkdir(&dir)?;
            // a secp256k1 scalar below the group order: the rare invalid draw is drawn again
            let (key_hex, address) = loop {
                let h = hex::encode(random::<32>()?);
                if let Ok((_, a)) = parse_hex_key(h.as_bytes()) {
                    break (h, a);
                }
            };
            write_secret(&dir.join("validator.key"), key_hex.as_bytes())?;
            address
        };
        for k in 1..=bind.keysets {
            // leanXMSS: the key covers leaf 0 (its proof of possession) up to the last leaf of the
            // shared range; the row's range starts at --first-leaf, so the leaf log never hands out 0
            let (id, row_pair, secret, range) = match pair {
                "leanxmss" | "leanxmss160" => {
                    let (lo, hi) = lean_range(first, leaves)?;
                    let s = lean_secret(&dir.join(resume_file_names(k).1), hi, opts, continuing)?;
                    if pair == "leanxmss160" {
                        (
                            LEAN_XMSS_160_ID,
                            PqPair::EcdsaLeanXmss160,
                            s,
                            Some([lo, hi]),
                        )
                    } else {
                        (LEAN_XMSS_144_ID, PqPair::EcdsaLeanXmss, s, Some([lo, hi]))
                    }
                }
                "falcon512" => (
                    FALCON_512_ID,
                    PqPair::EcdsaFalcon512,
                    random::<32>()?.to_vec(),
                    None,
                ),
                "falcon1024" => (
                    FALCON_1024_ID,
                    PqPair::EcdsaFalcon1024,
                    random::<32>()?.to_vec(),
                    None,
                ),
                _ => (
                    ML_DSA_65_ID,
                    PqPair::EcdsaMlDsa65,
                    random::<32>()?.to_vec(),
                    None,
                ),
            };
            jobs.push(Job {
                i,
                k,
                address: format!("{address:#x}"),
                address_bytes: address.0 .0,
                id,
                row_pair,
                secret,
                range,
            });
        }
    }
    let built = build_all(&jobs, bind, opts, out);
    let mut sets: Vec<Vec<Value>> = vec![Vec::new(); bind.keysets as usize];
    let written = (|| -> Result<(), String> {
        for (job, b) in jobs.iter().zip(built) {
            let b = b?;
            let dir = out.join(format!("v{}", job.i));
            let file = pq_keystore::encrypt(job.id, &job.secret, &b.public_key, &pw, kdf)
                .map_err(|e| e.to_string())?;
            let (name, cache_name) = key_file_names(job.k);
            write_secret(&dir.join(name), file.as_bytes())?;
            if matches!(job.id, LEAN_XMSS_144_ID | LEAN_XMSS_160_ID) {
                let ic_name = if job.k == 1 {
                    "interchange.json".to_string()
                } else {
                    format!("interchange-v{}.json", job.k)
                };
                let chain_root = alloy_primitives::keccak256(bind.chain_id.to_be_bytes());
                let doc = xone_pq_profile::interchange::Interchange::for_keygen(
                    chain_root,
                    &b.public_key,
                    0,
                );
                let text = doc.to_json_pretty().map_err(|e| e.to_string())?;
                fs::write(dir.join(&ic_name), text)
                    .map_err(|e| format!("v{}/{ic_name}: {e}", job.i))?;
            }
            if let Some(c) = &b.cache {
                write_secret(&dir.join(cache_name), c)?;
            }
            if opts.resume {
                // the keystore holds the seed now; the run's own seed and progress files go
                let (progress, seed) = resume_file_names(job.k);
                for f in [seed, progress] {
                    match fs::remove_file(dir.join(&f)) {
                        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                            return Err(format!("v{}/{f}: {e}", job.i))
                        }
                        _ => {}
                    }
                }
            }
            let mut row = json!({
                "address": job.address,
                "publicKey": format!("0x{}", hex::encode(&b.public_key)),
                "pop": format!("0x{}", hex::encode(&b.pop)),
            });
            if let Some(l) = job.range {
                row["leaves"] = json!(l);
            }
            if let Some(set) = sets.get_mut((job.k - 1) as usize) {
                set.push(row);
            }
        }
        Ok(())
    })();
    for job in &mut jobs {
        zeroize_vec(&mut job.secret);
    }
    written?;
    for (k, rows) in sets.iter().enumerate() {
        let name = if k == 0 {
            "manifest.json".to_string()
        } else {
            format!("manifest-v{}.json", k + 1)
        };
        let manifest = serde_json::to_string_pretty(rows).map_err(|e| e.to_string())?;
        fs::write(out.join(&name), manifest).map_err(|e| format!("{name}: {e}"))?;
    }
    Ok(sets.swap_remove(0))
}

/// The leanXMSS secret of a key over `[0, hi]`: a fresh seed, then `BE32(0) | BE32(hi)`. A resumable run keeps it in
/// `seed_file` (0600, hex) until the keystore is written, and a continuing run reads it back from there.
fn lean_secret(seed_file: &Path, hi: u32, opts: Opts, continuing: bool) -> Result<Vec<u8>, String> {
    let mut range = 0u32.to_be_bytes().to_vec();
    range.extend_from_slice(&hi.to_be_bytes());
    if continuing {
        let text = fs::read(seed_file).map_err(|e| format!("{}: {e}", seed_file.display()))?;
        let s = hex::decode(text.trim_ascii())
            .map_err(|_| format!("{}: not hex", seed_file.display()))?;
        if s.len() != 40 || s[32..] != range[..] {
            return Err(format!("{}: not a seed of this range", seed_file.display()));
        }
        return Ok(s);
    }
    let mut s = random::<32>()?.to_vec();
    s.extend_from_slice(&range);
    if opts.resume {
        let mut text = hex::encode(&s).into_bytes();
        let w = write_secret(seed_file, &text);
        zeroize_vec(&mut text);
        w?;
    }
    Ok(s)
}

fn zeroize_vec(v: &mut [u8]) {
    v.fill(0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    fn mode(p: &Path) -> u32 {
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    const BIND: Bind = Bind {
        chain_id: 6763,
        profile_id: 1,
        keysets: 1,
    };

    fn run(pair: &str, n: u64, leaves: u64) -> (tempfile::TempDir, Vec<Value>) {
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("keys");
        let rows = generate(pair, n, &out, leaves, 1, BIND, Kdf::Light, 2).unwrap();
        (t, rows)
    }

    /// The files open the way `load_profile_signer` opens them and match the manifest.
    #[test]
    fn round_trip_opens_like_the_node_and_matches_the_manifest() {
        use xone_consensus::v2::profile_sign::key_from_secret;
        use xone_pq_profile::pair::PqPair as PopPair;
        for (pair, row_pair, pop_pair, len) in [
            (
                "leanxmss",
                xone_chainspec::PqPair::EcdsaLeanXmss,
                PopPair::EcdsaLeanXmss,
                36,
            ),
            (
                "leanxmss160",
                xone_chainspec::PqPair::EcdsaLeanXmss160,
                PopPair::EcdsaLeanXmss160,
                40,
            ),
            (
                "mldsa65",
                xone_chainspec::PqPair::EcdsaMlDsa65,
                PopPair::EcdsaMlDsa65,
                1952,
            ),
            (
                "falcon512",
                xone_chainspec::PqPair::EcdsaFalcon512,
                PopPair::EcdsaFalcon512,
                897,
            ),
            (
                "falcon1024",
                xone_chainspec::PqPair::EcdsaFalcon1024,
                PopPair::EcdsaFalcon1024,
                1793,
            ),
        ] {
            let (t, rows) = run(pair, 3, 4);
            let out = t.path().join("keys");
            let manifest: Vec<Value> =
                serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap();
            assert_eq!(manifest, rows);
            let pw =
                xone_signer::local_keystore::read_password_file(&out.join("password")).unwrap();
            for (i, row) in manifest.iter().enumerate() {
                let json = fs::read(out.join(format!("v{i}/pq-profile-key.json"))).unwrap();
                let s = pq_keystore::decrypt_checked(&json, &pw, &ProfilePairCheck).unwrap();
                key_from_secret(row_pair, s.algorithm, &s.secret).unwrap();
                assert_eq!(s.public_key.len(), len);
                assert_eq!(
                    format!("0x{}", hex::encode(&s.public_key)),
                    row["publicKey"]
                );
                let vk = fs::read(out.join(format!("v{i}/validator.key"))).unwrap();
                let (_, a) = parse_hex_key(&vk).unwrap();
                assert_eq!(format!("{a:#x}"), row["address"]);
                assert_eq!(row.get("leaves").is_some(), pair.starts_with("leanxmss"));
                // the proof verifies for this chain, profile and address, and for no other chain
                let pop = hex::decode(row["pop"].as_str().unwrap()).unwrap();
                let check = |chain| {
                    xone_pq_profile::pop::verify_pop(
                        pop_pair,
                        chain,
                        BIND.profile_id,
                        &a.0 .0,
                        &s.public_key,
                        &pop,
                    )
                };
                assert!(check(BIND.chain_id), "{pair} v{i}");
                assert!(!check(BIND.chain_id + 1), "{pair} v{i}");
            }
        }
    }

    /// The fixed leaf rule gives every validator the same leaf of a round: one shared range, from 1.
    #[test]
    fn every_validator_shares_one_leaf_range_from_leaf_1() {
        let (_t, rows) = run("leanxmss", 4, 3);
        for r in &rows {
            assert_eq!(r["leaves"], json!([1, 3]), "{r}");
        }
    }

    /// The row range: leaf 0 stays the proof of possession's, and the last leaf may be 2^32 - 1, so a key
    /// can cover every leaf index.
    #[test]
    fn lean_range_allows_every_leaf_up_to_2_pow_32_minus_1() {
        assert_eq!(lean_range(1, 3), Ok((1, 3)));
        assert_eq!(lean_range(1, u64::from(u32::MAX)), Ok((1, u32::MAX)));
        assert_eq!(lean_range(2, u64::from(u32::MAX) - 1), Ok((2, u32::MAX)));
        assert!(lean_range(1, 1 << 32).is_err());
        assert!(lean_range(0, 3).is_err());
        assert!(lean_range(1, 0).is_err());
        assert!(lean_range(u64::MAX, 2).is_err());
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("keys");
        assert!(generate("leanxmss", 1, &out, 1 << 32, 1, BIND, Kdf::Light, 1).is_err());
        assert!(!out.exists());
    }

    /// Each leanXMSS key gets its tree cache beside it; the key opens from the cache the way the node
    /// opens it, signs as the manifest says, and a cache that is changed or belongs to another key is
    /// refused.
    #[test]
    fn tree_cache_opens_the_key_like_the_node_and_refuses_another_cache() {
        use xone_consensus::v2::profile_sign::key_from_secret_cached;
        use xone_signer::pq_keystore::{stored_public_key, CachedLeanPairCheck};
        for (pair, row_pair, id) in [
            (
                "leanxmss",
                xone_chainspec::PqPair::EcdsaLeanXmss,
                LEAN_XMSS_144_ID,
            ),
            (
                "leanxmss160",
                xone_chainspec::PqPair::EcdsaLeanXmss160,
                LEAN_XMSS_160_ID,
            ),
        ] {
            let (t, rows) = run(pair, 2, 5);
            let out = t.path().join("keys");
            let pw =
                xone_signer::local_keystore::read_password_file(&out.join("password")).unwrap();
            let caches: Vec<Vec<u8>> = (0..2)
                .map(|i| fs::read(out.join(format!("v{i}/pq-profile-key.cache"))).unwrap())
                .collect();
            for (i, row) in rows.iter().enumerate() {
                assert_eq!(mode(&out.join(format!("v{i}/pq-profile-key.cache"))), 0o600);
                let json = fs::read(out.join(format!("v{i}/pq-profile-key.json"))).unwrap();
                let label = stored_public_key(&json).unwrap();
                assert_eq!(format!("0x{}", hex::encode(&label)), row["publicKey"]);
                let check = CachedLeanPairCheck {
                    public_key: &label,
                    cache: &caches[i],
                };
                let s = pq_keystore::decrypt_checked(&json, &pw, &check).unwrap();
                assert_eq!(s.algorithm, id);
                let key = key_from_secret_cached(
                    row_pair,
                    s.algorithm,
                    &s.secret,
                    &s.public_key,
                    &caches[i],
                )
                .unwrap();
                assert_eq!(key.public_key(), label);
                assert_eq!(key.key_range(), (0, 5));
                // the other validator's cache, and a cache with one byte changed, are refused
                let other = &caches[1 - i];
                let mut changed = caches[i].clone();
                *changed.last_mut().unwrap() ^= 1;
                for bad in [other, &changed] {
                    let check = CachedLeanPairCheck {
                        public_key: &label,
                        cache: bad,
                    };
                    assert!(pq_keystore::decrypt_checked(&json, &pw, &check).is_err());
                    assert!(key_from_secret_cached(
                        row_pair,
                        s.algorithm,
                        &s.secret,
                        &s.public_key,
                        bad
                    )
                    .is_err());
                }
            }
        }
        // a stateless pair has no cache and refuses one
        let (t, _) = run("mldsa65", 1, 1);
        assert!(!t.path().join("keys/v0/pq-profile-key.cache").exists());
    }

    #[test]
    fn modes_are_0600_and_0700_and_a_non_empty_dir_is_refused() {
        let (t, _) = run("mldsa65", 2, 1);
        let out = t.path().join("keys");
        assert_eq!(mode(&out), 0o700);
        assert_eq!(mode(&out.join("v1")), 0o700);
        for f in ["password", "v0/validator.key", "v1/pq-profile-key.json"] {
            assert_eq!(mode(&out.join(f)), 0o600, "{f}");
        }
        assert!(generate("mldsa65", 1, &out, 1, 1, BIND, Kdf::Light, 1).is_err());
    }

    /// The seed, public key and cache of validator `i`'s first key set, opened as the node opens them.
    fn lean160_files(out: &Path, i: u64) -> ([u8; 32], u32, Vec<u8>, Vec<u8>) {
        let pw = xone_signer::local_keystore::read_password_file(&out.join("password")).unwrap();
        let json = fs::read(out.join(format!("v{i}/pq-profile-key.json"))).unwrap();
        let cache = fs::read(out.join(format!("v{i}/pq-profile-key.cache"))).unwrap();
        let label = xone_signer::pq_keystore::stored_public_key(&json).unwrap();
        let check = xone_signer::pq_keystore::CachedLeanPairCheck {
            public_key: &label,
            cache: &cache,
        };
        let s = pq_keystore::decrypt_checked(&json, &pw, &check).unwrap();
        let seed: [u8; 32] = s.secret[..32].try_into().unwrap();
        let last = u32::from_be_bytes(s.secret[36..40].try_into().unwrap());
        (seed, last, s.public_key, cache)
    }

    /// Keys built on several threads are the keys of the one-thread builder: the public key and the cache of
    /// each file equal `LeanKey160::pruned` of its seed.
    #[test]
    fn key_threads_build_the_one_thread_builders_key() {
        use xone_pq_profile::keys::{LeanKey160, PqSigningKey as _};
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("keys");
        let opts = Opts {
            key_threads: 4,
            ..Opts::jobs(2)
        };
        let rows =
            generate_with("leanxmss160", 2, &out, 1 << 13, 1, BIND, Kdf::Light, opts).unwrap();
        for (i, row) in rows.iter().enumerate() {
            let (seed, last, pk, cache) = lean160_files(&out, i as u64);
            assert_eq!(last, 1 << 13);
            let old = LeanKey160::pruned(&seed, 0, last).unwrap();
            assert_eq!(old.public_key(), pk);
            assert_eq!(old.cache(), cache);
            assert_eq!(format!("0x{}", hex::encode(&pk)), row["publicKey"]);
        }
    }

    /// A resumable run that stops keeps its directory (resume.json, the seed and the progress file, no key file);
    /// a run with other settings is refused; the same run continues to the key of the one-thread builder and
    /// leaves no seed, progress or resume file behind.
    #[test]
    fn an_interrupted_resumable_run_continues_to_the_same_key() {
        use xone_pq_profile::keys::{LeanKey160, PqSigningKey as _};
        let t = tempfile::tempdir().unwrap();
        let out = t.path().join("keys");
        let stopping = Opts {
            key_threads: 1,
            resume: true,
            stop_after: Some(8),
            ..Opts::jobs(1)
        };
        let leaves = 1 << 14;
        let e = generate_with(
            "leanxmss160",
            1,
            &out,
            leaves,
            1,
            BIND,
            Kdf::Light,
            stopping,
        )
        .unwrap_err();
        assert!(e.contains("--resume"), "{e}");
        for f in [
            RESUME_FILE,
            "v0/pq-profile-key.seed",
            "v0/pq-profile-key.cache.progress",
            "password",
            "v0/validator.key",
        ] {
            assert!(out.join(f).is_file(), "{f}");
        }
        assert_eq!(mode(&out.join("v0/pq-profile-key.seed")), 0o600);
        assert_eq!(mode(&out.join("v0/pq-profile-key.cache.progress")), 0o600);
        assert!(!out.join("v0/pq-profile-key.json").exists());
        let resume = Opts {
            key_threads: 2,
            resume: true,
            ..Opts::jobs(1)
        };
        assert!(generate_with(
            "leanxmss160",
            1,
            &out,
            leaves + 1,
            1,
            BIND,
            Kdf::Light,
            resume
        )
        .is_err());
        assert!(out.join(RESUME_FILE).is_file());
        let vk = fs::read(out.join("v0/validator.key")).unwrap();
        let rows =
            generate_with("leanxmss160", 1, &out, leaves, 1, BIND, Kdf::Light, resume).unwrap();
        // the validator key of the first run, and the key of the one-thread builder
        assert_eq!(fs::read(out.join("v0/validator.key")).unwrap(), vk);
        let (seed, last, pk, cache) = lean160_files(&out, 0);
        let old = LeanKey160::pruned(&seed, 0, last).unwrap();
        assert_eq!(old.public_key(), pk);
        assert_eq!(old.cache(), cache);
        assert_eq!(format!("0x{}", hex::encode(&pk)), rows[0]["publicKey"]);
        for f in [
            RESUME_FILE,
            "v0/pq-profile-key.seed",
            "v0/pq-profile-key.cache.progress",
        ] {
            assert!(!out.join(f).exists(), "{f}");
        }
    }

    /// --key-threads above 1 and --resume are for the 160-bit pair only.
    #[test]
    fn key_threads_and_resume_are_for_leanxmss160_only() {
        let t = tempfile::tempdir().unwrap();
        for (pair, opts) in [
            (
                "leanxmss",
                Opts {
                    key_threads: 2,
                    ..Opts::jobs(1)
                },
            ),
            (
                "mldsa65",
                Opts {
                    resume: true,
                    ..Opts::jobs(1)
                },
            ),
        ] {
            let out = t.path().join(pair);
            assert!(generate_with(pair, 1, &out, 4, 1, BIND, Kdf::Light, opts).is_err());
            assert!(!out.exists());
        }
    }
}
