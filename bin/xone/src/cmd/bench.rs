//! `xone bench build` times block building on the datadir's head; see
//! [`xone_node::build_bench`].
//!
//! `xone bench sync <file|era1 dir>`: replay a block file (or era1 files) into a scratch datadir the way the
//! follower imports (group commit, import runs of 192 blocks) and print blocks/s, Mgas/s, bytes
//! written per block and the per-stage splits of `xone_sync::timing`. Blocks below `--from` are
//! imported untimed (to reach the range); every sync change is measured on the same range.

use std::process::ExitCode;

use clap::ArgMatches;

use super::{fail, peak_rss_kib};

/// Blocks per `Core::import_run`, as the follower's download batches.
const RUN: usize = 192;

/// Bytes this process wrote to the block layer (`/proc/self/io` `write_bytes`).
fn written() -> Option<u64> {
    std::fs::read_to_string("/proc/self/io")
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("write_bytes:"))?
        .trim()
        .parse()
        .ok()
}

pub fn bench(m: &ArgMatches, cfg: &xone_node::Config) -> ExitCode {
    match m.subcommand() {
        Some(("sync", s)) => match sync(s, cfg) {
            Ok(r) => {
                println!("{r}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Some(("build", s)) => match build(s, cfg) {
            Ok(r) => {
                println!("{r}");
                ExitCode::SUCCESS
            }
            Err(e) => fail(e),
        },
        Some(("big-block", s)) => match big_block(s, cfg) {
            Ok(r) => {
                println!(
                    "{r}\npeak RSS {} MiB",
                    peak_rss_kib().map_or_else(|| "?".into(), |k| (k / 1024).to_string())
                );
                if r.ok() {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(e) => fail(e),
        },
        Some(("cold-sload", s)) => {
            let dir =
                std::path::PathBuf::from(s.get_one::<String>("bloat-datadir").expect("required"));
            let v = s.get_one::<String>("blocks").map_or("10", String::as_str);
            let Ok(blocks) = v.parse::<u64>() else {
                return fail(format!("--blocks {v}: a whole number"));
            };
            match xone_node::bloat::read_plan(&dir)
                .and_then(|p| xone_node::bloat::cold_sload(&dir, blocks).map(|r| r.json(&p)))
            {
                Ok(j) => {
                    println!("{j}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(e),
            }
        }
        _ => fail("bench: expected a subcommand (sync, build, big-block, cold-sload)"),
    }
}

/// `xone bench build`: block-building time on the datadir's head, nothing committed.
fn build(m: &ArgMatches, cfg: &xone_node::Config) -> Result<String, String> {
    use xone_node::build_bench::{run, Opts};
    let num = |k: &str| -> Result<usize, String> {
        let v = m.get_one::<String>(k).map_or("0", String::as_str);
        v.parse::<usize>().map_err(|e| format!("--{k} {v}: {e}"))
    };
    let o = Opts {
        preset: m
            .get_one::<String>("preset")
            .map_or("transfers", String::as_str)
            .parse()?,
        txs: num("txs")?,
        senders: num("senders")?,
        iterations: num("iterations")?,
        warmup: num("warmup")?,
    };
    let core = open(cfg)?;
    let r = run(&core, &o)?;
    Ok(format!(
        "{r}\npeak RSS {} MiB",
        peak_rss_kib().map_or_else(|| "?".into(), |k| (k / 1024).to_string())
    ))
}

/// The datadir's store, opened as the node would; the benchmarks below commit nothing.
fn open(cfg: &xone_node::Config) -> Result<xone_node::services::core::Core, String> {
    use xone_node::services::core::{Core, Opts};
    let (_, spec, genesis) = xone_node::datadir::prepare_chain(cfg).map_err(|e| e.to_string())?;
    Core::open_opts(
        spec,
        &genesis,
        &cfg.datadir.join("xone"),
        xone_node::services::CHECKPOINT_EVERY,
        Opts {
            disk_state: cfg.state_disk(),
            cache_mb: cfg.sync.cache_mb,
            trie_cache_mb: cfg.sync.trie_cache_mb,
            ..Opts::default()
        },
    )
    .map_err(|e| e.to_string())
}

/// `xone bench big-block`: merged payloads of real blocks, nothing committed.
fn big_block(
    m: &ArgMatches,
    cfg: &xone_node::Config,
) -> Result<xone_node::big_block::Report, String> {
    let num = |k: &str| -> Result<u64, String> {
        let v = m.get_one::<String>(k).map_or("0", String::as_str);
        v.parse::<u64>().map_err(|e| format!("--{k} {v}: {e}"))
    };
    let core = open(cfg)?;
    xone_node::big_block::run(&core, num("from")?, num("merge")?, num("count")?)
}

fn sync(m: &ArgMatches, cfg: &xone_node::Config) -> Result<String, String> {
    use xone_node::services::core::{now, Core, Opts, RETENTION};
    use xone_sync::timing;
    let num = |k: &str| -> Result<Option<u64>, String> {
        m.get_one::<String>(k)
            .map(|v| v.parse::<u64>().map_err(|e| format!("--{k} {v}: {e}")))
            .transpose()
    };
    let (from, to) = (num("from")?.unwrap_or(1), num("to")?.unwrap_or(u64::MAX));
    let engine = xone_evm::api::Engine::select(
        m.get_one::<String>("exec.backend")
            .map_or("revm", String::as_str),
    )?;
    xone_executor::set_exec_backend(engine)?;
    let (_, spec, genesis) = xone_node::datadir::prepare_chain(cfg).map_err(|e| e.to_string())?;
    let core = Core::open_opts(
        spec,
        &genesis,
        &cfg.datadir.join("xone"),
        xone_node::services::CHECKPOINT_EVERY,
        Opts {
            group_commit: true,
            batch_blocks: cfg.sync.batch_blocks,
            disk_state: cfg.state_disk(),
            cache_mb: cfg.sync.cache_mb,
            trie_cache_mb: cfg.sync.trie_cache_mb,
            archive: cfg.sync.gcmode == "archive",
            defer_index: true,
            retention: cfg.sync.state_history.unwrap_or(RETENTION),
            history_state: cfg.sync.state_history,
            ..Opts::default()
        },
    )
    .map_err(|e| e.to_string())?;
    // bench only: XONE_BENCH_OVERLAP_DISK=1 lifts the disk-state fallback to A/B the overlap path;
    // the node's `overlap_enabled` is unchanged.
    let force = std::env::var_os("XONE_BENCH_OVERLAP_DISK").is_some_and(|v| v == "1");
    core.chain.set_overlap(if force {
        cfg.sync.overlap
    } else {
        cfg.overlap_enabled()
    });
    let path = m.get_one::<String>("file").map_or("", String::as_str);
    let mut src = Blocks::open(path)?;
    let mut start: Option<(std::time::Instant, timing::Splits, Option<u64>, u64)> = None;
    loop {
        let head = core.head().0;
        if head >= to {
            break;
        }
        if start.is_none() && head + 1 >= from {
            start = Some((std::time::Instant::now(), timing::get(), written(), head));
        }
        // a run never crosses `from`, so the timed range starts on it
        let want = if head + 1 < from {
            (from - head - 1).min(RUN as u64)
        } else {
            (to - head).min(RUN as u64)
        };
        let run = src.next(head + 1, usize::try_from(want).unwrap_or(RUN))?;
        if run.is_empty() {
            break;
        }
        let n = run.len();
        let got = core.import_run(run, now()).map_err(|e| e.to_string())?;
        if got != n {
            return Err(format!("block {}: not adopted", head + 1 + got as u64));
        }
    }
    core.chain.flush_pipeline().map_err(|e| e.to_string())?;
    if core.chain.overlapping() {
        let (o, r) = core.chain.overlap_stats();
        eprintln!("bench sync: overlap {o} blocks over a commit in flight, {r} ran again");
    }
    // the rows an archive catch-up left out count in the time
    core.finish_index().map_err(|e| e.to_string())?;
    let (t0, s0, w0, first) = start.ok_or("the file ends below --from")?;
    let secs = t0.elapsed().as_secs_f64().max(1e-9);
    let (head, hash) = core.head();
    let d = timing::get().since(&s0);
    let blocks = head - first;
    let per = |x: u64| x as f64 / blocks.max(1) as f64;
    let bytes = match (w0, written()) {
        (Some(a), Some(b)) => format!("{:.0}", per(b.saturating_sub(a))),
        _ => "?".into(),
    };
    let mut out = format!(
        "bench sync: blocks {}..{head} ({blocks}) in {secs:.2}s: {:.0} blocks/s, {:.2} Mgas/s, {bytes} bytes written/block, head {hash}\nsplits: {d}\npeak RSS {} MiB",
        first + 1,
        blocks as f64 / secs,
        d.gas as f64 / secs / 1e6,
        peak_rss_kib().map_or_else(|| "?".into(), |k| (k / 1024).to_string()),
    );
    if engine == xone_evm::api::Engine::Evm2 {
        out.push('\n');
        out.push_str(&xone_executor::evm2_counts().to_string());
    }
    if cfg.sync.witness_precompute > 0 || cfg.sync.witness_keep > 0 {
        out.push('\n');
        out.push_str(&witness_pass(core, cfg, head)?);
    }
    Ok(out)
}

/// after the timed import (so the figures above do not include it), make and keep the witness of
/// each of the last [`WITNESS_BLOCKS`] blocks the way the node does for a new head
/// (`--witness.precompute`, `--witness.keep`), then time `debug_executionWitness` for the head three
/// ways: executing it (a node without the flags), from the memory cache, and from the datadir through
/// a second state that starts with an empty cache (a restarted node). The live node makes the witness on
/// another thread; what this cannot show is the wait it causes the import for the store lock.
fn witness_pass(
    core: xone_node::services::core::Core,
    cfg: &xone_node::Config,
    head: u64,
) -> Result<String, String> {
    use std::time::Instant;
    use xone_node::services::rpc::RpcState;
    use xone_rpc::api::StateApi;
    let core = std::sync::Arc::new(core);
    let (pre, keep) = (cfg.sync.witness_precompute, cfg.sync.witness_keep);
    let rpc = RpcState::new(core.clone())
        .with_witness_cache(pre)
        .with_witness_keep(keep);
    let never = std::sync::atomic::AtomicBool::new(false);
    let first = head.saturating_sub(WITNESS_BLOCKS - 1).max(1);
    let (mut made, mut total) = (0u64, std::time::Duration::ZERO);
    let mut slowest = std::time::Duration::ZERO;
    for n in first..=head {
        let hash = core
            .canonical_hash(n)
            .ok_or(format!("block {n}: no hash"))?;
        let t = Instant::now();
        match rpc.precompute_witness(n, hash) {
            Ok(true) => {
                let took = t.elapsed();
                made += 1;
                total += took;
                slowest = slowest.max(took);
            }
            Ok(false) => {}
            Err(e) => {
                let hint = if cfg.state_disk() {
                    " (a --state.disk node holds no state of an imported block to make a witness on; use --state.disk=false)"
                } else {
                    ""
                };
                return Err(format!("witness of block {n}: {}{hint}", e.message));
            }
        }
    }
    let hash = core.canonical_hash(head).ok_or("no head hash")?;
    let ms = |d: std::time::Duration| d.as_secs_f64() * 1e3;
    let call = |st: &RpcState| -> Result<(f64, usize), String> {
        let t = Instant::now();
        let w = st
            .execution_witness(hash, &never)
            .map_err(|e| e.message.to_string())?;
        let took = ms(t.elapsed());
        let len = serde_json::to_vec(&xone_rpc::exec_witness::to_json(&w)).map_or(0, |v| v.len());
        Ok((took, len))
    };
    // a node without the flags: the block is executed on request
    let plain = RpcState::new(core.clone());
    let (exec_ms, bytes) = call(&plain)?;
    let (mem_ms, _) = call(&rpc)?;
    let disk = if keep > 0 {
        let fresh = RpcState::new(core.clone()).with_witness_keep(keep);
        let (d, _) = call(&fresh)?;
        format!("{d:.2} ms")
    } else {
        "n/a (--witness.keep 0)".into()
    };
    let t = xone_node::observe::metrics::WITNESS_TALLIES.snapshot();
    Ok(format!(
        "witness pass (not in the figures above): blocks {first}..={head}, made {made}, {:.2} ms each on average (slowest {:.2} ms), {} bytes for the head\nhead debug_executionWitness: executed {exec_ms:.2} ms, memory cache {mem_ms:.2} ms, datadir {disk}\ncache hits {} (datadir {}), misses {}",
        ms(total) / made.max(1) as f64,
        ms(slowest),
        bytes,
        t.hits,
        t.disk_hits,
        t.misses,
    ))
}

/// Blocks at the end of the range whose witnesses `xone bench sync` makes when a witness flag is on.
const WITNESS_BLOCKS: u64 = 64;

type Run = Vec<(xone_primitives::Header, xone_consensus::verify::Body)>;

/// The benchmark's blocks: a geth block file, or a directory of era1 files (Ethereum history).
enum Blocks {
    File(Box<xone_sync::import::FileSource<xone_sync::archive::BlockFile>>),
    Era {
        files: std::collections::VecDeque<std::path::PathBuf>,
        held: std::collections::VecDeque<xone_sync::era1::Block>,
    },
}

impl Blocks {
    fn open(path: &str) -> Result<Self, String> {
        let p = std::path::Path::new(path);
        if !p.is_dir() {
            let f = xone_sync::archive::open_block_file(p).map_err(|e| format!("{path}: {e}"))?;
            return Ok(Self::File(Box::new(xone_sync::import::FileSource::new(f))));
        }
        let mut files: Vec<_> = std::fs::read_dir(p)
            .map_err(|e| format!("{path}: {e}"))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "era1"))
            .collect();
        files.sort();
        Ok(Self::Era {
            files: files.into(),
            held: Default::default(),
        })
    }

    /// Up to `want` blocks from `from` on.
    fn next(&mut self, from: u64, want: usize) -> Result<Run, String> {
        use xone_sync::stages::Source;
        match self {
            Self::File(src) => {
                let headers = src.headers(from, want).map_err(|e| e.to_string())?;
                if headers.is_empty() {
                    return Ok(Vec::new());
                }
                // the byte budget may cut the run short: the rest comes with the next call
                let bodies = src.bodies(&headers, 64 << 20).map_err(|e| e.to_string())?;
                if bodies.is_empty() {
                    return Err(format!("the file has no body for block {from}"));
                }
                Ok(headers.into_iter().zip(bodies).collect())
            }
            Self::Era { files, held } => {
                let mut out = Vec::new();
                while out.len() < want {
                    let Some(b) = held.pop_front() else {
                        let Some(f) = files.pop_front() else { break };
                        let raw = std::fs::read(&f).map_err(|e| format!("{}: {e}", f.display()))?;
                        let e = xone_sync::era1::read(&raw)
                            .map_err(|e| format!("{}: {e}", f.display()))?;
                        held.extend(e.blocks);
                        continue;
                    };
                    if b.header.number < from {
                        continue;
                    }
                    let n = b.header.number;
                    out.push(xone_sync::era1::parts_of(&b).map_err(|e| format!("block {n}: {e}"))?);
                }
                Ok(out)
            }
        }
    }
}
