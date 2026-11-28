//! `xone network init` and `xone dumpgenesis` (issue #223). The work is `xone_node::netgen`.

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use clap::ArgMatches;
use xone_chainspec::Network;
use xone_node::netgen::{init, Plan};

use super::fail;

fn num<T: std::str::FromStr>(m: &ArgMatches, k: &str) -> Result<T, String> {
    m.get_one::<String>(k)
        .map_or("", String::as_str)
        .parse()
        .map_err(|_| format!("--{k}: not a number"))
}

pub fn network(m: &ArgMatches) -> ExitCode {
    match m.subcommand() {
        Some(("init", s)) => network_init(s),
        Some(("shadowfork", s)) => network_shadowfork(s),
        Some(("up", s)) => network_up(s),
        Some(("status", s)) => network_status(s),
        Some(("down", s)) => network_down(s),
        _ => fail("network: init, shadowfork, up, status or down"),
    }
}

fn network_init(s: &ArgMatches) -> ExitCode {
    let run = || -> Result<(), String> {
        let out = Path::new(s.get_one::<String>("out").map_or("", String::as_str));
        let plan = Plan {
            masternodes: num(s, "masternodes")?,
            period: num(s, "period")?,
            chain_id: num(s, "chain-id")?,
            base_port: num(s, "base-port")?,
        };
        let made = init(out, &plan)?;
        println!(
            "network {} of {} masternodes, genesis {}",
            out.display(),
            made.masternodes.len(),
            made.genesis_hash
        );
        for (i, (a, e)) in made.masternodes.iter().zip(&made.enodes).enumerate() {
            println!("node{}: masternode {a}, {e}", i + 1);
        }
        println!(
            "start a node: xone --config {}/node1/config.toml",
            out.display()
        );
        println!(
            "to mine, import node<k>/validator.key into a keystore and pass --mine --keystore --password"
        );
        Ok(())
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

/// #2587 `xone network shadowfork`: a private network whose genesis is the source head state.
fn network_shadowfork(s: &ArgMatches) -> ExitCode {
    let run = || -> Result<(), String> {
        let source = PathBuf::from(s.get_one::<String>("source").map_or("", String::as_str));
        let out = Path::new(s.get_one::<String>("out").map_or("", String::as_str));
        let plan = Plan {
            masternodes: num(s, "masternodes")?,
            period: num(s, "period")?,
            chain_id: num(s, "chain-id")?,
            base_port: num(s, "base-port")?,
        };
        if matches!(plan.chain_id, 50 | 51) {
            return Err(
                "--chain-id: 50 and 51 are XDC mainnet and Apothem; a shadow fork needs its own"
                    .into(),
            );
        }
        let store = source.join("xone");
        if !store.join("chain.mdbx").exists() {
            return Err(format!("{}: no chain database", store.display()));
        }
        // a running node holds this lock: the head would move while it is read
        let _lock = xone_db::segments::OsDir::open(&store).map_err(|e| {
            format!(
                "{}: {e} (is the node running? stop the source first)",
                store.display()
            )
        })?;
        if std::fs::read_dir(out).is_ok_and(|mut d| d.next().is_some()) {
            return Err(format!("{} is not empty", out.display()));
        }
        std::fs::create_dir_all(out).map_err(|e| format!("{}: {e}", out.display()))?;
        let dump = out.join("source-state.jsonl");
        {
            let f = std::fs::File::create(&dump).map_err(|e| format!("{}: {e}", dump.display()))?;
            let mut w = std::io::BufWriter::new(f);
            super::db::dump(
                &source,
                &mut w,
                Default::default(),
                u64::MAX,
                true,
                true,
                true,
            )?;
            std::io::Write::flush(&mut w).map_err(|e| e.to_string())?;
        }
        let reserved = xone_node::dev::shadow_reserved()?;
        let f = std::fs::File::open(&dump).map_err(|e| format!("{}: {e}", dump.display()))?;
        let (state, taken) =
            xone_node::netgen::state_from_dump(std::io::BufReader::new(f), &reserved)?;
        let _ = std::fs::remove_file(&dump);
        let made = xone_node::netgen::init_with(out, &plan, Some(&state))?;
        println!(
            "shadow fork {} of {} masternodes, chain id {}, genesis {}: block {} of the source (state root {}), {} accounts and {} slots taken, {} protocol accounts from the devnet genesis",
            out.display(),
            made.masternodes.len(),
            plan.chain_id,
            made.genesis_hash,
            taken.number,
            taken.root,
            taken.accounts,
            taken.slots,
            taken.replaced
        );
        for (i, (a, e)) in made.masternodes.iter().zip(&made.enodes).enumerate() {
            println!("node{}: masternode {a}, {e}", i + 1);
        }
        println!("start it: xone network up --out {}", out.display());
        Ok(())
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => fail(e),
    }
}

fn network_up(s: &ArgMatches) -> ExitCode {
    let out = Path::new(s.get_one::<String>("out").map_or("", String::as_str));
    let timeout = s
        .get_one::<String>("timeout")
        .map_or("5", String::as_str)
        .parse::<u64>()
        .unwrap_or(5);
    let bin = match s.get_one::<String>("bin") {
        Some(p) => PathBuf::from(p),
        None => match std::env::current_exe() {
            Ok(p) => p,
            Err(e) => return fail(format!("current executable: {e}")),
        },
    };
    match xone_node::netws::up(out, &bin, std::time::Duration::from_secs(timeout)) {
        Ok(r) => {
            println!(
                "network {} up: {} nodes, genesis {}",
                out.display(),
                r.nodes.len(),
                r.genesis_hash
            );
            for n in &r.nodes {
                println!("node{}: running (pid {})", n.id, n.pid.unwrap_or(0));
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

fn network_status(s: &ArgMatches) -> ExitCode {
    let out = Path::new(s.get_one::<String>("out").map_or("", String::as_str));
    match xone_node::netws::status(out) {
        Ok(st) => {
            let mut failed = 0;
            for n in &st {
                if n.alive {
                    println!("node{}: running (pid {})", n.id, n.pid.unwrap_or(0));
                } else {
                    failed += 1;
                    println!(
                        "node{}: {}",
                        n.id,
                        n.error.as_deref().unwrap_or("not running")
                    );
                }
            }
            if failed == 0 {
                ExitCode::SUCCESS
            } else {
                fail(format!("{failed} of {} nodes are not running", st.len()))
            }
        }
        Err(e) => fail(e),
    }
}

fn network_down(s: &ArgMatches) -> ExitCode {
    let out = Path::new(s.get_one::<String>("out").map_or("", String::as_str));
    let purge = s.get_flag("purge");
    match xone_node::netws::down(out, purge) {
        Ok(st) => {
            let left = st.iter().filter(|n| n.alive).count();
            if left > 0 {
                return fail(format!("{left} workspace process(es) still running"));
            }
            if purge {
                println!("network {} stopped and purged", out.display());
            } else {
                println!("network {} stopped; data retained", out.display());
            }
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}

pub fn dumpgenesis(m: &ArgMatches) -> ExitCode {
    match m
        .get_one::<String>("network")
        .map_or("", String::as_str)
        .parse::<Network>()
    {
        Ok(n) => {
            println!("{}", n.genesis_json().trim_end());
            ExitCode::SUCCESS
        }
        Err(e) => fail(e),
    }
}
