//! `xone setup` (#616): guided first-follower setup. The planner lives in
//! `xone_node::setup`. This entry point only maps flags and I/O onto it.

use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    path::PathBuf,
    process::ExitCode,
};

use clap::ArgMatches;
use xone_node::setup::{self, Install, Role, RunResult, Scripted, StdioPrompt};

use super::fail;

pub fn setup(m: &ArgMatches) -> ExitCode {
    match run(m) {
        Ok(RunResult::Applied(p)) => {
            println!("setup complete: {}", p.display());
            ExitCode::SUCCESS
        }
        Ok(RunResult::Cancelled) => {
            eprintln!("setup cancelled; previous configuration is unchanged");
            ExitCode::from(1)
        }
        Err(e) => fail(e),
    }
}

fn run(m: &ArgMatches) -> Result<RunResult, String> {
    let plain = setup::want_plain(m.get_flag("plain"));
    let yes = m.get_flag("yes");
    let dry = m.get_flag("dry-run");
    if yes && dry {
        return Err("--yes and --dry-run cannot be used together".into());
    }
    let workspace = m
        .get_one::<String>("workspace")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("xone-operator"));
    let mut pref = setup::defaults(workspace);
    pref.lang = setup::resolve_lang(
        m.get_one::<String>("lang").map(String::as_str),
        &pref.workspace,
    );
    pref.accept_unqualified = m.get_flag("accept-unqualified");
    if let Some(n) = m.get_one::<String>("network") {
        pref.network = setup::parse_network(n)?;
    }
    if let Some(r) = m.get_one::<String>("role") {
        pref.role = Role::parse(r)?;
    }
    if let Some(i) = m.get_one::<String>("install") {
        pref.install = Install::parse(i)?;
    }
    if let Some(d) = m.get_one::<String>("datadir") {
        pref.datadir = PathBuf::from(d);
    }
    if let Some(a) = m.get_one::<String>("http-addr") {
        pref.http_addr = a.clone();
    }
    if let Some(p) = m.get_one::<String>("http-port") {
        pref.http_port = p
            .parse()
            .map_err(|_| format!("--http-port {p}: not a number"))?;
    }
    let apply_mode = if dry {
        Some(false)
    } else if yes {
        Some(true)
    } else {
        None
    };
    let mut stdout = io::stdout();
    let mut events_file;
    let mut events_stderr;
    let events: Option<&mut dyn Write> = match m.get_one::<String>("events").map(String::as_str) {
        None => None,
        Some("-") => {
            events_stderr = io::stderr();
            Some(&mut events_stderr)
        }
        Some(path) => {
            events_file = fs::File::create(path).map_err(|e| format!("{path}: {e}"))?;
            Some(&mut events_file)
        }
    };
    if yes || dry {
        // Every question uses the flag defaults; no TTY required.
        let mut prompt = Scripted {
            values: HashMap::new(),
            confirm: yes,
        };
        setup::run_with_events(&mut prompt, pref, apply_mode, &mut stdout, events)
    } else {
        let stdin = io::stdin();
        let mut prompt = StdioPrompt {
            input: io::BufReader::new(stdin.lock()),
            output: io::stderr(),
            plain,
        };
        setup::run_with_events(&mut prompt, pref, apply_mode, &mut stdout, events)
    }
}
