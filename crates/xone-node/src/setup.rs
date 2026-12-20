//! Guided first-follower setup: collect network, role, install method, datadir and
//! endpoints, render a config and the exact next commands, and write them only after the
//! operator confirms.
//!
//! Setup-only state lives in a versioned operator workspace, never in consensus storage
//! (`<datadir>/xone`). Cancellation or a refused confirmation leaves any previous config
//! unchanged. The flow always prepares a follower: `mining.mine` stays off, and a producer
//! role is refused on every network (a producer is started by hand with `--mine`, and on mainnet
//! `--mine.mainnet`). Human output
//! is plain text; `NO_COLOR` and `--plain` never emit cursor controls.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};
use xone_chainspec::Network;

use crate::config::{Config, Profile};

/// Operator-workspace document version.
pub const WORKSPACE_VERSION: u32 = 1;
pub const WORKSPACE_FORMAT: &str = "xone-setup";

/// Operator-guidance language. Command names, error text and JSON keys stay English.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Lang {
    #[default]
    En,
    Hi,
    Mr,
}

impl Lang {
    /// Unknown or empty values fall back to English.
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "hi" | "hindi" => Self::Hi,
            "mr" | "marathi" => Self::Mr,
            _ => Self::En,
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::En => "en",
            Self::Hi => "hi",
            Self::Mr => "mr",
        }
    }
}

/// Human-guidance string. Missing translations fall back to English.
pub fn t(lang: Lang, key: &str) -> String {
    catalog(lang)
        .iter()
        .find(|(k, _)| *k == key)
        .or_else(|| catalog(Lang::En).iter().find(|(k, _)| *k == key))
        .map(|(_, v)| (*v).to_string())
        .unwrap_or_else(|| key.to_string())
}

fn catalog(lang: Lang) -> &'static [(&'static str, &'static str)] {
    match lang {
        Lang::En => EN,
        Lang::Hi => HI,
        Lang::Mr => MR,
    }
}

const EN: &[(&str, &str)] = &[
    ("network", "Network (mainnet, apothem, devnet)"),
    ("role", "Role"),
    ("install", "Install method (bare, systemd, docker)"),
    ("datadir", "Datadir"),
    ("http", "HTTP endpoint (addr:port)"),
    (
        "workspace",
        "Operator workspace (outside consensus storage)",
    ),
    ("confirm", "Apply this configuration? (y/N)"),
    (
        "unqualified_network",
        "this network is not qualified for a follower (docs/ops/support-matrix.md). Pass --accept-unqualified to plan one anyway.",
    ),
];

const HI: &[(&str, &str)] = &[
    ("network", "नेटवर्क (mainnet, apothem, devnet)"),
    ("role", "भूमिका"),
    ("install", "संस्थापन विधि (bare, systemd, docker)"),
    ("datadir", "डेटा निर्देशिका"),
    ("http", "HTTP एंडपॉइंट (addr:port)"),
    ("workspace", "ऑपरेटर कार्यस्थान (आम सहमति भंडारण के बाहर)"),
    ("confirm", "यह विन्यास लागू करें? (y/N)"),
    (
        "unqualified_network",
        "यह नेटवर्क फॉलोअर के लिए योग्य नहीं है (docs/ops/support-matrix.md)। फिर भी योजना बनाने के लिए --accept-unqualified दें।",
    ),
];

const MR: &[(&str, &str)] = &[
    ("network", "नेटवर्क (mainnet, apothem, devnet)"),
    ("role", "भूमिका"),
    ("install", "स्थापना पद्धत (bare, systemd, docker)"),
    ("datadir", "डेटा निर्देशिका"),
    ("http", "HTTP एंडपॉइंट (addr:port)"),
    ("workspace", "ऑपरेटर कार्यस्थान (सहमती साठवणुकीच्या बाहेर)"),
    ("confirm", "हे विन्यास लागू करायचे? (y/N)"),
    (
        "unqualified_network",
        "हे नेटवर्क फॉलोअरसाठी पात्र नाही (docs/ops/support-matrix.md)। तरीही योजना करण्यासाठी --accept-unqualified द्या।",
    ),
];

/// CLI flag, then `XONE_LANG`, then a previously saved workspace choice, else English.
pub fn resolve_lang(cli: Option<&str>, workspace: &Path) -> Lang {
    if let Some(s) = cli {
        return Lang::parse(s);
    }
    if let Ok(s) = std::env::var("XONE_LANG") {
        if !s.trim().is_empty() {
            return Lang::parse(&s);
        }
    }
    load_lang(workspace).unwrap_or(Lang::En)
}

/// Persisted language for the next setup run (`setup-v1.json` or `locale`).
pub fn load_lang(workspace: &Path) -> Option<Lang> {
    if let Ok(text) = fs::read_to_string(meta_path(workspace)) {
        if let Ok(m) = serde_json::from_str::<WorkspaceMeta>(&text) {
            if let Some(l) = m.lang {
                return Some(Lang::parse(&l));
            }
        }
    }
    fs::read_to_string(workspace.join("locale"))
        .ok()
        .map(|s| Lang::parse(&s))
}

pub fn save_lang(workspace: &Path, lang: Lang) -> io::Result<()> {
    fs::create_dir_all(workspace)?;
    fs::write(workspace.join("locale"), format!("{}\n", lang.code()))
}

/// How the follower will be installed and started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Install {
    Bare,
    Systemd,
    Docker,
}

impl Install {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "bare" | "binary" | "cli" => Ok(Self::Bare),
            "systemd" | "service" => Ok(Self::Systemd),
            "docker" | "container" => Ok(Self::Docker),
            other => Err(format!(
                "install method {other:?}: use bare, systemd or docker"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Bare => "bare",
            Self::Systemd => "systemd",
            Self::Docker => "docker",
        }
    }
}

/// Node role collected by the flow. Only a follower is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Follower,
}

impl Role {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "" | "follower" | "full" | "sync" => Ok(Self::Follower),
            "producer" | "miner" | "masternode" | "validator" => Err(
                "xone setup only prepares a follower; start a producer with --mine (and --mine.mainnet on XDC mainnet)"
                    .into(),
            ),
            other => Err(format!("role {other:?}: only follower is accepted")),
        }
    }
}

/// Answers the operator has given, before anything is written.
#[derive(Debug, Clone, PartialEq)]
pub struct Answers {
    pub network: Network,
    pub role: Role,
    pub install: Install,
    pub datadir: PathBuf,
    pub http_addr: String,
    pub http_port: u16,
    pub workspace: PathBuf,
    pub lang: Lang,
    /// `--accept-unqualified`: plan a follower on a network the support matrix marks
    /// `not-qualified` (mainnet and the retired net2040 today). Off by default.
    pub accept_unqualified: bool,
}

/// Rendered follower plan, ready to preview or apply.
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub answers: Answers,
    pub config: Config,
    pub config_toml: String,
    pub preview: String,
    pub next_commands: Vec<String>,
}

/// Versioned operator metadata written next to the config.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorkspaceMeta {
    pub format: String,
    pub version: u32,
    pub network: String,
    pub role: String,
    pub install: String,
    pub datadir: String,
    pub config: String,
    /// Chosen guidance language (`en`, `hi`, `mr`). Absent on workspaces from before localized guidance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
}

impl WorkspaceMeta {
    fn from_plan(plan: &Plan) -> Self {
        Self {
            format: WORKSPACE_FORMAT.into(),
            version: WORKSPACE_VERSION,
            network: plan.answers.network.name().to_owned(),
            role: "follower".into(),
            install: plan.answers.install.as_str().into(),
            datadir: plan.answers.datadir.display().to_string(),
            config: config_path(&plan.answers.workspace).display().to_string(),
            lang: Some(plan.answers.lang.code().into()),
        }
    }
}

/// Parse a built-in network name.
pub fn parse_network(s: &str) -> Result<Network, String> {
    s.trim()
        .parse::<Network>()
        .map_err(|e| format!("network: {e}"))
}

/// Build a follower config from the answers. `mining.mine` is always off.
pub fn follower_config(a: &Answers) -> Result<Config, String> {
    let mut c = Config {
        profile: Profile::of(a.network),
        network_id: Some(a.network.spec().chain_id),
        datadir: a.datadir.clone(),
        ..Config::default()
    };
    c.http.enabled = true;
    c.http.addr = a.http_addr.clone();
    c.http.port = a.http_port;
    c.mining.mine = false;
    c.mining.keystore = None;
    c.mining.password_file = None;
    c.mining.unlock.clear();
    c.dev.enabled = false;
    c.dev.mnemonic = None;
    c.validate().map_err(|e| e.to_string())?;
    // a follower plan never enables production, on any network
    if c.mining.mine {
        return Err("--mine is refused on this setup: xone setup only prepares a follower".into());
    }
    Ok(c)
}

pub fn config_path(workspace: &Path) -> PathBuf {
    workspace.join("config.toml")
}

pub fn meta_path(workspace: &Path) -> PathBuf {
    workspace.join("setup-v1.json")
}

/// Render the plan: config, next commands and a plain-text preview. Writes nothing.
/// Follow-role status from `docs/ops/support-matrix.md` (registry version 1).
pub fn follow_status(network: Network) -> &'static str {
    match network {
        // net2040 was retired on 2026-12-01 and has no public peers: setup must not offer it as a working follower.
        Network::Mainnet | Network::Net2040 => "not-qualified",
        // QNet is a devnet: the `private` row of the registry
        Network::Apothem | Network::Devnet | Network::Devnet551 | Network::Qnet => "working",
    }
}

/// Stable event/script key when setup refuses an unqualified network.
pub const UNQUALIFIED_NETWORK: &str = "setup.unqualified_network";

/// Refuses a `not-qualified` follow network unless `--accept-unqualified` is set.
pub fn check_qualified(a: &Answers) -> Result<(), String> {
    let status = follow_status(a.network);
    if status != "not-qualified" || a.accept_unqualified {
        return Ok(());
    }
    let retired = if a.network == Network::Net2040 {
        " net2040 was retired on 2026-12-01 and has no public peers."
    } else {
        ""
    };
    Err(format!(
        "{UNQUALIFIED_NETWORK}: {} {status}: {}{retired}",
        a.network.name(),
        t(a.lang, "unqualified_network")
    ))
}

pub fn plan(answers: Answers) -> Result<Plan, String> {
    if answers.http_addr.trim().is_empty() {
        return Err("http address is empty".into());
    }
    check_qualified(&answers)?;
    let config = follower_config(&answers)?;
    let config_toml = config.to_toml().map_err(|e| e.to_string())?;
    if looks_like_secret(&config_toml) {
        return Err("setup refused to render a config that looks like it contains a secret".into());
    }
    let cfg = config_path(&answers.workspace);
    let next_commands = next_commands(&answers, &cfg);
    let preview = render_preview(&answers, &cfg, &config_toml, &next_commands);
    if !is_plain(&preview) {
        return Err("setup preview contained cursor controls".into());
    }
    Ok(Plan {
        answers,
        config,
        config_toml,
        preview,
        next_commands,
    })
}

fn next_commands(a: &Answers, cfg: &Path) -> Vec<String> {
    let cfg = cfg.display();
    let data = a.datadir.display();
    match a.install {
        Install::Bare => vec![format!("xone --config {cfg}")],
        Install::Systemd => vec![
            format!("# install the unit that runs: xone --config {cfg}"),
            "sudo systemctl enable --now xone".into(),
        ],
        Install::Docker => vec![format!(
            "docker run --name xone -v {data}:{data} -p {0}:{0} ghcr.io/xdcindia/xone --config {cfg}",
            a.http_port
        )],
    }
}

fn render_preview(a: &Answers, cfg: &Path, toml: &str, cmds: &[String]) -> String {
    let mut s = String::new();
    s.push_str("xone setup: first follower\n");
    s.push_str(&format!("  network:    {}\n", a.network.name()));
    s.push_str("  role:       follower\n");
    s.push_str(&format!("  install:    {}\n", a.install.as_str()));
    s.push_str(&format!("  datadir:    {}\n", a.datadir.display()));
    s.push_str(&format!("  http:       {}:{}\n", a.http_addr, a.http_port));
    s.push_str(&format!("  workspace:  {}\n", a.workspace.display()));
    s.push_str(&format!("  config:     {}\n", cfg.display()));
    s.push_str("\nconfig.toml\n-----------\n");
    s.push_str(toml);
    if !toml.ends_with('\n') {
        s.push('\n');
    }
    s.push_str("\nnext commands\n-------------\n");
    for c in cmds {
        s.push_str(c);
        s.push('\n');
    }
    s.push_str(
        "\nNothing has been written. Confirm to apply; cancel leaves the previous configuration unchanged.\n",
    );
    s
}

/// True when `s` has no ANSI/cursor control sequences.
pub fn is_plain(s: &str) -> bool {
    !s.contains('\u{1b}') && !s.contains('\r')
}

/// Whether the process should emit plain output (`--plain` or `NO_COLOR` set).
pub fn want_plain(flag: bool) -> bool {
    flag || std::env::var_os("NO_COLOR").is_some()
}

fn looks_like_secret(toml: &str) -> bool {
    toml.lines().any(|line| {
        let l = line.trim().to_ascii_lowercase();
        let keys = [
            "mnemonic",
            "password",
            "password_file",
            "ethstats",
            "keystore",
        ];
        // the key itself, not a prefix: `ethstats_allow_plaintext = false` holds no secret
        l.split_once('=')
            .is_some_and(|(key, _)| keys.contains(&key.trim()))
    })
}

/// Write `data` to `path` via a sibling temporary file, fsync and rename.
pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    crate::fsutil::write_durable(path, data)
}

/// Apply the plan: write the config and workspace metadata atomically. The new config is
/// written to a staging file and checked there first: a plan that does not load, does
/// not validate or enables mining leaves the previous `config.toml` and `setup-v1.json` as they
/// were. A failed metadata write puts the previous config back.
pub fn apply(plan: &Plan) -> Result<PathBuf, String> {
    let ws = &plan.answers.workspace;
    fs::create_dir_all(ws).map_err(|e| format!("{}: {e}", ws.display()))?;
    let cfg = config_path(ws);
    let meta = meta_path(ws);
    let body =
        serde_json::to_vec_pretty(&WorkspaceMeta::from_plan(plan)).map_err(|e| e.to_string())?;
    // staged in the same directory, so relative paths in it resolve as in the real file
    let staged = cfg.with_extension("toml.new");
    atomic_write(&staged, plan.config_toml.as_bytes())
        .map_err(|e| format!("{}: {e}", staged.display()))?;
    let checked = Config::from_file(&staged)
        .map_err(|e| format!("{}: {e}", cfg.display()))
        .and_then(|loaded| {
            loaded.validate().map_err(|e| e.to_string())?;
            // a follower config never enables mining
            if loaded.mining.mine {
                return Err("the planned config enables mining; nothing was written".into());
            }
            Ok(())
        });
    if let Err(e) = checked {
        let _ = fs::remove_file(&staged);
        return Err(e);
    }
    let previous = fs::read(&cfg).ok();
    if let Err(e) = fs::rename(&staged, &cfg) {
        let _ = fs::remove_file(&staged);
        return Err(format!("{}: {e}", cfg.display()));
    }
    if let Err(e) = atomic_write(&meta, &body) {
        let _ = match &previous {
            Some(old) => atomic_write(&cfg, old),
            None => fs::remove_file(&cfg),
        };
        return Err(format!("{}: {e}", meta.display()));
    }
    Ok(cfg)
}

/// Scripted or interactive question source. `None` means the operator cancelled.
pub trait Prompt {
    fn ask(&mut self, key: &str, prompt: &str, default: &str) -> Result<Option<String>, String>;
    fn confirm(&mut self, prompt: &str) -> Result<bool, String>;
}

/// stdin/stdout prompts. Cancelled when the operator types `cancel`, `n` at confirm, or EOF.
pub struct StdioPrompt<R, W> {
    pub input: R,
    pub output: W,
    pub plain: bool,
}

impl<R: io::BufRead, W: Write> Prompt for StdioPrompt<R, W> {
    fn ask(&mut self, _key: &str, prompt: &str, default: &str) -> Result<Option<String>, String> {
        let line = if default.is_empty() {
            format!("{prompt}: ")
        } else {
            format!("{prompt} [{default}]: ")
        };
        if !self.plain && !is_plain(&line) {
            return Err("prompt contained cursor controls".into());
        }
        self.output
            .write_all(line.as_bytes())
            .and_then(|_| self.output.flush())
            .map_err(|e| e.to_string())?;
        let mut buf = String::new();
        let n = self.input.read_line(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            return Ok(None);
        }
        let t = buf.trim();
        if t.eq_ignore_ascii_case("cancel") || t.eq_ignore_ascii_case("quit") {
            return Ok(None);
        }
        if t.is_empty() {
            return Ok(Some(default.to_owned()));
        }
        Ok(Some(t.to_owned()))
    }

    fn confirm(&mut self, prompt: &str) -> Result<bool, String> {
        match self.ask("confirm", prompt, "n")? {
            None => Ok(false),
            Some(s) => Ok(matches!(s.to_ascii_lowercase().as_str(), "y" | "yes")),
        }
    }
}

/// Collect answers from `prompt`, using `pref` as defaults when a question is skipped.
pub fn collect(prompt: &mut dyn Prompt, pref: &Answers) -> Result<Option<Answers>, String> {
    let lang = pref.lang;
    let net = match prompt.ask("network", &t(lang, "network"), pref.network.name())? {
        None => return Ok(None),
        Some(s) => parse_network(&s)?,
    };
    let role = match prompt.ask("role", &t(lang, "role"), "follower")? {
        None => return Ok(None),
        Some(s) => Role::parse(&s)?,
    };
    let install = match prompt.ask("install", &t(lang, "install"), pref.install.as_str())? {
        None => return Ok(None),
        Some(s) => Install::parse(&s)?,
    };
    let datadir = match prompt.ask(
        "datadir",
        &t(lang, "datadir"),
        &pref.datadir.display().to_string(),
    )? {
        None => return Ok(None),
        Some(s) => PathBuf::from(s),
    };
    let http_default = format!("{}:{}", pref.http_addr, pref.http_port);
    let http = match prompt.ask("http", &t(lang, "http"), &http_default)? {
        None => return Ok(None),
        Some(s) => s,
    };
    let (http_addr, http_port) = parse_endpoint(&http)?;
    let workspace = match prompt.ask(
        "workspace",
        &t(lang, "workspace"),
        &pref.workspace.display().to_string(),
    )? {
        None => return Ok(None),
        Some(s) => PathBuf::from(s),
    };
    Ok(Some(Answers {
        network: net,
        role,
        install,
        datadir,
        http_addr,
        http_port,
        workspace,
        lang,
        accept_unqualified: pref.accept_unqualified,
    }))
}

pub fn parse_endpoint(s: &str) -> Result<(String, u16), String> {
    let s = s.trim();
    let (addr, port) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("HTTP endpoint {s:?}: use addr:port"))?;
    if addr.is_empty() {
        return Err("HTTP address is empty".into());
    }
    let port: u16 = port
        .parse()
        .map_err(|_| format!("HTTP port {port:?}: not a number"))?;
    Ok((addr.to_owned(), port))
}

/// Defaults for a non-interactive or first-run session.
pub fn defaults(workspace: PathBuf) -> Answers {
    let datadir = workspace.join("data");
    Answers {
        network: Network::Apothem,
        role: Role::Follower,
        install: Install::Bare,
        datadir,
        http_addr: "127.0.0.1".into(),
        http_port: 8545,
        workspace,
        lang: Lang::En,
        accept_unqualified: false,
    }
}

/// Run the flow: collect, render, optionally apply. `apply` is `Some(true)` to write
/// without asking, `Some(false)` for a dry-run, `None` to confirm through `prompt`.
pub fn run(
    prompt: &mut dyn Prompt,
    pref: Answers,
    apply_mode: Option<bool>,
    out: &mut dyn Write,
) -> Result<RunResult, String> {
    run_with_events(prompt, pref, apply_mode, out, None)
}

/// Like [`run`], also writing versioned JSON-lines progress events to
/// `events` when it is set. Human preview stays on `out`.
pub fn run_with_events(
    prompt: &mut dyn Prompt,
    pref: Answers,
    apply_mode: Option<bool>,
    out: &mut dyn Write,
    events: Option<&mut dyn Write>,
) -> Result<RunResult, String> {
    use crate::progress::{Emitter, Event, StepState};
    let mut em = Emitter::new(events, Some(pref.workspace.clone()));
    em.start("collect-answers", None)?;
    let answers = match collect(prompt, &pref) {
        Ok(None) => {
            em.cancel("collect-answers")?;
            return Ok(RunResult::Cancelled);
        }
        Ok(Some(a)) => a,
        Err(e) => {
            em.fail("collect-answers", Some(e.clone()))?;
            return Err(e);
        }
    };
    em.ok(
        "collect-answers",
        Some(format!(
            "network={} role=follower install={}",
            answers.network.name(),
            answers.install.as_str()
        )),
    )?;
    em.start("render-config", None)?;
    let planned = match plan(answers) {
        Ok(p) => p,
        Err(e) => {
            em.fail("render-config", Some(e.clone()))?;
            return Err(e);
        }
    };
    em.ok(
        "render-config",
        Some(format!(
            "config={}",
            config_path(&planned.answers.workspace).display()
        )),
    )?;
    out.write_all(planned.preview.as_bytes())
        .map_err(|e| e.to_string())?;
    let go = match apply_mode {
        Some(v) => v,
        None => prompt.confirm(&t(planned.answers.lang, "confirm"))?,
    };
    if !go {
        em.start("apply-config", None)?;
        em.cancel("apply-config")?;
        return Ok(RunResult::Cancelled);
    }
    em.start("apply-config", None)?;
    em.emit(Event::step("apply-config", StepState::Checkpoint, None))?;
    match apply(&planned) {
        Ok(path) => {
            em.ok("apply-config", Some(format!("path={}", path.display())))?;
            let _ = save_lang(&planned.answers.workspace, planned.answers.lang);
            writeln!(out, "wrote {}", path.display()).map_err(|e| e.to_string())?;
            em.applied()?;
            Ok(RunResult::Applied(path))
        }
        Err(e) => {
            em.fail("apply-config", Some(e.clone()))?;
            Err(e)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunResult {
    Applied(PathBuf),
    Cancelled,
}

/// Scripted answers for tests and `--yes` non-interactive runs that already have every flag.
pub struct Scripted {
    pub values: std::collections::HashMap<String, String>,
    pub confirm: bool,
}

impl Prompt for Scripted {
    fn ask(&mut self, key: &str, _prompt: &str, default: &str) -> Result<Option<String>, String> {
        match self.values.get(key) {
            Some(s) if s.eq_ignore_ascii_case("cancel") => Ok(None),
            Some(s) => Ok(Some(s.clone())),
            None => Ok(Some(default.to_owned())),
        }
    }

    fn confirm(&mut self, _prompt: &str) -> Result<bool, String> {
        Ok(self.confirm)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn tmp() -> PathBuf {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "xone-setup-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn pref(ws: &Path) -> Answers {
        defaults(ws.to_path_buf())
    }

    fn script(pairs: &[(&str, &str)], confirm: bool) -> Scripted {
        Scripted {
            values: pairs
                .iter()
                .map(|(k, v)| ((*k).into(), (*v).into()))
                .collect::<HashMap<_, _>>(),
            confirm,
        }
    }

    #[test]
    fn a_clean_workspace_reaches_a_locally_verified_follower() {
        let ws = tmp();
        let mut p = script(&[], true);
        let mut out = Vec::new();
        let r = run(&mut p, pref(&ws), Some(true), &mut out).unwrap();
        let RunResult::Applied(cfg) = r else {
            panic!("expected apply, got {r:?}");
        };
        assert!(cfg.exists());
        let loaded = Config::from_file(&cfg).unwrap();
        loaded.validate().unwrap();
        assert!(!loaded.mining.mine, "follower must not mine");
        assert_eq!(loaded.profile, Some(Profile::Apothem));
        assert_eq!(loaded.http.addr, "127.0.0.1");
        assert!(loaded.http.enabled);
        assert!(is_plain(std::str::from_utf8(&out).unwrap()));
        let meta: WorkspaceMeta =
            serde_json::from_slice(&fs::read(meta_path(&ws)).unwrap()).unwrap();
        assert_eq!(meta.format, WORKSPACE_FORMAT);
        assert_eq!(meta.version, WORKSPACE_VERSION);
        assert_eq!(meta.role, "follower");
        fs::remove_dir_all(&ws).ok();
    }

    #[test]
    fn cancellation_leaves_the_previous_configuration_unchanged() {
        let ws = tmp();
        let planned = plan(pref(&ws)).unwrap();
        apply(&planned).unwrap();
        let before_cfg = fs::read(config_path(&ws)).unwrap();
        let before_meta = fs::read(meta_path(&ws)).unwrap();

        // dry-run
        let mut out = Vec::new();
        let r = run(&mut script(&[], false), pref(&ws), Some(false), &mut out).unwrap();
        assert_eq!(r, RunResult::Cancelled);
        assert_eq!(fs::read(config_path(&ws)).unwrap(), before_cfg);
        assert_eq!(fs::read(meta_path(&ws)).unwrap(), before_meta);

        // refused confirmation
        let r = run(&mut script(&[], false), pref(&ws), None, &mut out).unwrap();
        assert_eq!(r, RunResult::Cancelled);
        assert_eq!(fs::read(config_path(&ws)).unwrap(), before_cfg);

        // cancel at the first question
        let r = run(
            &mut script(&[("network", "cancel")], true),
            pref(&ws),
            Some(true),
            &mut out,
        )
        .unwrap();
        assert_eq!(r, RunResult::Cancelled);
        assert_eq!(fs::read(config_path(&ws)).unwrap(), before_cfg);
        assert_eq!(fs::read(meta_path(&ws)).unwrap(), before_meta);
        fs::remove_dir_all(&ws).ok();
    }

    #[test]
    fn mainnet_production_gates_remain_enforced() {
        assert!(Role::parse("producer").is_err());
        assert!(Role::parse("masternode").is_err());
        assert!(Role::parse("validator").is_err());
        let ws = tmp();
        let mut a = pref(&ws);
        a.network = Network::Mainnet;
        a.accept_unqualified = true;
        let c = follower_config(&a).unwrap();
        assert!(!c.mining.mine);
        assert!(c.mining.keystore.is_none());
        assert!(c.mining.password_file.is_none());
        assert!(c.dev.mnemonic.is_none());
        // even if a caller flips mine, apply must not keep that config
        let mut planned = plan(a).unwrap();
        planned.config.mining.mine = true;
        // The toml already rendered is mine=false; apply writes that toml.
        apply(&planned).unwrap();
        let loaded = Config::from_file(&config_path(&ws)).unwrap();
        assert!(!loaded.mining.mine);
        fs::remove_dir_all(&ws).ok();
    }

    #[test]
    fn plain_terminal_and_no_color_have_no_cursor_controls() {
        let ws = tmp();
        let planned = plan(pref(&ws)).unwrap();
        assert!(is_plain(&planned.preview), "preview: {:?}", planned.preview);
        assert!(!planned.preview.contains('\u{1b}'));
        assert!(!planned.preview.contains('\r'));
        assert!(planned.preview.contains("network:    apothem"));
        assert!(planned.preview.contains("role:       follower"));
        assert!(planned
            .next_commands
            .iter()
            .any(|c| c.contains("xone --config")));
        // Scripted stdio path also stays plain
        let mut cursor = std::io::Cursor::new("mainnet\nfollower\nbare\n\n\n\nn\n");
        let mut out = Vec::new();
        let mut p = StdioPrompt {
            input: std::io::BufReader::new(&mut cursor),
            output: &mut out,
            plain: true,
        };
        let collected = collect(&mut p, &pref(&ws)).unwrap().unwrap();
        assert_eq!(collected.network, Network::Mainnet);
        assert!(is_plain(std::str::from_utf8(&out).unwrap()));
        fs::remove_dir_all(&ws).ok();
    }

    /// a plan that fails its check, and a failed metadata write, leave the previous files.
    #[test]
    fn a_failed_apply_keeps_the_previous_files() {
        let ws = tmp();
        apply(&plan(pref(&ws)).unwrap()).unwrap();
        let (cfg, meta) = (config_path(&ws), meta_path(&ws));
        let (old_cfg, old_meta) = (fs::read(&cfg).unwrap(), fs::read(&meta).unwrap());
        // a config that does not load
        let mut bad = plan(pref(&ws)).unwrap();
        bad.config_toml = "this is = = not toml".into();
        assert!(apply(&bad).is_err());
        assert_eq!(fs::read(&cfg).unwrap(), old_cfg);
        assert_eq!(fs::read(&meta).unwrap(), old_meta);
        // a config that enables mining
        let mut mine = plan(pref(&ws)).unwrap();
        mine.config_toml.push_str("\n[mining]\nmine = true\n");
        let _ = apply(&mine).unwrap_err();
        assert_eq!(fs::read(&cfg).unwrap(), old_cfg);
        assert!(!cfg.with_extension("toml.new").exists());
        // a metadata write that fails puts the previous config back
        let mut a = pref(&ws);
        a.http_port = 9555;
        let next = plan(a).unwrap();
        fs::remove_file(&meta).unwrap();
        fs::create_dir_all(meta.join("blocker")).unwrap();
        assert!(apply(&next).is_err());
        assert_eq!(fs::read(&cfg).unwrap(), old_cfg);
        fs::remove_dir_all(&ws).ok();
    }

    #[test]
    fn repeated_use_overwrites_the_workspace_after_confirm() {
        let ws = tmp();
        apply(&plan(pref(&ws)).unwrap()).unwrap();
        let mut a = pref(&ws);
        a.network = Network::Apothem;
        a.http_port = 9555;
        apply(&plan(a).unwrap()).unwrap();
        let loaded = Config::from_file(&config_path(&ws)).unwrap();
        assert_eq!(loaded.profile, Some(Profile::Apothem));
        assert_eq!(loaded.http.port, 9555);
        fs::remove_dir_all(&ws).ok();
    }

    #[test]
    fn producer_role_is_refused_during_collection() {
        let ws = tmp();
        let mut p = script(&[("role", "producer")], true);
        let mut out = Vec::new();
        let err = run(&mut p, pref(&ws), Some(true), &mut out).unwrap_err();
        assert!(err.contains("only prepares a follower"), "{err}");
        assert!(!config_path(&ws).exists());
        fs::remove_dir_all(&ws).ok();
    }

    #[test]
    fn setup_emits_locale_stable_events_without_secrets() {
        use crate::progress::{load_checkpoint, parse_lines, StepState};
        let ws = tmp();
        let mut p = script(&[], true);
        let mut out = Vec::new();
        let mut ev = Vec::new();
        let r = run_with_events(&mut p, pref(&ws), Some(true), &mut out, Some(&mut ev)).unwrap();
        assert!(matches!(r, RunResult::Applied(_)));
        let text = std::str::from_utf8(&ev).unwrap();
        let evs = parse_lines(text).unwrap();
        let begun: Vec<_> = evs
            .iter()
            .filter(|e| e.state == Some(StepState::Started))
            .map(|e| e.step.clone().unwrap())
            .collect();
        for step in &begun {
            let done = evs.iter().any(|e| {
                e.step.as_deref() == Some(step.as_str())
                    && matches!(
                        e.state,
                        Some(
                            StepState::Ok
                                | StepState::Failed
                                | StepState::Cancelled
                                | StepState::Checkpoint
                        )
                    )
            });
            assert!(
                done,
                "begun step {step} has no terminal state or checkpoint: {text}"
            );
        }
        assert_eq!(
            evs.last().and_then(|e| e.outcome.as_deref()),
            Some("applied")
        );
        assert!(!text.contains("mnemonic"));
        assert!(!text.contains("password"));
        assert!(
            load_checkpoint(&ws).unwrap().is_none(),
            "successful run clears the checkpoint"
        );
        // human preview is not mixed into the event stream
        assert!(!text.contains("xone setup: first follower"));
        fs::remove_dir_all(&ws).ok();
    }

    #[test]
    fn missing_translations_fall_back_to_english_and_unknown_lang_is_english() {
        assert_eq!(super::t(Lang::parse("nope"), "role"), "Role");
        assert_eq!(super::t(Lang::Hi, "role"), "भूमिका");
        assert_eq!(super::t(Lang::Mr, "role"), "भूमिका");
        assert_eq!(super::t(Lang::Hi, "no-such-key"), "no-such-key");
        // a key present only in English
        assert!(super::t(Lang::Hi, "network").contains("mainnet"));
    }

    #[test]
    fn hindi_prompts_are_used_and_events_match_english() {
        let ws_en = tmp();
        let ws_hi = tmp();
        let ev_en = {
            let mut p = script(&[], true);
            let mut out = Vec::new();
            let mut ev = Vec::new();
            let r =
                run_with_events(&mut p, pref(&ws_en), Some(true), &mut out, Some(&mut ev)).unwrap();
            assert!(matches!(r, RunResult::Applied(_)));
            ev
        };
        let ev_hi = {
            let mut pref = pref(&ws_hi);
            pref.lang = Lang::Hi;
            let mut p = script(&[], true);
            let mut out = Vec::new();
            let mut ev = Vec::new();
            let r = run_with_events(&mut p, pref, Some(true), &mut out, Some(&mut ev)).unwrap();
            assert!(matches!(r, RunResult::Applied(_)));
            ev
        };
        // machine event stream is locale-stable (step names, keys, outcome)
        let norm = |b: &[u8]| {
            std::str::from_utf8(b)
                .unwrap()
                .replace(&ws_en.display().to_string(), "<ws>")
                .replace(&ws_hi.display().to_string(), "<ws>")
        };
        assert_eq!(norm(&ev_en), norm(&ev_hi));
        assert!(load_lang(&ws_hi) == Some(Lang::Hi));
        assert!(t(Lang::Hi, "confirm").contains("y/N"));
        fs::remove_dir_all(&ws_en).ok();
        fs::remove_dir_all(&ws_hi).ok();
    }

    #[test]
    fn a_secret_key_matches_whole_not_as_a_prefix() {
        assert!(looks_like_secret("ethstats = \"n:s@h:443\""));
        assert!(looks_like_secret("  Password = \"x\""));
        assert!(!looks_like_secret("ethstats_allow_plaintext = false"));
    }

    #[test]
    fn defaults_to_apothem() {
        let ws = tmp();
        let a = defaults(ws.clone());
        assert_eq!(a.network, Network::Apothem);
        assert!(!a.accept_unqualified);
        assert_eq!(follow_status(Network::Mainnet), "not-qualified");
        assert_eq!(follow_status(Network::Apothem), "working");
        assert_eq!(follow_status(Network::Net2040), "not-qualified");
        plan(a).unwrap();
        fs::remove_dir_all(&ws).ok();
    }

    #[test]
    fn net2040_is_refused_without_the_flag_and_planned_with_it() {
        let ws = tmp();
        let mut a = pref(&ws);
        a.network = Network::Net2040;
        let e = plan(a.clone()).unwrap_err();
        assert!(e.starts_with(UNQUALIFIED_NETWORK), "{e}");
        assert!(e.contains("retired on 2026-12-01"), "{e}");
        a.accept_unqualified = true;
        plan(a).unwrap();
        fs::remove_dir_all(&ws).ok();
    }

    /// `follow_status` mirrors the follow column of `docs/ops/capabilities.json` (the source of the support matrix).
    #[test]
    fn follow_status_matches_the_support_registry() {
        let reg: serde_json::Value =
            serde_json::from_str(include_str!("../../../docs/ops/capabilities.json")).unwrap();
        for net in Network::ALL {
            // exhaustive: a new network needs a registry row as well as a follow_status arm
            let key = match net {
                Network::Mainnet => "mainnet",
                Network::Apothem => "apothem",
                Network::Net2040 => "net2040",
                Network::Devnet | Network::Devnet551 | Network::Qnet => "private",
            };
            assert_eq!(
                reg["matrix"][key]["follow"][0].as_str().unwrap(),
                follow_status(net),
                "{key}"
            );
        }
    }

    #[test]
    fn mainnet_without_the_flag_is_refused() {
        let ws = tmp();
        let mut a = pref(&ws);
        a.network = Network::Mainnet;
        let e = plan(a.clone()).unwrap_err();
        assert!(e.starts_with(UNQUALIFIED_NETWORK), "{e}");
        assert!(e.contains("not-qualified"), "{e}");
        a.lang = Lang::Hi;
        let hi = plan(a.clone()).unwrap_err();
        assert!(hi.starts_with(UNQUALIFIED_NETWORK), "{hi}");
        a.accept_unqualified = true;
        let p = plan(a).unwrap();
        assert_eq!(p.config.profile, Some(Profile::Mainnet));
        assert!(!p.config.mining.mine);
        fs::remove_dir_all(&ws).ok();
    }
}
