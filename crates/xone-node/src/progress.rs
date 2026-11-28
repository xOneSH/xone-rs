//! Versioned JSON-lines progress events for installation frontends (#706).
//!
//! Human-readable output stays on a separate writer. Events use fixed English
//! field names and step identifiers so parsing does not depend on locale.
//! Secrets (mnemonics, passwords, ethstats URLs, URL userinfo) are stripped
//! from every detail string before it is emitted.

use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

pub const EVENT_VERSION: u32 = 1;

/// Terminal or in-flight state of one step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StepState {
    Started,
    Ok,
    Failed,
    Cancelled,
    /// A resumable checkpoint was written to the operator workspace.
    Checkpoint,
}

/// One JSON-lines event. `step` is set for step transitions; `outcome` is set
/// on the final event of a run (`applied`, `cancelled`, `failed`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub v: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state: Option<StepState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

impl Event {
    pub fn step(id: &str, state: StepState, detail: Option<String>) -> Self {
        Self {
            v: EVENT_VERSION,
            step: Some(id.to_owned()),
            state: Some(state),
            detail: detail.map(|d| redact(&d)).filter(|d| !d.is_empty()),
            outcome: None,
        }
    }

    pub fn outcome(name: &str) -> Self {
        Self {
            v: EVENT_VERSION,
            step: None,
            state: None,
            detail: None,
            outcome: Some(name.to_owned()),
        }
    }

    pub fn to_line(&self) -> Result<String, String> {
        serde_json::to_string(self).map_err(|e| e.to_string())
    }

    /// Parse one event line. Field names are fixed; the process locale is ignored.
    pub fn from_line(line: &str) -> Result<Self, String> {
        let line = line.trim();
        if line.is_empty() {
            return Err("empty event line".into());
        }
        serde_json::from_str(line).map_err(|e| e.to_string())
    }
}

const SECRET_KEYS: &[&str] = &[
    "mnemonic",
    "password",
    "secret",
    "token",
    "ethstats",
    "private_key",
    "privkey",
];

/// Words and URL userinfo that must never appear in an event detail.
pub fn redact(s: &str) -> String {
    let mut out = Vec::new();
    let mut hide_words = false;
    for tok in s.split_whitespace() {
        if let Some((k, _)) = tok.split_once('=') {
            if SECRET_KEYS.iter().any(|n| k.eq_ignore_ascii_case(n)) {
                out.push(format!("{k}=<redacted>"));
                hide_words = k.eq_ignore_ascii_case("mnemonic");
                continue;
            }
            hide_words = false;
            out.push(redact_token(tok));
            continue;
        }
        if hide_words {
            continue;
        }
        out.push(redact_token(tok));
    }
    out.join(" ")
}

fn redact_token(tok: &str) -> String {
    // user:pass@host or scheme://user:pass@host
    if let Some(at) = tok.rfind('@') {
        if tok[..at].contains(':') {
            let host = &tok[at..]; // includes '@'
            if let Some(scheme) = tok.find("://") {
                return format!("{}://<redacted>{}", &tok[..scheme], host);
            }
            return format!("<redacted>{host}");
        }
    }
    tok.to_owned()
}

/// Writes events as JSON lines to an optional sink and, when a workspace is
/// set, a resumable checkpoint file for the last begun step.
pub struct Emitter<'a> {
    sink: Option<&'a mut dyn Write>,
    workspace: Option<PathBuf>,
    begun: Vec<String>,
    open: Option<String>,
}

impl<'a> Emitter<'a> {
    pub fn new(sink: Option<&'a mut dyn Write>, workspace: Option<PathBuf>) -> Self {
        Self {
            sink,
            workspace,
            begun: Vec::new(),
            open: None,
        }
    }

    pub fn emit(&mut self, ev: Event) -> Result<(), String> {
        if let (Some(step), Some(state)) = (ev.step.as_deref(), ev.state) {
            match state {
                StepState::Started => {
                    self.begun.push(step.to_owned());
                    self.open = Some(step.to_owned());
                    self.write_checkpoint(step, "started")?;
                }
                StepState::Ok | StepState::Failed | StepState::Cancelled => {
                    if self.open.as_deref() == Some(step) {
                        self.open = None;
                    }
                    if state == StepState::Ok {
                        self.clear_checkpoint()?;
                    } else {
                        self.write_checkpoint(step, ev.state_name())?;
                    }
                }
                StepState::Checkpoint => {
                    self.write_checkpoint(step, "checkpoint")?;
                }
            }
        }
        if ev.outcome.as_deref() == Some("applied") {
            self.clear_checkpoint()?;
        }
        if let Some(w) = self.sink.as_mut() {
            let line = ev.to_line()?;
            writeln!(w, "{line}")
                .and_then(|_| w.flush())
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    pub fn start(&mut self, step: &str, detail: Option<String>) -> Result<(), String> {
        self.emit(Event::step(step, StepState::Started, detail))
    }

    pub fn ok(&mut self, step: &str, detail: Option<String>) -> Result<(), String> {
        self.emit(Event::step(step, StepState::Ok, detail))
    }

    pub fn fail(&mut self, step: &str, detail: Option<String>) -> Result<(), String> {
        self.emit(Event::step(step, StepState::Failed, detail))?;
        self.emit(Event::outcome("failed"))
    }

    pub fn cancel(&mut self, step: &str) -> Result<(), String> {
        self.emit(Event::step(step, StepState::Cancelled, None))?;
        self.emit(Event::outcome("cancelled"))
    }

    pub fn applied(&mut self) -> Result<(), String> {
        self.emit(Event::outcome("applied"))
    }

    /// Every step that was begun, in order.
    pub fn begun(&self) -> &[String] {
        &self.begun
    }

    /// The step that started and has no terminal state yet, if any.
    pub fn open_step(&self) -> Option<&str> {
        self.open.as_deref()
    }

    fn checkpoint_path(&self) -> Option<PathBuf> {
        self.workspace
            .as_ref()
            .map(|w| w.join("setup-progress.json"))
    }

    fn write_checkpoint(&self, step: &str, state: &str) -> Result<(), String> {
        let Some(path) = self.checkpoint_path() else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
        }
        let body = serde_json::json!({
            "v": EVENT_VERSION,
            "step": step,
            "state": state,
        });
        let tmp = path.with_extension("tmp");
        fs::write(
            &tmp,
            serde_json::to_vec_pretty(&body).map_err(|e| e.to_string())?,
        )
        .map_err(|e| format!("{}: {e}", tmp.display()))?;
        fs::rename(&tmp, &path).map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(())
    }

    fn clear_checkpoint(&self) -> Result<(), String> {
        if let Some(path) = self.checkpoint_path() {
            let _ = fs::remove_file(path);
        }
        Ok(())
    }
}

impl Event {
    fn state_name(&self) -> &'static str {
        match self.state {
            Some(StepState::Started) => "started",
            Some(StepState::Ok) => "ok",
            Some(StepState::Failed) => "failed",
            Some(StepState::Cancelled) => "cancelled",
            Some(StepState::Checkpoint) => "checkpoint",
            None => "",
        }
    }
}

/// Load a workspace checkpoint, if one is present.
pub fn load_checkpoint(workspace: &Path) -> Result<Option<Event>, String> {
    let path = workspace.join("setup-progress.json");
    match fs::read(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
        Ok(b) => {
            let ev: Event = serde_json::from_slice(&b).map_err(|e| e.to_string())?;
            Ok(Some(ev))
        }
    }
}

/// Parse an entire JSON-lines stream. Locale-independent: only the JSON fields
/// `v`, `step`, `state`, `detail` and `outcome` are read.
pub fn parse_lines(text: &str) -> Result<Vec<Event>, String> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(Event::from_line)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn begun_steps_reach_a_terminal_state_or_checkpoint() {
        let dir = std::env::temp_dir().join(format!("xone-progress-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let mut buf = Vec::new();
        {
            let mut em = Emitter::new(Some(&mut buf), Some(dir.clone()));
            em.start("collect-answers", None).unwrap();
            em.ok("collect-answers", Some("network=mainnet".into()))
                .unwrap();
            em.start("apply-config", None).unwrap();
            em.emit(Event::step("apply-config", StepState::Checkpoint, None))
                .unwrap();
            // leave apply-config open: the checkpoint must be on disk
            assert_eq!(em.open_step(), Some("apply-config"));
        }
        let evs = parse_lines(std::str::from_utf8(&buf).unwrap()).unwrap();
        assert!(evs.iter().any(
            |e| e.step.as_deref() == Some("collect-answers") && e.state == Some(StepState::Ok)
        ));
        assert!(evs
            .iter()
            .any(|e| e.step.as_deref() == Some("apply-config")
                && e.state == Some(StepState::Checkpoint)));
        let ck = load_checkpoint(&dir).unwrap().expect("checkpoint");
        assert_eq!(ck.step.as_deref(), Some("apply-config"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn event_parsing_is_independent_of_locale() {
        let line = r#"{"v":1,"step":"render-config","state":"ok"}"#;
        // Even if a human message were translated, the fields stay English.
        let ev = Event::from_line(line).unwrap();
        assert_eq!(ev.v, 1);
        assert_eq!(ev.step.as_deref(), Some("render-config"));
        assert_eq!(ev.state, Some(StepState::Ok));
        let evs = parse_lines(&format!("{line}\n{{\"v\":1,\"outcome\":\"applied\"}}\n")).unwrap();
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[1].outcome.as_deref(), Some("applied"));
    }

    #[test]
    fn secrets_never_appear_in_events() {
        let ev = Event::step(
            "collect-answers",
            StepState::Ok,
            Some(
                "mnemonic=abandon abandon abandon password=supersecret ethstats=node:s3cret@host:3000 url=https://user:token@example.com/snap"
                    .into(),
            ),
        );
        let line = ev.to_line().unwrap();
        assert!(!line.contains("abandon"), "{line}");
        assert!(!line.contains("supersecret"), "{line}");
        assert!(!line.contains("s3cret"), "{line}");
        assert!(!line.contains("user:token"), "{line}");
        assert!(line.contains("<redacted>"), "{line}");
        assert!(!line.to_ascii_lowercase().contains("password=supersecret"));
    }
}
