//! Per-range replay ledger (CSV). A 0-mismatch row is a gate only when the run started from
//! xOne's own genesis (or a checkpoint of one). Oracle-prestate and archive-pivot runs are
//! diagnostic and cannot mark the gate green (XA-05).

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
};

/// Kind of a ledger row. Diagnostic rows never pass the sequential-replay gate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    Gate,
    Diagnostic,
}

impl Kind {
    pub fn from_diagnostic(diagnostic: bool) -> Self {
        if diagnostic {
            Kind::Diagnostic
        } else {
            Kind::Gate
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Gate => "gate",
            Kind::Diagnostic => "diagnostic",
        }
    }
}

/// A sequential-run result may be treated as a gate only when it is a 0-mismatch `Kind::Gate`
/// row. A clean diagnostic run is not a pass of the gate.
pub fn is_gate_green(kind: Kind, mismatches: u64) -> bool {
    kind == Kind::Gate && mismatches == 0
}

pub const HEADER: &str = "kind,network,from,to,blocks,mismatches,last_ok,divergence_block,fields";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Row {
    pub kind: Kind,
    pub network: String,
    pub from: u64,
    pub to: u64,
    pub blocks: u64,
    pub mismatches: u64,
    pub last_ok: u64,
    pub divergence_block: Option<u64>,
    pub fields: String,
}

impl Row {
    pub fn to_csv_line(&self) -> String {
        let div = self
            .divergence_block
            .map(|n| n.to_string())
            .unwrap_or_default();
        format!(
            "{},{},{},{},{},{},{},{},{}",
            self.kind.as_str(),
            self.network,
            self.from,
            self.to,
            self.blocks,
            self.mismatches,
            self.last_ok,
            div,
            self.fields
        )
    }
}

/// Create or append a row. The header is written once when the file is new or empty.
pub fn append(path: &Path, row: &Row) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        }
    }
    let exists = path.is_file();
    let empty = !exists || fs::metadata(path).map(|m| m.len() == 0).unwrap_or(true);
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| e.to_string())?;
    if empty {
        writeln!(f, "{HEADER}").map_err(|e| e.to_string())?;
    }
    writeln!(f, "{}", row.to_csv_line()).map_err(|e| e.to_string())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn a_clean_diagnostic_run_is_not_a_gate() {
        assert!(!is_gate_green(Kind::Diagnostic, 0));
        assert!(!is_gate_green(Kind::from_diagnostic(true), 0));
    }

    #[test]
    fn a_zero_mismatch_own_state_run_is_a_gate() {
        assert!(is_gate_green(Kind::Gate, 0));
        assert!(is_gate_green(Kind::from_diagnostic(false), 0));
    }

    #[test]
    fn a_mismatch_is_not_a_gate() {
        assert!(!is_gate_green(Kind::Gate, 1));
        assert!(!is_gate_green(Kind::Diagnostic, 1));
    }

    #[test]
    fn append_writes_a_header_and_a_row() {
        let dir = std::env::temp_dir().join(format!(
            "xone-ledger-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ledger.csv");
        let row = Row {
            kind: Kind::Gate,
            network: "apothem".into(),
            from: 0,
            to: 200,
            blocks: 200,
            mismatches: 0,
            last_ok: 200,
            divergence_block: None,
            fields: String::new(),
        };
        append(&path, &row).unwrap();
        append(
            &path,
            &Row {
                kind: Kind::Diagnostic,
                network: "apothem".into(),
                from: 10,
                to: 20,
                blocks: 10,
                mismatches: 1,
                last_ok: 14,
                divergence_block: Some(15),
                fields: "stateRoot".into(),
            },
        )
        .unwrap();
        let text = fs::read_to_string(&path).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines[0], HEADER);
        assert_eq!(lines[1], "gate,apothem,0,200,200,0,200,,");
        assert_eq!(lines[2], "diagnostic,apothem,10,20,10,1,14,15,stateRoot");
        assert_eq!(lines.len(), 3);
        let _ = fs::remove_dir_all(&dir);
    }
}
