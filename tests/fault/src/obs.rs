//! Machine-readable safety and liveness observations for fault campaigns (#827).
//! Test-only: a campaign records stable assertion IDs, a run identity and the seed,
//! and fails when an invariant is false or a required recovery path was never exercised.

use std::sync::Mutex;

/// One observation: a stable ID, whether the invariant held, and a non-secret detail.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Observation {
    pub id: String,
    pub ok: bool,
    pub detail: String,
}

/// Bounded assertion sink for one campaign run.
#[derive(Debug)]
pub struct Sink {
    pub run_id: String,
    pub seed: u64,
    required: Vec<String>,
    events: Mutex<Vec<Observation>>,
}

impl Sink {
    pub fn new(run_id: impl Into<String>, seed: u64) -> Self {
        Self {
            run_id: run_id.into(),
            seed,
            required: Vec::new(),
            events: Mutex::new(Vec::new()),
        }
    }

    /// A recovery or safety ID that must be observed as `ok` before [`Sink::finish`].
    pub fn require(&mut self, id: impl Into<String>) {
        self.required.push(id.into());
    }

    pub fn observe(&self, id: &str, ok: bool, detail: impl Into<String>) {
        self.events.lock().unwrap().push(Observation {
            id: id.to_owned(),
            ok,
            detail: detail.into(),
        });
    }

    pub fn events(&self) -> Vec<Observation> {
        self.events.lock().unwrap().clone()
    }

    /// Fails when any observation is false, or a required ID was never observed as ok.
    pub fn finish(&self) -> Result<(), String> {
        let ev = self.events();
        if let Some(bad) = ev.iter().find(|e| !e.ok) {
            return Err(format!(
                "campaign {} seed {}: invariant {} failed: {}",
                self.run_id, self.seed, bad.id, bad.detail
            ));
        }
        for id in &self.required {
            if !ev.iter().any(|e| e.id == *id && e.ok) {
                return Err(format!(
                    "campaign {} seed {}: required recovery {id} was never exercised",
                    self.run_id, self.seed
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_false_invariant_fails_the_campaign() {
        let s = Sink::new("run-a", 7);
        s.observe("head-consistent", false, "hash mismatch");
        let e = s.finish().unwrap_err();
        assert!(e.contains("head-consistent"), "{e}");
        assert!(e.contains("run-a"), "{e}");
        assert!(e.contains("seed 7"), "{e}");
    }

    #[test]
    fn a_missing_required_recovery_fails_the_campaign() {
        let mut s = Sink::new("run-b", 1);
        s.require("power-loss-steady");
        s.observe("kill-loses-nothing", true, "head m5");
        let e = s.finish().unwrap_err();
        assert!(e.contains("power-loss-steady"), "{e}");
        assert!(e.contains("never exercised"), "{e}");
    }

    #[test]
    fn a_complete_campaign_passes() {
        let mut s = Sink::new("run-c", 2);
        s.require("power-loss-steady");
        s.require("kill-loses-nothing");
        s.observe("kill-loses-nothing", true, "head m5");
        s.observe("power-loss-steady", true, "head s3");
        s.finish().unwrap();
    }
}
