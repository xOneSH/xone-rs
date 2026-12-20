//! Lab reader for the census (docs/pq/builders.md section 3). Reads the 0x88 storage of a full-state dump
//! (`xone db dump`, raw slots) with the `validator_0x88` readers of `xone-state` and writes one JSON line per
//! voter entry: `{"candidate", "owner", "voter", "amount"}`. The owner is a voter too; the candidate cap is
//! never written; a voter listed twice for a candidate is written once. Read only. Pending refunds
//! (`withdrawsState`) are not read. Storage keys that are slot hashes (a dump without preimages) are refused.
//! Usage: `census88 <dump.jsonl>`.
use alloy_primitives::{Address, B256, U256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};
use xone_state::system_contracts::validator_0x88 as v88;
use xone_state::{Account, StateRead};

struct Slots(BTreeMap<B256, U256>);

impl StateRead for Slots {
    fn account(&self, _: Address) -> Option<Account> {
        None
    }
    fn storage(&self, _: Address, slot: B256) -> U256 {
        self.0.get(&slot).copied().unwrap_or(U256::ZERO)
    }
}

fn run(path: &str) -> Result<(), String> {
    let file = std::fs::File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let mut slots = None;
    for (n, line) in BufReader::new(file).lines().enumerate() {
        let line = line.map_err(|e| format!("line {}: {e}", n + 1))?;
        let a: serde_json::Value =
            serde_json::from_str(&line).map_err(|e| format!("line {}: {e}", n + 1))?;
        if a["address"]
            .as_str()
            .and_then(|s| s.parse::<Address>().ok())
            != Some(v88::ADDRESS)
        {
            continue;
        }
        let st = a["storage"]
            .as_object()
            .ok_or("0x88 has no storage in the dump (--nostorage?)")?;
        let mut m = BTreeMap::new();
        for (k, v) in st {
            let k = k.parse::<B256>().map_err(|e| format!("slot {k}: {e}"))?;
            m.insert(
                k,
                v.as_str()
                    .ok_or("slot value is not a string")?
                    .parse::<U256>()
                    .map_err(|e| format!("{e}"))?,
            );
        }
        slots = Some(Slots(m));
    }
    let s = slots.ok_or("no 0x88 account in the dump")?;
    if !s
        .0
        .contains_key(&B256::from(U256::from(v88::CANDIDATES).to_be_bytes::<32>()))
    {
        return Err(
            "the candidates length slot is missing: raw slots are required, not slot hashes".into(),
        );
    }
    for c in v88::candidates(&s) {
        let owner = v88::candidate_owner(&s, c).unwrap_or_default();
        for v in v88::voters(&s, c).into_iter().collect::<BTreeSet<_>>() {
            let row = serde_json::json!({
                "candidate": format!("{c:#x}"), "owner": format!("{owner:#x}"),
                "voter": format!("{v:#x}"), "amount": v88::voter_cap(&s, c, v).to_string(),
            });
            println!("{row}");
        }
    }
    Ok(())
}

fn main() {
    let path = std::env::args().nth(1).unwrap_or_default();
    if let Err(e) = run(&path) {
        eprintln!("census88: {e}");
        std::process::exit(2);
    }
}
