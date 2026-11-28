//! `xone evm opcode-perf` (#483): run the adversarial opcode and precompile corpus
//! with a correctness oracle, cold/warm timings, variance, and machine provenance.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::ExitCode,
    time::Instant,
};

use alloy_primitives::{keccak256, Address, Bytes, B256, U256};
use clap::ArgMatches;
use serde::Deserialize;
use serde_json::{json, Value};
use xone_consensus::chain::{BlockReader, HeaderView, SignTx};
use xone_executor::{
    call::{call, CallMsg, CallStatus},
    Env,
};
use xone_primitives::{Header, WideBalance};
use xone_state::{Account, StateRead};

#[derive(Debug, Deserialize)]
struct Corpus {
    fixtures: Vec<Fixture>,
}

#[derive(Debug, Deserialize)]
struct Fixture {
    id: String,
    kind: String,
    shape: String,
    code: Option<String>,
    input: String,
    to_precompile: Option<String>,
    expected_output: Option<String>,
    expected_gas: Option<u64>,
    success: bool,
}

#[derive(Default, Clone)]
struct Mem {
    accounts: BTreeMap<Address, Account>,
    codes: BTreeMap<B256, Bytes>,
}

impl Mem {
    fn contract(&mut self, a: Address, code: &[u8]) {
        let h = keccak256(code);
        self.codes.insert(h, Bytes::copy_from_slice(code));
        self.accounts.insert(
            a,
            Account {
                code_hash: h,
                ..Account::default()
            },
        );
    }
}

impl StateRead for Mem {
    fn account(&self, a: Address) -> Option<Account> {
        self.accounts.get(&a).cloned()
    }
    fn storage(&self, _: Address, _: B256) -> U256 {
        U256::ZERO
    }
}

impl BlockReader for Mem {
    fn header(&self, _: B256, _: u64) -> Option<HeaderView> {
        None
    }
    fn sign_txs(&self, _: B256, _: u64) -> Option<Vec<SignTx>> {
        None
    }
}

impl Env for Mem {
    fn hash_of(&self, _: u64) -> Option<B256> {
        None
    }
    fn masternodes_at(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn wide_balances(&self) -> Vec<(Address, WideBalance)> {
        vec![]
    }
    fn code(&self, h: B256) -> Option<Bytes> {
        self.codes.get(&h).cloned()
    }
    fn standby_pool(&self, _: u64) -> Option<Vec<Address>> {
        None
    }
    fn burn(&self, _: u64) -> Option<U256> {
        None
    }
}

const CONTRACT: Address = alloy_primitives::address!("00000000000000000000000000000000000000aa");

fn hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim().trim_start_matches("0x");
    if s.is_empty() {
        return Ok(vec![]);
    }
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd hex length: {s}"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn fmt_hex(b: &[u8]) -> String {
    format!("0x{}", alloy_primitives::hex::encode(b))
}

fn header() -> Header {
    Header {
        number: 1_000,
        gas_limit: 50_000_000,
        timestamp: 1_600_000_000,
        ..Header::default()
    }
}

fn run_fixture(f: &Fixture) -> Result<(CallStatus, Bytes, u64), String> {
    let mut mem = Mem::default();
    let input = Bytes::from(hex_bytes(&f.input)?);
    let (to, data) = if let Some(pre) = &f.to_precompile {
        let to = pre
            .parse::<Address>()
            .map_err(|e| format!("{}: bad precompile address: {e}", f.id))?;
        (to, input)
    } else {
        let code = hex_bytes(f.code.as_deref().unwrap_or(""))?;
        if code.is_empty() {
            return Err(format!("{}: missing code", f.id));
        }
        mem.contract(CONTRACT, &code);
        (CONTRACT, input)
    };
    let msg = CallMsg {
        to: Some(to),
        gas: 50_000_000,
        data,
        ..CallMsg::default()
    };
    let spec = xone_chainspec::apothem();
    let r = call(&spec, &mem, &header(), &mem, &msg).map_err(|e| format!("{}: {e}", f.id))?;
    Ok((r.status, r.output, r.gas_used))
}

fn check_oracle(f: &Fixture, status: CallStatus, output: &Bytes, gas: u64) -> Result<(), String> {
    let ok = status == CallStatus::Success;
    if ok != f.success {
        return Err(format!(
            "{}: success oracle: expected {}, got {ok} ({status:?})",
            f.id, f.success
        ));
    }
    if let Some(exp) = &f.expected_output {
        let want = hex_bytes(exp)?;
        if output.as_ref() != want.as_slice() {
            return Err(format!(
                "{}: output oracle: expected {}, got {}",
                f.id,
                fmt_hex(&want),
                fmt_hex(output)
            ));
        }
    }
    if let Some(exp) = f.expected_gas {
        if gas != exp {
            return Err(format!("{}: gas oracle: expected {exp}, got {gas}", f.id));
        }
    }
    Ok(())
}

fn stats(samples: &[u128]) -> (u128, u128, u128, f64) {
    let min = *samples.iter().min().unwrap_or(&0);
    let max = *samples.iter().max().unwrap_or(&0);
    let sum: u128 = samples.iter().copied().sum();
    let mean = if samples.is_empty() {
        0
    } else {
        sum / samples.len() as u128
    };
    let var = if samples.len() > 1 {
        let m = mean as f64;
        samples
            .iter()
            .map(|x| {
                let d = *x as f64 - m;
                d * d
            })
            .sum::<f64>()
            / (samples.len() as f64 - 1.0)
    } else {
        0.0
    };
    (mean, min, max, var.sqrt())
}

fn cpu_model() -> Option<String> {
    let ok = std::fs::read_to_string("/proc/cpuinfo").ok()?;
    ok.lines()
        .find(|l| l.to_ascii_lowercase().starts_with("model name"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim().to_owned())
}

fn provenance() -> Value {
    json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "cpu_model": cpu_model(),
        "cpu_count": std::thread::available_parallelism().ok().map(|n| n.get()),
        "crate": format!("xone {}", env!("CARGO_PKG_VERSION")),
        "rustc": option_env!("RUSTC_VERSION"),
    })
}

fn time_mode(f: &Fixture, repeats: usize, warm: bool) -> Result<(u64, Vec<u128>), String> {
    if warm {
        let _ = run_fixture(f)?;
    }
    let mut ns = Vec::with_capacity(repeats);
    let mut gas = 0;
    for _ in 0..repeats {
        let t = Instant::now();
        let (_, _, g) = run_fixture(f)?;
        ns.push(t.elapsed().as_nanos());
        gas = g;
    }
    Ok((gas, ns))
}

fn load_corpus(path: &Path) -> Result<Corpus, String> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    serde_json::from_str(&t).map_err(|e| format!("{}: {e}", path.display()))
}

pub fn run(m: &ArgMatches) -> ExitCode {
    let default = PathBuf::from("conformance/vectors/opcode-perf/corpus.json");
    let path = m
        .get_one::<String>("corpus")
        .map(PathBuf::from)
        .unwrap_or(default);
    let repeats = m
        .get_one::<String>("repeats")
        .and_then(|s| s.parse().ok())
        .unwrap_or(5usize)
        .max(1);
    match run_corpus(&path, repeats) {
        Ok(v) => {
            println!("{}", serde_json::to_string_pretty(&v).unwrap_or_default());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("xone evm opcode-perf: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_corpus(path: &Path, repeats: usize) -> Result<Value, String> {
    let corpus = load_corpus(path)?;
    if corpus.fixtures.is_empty() {
        return Err("corpus has no fixtures".into());
    }
    let mut rows = Vec::new();
    for f in &corpus.fixtures {
        let (status, output, gas) = run_fixture(f)?;
        check_oracle(f, status, &output, gas)?;
        let mut modes = BTreeMap::new();
        for (name, warm) in [("cold", false), ("warm", true)] {
            let (g, samples) = time_mode(f, repeats, warm)?;
            if g != gas {
                return Err(format!("{}: {name} gas {g} != oracle run {gas}", f.id));
            }
            let (mean, min, max, stddev) = stats(&samples);
            let ns_per_gas = if gas == 0 {
                0.0
            } else {
                mean as f64 / gas as f64
            };
            modes.insert(
                name,
                json!({
                    "repeats": repeats,
                    "elapsed_ns": { "mean": mean, "min": min, "max": max, "stddev": stddev, "samples": samples },
                    "gas_used": g,
                    "ns_per_gas": ns_per_gas,
                }),
            );
        }
        rows.push(json!({
            "id": f.id,
            "kind": f.kind,
            "shape": f.shape,
            "output": fmt_hex(&output),
            "gas_used": gas,
            "success": f.success,
            "modes": modes,
        }));
    }
    Ok(json!({
        "corpus": path.display().to_string(),
        "disclaimer": "Timings are for this machine and build only. No cross-client or cross-chain speed claim is made.",
        "provenance": provenance(),
        "fixtures": rows,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn corpus_path() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../conformance/vectors/opcode-perf/corpus.json")
    }

    #[test]
    fn every_fixture_meets_its_oracle_and_is_deterministic() {
        let corpus = load_corpus(&corpus_path()).expect("corpus");
        assert!(!corpus.fixtures.is_empty());
        let mut missing = Vec::new();
        for f in &corpus.fixtures {
            let (st, out, gas) = run_fixture(f).unwrap_or_else(|e| panic!("{e}"));
            if f.expected_output.is_none() || f.expected_gas.is_none() {
                missing.push(format!("{} output={} gas={gas}", f.id, fmt_hex(&out)));
            }
            check_oracle(f, st.clone(), &out, gas).unwrap_or_else(|e| panic!("{e}"));
            let (st2, out2, gas2) = run_fixture(f).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(st, st2, "{}", f.id);
            assert_eq!(out, out2, "{}", f.id);
            assert_eq!(gas, gas2, "{}", f.id);
        }
        assert!(
            missing.is_empty(),
            "pin these oracles in corpus.json:\n{}",
            missing.join("\n")
        );
    }

    #[test]
    fn the_report_includes_provenance_variance_and_disclaimer() {
        let v = run_corpus(&corpus_path(), 2).expect("run");
        assert!(
            v["disclaimer"]
                .as_str()
                .unwrap_or("")
                .contains("No cross-client or cross-chain"),
            "{v}"
        );
        assert!(v["provenance"]["os"].is_string(), "{v}");
        assert!(v["provenance"]["arch"].is_string(), "{v}");
        let fx = v["fixtures"].as_array().expect("fixtures");
        assert_eq!(
            fx.len(),
            load_corpus(&corpus_path()).unwrap().fixtures.len()
        );
        let cold = &fx[0]["modes"]["cold"]["elapsed_ns"];
        assert!(cold["stddev"].is_number(), "{v}");
        assert!(cold["samples"].as_array().unwrap().len() == 2, "{v}");
        assert!(fx[0]["modes"]["cold"]["ns_per_gas"].is_number(), "{v}");
        assert!(fx[0]["shape"].as_str().unwrap().contains("ADD"), "{v}");
    }
}
