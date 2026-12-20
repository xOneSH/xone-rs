//! `xone evm run` (geth `evm run`): execute bytecode under the rules of a network and block,
//! or of an Ethereum fork, and print the return data, the gas used and the status. `--trace` adds
//! a struct-logger step trace; `--bench` repeats the run and prints the time per run.

use std::collections::BTreeMap;
use std::process::ExitCode;
use std::str::FromStr;
use std::time::{Duration, Instant};

use alloy_primitives::{Address, Bytes, U256};
use clap::ArgMatches;
use serde_json::json;
use xone_executor::call::{call_traced, CallMsg, CallStatus};
use xone_executor::trace::{op_name, StructConfig, TraceKind, TxTrace};
use xone_primitives::Header;

use super::{arg, hex_bytes, num, Fail, Pre, PreAccount, ERR_CONFIG, ERR_EVM, ERR_IO};

/// geth `evm run` defaults: the sender and receiver addresses spell "sender" and "receiver".
const SENDER: &str = "0x000000000000000000000000000073656e646572";
const RECEIVER: &str = "0x0000000000000000000000007265636569766572";
/// The block a run uses without `--block`: past every scheduled fork of the built-in networks.
const FAR_BLOCK: u64 = 1 << 40;

pub fn run(m: &ArgMatches) -> ExitCode {
    match go(m) {
        Ok(()) => ExitCode::SUCCESS,
        Err(Fail(code, msg)) => {
            eprintln!("xone evm run: {msg}");
            ExitCode::from(code)
        }
    }
}

fn bytes(s: &str, what: &str) -> Result<Bytes, Fail> {
    let s = s.trim();
    let v = serde_json::Value::String(if s.starts_with("0x") {
        s.into()
    } else {
        format!("0x{s}")
    });
    hex_bytes(Some(&v)).map_err(|e| Fail(ERR_CONFIG, format!("{what}: {e}")))
}

fn go(m: &ArgMatches) -> Result<(), Fail> {
    let code = match (m.get_one::<String>("code"), m.get_one::<String>("codefile")) {
        (Some(c), None) => bytes(c, "code")?,
        (None, Some(f)) => {
            let t = if f == "-" {
                std::io::read_to_string(std::io::stdin())
            } else {
                std::fs::read_to_string(f)
            }
            .map_err(|e| Fail(ERR_IO, format!("{f}: {e}")))?;
            bytes(&t, f)?
        }
        (Some(_), Some(_)) => {
            return Err(Fail(
                ERR_CONFIG,
                "give the code or --codefile, not both".into(),
            ))
        }
        (None, None) => {
            return Err(Fail(
                ERR_CONFIG,
                "no code: give it as an argument or with --codefile".into(),
            ))
        }
    };
    let input = bytes(arg(m, "input", "0x"), "--input")?;
    let q = |k: &str, d: &str| -> Result<U256, Fail> {
        num(&serde_json::Value::String(arg(m, k, d).into()))
            .ok_or_else(|| Fail(ERR_CONFIG, format!("--{k}: not a number")))
    };
    let gas = u64::try_from(q("gas", "10000000")?)
        .map_err(|_| Fail(ERR_CONFIG, "--gas: too large".into()))?;
    let value = q("value", "0")?;
    let addr = |k: &str, d: &str| {
        Address::from_str(arg(m, k, d))
            .map_err(|_| Fail(ERR_CONFIG, format!("--{k}: not an address")))
    };
    let (sender, receiver) = (addr("sender", SENDER)?, addr("receiver", RECEIVER)?);
    let (spec, number) = match m.get_one::<String>("fork") {
        Some(f) => (super::spec(f, 1, true)?, 1),
        None => {
            let name = arg(m, "chain", "mainnet");
            let net = xone_chainspec::Network::from_str(name)
                .map_err(|e| Fail(ERR_CONFIG, format!("--chain {name}: {e}")))?;
            let spec = net
                .try_spec()
                .map_err(|e| Fail(ERR_CONFIG, e.to_string()))?;
            let n = match m.get_one::<String>("block") {
                None => FAR_BLOCK,
                Some(b) => b
                    .parse()
                    .map_err(|_| Fail(ERR_CONFIG, "--block: not a number".into()))?,
            };
            (spec, n)
        }
    };
    let create = m.get_flag("create");
    let mut alloc = BTreeMap::new();
    alloc.insert(
        sender,
        PreAccount {
            balance: U256::MAX >> 1,
            nonce: 0,
            code: Bytes::new(),
            storage: BTreeMap::new(),
        },
    );
    if !create {
        alloc.insert(
            receiver,
            PreAccount {
                balance: U256::ZERO,
                nonce: 0,
                code: code.clone(),
                storage: BTreeMap::new(),
            },
        );
    }
    let pre = Pre::bare(&alloc);
    let header = Header {
        number,
        gas_limit: gas.max(30_000_000),
        timestamp: number,
        base_fee: spec.is_eip1559(number).then_some(U256::ZERO),
        ..Header::default()
    };
    let msg = CallMsg {
        from: sender,
        to: (!create).then_some(receiver),
        gas,
        value,
        data: if create { code } else { input },
        ..CallMsg::default()
    };
    let kind = TraceKind::Struct(StructConfig {
        enable_memory: false,
        disable_stack: false,
        disable_storage: true,
        enable_return_data: false,
        xdc_fault_marking: false,
    });
    let once = || {
        call_traced(&spec, &pre, &header, &pre, &msg, kind)
            .map_err(|e| Fail(ERR_EVM, e.to_string()))
    };
    let (res, trace) = once()?;
    let status = match &res.status {
        CallStatus::Success => "success".to_owned(),
        CallStatus::Revert => "reverted".to_owned(),
        CallStatus::Halt(h) => format!("halted: {h}"),
    };
    let steps = match &trace {
        TxTrace::Struct(s) => s.logs.len(),
        _ => 0,
    };
    let bench = m
        .get_flag("bench")
        .then(|| -> Result<(u32, Duration), Fail> {
            let (mut n, t0) = (0u32, Instant::now());
            while n < 10 || (t0.elapsed() < Duration::from_secs(1) && n < 100_000) {
                let _ = once()?;
                n += 1;
            }
            Ok((n, t0.elapsed()))
        })
        .transpose()?;
    let ret = format!("0x{}", alloy_primitives::hex::encode(&res.output));
    if m.get_flag("json") {
        let mut o = json!({"output": ret, "gasUsed": res.gas_used, "status": status, "steps": steps, "block": number, "chainId": spec.chain_id});
        if let Some((n, t)) = bench {
            o["bench"] = json!({"runs": n, "nsPerRun": t.as_nanos() / u128::from(n)});
        }
        if m.get_flag("trace") {
            if let TxTrace::Struct(s) = &trace {
                o["trace"] = s.logs.iter().map(|l| json!({"pc": l.pc, "op": op_name(l.op), "gas": l.gas, "gasCost": l.gas_cost, "depth": l.depth, "stack": l.stack.as_ref().map(|v| v.iter().map(|x| format!("{x:#x}")).collect::<Vec<_>>()), "error": l.error})).collect();
            }
        }
        println!("{o}");
        return Ok(());
    }
    if m.get_flag("trace") {
        if let TxTrace::Struct(s) = &trace {
            for l in &s.logs {
                let stack = l
                    .stack
                    .as_ref()
                    .map(|v| {
                        v.iter()
                            .map(|x| format!("{x:#x}"))
                            .collect::<Vec<_>>()
                            .join(",")
                    })
                    .unwrap_or_default();
                let err = l
                    .error
                    .as_deref()
                    .map(|e| format!(" err={e}"))
                    .unwrap_or_default();
                println!(
                    "pc={:<5} op={:<14} gas={:<10} cost={:<6} depth={} stack=[{stack}]{err}",
                    l.pc,
                    op_name(l.op),
                    l.gas,
                    l.gas_cost,
                    l.depth
                );
            }
        }
    }
    println!("output: {ret}");
    println!("gas used: {}", res.gas_used);
    println!("status: {status}");
    println!("rules: chain {} block {number}", spec.chain_id);
    if let Some((n, t)) = bench {
        println!("bench: {n} runs, {} ns/run", t.as_nanos() / u128::from(n));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec(code: &str, fork: Option<&str>) -> (Bytes, u64, CallStatus) {
        let spec = match fork {
            Some(f) => super::super::spec(f, 1, true).unwrap(),
            None => xone_chainspec::mainnet(),
        };
        let number = if fork.is_some() { 1 } else { FAR_BLOCK };
        let s: Address = SENDER.parse().unwrap();
        let r: Address = RECEIVER.parse().unwrap();
        let mut alloc = BTreeMap::new();
        alloc.insert(
            s,
            PreAccount {
                balance: U256::MAX >> 1,
                nonce: 0,
                code: Bytes::new(),
                storage: BTreeMap::new(),
            },
        );
        alloc.insert(
            r,
            PreAccount {
                balance: U256::ZERO,
                nonce: 0,
                code: bytes(code, "c").unwrap(),
                storage: BTreeMap::new(),
            },
        );
        let pre = Pre::bare(&alloc);
        let header = Header {
            number,
            gas_limit: 30_000_000,
            timestamp: number,
            base_fee: spec.is_eip1559(number).then_some(U256::ZERO),
            ..Header::default()
        };
        let msg = CallMsg {
            from: s,
            to: Some(r),
            gas: 100_000,
            ..CallMsg::default()
        };
        let kind = TraceKind::Struct(StructConfig::default());
        let (res, _) = call_traced(&spec, &pre, &header, &pre, &msg, kind).unwrap();
        (res.output, res.gas_used, res.status)
    }

    #[test]
    fn returns_data_and_follows_fork_rules() {
        // PUSH1 0x2a PUSH1 0 MSTORE PUSH1 0x20 PUSH1 0 RETURN
        let (out, gas, st) = exec("602a60005260206000f3", None);
        assert!(matches!(st, CallStatus::Success));
        assert_eq!(U256::from_be_slice(&out), U256::from(42));
        assert!(gas > 21_000);
        // PUSH0 (Shanghai) halts on Frontier rules and runs on XDC mainnet at a far block
        assert!(matches!(
            exec("5f", Some("Frontier")).2,
            CallStatus::Halt(_)
        ));
        assert!(matches!(exec("5f00", None).2, CallStatus::Success));
    }
}
