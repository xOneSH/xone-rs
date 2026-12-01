//! `xone evm statetest <file>` (standalone EVM tool, state-test part, skeleton): the GeneralStateTests / EEST
//! `state_test` fixture format on the t8n executor path.
//!
//! For each test, each post fork the build supports and each post entry, the transaction is built
//! from the `indexes`, signed with `secretKey`, run on `pre`, and the state root and the logs hash
//! are compared with `hash` and `logs`. Output is geth's `[{"name","pass","fork","stateRoot"}]`,
//! one line, exit 1 if any case fails. Istanbul and later need `--state.eth`.
//!
//! Skips, each counted by reason on stderr and never counted as a pass:
//! a fork this build cannot run (`unsupported fork`). A transaction without `txbytes` is built and signed
//! from its fields with the type geth's `toMessage` picks (legacy, access-list, fee-market, blob or
//! set-code). A post entry with `expectException` passes only if the
//! transaction is rejected and the state root is the untouched pre-state's. The skip list is the documented XDC skip list of the revm integration and grows with the standalone EVM tool.
//!
//! A directory runs every `*.json` under it; only failures are listed. `txbytes` (EEST) is used when present.
//!
//! `--json` prints the EIP-3155 trace of each case to stderr as geth's `evm statetest --json`:
//! one object per opcode, the `{"output","gasUsed"}` summary, then `{"stateRoot"}`; goevmlab
//! (`docs/developers/goevmlab.md`) compares it with other clients.
//!
//! ponytail: one chain id for every fork (`--state.chainid`, default 1,
//! protected from EIP-158 on, unprotected before it); fixtures one file at a time.

use std::{collections::BTreeMap, process::ExitCode};

use alloy_primitives::{keccak256, Address, Bytes, U256};
use alloy_rlp::Encodable;
use clap::ArgMatches;
use secp256k1::{Message, Secp256k1, SecretKey};
use serde_json::Value;

use super::{
    arg, eth_rules_fork, network_spec, num, run, spec, Fail, PreAccount, StEnv, ERR_CONFIG, ERR_IO,
    ERR_JSON, LADDER,
};

pub fn statetest(m: &ArgMatches) -> ExitCode {
    match go(m) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(Fail(code, msg)) => {
            eprintln!("xone evm statetest: {msg}");
            ExitCode::from(code)
        }
    }
}

fn go(m: &ArgMatches) -> Result<bool, Fail> {
    let path = arg(m, "file", "");
    let chain_id: u64 = num(&Value::String(arg(m, "state.chainid", "1").into()))
        .ok_or_else(|| Fail(ERR_CONFIG, "--state.chainid: not a number".into()))?;
    let mut files = vec![];
    collect(std::path::Path::new(path), &mut files)
        .map_err(|e| Fail(ERR_IO, format!("{path}: {e}")))?;
    files.sort();
    let (mut skips, mut all, mut ok) = (BTreeMap::new(), vec![], true);
    let (mut ran, mut failed, mut unreadable) = (0usize, 0usize, 0usize);
    for f in &files {
        let mut trace = vec![];
        let doc: Value = match std::fs::read_to_string(f)
            .map_err(|e| e.to_string())
            .and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string()))
        {
            Ok(d) => d,
            Err(_) => {
                unreadable += 1;
                continue;
            }
        };
        let (rows, pass) = match check_with(
            &doc,
            chain_id,
            m.get_flag("state.eth"),
            m.get_flag("json").then_some(&mut trace),
            &mut skips,
        ) {
            Ok(r) => r,
            Err(Fail(_, why)) => {
                // a fixture this build cannot load is a skip with its reason, never a pass
                *skips
                    .entry(format!("fixture failed to load or run: {why}"))
                    .or_default() += 1;
                continue;
            }
        };
        for l in &trace {
            eprintln!("{l}");
        }
        ran += rows.len();
        failed += rows.iter().filter(|r| r.contains("\"pass\":false")).count();
        ok &= pass || rows.is_empty();
        // a directory run lists the failures only
        all.extend(
            rows.into_iter()
                .filter(|r| files.len() == 1 || r.contains("\"pass\":false")),
        );
    }
    println!("[{}]", all.join(","));
    eprintln!(
        "statetest: {} file(s), {ran} case(s) run, {} passed, {failed} failed, {unreadable} unreadable file(s)",
        files.len(),
        ran - failed
    );
    for (why, n) in &skips {
        eprintln!("statetest: skipped {n} x {why}");
    }
    Ok(ok && ran > 0)
}

pub(super) fn collect(
    p: &std::path::Path,
    out: &mut Vec<std::path::PathBuf>,
) -> std::io::Result<()> {
    if p.is_dir() {
        for e in std::fs::read_dir(p)? {
            collect(&e?.path(), out)?;
        }
    } else if p.extension().is_some_and(|x| x == "json") || out.is_empty() && p.is_file() {
        out.push(p.to_owned());
    }
    Ok(())
}

/// `check` that also collects the EIP-3155 lines of every case (`--json`).
#[cfg(test)]
pub fn check_traced(
    doc: &Value,
    chain_id: u64,
    out: &mut Vec<String>,
) -> Result<(Vec<String>, bool), Fail> {
    check_with(doc, chain_id, false, Some(out), &mut BTreeMap::new())
}

/// Runs every supported case of a fixture document; the result rows and whether all passed.
#[cfg(test)]
pub fn check(doc: &Value, chain_id: u64) -> Result<(Vec<String>, bool), Fail> {
    check_with(doc, chain_id, false, None, &mut BTreeMap::new())
}

/// [`check`] under Ethereum rules (`--state.eth`), counting each skip by its reason.
#[cfg(test)]
pub fn check_eth(
    doc: &Value,
    chain_id: u64,
    skips: &mut BTreeMap<String, usize>,
) -> Result<(Vec<String>, bool), Fail> {
    check_with(doc, chain_id, true, None, skips)
}

/// [`check`], counting each skip by its reason.
fn check_with(
    doc: &Value,
    chain_id: u64,
    eth: bool,
    mut json: Option<&mut Vec<String>>,
    skips: &mut BTreeMap<String, usize>,
) -> Result<(Vec<String>, bool), Fail> {
    let tests = doc
        .as_object()
        .ok_or_else(|| Fail(ERR_JSON, "fixture: not an object".into()))?;
    let (mut rows, mut ok, mut ran) = (vec![], true, 0usize);
    for (name, t) in tests {
        if name.starts_with('_') || !t.is_object() {
            continue; // `_info` and the like
        }
        let bad = |e: &str| Fail(ERR_JSON, format!("{name}: {e}"));
        let alloc: BTreeMap<Address, PreAccount> =
            serde_json::from_value(t["pre"].clone()).map_err(|e| bad(&e.to_string()))?;
        let mut env: StEnv =
            serde_json::from_value(t["env"].clone()).map_err(|e| bad(&e.to_string()))?;
        if env.block_hashes.is_empty() {
            env.block_hashes = vm_test_hashes(env.number);
        }
        let post = t["post"]
            .as_object()
            .ok_or_else(|| bad("no post section"))?;
        for (fork, entries) in post {
            // a ladder fork, or a network built on one (Bogota is Amsterdam plus `bogota`)
            let (net, base) = match LADDER.iter().find(|(n, _)| n == fork) {
                Some((n, _)) => (None, *n),
                None => match network_spec(fork, t.get("config"), chain_id, eth)? {
                    Some((cs, b)) => (Some(cs), b),
                    None => {
                        *skips.entry(format!("unsupported fork {fork}")).or_default() +=
                            entries.as_array().map_or(1, Vec::len);
                        continue;
                    }
                },
            };
            let upto = LADDER
                .iter()
                .position(|(n, _)| *n == base)
                .expect("a network builds on a ladder fork");
            if !eth && eth_rules_fork(base) {
                *skips
                    .entry(format!(
                        "fork {fork} needs --state.eth (Ethereum rules; XDC keeps 68-gas calldata until Prague)"
                    ))
                    .or_default() += entries.as_array().map_or(1, Vec::len);
                continue;
            }
            // EIP-1283 Constantinople, removed by Petersburg before mainnet (see blocktest)
            if eth && fork == "Constantinople" {
                *skips
                    .entry(
                        "fork Constantinople (EIP-1283 SSTORE, never on mainnet): not implemented"
                            .into(),
                    )
                    .or_default() += entries.as_array().map_or(1, Vec::len);
                continue;
            }
            let spec = match net {
                Some(cs) => cs,
                None => spec(fork, chain_id, eth)?,
            };
            let protected = LADDER[..=upto]
                .iter()
                .any(|(_, ks)| ks.contains(&"eip158Block"));
            for e in entries.as_array().into_iter().flatten() {
                // EEST fixtures carry the exact signed bytes (any transaction type); older ones are signed here
                let raw = match e["txbytes"].as_str().map(alloy_primitives::hex::decode) {
                    Some(Ok(b)) => Bytes::from(b),
                    _ => match tx(
                        &t["transaction"],
                        &e["indexes"],
                        protected.then_some(chain_id),
                        chain_id,
                    ) {
                        Ok(r) => r,
                        Err(why) => {
                            *skips.entry(why).or_default() += 1;
                            continue;
                        }
                    },
                };
                if let Some(j) = json.as_deref_mut() {
                    j.extend(super::trace_3155(&spec, &alloc, &env, raw.clone())?);
                }
                let out = run(&spec, &alloc, &env, vec![raw])?;
                let res: Value =
                    serde_json::from_str(&out.result).map_err(|x| Fail(ERR_JSON, x.to_string()))?;
                let root = res["stateRoot"].as_str().unwrap_or_default();
                let logs = res["logsHash"].as_str().unwrap_or_default();
                // an expected exception means the transaction is rejected and the state is untouched
                let rejected = res["rejected"].as_array().map_or(0, Vec::len);
                let rejection_ok = e.get("expectException").is_none() || rejected == 1;
                let pass = rejection_ok
                    && root.eq_ignore_ascii_case(e["hash"].as_str().unwrap_or("-"))
                    && logs.eq_ignore_ascii_case(e["logs"].as_str().unwrap_or("-"));
                ok &= pass;
                ran += 1;
                if let Some(j) = json.as_deref_mut() {
                    j.push(format!("{{\"stateRoot\":\"{root}\"}}"));
                }
                rows.push(format!(
                    "{{\"name\":{},\"pass\":{pass},\"fork\":\"{fork}\",\"stateRoot\":\"{root}\"}}",
                    Value::String(name.clone())
                ));
            }
        }
    }
    if ran == 0 {
        // nothing ran: not a pass
        ok = false;
    }
    Ok((rows, ok))
}

/// The BLOCKHASH answers of a state test, the same as geth's `vmTestBlockHash`: block `n` hashes
/// to keccak256 of its decimal number. The fixtures carry no block hashes.
fn vm_test_hashes(number: u64) -> BTreeMap<u64, alloy_primitives::B256> {
    (number.saturating_sub(256)..number)
        .map(|n| (n, keccak256(n.to_string().as_bytes())))
        .collect()
}

/// The signed transaction of `indexes` (`data`, `gas`, `value`), as geth's state-test `toMessage`
/// picks its type: blob (`blobVersionedHashes`), set-code (`authorizationList`), fee-market
/// (`maxFeePerGas`), access-list (`accessLists`), else legacy. Typed ones are signed for `chain_id`;
/// a legacy one for `chain` (`None`: unprotected). Raw bytes, EIP-2718 envelope for typed ones.
fn tx(t: &Value, idx: &Value, chain: Option<u64>, chain_id: u64) -> Result<Bytes, String> {
    let pick = |k: &str, i: &str| -> Result<Value, String> {
        let n = idx[i].as_u64().ok_or(format!("indexes.{i}"))?;
        t[k].get(usize::try_from(n).map_err(|e| e.to_string())?)
            .cloned()
            .ok_or(format!("{k}[{n}]"))
    };
    let u = |v: &Value| -> Result<U256, String> { num(v).ok_or(format!("number {v}")) };
    let nonce = u(&t["nonce"])?;
    let gas = u(&pick("gasLimit", "gas")?)?;
    let value = u(&pick("value", "value")?)?;
    let to: Option<Address> = match t["to"].as_str() {
        Some("") | None => None,
        Some(s) => Some(s.parse().map_err(|e| format!("to: {e}"))?),
    };
    let data = Bytes::from(
        alloy_primitives::hex::decode(pick("data", "data")?.as_str().unwrap_or("0x"))
            .map_err(|e| format!("data: {e}"))?,
    );
    let key = alloy_primitives::hex::decode(t["secretKey"].as_str().ok_or("no secretKey")?)
        .map_err(|e| format!("secretKey: {e}"))?;
    let sk = SecretKey::from_slice(&key).map_err(|e| e.to_string())?;
    let blob = t.get("blobVersionedHashes").filter(|v| !v.is_null());
    let auth = t.get("authorizationList").filter(|v| !v.is_null());
    let fee_market = t.get("maxFeePerGas").filter(|v| !v.is_null());
    let al_value = t.get("accessLists").filter(|v| !v.is_null());
    let ty: u8 = if blob.is_some() {
        3
    } else if auth.is_some() {
        4
    } else if fee_market.is_some() {
        2
    } else if al_value.is_some() {
        1
    } else {
        0
    };
    // the access list of `indexes.data`; a null entry is an empty list
    let access_list = |o: &mut Vec<u8>| -> Result<(), String> {
        let entry = match al_value {
            Some(v) => pick("accessLists", "data")
                .ok()
                .filter(|e| !e.is_null())
                .or_else(|| {
                    // a single list rather than one per data index
                    v.as_array()
                        .filter(|a| a.first().is_some_and(Value::is_object))
                        .map(|_| v.clone())
                }),
            None => None,
        };
        let mut items = vec![];
        for a in entry
            .as_ref()
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let addr: Address = a["address"]
                .as_str()
                .ok_or("accessList address")?
                .parse()
                .map_err(|e| format!("accessList address: {e}"))?;
            let mut keys = vec![];
            for k in a["storageKeys"].as_array().into_iter().flatten() {
                let k = u(k)?;
                alloy_primitives::B256::from(k).encode(&mut keys);
            }
            let mut p = vec![];
            addr.encode(&mut p);
            rlp_list(&mut p, &keys);
            rlp_list(&mut items, &p);
        }
        rlp_list(o, &items);
        Ok(())
    };
    let enc_to = |o: &mut Vec<u8>| match to {
        Some(a) => a.encode(o),
        None => o.push(alloy_rlp::EMPTY_STRING_CODE),
    };
    let mut fields = vec![];
    match ty {
        0 => {
            nonce.encode(&mut fields);
            u(&t["gasPrice"])?.encode(&mut fields);
            gas.encode(&mut fields);
            enc_to(&mut fields);
            value.encode(&mut fields);
            data.encode(&mut fields);
        }
        1 => {
            chain_id.encode(&mut fields);
            nonce.encode(&mut fields);
            u(&t["gasPrice"])?.encode(&mut fields);
            gas.encode(&mut fields);
            enc_to(&mut fields);
            value.encode(&mut fields);
            data.encode(&mut fields);
            access_list(&mut fields)?;
        }
        _ => {
            chain_id.encode(&mut fields);
            nonce.encode(&mut fields);
            u(t.get("maxPriorityFeePerGas").unwrap_or(&Value::Null))?.encode(&mut fields);
            u(t.get("maxFeePerGas").unwrap_or(&Value::Null))?.encode(&mut fields);
            gas.encode(&mut fields);
            enc_to(&mut fields);
            value.encode(&mut fields);
            data.encode(&mut fields);
            access_list(&mut fields)?;
            if ty == 3 {
                u(t.get("maxFeePerBlobGas").unwrap_or(&Value::Null))?.encode(&mut fields);
                let mut hs = vec![];
                for h in blob.and_then(Value::as_array).into_iter().flatten() {
                    alloy_primitives::B256::from(u(h)?).encode(&mut hs);
                }
                rlp_list(&mut fields, &hs);
            }
            if ty == 4 {
                let mut list = vec![];
                for a in auth.and_then(Value::as_array).into_iter().flatten() {
                    let mut p = vec![];
                    u(&a["chainId"])?.encode(&mut p);
                    let addr: Address = a["address"]
                        .as_str()
                        .ok_or("authorization address")?
                        .parse()
                        .map_err(|e| format!("authorization address: {e}"))?;
                    addr.encode(&mut p);
                    u(&a["nonce"])?.encode(&mut p);
                    u(a.get("yParity")
                        .or_else(|| a.get("v"))
                        .unwrap_or(&Value::Null))?
                    .encode(&mut p);
                    u(&a["r"])?.encode(&mut p);
                    u(&a["s"])?.encode(&mut p);
                    rlp_list(&mut list, &p);
                }
                rlp_list(&mut fields, &list);
            }
        }
    }
    let mut unsigned = fields.clone();
    if ty == 0 {
        if let Some(c) = chain {
            c.encode(&mut unsigned);
            0u8.encode(&mut unsigned);
            0u8.encode(&mut unsigned);
        }
    }
    let mut pre = if ty == 0 { vec![] } else { vec![ty] };
    rlp_list(&mut pre, &unsigned);
    let digest = keccak256(&pre);
    let (rid, sig) = Secp256k1::new()
        .sign_ecdsa_recoverable(&Message::from_digest(digest.0), &sk)
        .serialize_compact();
    let rid = u64::try_from(i32::from(rid)).map_err(|e| e.to_string())?;
    let v = match (ty, chain) {
        (0, Some(c)) => 35 + 2 * c + rid,
        (0, None) => 27 + rid,
        _ => rid,
    };
    v.encode(&mut fields);
    U256::from_be_slice(&sig[..32]).encode(&mut fields);
    U256::from_be_slice(&sig[32..]).encode(&mut fields);
    let mut out = if ty == 0 { vec![] } else { vec![ty] };
    rlp_list(&mut out, &fields);
    Ok(Bytes::from(out))
}

/// Append the RLP list header of `payload` and the payload to `out`.
fn rlp_list(out: &mut Vec<u8>, payload: &[u8]) {
    alloy_rlp::Header {
        list: true,
        payload_length: payload.len(),
    }
    .encode(out);
    out.extend_from_slice(payload);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Recover the sender of a raw transaction from the signing payload the test rebuilds.
    fn sender_of(raw: &[u8]) -> (u8, Address) {
        use alloy_rlp::Decodable;
        use secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
        let (ty, body) = match raw[0] {
            t @ 1..=4 => (t, &raw[1..]),
            _ => (0, raw),
        };
        let mut b = body;
        let h = alloy_rlp::Header::decode(&mut b).unwrap();
        assert!(h.list);
        let mut items = vec![];
        let mut p = &b[..h.payload_length];
        while !p.is_empty() {
            let start = p;
            let ih = alloy_rlp::Header::decode(&mut p).unwrap();
            p = &p[ih.payload_length..];
            items.push(&start[..start.len() - p.len()]);
        }
        let n = items.len();
        let v = u64::decode(&mut &items[n - 3][..]).unwrap();
        let r = U256::decode(&mut &items[n - 2][..]).unwrap();
        let s = U256::decode(&mut &items[n - 1][..]).unwrap();
        let mut payload = vec![];
        for i in &items[..n - 3] {
            payload.extend_from_slice(i);
        }
        let rid = match (ty, v) {
            (0, v) if v >= 35 => ((v - 35) % 2) as i32,
            (0, v) => (v - 27) as i32,
            (_, v) => v as i32,
        };
        if ty == 0 && v >= 35 {
            ((v - 35) / 2).encode(&mut payload);
            0u8.encode(&mut payload);
            0u8.encode(&mut payload);
        }
        let mut pre = if ty == 0 { vec![] } else { vec![ty] };
        rlp_list(&mut pre, &payload);
        let mut sig = [0u8; 64];
        sig[..32].copy_from_slice(&r.to_be_bytes::<32>());
        sig[32..].copy_from_slice(&s.to_be_bytes::<32>());
        let sig =
            RecoverableSignature::from_compact(&sig, RecoveryId::try_from(rid).unwrap()).unwrap();
        let pk = Secp256k1::new()
            .recover_ecdsa(&Message::from_digest(keccak256(&pre).0), &sig)
            .unwrap();
        let k = keccak256(&pk.serialize_uncompressed()[1..]);
        (ty, Address::from_slice(&k[12..]))
    }

    #[test]
    fn typed_transactions_are_signed_by_the_fixture_key() {
        // the secretKey of the GeneralStateTests, sender a94f5374fce5edbc8e2a8697c15331677e6ebf0b
        let base = serde_json::json!({
            "nonce": "0x00", "to": "0x000000000000000000000000000000000000aC1d",
            "data": ["0x00"], "gasLimit": ["0x705ae"], "value": ["0x01"],
            "secretKey": "0x45a915e4d060149eb4365960e6a7a45f334393093061116b197e3240065ff2d8"
        });
        let idx = serde_json::json!({"data": 0, "gas": 0, "value": 0});
        let want: Address = "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b"
            .parse()
            .unwrap();
        let al = serde_json::json!([[{"address": "0xa94f5374fce5edbc8e2a8697c15331677e6ebf0b",
            "storageKeys": ["0x01"]}]]);
        let mut legacy = base.clone();
        legacy["gasPrice"] = "0x10".into();
        let mut t1 = legacy.clone();
        t1["accessLists"] = al.clone();
        let mut t2 = base.clone();
        t2["maxFeePerGas"] = "0x20".into();
        t2["maxPriorityFeePerGas"] = "0x01".into();
        t2["accessLists"] = al;
        let mut t3 = t2.clone();
        t3["maxFeePerBlobGas"] = "0x01".into();
        t3["blobVersionedHashes"] = serde_json::json!([
            "0x0100000000000000000000000000000000000000000000000000000000000000"
        ]);
        for (t, ty) in [(&legacy, 0), (&t1, 1), (&t2, 2), (&t3, 3)] {
            let raw = tx(t, &idx, Some(1), 1).unwrap();
            assert_eq!(sender_of(&raw), (ty, want), "type {ty}");
        }
        // an unprotected legacy transaction (before EIP-155)
        let raw = tx(&legacy, &idx, None, 1).unwrap();
        assert_eq!(sender_of(&raw), (0, want));
    }

    #[test]
    fn vm_test_hashes_match_geth() {
        let h = vm_test_hashes(1);
        assert_eq!(h.len(), 1);
        // keccak256("0"), geth vmTestBlockHash(0)
        assert_eq!(
            format!("{:#x}", h[&0]),
            "0x044852b2a670ade5407e78fb2863c51de9fcb96542a07186fe3aeda6bb8a116d"
        );
        let h = vm_test_hashes(1000);
        assert_eq!(h.len(), 256);
        assert!(h.contains_key(&744) && h.contains_key(&999) && !h.contains_key(&1000));
        assert!(vm_test_hashes(0).is_empty());
    }
}
