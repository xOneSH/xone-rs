//! `xone pq profile-leaf-restore` (lab builds only, `pq-profiles-lab`): turns a backed-up leaf log into
//! a log a signer may start on. It reads the backup with the public data of a genesis profile row (no key,
//! no password), appends the restore floor, and writes the result to a new file. A signer that opens the
//! restored log refuses every round at or below the floor plus one, so a leaf the lost state already used
//! is never used again. It never writes over a file and never touches the backup. The chain floor is
//! `--floor-round`, or with `--rpc` the round of the head block of a node of the same chain that is not
//! syncing (the head round is at or above the round of the head's quorum certificate).

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::time::Duration;

use alloy_primitives::{hex, Address};
use alloy_rlp::Decodable as _;
use clap::ArgMatches;
use serde_json::{json, Value};
use xone_chainspec::ChainSpec;
use xone_consensus::v2::profile_sign::restore_leaf_log;
use xone_pq_profile::leaflog::Audit;
use xone_primitives::ExtraFieldsV2;

pub fn profile_leaf_restore(m: &ArgMatches) -> Result<(), String> {
    let path = |k: &str| {
        m.get_one::<String>(k)
            .map(Path::new)
            .ok_or(format!("--{k} is required"))
    };
    let (genesis, backup, out) = (path("genesis")?, path("backup")?, path("out")?);
    let given: Option<u64> = m
        .get_one::<String>("floor-round")
        .map(|s| s.parse())
        .transpose()
        .map_err(|_| "--floor-round is not a round number (0 to 18446744073709551615)")?;
    if backup == out {
        return Err("--out is the backup: give a new file".into());
    }
    let json =
        std::fs::read_to_string(genesis).map_err(|e| format!("{}: {e}", genesis.display()))?;
    let spec =
        ChainSpec::from_genesis_json(&json).map_err(|e| format!("{}: {e}", genesis.display()))?;
    let (floor, source) = match (given, m.get_one::<String>("rpc")) {
        (Some(f), None) => (f, json!({"source": "--floor-round"})),
        (None, Some(url)) => floor_from_rpc(url, spec.chain_id)?,
        _ => return Err("give one of --floor-round and --rpc".into()),
    };
    let bytes = std::fs::read(backup).map_err(|e| format!("{}: {e}", backup.display()))?;
    let (address, restored, audit) = restore_leaf_log(&spec, &bytes, Some(floor))
        .map_err(|e| format!("{}: {e}", backup.display()))?;
    write_new(out, &restored)?;
    let mut r = report(address, floor, &audit, out);
    r["chainFloorFrom"] = source;
    println!("{r}");
    Ok(())
}

/// The chain floor from the node at `url`: its chain id must be `chain_id`, it must not be syncing,
/// and the floor is the round of its head block.
fn floor_from_rpc(url: &str, chain_id: u64) -> Result<(u64, Value), String> {
    let (hp, path) = super::wait::split_url(url).map_err(|e| format!("--rpc {e}"))?;
    let to = Duration::from_secs(10);
    let call = |method: &str, params: Value| {
        super::wait::post(&hp, &path, method, params, to).map_err(|e| format!("--rpc {e}"))
    };
    let id = call("eth_chainId", json!([]))?;
    let syncing = call("eth_syncing", json!([]))?;
    let head = call("eth_getBlockByNumber", json!(["latest", false]))?;
    floor_from_head(chain_id, &id, &syncing, &head)
}

fn quantity(v: &Value) -> Option<u64> {
    v.as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .and_then(|s| u64::from_str_radix(s, 16).ok())
}

/// The chain floor of a head block, after the checks: the chain id is `want`, `eth_syncing` is `false`,
/// and the head is a V2 block. The floor is the head's own round, which is at or above the round its
/// quorum certificate certifies; the object says both, with the head number and hash.
fn floor_from_head(
    want: u64,
    chain_id: &Value,
    syncing: &Value,
    head: &Value,
) -> Result<(u64, Value), String> {
    match quantity(chain_id) {
        Some(id) if id == want => {}
        Some(id) => {
            return Err(format!(
                "--rpc: the node is on chain {id}, the genesis is chain {want}"
            ))
        }
        None => return Err("--rpc: eth_chainId is not a quantity".into()),
    }
    if syncing != &Value::Bool(false) {
        return Err(
            "--rpc: the node is syncing; wait until it is at the head (eth_syncing false)".into(),
        );
    }
    let number = quantity(&head["number"]).ok_or("--rpc: the head block has no number")?;
    let extra = head["extraData"]
        .as_str()
        .and_then(|s| hex::decode(s).ok())
        .ok_or("--rpc: the head block has no extraData")?;
    let fields = match extra.split_first() {
        Some((&2, rlp)) => {
            let mut rlp = rlp;
            ExtraFieldsV2::decode(&mut rlp).ok()
        }
        _ => None,
    }
    .ok_or(format!(
        "--rpc: head block {number} is not a V2 block; a restore needs a chain past its V2 switch"
    ))?;
    let qc_round = fields.quorum_cert.proposed_block_info.round;
    Ok((
        fields.round,
        json!({
            "source": "--rpc",
            "headNumber": number,
            "headHash": head["hash"],
            "headRound": fields.round,
            "qcRound": qc_round,
        }),
    ))
}

/// Write `bytes` to the new file `out` (0600) and make the file and its directory entry durable. An
/// existing file is never written over.
fn write_new(out: &Path, bytes: &[u8]) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(out)
        .map_err(|e| format!("--out {}: {e}", out.display()))?;
    f.write_all(bytes)
        .and_then(|()| f.sync_all())
        .map_err(|e| format!("--out {}: {e}", out.display()))?;
    let dir = out.parent().filter(|d| !d.as_os_str().is_empty());
    std::fs::File::open(dir.unwrap_or(Path::new(".")))
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("--out {}: {e}", out.display()))
}

/// The printed object: the key row's address, the chain floor given, the floor written (the largest of the
/// chain floor and what the backup recorded) and the counts of [`Audit`] of the restored log.
fn report(address: Address, chain_floor: u64, a: &Audit, out: &Path) -> Value {
    json!({
        "address": address.to_string(),
        "out": out.display().to_string(),
        "chainFloor": chain_floor,
        "floor": a.floor,
        "keyRange": [a.key_range.0, a.key_range.1],
        "records": a.records,
        "signed": a.signed,
        "burned": a.burned,
        "lastRound": a.last_round,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_new_never_writes_over_a_file() {
        let dir = std::env::temp_dir().join(format!("xone-leaf-restore-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("pq-leaf.log");
        let _ = std::fs::remove_file(&f);
        write_new(&f, b"one\n").unwrap();
        assert_eq!(std::fs::read(&f).unwrap(), b"one\n");
        let e = write_new(&f, b"two\n").unwrap_err();
        assert!(e.contains("--out"), "{e}");
        assert_eq!(std::fs::read(&f).unwrap(), b"one\n");
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_dir(&dir);
    }

    fn matches(args: &[&str]) -> Result<ArgMatches, clap::Error> {
        let mut v = vec!["xone", "pq", "profile-leaf-restore"];
        v.extend_from_slice(args);
        crate::flags::command().try_get_matches_from(v).map(|m| {
            let (_, pq) = m.subcommand().expect("pq");
            let (_, s) = pq.subcommand().expect("profile-leaf-restore");
            s.clone()
        })
    }

    /// No floor on the command line is a usage error, so no restore without a chain floor is ever started.
    /// The floor is `--floor-round` or `--rpc`, never both.
    #[test]
    fn the_floor_round_is_required() {
        let all = ["--genesis", "g", "--backup", "b", "--out", "o"];
        assert!(matches(&all).is_err());
        let mut with = all.to_vec();
        with.extend(["--floor-round", "1800"]);
        assert!(matches(&with).is_ok());
        let mut rpc = all.to_vec();
        rpc.extend(["--rpc", "http://127.0.0.1:8545"]);
        assert!(matches(&rpc).is_ok());
        let mut both = with.clone();
        both.extend(["--rpc", "http://127.0.0.1:8545"]);
        assert!(matches(&both).is_err());
    }

    fn head(round: u64, qc_round: u64) -> Value {
        use alloy_primitives::B256;
        use alloy_rlp::Encodable as _;
        use xone_primitives::{BlockInfo, QuorumCert};
        let f = ExtraFieldsV2 {
            round,
            quorum_cert: QuorumCert {
                proposed_block_info: BlockInfo {
                    hash: B256::repeat_byte(7),
                    round: qc_round,
                    number: 1799,
                },
                signatures: vec![],
                gap_number: 450,
            },
        };
        let mut extra = vec![2u8];
        f.encode(&mut extra);
        json!({"number": "0x708", "hash": "0xab", "extraData": hex::encode_prefixed(extra)})
    }

    #[test]
    fn the_rpc_floor_is_the_head_round_of_a_synced_node_of_the_chain() {
        let (f, src) =
            floor_from_head(5052, &json!("0x13bc"), &json!(false), &head(1810, 1809)).unwrap();
        assert_eq!(f, 1810);
        assert_eq!(src["headRound"], 1810);
        assert_eq!(src["qcRound"], 1809);
        assert_eq!(src["headNumber"], 1800);
        assert_eq!(src["source"], "--rpc");
    }

    #[test]
    fn the_rpc_floor_refuses_a_syncing_node_another_chain_and_a_v1_head() {
        let h = head(1810, 1809);
        let e = floor_from_head(5052, &json!("0x13bc"), &json!({"currentBlock": "0x1"}), &h)
            .unwrap_err();
        assert!(e.contains("syncing"), "{e}");
        let e = floor_from_head(5052, &json!("0x33"), &json!(false), &h).unwrap_err();
        assert!(e.contains("chain 51"), "{e}");
        let e = floor_from_head(5052, &json!(null), &json!(false), &h).unwrap_err();
        assert!(e.contains("eth_chainId"), "{e}");
        let v1 = json!({"number": "0x10", "extraData": format!("0x{}", "00".repeat(97))});
        let e = floor_from_head(5052, &json!("0x13bc"), &json!(false), &v1).unwrap_err();
        assert!(e.contains("not a V2 block"), "{e}");
        let e = floor_from_head(5052, &json!("0x13bc"), &json!(false), &json!({})).unwrap_err();
        assert!(e.contains("no number"), "{e}");
    }

    #[test]
    fn refuses_before_reading_anything_it_must_not() {
        let dir =
            std::env::temp_dir().join(format!("xone-leaf-restore-args-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let b = dir.join("backup.log");
        std::fs::write(
            &b,
            b"not a log
",
        )
        .unwrap();
        let (bs, gs) = (
            b.display().to_string(),
            dir.join("genesis.json").display().to_string(),
        );
        let run = |floor: &str, out: &str| {
            let m = matches(&[
                "--genesis",
                &gs,
                "--backup",
                &bs,
                "--floor-round",
                floor,
                "--out",
                out,
            ])
            .unwrap();
            profile_leaf_restore(&m).unwrap_err()
        };
        assert!(run("1800", &bs).contains("is the backup"));
        assert!(run("abc", "o").contains("not a round number"));
        assert!(
            run("1800", "o").contains("genesis.json"),
            "a missing genesis is named"
        );
        // the backup is as it was
        assert_eq!(
            std::fs::read(&b).unwrap(),
            b"not a log
"
        );
        let _ = std::fs::remove_file(&b);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn report_names_floor_and_counts() {
        let a = Audit {
            key_range: (0, 63),
            records: 3,
            signed: 2,
            burned: 1,
            leaves: Some((19, 23)),
            last_round: Some(1797),
            floor: Some(1810),
        };
        let v = report(Address::repeat_byte(0x11), 1800, &a, Path::new("/tmp/x"));
        assert_eq!(
            v,
            json!({
                "address": Address::repeat_byte(0x11).to_string(),
                "out": "/tmp/x",
                "chainFloor": 1800,
                "floor": 1810,
                "keyRange": [0, 63],
                "records": 3,
                "signed": 2,
                "burned": 1,
                "lastRound": 1797,
            })
        );
    }
}
