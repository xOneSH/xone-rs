//! A case whose witness lacks a slot the transaction reads is completed from the replay itself
//! (`rpcfetch::settle`). Mainnet 80,370,899 and 22 later mainnet and Apothem transactions at index
//! 0 priced a missing slot as zero because `eth_createAccessList` (run on the parent header)
//! reverted or took another path and returned a short list: the replay agreed on both engines and
//! differed from the receipt's gas.
use xone_sweep::{
    case::AcctIn,
    db::Misses,
    replay,
    rpcfetch::{settle, Need},
    Case,
};

const CONTRACT: &str = "0x00000000000000000000000000000000000c0de1";
const SENDER: &str = "0x00000000000000000000000000000000000000a1";

/// `SSTORE(1, SLOAD(0))`: a zero slot 0 makes a no-op write, a set one a fresh 20,000-gas write.
fn case() -> Case {
    let json = serde_json::json!({
        "name": "witness-completion", "network": "mainnet",
        "block": {"number": 80370899u64, "timestamp": 1727718210u64,
            "miner": "0xa70b87c39a1237ba53953a1da04b23d4db28eace",
            "gas_limit": 420000000u64, "difficulty": "0x1", "base_fee": null},
        "owner": null,
        "tx": {"hash": "0x00", "index": 0, "ty": 0, "from": SENDER, "to": CONTRACT,
            "input": "0x", "value": "0x0", "gas": 200000u64, "nonce": 0,
            "gas_price": "0x2e90edd00", "max_priority_fee": null, "access_list": []},
        "receipt": {"status": 1, "gas_used": 0, "contract_address": null, "logs": []},
        "pre": {
            SENDER: {"balance": "0x56bc75e2d63100000", "nonce": 0},
            CONTRACT: {"nonce": 1, "code": "0x600054600155" }
        },
        "diff_pre": {}, "diff_post": {}, "hashes": {}
    });
    serde_json::from_value(json).unwrap()
}

fn slot0() -> String {
    format!("{:#066x}", 0)
}

/// The archive's answer: the contract's slot 0 is 1, every other thing asked for is empty.
fn answer(c: &mut Case, m: &Misses, code: &AcctIn) {
    for a in &m.accounts {
        let ah = format!("{a:#x}");
        let acct = if ah == CONTRACT {
            code.clone()
        } else {
            AcctIn::default()
        };
        c.pre.entry(ah).or_insert(acct);
    }
    for (a, k) in &m.slots {
        let v = if format!("{a:#x}") == CONTRACT && k.is_zero() {
            "0x1"
        } else {
            "0x0"
        };
        c.pre
            .get_mut(&format!("{a:#x}"))
            .unwrap()
            .storage
            .insert(format!("{k:#066x}"), v.into());
    }
}

#[test]
fn a_slot_the_witness_lacks_is_read_from_the_archive_before_the_case_is_kept() {
    let held = |v: &str| {
        let mut c = case();
        c.pre
            .get_mut(CONTRACT)
            .unwrap()
            .storage
            .insert(slot0(), v.into());
        c
    };
    // the old behaviour: the missing slot reads as zero, so the write is a no-op
    let lacking = replay(&case()).unwrap().gas_used;
    let witnessed = replay(&held("0x1")).unwrap().gas_used;
    assert!(
        witnessed >= lacking + 19_000,
        "a set slot must price a fresh write: {lacking} vs {witnessed}"
    );

    let mut c = case();
    let code = c.pre.get(CONTRACT).unwrap().clone();
    let mut asked: Vec<Misses> = Vec::new();
    settle(&mut c, |c: &mut Case, need| {
        let Need::State(m) = need else {
            panic!("no block hash is read")
        };
        answer(c, &m, &code);
        asked.push(m);
        Ok(())
    })
    .unwrap();
    assert_eq!(
        asked.len(),
        1,
        "one round asks, the next finds nothing missing"
    );
    let slots: Vec<_> = asked[0]
        .slots
        .iter()
        .map(|(a, k)| (format!("{a:#x}"), k.to_string()))
        .collect();
    // SLOAD reads slot 0 and SSTORE reads the old value of slot 1
    let want: Vec<_> = ["0", "1"]
        .map(|k| (CONTRACT.to_string(), k.to_string()))
        .into();
    assert_eq!(slots, want);
    assert_eq!(replay(&c).unwrap().gas_used, witnessed);
}

#[test]
fn a_missing_account_is_asked_for_whole_and_a_complete_case_is_left_alone() {
    // the contract is not held at all: its code, nonce and slot come from the archive
    let mut c = case();
    let code = c.pre.remove(CONTRACT).unwrap();
    assert!(replay(&c).is_ok());
    let mut rounds = 0;
    settle(&mut c, |c: &mut Case, need| {
        rounds += 1;
        let Need::State(m) = need else { panic!() };
        assert!(m.accounts.iter().any(|a| format!("{a:#x}") == CONTRACT));
        answer(c, &m, &code);
        Ok(())
    })
    .unwrap();
    // round 1: the account; round 2: the slots its code reads; round 3 finds nothing missing
    assert_eq!(rounds, 2);

    // nothing is missing now: no further question
    settle(&mut c, |_, _| panic!("a complete case asks nothing")).unwrap();
}
