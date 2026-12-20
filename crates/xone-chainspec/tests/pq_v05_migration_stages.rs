//! v0.5 three-stage migration rows (`pqV05Stage1Block`, `pqV05Stage2Block`, `pqV05Stage3Block`):
//! devnet-only, default-off, strictly ordered.
#![allow(clippy::unwrap_used)]

use serde_json::{json, Value};
use xone_chainspec::{ChainSpec, ForkBlock, Network, PqMigrationStage};

const S1: &str = "pqV05Stage1Block";
const S2: &str = "pqV05Stage2Block";
const S3: &str = "pqV05Stage3Block";
const DEVNET: bool = cfg!(feature = "pq-devnet");

fn base() -> Value {
    serde_json::from_str(Network::Net2040.genesis_json()).unwrap()
}

fn with(rows: &[(&str, Value)]) -> Value {
    let mut g = base();
    for (k, v) in rows {
        g["config"][*k] = v.clone();
    }
    g
}

fn load(g: &Value) -> Result<ChainSpec, xone_chainspec::Error> {
    ChainSpec::from_genesis_json(&g.to_string())
}

fn err_of(g: &Value) -> String {
    match load(g) {
        Ok(_) => String::new(),
        Err(e) => e.to_string(),
    }
}

/// Every stage row is `Never` and the stage is `Inactive` at every height.
fn assert_off(spec: &ChainSpec, what: &str) {
    assert_eq!(spec.pq_v05_stage1_block, ForkBlock::Never, "{what}");
    assert_eq!(spec.pq_v05_stage2_block, ForkBlock::Never, "{what}");
    assert_eq!(spec.pq_v05_stage3_block, ForkBlock::Never, "{what}");
    for n in [0, 1, 1_000_000, u64::MAX] {
        assert_eq!(
            spec.pq_migration_stage(n),
            PqMigrationStage::Inactive,
            "{what} at {n}"
        );
    }
}

#[test]
fn default_off_on_every_built_in_network_and_genesis_file() {
    for net in Network::ALL {
        if net == Network::Qnet {
            // QNet is the v0.5 chain: its genesis carries the stage rows, read in a pq-devnet build
            let spec = net.spec();
            let want = |b| {
                if DEVNET {
                    ForkBlock::At(b)
                } else {
                    ForkBlock::Never
                }
            };
            assert_eq!(spec.pq_v05_stage1_block, want(5400), "Qnet stage 1");
            assert_eq!(spec.pq_v05_stage2_block, want(6300), "Qnet stage 2");
            assert_eq!(spec.pq_v05_stage3_block, want(7200), "Qnet stage 3");
            if let Ok(spec) = ChainSpec::from_genesis_json(net.genesis_json()) {
                assert_eq!(spec.pq_v05_stage1_block, want(5400), "Qnet genesis stage 1");
                assert_eq!(spec.pq_v05_stage3_block, want(7200), "Qnet genesis stage 3");
            }
            continue;
        }
        assert_off(&net.spec(), &format!("{net:?} spec"));
        // Built-in mainnet/apothem files take their fork table from generated/forks.json, so only
        // geneses that load on their own are reloaded here.
        if let Ok(spec) = ChainSpec::from_genesis_json(net.genesis_json()) {
            assert_off(&spec, &format!("{net:?} genesis"));
        }
    }
    for (name, json) in [
        (
            "ethereum mainnet",
            include_str!("../genesis/ethereum/mainnet.json"),
        ),
        (
            "ethereum sepolia",
            include_str!("../genesis/ethereum/sepolia.json"),
        ),
        (
            "ethereum hoodi",
            include_str!("../genesis/ethereum/hoodi.json"),
        ),
    ] {
        let spec = ChainSpec::from_genesis_json(json).unwrap();
        assert_off(&spec, name);
    }
    assert_off(&load(&base()).unwrap(), "net2040 reloaded");
    // null rows are never
    let g = with(&[(S1, Value::Null), (S2, Value::Null), (S3, Value::Null)]);
    assert_off(&load(&g).unwrap(), "null rows");
}

#[test]
fn stage_rows_load_only_in_a_pq_devnet_build() {
    let g = with(&[
        (S1, json!(10)),
        (S2, json!(20)),
        (S3, json!(30)),
        ("pqVerifyBlock", json!(5)),
    ]);
    if DEVNET {
        let spec = load(&g).unwrap();
        assert_eq!(spec.pq_v05_stage1_block, ForkBlock::At(10));
        assert_eq!(spec.pq_v05_stage2_block, ForkBlock::At(20));
        assert_eq!(spec.pq_v05_stage3_block, ForkBlock::At(30));
    } else {
        for key in [S1, S2, S3] {
            let e = err_of(&with(&[(key, json!(10))]));
            assert!(
                e.contains(key) && e.contains("no pq-devnet feature"),
                "{key}: {e}"
            );
        }
    }
}

#[test]
fn stage_rows_are_refused_on_chain_ids_50_and_51() {
    assert_eq!(Network::Mainnet.spec().chain_id, 50);
    assert_eq!(Network::Apothem.spec().chain_id, 51);
    for id in [50u64, 51] {
        let mut g = base();
        g["config"]["chainId"] = json!(id);
        for key in [S1, S2, S3] {
            for v in [json!(10), Value::Null] {
                g["config"][key] = v;
                let e = err_of(&g);
                assert!(
                    e.contains(key) && e.contains(&format!("chain id {id}")),
                    "{key}: {e}"
                );
            }
            g["config"].as_object_mut().unwrap().remove(key);
        }
    }
}

#[test]
fn stage_rows_are_refused_on_an_ethereum_genesis() {
    for json_text in [
        include_str!("../genesis/ethereum/mainnet.json"),
        include_str!("../genesis/ethereum/sepolia.json"),
    ] {
        for key in [S1, S2, S3] {
            let mut g: Value = serde_json::from_str(json_text).unwrap();
            g["config"][key] = json!(10);
            let e = err_of(&g);
            assert!(!e.is_empty(), "{key} accepted on an Ethereum genesis");
        }
    }
}

#[test]
fn zero_and_non_integer_rows_are_refused() {
    for key in [S1, S2, S3] {
        assert!(!err_of(&with(&[(key, json!(0))])).is_empty(), "{key} 0");
        assert!(
            !err_of(&with(&[(key, json!("10"))])).is_empty(),
            "{key} string"
        );
    }
}

#[test]
fn stages_must_be_monotonic_and_stage3_needs_pq_verify() {
    // accepted orderings, including equal blocks
    for rows in [
        vec![(S1, json!(10))],
        vec![(S1, json!(10)), (S2, json!(10))],
        vec![
            (S1, json!(10)),
            (S2, json!(20)),
            (S3, json!(20)),
            ("pqVerifyBlock", json!(20)),
        ],
        vec![
            (S1, json!(10)),
            (S2, json!(20)),
            (S3, json!(30)),
            ("pqVerifyBlock", json!(1)),
        ],
    ] {
        let r = load(&with(&rows));
        assert_eq!(r.is_ok(), DEVNET, "{rows:?}: {:?}", r.err());
    }
    let bad: Vec<(Vec<(&str, Value)>, &str)> = vec![
        (vec![(S2, json!(20))], S2),
        (vec![(S3, json!(30)), ("pqVerifyBlock", json!(1))], S3),
        (
            vec![
                (S1, json!(10)),
                (S3, json!(30)),
                ("pqVerifyBlock", json!(1)),
            ],
            S3,
        ),
        (vec![(S1, json!(20)), (S2, json!(10))], S2),
        (
            vec![
                (S1, json!(10)),
                (S2, json!(30)),
                (S3, json!(20)),
                ("pqVerifyBlock", json!(1)),
            ],
            S3,
        ),
        // Stage 3 without PQ_VERIFY, or with it activating later
        (vec![(S1, json!(10)), (S2, json!(20)), (S3, json!(30))], S3),
        (
            vec![
                (S1, json!(10)),
                (S2, json!(20)),
                (S3, json!(30)),
                ("pqVerifyBlock", json!(31)),
            ],
            S3,
        ),
    ];
    for (rows, key) in bad {
        let e = err_of(&with(&rows));
        assert!(!e.is_empty(), "{rows:?} accepted");
        if DEVNET {
            assert!(e.contains(key), "{rows:?}: {e}");
        }
    }
}

#[test]
fn stage_boundaries_are_exact() {
    let g = with(&[
        (S1, json!(10)),
        (S2, json!(20)),
        (S3, json!(30)),
        ("pqVerifyBlock", json!(5)),
    ]);
    if !DEVNET {
        assert!(!err_of(&g).is_empty());
        return;
    }
    let spec = load(&g).unwrap();
    use PqMigrationStage::*;
    let want = |n: u64| {
        if !DEVNET {
            Inactive
        } else if n >= 30 {
            Stage3EcdsaFreeze
        } else if n >= 20 {
            Stage2Hybrid
        } else if n >= 10 {
            Stage1Registration
        } else {
            Inactive
        }
    };
    for n in [0, 9, 10, 11, 19, 20, 21, 29, 30, 31, u64::MAX] {
        assert_eq!(spec.pq_migration_stage(n), want(n), "block {n}");
    }
    assert!(
        Inactive < Stage1Registration
            && Stage1Registration < Stage2Hybrid
            && Stage2Hybrid < Stage3EcdsaFreeze
    );
}

const S4: &str = "pqV05Stage4Block";
const REG: &str = "0x000000000000000000000000000000000000009b";

fn four(s4: Value) -> Value {
    with(&[
        (S1, json!(10)),
        (S2, json!(20)),
        (S3, json!(30)),
        (S4, s4),
        ("pqVerifyBlock", json!(1)),
    ])
}

#[test]
fn stage4_row_is_off_everywhere_by_default() {
    for net in Network::ALL {
        if net == Network::Qnet {
            // QNet is the v0.5 chain: its genesis config sets pqV05Stage4Block 8100 and its
            // genesis registry slot 0 carries deadline1Block 6300, read in a pq-devnet build only
            let want_stage4 = if DEVNET {
                ForkBlock::At(8100)
            } else {
                ForkBlock::Never
            };
            assert_eq!(net.spec().pq_v05_stage4_block, want_stage4, "{net:?}");
            let want = if DEVNET { 6300 } else { 0 };
            assert_eq!(net.spec().pq_v05_deadline1_block, want, "{net:?}");
            continue;
        }
        assert_eq!(net.spec().pq_v05_stage4_block, ForkBlock::Never, "{net:?}");
        assert_eq!(net.spec().pq_v05_deadline1_block, 0, "{net:?}");
    }
    assert_eq!(load(&base()).unwrap().pq_v05_stage4_block, ForkBlock::Never);
    let g = with(&[(S4, Value::Null)]);
    assert_eq!(load(&g).unwrap().pq_v05_stage4_block, ForkBlock::Never);
}

#[test]
fn stage4_row_loads_only_in_a_pq_devnet_build_and_orders_after_stage3() {
    let r = load(&four(json!(40)));
    assert_eq!(r.is_ok(), DEVNET, "{:?}", r.err());
    if DEVNET {
        let spec = r.unwrap();
        assert_eq!(spec.pq_v05_stage4_block, ForkBlock::At(40));
        let stages: Vec<_> = [0, 10, 20, 30, 39, 40, 41]
            .iter()
            .map(|&n| spec.pq_migration_stage(n))
            .collect();
        assert_eq!(
            stages,
            vec![
                PqMigrationStage::Inactive,
                PqMigrationStage::Stage1Registration,
                PqMigrationStage::Stage2Hybrid,
                PqMigrationStage::Stage3EcdsaFreeze,
                PqMigrationStage::Stage3EcdsaFreeze,
                PqMigrationStage::Stage4PurePq,
                PqMigrationStage::Stage4PurePq,
            ]
        );
        // equal blocks are allowed
        assert!(load(&four(json!(30))).is_ok());
        // before Stage 3 is refused
        let e = err_of(&four(json!(29)));
        assert!(e.contains(S4) && e.contains(S3), "{e}");
    } else {
        let e = err_of(&with(&[(S4, json!(40))]));
        assert!(e.contains(S4) && e.contains("no pq-devnet feature"), "{e}");
    }
    // without Stage 3, Stage 4 is refused
    let e = err_of(&with(&[(S1, json!(10)), (S2, json!(20)), (S4, json!(40))]));
    assert!(!e.is_empty());
    assert!(!err_of(&four(json!(0))).is_empty());
}

#[test]
fn stage4_row_is_refused_on_chain_ids_50_and_51_and_on_ethereum() {
    for id in [50u64, 51] {
        let mut g = base();
        g["config"]["chainId"] = json!(id);
        for v in [json!(10), Value::Null] {
            g["config"][S4] = v;
            let e = err_of(&g);
            assert!(
                e.contains(S4) && e.contains(&format!("chain id {id}")),
                "{e}"
            );
        }
    }
    let mut g: Value =
        serde_json::from_str(include_str!("../genesis/ethereum/mainnet.json")).unwrap();
    g["config"][S4] = json!(10);
    assert!(!err_of(&g).is_empty());
}

#[test]
fn deadline1_comes_from_the_genesis_registry_slot0_only_with_a_stage() {
    let mut g = with(&[(S1, json!(10))]);
    // epochLen 60, gapLen 30, freezeBlock 480, deadline1Block 720
    let word = "0x00000000000002d000000000000001e0000000000000001e000000000000003c";
    g["alloc"][REG] = json!({"balance": "0x0", "storage": {"0x00": word}});
    if DEVNET {
        let spec = load(&g).unwrap();
        assert_eq!(spec.pq_v05_deadline1_block, 720);
        assert!(!spec.is_after_pq_v05_deadline1(719));
        assert!(!spec.is_after_pq_v05_deadline1(720));
        assert!(spec.is_after_pq_v05_deadline1(721));
    } else {
        assert!(err_of(&g).contains("pq-devnet"));
    }
    // no stage scheduled: the slot is not read
    let mut g = base();
    g["alloc"][REG] = json!({"balance": "0x0", "storage": {"0x00": word}});
    assert_eq!(load(&g).unwrap().pq_v05_deadline1_block, 0);
    // stage but deadline 0: disabled at every height
    if DEVNET {
        let spec = load(&with(&[(S1, json!(10))])).unwrap();
        assert_eq!(spec.pq_v05_deadline1_block, 0);
        assert!(!spec.is_after_pq_v05_deadline1(u64::MAX));
    }
}

#[test]
fn stage2_makes_its_epochs_hybrid_and_legacy_row_still_works() {
    let epoch = load(&base()).unwrap().xdpos.epoch;
    let legacy = load(&base()).unwrap();
    for gap in [0, epoch, 10 * epoch] {
        assert_eq!(
            legacy.is_pq_consensus_gap(gap),
            legacy.pq_consensus_block.is_active(gap + legacy.xdpos.gap)
        );
        assert!(!legacy.is_pq_v05_pure_pq_gap(gap));
    }
    if !DEVNET {
        return;
    }
    let g = with(&[
        (S1, json!(900)),
        (S2, json!(1800)),
        (S3, json!(2700)),
        (S4, json!(3600)),
        ("pqVerifyBlock", json!(1)),
    ]);
    let spec = load(&g).unwrap();
    let gap = spec.xdpos.gap;
    // Stage 2 at 1800: a gap whose switch is below 1800 is not hybrid, from 1800 on it is
    assert!(!spec.is_pq_consensus_gap(1800 - gap - 1));
    assert!(spec.is_pq_consensus_gap(1800 - gap));
    assert!(!spec.is_pq_v05_pure_pq_gap(3600 - gap - 1));
    assert!(spec.is_pq_v05_pure_pq_gap(3600 - gap));
}
