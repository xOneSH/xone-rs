#![allow(clippy::unwrap_used, clippy::indexing_slicing)] // test code: a panic is the failure report
//! Roster replay on pinned mainnet gap snapshots.
//!
//! Each file in `tests/data/roster_replay` holds the `candidates` array of the 0x88 contract as read
//! at a gap block (zero slots included, in array order), each candidate's raw cap, and the penalties
//! and the validator list of the switch block header that used that gap. The rule under test is the
//! one mainnet runs today: drop the zero address, keep the array order, sort by raw cap with the
//! frozen reference sort, drop the penalised, take the first 108. The FULL ORDERED roster must equal
//! the header list, entry by entry: the order sets who proposes and when.
//!
//! Limit: the state read is not part of this test. The array and caps come from RPC reads, not from
//! this client's own state at the gap block.

use alloy_primitives::{Address, U256};
use xone_consensus::{v1::sort_by_stake_desc, v2::masternodes};

struct Pin {
    array: Vec<(Address, U256)>,
    penalties: Vec<Address>,
    header: Vec<Address>,
}

fn load(text: &str) -> Pin {
    let (mut array, mut penalties, mut header) = (Vec::new(), Vec::new(), Vec::new());
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split('\t').collect();
        match f[0] {
            "C" => {
                assert_eq!(
                    f[1].parse::<usize>().unwrap(),
                    array.len(),
                    "array index in order"
                );
                array.push((
                    f[2].parse().unwrap(),
                    U256::from_str_radix(f[3], 10).unwrap(),
                ));
            }
            "P" => penalties.push(f[1].parse().unwrap()),
            "V" => header.push(f[1].parse().unwrap()),
            "G" | "S" => {}
            other => panic!("unknown row {other}"),
        }
    }
    Pin {
        array,
        penalties,
        header,
    }
}

fn pool(pin: &Pin) -> Vec<(Address, U256)> {
    pin.array
        .iter()
        .filter(|(a, _)| !a.is_zero())
        .copied()
        .collect()
}

fn seated(
    mut pool: Vec<(Address, U256)>,
    pin: &Pin,
    sort: fn(&mut [(Address, U256)]),
) -> Vec<Address> {
    sort(&mut pool);
    let order: Vec<Address> = pool.into_iter().map(|(a, _)| a).collect();
    masternodes::calc(&order, &pin.penalties, 108)
}

const PINS: [(&str, &str, usize, usize); 5] = [
    // (name, file, array length, candidates tied at the cut). The first file also lists eleven
    // more pins that were read separately and gave the same input and the same header list.
    (
        "gap 110,238,750",
        include_str!("data/roster_replay/110238750.tsv"),
        677,
        41,
    ),
    (
        "gap 110,110,950",
        include_str!("data/roster_replay/110110950.tsv"),
        677,
        41,
    ),
    (
        "gap 109,938,150",
        include_str!("data/roster_replay/109938150.tsv"),
        677,
        42,
    ),
    (
        "gap 109,635,750",
        include_str!("data/roster_replay/109635750.tsv"),
        676,
        42,
    ),
    (
        "gap 108,944,550",
        include_str!("data/roster_replay/108944550.tsv"),
        663,
        271,
    ),
];

#[test]
fn full_ordered_roster_equals_the_switch_header() {
    for (name, text, len, _) in PINS {
        let pin = load(text);
        assert_eq!(pin.array.len(), len, "{name}: array length with zero slots");
        assert_eq!(pin.header.len(), 108, "{name}");
        assert_eq!(
            seated(pool(&pin), &pin, sort_by_stake_desc),
            pin.header,
            "{name}"
        );
    }
}

/// The test must bite: the two most likely wrong rules give another roster on these pins.
#[test]
fn a_stable_sort_or_a_compacting_filter_does_not_reproduce_it() {
    for (name, text, _, tied) in PINS {
        let pin = load(text);
        let cut = {
            let mut caps: Vec<U256> = pool(&pin)
                .iter()
                .filter(|(a, _)| !pin.penalties.contains(a))
                .map(|(_, c)| *c)
                .collect();
            caps.sort_by(|a, b| b.cmp(a));
            caps[107]
        };
        let at_cut = pool(&pin)
            .iter()
            .filter(|(a, c)| *c == cut && !pin.penalties.contains(a))
            .count();
        assert_eq!(at_cut, tied, "{name}: candidates tied at the cut");
        // Wrong rule 1: a stable sort (cap descending, ties in array order).
        let stable = seated(pool(&pin), &pin, |v| {
            v.sort_by_key(|a| std::cmp::Reverse(a.1))
        });
        assert_ne!(stable, pin.header, "{name}: a stable sort must not pass");
        // Wrong rule 2: zero slots removed by moving the last entry into the hole.
        let mut compact = pin.array.clone();
        let mut i = 0;
        while i < compact.len() {
            if compact[i].0.is_zero() {
                compact.swap_remove(i);
            } else {
                i += 1;
            }
        }
        let moved = seated(compact, &pin, sort_by_stake_desc);
        assert_ne!(
            moved, pin.header,
            "{name}: a filter that changes the array order must not pass"
        );
    }
}

/// A constructed case, small enough to work out by hand from the reference routine: six
/// candidates take the insertion-sort path, whose `>=` comparison puts a later equal cap before
/// an earlier one. Caps by index: 7, 5, 7, 7, 3, 7. Sorted indices: 5, 3, 2, 0, 1, 4. Index 2 is
/// penalised, so the removal is from the middle of a tie inside the seated set, and with four
/// seats index 1 is seated only because the cut comes after the removal.
#[test]
fn a_penalty_from_the_middle_of_a_tie_keeps_the_order_and_cuts_after_the_removal() {
    let addr = |i: u8| Address::repeat_byte(i + 1);
    let mut pool: Vec<(Address, U256)> = [7u64, 5, 7, 7, 3, 7]
        .iter()
        .zip(0u8..)
        .map(|(cap, i)| (addr(i), U256::from(*cap)))
        .collect();
    sort_by_stake_desc(&mut pool);
    let order: Vec<Address> = pool.into_iter().map(|(a, _)| a).collect();
    assert_eq!(order, [5, 3, 2, 0, 1, 4].map(addr));
    assert_eq!(
        masternodes::calc(&order, &[addr(2)], 4),
        [5, 3, 0, 1].map(addr)
    );
}
