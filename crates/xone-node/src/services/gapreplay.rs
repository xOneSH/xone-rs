//! #2868: the 0x88 candidate pool of a gap block without any state of that block. The pivot's 0x88
//! account (proven over snap/1 against the pivot's state root) is walked back block by block with
//! the events the 0x88 contract logged in between (receipts checked against each header's receipt
//! root). `XDCValidator.sol` changes `candidates` and `validatorsState[c].cap` only in `propose`
//! (`Propose`, pushes the candidate, adds the value), `vote` (`Vote`, adds), `unvote` (`Unvote`,
//! subtracts), `resign` (`Resign`) and `voteInvalidKYC` (`InvalidatedNode`); `withdraw` and
//! `uploadKYC` touch neither. The first three are undone exactly. The last two delete an array
//! element in place, which leaves no trace of where it was, so a window that holds one is refused
//! and the sync keeps its typed error. A log of 0x88 with any other topic is refused too.

use std::collections::BTreeMap;

use alloy_primitives::{keccak256, Address, Log, B256, U256};
use xone_state::system_contracts::{dyn_array_slot, mapping_slot, validator_0x88};

/// What [`undo`] took back.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Undone {
    pub proposals: usize,
    pub votes: usize,
    pub unvotes: usize,
    /// `Withdraw` and `UploadedKYC`: no effect on the pool.
    pub other: usize,
}

fn topic(sig: &str) -> B256 {
    keccak256(sig.as_bytes())
}

fn get(slots: &BTreeMap<B256, U256>, slot: U256) -> U256 {
    slots
        .get(&keccak256(slot.to_be_bytes::<32>()))
        .copied()
        .unwrap_or_default()
}

fn set(slots: &mut BTreeMap<B256, U256>, slot: U256, v: U256) {
    let k = keccak256(slot.to_be_bytes::<32>());
    if v.is_zero() {
        slots.remove(&k);
    } else {
        slots.insert(k, v);
    }
}

fn cap_slot(c: Address) -> U256 {
    mapping_slot(c.into_word(), validator_0x88::VALIDATORS_STATE).wrapping_add(U256::from(1))
}

/// `(address, address, uint256)` of a non-indexed event.
fn three(data: &[u8]) -> Result<(Address, Address, U256), String> {
    if data.len() != 96 {
        return Err(format!("event data of {} bytes, 96 expected", data.len()));
    }
    let word = |i: usize| B256::from_slice(&data[i * 32..i * 32 + 32]);
    Ok((
        Address::from_word(word(0)),
        Address::from_word(word(1)),
        U256::from_be_bytes(word(2).0),
    ))
}

/// Undo, on the 0x88 storage `slots` (keyed by the hash of the slot, as snap/1 serves them), the
/// logs given newest first. Logs of other contracts are skipped.
pub fn undo<'a>(
    slots: &mut BTreeMap<B256, U256>,
    newest_first: impl IntoIterator<Item = &'a Log>,
) -> Result<Undone, String> {
    let (vote, unvote, propose) = (
        topic("Vote(address,address,uint256)"),
        topic("Unvote(address,address,uint256)"),
        topic("Propose(address,address,uint256)"),
    );
    let (resign, invalidated) = (
        topic("Resign(address,address)"),
        topic("InvalidatedNode(address,address[])"),
    );
    let harmless = [
        topic("Withdraw(address,uint256,uint256)"),
        topic("UploadedKYC(address,string)"),
    ];
    let mut u = Undone::default();
    for log in newest_first {
        if log.address != validator_0x88::ADDRESS {
            continue;
        }
        let t = log.data.topics().first().copied().unwrap_or_default();
        let data = &log.data.data;
        if t == vote || t == unvote {
            let (_, c, v) = three(data)?;
            let s = cap_slot(c);
            let cap = get(slots, s);
            let old = if t == vote {
                u.votes += 1;
                cap.checked_sub(v)
            } else {
                u.unvotes += 1;
                cap.checked_add(v)
            }
            .ok_or_else(|| format!("the cap {cap} of {c} cannot be taken back by {v}"))?;
            set(slots, s, old);
        } else if t == propose {
            let (_, c, v) = three(data)?;
            let arr = U256::from(validator_0x88::CANDIDATES);
            let n = get(slots, arr).saturating_to::<u64>();
            let last = n
                .checked_sub(1)
                .ok_or("a Propose with no candidate in the array")?;
            let at = dyn_array_slot(arr, last, 1);
            let top = Address::from_word(B256::from(get(slots, at).to_be_bytes::<32>()));
            if top != c {
                return Err(format!(
                    "a Propose of {c} whose candidate is not the last of the array ({top})"
                ));
            }
            set(slots, at, U256::ZERO);
            set(slots, arr, U256::from(last));
            let s = cap_slot(c);
            let cap = get(slots, s);
            let old = cap
                .checked_sub(v)
                .ok_or_else(|| format!("the cap {cap} of {c} is below its proposal {v}"))?;
            set(slots, s, old);
            u.proposals += 1;
        } else if t == resign || t == invalidated {
            return Err(
                "a Resign or InvalidatedNode deletes a candidate in place, which cannot be undone"
                    .into(),
            );
        } else if harmless.contains(&t) {
            u.other += 1;
        } else {
            return Err(format!("a 0x88 log with an unknown topic {t}"));
        }
    }
    Ok(u)
}

/// Whether a pool agrees with an epoch-switch header it feeds: the seated masternodes are the first
/// of the pool once the penalties are taken out (`calcMasternodes`). Compared as sets.
pub fn agrees(pool: &[Address], masternodes: &[Address], penalties: &[Address]) -> bool {
    let left: Vec<Address> = pool
        .iter()
        .filter(|a| !penalties.contains(a))
        .copied()
        .collect();
    if left.len() < masternodes.len() {
        return false;
    }
    let mut a = left[..masternodes.len()].to_vec();
    let mut b = masternodes.to_vec();
    a.sort();
    b.sort();
    a == b
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]
    use super::*;
    use alloy_primitives::{Bytes, LogData};

    fn who(i: u8) -> Address {
        Address::repeat_byte(i)
    }

    fn state(cands: &[(Address, u64)]) -> BTreeMap<B256, U256> {
        let mut s = BTreeMap::new();
        let arr = U256::from(validator_0x88::CANDIDATES);
        set(&mut s, arr, U256::from(cands.len()));
        for (i, (c, cap)) in cands.iter().enumerate() {
            set(
                &mut s,
                dyn_array_slot(arr, i as u64, 1),
                U256::from_be_bytes(c.into_word().0),
            );
            set(&mut s, cap_slot(*c), U256::from(*cap));
        }
        s
    }

    fn log(sig: &str, data: Vec<u8>) -> Log {
        Log {
            address: validator_0x88::ADDRESS,
            data: LogData::new_unchecked(vec![topic(sig)], Bytes::from(data)),
        }
    }

    fn ev(sig: &str, who_: Address, c: Address, v: u64) -> Log {
        let mut d = who_.into_word().to_vec();
        d.extend_from_slice(c.into_word().as_slice());
        d.extend_from_slice(&U256::from(v).to_be_bytes::<32>());
        log(sig, d)
    }

    #[test]
    fn proposals_votes_and_unvotes_are_taken_back_to_the_older_state() {
        let old = state(&[(who(1), 50), (who(2), 50), (who(3), 70)]);
        // the newer state: who(4) proposed with 50, who(2) got 30 more, who(3) lost 20
        let new = state(&[(who(1), 50), (who(2), 80), (who(3), 50), (who(4), 50)]);
        let logs = [
            ev("Vote(address,address,uint256)", who(9), who(2), 30),
            ev("Propose(address,address,uint256)", who(8), who(4), 50),
            log("Withdraw(address,uint256,uint256)", vec![0; 96]),
            ev("Unvote(address,address,uint256)", who(9), who(3), 20),
        ];
        let mut s = new;
        let u = undo(&mut s, logs.iter().rev()).unwrap();
        assert_eq!(s, old);
        assert_eq!(
            u,
            Undone {
                proposals: 1,
                votes: 1,
                unvotes: 1,
                other: 1
            }
        );
    }

    #[test]
    fn a_resign_an_unknown_topic_or_a_foreign_proposal_is_refused() {
        let s0 = state(&[(who(1), 50), (who(2), 50)]);
        let mut d = who(1).into_word().to_vec();
        d.extend_from_slice(who(2).into_word().as_slice());
        for l in [
            log("Resign(address,address)", d),
            log("Something(uint256)", vec![0; 32]),
            ev("Propose(address,address,uint256)", who(8), who(1), 50),
            ev("Vote(address,address,uint256)", who(8), who(1), 51),
        ] {
            let mut s = s0.clone();
            assert!(undo(&mut s, [&l]).is_err(), "{l:?}");
        }
        // another contract's log is not 0x88's
        let mut other = ev("Vote(address,address,uint256)", who(8), who(1), 51);
        other.address = who(7);
        let mut s = s0.clone();
        assert_eq!(undo(&mut s, [&other]).unwrap(), Undone::default());
        assert_eq!(s, s0);
    }

    #[test]
    fn a_pool_agrees_with_a_switch_when_its_first_unpenalized_are_seated() {
        let pool = [who(1), who(2), who(3), who(4)];
        assert!(agrees(&pool, &[who(3), who(1)], &[who(2)]));
        assert!(!agrees(&pool, &[who(4), who(1)], &[who(2)]));
        assert!(!agrees(
            &pool,
            &[who(1), who(2), who(3), who(4), who(5)],
            &[]
        ));
    }
}
