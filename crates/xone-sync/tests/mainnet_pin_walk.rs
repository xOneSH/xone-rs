#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
//! The `--snap.pin-chain` walk (the walk `--snap.builtin-root` uses) over real XDC mainnet
//! headers across the penalty switch 97,695,855, where 81 masternodes were penalised and only 34
//! of the 108 of the list before are in the new list, so the old list cannot vouch for the new one:
//! the 0x88 pool of the gap block does. Fixtures: `tests/bootstrap/README.md`.

use std::collections::BTreeMap;
use std::io::Read;

use alloy_primitives::{Address, Bytes, B256, U256, U64};
use serde_json::Value;
use xone_chainspec::{ChainSpec, Network};
use xone_consensus::v2::gap_snapshot;
use xone_primitives::{BlockNonce, Header};
use xone_state::{system_contracts::validator_0x88, Account, StateRead};
use xone_sync::bootstrap::{walk_pins, AnchorError, PinChain, PinSource, PinWalk, Walked};

/// The epoch switch before the penalty switch: the pin of the walk.
const PIN: u64 = 97_695_301;
/// The penalty switch.
const PENALTY: u64 = 97_695_855;
/// The switch after it: its QC is the first one the new list signs.
const TOP: u64 = 97_696_107;

fn path(name: &str) -> String {
    format!(
        "{}/../../tests/bootstrap/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn de<T: serde::de::DeserializeOwned>(v: &Value, k: &str) -> T {
    serde_json::from_value(v[k].clone()).unwrap_or_else(|e| panic!("{k}: {e}"))
}

fn qty(v: &Value, k: &str) -> u64 {
    de::<U64>(v, k).to()
}

/// The RPC block object to a header, checked against the hash the endpoints reported.
fn header_from_json(v: &Value) -> Header {
    let h = Header {
        parent_hash: de(v, "parentHash"),
        uncle_hash: de(v, "sha3Uncles"),
        coinbase: de(v, "miner"),
        state_root: de(v, "stateRoot"),
        tx_root: de(v, "transactionsRoot"),
        receipt_root: de(v, "receiptsRoot"),
        bloom: de(v, "logsBloom"),
        difficulty: de(v, "difficulty"),
        number: qty(v, "number"),
        gas_limit: qty(v, "gasLimit"),
        gas_used: qty(v, "gasUsed"),
        timestamp: qty(v, "timestamp"),
        extra_data: de(v, "extraData"),
        mix_digest: de(v, "mixHash"),
        nonce: BlockNonce(de(v, "nonce")),
        validators: de(v, "validators"),
        validator: de(v, "validator"),
        penalties: de(v, "penalties"),
        base_fee: v.get("baseFeePerGas").map(|_| de(v, "baseFeePerGas")),
        layout: xone_primitives::HeaderLayout::Xdc,
        next_validators: Bytes::new(),
        ..Header::default()
    };
    let want: B256 = de(v, "hash");
    assert_eq!(h.hash(), want, "block {}", h.number);
    h
}

fn headers() -> Vec<Header> {
    let f = std::fs::File::open(path("mainnet-v2-97694550-97696107.jsonl.gz")).unwrap();
    let mut text = String::new();
    flate2::read::GzDecoder::new(f)
        .read_to_string(&mut text)
        .unwrap();
    text.lines()
        .map(|l| header_from_json(&serde_json::from_str(l).unwrap()))
        .collect()
}

/// The 0x88 slots of one gap block; a slot the fixture lacks fails the test (it would read as zero).
struct Slots(BTreeMap<B256, U256>);

impl StateRead for Slots {
    fn account(&self, _: Address) -> Option<Account> {
        None
    }
    fn storage(&self, a: Address, slot: B256) -> U256 {
        assert_eq!(a, validator_0x88::ADDRESS);
        *self
            .0
            .get(&slot)
            .unwrap_or_else(|| panic!("slot {slot} is not in the fixture"))
    }
}

fn pool_of(gap: u64) -> Vec<Address> {
    let text = std::fs::read_to_string(path(&format!("mainnet-0x88-{gap}.json"))).unwrap();
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["block"], gap);
    let slots: BTreeMap<B256, U256> = de(&v, "slots");
    gap_snapshot::build(&Slots(slots), gap).unwrap().candidates
}

/// Serves the fixture headers by hash and by number, and the pool of each gap block after checking
/// that the walk asks for it at the state root of that block's header.
struct Fixture {
    run: Vec<Header>,
    pools: BTreeMap<u64, Vec<Address>>,
}

impl Fixture {
    fn new() -> Self {
        let run = headers();
        let pools = [97_694_550, 97_695_450]
            .into_iter()
            .map(|g| (g, pool_of(g)))
            .collect();
        Self { run, pools }
    }
    fn at(&self, n: u64) -> &Header {
        let i = usize::try_from(n - self.run[0].number).unwrap();
        &self.run[i]
    }
    fn pin(&self, n: u64) -> (u64, B256) {
        (n, self.at(n).hash())
    }
    fn swap(&mut self, n: u64, h: Header) {
        let i = usize::try_from(n - self.run[0].number).unwrap();
        self.run[i] = h;
    }
}

impl PinSource for Fixture {
    type Err = String;
    fn by_hash(&mut self, hash: B256) -> Result<Vec<Header>, String> {
        Ok(self
            .run
            .iter()
            .filter(|h| h.hash() == hash)
            .cloned()
            .collect())
    }
    fn by_number(&mut self, from: u64, amount: u64) -> Result<Vec<Header>, String> {
        Ok(self
            .run
            .iter()
            .filter(|h| h.number >= from)
            .take(usize::try_from(amount).unwrap())
            .cloned()
            .collect())
    }
    fn pool(&mut self, gap: u64, root: B256) -> Result<Vec<Address>, String> {
        assert_eq!(root, self.at(gap).state_root, "pool asked at another root");
        self.pools
            .get(&gap)
            .cloned()
            .ok_or_else(|| format!("no pool fixture for gap block {gap}"))
    }
}

fn spec() -> ChainSpec {
    Network::Mainnet.spec()
}

fn addresses(b: &[u8]) -> Vec<Address> {
    b.chunks(20).map(Address::from_slice).collect()
}

/// The fixture is the chain the issue describes: switches at 97,695,810, 97,695,855 and 97,696,107
/// above the pin, and at 97,695,855 81 penalties and 34 of the 108 of the list before kept.
#[test]
fn the_fixture_is_the_penalty_switch_of_the_issue() {
    let f = Fixture::new();
    assert_eq!(f.run.first().unwrap().number, 97_694_550);
    assert_eq!(f.run.last().unwrap().number, TOP);
    let lists: Vec<u64> = f
        .run
        .iter()
        .filter(|h| !h.validators.is_empty())
        .map(|h| h.number)
        .collect();
    assert_eq!(lists, [PIN, 97_695_810, PENALTY, TOP]);
    let old = addresses(&f.at(97_695_810).validators);
    let new = addresses(&f.at(PENALTY).validators);
    assert_eq!((old.len(), new.len()), (108, 108));
    assert_eq!(addresses(&f.at(PENALTY).penalties).len(), 81);
    assert_eq!(new.iter().filter(|a| old.contains(a)).count(), 34);
    // the two gap blocks read the same pool (no 0x88 write between them)
    assert_eq!(f.pools[&97_694_550], f.pools[&97_695_450]);
}

/// The walk from the switch below the penalty switch crosses it (its list proven from the pool of
/// gap block 97,694,550) and reaches the next switch, whose QC the new list signs: three epochs.
#[test]
fn the_walk_crosses_the_penalty_switch_with_the_gap_pool_proof() {
    let spec = spec();
    let mut f = Fixture::new();
    let (pin, top) = (f.pin(PIN), f.pin(TOP));
    let r = walk_pins(&spec, &mut f, &[pin], top, 192);
    assert!(
        matches!(r, Ok(Some(Walked { pin: p, epochs: 3 })) if p == pin),
        "{r:?}"
    );
    // without the pool the penalty switch is refused: the old list does not vouch for it
    let mut c = PinChain::new(
        &spec,
        pin,
        &f.run[..=usize::try_from(PIN - 97_694_550).unwrap()],
    )
    .unwrap();
    for n in PIN + 1..PENALTY {
        c.push(f.at(n), |g, _| Ok(f.pools[&g].clone())).unwrap();
    }
    let e = c
        .push(f.at(PENALTY), |_, _| Err("no pool".into()))
        .unwrap_err();
    assert!(
        matches!(&e, AnchorError::PinChainList { number: PENALTY, why } if why.contains("no pool")),
        "{e}"
    );
}

/// A forged list at the penalty switch (one masternode swapped for a standby candidate), a pool
/// that does not seat the list, and a QC with too few signatures are each refused.
#[test]
fn a_tampered_list_pool_or_qc_at_the_penalty_switch_is_refused() {
    let spec = spec();
    let mut f = Fixture::new();
    let (pin, top) = (f.pin(PIN), f.pin(TOP));
    let peer = |r: &Result<Option<Walked>, PinWalk<String>>, want: &str| {
        assert!(
            matches!(r, Err(PinWalk::Peer(e)) if e.contains(want)),
            "{r:?}"
        );
    };

    // the list: one seat given to a pool candidate the list leaves out
    let mut h = f.at(PENALTY).clone();
    let list = addresses(&h.validators);
    let out = f.pools[&97_694_550]
        .iter()
        .find(|a| !list.contains(a))
        .copied()
        .unwrap();
    let mut forged = list.clone();
    forged[0] = out;
    h.validators = forged.iter().flat_map(|a| a.0).collect::<Vec<u8>>().into();
    f.swap(PENALTY, h);
    let forged = f.pin(PENALTY);
    let r = walk_pins(&spec, &mut f, &[pin], forged, 192);
    peer(&r, "epoch switch 97695855: lists 108 masternodes");

    // the pool: one candidate the penalty switch seats dropped, so the list the pool seats is not
    // the header's. 97,695,810 reads the same gap block, so the walk starts there and the first
    // switch it checks is the penalty switch.
    let mut f = Fixture::new();
    let before = addresses(&f.at(97_695_810).validators);
    let p = f.pools.get_mut(&97_694_550).unwrap();
    let only = p
        .iter()
        .position(|a| list.contains(a) && !before.contains(a))
        .unwrap();
    p.remove(only);
    let from = f.pin(97_695_810);
    let r = walk_pins(&spec, &mut f, &[from], top, 192);
    peer(&r, "epoch switch 97695855: lists 108 masternodes");

    // the QC: a third of its signatures, below the threshold of the list before
    let mut f = Fixture::new();
    let mut h = f.at(PENALTY).clone();
    let mut x = h.extra_fields_v2().unwrap();
    let keep = x.quorum_cert.signatures.len() / 3;
    x.quorum_cert.signatures.truncate(keep);
    h.extra_data = x.encode_extra().into();
    f.swap(PENALTY, h);
    let forged = f.pin(PENALTY);
    let r = walk_pins(&spec, &mut f, &[pin], forged, 192);
    peer(&r, "forged certificate");
}
