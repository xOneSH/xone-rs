//! Four real producer workers, each on its own store, on the `private-latest` profile. They seal
//! the V1 blocks in turn up to the checkpoint at 900, whose M2 list the producer builds from the 0x90
//! state, and then switch to V2: 901 is the first V2 block and 902 carries its QC. Every block reaches
//! the other three stores through `Core::import`, the path of a peer's block. There are no peers: the
//! keys come from public dev seeds, the votes are signed by the test with the masternodes' own keys, and
//! the clock is the shared `--dev` clock, moved by the test.

use std::sync::mpsc::SyncSender;

use xone_primitives::{Domain, Vote};

use super::harness_tests::{info_of, store_root};
use super::*;
use crate::devctl::DevControl;

const PERIOD: u64 = 2;
const MASTERNODES: usize = 4;
const MAX_TICKS: usize = 400;
/// The last block of the run: past Amsterdam (1750) and the first V2 epoch switch (1800).
const LAST: u64 = 1810;
/// The last block of the PQ run: past the first hybrid epoch switch (2700, at the latest about 3600).
#[cfg(feature = "pq-devnet")]
const PQ_LAST: u64 = 2720;
/// Blocks that carry a transfer of the dev account, across Amsterdam.
const TX_BLOCKS: std::ops::RangeInclusive<u64> = 1745..=1755;

/// Where this harness puts its four datadirs. Each store syncs every block to the device, so on a busy
/// disk one run waits about 865 s idle. `/dev/shm` or the user runtime dir, when one has `need`
/// bytes free; else the shared [`store_root`]. A run peaks at about 262 MiB (V2 to 1810); the shared
/// root asks 2 GiB, which a loaded host's `/dev/shm` often lacks.
fn data_root(need: u64) -> PathBuf {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    let cands: Vec<PathBuf> = [Some(PathBuf::from("/dev/shm")), runtime]
        .into_iter()
        .flatten()
        .collect();
    let free =
        |p: &Path| rustix::fs::statvfs(p).map_or(0, |v| v.f_bavail.saturating_mul(v.f_frsize));
    pick_root(&cands, need, free).unwrap_or_else(store_root)
}

/// The first of `cands` with at least `need` bytes free by `free` and a writable directory.
fn pick_root(cands: &[PathBuf], need: u64, free: impl Fn(&Path) -> u64) -> Option<PathBuf> {
    cands
        .iter()
        .find(|p| {
            let probe = p.join(format!("xone-v1probe-{}", std::process::id()));
            free(p) >= need
                && std::fs::create_dir(&probe).is_ok()
                && std::fs::remove_dir(&probe).is_ok()
        })
        .cloned()
}

/// An EIP-155 transfer of 1 wei from the funded dev account at `price` wei a gas.
fn transfer(nonce: u64, price: u128) -> Vec<u8> {
    use alloy_rlp::Encodable;
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(crate::dev::DEV_ACCOUNT_KEY)
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let chain = crate::dev::CHAIN_ID;
    let fields = |v: u64, r: alloy_primitives::U256, s: alloy_primitives::U256| {
        let mut p = vec![];
        nonce.encode(&mut p);
        price.encode(&mut p);
        21_000u64.encode(&mut p);
        Address::repeat_byte(0x77).encode(&mut p);
        alloy_primitives::U256::from(1).encode(&mut p);
        alloy_primitives::Bytes::new().encode(&mut p);
        v.encode(&mut p);
        r.encode(&mut p);
        s.encode(&mut p);
        let mut out = vec![];
        alloy_rlp::Header {
            list: true,
            payload_length: p.len(),
        }
        .encode(&mut out);
        out.extend_from_slice(&p);
        out
    };
    let zero = alloy_primitives::U256::ZERO;
    let digest = alloy_primitives::keccak256(fields(chain, zero, zero));
    let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
        secp256k1::Message::from_digest(digest.0),
        &key,
    );
    let (id, rs) = sig.serialize_compact();
    fields(
        35 + 2 * chain + u64::from(u8::from(id)),
        alloy_primitives::U256::from_be_slice(&rs[..32]),
        alloy_primitives::U256::from_be_slice(&rs[32..]),
    )
}

fn seed(i: usize) -> String {
    format!("private-latest-masternode-{i}")
}

/// The ML-DSA-65 seed of masternode `i` and role `r` (0 seal, 1 vote, 2 timeout), for the PQ run.
#[cfg(feature = "pq-devnet")]
fn pq_seed(i: usize, r: usize) -> [u8; 32] {
    [u8::try_from(3 * i + r + 1).unwrap(); 32]
}

struct Node {
    w: Box<Worker>,
    key: LocalSigner,
    bft_tx: SyncSender<(PeerId, BftMessage)>,
    /// The ML-DSA-65 vote key of the PQ run, which the test signs this masternode's votes with.
    #[cfg(feature = "pq-devnet")]
    pq_vote: Option<xone_consensus::v2::hybrid::PqKey>,
}

struct Net {
    dir: PathBuf,
    nodes: Vec<Node>,
    dev: Arc<DevControl>,
    /// The V1 masternode list of the genesis, in its order.
    list: Vec<Address>,
}

impl Drop for Net {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Net {
    /// `pq`: the genesis has the PQ rows of `--pq` (`pqBlock` 1801, `pqConsensusBlock` 2700) and the
    /// registry holds every masternode's keys, which each worker's safety unit signs with.
    fn new(tag: &str, pq: bool) -> Self {
        let need = if pq { 450 << 20 } else { 300 << 20 };
        let dir = data_root(need).join(format!("xone-v1net-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let addrs: Vec<Address> = (0..MASTERNODES)
            .map(|i| LocalSigner::from_dev_seed(&seed(i)).unwrap().address())
            .collect();
        let (genesis, table) = if pq {
            pq_chain(&addrs)
        } else {
            crate::dev::chain_with(
                &addrs,
                PERIOD,
                crate::dev::CHAIN_ID,
                crate::dev::Upgrades::PrivateLatest,
            )
            .unwrap()
        };
        let genesis_json = genesis.clone();
        let json: serde_json::Value = serde_json::from_str(&genesis).unwrap();
        let extra = alloy_primitives::hex::decode(json["extraData"].as_str().unwrap()).unwrap();
        let list = xone_consensus::v1::checkpoint::masternodes_of(&extra).unwrap();
        let genesis = xone_chainspec::Genesis::from_json(&genesis).unwrap();
        // one clock for the four: a block sealed at the clock is not in the future of any store
        let dev = Arc::new(DevControl::default());
        dev.set_automine(false);
        let nodes = (0..MASTERNODES)
            .map(|i| {
                let mut spec = xone_chainspec::load_custom(&table).unwrap();
                if pq {
                    // as a node reads them: the PQ rows from the genesis file
                    spec.read_pq_rows_from_genesis(&genesis_json, &genesis)
                        .unwrap();
                    spec.check_pq_rows().unwrap();
                }
                let home = dir.join(format!("n{i}"));
                let core = Arc::new(Core::open(spec, &genesis, &home.join("xone"), 0).unwrap());
                let pool = Arc::new(PoolShared::new(core.clone()).unwrap());
                let peers = Peers::new(
                    xone_net::peers::Config::new("v1net", core.spec.chain_id, core.genesis),
                    secp256k1::SecretKey::from_secret_bytes([u8::try_from(i).unwrap() + 1; 32])
                        .unwrap(),
                )
                .0;
                let (bft_tx, bft_rx) = std::sync::mpsc::sync_channel(1024);
                let mut cfg = Config {
                    datadir: home,
                    ..Config::default()
                };
                // `--dev` on chain 1337: each worker is `solo` and needs no peer to call itself synced
                cfg.dev.enabled = true;
                let mut svc = ProducerService::new_standby(
                    &cfg,
                    core,
                    pool,
                    peers,
                    bft_rx,
                    Arc::new(Progress::default()),
                    GasTargets::new(30_000_000, None),
                    MiningCtl::new(None, crate::diskguard::ImportGate::default()),
                    BftPool::new(),
                )
                .unwrap()
                .with_dev(Some(dev.clone()));
                let Some(Runner::Standby(s)) = svc.runner.take() else {
                    panic!("a new producer is in standby")
                };
                let w = s
                    .into_active(
                        ProdSigner::Local(LocalSigner::from_dev_seed(&seed(i)).unwrap()),
                        None,
                        true,
                        0,
                        None,
                        None,
                    )
                    .map_err(|(_, e)| e)
                    .unwrap();
                #[cfg(feature = "pq-devnet")]
                let mut w = w;
                #[cfg(feature = "pq-devnet")]
                if pq {
                    use xone_consensus::v2::hybrid::{PqKey, PqKeys};
                    let k = |r| PqKey::from_seed(&pq_seed(i, r));
                    w.unit
                        .set_pq_keys(PqKeys::new(&w.spec, k(1), k(2), k(0)).unwrap());
                }
                Node {
                    w,
                    key: LocalSigner::from_dev_seed(&seed(i)).unwrap(),
                    bft_tx,
                    #[cfg(feature = "pq-devnet")]
                    pq_vote: pq
                        .then(|| xone_consensus::v2::hybrid::PqKey::from_seed(&pq_seed(i, 1))),
                }
            })
            .collect();
        Self {
            dir,
            nodes,
            dev,
            list,
        }
    }

    fn node_of(&self, a: Address) -> usize {
        self.nodes.iter().position(|n| n.w.me == a).unwrap()
    }

    fn head(&self, i: usize) -> (u64, B256) {
        self.nodes[i].w.core.head()
    }

    fn header(&self, i: usize) -> Header {
        self.nodes[i].w.core.hist.read().tip().header.clone()
    }

    /// Ticks node `i` until `done` holds; false when it did not within [`MAX_TICKS`].
    fn tick_until(&mut self, i: usize, mut done: impl FnMut(&Self) -> bool) -> bool {
        for _ in 0..MAX_TICKS {
            if done(self) {
                return true;
            }
            self.nodes[i].w.tick();
            if done(self) {
                return true;
            }
            thread::sleep(Duration::from_millis(2));
        }
        false
    }

    /// Node `i` seals block `n` on its head: one block asked for, the clock one period on.
    fn seal(&mut self, i: usize, n: u64) {
        self.dev.request(1);
        self.dev.increase_time(PERIOD);
        assert!(
            self.tick_until(i, |s| s.head(i).0 == n),
            "masternode {i} did not seal block {n} (head {})",
            self.head(i).0
        );
    }

    /// The leader of the round seals V2 block `n`: one block asked for, the clock one period on, every
    /// node ticked until one has it (the leader of an epoch-switch round comes from the next epoch's
    /// list). Returns that node; it must be the leader [`Self::leader`] names outside a switch round.
    fn seal_v2(&mut self, n: u64) -> usize {
        let round = self.nodes[0].w.bft.round();
        let named = self.node_of(self.leader(round));
        self.dev.request(1);
        self.dev.increase_time(PERIOD);
        for _ in 0..MAX_TICKS {
            for i in 0..MASTERNODES {
                self.nodes[i].w.tick();
                if self.head(i).0 == n {
                    let epoch = self.nodes[0].w.spec.xdpos.epoch;
                    assert!(
                        i == named || round.is_multiple_of(epoch),
                        "block {n} round {round} sealed by {i}, not the leader {named}"
                    );
                    return i;
                }
            }
            thread::sleep(Duration::from_millis(2));
        }
        panic!("no masternode sealed block {n} in round {round}");
    }

    /// The head of node `i` reaches the other stores as a peer's block, and each of them ticks once.
    fn spread(&mut self, i: usize) {
        let h = self.header(i);
        let (n, hash) = (h.number, h.hash());
        let body = self.nodes[i].w.core.body(n, hash).unwrap();
        for j in (0..MASTERNODES).filter(|j| *j != i) {
            let w = &mut self.nodes[j].w;
            let clock = w.clock();
            if let Err(e) = w.core.import(h.clone(), body.clone(), clock) {
                panic!("masternode {j} refused block {n} of masternode {i}: {e}");
            }
            assert_eq!(w.core.head(), (n, hash), "masternode {j} at block {n}");
            w.tick();
        }
        // the pool service resets every pool on a new head (`pool.rs` `head.changed()`); without it a
        // pool keeps the transactions the block carried and offers them again at a nonce the state
        // has passed, which the execution refuses
        for node in &self.nodes {
            node.w.pool.reset();
        }
    }

    /// The nonce of `who` in the head state of masternode `i`.
    fn nonce(&self, i: usize, who: Address) -> u64 {
        let w = &self.nodes[i].w;
        let (_, head) = w.core.head();
        let mut out = 0;
        let _ = w.core.chain.reader().with_state(head, &mut |s| {
            out = xone_state::StateRead::account(&Dyn(s), who).map_or(0, |a| a.nonce);
        });
        out
    }

    /// The masternode that leads `round` by the epoch of node 0's head.
    fn leader(&self, round: u64) -> Address {
        let w = &self.nodes[0].w;
        let h = w.core.hist.read();
        let e = HistChain(&h, &HashMap::new())
            .epoch_of_round(round)
            .unwrap();
        let n = e.masternodes.len() as u64;
        e.masternodes[usize::try_from(round % w.spec.xdpos.epoch % n).unwrap()]
    }

    /// Every other masternode's vote for `h`, on the BFT inbox of each node.
    fn votes_for(&self, h: &Header) {
        let info = info_of(h);
        let gap = {
            let w = &self.nodes[0].w;
            let hist = w.core.hist.read();
            HistChain(&hist, &w.side).epoch(&info.hash).unwrap().gap
        };
        let d = vote_digest(&info, gap);
        // a masternode whose key the registry holds for the epoch signs hybrid (`hybrid.rs`)
        #[cfg(feature = "pq-devnet")]
        let keys = {
            let w = &self.nodes[0].w;
            let h = w.core.hist.read();
            h.pq_keys(xone_primitives::pq_registry::Role::Vote, gap)
                .cloned()
                .unwrap_or_default()
        };
        for (k, to) in self.nodes.iter().enumerate() {
            for (m, from) in self.nodes.iter().enumerate().filter(|(m, _)| *m != k) {
                let sig = xone_primitives::Signer::sign(&from.key, Domain::VoteV2, &d).unwrap();
                #[cfg(feature = "pq-devnet")]
                let sig = match (&from.pq_vote, keys.contains_key(&from.w.me)) {
                    (Some(pq), true) => {
                        let msg = xone_consensus::v2::hybrid::message(
                            Domain::VoteV2,
                            &from.w.spec,
                            &xone_consensus::v2::cert::vote_payload(&info, gap),
                        );
                        let ec = xone_primitives::Signer::sign(
                            &from.key,
                            Domain::VoteV2,
                            &alloy_primitives::keccak256(&msg),
                        )
                        .unwrap();
                        xone_primitives::Signature {
                            algorithm: ec.algorithm,
                            bytes: [ec.bytes.as_ref(), &pq.sign(&msg).unwrap()].concat().into(),
                        }
                    }
                    _ => sig,
                };
                let v = Vote {
                    proposed_block_info: info.clone(),
                    signature: sig.bytes,
                    gap_number: gap,
                };
                let peer = PeerId::repeat_byte(u8::try_from(m).unwrap() + 1);
                to.bft_tx.send((peer, BftMessage::Vote(v))).unwrap();
            }
        }
    }

    fn agree(&self, n: u64) -> B256 {
        let want = self.head(0);
        assert_eq!(want.0, n);
        for i in 1..MASTERNODES {
            assert_eq!(self.head(i), want, "masternode {i} disagrees at block {n}");
        }
        want.1
    }
}

/// The genesis of the PQ run: `private-latest` with the `--pq` rows and the registry of every masternode's
/// keys, as `network init --pq` writes them.
#[cfg(feature = "pq-devnet")]
fn pq_chain(addrs: &[Address]) -> (String, String) {
    use xone_consensus::v2::hybrid::PqKey;
    use xone_primitives::pq_registry::{Role, PQ_ROLE_REGISTRY_ADDRESS};
    let mut keys = vec![];
    for (i, a) in addrs.iter().enumerate() {
        for (r, role) in [Role::Seal, Role::Vote, Role::Timeout]
            .into_iter()
            .enumerate()
        {
            keys.push((*a, role, PqKey::from_seed(&pq_seed(i, r)).public_key()));
        }
    }
    let mut extra = crate::dev::Fixture::default();
    extra.accounts.insert(
        PQ_ROLE_REGISTRY_ADDRESS,
        crate::netgen::pq_registry_account(&keys),
    );
    let (g, t) =
        crate::dev::chain_private_latest(addrs, PERIOD, crate::dev::CHAIN_ID, &extra).unwrap();
    let mut g: serde_json::Value = serde_json::from_str(&g).unwrap();
    g["config"][xone_chainspec::PQ_BLOCK_KEY] = serde_json::json!(crate::dev::PQ_BLOCK);
    g["config"][xone_chainspec::PQ_CONSENSUS_BLOCK_KEY] =
        serde_json::json!(crate::dev::PQ_CONSENSUS_BLOCK);
    (serde_json::to_string_pretty(&g).unwrap(), t)
}

#[cfg(not(feature = "pq-devnet"))]
fn pq_chain(_: &[Address]) -> (String, String) {
    unreachable!("the PQ run needs the pq-devnet feature")
}

/// A root short of room is skipped (the busy-disk run used the disk because `/dev/shm` had
/// 496 MiB free and the shared root wants 2 GiB).
#[test]
fn data_root_takes_the_first_directory_with_room() {
    let d = |s: &str| PathBuf::from(s);
    let tmp = std::env::temp_dir();
    let cands = [d("/nonexistent-v1-a"), tmp.clone(), d("/nonexistent-v1-b")];
    let free = |p: &Path| if p == tmp { 400 << 20 } else { 1 << 40 };
    // the first has room by `free` but is not writable; the second is writable with 400 MiB
    assert_eq!(pick_root(&cands, 300 << 20, free), Some(tmp.clone()));
    // none holds 500 MiB writable
    assert_eq!(pick_root(&cands, 500 << 20, free), None);
}

#[test]
fn four_masternodes_seal_v1_through_the_checkpoint_and_switch_to_v2() {
    run(false, LAST);
}

/// The run of [`four_masternodes_seal_v1_through_the_checkpoint_and_switch_to_v2`] with the `--pq` rows, on
/// to the first epoch switch at or after `pqConsensusBlock` 2700 and past it: from that epoch every vote is
/// hybrid, so every QC is. A switch round moved by a timeout could put that switch near 3600; the test
/// finds the first hybrid QC instead of assuming its block.
/// `cargo test -p xone-node --features pq-devnet --lib v1_harness -- --nocapture`
#[cfg(feature = "pq-devnet")]
#[test]
fn four_masternodes_reach_hybrid_qcs_after_the_pq_consensus_block() {
    use xone_consensus::v2::hybrid::HYBRID_SIG;
    let t = std::time::Instant::now();
    let (net, v2) = run(true, PQ_LAST);
    let sigs = |h: &Header| {
        h.extra_fields_v2()
            .unwrap()
            .quorum_cert
            .signatures
            .iter()
            .map(|s| s.len())
            .collect::<Vec<_>>()
    };
    let first = v2
        .iter()
        .position(|h| sigs(h).contains(&HYBRID_SIG))
        .expect("no hybrid QC");
    let at = v2[first].number;
    let spec = &net.nodes[0].w.spec;
    let parent = &v2[first - 1];
    // the QC of the first hybrid block certifies the first epoch switch at or after 2700
    assert!(
        at > crate::dev::PQ_CONSENSUS_BLOCK,
        "first hybrid QC at {at}"
    );
    assert!(
        epoch_switch::of_header_spec(spec, parent).is_ok_and(|(s, _)| s),
        "block {} is the first hybrid epoch switch",
        parent.number
    );
    for h in &v2[..first] {
        assert!(
            sigs(h).iter().all(|l| *l != HYBRID_SIG),
            "block {}",
            h.number
        );
    }
    for h in &v2[first..] {
        let s = sigs(h);
        assert!(
            !s.is_empty() && s.iter().all(|l| *l == HYBRID_SIG),
            "block {}",
            h.number
        );
    }
    println!(
        "first hybrid QC in block {at} (epoch switch {}), head {}, {:.1} s",
        parent.number,
        v2.last().unwrap().number,
        t.elapsed().as_secs_f64()
    );
}

/// V1 to the checkpoint at 900, V2 from 901 to `last`, with the transfers of [`TX_BLOCKS`].
fn run(pq: bool, last: u64) -> (Net, Vec<Header>) {
    let mut net = Net::new(if pq { "pq" } else { "switch" }, pq);
    let switch = net.nodes[0].w.switch_block();
    assert_eq!(switch, 900);
    let epoch = net.nodes[0].w.spec.xdpos.epoch;
    assert_eq!(switch % epoch, 0, "the switch is a checkpoint");
    // V1: the masternode after the parent's creator in the genesis list seals each block
    let mut creator: Option<Address> = None;
    for n in 1..=switch {
        let next = creator.map_or(0, |c| {
            (net.list.iter().position(|a| *a == c).unwrap() + 1) % net.list.len()
        });
        let i = net.node_of(net.list[next]);
        net.seal(i, n);
        net.spread(i);
        net.agree(n);
        // the in-turn creator carries the highest difficulty, the masternode count
        let h = net.header(i);
        assert_eq!(
            h.difficulty,
            alloy_primitives::U256::from(MASTERNODES),
            "block {n} sealed out of turn"
        );
        creator = Some(net.list[next]);
    }
    // blocks 1 to 4 ran Homestead, EIP-150, EIP-155/158 and Byzantium as they were switched on
    let spec = &net.nodes[0].w.spec;
    let on = |f: xone_chainspec::ForkBlock, n: u64| f.is_active(n);
    assert!(on(spec.homestead, 1) && !on(spec.eip150, 1) && on(spec.eip150, 2));
    assert!(!on(spec.eip155, 2) && on(spec.eip155, 3) && on(spec.eip158, 3));
    assert!(!on(spec.byzantium, 3) && on(spec.byzantium, 4));
    // the checkpoint carries the M2 list the producer built; the three other stores checked it on import
    let cp = net.header(0);
    assert_eq!(cp.number, switch);
    assert!(
        !cp.validators.is_empty(),
        "checkpoint {switch} has no M2 list"
    );
    assert_eq!(
        cp.validators.len(),
        MASTERNODES * 4,
        "one M2 index per masternode"
    );
    // V2: 901 opens the first V2 epoch and 902 carries its QC. The run goes on to the first V2 epoch
    // switch at round 900 (block 1800), whose reward walk names a switch of the first V2 epoch and needs
    // its standby pool (the earlier first-epoch standby-pool fix covers a V2 switch at block 0 only)
    for (i, node) in net.nodes.iter_mut().enumerate() {
        node.w.tick();
        assert!(
            node.w.bft.initialized(),
            "masternode {i} has no V2 machine at the switch"
        );
    }
    let mut v2 = Vec::new();
    let mut nonce = 0;
    for n in switch + 1..=last {
        // a transfer reaches every pool, as gossip would; the block of the leader must carry it
        // the XDC tier floor of the pool (the gas2500x row of the profile is active by now)
        let price = xone_builder::txpool::validate::min_gas_price(&net.nodes[0].w.spec, n - 1);
        let raw = TX_BLOCKS.contains(&n).then(|| transfer(nonce, price));
        if let Some(raw) = &raw {
            for node in &net.nodes {
                for r in node.w.pool.add_raws(&[raw.as_slice()]) {
                    if let Err(e) = r {
                        panic!("the pool refused the transfer for block {n}: {e}");
                    }
                }
            }
            nonce += 1;
        }
        let i = net.seal_v2(n);
        net.spread(i);
        let block = net.header(i);
        assert!(
            xone_consensus::v1::switch::is_v2_block(n, Some(switch)),
            "{n} is a V2 block"
        );
        let hash = net.agree(n);
        if let Some(raw) = &raw {
            let body = net.nodes[i].w.core.body(n, hash).unwrap();
            assert!(
                body.transactions
                    .iter()
                    .any(|t| t.as_ref() == raw.as_slice()),
                "block {n} lacks the transfer (Amsterdam at 1750: {})",
                net.nodes[0].w.spec.amsterdam.is_active(n)
            );
        }
        v2.push(block.clone());
        net.votes_for(&block);
        for k in 0..MASTERNODES {
            assert!(
                net.tick_until(k, |s| s.nodes[k]
                    .w
                    .bft
                    .highest_qc()
                    .proposed_block_info
                    .hash
                    == hash),
                "masternode {k} has no QC for block {n}"
            );
        }
    }
    let qc_of = |h: &Header| {
        h.extra_fields_v2()
            .unwrap()
            .quorum_cert
            .proposed_block_info
            .number
    };
    assert_eq!(
        qc_of(&v2[1]),
        switch + 1,
        "902 carries the QC of 901, the first V2 block"
    );
    let round = |h: &Header| h.extra_fields_v2().unwrap().round;
    for h in &v2[1..] {
        assert_eq!(
            qc_of(h),
            h.number - 1,
            "block {} certifies its parent",
            h.number
        );
    }
    assert!(
        net.nodes[0].w.spec.amsterdam.is_active(4500)
            && !net.nodes[0].w.spec.amsterdam.is_active(4499)
    );
    let b1800 = &v2[usize::try_from(2 * epoch - switch - 1).unwrap()];
    assert_eq!((b1800.number, round(b1800)), (2 * epoch, epoch));
    assert!(
        epoch_switch::of_header_spec(&net.nodes[0].w.spec, b1800).is_ok_and(|(s, _)| s),
        "block 1800 is the first V2 epoch switch after 901"
    );
    // every masternode's sign transactions (one per 15th block) made it into blocks, and every node
    // holds the same nonces at the head: the transfers across 1750 and the sign transactions
    let dev = crate::dev::DEV_ACCOUNT;
    for k in 0..MASTERNODES {
        let me = net.nodes[k].w.me;
        let signed = net.nonce(0, me);
        assert!(
            signed >= last / 15 / 2,
            "masternode {k}: {signed} sign transactions in blocks"
        );
        for j in 0..MASTERNODES {
            assert_eq!(
                net.nonce(j, me),
                signed,
                "masternode {j} on the nonce of {k}"
            );
            assert_eq!(
                net.nonce(j, dev),
                TX_BLOCKS.count() as u64,
                "masternode {j}: transfers"
            );
        }
    }
    (net, v2)
}
