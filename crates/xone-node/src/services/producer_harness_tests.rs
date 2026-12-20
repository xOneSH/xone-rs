//! A scripted-chain harness for the producer worker. One real [`Worker`] (the producer under test)
//! runs on a two-masternode V2 chain that starts at genesis. The other masternode is the test: it builds
//! and seals its blocks with its own safety record, signs its votes, and puts them on the worker's BFT
//! inbox. Nothing touches a network: there are no peers, and the keys come from public dev seeds. The
//! clock is the `--dev` clock, moved by the test.

use std::sync::mpsc::SyncSender;

use xone_primitives::{BlockInfo, Domain, QuorumCert, Vote};

use super::*;
use crate::devctl::DevControl;

/// The mine period of the scripted chain, in seconds.
const PERIOD: u64 = 2;
/// Ticks the harness gives the worker to reach a state before it gives up.
const MAX_TICKS: usize = 400;

/// The free space [`store_root`] asks of `/dev/shm`: room for several four-node runs of the suite at once
/// (one run of the V1-to-V2 test peaked at 262 MiB of datadirs on the build host).
const SHM_FREE: u64 = 2 << 30;

/// Where a multi-node harness puts its datadirs: `/dev/shm` when the host has it, else the temp dir.
/// A producer's store is durable, so each block of each store is synced to the device; on a host whose
/// disk is busy every sync waits for it, and a run of a thousand blocks waits for minutes. A sync on
/// tmpfs returns at once. The test is the same on either. A `/dev/shm` this user cannot write to, or
/// one with less than [`SHM_FREE`] available (a container's is often 64 MiB), is not used.
pub(super) fn store_root() -> PathBuf {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let shm = Path::new("/dev/shm");
    let roomy =
        rustix::fs::statvfs(shm).is_ok_and(|v| v.f_bavail.saturating_mul(v.f_frsize) >= SHM_FREE);
    let probe = shm.join(format!(
        "xone-harness-probe-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    if roomy && std::fs::create_dir(&probe).is_ok() && std::fs::remove_dir(&probe).is_ok() {
        shm.to_path_buf()
    } else {
        std::env::temp_dir()
    }
}

/// A peer id for the test's messages.
fn peer() -> PeerId {
    PeerId::repeat_byte(0x42)
}

pub(super) struct Scripted {
    dir: PathBuf,
    pub(super) w: Box<Worker>,
    dev: Arc<DevControl>,
    /// The other masternode: its key and its own safety record.
    other: LocalSigner,
    other_unit: Unit,
    bft_tx: SyncSender<(PeerId, BftMessage)>,
    /// The genesis file of the chain, for a second store on it.
    genesis_json: String,
}

impl Drop for Scripted {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl Scripted {
    pub(super) fn new(tag: &str) -> Self {
        Self::with_spec(tag, |_, _| {})
    }

    /// [`Self::new`] with `edit` applied to the chain spec before the store opens, as a custom genesis
    /// row would set it (the rows it changes must not be header fields); `edit` also reads the
    /// genesis file.
    pub(super) fn with_spec(
        tag: &str,
        edit: impl FnOnce(&mut xone_chainspec::ChainSpec, &str),
    ) -> Self {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "xone-scripted-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let me = LocalSigner::from_dev_seed("scripted-producer").unwrap();
        let other = LocalSigner::from_dev_seed("scripted-other").unwrap();
        let (genesis, table) = crate::dev::chain_with_v2(
            &[me.address(), other.address()],
            PERIOD,
            crate::dev::CHAIN_ID,
            crate::dev::Upgrades::Devnet,
        )
        .unwrap();
        let mut spec = xone_chainspec::load_custom(&table).unwrap();
        edit(&mut spec, genesis.as_str());
        let genesis_json = genesis;
        let genesis = xone_chainspec::Genesis::from_json(&genesis_json).unwrap();
        let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
        let pool = Arc::new(PoolShared::new(core.clone()).unwrap());
        let peers = Peers::new(
            xone_net::peers::Config::new("scripted", core.spec.chain_id, core.genesis),
            secp256k1::SecretKey::from_secret_bytes([1; 32]).unwrap(),
        )
        .0;
        let (bft_tx, bft_rx) = std::sync::mpsc::sync_channel(1024);
        let mut cfg = Config {
            datadir: dir.clone(),
            ..Config::default()
        };
        // `--dev` on chain 1337: the worker is `solo`, so it needs no peer to call itself synced
        cfg.dev.enabled = true;
        let dev = Arc::new(DevControl::default());
        // the worker builds only the blocks the test asks for (`turn`), whatever the wall clock does
        dev.set_automine(false);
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
            .into_active(ProdSigner::Local(me), None, true, 0, None, None)
            .map_err(|(_, e)| e)
            .unwrap();
        let (_, mut other_unit) = open_swap_unit(
            &dir.join("other"),
            ProdSigner::Local(LocalSigner::from_dev_seed("scripted-other").unwrap()),
            0,
        )
        .unwrap();
        other_unit.set_durability(Durability::Durable);
        let mut s = Self {
            dir,
            w,
            dev,
            other,
            other_unit,
            bft_tx,
            genesis_json,
        };
        // the first tick starts the BFT machine on the genesis QC
        s.w.tick();
        assert!(s.w.bft.initialized(), "the machine starts at genesis");
        s
    }

    pub(super) fn head(&self) -> (u64, B256) {
        self.w.core.head()
    }

    pub(super) fn head_header(&self) -> Header {
        self.w.core.hist.read().tip().header.clone()
    }

    pub(super) fn round(&self) -> u64 {
        self.w.bft.round()
    }

    pub(super) fn highest_qc(&self) -> BlockInfo {
        self.w.bft.highest_qc().proposed_block_info.clone()
    }

    /// The worker's own key.
    pub(super) fn me(&self) -> Address {
        self.w.me
    }

    /// The masternode that leads `round`, by the epoch of the head.
    pub(super) fn leader(&self, round: u64) -> Address {
        let h = self.w.core.hist.read();
        let e = HistChain(&h, &HashMap::new())
            .epoch_of_round(round)
            .unwrap();
        let n = e.masternodes.len() as u64;
        e.masternodes[usize::try_from(round % self.w.spec.xdpos.epoch % n).unwrap()]
    }

    /// Moves the producer clock on by `secs`.
    pub(super) fn advance(&self, secs: u64) {
        self.dev.increase_time(secs);
    }

    /// Lets the worker build one block at its next turn, one mine period on.
    pub(super) fn turn(&self) {
        self.dev.request(1);
        self.advance(PERIOD);
    }

    /// One worker tick.
    pub(super) fn tick(&mut self) {
        self.w.tick();
    }

    /// Ticks until `done` holds; false when it did not within [`MAX_TICKS`].
    pub(super) fn tick_until(&mut self, mut done: impl FnMut(&Self) -> bool) -> bool {
        for _ in 0..MAX_TICKS {
            if done(self) {
                return true;
            }
            self.w.tick();
            if done(self) {
                return true;
            }
            thread::sleep(Duration::from_millis(2));
        }
        false
    }

    /// The gap number a vote for `hash` carries.
    fn gap_of(&self, hash: B256) -> u64 {
        let h = self.w.core.hist.read();
        HistChain(&h, &self.w.side).epoch(&hash).unwrap().gap
    }

    /// The other masternode's vote for `info`, put on the worker's BFT inbox.
    pub(super) fn other_votes(&self, info: &BlockInfo, gap: u64) {
        let d = vote_digest(info, gap);
        let sig = xone_primitives::Signer::sign(&self.other, Domain::VoteV2, &d).unwrap();
        let v = Vote {
            proposed_block_info: info.clone(),
            signature: sig.bytes,
            gap_number: gap,
        };
        self.bft_tx.send((peer(), BftMessage::Vote(v))).unwrap();
    }

    /// The other masternode's timeout of `round`, put on the worker's BFT inbox.
    pub(super) fn other_times_out(&self, round: u64, gap: u64) {
        let d = timeout_digest(round, gap);
        let sig = xone_primitives::Signer::sign(&self.other, Domain::TimeoutV2, &d).unwrap();
        let t = xone_primitives::Timeout {
            round,
            signature: sig.bytes,
            gap_number: gap,
        };
        self.bft_tx.send((peer(), BftMessage::Timeout(t))).unwrap();
    }

    /// The worker's round timer runs out now (the machine set it; the test does not wait for it).
    pub(super) fn expire_timer(&mut self) {
        if let Some((token, _)) = self.w.timer {
            self.w.timer = Some((token, Instant::now()));
        }
    }

    /// The other masternode's vote for the held block `h`.
    pub(super) fn other_votes_for(&self, h: &Header) {
        let info = info_of(h);
        let gap = self.gap_of(info.hash);
        self.other_votes(&info, gap);
    }

    /// A block of the other masternode on `parent` at `round` with `qc`, executed on the worker's store and
    /// sealed with the other masternode's own record. Not imported.
    pub(super) fn other_builds(
        &mut self,
        parent: &Header,
        round: u64,
        qc: &QuorumCert,
    ) -> (Header, Body) {
        let w = &mut self.w;
        let number = parent.number + 1;
        let me = self.other.address();
        let skel = |switch| {
            seal_v2::prepare(&seal_v2::Prepare {
                parent,
                round,
                qc,
                me,
                gas_limit: gaslimit::gas_limit_with_floor(
                    &w.spec,
                    parent.gas_limit,
                    number,
                    w.gas.ceil(),
                    w.gas.floor(),
                ),
                base_fee: gaslimit::base_fee(&w.spec, number),
                time: timing::v2_block_time(parent.timestamp, PERIOD, w.clock()),
                switch,
            })
            .unwrap()
        };
        let h = skel(None);
        // the first V2 block is an epoch switch: it carries the masternodes, as the worker's own would
        let lists = {
            let hist = w.core.hist.read();
            let switch = epoch_switch::of_header_spec(&w.spec, &h).is_ok_and(|(s, _)| s);
            match hist.context(&h, parent, None) {
                Ok(Context::V2(c)) if switch => Some((c.masternodes.clone(), c.penalties.clone())),
                _ => None,
            }
        };
        let h = if lists.is_some() { skel(lists) } else { h };
        let body = Body::default();
        let out = w.execute_body(parent, &h, me, &body).unwrap().unwrap();
        let h = assemble(h, &Roots::from(&out));
        let bind_bal = w
            .spec
            .xdpos
            .v2
            .as_ref()
            .is_some_and(|v| v.is_bal_seal(number));
        let h = seal_v2::seal(h, round, &mut self.other_unit, bind_bal).unwrap();
        (h, body)
    }

    /// The block reaches the worker's store as a peer's block does (pushed, or fetched by hash).
    pub(super) fn deliver(&self, h: &Header, body: &Body) -> Outcome {
        self.w
            .core
            .import(h.clone(), body.clone(), self.w.clock())
            .unwrap()
    }

    /// One certified block on the head, built by the leader of the worker's round: the worker's own turn
    /// (the clock is moved one period on), or the other's block delivered to the worker. Both votes
    /// follow, so the round ends with the block's QC.
    pub(super) fn certified_block(&mut self) -> Header {
        let round = self.round();
        let parent = self.head_header();
        let block = if self.leader(round) == self.me() {
            self.turn();
            assert!(
                self.tick_until(|s| s.head().0 == parent.number + 1),
                "the worker did not build on {} in round {round}",
                parent.number
            );
            self.head_header()
        } else {
            let qc = self.w.bft.highest_qc().clone();
            self.advance(PERIOD);
            let (h, body) = self.other_builds(&parent, round, &qc);
            self.deliver(&h, &body);
            h
        };
        let hash = block.hash();
        self.other_votes_for(&block);
        assert!(
            self.tick_until(|s| s.highest_qc().hash == hash),
            "no QC for block {} round {round}",
            block.number
        );
        block
    }
}

pub(super) fn info_of(h: &Header) -> BlockInfo {
    BlockInfo {
        hash: h.hash(),
        round: h.extra_fields_v2().unwrap().round,
        number: h.number,
    }
}

/// How the sibling and the other masternode's vote for it reach the worker.
#[derive(Debug, Clone, Copy)]
enum Arrival {
    /// The block, then the vote.
    BlockFirst,
    /// The vote, then the block (a by-hash fetch after the vote named it).
    VoteFirst,
    /// The vote only: the block never comes.
    VoteOnly,
}

fn arrival() -> impl proptest::strategy::Strategy<Value = Arrival> {
    proptest::prop_oneof![
        proptest::strategy::Just(Arrival::BlockFirst),
        proptest::strategy::Just(Arrival::VoteFirst),
        proptest::strategy::Just(Arrival::VoteOnly),
    ]
}

// Net2040 round 915719: the worker's head H is certified in round r. The leader of round r + 1
// built its block S on H's parent instead (a sibling of H, with the parent's QC). The worker gets S and the
// leader's vote for S in either order, or the vote only, after `prefix` certified blocks and `idle` quiet
// ticks. When both votes make a QC on S, the worker makes S its head and builds the next block on S at its
// own turn. Without the block, the head stays H and no QC forms.
proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 12,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    })]
    #[test]
    fn a_qc_on_a_held_sibling_makes_it_the_head_for_the_next_turn(
        prefix in 1usize..6,
        idle in 0usize..4,
        how in arrival(),
    ) {
        let mut s = Scripted::new("sibling-qc");
        for _ in 0..prefix {
            s.certified_block();
        }
        // the worker must lead round r (its head H) and the other one r + 1 (the sibling S)
        if s.leader(s.round()) != s.me() {
            s.certified_block();
        }
        let parent = s.head_header();
        let r = s.round();
        let parent_qc = s.w.bft.highest_qc().clone();
        // S is built while H's parent is still the head: round r + 1, the parent's QC
        let (sib, sib_body) = s.other_builds(&parent, r + 1, &parent_qc);
        let held = s.certified_block();
        proptest::prop_assert_eq!(held.parent_hash, parent.hash());
        proptest::prop_assert_eq!(s.round(), r + 1);
        for _ in 0..idle {
            s.tick();
        }
        let sib_info = info_of(&sib);
        // the gap of S is the gap of its parent's epoch
        let gap = s.gap_of(parent.hash());
        match how {
            Arrival::BlockFirst => {
                proptest::prop_assert_eq!(format!("{:?}", s.deliver(&sib, &sib_body)), "Side");
                s.tick();
                s.other_votes(&sib_info, gap);
            }
            Arrival::VoteFirst => {
                s.other_votes(&sib_info, gap);
                s.tick();
                proptest::prop_assert_eq!(format!("{:?}", s.deliver(&sib, &sib_body)), "Side");
            }
            Arrival::VoteOnly => s.other_votes(&sib_info, gap),
        }
        if matches!(how, Arrival::VoteOnly) {
            for _ in 0..20 {
                s.tick();
            }
            proptest::prop_assert_eq!(s.head(), (held.number, held.hash()));
            proptest::prop_assert_ne!(s.highest_qc().hash, sib_info.hash);
            return Ok(());
        }
        proptest::prop_assert!(
            s.tick_until(|s| s.highest_qc().hash == sib_info.hash),
            "the worker's vote and the other's make a QC on the sibling"
        );
        // the worker leads round r + 2: the head must be S before that turn, and the turn builds on S
        proptest::prop_assert_eq!(s.leader(r + 2), s.me());
        proptest::prop_assert!(
            s.tick_until(|s| s.head() == (sib.number, sib_info.hash)),
            "the QC is on the held sibling {} but the head stays {:?}",
            sib_info.hash,
            s.head()
        );
        s.turn();
        proptest::prop_assert!(
            s.tick_until(|s| s.head().0 == sib.number + 1),
            "no block at the worker's turn after the sibling became the head"
        );
        let next = s.head_header();
        proptest::prop_assert_eq!(next.parent_hash, sib_info.hash);
        proptest::prop_assert_eq!(next.extra_fields_v2().unwrap().round, r + 2);
    }
}

// The other masternode's block H of round r gets no QC (its leader never votes), round r
// times out, and the worker leads round r + 1 with the highest QC on H's parent. The worker builds its block
// on that parent, not on H, executing it on the parent's state while H stays the head; the block is kept
// beside H and, once the other masternode votes for it, becomes the head. Any prefix, idle ticks, and either
// order of the two timeouts.
proptest::proptest! {
    #![proptest_config(proptest::prelude::ProptestConfig {
        cases: 12,
        failure_persistence: None,
        ..proptest::prelude::ProptestConfig::default()
    })]
    #[test]
    fn a_leader_after_an_uncertified_head_builds_on_the_highest_qc_parent(
        prefix in 1usize..6,
        idle in 0usize..4,
        other_first in proptest::prelude::any::<bool>(),
    ) {
        let mut s = Scripted::new("qc-parent");
        for _ in 0..prefix {
            s.certified_block();
        }
        // the other masternode must lead round r (its block H) and the worker r + 1
        if s.leader(s.round()) == s.me() {
            s.certified_block();
        }
        let parent = s.head_header();
        let r = s.round();
        let gap = s.gap_of(parent.hash());
        let qc = s.w.bft.highest_qc().clone();
        s.advance(PERIOD);
        let (head, body) = s.other_builds(&parent, r, &qc);
        proptest::prop_assert_eq!(format!("{:?}", s.deliver(&head, &body)), "Extended");
        for _ in 0..idle.max(1) {
            s.tick();
        }
        // round r ends with a TC, not a QC
        if other_first {
            s.other_times_out(r, gap);
            s.tick();
        }
        s.expire_timer();
        s.tick();
        if !other_first {
            s.other_times_out(r, gap);
        }
        proptest::prop_assert!(s.tick_until(|s| s.round() == r + 1), "round {} times out", r);
        proptest::prop_assert_eq!(s.highest_qc().hash, parent.hash());
        proptest::prop_assert_eq!(s.leader(r + 1), s.me());
        s.turn();
        let built = |s: &Scripted| {
            s.w.side
                .values()
                .find(|h| h.parent_hash == parent.hash() && h.hash() != head.hash())
                .cloned()
        };
        proptest::prop_assert!(
            s.tick_until(|s| built(s).is_some()),
            "the worker built no block on the highest-QC parent {} (head {:?})",
            parent.number,
            s.head()
        );
        let ours = built(&s).unwrap();
        proptest::prop_assert_eq!(ours.extra_fields_v2().unwrap().round, r + 1);
        proptest::prop_assert_eq!(s.head(), (head.number, head.hash()), "H stays the head");
        s.other_votes_for(&ours);
        proptest::prop_assert!(
            s.tick_until(|s| s.head() == (ours.number, ours.hash())),
            "the certified block on the QC parent is not the head"
        );
    }
}

// Every V2 block the worker seals raises `xone_built_blocks_total`.
#[test]
fn every_v2_block_the_worker_seals_raises_built_blocks() {
    let mut s = Scripted::new("built-blocks");
    let mut ours = 0;
    for _ in 0..6 {
        let b = s.certified_block();
        if b.coinbase == s.me() {
            ours += 1;
        }
    }
    assert!(ours >= 2, "the worker led {ours} of 6 rounds");
    assert_eq!(s.w.tallies.built_totals().blocks, ours);
}

/// Four real workers, one per masternode, on one store: a chain with V1 to block 900 and the V2
/// switch at 900 (`dev::chain_with_switch`). Each block is built by whichever worker's V1 turn it is.
struct FourV1 {
    dir: PathBuf,
    ws: Vec<Box<Worker>>,
    dev: Arc<DevControl>,
}

impl Drop for FourV1 {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

impl FourV1 {
    fn new(tag: &str) -> Self {
        Self::with_upgrades(tag, crate::dev::Upgrades::Devnet)
    }

    fn with_upgrades(tag: &str, upgrades: crate::dev::Upgrades) -> Self {
        let dir = store_root().join(format!("xone-four-v1-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let keys: Vec<LocalSigner> = (0..4)
            .map(|i| LocalSigner::from_dev_seed(&format!("four-v1-{i}")).unwrap())
            .collect();
        let addrs: Vec<Address> = keys.iter().map(LocalSigner::address).collect();
        let (genesis, table) =
            crate::dev::chain_with_switch(&addrs, PERIOD, crate::dev::CHAIN_ID, upgrades, 900)
                .unwrap();
        let spec = xone_chainspec::load_custom(&table).unwrap();
        let genesis = xone_chainspec::Genesis::from_json(&genesis).unwrap();
        let core = Arc::new(Core::open(spec, &genesis, &dir.join("xone"), 0).unwrap());
        let pool = Arc::new(PoolShared::new(core.clone()).unwrap());
        let dev = Arc::new(DevControl::default());
        dev.set_automine(false);
        let mut ws = vec![];
        for (i, k) in keys.into_iter().enumerate() {
            let peers = Peers::new(
                xone_net::peers::Config::new("four-v1", core.spec.chain_id, core.genesis),
                secp256k1::SecretKey::from_secret_bytes([u8::try_from(i).unwrap() + 1; 32])
                    .unwrap(),
            )
            .0;
            // the receiving end stays open: no message comes in, V1 has none
            let (_bft_tx, bft_rx) = std::sync::mpsc::sync_channel(1024);
            std::mem::forget(_bft_tx);
            let mut cfg = Config {
                datadir: dir.join(format!("w{i}")),
                ..Config::default()
            };
            cfg.dev.enabled = true;
            let mut svc = ProducerService::new_standby(
                &cfg,
                core.clone(),
                pool.clone(),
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
            ws.push(
                s.into_active(ProdSigner::Local(k), None, true, 0, None, None)
                    .map_err(|(_, e)| e)
                    .unwrap(),
            );
        }
        Self { dir, ws, dev }
    }

    fn head(&self) -> (u64, B256) {
        self.ws[0].core.head()
    }

    /// One more block: one mine period on, every worker ticks until one of them built it.
    fn next_block(&mut self) -> bool {
        let want = self.head().0 + 1;
        self.dev.request(1);
        self.dev.increase_time(PERIOD);
        for _ in 0..MAX_TICKS {
            for w in &mut self.ws {
                w.tick();
                if w.core.head().0 == want {
                    return true;
                }
            }
            thread::sleep(Duration::from_millis(1));
        }
        false
    }
}

/// Four masternodes take turns through the V1 blocks 1 to 899, seal the checkpoint 900 as V1 with the
/// M2 list import checks, and build block 901 as the first V2 block. On main every worker refused block 900.
#[test]
fn four_masternodes_produce_v1_to_the_switch_at_900_and_the_first_v2_block() {
    let mut f = FourV1::new("to-901");
    let mut creators = std::collections::BTreeSet::new();
    for n in 1..=901u64 {
        assert!(f.next_block(), "no worker built block {n}");
        let h = f.ws[0].core.hist.read();
        let t = h.tip();
        if n <= 900 {
            creators.insert(t.miner);
        }
        assert_eq!(t.header.number, n);
        assert_eq!(f.ws[0].spec.xdpos.is_v2(n), n == 901, "block {n}");
    }
    assert_eq!(creators.len(), 4, "every masternode sealed V1 blocks");
    let h = f.ws[0].core.hist.read();
    let cp = h.header_at(900).unwrap();
    assert_eq!(cp.validators.len(), 4 * 4, "one M2 token per masternode");
    assert!(h.tip().header.extra_fields_v2().is_ok(), "block 901 is V2");
}

/// Four masternodes on the `private-latest` schedule: blocks 1 to 4 under Homestead to Byzantium, every fork
/// row up to 900 (gas50x and tipXDCXMinerDisable on the V1 checkpoint 900), and block 901 as the first V2 block.
#[test]
fn four_masternodes_on_private_latest_produce_v1_to_900_and_the_first_v2_block() {
    let mut f = FourV1::with_upgrades("pl-901", crate::dev::Upgrades::PrivateLatest);
    assert!(f.ws[0].spec.homestead == xone_chainspec::ForkBlock::At(1));
    assert!(f.ws[0].spec.byzantium == xone_chainspec::ForkBlock::At(4));
    for n in 1..=901u64 {
        assert!(f.next_block(), "no worker built block {n}");
        assert_eq!(f.head().0, n);
        assert_eq!(f.ws[0].spec.xdpos.is_v2(n), n == 901, "block {n}");
    }
    let h = f.ws[0].core.hist.read();
    assert_eq!(h.header_at(900).unwrap().validators.len(), 4 * 4);
    assert!(h.tip().header.extra_fields_v2().is_ok(), "block 901 is V2");
}

/// The checkpoint M2 list of four masternodes is `m2::validators` of the parent's 0x90 state and passes
/// import's `verify_checkpoint_validators`; the one-masternode token the producer wrote before does not.
#[test]
fn a_four_masternode_checkpoint_carries_the_m2_list_import_checks() {
    let f = FourV1::new("m2");
    let w = &f.ws[0];
    let genesis = w.core.head().1;
    let mns: Vec<Address> = f.ws.iter().map(|w| w.me).collect();
    let got = w.v1_m2(genesis, &mns).unwrap();
    // no randomize transaction: every value decrypts to 0
    let want = xone_consensus::v1::m2::validators(&vec![(vec![], B256::ZERO); 4]);
    assert_eq!(got.as_ref(), want.as_slice());
    let mut extra = vec![0u8; 32];
    for a in &mns {
        extra.extend_from_slice(a.as_slice());
    }
    extra.extend([0u8; 65]);
    let header = |v: Bytes| Header {
        number: 900,
        extra_data: extra.clone().into(),
        validators: v,
        ..Header::default()
    };
    let mut checked = false;
    w.core
        .chain
        .reader()
        .with_state(genesis, &mut |s| {
            let s = Dyn(s);
            assert!(
                xone_executor::verify_checkpoint_validators(&w.spec, &s, &header(got.clone()))
                    .is_ok()
            );
            assert!(xone_executor::verify_checkpoint_validators(
                &w.spec,
                &s,
                &header(vec![0, 0, 0, b'0'].into())
            )
            .is_err());
            checked = true;
        })
        .unwrap();
    assert!(checked);
}

/// The M2 list of a V1 checkpoint is read from the parent state inside the retryable build step. A read
/// that fails (no state for the parent) is an error of that attempt only: nothing is sealed and the same head
/// builds the checkpoint on the next try, with the M2 list of the parent's 0x90 state. Before, the read ran in
/// the checkpoint lists, where a failure spent the slot, and `v1_build` never filled the list.
#[test]
fn a_failed_m2_state_read_at_the_v1_checkpoint_is_retried_on_the_same_head() {
    let mut f = FourV1::new("m2-retry");
    for n in 1..=899u64 {
        assert!(f.next_block(), "no worker built block {n}");
    }
    let parent = {
        let h = f.ws[0].core.hist.read();
        h.tip().header.clone()
    };
    assert_eq!(parent.number, 899);
    let mns: Vec<Address> = f.ws.iter().map(|w| w.me).collect();
    // the lists the tick passes: the validators are left for the build to fill
    let checkpoint = || seal_v1::Checkpoint {
        masternodes: mns.clone(),
        penalties: vec![],
        validators: Bytes::new(),
    };
    // a parent without state: the same header with another time has an unknown hash
    let mut unknown = parent.clone();
    unknown.timestamp += 1;
    assert_ne!(unknown.hash(), parent.hash());
    for w in &mut f.ws {
        let e = w
            .v1_build(&unknown, 4, 2, Some(checkpoint()))
            .expect_err("the M2 read has no state for the parent");
        assert!(!e.is_empty());
    }
    assert_eq!(f.head().0, 899, "the failed read sealed nothing");
    // the retry on the real head: whichever worker is in turn builds block 900
    f.dev.request(1);
    f.dev.increase_time(PERIOD);
    let mut built = false;
    for w in &mut f.ws {
        if w.v1_build(&parent, 4, 2, Some(checkpoint())).is_ok() {
            built = true;
            break;
        }
    }
    assert!(built, "no worker built the checkpoint on the retry");
    let h = f.ws[0].core.hist.read();
    let cp = h.header_at(900).expect("block 900 is imported");
    let want = xone_consensus::v1::m2::validators(&vec![(vec![], B256::ZERO); 4]);
    assert_eq!(cp.validators.as_ref(), want.as_slice());
}

/// A hegota-devnet-0 frame transaction (type 6) of the dev account on the scripted chain: a
/// secp256k1 proof frame by the account's key, VERIFY by default code (both scopes), and one call.
fn dev_frame_tx() -> Vec<u8> {
    use xone_evm::frame::{Frame, FrameTx, Mode, Profile, APPROVE_SCOPE};
    let key = secp256k1::SecretKey::from_secret_bytes(
        alloy_primitives::hex::decode(crate::dev::DEV_ACCOUNT_KEY)
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let frame = |mode, flags, to, gas, data: Vec<u8>| Frame {
        mode,
        flags,
        to,
        execution_gas: gas,
        state_gas: 0,
        value: alloy_primitives::U256::ZERO,
        data: data.into(),
    };
    let mut proof = crate::dev::DEV_ACCOUNT.into_word().to_vec();
    proof.extend_from_slice(&[0; 32 + 65]);
    let mut t = FrameTx {
        chain_id: crate::dev::CHAIN_ID,
        profile: Profile::Hegota0,
        nonce_keys: vec![],
        nonce_seq: 0,
        sender: crate::dev::DEV_ACCOUNT,
        frames: vec![
            frame(
                Mode::Proof,
                0,
                Some(xone_evm::frame_claim::SECP256K1_VERIFIER),
                // proof and VERIFY within the pool's MAX_VERIFY_GAS (100_000); the verifier takes 3_000
                40_000,
                proof,
            ),
            frame(Mode::Verify, APPROVE_SCOPE, None, 50_000, vec![]),
            frame(
                Mode::Default,
                0,
                Some(Address::repeat_byte(0x77)),
                30_000,
                vec![],
            ),
        ],
        // a total of 0.1 XDC and a 10 gwei tip
        max_fee: alloy_primitives::U256::from(10u64)
            .pow(alloy_primitives::U256::from(17))
            .to_be_bytes_trimmed_vec()
            .into(),
        max_priority_fee: alloy_primitives::U256::from(10_000_000_000u64)
            .to_be_bytes_trimmed_vec()
            .into(),
        blob_hashes: vec![],
    };
    let h = t.signature_hash();
    let sig = secp256k1::ecdsa::RecoverableSignature::sign_ecdsa_recoverable(
        secp256k1::Message::from_digest(h.0),
        &key,
    );
    let (id, rs) = sig.serialize_compact();
    let mut d = t.frames[0].data[..64].to_vec();
    d.push(u8::from(id));
    d.extend_from_slice(&rs);
    t.frames[0].data = d.into();
    assert_eq!(t.signature_hash(), h);
    t.encode()
}

/// An XDPoS 2.0 producer includes an EIP-8141 frame transaction on an XDC chain whose genesis
/// sets `bogotaTime`, and a second node on its own store imports the same blocks through
/// `Core::import` (a peer's block: header checks, execution, the state root of the header) and ends
/// on the same head. The second node serves the transaction under its one identifying hash, and its
/// receipt as `eth_getTransactionReceipt` writes it. Both fee rules.
#[test]
fn a_frame_tx_is_produced_on_xdpos_and_imported_by_a_second_node() {
    for burn in [false, true] {
        // `bogotaTime` one second after the genesis (signet.py `--bogota-in`), and the fee rule
        let mut s = Scripted::with_spec(&format!("frame-{burn}"), |spec, genesis| {
            let g: serde_json::Value = serde_json::from_str(genesis).unwrap();
            let t = g["timestamp"].as_str().unwrap().trim_start_matches("0x");
            let t = u64::from_str_radix(t, 16).unwrap();
            spec.eip7910 = xone_chainspec::eip7910::from_config(&serde_json::Map::from_iter([(
                "bogotaTime".to_string(),
                serde_json::Value::from(t + 1),
            )]));
            spec.frame_fee_burn = burn;
            // a typed tx enters an XDC pool only from the `eip1559` row (and Berlin, London); the dev
            // spec has none of them, a signet genesis (`private-latest`) has all three from early blocks
            spec.berlin = xone_chainspec::ForkBlock::At(0);
            spec.london = xone_chainspec::ForkBlock::At(0);
            spec.eip1559 = xone_chainspec::ForkBlock::At(0);
        });
        let spec = s.w.core.spec.clone();
        assert!(!spec.ethereum_rules && spec.is_bogota_at(1, u64::MAX));

        let mut blocks: Vec<(Header, Body)> = Vec::new();
        let keep = |s: &Scripted, h: &Header, blocks: &mut Vec<(Header, Body)>| {
            let body = s.w.core.body(h.number, h.hash()).expect("the block's body");
            blocks.push((h.clone(), body));
            // the pool service resets the pool on every new head; the harness has none
            s.w.pool.reset();
        };
        let first = s.certified_block();
        keep(&s, &first, &mut blocks);
        let raw = dev_frame_tx();
        let id = xone_executor::tx::tx_hash(&raw);
        assert_ne!(id, alloy_primitives::keccak256(&raw));
        let added = s.w.pool.add_raws(&[raw.as_slice()]).remove(0);
        assert_eq!(
            added,
            Ok(id),
            "the pool takes the frame tx under its identifying hash"
        );
        let mut carried = None;
        for _ in 0..6 {
            let h = s.certified_block();
            keep(&s, &h, &mut blocks);
            let body = &blocks.last().unwrap().1;
            if let Some(i) = body
                .transactions
                .iter()
                .position(|t| t.as_ref() == raw.as_slice())
            {
                assert_eq!(h.coinbase, s.me(), "only the worker's pool holds it");
                carried = Some((h, i));
                break;
            }
        }
        let (h, index) = carried.expect("the worker built a block with the frame tx");

        // node B: the same genesis and spec, its own store, every block as a peer's block
        let dir = store_root().join(format!("xone-frame-b-{burn}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let genesis = xone_chainspec::Genesis::from_json(&s.genesis_json).unwrap();
        let b = Core::open(spec.clone(), &genesis, &dir.join("xone"), 0).unwrap();
        for (bh, body) in &blocks {
            b.import(bh.clone(), body.clone(), s.w.clock())
                .unwrap_or_else(|e| panic!("node B refused block {}: {e}", bh.number));
            assert_eq!(
                b.head(),
                (bh.number, bh.hash()),
                "node B at block {}",
                bh.number
            );
        }
        assert_eq!(
            b.head(),
            s.head(),
            "both nodes on one head, so one state root"
        );

        // what node B's RPC serves: the lookup by the identifying hash, the stored bytes, the receipt
        let reader = b.chain.with_store(|st| st.reader());
        let at = u32::try_from(index).unwrap();
        assert_eq!(reader.tx(id).unwrap(), Some((h.number, at)));
        let stored = b.body(h.number, h.hash()).unwrap().transactions[index].clone();
        assert_eq!(stored.as_ref(), raw.as_slice());
        let tx = xone_rpc::json::tx_json(&stored, b.spec.chain_id, None).unwrap();
        assert_eq!(tx["hash"], serde_json::json!(format!("{id:#x}")));
        assert_eq!(tx["type"], serde_json::json!("0x6"));
        let receipts =
            xone_rpc::json::decode_receipts(&b.receipts(h.number, h.hash()).unwrap()).unwrap();
        let loc = xone_rpc::json::Loc {
            block: h.hash(),
            number: h.number,
            time: h.timestamp,
            index: u64::from(at),
            base_fee: h.base_fee,
            blob_base_fee: None,
        };
        let r = xone_rpc::json::receipt_json(&stored, &receipts, index, &loc, &b.spec).unwrap();
        assert_eq!(r["transactionHash"], serde_json::json!(format!("{id:#x}")));
        assert_eq!(r["type"], serde_json::json!("0x6"));
        assert_eq!(r["status"], serde_json::json!("0x1"));
        assert_eq!(
            r["payer"],
            serde_json::json!(format!("{:#x}", crate::dev::DEV_ACCOUNT))
        );
        drop(b);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
