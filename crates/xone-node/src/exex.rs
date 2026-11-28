//! Extension API (#1520, ADR-012): in-process extensions get chain notifications by block range,
//! hold pruning at the height they finished, catch up after a restart, and add RPC namespaces.
//!
//! - [`Notification`] / [`fold`]: what one import publication means to an extension.
//! - [`Manager`]: one bounded queue per extension. Import never waits; a full queue marks the
//!   extension behind, and it gets one catch-up range when it drains. Past `max_lag` blocks it is
//!   dropped and stops holding pruning. Finished heights and tip hashes persist in
//!   `<datadir>/exex-finished`, so a restarted extension replays from `finished + 1`, and a reorg
//!   while it was down arrives as [`Notification::Reorged`] from the last final block.
//! - [`RpcExtension`]: a namespace an embedding crate serves on the listeners that name it.

use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{
        mpsc::{sync_channel, Receiver, SyncSender, TrySendError},
        Arc, Mutex, PoisonError,
    },
};

use alloy_primitives::B256;

use crate::hooks::ChainEvent;

/// What an extension receives: block ranges with the tip hash, in chain order. A reorg is one
/// notification so an extension can undo and redo atomically.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notification {
    /// Blocks `from..=to` became canonical; `tip` is the hash of `to`.
    Committed { from: u64, to: u64, tip: B256 },
    /// Blocks `from..=to` left the canonical chain with nothing replacing them yet.
    Reverted { from: u64, to: u64 },
    /// `reverted` left the chain and `committed` replaced it.
    Reorged {
        reverted: (u64, u64),
        committed: (u64, u64),
        tip: B256,
    },
}

impl Notification {
    /// The highest block the notification leaves applied.
    pub fn top(&self) -> u64 {
        match self {
            Self::Committed { to, .. }
            | Self::Reorged {
                committed: (_, to), ..
            } => *to,
            Self::Reverted { from, .. } => from.saturating_sub(1),
        }
    }
}

/// Folds one publication of [`ChainEvent`]s (removed blocks first, then the new canonical ones,
/// as `hooks::notify` delivers them) into at most one notification.
pub fn fold(evs: &[ChainEvent<'_>]) -> Option<Notification> {
    let span = |it: &mut dyn Iterator<Item = u64>| {
        it.fold(None, |r: Option<(u64, u64)>, n| {
            Some(r.map_or((n, n), |(a, b)| (a.min(n), b.max(n))))
        })
    };
    let removed = span(&mut evs.iter().filter(|e| e.removed).map(|e| e.number));
    let added = span(&mut evs.iter().filter(|e| !e.removed).map(|e| e.number));
    let tip = evs
        .iter()
        .filter(|e| !e.removed)
        .max_by_key(|e| e.number)
        .map(|e| e.hash);
    match (removed, added, tip) {
        (Some(r), Some(c), Some(tip)) => Some(Notification::Reorged {
            reverted: r,
            committed: c,
            tip,
        }),
        (None, Some((from, to)), Some(tip)) => Some(Notification::Committed { from, to, tip }),
        (Some((from, to)), None, _) => Some(Notification::Reverted { from, to }),
        _ => None,
    }
}

/// The height each extension has finished. The lowest one is the prune limit: the node must keep
/// every block above it so a restarted extension can catch up (ADR-012 rule 2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FinishedHeights(BTreeMap<String, u64>);

impl FinishedHeights {
    /// Registers `id` at `height` (where it starts), keeping a higher height already recorded.
    pub fn register(&mut self, id: &str, height: u64) {
        let e = self.0.entry(id.to_owned()).or_insert(height);
        *e = (*e).max(height);
    }

    /// `id` finished `height`. A finished height never moves back, except by a reorg below it
    /// ([`Self::revert_to`]). Unknown ids are refused so a typo cannot hold pruning forever.
    pub fn finish(&mut self, id: &str, height: u64) -> Result<(), String> {
        let e = self
            .0
            .get_mut(id)
            .ok_or_else(|| format!("extension `{id}` is not registered"))?;
        *e = (*e).max(height);
        Ok(())
    }

    /// A reorg reverted every block above `height`: no extension can have finished above it.
    pub fn revert_to(&mut self, height: u64) {
        for h in self.0.values_mut() {
            *h = (*h).min(height);
        }
    }

    /// The highest block the node may prune: `None` (no limit) without extensions.
    pub fn prune_limit(&self) -> Option<u64> {
        self.0.values().copied().min()
    }

    /// Forgets `id` (dropped for lag, or unregistered): it no longer holds pruning.
    pub fn remove(&mut self, id: &str) -> Option<u64> {
        self.0.remove(id)
    }

    /// The finished height of `id`.
    pub fn get(&self, id: &str) -> Option<u64> {
        self.0.get(id).copied()
    }

    /// Where `id` resumes after a restart: the block after its finished height.
    pub fn resume_from(&self, id: &str) -> Option<u64> {
        self.0.get(id).map(|h| h.saturating_add(1))
    }

    /// One `id height` line per extension, sorted (the persisted form).
    pub fn encode(&self) -> String {
        self.0.iter().map(|(k, v)| format!("{k} {v}\n")).collect()
    }

    pub fn decode(s: &str) -> Result<Self, String> {
        let mut m = BTreeMap::new();
        for (i, line) in s.lines().enumerate().filter(|(_, l)| !l.trim().is_empty()) {
            let (id, h) = line
                .rsplit_once(' ')
                .ok_or_else(|| format!("line {}: want `id height`", i + 1))?;
            let h = h
                .parse::<u64>()
                .map_err(|e| format!("line {}: {e}", i + 1))?;
            if id.is_empty()
                || id.contains(char::is_whitespace)
                || m.insert(id.to_owned(), h).is_some()
            {
                return Err(format!("line {}: bad or repeated id `{id}`", i + 1));
            }
        }
        Ok(Self(m))
    }
}

/// Default `max_lag`: 64 epochs of 32 slots (ADR-012 rule 4).
pub const DEFAULT_MAX_LAG: u64 = 64 * 32;
/// Notifications queued per extension before it counts as behind.
pub const QUEUE: usize = 64;
const FILE: &str = "exex-finished";

struct Sub {
    tx: SyncSender<Notification>,
    /// Set while the queue is full: the lowest block reverted meanwhile (if any), so the catch-up
    /// says what to undo.
    behind: Option<Option<u64>>,
    /// The highest block of the last notification queued (what the extension may have applied).
    sent_to: u64,
}

#[derive(Default)]
struct Inner {
    heights: FinishedHeights,
    tips: BTreeMap<String, B256>,
    subs: BTreeMap<String, Sub>,
    head: (u64, B256),
}

/// The extensions of one node (ADR-012 rules 2-4). Cheap to share; every method takes `&self`.
pub struct Manager {
    inner: Mutex<Inner>,
    path: Option<PathBuf>,
    max_lag: u64,
}

/// What an extension holds: its queue and the way to report progress.
pub struct Handle {
    id: String,
    pub rx: Receiver<Notification>,
    mgr: Arc<Manager>,
}

impl Handle {
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The extension finished every block up to `height`, whose hash is `hash`: blocks at or
    /// below it may be pruned, and a restart resumes above it.
    pub fn finish(&self, height: u64, hash: B256) -> Result<(), String> {
        self.mgr.finish(&self.id, height, hash)
    }
}

impl Manager {
    /// `datadir` None keeps the ledger in memory (tests, `--dev`).
    pub fn open(datadir: Option<PathBuf>, max_lag: u64) -> Result<Self, String> {
        let path = datadir.map(|d| d.join(FILE));
        let mut inner = Inner::default();
        if let Some(p) = path.as_ref().filter(|p| p.exists()) {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            (inner.heights, inner.tips) =
                decode_ledger(&text).map_err(|e| format!("{}: {e}", p.display()))?;
        }
        Ok(Self {
            inner: Mutex::new(inner),
            path,
            max_lag,
        })
    }

    /// A ledger kept in memory only.
    pub fn in_memory(max_lag: u64) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            path: None,
            max_lag,
        }
    }

    /// Whether any extension is attached or has a finished height (else import skips the fold).
    pub fn active(&self) -> bool {
        let g = self.lock();
        !g.subs.is_empty() || !g.heights.0.is_empty()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The highest block import may prune (`None`: no extension holds it). An extension more than
    /// `max_lag` blocks behind the head (detached, or not attached since a restart) holds nothing.
    pub fn prune_limit(&self) -> Option<u64> {
        let g = self.lock();
        let floor = g.head.0.saturating_sub(self.max_lag);
        g.heights.0.values().copied().filter(|h| *h >= floor).min()
    }

    /// Attaches extension `id` at the node head `head`. `canonical(n)` is the stored canonical hash
    /// at `n`, and `final_number` the highest block that can no longer reorg. A new id starts at
    /// the head. A known id first gets the range it missed: `Committed` from `finished + 1`, or
    /// `Reorged` from `final_number + 1` when its last finished block is no longer canonical.
    pub fn register(
        self: &Arc<Self>,
        id: &str,
        head: (u64, B256),
        final_number: u64,
        canonical: impl Fn(u64) -> Option<B256>,
    ) -> Result<Handle, String> {
        if id.is_empty() || id.contains(char::is_whitespace) {
            return Err(format!("extension id `{id}` is empty or has a space"));
        }
        let (tx, rx) = sync_channel(QUEUE);
        let mut g = self.lock();
        if g.subs.contains_key(id) {
            return Err(format!("extension `{id}` is already attached"));
        }
        g.head = head;
        let first = match (g.heights.get(id), g.tips.get(id).copied()) {
            (Some(h), tip) if h < head.0 || tip.is_some_and(|t| canonical(h) != Some(t)) => {
                Some(catch_up(h, tip, head, final_number, &canonical))
            }
            (Some(_), _) => None,
            (None, _) => {
                g.heights.register(id, head.0);
                g.tips.insert(id.to_owned(), head.1);
                None
            }
        };
        let first =
            first.filter(|n| !matches!(n, Notification::Committed { from, to, .. } if from > to));
        let sent_to = first.as_ref().map_or(head.0, Notification::top);
        if let Some(n) = first {
            if let Notification::Reorged { reverted, .. } = &n {
                let h = reverted.0.saturating_sub(1);
                if let Some(e) = g.heights.0.get_mut(id) {
                    *e = (*e).min(h);
                }
            }
            tx.try_send(n).map_err(|e| e.to_string())?;
        }
        g.subs.insert(
            id.to_owned(),
            Sub {
                tx,
                behind: None,
                sent_to,
            },
        );
        drop(g);
        self.save()?;
        Ok(Handle {
            id: id.to_owned(),
            rx,
            mgr: self.clone(),
        })
    }

    fn finish(&self, id: &str, height: u64, hash: B256) -> Result<(), String> {
        {
            let mut g = self.lock();
            if height > g.head.0 {
                return Err(format!(
                    "extension `{id}` finished {height} above the head {}",
                    g.head.0
                ));
            }
            g.heights.finish(id, height)?;
            if g.heights.get(id) == Some(height) {
                g.tips.insert(id.to_owned(), hash);
            }
        }
        self.save()
    }

    /// One import publication (`hooks` order: a reorg's removed blocks, then the new ones). Never
    /// blocks: a full queue marks the extension behind, a disconnected or too-far one is dropped.
    pub fn publish(&self, evs: &[ChainEvent<'_>]) {
        let Some(n) = fold(evs) else {
            return;
        };
        let mut g = self.lock();
        match &n {
            Notification::Committed { to, tip, .. }
            | Notification::Reorged {
                committed: (_, to),
                tip,
                ..
            } => {
                g.head = (*to, *tip);
            }
            Notification::Reverted { from, .. } => {
                g.head = (from.saturating_sub(1), B256::ZERO);
            }
        }
        let reverted_from = match &n {
            Notification::Reverted { from, .. } => Some(*from),
            Notification::Reorged { reverted, .. } => Some(reverted.0),
            Notification::Committed { .. } => None,
        };
        if let Some(r) = reverted_from {
            g.heights.revert_to(r.saturating_sub(1));
        }
        let head = g.head;
        let mut gone = vec![];
        let Inner {
            heights,
            subs,
            tips,
            ..
        } = &mut *g;
        for (id, sub) in subs.iter_mut() {
            let finished = heights.get(id).unwrap_or(0);
            if head.0.saturating_sub(finished) > self.max_lag {
                eprintln!(
                    "exex: dropping `{id}`: finished {finished}, {} blocks behind the head (max {})",
                    head.0 - finished,
                    self.max_lag
                );
                gone.push(id.clone());
                continue;
            }
            let msg = match sub.behind {
                None => n.clone(),
                Some(low) => {
                    let low = match (low, reverted_from) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    sub.behind = Some(low);
                    behind_range(finished, sub.sent_to, low, head)
                }
            };
            let top = msg.top();
            match sub.tx.try_send(msg) {
                Ok(()) => {
                    sub.behind = None;
                    sub.sent_to = top;
                }
                Err(TrySendError::Full(_)) => {
                    if sub.behind.is_none() {
                        sub.behind = Some(reverted_from);
                    }
                }
                Err(TrySendError::Disconnected(_)) => gone.push(id.clone()),
            }
        }
        for id in &gone {
            subs.remove(id);
        }
        // dropped for lag: forgotten, so it holds nothing; a closed queue keeps its height for a
        // restart, and holds pruning only while within `max_lag`
        let lagged: Vec<String> = gone
            .iter()
            .filter(|id| head.0.saturating_sub(heights.get(id).unwrap_or(0)) > self.max_lag)
            .cloned()
            .collect();
        for id in &lagged {
            heights.remove(id);
            tips.remove(id);
        }
        let changed = reverted_from.is_some() || !gone.is_empty();
        drop(g);
        if changed {
            if let Err(e) = self.save() {
                eprintln!("exex: {e}");
            }
        }
    }

    /// Detaches `id` and stops it holding pruning (a dropped handle detaches at the next publish).
    pub fn unregister(&self, id: &str) -> Result<(), String> {
        {
            let mut g = self.lock();
            g.subs.remove(id);
            g.heights.remove(id);
            g.tips.remove(id);
        }
        self.save()
    }

    fn save(&self) -> Result<(), String> {
        let Some(p) = &self.path else {
            return Ok(());
        };
        let text = {
            let g = self.lock();
            encode_ledger(&g.heights, &g.tips)
        };
        let tmp = p.with_extension("tmp");
        std::fs::write(&tmp, text)
            .and_then(|()| std::fs::rename(&tmp, p))
            .map_err(|e| format!("{}: {e}", p.display()))
    }
}

/// The catch-up of an extension that finished `finished` (hash `tip`) for a node at `head`.
fn catch_up(
    finished: u64,
    tip: Option<B256>,
    head: (u64, B256),
    final_number: u64,
    canonical: &impl Fn(u64) -> Option<B256>,
) -> Notification {
    let moved = tip.is_some_and(|t| canonical(finished) != Some(t));
    if moved && finished > final_number {
        let from = final_number.saturating_add(1);
        Notification::Reorged {
            reverted: (from, finished),
            committed: (from, head.0),
            tip: head.1,
        }
    } else {
        Notification::Committed {
            from: finished.saturating_add(1),
            to: head.0,
            tip: head.1,
        }
    }
}

/// The single notification that replaces what a full queue missed. With a revert at `low` at or
/// below `sent_to` (the top block already queued to it): undo `low..=sent_to`, then redo from
/// the lower of `low` and `finished + 1`. Else the blocks from `finished + 1` to the head (at
/// least once: an extension skips a block it already applied).
fn behind_range(finished: u64, sent_to: u64, low: Option<u64>, head: (u64, B256)) -> Notification {
    match low.filter(|l| *l <= sent_to) {
        Some(l) => Notification::Reorged {
            reverted: (l, sent_to),
            committed: (l.min(finished.saturating_add(1)), head.0),
            tip: head.1,
        },
        None => Notification::Committed {
            from: finished.saturating_add(1),
            to: head.0,
            tip: head.1,
        },
    }
}

fn encode_ledger(h: &FinishedHeights, tips: &BTreeMap<String, B256>) -> String {
    h.0.iter()
        .map(|(id, n)| match tips.get(id) {
            Some(t) => format!("{id} {n} {t:#x}\n"),
            None => format!("{id} {n}\n"),
        })
        .collect()
}

fn decode_ledger(s: &str) -> Result<(FinishedHeights, BTreeMap<String, B256>), String> {
    let mut plain = String::new();
    let mut tips = BTreeMap::new();
    for line in s.lines() {
        let mut f = line.split_whitespace();
        match (f.next(), f.next(), f.next(), f.next()) {
            (Some(id), Some(n), tip, None) => {
                plain.push_str(&format!("{id} {n}\n"));
                if let Some(t) = tip {
                    let t: B256 = t.parse().map_err(|e| format!("tip of `{id}`: {e}"))?;
                    tips.insert(id.to_owned(), t);
                }
            }
            (None, ..) => {}
            _ => return Err(format!("bad line `{line}`")),
        }
    }
    Ok((FinishedHeights::decode(&plain)?, tips))
}

/// Registers the methods of one extension namespace on a registry (ADR-012 rule 5).
pub type RegisterFn = Arc<dyn Fn(&mut xone_rpc::server::Registry) + Send + Sync>;

/// An RPC namespace added by an embedding crate ([`crate::NodeBuilder::extend_rpc_modules`]). It
/// is served, with the same transport, policy and quotas as the built-in ones, on each listener
/// whose API list names it (`--http.api eth,myext`); never on the Engine API listener.
#[derive(Clone)]
pub struct RpcExtension {
    pub namespace: String,
    pub register: RegisterFn,
}

static RPC_EXTENSIONS: Mutex<Vec<RpcExtension>> = Mutex::new(Vec::new());

/// Whether `ns` is a built-in namespace (or `rpc` / `dev`), which an extension may not take.
pub fn is_builtin_namespace(ns: &str) -> bool {
    let l = ns.to_ascii_lowercase();
    l == "rpc" || l == "dev" || xone_rpc::policy::registry(&[l]).is_ok()
}

/// Checks and installs the extensions of this process. A clash with a built-in or another
/// extension namespace is refused, so the node does not start with a shadowed method.
pub fn install_rpc_extensions(v: Vec<RpcExtension>) -> Result<(), String> {
    let mut seen = std::collections::BTreeSet::new();
    for e in &v {
        let ns = e.namespace.to_ascii_lowercase();
        if ns.is_empty() || !ns.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(format!(
                "extension namespace `{}` is not alphanumeric",
                e.namespace
            ));
        }
        if is_builtin_namespace(&ns) {
            return Err(format!("extension namespace `{}` is built in", e.namespace));
        }
        if !seen.insert(ns) {
            return Err(format!(
                "extension namespace `{}` is added twice",
                e.namespace
            ));
        }
    }
    *RPC_EXTENSIONS
        .lock()
        .unwrap_or_else(PoisonError::into_inner) = v;
    Ok(())
}

/// Splits a listener API list into the built-in names and the installed extensions it names.
pub(crate) fn split_namespaces(api: &[String]) -> (Vec<String>, Vec<RpcExtension>) {
    let installed = RPC_EXTENSIONS
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let mut builtin = vec![];
    let mut ext = vec![];
    for ns in api {
        match installed
            .iter()
            .find(|e| e.namespace.eq_ignore_ascii_case(ns))
        {
            Some(e) => ext.push(e.clone()),
            None => builtin.push(ns.clone()),
        }
    }
    (builtin, ext)
}

/// Adds the methods of `ext` to `reg`. Each must be `<namespace>_<name>` and new to `reg`.
pub(crate) fn apply_rpc_extension(
    reg: &mut xone_rpc::server::Registry,
    ext: &RpcExtension,
) -> Result<(), String> {
    let mut own = xone_rpc::server::Registry::default();
    (ext.register)(&mut own);
    let prefix = format!("{}_", ext.namespace);
    for name in own.names() {
        if !name.starts_with(&prefix) {
            return Err(format!(
                "extension `{}` registers `{name}` outside its namespace",
                ext.namespace
            ));
        }
        if reg.get(name).is_some() {
            return Err(format!("extension method `{name}` is already served"));
        }
        if let Some(entry) = own.take(name) {
            reg.put(name, entry);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use xone_primitives::Header;

    fn ev(h: &Header, removed: bool) -> ChainEvent<'_> {
        ChainEvent {
            number: h.number,
            hash: B256::left_padding_from(&h.number.to_be_bytes()),
            header: h,
            transactions: &[],
            receipts: &[],
            removed,
        }
    }

    fn hdr(n: u64) -> Header {
        Header {
            number: n,
            ..Header::default()
        }
    }

    #[test]
    fn events_fold_into_commit_revert_and_reorg() {
        let (h5, h6, h7) = (hdr(5), hdr(6), hdr(7));
        let tip7 = B256::left_padding_from(&7u64.to_be_bytes());
        assert_eq!(fold(&[]), None);
        assert_eq!(
            fold(&[ev(&h5, false), ev(&h6, false), ev(&h7, false)]),
            Some(Notification::Committed {
                from: 5,
                to: 7,
                tip: tip7
            })
        );
        assert_eq!(
            fold(&[ev(&h7, true), ev(&h6, true)]),
            Some(Notification::Reverted { from: 6, to: 7 })
        );
        assert_eq!(
            fold(&[ev(&h7, true), ev(&h6, true), ev(&h6, false), ev(&h7, false)]),
            Some(Notification::Reorged {
                reverted: (6, 7),
                committed: (6, 7),
                tip: tip7
            })
        );
    }

    #[test]
    fn the_slowest_extension_holds_pruning_and_reorgs_pull_it_back() {
        let mut f = FinishedHeights::default();
        assert_eq!(f.prune_limit(), None);
        f.register("indexer", 100);
        f.register("rollup", 40);
        assert_eq!(f.prune_limit(), Some(40));
        f.finish("rollup", 90).unwrap();
        f.finish("rollup", 80).unwrap(); // never back
        assert_eq!(f.prune_limit(), Some(90));
        assert!(f.finish("typo", 1).is_err());
        f.revert_to(85);
        assert_eq!(f.prune_limit(), Some(85));
        assert_eq!(f.resume_from("indexer"), Some(86));
        assert_eq!(f.resume_from("nobody"), None);
    }

    #[test]
    fn finished_heights_survive_a_restart() {
        let mut f = FinishedHeights::default();
        f.register("b", 7);
        f.register("a", 3);
        let s = f.encode();
        assert_eq!(s, "a 3\nb 7\n");
        assert_eq!(FinishedHeights::decode(&s).unwrap(), f);
        for bad in ["a", "a x", "a 1\na 2", " 5", "a b 1"] {
            assert!(FinishedHeights::decode(bad).is_err(), "{bad:?}");
        }
    }

    fn h(n: u64) -> B256 {
        B256::left_padding_from(&n.to_be_bytes())
    }

    /// Imports blocks `from..=to` (ascending) into `m` as one publication.
    fn commit(m: &Manager, from: u64, to: u64) {
        let hs: Vec<Header> = (from..=to).map(hdr).collect();
        let evs: Vec<_> = hs.iter().map(|x| ev(x, false)).collect();
        m.publish(&evs);
    }

    fn revert(m: &Manager, from: u64, to: u64) {
        let hs: Vec<Header> = (from..=to).map(hdr).collect();
        let evs: Vec<_> = hs.iter().map(|x| ev(x, true)).collect();
        m.publish(&evs);
    }

    fn canon(n: u64) -> Option<B256> {
        Some(h(n))
    }

    #[test]
    fn live_ranges_arrive_and_the_finished_height_holds_pruning() {
        let m = Arc::new(Manager::in_memory(DEFAULT_MAX_LAG));
        assert!(!m.active());
        assert_eq!(m.prune_limit(), None);
        let x = m.register("idx", (10, h(10)), 0, canon).unwrap();
        assert!(m.active());
        assert!(m.register("idx", (10, h(10)), 0, canon).is_err());
        assert!(m.register("bad id", (10, h(10)), 0, canon).is_err());
        // a new extension starts at the head: nothing to replay, and it holds pruning there
        assert!(x.rx.try_recv().is_err());
        assert_eq!(m.prune_limit(), Some(10));
        commit(&m, 11, 13);
        assert_eq!(
            x.rx.try_recv().unwrap(),
            Notification::Committed {
                from: 11,
                to: 13,
                tip: h(13)
            }
        );
        assert_eq!(m.prune_limit(), Some(10));
        x.finish(12, h(12)).unwrap();
        assert_eq!(m.prune_limit(), Some(12));
        assert!(x.finish(99, h(99)).is_err(), "above the head");
        // a reorg below the finished height pulls it back
        revert(&m, 12, 13);
        assert_eq!(
            x.rx.try_recv().unwrap(),
            Notification::Reverted { from: 12, to: 13 }
        );
        assert_eq!(m.prune_limit(), Some(11));
        m.unregister("idx").unwrap();
        assert_eq!(m.prune_limit(), None);
    }

    #[test]
    fn a_full_queue_never_blocks_import_and_gets_one_catch_up_range() {
        let m = Arc::new(Manager::in_memory(DEFAULT_MAX_LAG));
        let x = m.register("slow", (0, h(0)), 0, canon).unwrap();
        let n = QUEUE as u64 + 20;
        for b in 1..=n {
            commit(&m, b, b); // would block here if publish waited on the queue
        }
        let got: Vec<_> = x.rx.try_iter().collect();
        assert_eq!(got.len(), QUEUE);
        assert_eq!(
            got[0],
            Notification::Committed {
                from: 1,
                to: 1,
                tip: h(1)
            }
        );
        // drained: the next publication is one range from the finished height to the head
        x.finish(QUEUE as u64, h(QUEUE as u64)).unwrap();
        commit(&m, n + 1, n + 1);
        assert_eq!(
            x.rx.try_recv().unwrap(),
            Notification::Committed {
                from: QUEUE as u64 + 1,
                to: n + 1,
                tip: h(n + 1)
            }
        );
        commit(&m, n + 2, n + 2);
        assert_eq!(
            x.rx.try_recv().unwrap(),
            Notification::Committed {
                from: n + 2,
                to: n + 2,
                tip: h(n + 2)
            }
        );
    }

    #[test]
    fn a_revert_while_behind_is_in_the_catch_up() {
        let m = Arc::new(Manager::in_memory(DEFAULT_MAX_LAG));
        let x = m.register("slow", (0, h(0)), 0, canon).unwrap();
        for b in 1..=QUEUE as u64 {
            commit(&m, b, b);
        }
        x.finish(40, h(40)).unwrap();
        commit(&m, 65, 65); // full: behind
        revert(&m, 30, 65); // reverts below the finished 40: pulled back to 29
        commit(&m, 30, 70);
        let _: Vec<_> = x.rx.try_iter().collect();
        commit(&m, 71, 71);
        // blocks up to 64 were queued: undo 30..=64, redo from 30 (finished pulled back to 29)
        assert_eq!(
            x.rx.try_recv().unwrap(),
            Notification::Reorged {
                reverted: (30, 64),
                committed: (30, 71),
                tip: h(71)
            }
        );
        assert_eq!(m.prune_limit(), Some(29));
    }

    #[test]
    fn an_extension_too_far_behind_is_dropped_and_holds_nothing() {
        let m = Arc::new(Manager::in_memory(8));
        let x = m.register("lazy", (0, h(0)), 0, canon).unwrap();
        commit(&m, 1, 8);
        assert_eq!(m.prune_limit(), Some(0));
        commit(&m, 9, 9);
        assert_eq!(m.prune_limit(), None);
        assert!(!m.active());
        let _: Vec<_> = x.rx.try_iter().collect();
        commit(&m, 10, 10);
        assert!(x.rx.try_recv().is_err(), "dropped: its queue closed");
    }

    #[test]
    fn a_restart_replays_from_the_finished_height_and_a_reorg_while_down_from_final() {
        let dir = std::env::temp_dir().join(format!("xone-exex-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        {
            let m = Arc::new(Manager::open(Some(dir.clone()), DEFAULT_MAX_LAG).unwrap());
            let x = m.register("idx", (100, h(100)), 0, canon).unwrap();
            commit(&m, 101, 120);
            x.finish(110, h(110)).unwrap();
        }
        // same chain after the restart: the blocks above 110
        let m = Arc::new(Manager::open(Some(dir.clone()), DEFAULT_MAX_LAG).unwrap());
        assert_eq!(m.prune_limit(), Some(110));
        let x = m.register("idx", (130, h(130)), 90, canon).unwrap();
        assert_eq!(
            x.rx.try_recv().unwrap(),
            Notification::Committed {
                from: 111,
                to: 130,
                tip: h(130)
            }
        );
        drop(x);
        m.unregister("idx").unwrap();
        // block 110 is no longer canonical: undo and redo from above the final block 90
        let m = Arc::new(Manager::open(Some(dir.clone()), DEFAULT_MAX_LAG).unwrap());
        assert_eq!(m.prune_limit(), None, "unregistered");
        let x = m.register("idx", (110, h(110)), 0, canon).unwrap();
        x.finish(110, h(110)).unwrap();
        drop((x, m));
        let m = Arc::new(Manager::open(Some(dir.clone()), DEFAULT_MAX_LAG).unwrap());
        let other =
            |n: u64| Some(B256::with_last_byte(u8::try_from(n % 251).unwrap_or(0)) ^ h(1 << 40));
        let x = m.register("idx", (130, h(130)), 90, other).unwrap();
        assert_eq!(
            x.rx.try_recv().unwrap(),
            Notification::Reorged {
                reverted: (91, 110),
                committed: (91, 130),
                tip: h(130)
            }
        );
        assert_eq!(m.prune_limit(), Some(90));
        // a damaged ledger is refused, not read as empty
        std::fs::write(dir.join(FILE), "idx ten\n").unwrap();
        assert!(Manager::open(Some(dir.clone()), DEFAULT_MAX_LAG).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ext(ns: &str, names: &'static [&'static str]) -> RpcExtension {
        RpcExtension {
            namespace: ns.into(),
            register: Arc::new(move |r: &mut xone_rpc::server::Registry| {
                for n in names {
                    r.add(n, xone_rpc::server::Cost::C0, |_, _| {
                        Ok(serde_json::json!("ok"))
                    });
                }
            }),
        }
    }

    #[test]
    fn rpc_extensions_take_new_namespaces_only() {
        for builtin in ["eth", "Debug", "engine", "rpc", "dev", "xdpos"] {
            assert!(
                install_rpc_extensions(vec![ext(builtin, &[])]).is_err(),
                "{builtin}"
            );
        }
        assert!(install_rpc_extensions(vec![ext("my-ns", &[])]).is_err());
        assert!(install_rpc_extensions(vec![ext("idx", &[]), ext("IDX", &[])]).is_err());

        let mut reg = xone_rpc::policy::registry(&["eth".to_owned()]).unwrap();
        apply_rpc_extension(&mut reg, &ext("idx", &["idx_status", "idx_get"])).unwrap();
        assert!(reg.get("idx_status").is_some() && reg.get("idx_get").is_some());
        // outside its namespace, or taking a served method: refused
        assert!(apply_rpc_extension(&mut reg, &ext("idx", &["eth_chainId"])).is_err());
        assert!(apply_rpc_extension(&mut reg, &ext("idy", &["idx_status"])).is_err());

        install_rpc_extensions(vec![ext("idx", &["idx_status"])]).unwrap();
        let api = ["eth", "IDX"].map(String::from);
        let (builtin, exts) = split_namespaces(&api);
        assert_eq!(builtin, vec!["eth".to_owned()]);
        assert_eq!(exts.len(), 1);
        install_rpc_extensions(vec![]).unwrap();
        assert!(split_namespaces(&api).1.is_empty());
    }
}
