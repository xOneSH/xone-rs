//! `--rpc.send-policy <file>`: a send policy for guarded senders, checked in
//! `eth_sendRawTransaction` before the pool sees the transaction. Off by default; a sender that the
//! file does not list is not checked.
//!
//! One rule per line, `#` starts a comment:
//! `from <addr>` opens a guarded sender; the rules below it apply to that sender:
//! `to <addr> [max wei]` allows a destination (and caps the value per transaction),
//! `token <addr>` allows only an ERC-20/XRC-20 `transfer`, `transferFrom`, `approve` or
//! `increaseAllowance` call with no value to that contract, and only when the recipient or spender
//! is listed by `grant <addr>`; `grant` also allows an EIP-7702 delegate of the guarded account
//! (a revocation to the zero address needs no grant). A `to` rule for the same address wins over
//! `token`. `fee <max wei>` caps `gas * max fee` per transaction. `cap <max wei> <seconds>` caps
//! the sum of the value and that fee ceiling over a rolling window: a journal entry counts while
//! `now - time < seconds` and stops at equality. Contract creation is refused.
//! A sender with no `to` or `token` rule can send to nobody. A bad file is refused at start. The file is read again when its
//! contents change and on SIGHUP ([`SendPolicy::reload`]); while a reload fails, every guarded
//! sender of the last good file is refused. Accepted spends are appended to the journal so the
//! window survives a restart. `--rpc.send-policy.warn-only` logs a broken rule and still accepts
//! the transaction. An unusable file still refuses guarded senders.

use alloy_primitives::{Address, B256, U256};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{RwLock, RwLockReadGuard};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Copy, Debug)]
struct Cap {
    max: U256,
    secs: u64,
    line: usize,
}

#[derive(Clone, Copy, Debug)]
struct Entry {
    time: u64,
    amount: U256,
    hash: B256,
}

#[derive(Clone, Debug)]
struct Rule<T> {
    line: usize,
    value: T,
}

#[derive(Clone, Debug, Default)]
struct Guard {
    from_line: usize,
    to: HashMap<Address, Rule<Option<U256>>>,
    token: HashMap<Address, usize>,
    grant: HashSet<Address>,
    fee: Option<Rule<U256>>,
    cap: Option<Cap>,
}

/// The selectors of `transfer(address,uint256)`, `transferFrom(address,address,uint256)`,
/// `approve(address,uint256)` and `increaseAllowance(address,uint256)`, with the index of the
/// recipient or spender argument and the number of arguments.
const TOKEN_CALLS: [([u8; 4], usize, usize); 4] = [
    ([0xa9, 0x05, 0x9c, 0xbb], 0, 2),
    ([0x23, 0xb8, 0x72, 0xdd], 1, 3),
    ([0x09, 0x5e, 0xa7, 0xb3], 0, 2),
    ([0x39, 0x50, 0x93, 0x51], 0, 2),
];

/// The recipient or spender of a token call, or `None` when `data` is not exactly one of
/// [`TOKEN_CALLS`] with a clean address word.
fn token_party(data: &[u8]) -> Option<Address> {
    let (sel, args) = data.split_first_chunk::<4>()?;
    let (_, at, n) = TOKEN_CALLS.iter().find(|(s, _, _)| s == sel)?;
    if args.len() != n * 32 {
        return None;
    }
    let word = &args[at * 32..at * 32 + 32];
    word[..12]
        .iter()
        .all(|b| *b == 0)
        .then(|| Address::from_slice(&word[12..]))
}

#[derive(Debug, Default)]
struct State {
    guards: HashMap<Address, Guard>,
    /// The last reload error; while set, every guarded sender is refused (fail closed).
    broken: Option<String>,
    spends: HashMap<Address, Vec<Entry>>,
    journal: Option<PathBuf>,
    warn_only: bool,
}

#[derive(Debug, Default)]
pub struct SendPolicy(RwLock<State>);

impl SendPolicy {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut map: HashMap<Address, Guard> = HashMap::new();
        let mut cur: Option<Address> = None;
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let line_number = i + 1;
            let at = |m: &str| format!("line {line_number}: {m}");
            let w: Vec<&str> = line.split_whitespace().collect();
            let num = |s: &str| s.parse::<U256>().map_err(|_| at("not a wei amount"));
            let addr = |s: &str| s.parse::<Address>().map_err(|_| at("not an address"));
            if w[0] == "from" && w.len() == 2 {
                let a = addr(w[1])?;
                let guard = Guard {
                    from_line: line_number,
                    ..Guard::default()
                };
                if map.insert(a, guard).is_some() {
                    return Err(at("duplicate from"));
                }
                cur = Some(a);
                continue;
            }
            let g = cur
                .and_then(|a| map.get_mut(&a))
                .ok_or_else(|| at("rule before any from"))?;
            match (w[0], w.len()) {
                ("to", 2 | 3) => {
                    let max = w.get(2).map(|s| num(s)).transpose()?;
                    g.to.insert(
                        addr(w[1])?,
                        Rule {
                            line: line_number,
                            value: max,
                        },
                    );
                }
                ("token", 2) => {
                    g.token.insert(addr(w[1])?, line_number);
                }
                ("grant", 2) => {
                    g.grant.insert(addr(w[1])?);
                }
                ("fee", 2) => {
                    let fee = Rule {
                        line: line_number,
                        value: num(w[1])?,
                    };
                    if g.fee.replace(fee).is_some() {
                        return Err(at("duplicate fee"));
                    }
                }
                ("cap", 3) => {
                    if g.cap.is_some() {
                        return Err(at("duplicate cap"));
                    }
                    let secs: u64 = w[2]
                        .parse()
                        .map_err(|_| at("not a whole number of seconds"))?;
                    if secs == 0 {
                        return Err(at("cap period must be at least 1 second"));
                    }
                    g.cap = Some(Cap {
                        max: num(w[1])?,
                        secs,
                        line: line_number,
                    });
                }
                _ => return Err(at("unknown rule")),
            }
        }
        Ok(Self(RwLock::new(State {
            guards: map,
            broken: None,
            spends: HashMap::new(),
            journal: None,
            warn_only: false,
        })))
    }

    pub fn load(path: &Path) -> Result<Self, String> {
        Self::parse(&std::fs::read_to_string(path).map_err(|e| e.to_string())?)
    }

    /// Rules from `rules`, spends from `journal` (a missing journal is empty).
    pub fn open(rules: &Path, journal: &Path, warn_only: bool) -> Result<Self, String> {
        let policy = Self::load(rules)?;
        if let Some(parent) = journal.parent() {
            if !parent.as_os_str().is_empty() && !parent.is_dir() {
                return Err(format!(
                    "journal directory {} does not exist",
                    parent.display()
                ));
            }
        }
        let spends = read_journal(journal)?;
        let mut st = policy.0.write().unwrap_or_else(|e| e.into_inner());
        st.journal = Some(journal.to_path_buf());
        st.warn_only = warn_only;
        st.spends = spends;
        drop(st);
        Ok(policy)
    }

    /// `<rule-file>.journal` in the same directory.
    pub fn default_journal(rules: &Path) -> PathBuf {
        let mut name = rules
            .file_name()
            .map(std::ffi::OsStr::to_os_string)
            .unwrap_or_else(|| "send-policy".into());
        name.push(".journal");
        rules.with_file_name(name)
    }

    /// Content stamp of `path`. `None` when the file cannot be read. The reload watch compares
    /// successive stamps, so an atomic replace is picked up on the next look.
    pub fn file_stamp(path: &Path) -> Option<u64> {
        let bytes = std::fs::read(path).ok()?;
        let mut h = 0u64;
        for b in &bytes {
            h = h.wrapping_mul(16_777_619) ^ u64::from(*b);
        }
        Some(h)
    }

    /// Read `path` again and replace the rules; returns the number of guarded senders.
    /// On any error the guarded senders of the last good file are refused (fail closed) until a
    /// later reload succeeds; unlisted senders are not affected.
    pub fn reload(&self, path: &Path) -> Result<usize, String> {
        let next = Self::load(path);
        let mut cur = self.0.write().unwrap_or_else(|e| e.into_inner());
        match next {
            Ok(next) => {
                let next = next.0.into_inner().unwrap_or_else(|e| e.into_inner());
                cur.guards = next.guards;
                cur.broken = None;
                Ok(cur.guards.len())
            }
            Err(e) => {
                cur.broken = Some(e.clone());
                Err(e)
            }
        }
    }

    fn rules(&self) -> RwLockReadGuard<'_, State> {
        self.0.read().unwrap_or_else(|e| e.into_inner())
    }

    /// `Ok(None)` allows the transaction. `Ok(Some(msg))` is warn-only: the broken rule was logged
    /// and the transaction is still allowed. `Err` refuses it. `hash` is recorded once per window.
    #[allow(clippy::too_many_arguments)]
    pub fn check(
        &self,
        from: &Address,
        to: Option<&Address>,
        value: U256,
        gas: u64,
        max_fee: U256,
        data: &[u8],
        auths: &[(Option<Address>, Address)],
        hash: B256,
    ) -> Result<(), String> {
        self.check_at(from, to, value, gas, max_fee, data, auths, hash, now_secs())
            .map(|_| ())
    }

    #[allow(clippy::too_many_arguments)]
    fn check_at(
        &self,
        from: &Address,
        to: Option<&Address>,
        value: U256,
        gas: u64,
        max_fee: U256,
        data: &[u8],
        auths: &[(Option<Address>, Address)],
        hash: B256,
        now: u64,
    ) -> Result<Option<String>, String> {
        {
            let rules = self.rules();
            if !touches(&rules, from, auths) {
                return Ok(None);
            }
        }
        let mut st = self.0.write().unwrap_or_else(|e| e.into_inner());
        if !touches(&st, from, auths) {
            return Ok(None);
        }
        if let Some(e) = st.broken.clone() {
            let who = guarded_party(&st, from, auths).unwrap_or(*from);
            refused("unusable");
            return Err(format!(
                "send policy: rule file unusable since the last reload, guarded sender {who} refused: {e}"
            ));
        }
        let warn_only = st.warn_only;
        let journal = st.journal.clone();
        let g = st.guards.get(from).cloned();
        let mut violation = auth_violation(&st, auths);
        if violation.is_none() {
            if let Some(g) = &g {
                violation = rule_violation(g, to, value, gas, max_fee, data);
            }
        }
        if !warn_only {
            if let Some((k, v)) = &violation {
                refused(k);
                return Err(v.clone());
            }
        }
        if let Some(g) = g {
            if let Some(cap) = g.cap {
                let spend = value.saturating_add(U256::from(gas).saturating_mul(max_fee));
                let list = st.spends.entry(*from).or_default();
                list.retain(|e| now.saturating_sub(e.time) < cap.secs);
                let already = list.iter().any(|e| e.hash == hash);
                if !already {
                    let sum = list
                        .iter()
                        .fold(U256::ZERO, |acc, e| acc.saturating_add(e.amount));
                    if violation.is_none() && sum.saturating_add(spend) > cap.max {
                        violation = Some((
                            "cap",
                            format!(
                                "send policy: value plus fee ceiling above the `cap` limit (line {})",
                                cap.line
                            ),
                        ));
                    }
                    if violation.is_none() || warn_only {
                        if let Some(path) = &journal {
                            append_journal(path, from, now, spend, hash)?;
                        }
                        list.push(Entry {
                            time: now,
                            amount: spend,
                            hash,
                        });
                    }
                }
            }
        }
        if let Some((k, v)) = violation {
            refused(k);
            if warn_only {
                tracing::warn!(target: "rpc", "{v}");
                return Ok(Some(v));
            }
            return Err(v);
        }
        Ok(None)
    }
}

/// The rule kinds of `xone_rpc_send_policy_total{rule}`: a fixed label set.
pub const KINDS: [&str; 8] = [
    "unusable",
    "create",
    "destination",
    "value",
    "token",
    "grant",
    "fee",
    "cap",
];

/// Process-wide count of transactions that broke a rule, in [`KINDS`] order. Warn-only counts too.
pub static REFUSED: [AtomicU64; 8] = [const { AtomicU64::new(0) }; 8];

fn refused(kind: &str) {
    if let Some(i) = KINDS.iter().position(|k| *k == kind) {
        REFUSED[i].fetch_add(1, Ordering::Relaxed);
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn touches(rules: &State, from: &Address, auths: &[(Option<Address>, Address)]) -> bool {
    rules.guards.contains_key(from)
        || auths
            .iter()
            .any(|(a, _)| a.is_some_and(|a| rules.guards.contains_key(&a)))
}

fn guarded_party(
    rules: &State,
    from: &Address,
    auths: &[(Option<Address>, Address)],
) -> Option<Address> {
    if rules.guards.contains_key(from) {
        return Some(*from);
    }
    auths
        .iter()
        .find_map(|(a, _)| a.filter(|a| rules.guards.contains_key(a)))
}

/// A `grant` miss for an EIP-7702 authorization. A broken file is handled by the caller.
fn auth_violation(
    rules: &State,
    auths: &[(Option<Address>, Address)],
) -> Option<(&'static str, String)> {
    for (a, delegate) in auths {
        let Some((a, g)) = a.and_then(|a| rules.guards.get(&a).map(|g| (a, g))) else {
            continue;
        };
        if !delegate.is_zero() && !g.grant.contains(delegate) {
            return Some((
                "grant",
                format!(
                    "send policy: authorization by guarded sender {a} delegates to {delegate}, which has no `grant` rule (sender at line {})",
                    g.from_line
                ),
            ));
        }
    }
    None
}

fn rule_violation(
    g: &Guard,
    to: Option<&Address>,
    value: U256,
    gas: u64,
    max_fee: U256,
    data: &[u8],
) -> Option<(&'static str, String)> {
    let Some(to) = to else {
        return Some((
            "create",
            format!(
                "send policy: contract creation from a guarded sender (sender at line {})",
                g.from_line
            ),
        ));
    };
    if let Some(rule) = g.to.get(to) {
        if rule.value.is_some_and(|max| value > max) {
            return Some((
                "value",
                format!(
                    "send policy: value above the `to {to}` limit (line {})",
                    rule.line
                ),
            ));
        }
    } else if let Some(line) = g.token.get(to) {
        if !value.is_zero() {
            return Some((
                "token",
                format!("send policy: value sent to `token {to}` (line {line})"),
            ));
        }
        let Some(party) = token_party(data) else {
            return Some((
                "token",
                format!(
                    "send policy: call to `token {to}` is not transfer, transferFrom, approve or increaseAllowance (line {line})"
                ),
            ));
        };
        if !g.grant.contains(&party) {
            return Some((
                "grant",
                format!("send policy: token recipient or spender {party} has no `grant` rule (token at line {line})"),
            ));
        }
    } else {
        return Some((
            "destination",
            format!(
                "send policy: destination {to} has no `to` or `token` rule (sender at line {})",
                g.from_line
            ),
        ));
    }
    if let Some(rule) = &g.fee {
        if U256::from(gas).saturating_mul(max_fee) > rule.value {
            return Some((
                "fee",
                format!(
                    "send policy: gas * max fee above the `fee` limit (line {})",
                    rule.line
                ),
            ));
        }
    }
    None
}

fn read_journal(path: &Path) -> Result<HashMap<Address, Vec<Entry>>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(HashMap::new()),
        Err(e) => return Err(format!("journal {}: {e}", path.display())),
    };
    let torn = !text.is_empty() && !text.ends_with('\n');
    let lines: Vec<&str> = text.lines().collect();
    let mut map: HashMap<Address, Vec<Entry>> = HashMap::new();
    let mut seen = HashSet::new();
    for (i, raw) in lines.iter().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        match parse_entry(line) {
            Ok((from, e)) => {
                if seen.insert(e.hash) {
                    map.entry(from).or_default().push(e);
                }
            }
            Err(_) if torn && i + 1 == lines.len() => {}
            Err(e) => return Err(format!("journal {}: line {}: {e}", path.display(), i + 1)),
        }
    }
    Ok(map)
}

fn parse_entry(line: &str) -> Result<(Address, Entry), String> {
    let w: Vec<&str> = line.split_whitespace().collect();
    if w.len() != 4 {
        return Err("expected time, sender, spend, hash".into());
    }
    let time: u64 = w[0].parse().map_err(|_| "not a unix time".to_owned())?;
    let from: Address = w[1].parse().map_err(|_| "not an address".to_owned())?;
    let amount: U256 = w[2].parse().map_err(|_| "not a wei amount".to_owned())?;
    let hash: B256 = w[3]
        .parse()
        .map_err(|_| "not a transaction hash".to_owned())?;
    Ok((from, Entry { time, amount, hash }))
}

fn append_journal(
    path: &Path,
    from: &Address,
    time: u64,
    amount: U256,
    hash: B256,
) -> Result<(), String> {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("journal {}: {e}", path.display()))?;
    writeln!(f, "{time} {from} {amount} {hash}")
        .and_then(|()| f.flush())
        .map_err(|e| format!("journal {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Address = Address::repeat_byte(1);
    const B: Address = Address::repeat_byte(2);

    #[test]
    fn guarded_sender_is_held_to_its_rules_and_others_are_not() {
        let p = SendPolicy::parse(&format!("# k\nfrom {A}\nto {B} 100\nfee 1000\n")).unwrap();
        let c = |f: Address, to: Option<Address>, v, gas, fee| {
            p.check(
                &f,
                to.as_ref(),
                U256::from(v),
                gas,
                U256::from(fee),
                &[],
                &[],
                B256::ZERO,
            )
        };
        assert!(c(A, Some(B), 100, 10, 100).is_ok());
        assert!(c(A, Some(B), 101, 10, 100)
            .unwrap_err()
            .contains("limit (line 3)"));
        assert!(c(A, Some(A), 1, 10, 100)
            .unwrap_err()
            .contains("no `to` or `token` rule (sender at line 2)"));
        assert!(c(A, Some(B), 1, 10, 101)
            .unwrap_err()
            .contains("`fee` limit (line 4)"));
        assert!(c(A, None, 0, 1, 1)
            .unwrap_err()
            .contains("creation from a guarded sender (sender at line 2)"));
        assert!(c(B, Some(A), u64::MAX, u64::MAX, u64::MAX).is_ok());
    }

    const C: Address = Address::repeat_byte(3);
    const D: Address = Address::repeat_byte(4);

    /// Only the authorizations: the sender (5..5) is not guarded.
    fn auth(p: &SendPolicy, auths: &[(Option<Address>, Address)]) -> Result<(), String> {
        let e = Address::repeat_byte(5);
        p.check(
            &e,
            Some(&e),
            U256::ZERO,
            0,
            U256::ZERO,
            &[],
            auths,
            B256::ZERO,
        )
    }

    #[test]
    fn authorization_by_a_guarded_sender_needs_a_grant_for_its_delegate() {
        let p = SendPolicy::parse(&format!("from {A}\nto {B}\ngrant {C}\n")).unwrap();
        // an unlisted signer or an unrecovered authorization is not checked
        assert!(auth(&p, &[(None, D), (Some(B), D)]).is_ok());
        // a delegate in `grant`, or a revocation to the zero address, is allowed
        assert!(auth(&p, &[(Some(A), C)]).is_ok());
        assert!(auth(&p, &[(Some(A), Address::ZERO)]).is_ok());
        // a delegate outside `grant` is refused, also next to an allowed one
        let e = auth(&p, &[(Some(A), C), (Some(A), D)]).unwrap_err();
        assert!(
            e.contains("`grant` rule (sender at line 1)") && e.contains(&D.to_string()),
            "{e}"
        );
        // a destination (`to`) is not a grant
        assert!(auth(&p, &[(Some(A), B)]).is_err());
    }

    fn word(a: Address) -> Vec<u8> {
        let mut w = vec![0u8; 12];
        w.extend_from_slice(a.as_slice());
        w
    }

    fn call(sel: [u8; 4], args: &[Vec<u8>]) -> Vec<u8> {
        let mut d = sel.to_vec();
        args.iter().for_each(|a| d.extend_from_slice(a));
        d
    }

    #[test]
    fn token_calls_need_the_recipient_or_spender_in_grant() {
        let p = SendPolicy::parse(&format!("from {A}\ntoken {B}\ngrant {C}\n")).unwrap();
        let amt = U256::from(7).to_be_bytes::<32>().to_vec();
        let c = |v: u64, data: &[u8]| {
            p.check(
                &A,
                Some(&B),
                U256::from(v),
                1,
                U256::ZERO,
                data,
                &[],
                B256::ZERO,
            )
        };
        let [transfer, transfer_from, approve, increase] = TOKEN_CALLS.map(|t| t.0);
        for (sel, to_grant, to_other) in [
            (
                transfer,
                vec![word(C), amt.clone()],
                vec![word(D), amt.clone()],
            ),
            (
                transfer_from,
                vec![word(D), word(C), amt.clone()],
                vec![word(C), word(D), amt.clone()],
            ),
            (
                approve,
                vec![word(C), amt.clone()],
                vec![word(D), amt.clone()],
            ),
            (
                increase,
                vec![word(C), amt.clone()],
                vec![word(D), amt.clone()],
            ),
        ] {
            assert!(c(0, &call(sel, &to_grant)).is_ok(), "{sel:?}");
            let e = c(0, &call(sel, &to_other)).unwrap_err();
            assert!(
                e.contains("`grant` rule (token at line 2)") && e.contains(&D.to_string()),
                "{e}"
            );
            // value with a token call, a short or long call, a dirty address word: refused
            let error = c(1, &call(sel, &to_grant)).unwrap_err();
            assert!(error.contains("value sent to") && error.contains("line 2"));
            let d = call(sel, &to_grant);
            assert!(c(0, &d[..d.len() - 1]).is_err());
            assert!(c(0, &[d.as_slice(), &[0]].concat()).is_err());
        }
        let mut dirty = word(C);
        dirty[0] = 1;
        assert!(c(0, &call(transfer, &[dirty, amt.clone()])).is_err());
        // any other call (or a plain transfer of value) to the token is refused
        assert!(c(0, &[]).unwrap_err().contains("not transfer"));
        assert!(c(0, &call([0xde, 0xad, 0xbe, 0xef], &[word(C), amt.clone()])).is_err());
        // a grant is not a destination
        assert!(p
            .check(
                &A,
                Some(&C),
                U256::ZERO,
                1,
                U256::ZERO,
                &[],
                &[],
                B256::ZERO
            )
            .unwrap_err()
            .contains("no `to` or `token` rule"));
        // a `to` rule for the token address allows any call to it
        let q = SendPolicy::parse(&format!("from {A}\ntoken {B}\nto {B}\n")).unwrap();
        assert!(q
            .check(
                &A,
                Some(&B),
                U256::ZERO,
                1,
                U256::ZERO,
                &[1],
                &[],
                B256::ZERO,
            )
            .is_ok());
        // an unlisted sender is not checked
        assert!(p
            .check(
                &D,
                Some(&B),
                U256::MAX,
                1,
                U256::ZERO,
                &[1],
                &[],
                B256::ZERO,
            )
            .is_ok());
    }

    #[test]
    fn a_bad_reload_refuses_a_guarded_authority() {
        let dir =
            std::env::temp_dir().join(format!("xone-send-policy-auth-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules");
        std::fs::write(&path, format!("from {A}\ngrant {C}\n")).unwrap();
        let p = SendPolicy::load(&path).unwrap();
        assert!(auth(&p, &[(Some(A), C)]).is_ok());
        std::fs::write(&path, format!("from {A}\ngrant nonsense\n")).unwrap();
        assert!(p.reload(&path).is_err());
        let e = auth(&p, &[(Some(A), C)]).unwrap_err();
        assert!(e.contains("unusable"), "{e}");
        assert!(auth(&p, &[(Some(B), D)]).is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reload_replaces_the_rules_and_a_bad_file_refuses_guarded_senders_until_a_good_one() {
        let dir = std::env::temp_dir().join(format!("xone-send-policy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rules");
        std::fs::write(&path, format!("from {A}\nto {B} 100\n")).unwrap();
        let p = SendPolicy::load(&path).unwrap();
        let ok = |p: &SendPolicy, v: u64| {
            p.check(
                &A,
                Some(&B),
                U256::from(v),
                1,
                U256::ZERO,
                &[],
                &[],
                B256::ZERO,
            )
        };
        assert!(ok(&p, 200).is_err());

        std::fs::write(&path, format!("from {A}\nto {B} 500\n")).unwrap();
        assert_eq!(p.reload(&path), Ok(1));
        assert!(ok(&p, 200).is_ok());
        assert!(ok(&p, 501).unwrap_err().contains("limit (line 2)"));

        // a bad file: the guarded sender is refused outright, an unlisted sender is not
        let before = SendPolicy::file_stamp(&path);
        std::fs::write(&path, format!("from {A}\nto {B} 1000\nnope 1\n")).unwrap();
        assert_ne!(SendPolicy::file_stamp(&path), before);
        assert!(p.reload(&path).unwrap_err().contains("line 3"));
        let e = ok(&p, 1).unwrap_err();
        assert!(e.contains("unusable") && e.contains("line 3"), "{e}");
        assert!(p
            .check(&B, Some(&A), U256::MAX, 1, U256::ZERO, &[], &[], B256::ZERO,)
            .is_ok());

        // A good file restores the checks and uses the new rule locations.
        std::fs::write(&path, format!("# payout key\nfrom {A}\nto {B} 500\n")).unwrap();
        assert_eq!(p.reload(&path), Ok(1));
        assert!(ok(&p, 500).is_ok());
        assert!(ok(&p, 501).unwrap_err().contains("limit (line 3)"));

        // a missing file fails closed too
        std::fs::remove_file(&path).unwrap();
        assert!(p.reload(&path).is_err());
        assert!(ok(&p, 1).unwrap_err().contains("unusable"));
        assert!(p
            .check(&B, Some(&A), U256::MAX, 1, U256::ZERO, &[], &[], B256::ZERO,)
            .is_ok());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_bad_file_is_refused() {
        for bad in [
            "to 0x01".to_owned(),
            format!("from {A}\nfee 1\nfee 2"),
            format!("from {A}\nfrom {A}"),
            format!("from {A}\nto nonsense"),
            format!("from {A}\ncap 1"),
            format!("from {A}\ncap 1 0"),
            format!("from {A}\ncap 1 2\ncap 3 4"),
            format!("from {A}\nnope"),
            format!("from {A}\ntoken nonsense"),
            format!("from {A}\ntoken {B} 5"),
            format!("from {A}\ngrant {B} {C}"),
            format!("grant {B}"),
        ] {
            assert!(SendPolicy::parse(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_broken_rule_counts_by_kind() {
        let n =
            |k: &str| REFUSED[KINDS.iter().position(|x| *x == k).unwrap()].load(Ordering::Relaxed);
        let p = SendPolicy::parse(&format!("from {A}\nto {B} 10\nfee 5\n")).unwrap();
        let (v0, f0) = (n("value"), n("fee"));
        assert!(at(&p, 11, 1, 0, 1, 5).is_err());
        assert!(at(&p, 1, 3, 2, 2, 5).is_err());
        assert!(at(&p, 1, 1, 1, 3, 5).is_ok());
        assert!(n("value") > v0 && n("fee") > f0);
    }

    fn at(
        p: &SendPolicy,
        value: u64,
        gas: u64,
        fee: u64,
        hash: u8,
        now: u64,
    ) -> Result<Option<String>, String> {
        p.check_at(
            &A,
            Some(&B),
            U256::from(value),
            gas,
            U256::from(fee),
            &[],
            &[],
            B256::repeat_byte(hash),
            now,
        )
    }

    fn tmp(label: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("xone-send-policy-{label}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn each_limit_holds_and_the_cap_includes_the_fee_ceiling() {
        let p =
            SendPolicy::parse(&format!("from {A}\nto {B} 100\nfee 1000\ncap 10000 60\n")).unwrap();
        assert!(at(&p, 100, 10, 100, 1, 1).unwrap().is_none());
        assert!(at(&p, 101, 1, 0, 2, 1).unwrap_err().contains("limit"));
        assert!(at(&p, 0, 10, 101, 3, 1).unwrap_err().contains("`fee`"));
        assert!(at(&p, 0, 10, 100, 4, 1).unwrap().is_none());

        // value 40 + gas 2 * fee 10 = 60. The same hash must not count twice.
        let p =
            SendPolicy::parse(&format!("from {A}\nto {B} 1000\nfee 100000\ncap 100 60\n")).unwrap();
        assert!(at(&p, 40, 2, 10, 1, 50).unwrap().is_none());
        assert!(at(&p, 40, 2, 10, 1, 50).unwrap().is_none());
        let over = at(&p, 40, 2, 10, 2, 50).unwrap_err();
        assert!(over.contains("`cap`") && over.contains("line 4"), "{over}");
        assert!(at(&p, 40, 1, 0, 3, 50).unwrap().is_none());
    }

    #[test]
    fn rolling_cap_window_boundary_and_journal_restart() {
        let dir = tmp("cap");
        let rules = dir.join("rules");
        let journal = dir.join("rules.journal");
        std::fs::write(&rules, format!("from {A}\nto {B} 1000\ncap 10 10\n")).unwrap();
        let p = SendPolicy::open(&rules, &journal, false).unwrap();
        assert!(at(&p, 6, 1, 0, 1, 1_000).unwrap().is_none());
        // age 9 is still inside: 6 + 5 > 10
        assert!(at(&p, 5, 1, 0, 2, 1_009).unwrap_err().contains("`cap`"));
        // age 10 is the boundary: the first entry stops counting
        assert!(at(&p, 5, 1, 0, 2, 1_010).unwrap().is_none());

        let q = SendPolicy::open(&rules, &journal, false).unwrap();
        assert!(at(&q, 6, 1, 0, 3, 1_010).unwrap_err().contains("`cap`"));
        assert!(at(&q, 6, 1, 0, 3, 1_020).unwrap().is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn warn_only_logs_the_broken_rule_and_still_submits() {
        let dir = tmp("warn");
        let rules = dir.join("rules");
        let journal = dir.join("journal");
        std::fs::write(&rules, format!("from {A}\nto {B} 10\ncap 15 60\n")).unwrap();
        let p = SendPolicy::open(&rules, &journal, true).unwrap();
        let w = at(&p, 11, 1, 0, 1, 5).unwrap().unwrap();
        assert!(w.contains("`to") && w.contains("limit"), "{w}");
        let q = SendPolicy::open(&rules, &journal, false).unwrap();
        assert!(at(&q, 5, 1, 0, 2, 5).unwrap_err().contains("`cap`"));
        std::fs::write(&rules, "nope\n").unwrap();
        assert!(p.reload(&rules).unwrap_err().contains("line 1"));
        assert!(at(&p, 1, 1, 0, 3, 5).unwrap_err().contains("unusable"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_token_call_is_held_to_the_cap() {
        let p = SendPolicy::parse(&format!("from {A}\ntoken {B}\ngrant {C}\ncap 10 60\n")).unwrap();
        let data = call(
            TOKEN_CALLS[0].0,
            &[word(C), U256::from(7).to_be_bytes::<32>().to_vec()],
        );
        assert!(p
            .check_at(
                &A,
                Some(&B),
                U256::ZERO,
                1,
                U256::ZERO,
                &data,
                &[],
                B256::repeat_byte(1),
                1,
            )
            .unwrap()
            .is_none());
        let e = p
            .check_at(
                &A,
                Some(&B),
                U256::ZERO,
                6,
                U256::from(2),
                &data,
                &[],
                B256::repeat_byte(2),
                1,
            )
            .unwrap_err();
        assert!(e.contains("`cap`"), "{e}");
    }

    #[test]
    fn the_default_journal_sits_beside_the_rule_file() {
        assert_eq!(
            SendPolicy::default_journal(Path::new("/d/send-policy.rules")),
            PathBuf::from("/d/send-policy.rules.journal")
        );
    }
}
