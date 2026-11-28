//! `xone invariants` (#2595): checks the rules of the XDC system contracts at one block, through
//! view calls over a node's RPC (`eth_call` / `eth_getBalance` / `eth_getCode` with an EIP-1898
//! block hash). Each rule has an ID and the contract source it comes from; each is reported as
//! pass or fail with the values read. Exit 1 when one fails, 2 when the node cannot be read.

use std::collections::BTreeSet;
use std::process::ExitCode;
use std::time::Duration;

use alloy_primitives::{keccak256, Address, U256};
use clap::ArgMatches;
use serde_json::{json, Value};

use super::wait::{post, split_url};

pub const VALIDATOR: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88,
]);
pub const SIGNER: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x89,
]);
pub const RANDOMIZE: Address = Address::new([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x90,
]);
const SRC_VALIDATOR: &str = "XDPoSChain contracts/validator/contract/XDCValidator.sol";

/// What the checks read; an RPC node, or a fake in tests.
pub trait Reader {
    fn call(&self, to: Address, data: &[u8]) -> Result<Vec<u8>, String>;
    fn balance(&self, a: Address) -> Result<U256, String>;
    fn code_len(&self, a: Address) -> Result<usize, String>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub id: &'static str,
    pub source: &'static str,
    pub rule: &'static str,
    pub pass: bool,
    pub read: String,
}

fn sel(sig: &str) -> Vec<u8> {
    keccak256(sig.as_bytes())[..4].to_vec()
}

fn with_addr(sig: &str, a: &[Address]) -> Vec<u8> {
    let mut d = sel(sig);
    for x in a {
        d.extend_from_slice(&[0u8; 12]);
        d.extend_from_slice(x.as_slice());
    }
    d
}

fn word(b: &[u8], i: usize) -> Result<U256, String> {
    b.get(i * 32..i * 32 + 32)
        .map(U256::from_be_slice)
        .ok_or_else(|| format!("short return data ({} bytes)", b.len()))
}

fn addr_of(w: U256) -> Address {
    Address::from_slice(&w.to_be_bytes::<32>()[12..])
}

fn small(w: U256) -> Result<usize, String> {
    usize::try_from(w).map_err(|_| "length out of range".to_owned())
}

/// ABI `address[]` as the only return value.
fn addresses(b: &[u8]) -> Result<Vec<Address>, String> {
    let off = small(word(b, 0)?)? / 32;
    let n = small(word(b, off)?)?;
    (0..n).map(|i| word(b, off + 1 + i).map(addr_of)).collect()
}

fn uint<R: Reader>(r: &R, data: &[u8]) -> Result<U256, String> {
    word(&r.call(VALIDATOR, data)?, 0)
}

fn out(
    id: &'static str,
    source: &'static str,
    rule: &'static str,
    pass: bool,
    read: String,
) -> Outcome {
    Outcome {
        id,
        source,
        rule,
        pass,
        read,
    }
}

/// Whether the block-signer contract (0x89) is gone at block `number` of chain `chain_id`: XDPoSChain
/// self-destructs it at the TIPSigning block (`core.ApplyTIPSigningHardFork`; 3,000,000 on mainnet and
/// Apothem, 1,800 on net2040), after which signing transactions are applied without its code. `None` for a
/// chain without a built-in spec, where the genesis rule (code present) is kept.
pub fn signer_wiped(chain_id: u64, number: u64) -> Option<bool> {
    use xone_chainspec as n;
    [n::mainnet, n::apothem, n::devnet, n::devnet551, n::net2040]
        .into_iter()
        .map(|f| f())
        .find(|s| s.chain_id == chain_id)
        // the wipe runs in the block that equals the fork block; at 0 that is genesis, which is never
        // processed, so the code stays (devnet)
        .map(|s| {
            let f = s.effective.tip_signing;
            !f.is_active(0) && f.is_active(number)
        })
}

/// Every rule, in a fixed order. `signer_wiped` is [`signer_wiped`] for the checked block.
pub fn check<R: Reader>(r: &R, signer_wiped: Option<bool>) -> Result<Vec<Outcome>, String> {
    let mut v = vec![];
    for (id, a) in [
        ("XDC-SYS-CODE-88", VALIDATOR),
        ("XDC-SYS-CODE-90", RANDOMIZE),
    ] {
        let n = r.code_len(a)?;
        v.push(out(
            id,
            "genesis alloc (XDPoSChain core/genesis)",
            "the system contract has code",
            n > 0,
            format!("{a:#x}: {n} code bytes"),
        ));
    }
    let n = r.code_len(SIGNER)?;
    v.insert(
        1,
        if signer_wiped == Some(true) {
            out(
                "XDC-SYS-CODE-89",
                "XDPoSChain core.ApplyTIPSigningHardFork",
                "the block-signer contract has no code from TIPSigning",
                n == 0,
                format!("{SIGNER:#x}: {n} code bytes (TIPSigning active)"),
            )
        } else {
            out(
                "XDC-SYS-CODE-89",
                "genesis alloc (XDPoSChain core/genesis)",
                "the system contract has code",
                n > 0,
                format!(
                    "{SIGNER:#x}: {n} code bytes ({})",
                    if signer_wiped.is_some() {
                        "before TIPSigning"
                    } else {
                        "chain without a built-in spec"
                    }
                ),
            )
        },
    );
    if r.code_len(VALIDATOR)? == 0 {
        return Ok(v);
    }
    let listed = addresses(&r.call(VALIDATOR, &sel("getCandidates()"))?)?;
    let mut active = vec![];
    let mut seen = BTreeSet::new();
    for c in listed.iter().copied().filter(|c| !c.is_zero()) {
        if seen.insert(c)
            && word(
                &r.call(VALIDATOR, &with_addr("isCandidate(address)", &[c]))?,
                0,
            )? != U256::ZERO
        {
            active.push(c);
        }
    }
    let count = uint(r, &sel("candidateCount()"))?;
    v.push(out(
        "XDC-VAL-COUNT",
        SRC_VALIDATOR,
        "candidateCount equals the active entries of getCandidates",
        count == U256::from(active.len()),
        format!(
            "candidateCount {count}, listed {}, active {}",
            listed.len(),
            active.len()
        ),
    ));
    let min = uint(r, &sel("minCandidateCap()"))?;
    let (mut no_owner, mut low, mut sum_bad, mut total) = (vec![], vec![], vec![], U256::ZERO);
    for &c in &active {
        let owner = addr_of(uint(r, &with_addr("getCandidateOwner(address)", &[c]))?);
        if owner.is_zero() {
            no_owner.push(format!("{c:#x}"));
        }
        let cap = uint(r, &with_addr("getCandidateCap(address)", &[c]))?;
        total = total.saturating_add(cap);
        if cap < min {
            low.push(format!("{c:#x} cap {cap}"));
        }
        let voters: BTreeSet<Address> =
            addresses(&r.call(VALIDATOR, &with_addr("getVoters(address)", &[c]))?)?
                .into_iter()
                .collect();
        let mut s = U256::ZERO;
        for vtr in voters {
            s = s.saturating_add(uint(
                r,
                &with_addr("getVoterCap(address,address)", &[c, vtr]),
            )?);
        }
        if s != cap {
            sum_bad.push(format!("{c:#x} cap {cap} voters {s}"));
        }
    }
    let list = |x: &[String]| {
        if x.is_empty() {
            "none".to_owned()
        } else {
            x.join(", ")
        }
    };
    v.push(out(
        "XDC-VAL-OWNER",
        SRC_VALIDATOR,
        "every active candidate has an owner",
        no_owner.is_empty(),
        format!(
            "{} active; without owner: {}",
            active.len(),
            list(&no_owner)
        ),
    ));
    v.push(out(
        "XDC-VAL-MINCAP",
        SRC_VALIDATOR,
        "every active candidate holds at least minCandidateCap",
        low.is_empty(),
        format!("minCandidateCap {min}; below: {}", list(&low)),
    ));
    v.push(out(
        "XDC-VAL-VOTERSUM",
        SRC_VALIDATOR,
        "a candidate's cap is the sum of its voters' caps",
        sum_bad.is_empty(),
        format!("mismatches: {}", list(&sum_bad)),
    ));
    let bal = r.balance(VALIDATOR)?;
    v.push(out(
        "XDC-VAL-BALANCE",
        SRC_VALIDATOR,
        "the contract balance covers the caps of the active candidates",
        bal >= total,
        format!("balance {bal}, active caps {total}"),
    ));
    Ok(v)
}

struct Rpc {
    hp: String,
    path: String,
    block: Value,
    to: Duration,
}

impl Rpc {
    fn req(&self, m: &str, params: Value) -> Result<Value, String> {
        let body = json!({"jsonrpc": "2.0", "id": 1, "method": m, "params": params}).to_string();
        // a node's per-client RPC rate limit answers 429: wait and ask again
        let mut wait = Duration::from_millis(100);
        loop {
            match post(&self.hp, &self.path, &body, self.to, m) {
                Err(e) if e.ends_with("HTTP 429") && wait < Duration::from_secs(10) => {
                    std::thread::sleep(wait);
                    wait *= 2;
                }
                r => return r,
            }
        }
    }
    fn hex(&self, m: &str, params: Value) -> Result<Vec<u8>, String> {
        let v = self.req(m, params)?;
        let s = v.as_str().ok_or_else(|| format!("{m}: not a string"))?;
        alloy_primitives::hex::decode(s).map_err(|e| format!("{m}: {e}"))
    }
}

impl Reader for Rpc {
    fn call(&self, to: Address, data: &[u8]) -> Result<Vec<u8>, String> {
        let d = format!("0x{}", alloy_primitives::hex::encode(data));
        self.hex(
            "eth_call",
            json!([{"to": format!("{to:#x}"), "data": d}, self.block]),
        )
    }
    fn balance(&self, a: Address) -> Result<U256, String> {
        let v = self.req("eth_getBalance", json!([format!("{a:#x}"), self.block]))?;
        v.as_str()
            .and_then(|s| U256::from_str_radix(s.trim_start_matches("0x"), 16).ok())
            .ok_or_else(|| "eth_getBalance: not a quantity".into())
    }
    fn code_len(&self, a: Address) -> Result<usize, String> {
        Ok(self
            .hex("eth_getCode", json!([format!("{a:#x}"), self.block]))?
            .len())
    }
}

pub fn invariants(m: &ArgMatches) -> ExitCode {
    let url = m
        .get_one::<String>("rpc")
        .map_or("http://127.0.0.1:8545", String::as_str);
    let (hp, path) = match split_url(url) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("xone invariants: --rpc: {e}");
            return ExitCode::from(2);
        }
    };
    let to = Duration::from_secs(30);
    let mut rpc = Rpc {
        hp,
        path,
        block: json!("latest"),
        to,
    };
    // pin one block: the hash of --block (a number, a hash, or latest)
    let want = m
        .get_one::<String>("block")
        .map_or("latest", String::as_str);
    let block = if want.len() == 66 && want.starts_with("0x") {
        rpc.req("eth_getBlockByHash", json!([want, false]))
    } else {
        let tag = want
            .parse::<u64>()
            .map_or(want.to_owned(), |n| format!("{n:#x}"));
        rpc.req("eth_getBlockByNumber", json!([tag, false]))
    };
    let quantity = |v: Option<&Value>| {
        v.and_then(Value::as_str)
            .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
    };
    let picked = block.and_then(|b| {
        let hash = b
            .get("hash")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("no block {want}"))?;
        let number = quantity(b.get("number")).ok_or_else(|| format!("block {want}: no number"))?;
        let chain = rpc.req("eth_chainId", json!([]))?;
        let chain = quantity(Some(&chain)).ok_or("eth_chainId: not a quantity")?;
        Ok((hash, number, chain))
    });
    let (hash, number, chain) = match picked {
        Ok(h) => h,
        Err(e) => {
            eprintln!("xone invariants: {e}");
            return ExitCode::from(2);
        }
    };
    rpc.block = json!({"blockHash": hash});
    let rows = match check(&rpc, signer_wiped(chain, number)) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("xone invariants: {e}");
            return ExitCode::from(2);
        }
    };
    let failed = rows.iter().filter(|r| !r.pass).count();
    if m.get_flag("json") {
        let v: Vec<Value> = rows.iter().map(|r| json!({"id": r.id, "pass": r.pass, "rule": r.rule, "source": r.source, "read": r.read})).collect();
        println!(
            "{}",
            json!({"block": hash, "number": number, "chain_id": chain, "failed": failed, "checks": v})
        );
    } else {
        println!("block {number} {hash} (chain {chain})");
        for r in &rows {
            println!(
                "{} {:<18} {} ({})\n    read: {}",
                if r.pass { "PASS" } else { "FAIL" },
                r.id,
                r.rule,
                r.source,
                r.read
            );
        }
        println!("{} check(s), {failed} failed", rows.len());
    }
    if failed > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    /// A validator contract held in maps, answering the view calls the checks make.
    #[derive(Default)]
    struct Fake {
        candidates: Vec<Address>,
        active: BTreeSet<Address>,
        caps: BTreeMap<Address, U256>,
        voters: BTreeMap<Address, Vec<(Address, U256)>>,
        count: u64,
        balance: U256,
        signer_wiped: bool,
    }

    fn arr(a: &[Address]) -> Vec<u8> {
        let mut o = U256::from(32).to_be_bytes::<32>().to_vec();
        o.extend(U256::from(a.len()).to_be_bytes::<32>());
        for x in a {
            o.extend([0u8; 12]);
            o.extend(x.as_slice());
        }
        o
    }

    impl Reader for Fake {
        fn call(&self, _: Address, d: &[u8]) -> Result<Vec<u8>, String> {
            let arg = |i: usize| Address::from_slice(&d[4 + 32 * i + 12..4 + 32 * i + 32]);
            let u = |x: U256| Ok(x.to_be_bytes::<32>().to_vec());
            let s = &d[..4];
            if s == sel("getCandidates()") {
                Ok(arr(&self.candidates))
            } else if s == sel("isCandidate(address)") {
                u(U256::from(u8::from(self.active.contains(&arg(0)))))
            } else if s == sel("candidateCount()") {
                u(U256::from(self.count))
            } else if s == sel("minCandidateCap()") {
                u(U256::from(100))
            } else if s == sel("getCandidateOwner(address)") {
                u(U256::from(7))
            } else if s == sel("getCandidateCap(address)") {
                u(self.caps.get(&arg(0)).copied().unwrap_or_default())
            } else if s == sel("getVoters(address)") {
                Ok(arr(&self
                    .voters
                    .get(&arg(0))
                    .map(|v| v.iter().map(|x| x.0).collect::<Vec<_>>())
                    .unwrap_or_default()))
            } else if s == sel("getVoterCap(address,address)") {
                u(self
                    .voters
                    .get(&arg(0))
                    .and_then(|v| v.iter().find(|x| x.0 == arg(1)))
                    .map(|x| x.1)
                    .unwrap_or_default())
            } else {
                Err("unknown selector".into())
            }
        }
        fn balance(&self, _: Address) -> Result<U256, String> {
            Ok(self.balance)
        }
        fn code_len(&self, a: Address) -> Result<usize, String> {
            Ok(usize::from(!(a == SIGNER && self.signer_wiped)))
        }
    }

    #[test]
    fn healthy_state_passes_and_each_break_is_named() {
        let (a, b, w) = (
            Address::repeat_byte(1),
            Address::repeat_byte(2),
            Address::repeat_byte(9),
        );
        let mut f = Fake {
            candidates: vec![a, Address::ZERO, b, a],
            active: [a, b].into(),
            caps: [(a, U256::from(150)), (b, U256::from(100))].into(),
            voters: [
                (
                    a,
                    vec![
                        (a, U256::from(100)),
                        (w, U256::from(50)),
                        (w, U256::from(50)),
                    ],
                ),
                (b, vec![(b, U256::from(100))]),
            ]
            .into(),
            count: 2,
            balance: U256::from(250),
            signer_wiped: false,
        };
        let fails = |f: &Fake| {
            check(f, None)
                .unwrap()
                .into_iter()
                .filter(|o| !o.pass)
                .map(|o| o.id)
                .collect::<Vec<_>>()
        };
        assert!(fails(&f).is_empty(), "{:?}", check(&f, None));
        f.count = 3;
        f.balance = U256::from(10);
        f.caps.insert(b, U256::from(99));
        assert_eq!(
            fails(&f),
            [
                "XDC-VAL-COUNT",
                "XDC-VAL-MINCAP",
                "XDC-VAL-VOTERSUM",
                "XDC-VAL-BALANCE"
            ]
        );
    }

    /// #2595: XDPoSChain wipes 0x89 at TIPSigning (3,000,000 on mainnet and Apothem, 1,800 on net2040), so from
    /// then on the rule is that it has no code; before it, and on a chain without a spec, it has code.
    #[test]
    fn block_signer_code_follows_tip_signing() {
        assert_eq!(signer_wiped(50, 2_999_999), Some(false));
        assert_eq!(signer_wiped(50, 3_000_000), Some(true));
        assert_eq!(signer_wiped(51, 2_999_999), Some(false));
        assert_eq!(signer_wiped(51, 3_000_000), Some(true));
        let n2040 = xone_chainspec::net2040().chain_id;
        assert_eq!(signer_wiped(n2040, 1_799), Some(false));
        assert_eq!(signer_wiped(n2040, 1_800), Some(true));
        let dev = xone_chainspec::devnet().chain_id;
        assert_eq!(signer_wiped(dev, 5_000_000), Some(false));
        assert_eq!(signer_wiped(999_999, 1), None);
        let f89 = |f: &Fake, w| {
            check(f, w)
                .unwrap()
                .into_iter()
                .find(|o| o.id == "XDC-SYS-CODE-89")
                .unwrap()
                .pass
        };
        let mut f = Fake::default();
        assert!(f89(&f, Some(false)) && f89(&f, None) && !f89(&f, Some(true)));
        f.signer_wiped = true;
        assert!(f89(&f, Some(true)) && !f89(&f, Some(false)) && !f89(&f, None));
        let ids: Vec<_> = check(&f, Some(true))
            .unwrap()
            .into_iter()
            .map(|o| o.id)
            .collect();
        assert_eq!(
            &ids[..3],
            ["XDC-SYS-CODE-88", "XDC-SYS-CODE-89", "XDC-SYS-CODE-90"]
        );
    }
}
