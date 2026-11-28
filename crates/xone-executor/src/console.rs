//! #734: the Solidity console (`console.log` of Hardhat and Foundry), decoded by a read-only
//! inspector for local development traces.
//!
//! A contract logs by calling the account `0x000000000000000000636F6e736F6c652e6c6f67` with an
//! ABI-encoded call of `log(...)`. Nothing is deployed there, so on chain the call does nothing.
//! The inspector only reads the input of those calls: it never answers a call, so status, gas,
//! return data, receipts and state are those of the run without it. Each transaction keeps at
//! most [`MAX_MESSAGES`] messages of at most [`MAX_INPUT`] input bytes; the rest is counted as
//! dropped. A selector that is not a supported `log` overload is kept as bounded raw data.

use alloy_primitives::{address, keccak256, Address, Bytes, I256, U256};

/// The console account.
pub const CONSOLE: Address = address!("000000000000000000636F6e736F6c652e6c6f67");
/// Messages kept per transaction.
pub const MAX_MESSAGES: usize = 256;
/// Input bytes decoded per message; a longer call is kept raw up to this size.
pub const MAX_INPUT: usize = 4096;

/// One console message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleMessage {
    /// Call depth of the logging call (the transaction's own call is 1).
    pub depth: usize,
    /// The `log(...)` signature, `None` for an unknown selector.
    pub signature: Option<String>,
    /// The decoded arguments, rendered (`None` when the input does not decode).
    pub args: Option<Vec<String>>,
    /// The input, at most [`MAX_INPUT`] bytes, when it was not decoded.
    pub raw: Option<Bytes>,
}

/// The console messages of one transaction.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConsoleTrace {
    pub messages: Vec<ConsoleMessage>,
    /// Messages over [`MAX_MESSAGES`], not kept.
    pub dropped: u64,
}

impl ConsoleTrace {
    /// Records a call to [`CONSOLE`] at `depth` with `input`.
    pub fn record(&mut self, depth: usize, input: &[u8]) {
        if self.messages.len() >= MAX_MESSAGES {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let sig = input
            .get(..4)
            .and_then(|s| overload(&[s[0], s[1], s[2], s[3]]));
        let args = match &sig {
            Some((_, types)) if input.len() <= MAX_INPUT => decode(types, &input[4..]),
            _ => None,
        };
        self.messages.push(ConsoleMessage {
            depth,
            signature: sig.map(|(s, _)| s),
            raw: args
                .is_none()
                .then(|| Bytes::copy_from_slice(&input[..input.len().min(MAX_INPUT)])),
            args,
        });
    }
}

const TYPES: [&str; 6] = ["string", "uint256", "int256", "address", "bool", "bytes32"];

/// The supported overloads: `log()`, `log(bytes)`, every `log` of one or two of [`TYPES`], the
/// three-argument ones over `string`, `uint256`, `address` and `bool`, and the legacy `uint`/`int`
/// spellings of the one-argument ones, as `(signature, argument types)`.
fn overloads() -> Vec<(String, Vec<&'static str>)> {
    {
        let mut lists: Vec<Vec<&'static str>> = vec![vec![], vec!["bytes"]];
        for a in TYPES {
            lists.push(vec![a]);
            for b in TYPES {
                lists.push(vec![a, b]);
            }
        }
        let three = ["string", "uint256", "address", "bool"];
        for a in three {
            for b in three {
                for c in three {
                    lists.push(vec![a, b, c]);
                }
            }
        }
        let mut m = Vec::new();
        let mut add = |name: String, types: Vec<&'static str>| {
            m.push((name, types));
        };
        for t in lists {
            add(format!("log({})", t.join(",")), t);
        }
        add("log(uint)".into(), vec!["uint256"]);
        add("log(int)".into(), vec!["int256"]);
        for t in TYPES {
            let mut c = t.chars();
            let cap: String = c
                .next()
                .map(|f| f.to_ascii_uppercase().to_string() + c.as_str())
                .unwrap_or_else(String::new);
            let cap = cap.replace("256", "");
            add(format!("log{cap}({t})"), vec![t]);
        }
        add("logBytes(bytes)".into(), vec!["bytes"]);
        m
    }
}

/// The overload whose selector is `sel`. ponytail: no table kept (rule 2 forbids a global and a
/// per-trace table would change `ConsoleTrace`): about 130 short hashes per message, at most
/// [`MAX_MESSAGES`] per transaction, in a development trace only. Keep a table in the tracer if that matters.
fn overload(sel: &[u8; 4]) -> Option<(String, Vec<&'static str>)> {
    overloads()
        .into_iter()
        .find(|(name, _)| keccak256(name.as_bytes())[..4] == sel[..])
}

fn word(data: &[u8], i: usize) -> Option<&[u8]> {
    data.get(i.checked_mul(32)?..i.checked_mul(32)?.checked_add(32)?)
}

fn dynamic(data: &[u8], i: usize) -> Option<&[u8]> {
    let off = usize::try_from(U256::from_be_slice(word(data, i)?)).ok()?;
    let len = usize::try_from(U256::from_be_slice(data.get(off..off.checked_add(32)?)?)).ok()?;
    let start = off.checked_add(32)?;
    data.get(start..start.checked_add(len)?)
}

fn decode(types: &[&str], data: &[u8]) -> Option<Vec<String>> {
    types
        .iter()
        .enumerate()
        .map(|(i, t)| {
            Some(match *t {
                "string" => String::from_utf8_lossy(dynamic(data, i)?).into_owned(),
                "bytes" => alloy_primitives::hex::encode_prefixed(dynamic(data, i)?),
                "uint256" => U256::from_be_slice(word(data, i)?).to_string(),
                "int256" => I256::from_raw(U256::from_be_slice(word(data, i)?)).to_string(),
                "address" => {
                    let w = word(data, i)?;
                    if w[..12].iter().any(|b| *b != 0) {
                        return None;
                    }
                    Address::from_slice(&w[12..]).to_checksum(None)
                }
                "bool" => match U256::from_be_slice(word(data, i)?) {
                    v if v.is_zero() => "false".into(),
                    v if v == U256::from(1) => "true".into(),
                    _ => return None,
                },
                "bytes32" => alloy_primitives::hex::encode_prefixed(word(data, i)?),
                _ => return None,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sel(s: &str) -> Vec<u8> {
        keccak256(s.as_bytes())[..4].to_vec()
    }

    fn w(v: u64) -> Vec<u8> {
        U256::from(v).to_be_bytes::<32>().to_vec()
    }

    #[test]
    fn decodes_supported_overloads_and_keeps_unknown_ones_raw() {
        let mut t = ConsoleTrace::default();
        // log(string,uint256): "hi", 42
        let mut i = sel("log(string,uint256)");
        i.extend(w(64));
        i.extend(w(42));
        i.extend(w(2));
        let mut s = b"hi".to_vec();
        s.resize(32, 0);
        i.extend(s);
        t.record(1, &i);
        let mut b = sel("log(bool)");
        b.extend(w(1));
        t.record(2, &b);
        t.record(1, &[0xde, 0xad, 0xbe, 0xef, 1]);
        assert_eq!(t.messages[0].args, Some(vec!["hi".into(), "42".into()]));
        assert_eq!(
            t.messages[0].signature.as_deref(),
            Some("log(string,uint256)")
        );
        assert_eq!(t.messages[1].args, Some(vec!["true".into()]));
        assert_eq!(t.messages[1].depth, 2);
        assert_eq!(t.messages[2].signature, None);
        assert_eq!(
            t.messages[2].raw.as_ref().map(|b| &b[..]),
            Some(&[0xde, 0xad, 0xbe, 0xef, 1][..])
        );
        // a lying offset does not decode and does not panic
        let mut bad = sel("log(string)");
        bad.extend(w(u64::MAX));
        t.record(1, &bad);
        assert_eq!(t.messages[3].args, None);
        assert!(t.messages[3].raw.is_some());
    }

    #[test]
    fn the_budget_holds_against_a_flood() {
        let mut t = ConsoleTrace::default();
        let big = vec![0xab; 100_000];
        for _ in 0..1000 {
            t.record(1, &big);
        }
        assert_eq!(t.messages.len(), MAX_MESSAGES);
        assert_eq!(t.dropped, 1000 - 256 /* MAX_MESSAGES */);
        assert!(t
            .messages
            .iter()
            .all(|m| m.raw.as_ref().is_some_and(|r| r.len() <= MAX_INPUT)));
    }
}
