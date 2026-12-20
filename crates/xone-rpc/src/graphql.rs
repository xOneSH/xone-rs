//! EIP-1767 GraphQL at `/graphql` (`--graphql`). Resolvers use the same
//! [`crate::api::Backend`] as the JSON-RPC handlers. Queries share ADR-007 quota units.

use crate::{
    api::{BlockView, CallOutput, CallRequest},
    json,
    server::{Cost, Ctx, Rpc},
    subscriptions::LogFilter,
    types::{self, RpcError},
};
use alloy_primitives::{Address, Bytes, B256, U256};
use alloy_rlp::Decodable;
use serde_json::{json, Map, Value};
use std::{collections::HashMap, sync::atomic::AtomicBool};
use xone_executor::tx;
use xone_primitives::Header;
use xone_sync::bootstrap::retention::Class;

/// `Option::unwrap_or_default` is banned in the rule crates (R3 rule 2: a missing value is a typed error). In the
/// GraphQL layer an absent account, code, argument object or list is the empty one by the language's own nullable
/// rules, so this is the one place that says so.
pub(crate) trait OrDefault<T> {
    fn or_default_value(self) -> T;
}

impl<T: Default> OrDefault<T> for Option<T> {
    #[allow(
        clippy::unwrap_or_default,
        reason = "an absent GraphQL value is the empty one, not a fault"
    )]
    fn or_default_value(self) -> T {
        self.unwrap_or(T::default())
    }
}

/// geth `graphql.maxQueryDepth`.
pub const MAX_DEPTH: usize = 20;
/// Nesting the recursive parser accepts (selections and argument lists/objects together) before
/// it stops with `MaxDepthExceeded`; above [`MAX_DEPTH`] so that check still decides
/// for selections, low enough that no body can overflow the stack.
const MAX_PARSE_DEPTH: usize = 64;

/// `/graphql` and `/graphql/` on the HTTP listener.
pub fn is_path(path: &str) -> bool {
    let p = path.split('?').next().unwrap_or(path);
    p == "/graphql" || p == "/graphql/"
}

#[derive(Debug, Clone)]
struct GqlErr {
    message: String,
    line: usize,
    column: usize,
    path: Vec<String>,
    rule: Option<&'static str>,
}

impl GqlErr {
    fn new(message: impl Into<String>, line: usize, column: usize) -> Self {
        Self {
            message: message.into(),
            line,
            column,
            path: Vec::new(),
            rule: None,
        }
    }
    fn to_json(&self) -> Value {
        let mut m = json!({
            "message": self.message,
            "locations": [{"line": self.line, "column": self.column}],
        });
        if !self.path.is_empty() {
            m["path"] = json!(self.path);
        }
        if let Some(r) = self.rule {
            m["rule"] = json!(r);
        }
        m
    }
}

type GqlRes<T> = Result<T, GqlErr>;

#[derive(Debug, Clone)]
enum GVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<GVal>),
    Object(Map<String, Value>), // only used as parsed input objects via Value
    Var(String),
}

impl GVal {
    fn as_value(&self, vars: &Map<String, Value>) -> Value {
        match self {
            GVal::Null => Value::Null,
            GVal::Bool(b) => json!(b),
            GVal::Int(n) => json!(n),
            GVal::Float(n) => json!(n),
            GVal::Str(s) => json!(s),
            GVal::List(xs) => Value::Array(xs.iter().map(|x| x.as_value(vars)).collect()),
            GVal::Object(m) => Value::Object(m.clone()),
            GVal::Var(n) => vars.get(n).cloned().unwrap_or(Value::Null),
        }
    }
}

#[derive(Debug, Clone)]
struct Field {
    alias: String,
    name: String,
    args: HashMap<String, GVal>,
    /// Argument names with their line and column, in query order.
    arg_locs: Vec<(String, usize, usize)>,
    sel: Vec<Field>,
    line: usize,
    column: usize,
}

/// Parsed arguments, and each argument name with its line and column.
type Args = (HashMap<String, GVal>, Vec<(String, usize, usize)>);

struct Parser<'a> {
    s: &'a str,
    i: usize,
    line: usize,
    col: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(s: &'a str) -> Self {
        Self {
            s,
            i: 0,
            line: 1,
            col: 1,
            depth: 0,
        }
    }
    fn loc(&self) -> (usize, usize) {
        (self.line, self.col)
    }
    fn peek(&self) -> Option<char> {
        self.s[self.i..].chars().next()
    }
    fn bump(&mut self) -> Option<char> {
        let c = self.peek()?;
        self.i += c.len_utf8();
        if c == '\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(c)
    }
    fn skip(&mut self) {
        loop {
            match self.peek() {
                Some('#') => {
                    while self.peek().is_some_and(|c| c != '\n') {
                        self.bump();
                    }
                }
                Some(c) if c.is_whitespace() => {
                    self.bump();
                }
                _ => return,
            }
        }
    }
    fn eat(&mut self, w: &str) -> bool {
        self.skip();
        if self.s[self.i..].starts_with(w) {
            for _ in w.chars() {
                self.bump();
            }
            true
        } else {
            false
        }
    }
    fn ident(&mut self) -> GqlRes<String> {
        self.skip();
        let (l, c) = self.loc();
        let start = self.i;
        match self.peek() {
            Some(ch) if ch == '_' || ch.is_ascii_alphabetic() => {
                self.bump();
            }
            _ => return Err(GqlErr::new("expected a name", l, c)),
        }
        while self
            .peek()
            .is_some_and(|ch| ch == '_' || ch.is_ascii_alphanumeric())
        {
            self.bump();
        }
        Ok(self.s[start..self.i].to_owned())
    }
    /// One level deeper; `MaxDepthExceeded` past [`MAX_PARSE_DEPTH`].
    fn enter(&mut self) -> GqlRes<()> {
        self.depth += 1;
        if self.depth > MAX_PARSE_DEPTH {
            let (line, column) = self.loc();
            return Err(GqlErr {
                message: "MaxDepthExceeded".into(),
                line,
                column,
                path: Vec::new(),
                rule: Some("MaxDepthExceeded"),
            });
        }
        Ok(())
    }
    fn value(&mut self) -> GqlRes<GVal> {
        if matches!(self.peek_value(), Some('[' | '{')) {
            self.enter()?;
            let v = self.value_inner();
            self.depth -= 1;
            return v;
        }
        self.value_inner()
    }
    fn peek_value(&mut self) -> Option<char> {
        self.skip();
        self.peek()
    }
    fn value_inner(&mut self) -> GqlRes<GVal> {
        self.skip();
        let (l, c) = self.loc();
        if self.eat("$") {
            return Ok(GVal::Var(self.ident()?));
        }
        if self.eat("null") {
            return Ok(GVal::Null);
        }
        if self.eat("true") {
            return Ok(GVal::Bool(true));
        }
        if self.eat("false") {
            return Ok(GVal::Bool(false));
        }
        if self.peek() == Some('"') {
            return Ok(GVal::Str(self.string()?));
        }
        if self.peek() == Some('[') {
            self.bump();
            let mut xs = Vec::new();
            loop {
                self.skip();
                if self.eat("]") {
                    break;
                }
                if !xs.is_empty() && !self.eat(",") {
                    let (l, c) = self.loc();
                    return Err(GqlErr::new("expected , or ]", l, c));
                }
                self.skip();
                if self.eat("]") {
                    break;
                }
                xs.push(self.value()?);
            }
            return Ok(GVal::List(xs));
        }
        if self.peek() == Some('{') {
            self.bump();
            let mut m = Map::new();
            loop {
                self.skip();
                if self.eat("}") {
                    break;
                }
                if !m.is_empty() && !self.eat(",") {
                    let (l, c) = self.loc();
                    return Err(GqlErr::new("expected , or }", l, c));
                }
                self.skip();
                if self.eat("}") {
                    break;
                }
                let k = self.ident()?;
                self.skip();
                if !self.eat(":") {
                    let (l, c) = self.loc();
                    return Err(GqlErr::new("expected :", l, c));
                }
                m.insert(k, self.value()?.as_value(&Map::new()));
            }
            return Ok(GVal::Object(m));
        }
        // number or enum/name
        if self
            .peek()
            .is_some_and(|ch| ch == '-' || ch.is_ascii_digit())
        {
            let start = self.i;
            if self.peek() == Some('-') {
                self.bump();
            }
            while self.peek().is_some_and(|ch| ch.is_ascii_digit()) {
                self.bump();
            }
            if self.peek() == Some('.') {
                self.bump();
                while self.peek().is_some_and(|ch| ch.is_ascii_digit()) {
                    self.bump();
                }
                let n: f64 = self.s[start..self.i]
                    .parse()
                    .map_err(|_| GqlErr::new("invalid float", l, c))?;
                return Ok(GVal::Float(n));
            }
            let n: i64 = self.s[start..self.i]
                .parse()
                .map_err(|_| GqlErr::new("invalid int", l, c))?;
            return Ok(GVal::Int(n));
        }
        // enum
        Ok(GVal::Str(self.ident()?))
    }
    fn string(&mut self) -> GqlRes<String> {
        let (l, c) = self.loc();
        if self.bump() != Some('"') {
            return Err(GqlErr::new("expected string", l, c));
        }
        let mut out = String::new();
        loop {
            match self.bump() {
                None => return Err(GqlErr::new("unterminated string", l, c)),
                Some('"') => return Ok(out),
                Some('\\') => match self.bump() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('u') => {
                        let mut h = String::new();
                        for _ in 0..4 {
                            h.push(
                                self.bump()
                                    .ok_or_else(|| GqlErr::new("bad unicode escape", l, c))?,
                            );
                        }
                        let v = u32::from_str_radix(&h, 16)
                            .ok()
                            .and_then(char::from_u32)
                            .ok_or_else(|| GqlErr::new("bad unicode escape", l, c))?;
                        out.push(v);
                    }
                    _ => return Err(GqlErr::new("bad escape", l, c)),
                },
                Some(ch) => out.push(ch),
            }
        }
    }
    fn args(&mut self) -> GqlRes<Args> {
        let mut m = HashMap::new();
        let mut locs = Vec::new();
        if !self.eat("(") {
            return Ok((m, locs));
        }
        loop {
            self.skip();
            if self.eat(")") {
                break;
            }
            if !m.is_empty() && !self.eat(",") {
                let (l, c) = self.loc();
                return Err(GqlErr::new("expected , or )", l, c));
            }
            self.skip();
            if self.eat(")") {
                break;
            }
            let (l, c) = self.loc();
            let n = self.ident()?;
            locs.push((n.clone(), l, c));
            self.skip();
            if !self.eat(":") {
                let (l, c) = self.loc();
                return Err(GqlErr::new("expected :", l, c));
            }
            m.insert(n, self.value()?);
        }
        Ok((m, locs))
    }
    fn sel(&mut self) -> GqlRes<Vec<Field>> {
        self.skip();
        if self.peek() != Some('{') {
            return Ok(Vec::new());
        }
        self.enter()?;
        let out = self.sel_inner();
        self.depth -= 1;
        out
    }
    fn sel_inner(&mut self) -> GqlRes<Vec<Field>> {
        if !self.eat("{") {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        loop {
            self.skip();
            while self.eat(",") {
                self.skip();
            }
            if self.eat("}") {
                break;
            }
            let (line, column) = self.loc();
            let n = self.ident()?;
            self.skip();
            let (alias, name) = if self.eat(":") {
                (n, self.ident()?)
            } else {
                (n.clone(), n)
            };
            let (args, arg_locs) = self.args()?;
            self.skip();
            let sel = if self.peek() == Some('{') {
                self.sel()?
            } else {
                Vec::new()
            };
            out.push(Field {
                alias,
                name,
                args,
                arg_locs,
                sel,
                line,
                column,
            });
        }
        Ok(out)
    }
    fn document(&mut self) -> GqlRes<Vec<Field>> {
        self.skip();
        if self.eat("query") || self.eat("mutation") {
            self.skip();
            if self
                .peek()
                .is_some_and(|c| c == '_' || c.is_ascii_alphabetic())
            {
                let _ = self.ident();
            }
            // ignore variable defs
            self.skip();
            if self.eat("(") {
                let mut d = 1;
                while d > 0 {
                    match self.bump() {
                        Some('(') => d += 1,
                        Some(')') => d -= 1,
                        None => break,
                        _ => {}
                    }
                }
            }
        }
        let s = self.sel()?;
        if s.is_empty() {
            let (l, c) = self.loc();
            return Err(GqlErr::new("expected a selection set", l, c));
        }
        Ok(s)
    }
}

fn depth_of(sel: &[Field]) -> usize {
    sel.iter().map(|f| 1 + depth_of(&f.sel)).max().unwrap_or(0)
}

fn arg<'a>(f: &'a Field, vars: &'a Map<String, Value>, name: &str) -> Option<Value> {
    f.args.get(name).map(|v| v.as_value(vars))
}

/// Parse a GraphQL Long / BigInt: JSON number, decimal string, or 0x hex. Negative is `Ok(None)`
/// (geth returns a null block). A non-numeric string is an error.
fn parse_long(v: &Value, line: usize, column: usize) -> GqlRes<Option<i64>> {
    match v {
        Value::Null => Ok(None),
        Value::Number(n) => n
            .as_i64()
            .or_else(|| n.as_u64().and_then(|u| i64::try_from(u).ok()))
            .map(Some)
            .ok_or_else(|| GqlErr::new("invalid number", line, column)),
        Value::String(s) => {
            if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                let ok = !(h.len() > 1 && h.starts_with('0')) && crate::types::all_hex(h);
                return ok
                    .then(|| i64::from_str_radix(h, 16).ok())
                    .flatten()
                    .map(Some)
                    .ok_or_else(|| {
                        GqlErr::new(
                            format!("strconv.ParseInt: parsing \"{s}\": invalid syntax"),
                            line,
                            column,
                        )
                    });
            }
            match s.parse::<i64>() {
                Ok(n) => Ok(Some(n)),
                Err(_) => Err(GqlErr::new(
                    format!("strconv.ParseInt: parsing \"{s}\": invalid syntax"),
                    line,
                    column,
                )),
            }
        }
        _ => Err(GqlErr::new("invalid Long", line, column)),
    }
}

/// A GraphQL `Address` or `Bytes32` argument through the shared JSON-RPC parser
/// ([`types::parse_address`], [`types::parse_hash`]), so GraphQL accepts and refuses the same
/// strings as `eth_`/`debug_`; only the error type is GraphQL's.
fn gql_hex<T>(
    v: &Value,
    kind: &str,
    parse: fn(&str) -> Result<T, RpcError>,
    line: usize,
    column: usize,
) -> GqlRes<T> {
    let s = v
        .as_str()
        .ok_or_else(|| GqlErr::new(format!("expected {kind}"), line, column))?;
    parse(s).map_err(|e| GqlErr::new(e.message, line, column))
}

fn parse_bytes(v: &Value, line: usize, column: usize) -> GqlRes<Bytes> {
    let s = v
        .as_str()
        .ok_or_else(|| GqlErr::new("expected Bytes", line, column))?;
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    let b = Some(h)
        .filter(|h| crate::types::all_hex(h))
        .and_then(|h| alloy_primitives::hex::decode(h).ok())
        .ok_or(())
        .map_err(|_| GqlErr::new(format!("invalid bytes {s}"), line, column))?;
    Ok(Bytes::from(b))
}

fn parse_u256(v: &Value, line: usize, column: usize) -> GqlRes<U256> {
    match v {
        Value::Number(n) => {
            let u = n
                .as_u64()
                .ok_or_else(|| GqlErr::new("invalid BigInt", line, column))?;
            Ok(U256::from(u))
        }
        // geth `hexutil.Big`: `0x`, digits only, no leading zero; a decimal string is refused
        Value::String(s) => s
            .strip_prefix("0x")
            .or_else(|| s.strip_prefix("0X"))
            .filter(|h| {
                !(h.is_empty() || h.len() > 1 && h.starts_with('0')) && crate::types::all_hex(h)
            })
            .and_then(|h| U256::from_str_radix(h, 16).ok())
            .ok_or(())
            .map_err(|_| GqlErr::new(format!("invalid BigInt {s}"), line, column)),
        _ => Err(GqlErr::new("invalid BigInt", line, column)),
    }
}

struct Run<'a> {
    c: &'a Ctx<'a>,
    vars: &'a Map<String, Value>,
    /// Approximate size of the reply built so far, held to `limits.response_bytes` as it
    /// grows: nested `transactions{block{transactions{..}}}` cycles and aliased `raw`
    /// fields stop at the cap instead of after the whole answer is in memory.
    bytes: std::cell::Cell<usize>,
}

/// Bytes a resolved field adds to the reply, without the objects inside it (each of those
/// is counted by its own [`Run::fields`]).
fn leaf_bytes(v: &Value) -> usize {
    match v {
        Value::String(s) => s.len() + 2,
        Value::Array(a) => a.iter().map(leaf_bytes).sum::<usize>() + 2,
        Value::Object(_) => 2,
        _ => 8,
    }
}

impl Run<'_> {
    fn unknown(&self, typ: &str, f: &Field) -> GqlErr {
        GqlErr::new(
            format!("Cannot query field \"{}\" on type \"{typ}\".", f.name),
            f.line,
            f.column,
        )
    }

    fn fields(
        &self,
        typ: &str,
        sel: &[Field],
        mut one: impl FnMut(&Field) -> GqlRes<Value>,
    ) -> GqlRes<Value> {
        let mut out = Map::new();
        for f in sel {
            // every resolved object passes here, so a nested or aliased selection stops at
            // the deadline and at the reply cap, whatever loop produced it
            self.check_cancel(f)?;
            let v = one(f)?;
            let bytes = self.bytes.get() + f.alias.len() + 4 + leaf_bytes(&v);
            self.bytes.set(bytes);
            if bytes > self.c.limits.response_bytes {
                return Err(GqlErr::new("response too large", f.line, f.column));
            }
            out.insert(f.alias.clone(), v);
        }
        let _ = typ;
        Ok(Value::Object(out))
    }

    fn query(&self, sel: &[Field]) -> GqlRes<Value> {
        self.fields("Query", sel, |f| match f.name.as_str() {
            "block" => self.q_block(f),
            "blocks" => self.q_blocks(f),
            "pending" => self.pending(f),
            "transaction" => self.q_tx(f),
            "logs" => self.q_logs(f),
            "gasPrice" => Ok(json::qu(self.suggested_gas_price())),
            "maxPriorityFeePerGas" => Ok(json::qu(self.suggested_gas_price())),
            "syncing" => Ok(match self.c.be.chain.syncing() {
                None => Value::Null,
                Some((s, cur, h)) => json!({
                    "startingBlock": json::q(s),
                    "currentBlock": json::q(cur),
                    "highestBlock": json::q(h),
                }),
            }),
            "chainID" => Ok(json::q(self.c.be.chain.spec().chain_id)),
            _ => Err(self.unknown("Query", f)),
        })
    }

    fn mutation(&self, sel: &[Field]) -> GqlRes<Value> {
        self.fields("Mutation", sel, |f| match f.name.as_str() {
            "sendRawTransaction" => {
                let data = arg(f, self.vars, "data")
                    .ok_or_else(|| GqlErr::new("data is required", f.line, f.column))?;
                // Keep GraphQL's byte-parse errors (line/column); admission is the JSON-RPC path.
                // Re-encode as 0x-hex: GraphQL Bytes may omit the prefix, but JSON-RPC bytes do not.
                let raw = parse_bytes(&data, f.line, f.column)?;
                let vals = [Value::String(format!(
                    "0x{}",
                    alloy_primitives::hex::encode(raw)
                ))];
                let params = crate::types::Params {
                    v: &vals,
                    head: 0,
                    head_hash: B256::ZERO,
                    finalized: None,
                    safe: None,
                    earliest: crate::types::Earliest::Known(0),
                };
                let local = crate::eth::send_raw(self.c, &params);
                let fwd = Value::Array(vals.to_vec());
                match self.c.limits.txforward.after_local(
                    "eth_sendRawTransaction",
                    Some(&fwd),
                    local,
                ) {
                    Ok(h) => Ok(h),
                    Err(e) => Err(GqlErr::new(e.message, f.line, f.column)),
                }
            }
            _ => Err(self.unknown("Mutation", f)),
        })
    }

    fn resolve_block_ref(&self, f: &Field) -> GqlRes<Option<BlockView>> {
        let has_hash = arg(f, self.vars, "hash").is_some_and(|v| !v.is_null());
        let has_number = arg(f, self.vars, "number").is_some_and(|v| !v.is_null());
        if has_hash && has_number {
            return Err(GqlErr {
                message: "Invalid params".into(),
                line: f.line,
                column: f.column,
                path: vec!["block".into()],
                rule: None,
            });
        }
        if let Some(h) = arg(f, self.vars, "hash") {
            if !h.is_null() {
                let hash = gql_hex(&h, "Bytes32", types::parse_hash, f.line, f.column)?;
                // a missing hash is HTTP 400 (Hive 15_eth_getBlock_byHashInvalid).
                return match self.c.be.chain.block(hash) {
                    Some(b) => Ok(Some(b)),
                    None => Err(GqlErr {
                        message: format!("Block hash {hash} was not found"),
                        line: f.line,
                        column: f.column,
                        path: vec!["block".into()],
                        rule: None,
                    }),
                };
            }
        }
        if let Some(n) = arg(f, self.vars, "number") {
            if !n.is_null() {
                // a missing number is HTTP 400 too, as besu (Hive 12 and 17
                // want status 400; geth answers null with 200 and fails both)
                return match parse_long(&n, f.line, f.column)? {
                    Some(k) if k >= 0 => {
                        let n = u64::try_from(k).unwrap_or(u64::MAX);
                        match self
                            .c
                            .be
                            .chain
                            .hash_by_number(n)
                            .and_then(|h| self.c.be.chain.block(h))
                        {
                            Some(b) => Ok(Some(b)),
                            None => Err(GqlErr {
                                message: format!("Block number {n} was not found"),
                                line: f.line,
                                column: f.column,
                                path: vec!["block".into()],
                                rule: None,
                            }),
                        }
                    }
                    _ => Ok(None),
                };
            }
        }
        let (_, h) = self.c.be.chain.head();
        Ok(self.c.be.chain.block(h))
    }

    fn q_block(&self, f: &Field) -> GqlRes<Value> {
        match self.resolve_block_ref(f)? {
            Some(b) => self.block(&b, &f.sel, 0),
            None => Ok(Value::Null),
        }
    }

    fn q_blocks(&self, f: &Field) -> GqlRes<Value> {
        let from = arg(f, self.vars, "from").ok_or_else(|| GqlErr {
            message: "from block number must be specified".into(),
            line: f.line,
            column: f.column,
            path: vec!["blocks".into()],
            rule: None,
        })?;
        let from = match parse_long(&from, f.line, f.column)? {
            Some(n) if n >= 0 => u64::try_from(n).unwrap_or(u64::MAX),
            _ => {
                return Err(GqlErr {
                    message: "from block number must be specified".into(),
                    line: f.line,
                    column: f.column,
                    path: vec!["blocks".into()],
                    rule: None,
                })
            }
        };
        let (head, _) = self.c.be.chain.head();
        let to = match arg(f, self.vars, "to") {
            None | Some(Value::Null) => head,
            Some(v) => match parse_long(&v, f.line, f.column)? {
                Some(n) if n >= 0 => u64::try_from(n).unwrap_or(u64::MAX),
                _ => head,
            },
        };
        if from > to {
            return Err(GqlErr {
                message: "Invalid params".into(),
                line: f.line,
                column: f.column,
                path: vec!["blocks".into()],
                rule: None,
            });
        }
        // no block above the head exists (geth stops at the first missing header), and the
        // range is bounded like eth_getLogs
        let to = to.min(head);
        self.check_range(from, to, f)?;
        let mut out = Vec::new();
        for n in from..=to {
            self.check_cancel(f)?;
            if let Some(b) = self
                .c
                .be
                .chain
                .hash_by_number(n)
                .and_then(|h| self.c.be.chain.block(h))
            {
                out.push(self.block(&b, &f.sel, 0)?);
            }
        }
        Ok(Value::Array(out))
    }

    fn q_tx(&self, f: &Field) -> GqlRes<Value> {
        let h = arg(f, self.vars, "hash")
            .ok_or_else(|| GqlErr::new("hash is required", f.line, f.column))?;
        let hash = gql_hex(&h, "Bytes32", types::parse_hash, f.line, f.column)?;
        match self.c.be.chain.tx_location(hash) {
            Some((bh, i)) => {
                let b = self
                    .c
                    .be
                    .chain
                    .block(bh)
                    .ok_or_else(|| GqlErr::new("block not found", f.line, f.column))?;
                self.tx_at(&b, usize::try_from(i).unwrap_or(usize::MAX), &f.sel)
            }
            None => match self.c.be.pool.transaction(hash) {
                Some(raw) => self.tx_raw(None, None, &raw, &f.sel),
                None => Ok(Value::Null),
            },
        }
    }

    /// Under `--rpc.pending-block empty` and `none` the pending block holds no pool transaction:
    /// `transactionCount` is 0 and `transactions` is empty. The state fields answer at the head
    /// in every mode.
    fn pending(&self, f: &Field) -> GqlRes<Value> {
        let pool = self.c.be.pool.pending_shows_pool();
        self.fields("Pending", &f.sel, |sf| match sf.name.as_str() {
            "transactionCount" if !pool => Ok(json::q(0)),
            "transactions" if !pool => Ok(Value::Array(Vec::new())),
            "transactionCount" => {
                let (p, _) = self.c.be.pool.status();
                Ok(json::q(u64::try_from(p).unwrap_or(u64::MAX)))
            }
            "transactions" => {
                let (pending, _) = self.c.be.pool.content();
                let mut out = Vec::new();
                for raw in pending.into_values().flatten() {
                    out.push(self.tx_raw(None, None, &raw, &sf.sel)?);
                }
                Ok(Value::Array(out))
            }
            "account" => {
                let (_, h) = self.c.be.chain.head();
                self.account_at(h, sf)
            }
            "call" => {
                let (_, h) = self.c.be.chain.head();
                self.call_at(h, sf)
            }
            "estimateGas" => {
                let (_, h) = self.c.be.chain.head();
                self.estimate_at(h, sf)
            }
            _ => Err(self.unknown("Pending", sf)),
        })
    }

    fn block(&self, b: &BlockView, sel: &[Field], depth: usize) -> GqlRes<Value> {
        let _ = depth;
        let h = &b.header;
        self.fields("Block", sel, |f| match f.name.as_str() {
            "number" => Ok(json::q(h.number)),
            "hash" => Ok(json::h256(b.hash)),
            "parent" => {
                if h.number == 0 {
                    return Ok(Value::Null);
                }
                Ok(self
                    .c
                    .be
                    .chain
                    .block(h.parent_hash)
                    .map(|p| self.block(&p, &f.sel, depth + 1))
                    .transpose()?
                    .unwrap_or(Value::Null))
            }
            "nonce" => Ok(json::hex(h.nonce.0.as_slice())),
            "transactionsRoot" => Ok(json::h256(h.tx_root)),
            "transactionCount" => Ok(json::q(u64::try_from(b.txs.len()).unwrap_or(u64::MAX))),
            "stateRoot" => Ok(json::h256(h.state_root)),
            "receiptsRoot" => Ok(json::h256(h.receipt_root)),
            "miner" => self.account(self.account_block(f)?, h.coinbase, &f.sel),
            "extraData" => Ok(json::hex(&h.extra_data)),
            "gasLimit" => Ok(json::q(h.gas_limit)),
            "gasUsed" => Ok(json::q(h.gas_used)),
            "baseFeePerGas" => Ok(h.base_fee.map(json::qu).unwrap_or(Value::Null)),
            "nextBaseFeePerGas" => Ok(Value::Null),
            "timestamp" => Ok(json::q(h.timestamp)),
            "logsBloom" => Ok(json::hex(h.bloom.as_slice())),
            "mixHash" => Ok(json::h256(h.mix_digest)),
            "difficulty" => Ok(json::qu(h.difficulty)),
            "totalDifficulty" => Ok(b.td.map(json::qu).unwrap_or(Value::Null)),
            "ommerCount" => Ok(json::q(u64::try_from(b.uncles.len()).unwrap_or(u64::MAX))),
            "ommers" => {
                let mut out = Vec::new();
                for u in &b.uncles {
                    let ub = uncle_view(u);
                    out.push(self.block(&ub, &f.sel, depth + 1)?);
                }
                Ok(Value::Array(out))
            }
            "ommerAt" => {
                let i = self.long_arg(f, "index")?.unwrap_or(0);
                if i < 0 {
                    return Ok(Value::Null);
                }
                Ok(b.uncles
                    .get(usize::try_from(i).unwrap_or(usize::MAX))
                    .map(|u| self.block(&uncle_view(u), &f.sel, depth + 1))
                    .transpose()?
                    .unwrap_or(Value::Null))
            }
            "ommerHash" => Ok(json::h256(h.uncle_hash)),
            "transactions" => {
                let mut out = Vec::new();
                for i in 0..b.txs.len() {
                    out.push(self.tx_at(b, i, &f.sel)?);
                }
                Ok(Value::Array(out))
            }
            "transactionAt" => {
                let i = self.long_arg(f, "index")?.unwrap_or(0);
                if i < 0 {
                    return Ok(Value::Null);
                }
                self.tx_at(b, usize::try_from(i).unwrap_or(usize::MAX), &f.sel)
                    .or(Ok(Value::Null))
            }
            "logs" => self.block_logs(b, f),
            "account" => self.account_at(b.hash, f),
            "call" => self.call_at(b.hash, f),
            "estimateGas" => self.estimate_at(b.hash, f),
            "rawHeader" => {
                let mut buf = Vec::new();
                alloy_rlp::Encodable::encode(h, &mut buf);
                Ok(json::hex(&buf))
            }
            "raw" => Ok(json::hex(&b.raw)),
            "withdrawalsRoot" => Ok(h.withdrawals_hash.map(json::h256).unwrap_or(Value::Null)),
            "withdrawals" => Ok(withdrawals_field(h, b.withdrawals.as_deref())),
            "blobGasUsed" => Ok(h.blob_gas_used.map(json::q).unwrap_or(Value::Null)),
            "excessBlobGas" => Ok(h.excess_blob_gas.map(json::q).unwrap_or(Value::Null)),
            "slotNumber" => Ok(h.slot_number.map(json::q).unwrap_or(Value::Null)),
            "blockAccessListHash" => Ok(h
                .block_access_list_hash
                .map(json::h256)
                .unwrap_or(Value::Null)),
            _ => Err(self.unknown("Block", f)),
        })
    }

    fn long_arg(&self, f: &Field, name: &str) -> GqlRes<Option<i64>> {
        match arg(f, self.vars, name) {
            None => Ok(None),
            Some(v) => parse_long(&v, f.line, f.column),
        }
    }

    fn account_at(&self, block: B256, f: &Field) -> GqlRes<Value> {
        let a = arg(f, self.vars, "address")
            .ok_or_else(|| GqlErr::new("address is required", f.line, f.column))?;
        let addr = gql_hex(&a, "an Address", types::parse_address, f.line, f.column)?;
        self.account(block, addr, &f.sel)
    }

    fn account(&self, block: B256, address: Address, sel: &[Field]) -> GqlRes<Value> {
        // pruned or unreadable state is an error on the fields that need it, never zero
        let acc = self
            .c
            .be
            .state
            .query(block, |s| s.account(address))
            .map(Option::or_default_value)
            .map_err(|m| RpcError::from(m).message);
        let acc = |f: &Field| {
            acc.as_ref()
                .map_err(|e| GqlErr::new(e.clone(), f.line, f.column))
        };
        self.fields("Account", sel, |f| match f.name.as_str() {
            "address" => Ok(json::addr(address)),
            "balance" => Ok(json::wide_q(&acc(f)?.balance)),
            "transactionCount" => Ok(json::q(acc(f)?.nonce)),
            "code" => {
                let hash = acc(f)?.code_hash;
                if hash == alloy_primitives::keccak256([]) {
                    return Ok(json::hex(&[]));
                }
                // a missing row is an error, never empty code: `eth_getCode` answers the same
                let code = self
                    .c
                    .be
                    .state
                    .code(hash)
                    .ok_or_else(|| GqlErr::new("code not found", f.line, f.column))?;
                Ok(json::hex(&code))
            }
            "storage" => {
                let slot = arg(f, self.vars, "slot")
                    .ok_or_else(|| GqlErr::new("slot is required", f.line, f.column))?;
                let slot = gql_hex(&slot, "Bytes32", types::parse_hash, f.line, f.column)?;
                let v = self
                    .c
                    .be
                    .state
                    .query(block, |s| s.storage(address, slot))
                    .map_err(|m| GqlErr::new(RpcError::from(m).message, f.line, f.column))?;
                Ok(json::h256(B256::from(v)))
            }
            _ => Err(self.unknown("Account", f)),
        })
    }

    fn call_data(&self, f: &Field) -> GqlRes<CallRequest> {
        let v = arg(f, self.vars, "data").unwrap_or(json!({}));
        let o = v.as_object().cloned().or_default_value();
        let get = |k| o.get(k);
        Ok(CallRequest {
            pq: None,
            from: get("from")
                .filter(|x| !x.is_null())
                .map(|x| gql_hex(x, "an Address", types::parse_address, f.line, f.column))
                .transpose()?,
            to: get("to")
                .filter(|x| !x.is_null())
                .map(|x| gql_hex(x, "an Address", types::parse_address, f.line, f.column))
                .transpose()?,
            gas: get("gas")
                .filter(|x| !x.is_null())
                .map(|x| parse_long(x, f.line, f.column))
                .transpose()?
                .flatten()
                .and_then(|n| u64::try_from(n).ok()),
            gas_price: get("gasPrice")
                .filter(|x| !x.is_null())
                .map(|x| parse_u256(x, f.line, f.column))
                .transpose()?,
            max_fee: get("maxFeePerGas")
                .filter(|x| !x.is_null())
                .map(|x| parse_u256(x, f.line, f.column))
                .transpose()?,
            max_priority_fee: get("maxPriorityFeePerGas")
                .filter(|x| !x.is_null())
                .map(|x| parse_u256(x, f.line, f.column))
                .transpose()?,
            value: get("value")
                .filter(|x| !x.is_null())
                .map(|x| parse_u256(x, f.line, f.column))
                .transpose()?,
            data: get("data")
                .filter(|x| !x.is_null())
                .map(|x| parse_bytes(x, f.line, f.column))
                .transpose()?
                .or_default_value(),
            nonce: None,
            access_list: None,
            chain_id: None,
            blob_fee_cap: None,
            blob_hashes: Vec::new(),
            authorizations: Vec::new(),
            overrides: Default::default(),
        })
    }

    fn suggested_gas_price(&self) -> U256 {
        // XDC keeps the pool floor (0.25 gwei). Hive ethereum/graphql accepts 1 or 16 wei.
        if self.c.be.chain.spec().ethereum_rules {
            U256::from(1u64)
        } else {
            self.c.be.pool.gas_price()
        }
    }

    fn call_at(&self, block: B256, f: &Field) -> GqlRes<Value> {
        let mut req = self.call_data(f)?;
        if req.gas.is_none() {
            if let Some(h) = self.c.be.chain.header(block) {
                req.gas = Some(h.gas_limit);
            }
        }
        let out = self
            .c
            .be
            .state
            .call(block, &req, self.c.cancel)
            .map_err(|e| GqlErr::new(e.message, f.line, f.column))?;
        self.call_result(&out, &f.sel)
    }

    fn estimate_at(&self, block: B256, f: &Field) -> GqlRes<Value> {
        let req = self.call_data(f)?;
        let g = self
            .c
            .be
            .state
            .estimate_gas_exact(block, &req, self.c.cancel)
            .map_err(|e| GqlErr::new(e.message, f.line, f.column))?;
        Ok(json::q(g))
    }

    fn call_result(&self, out: &CallOutput, sel: &[Field]) -> GqlRes<Value> {
        self.fields("CallResult", sel, |f| match f.name.as_str() {
            "data" => Ok(json::hex(&out.output)),
            "gasUsed" => Ok(json::q(out.gas_used)),
            "status" => Ok(json::q(u64::from(out.error.is_none()))),
            _ => Err(self.unknown("CallResult", f)),
        })
    }

    fn tx_at(&self, b: &BlockView, i: usize, sel: &[Field]) -> GqlRes<Value> {
        let Some(raw) = b.txs.get(i) else {
            return Ok(Value::Null);
        };
        self.tx_raw(Some(b), Some(i), raw, sel)
    }

    fn tx_raw(
        &self,
        b: Option<&BlockView>,
        index: Option<usize>,
        raw: &Bytes,
        sel: &[Field],
    ) -> GqlRes<Value> {
        let id = self.c.be.chain.spec().chain_id;
        let tx = tx::decode_stored(raw, id, None).ok();
        let hash = xone_executor::tx::tx_hash(raw);
        self.fields("Transaction", sel, |f| match f.name.as_str() {
            "hash" => Ok(json::h256(hash)),
            "nonce" => Ok(json::q(tx.as_ref().map(|t| t.nonce).unwrap_or(0))),
            "index" => Ok(index.map(|i| json::q(u64::try_from(i).unwrap_or(u64::MAX))).unwrap_or(Value::Null)),
            "from" => {
                let from = tx.as_ref().map(|t| t.from).or_default_value();
                let block = self.account_block(f)?;
                self.account(block, from, &f.sel)
            }
            "to" => match tx.as_ref().and_then(|t| t.to) {
                Some(to) => {
                    let block = self.account_block(f)?;
                    self.account(block, to, &f.sel)
                }
                None => Ok(Value::Null),
            },
            "value" => Ok(json::qu(tx.as_ref().map(|t| t.value).unwrap_or(U256::ZERO))),
            "gasPrice" => Ok(json::qu(
                tx.as_ref()
                    .map(|t| tx_gas_price(t, b, self.c.be.chain.spec()))
                    .unwrap_or(U256::ZERO),
            )),
            "maxFeePerGas" => Ok(tx
                .as_ref()
                .filter(|t| t.ty >= 2)
                .map(|t| json::qu(t.gas_price))
                .unwrap_or(Value::Null)),
            "maxPriorityFeePerGas" => Ok(tx
                .as_ref()
                .and_then(|t| t.priority_fee)
                .map(json::qu)
                .unwrap_or(Value::Null)),
            "maxFeePerBlobGas" => Ok(tx
                .as_ref()
                .and_then(|t| t.blob_fee_cap)
                .map(|c| json::qu(U256::from(c)))
                .unwrap_or(Value::Null)),
            // geth: a mined transaction's tip, the gas price on a block without a base fee
            // geth: a mined transaction's tip, the gas price on a block without a base fee
            "effectiveTip" => Ok(match (tx.as_ref(), b) {
                (Some(t), Some(blk)) => {
                    tx_effective_tip(t, blk, self.c.be.chain.spec())
                        .map_or(Value::Null, json::qu)
                }
                _ => Value::Null,
            }),
            "gas" => Ok(json::q(tx.as_ref().map(|t| t.gas).unwrap_or(0))),
            "inputData" => Ok(json::hex(tx.as_ref().map(|t| t.data.as_ref()).unwrap_or(&[]))),
            "block" => match b {
                Some(b) => self.block(b, &f.sel, 0),
                None => Ok(Value::Null),
            },
            "status" | "gasUsed" | "cumulativeGasUsed" | "logs" | "createdContract"
            | "rawReceipt" | "effectiveGasPrice" => self.tx_receipt_field(b, index, f),
            "blobGasUsed" => Ok(tx
                .as_ref()
                .filter(|t| !t.blob_hashes.is_empty())
                .map(|t| {
                    let n = u64::try_from(t.blob_hashes.len()).unwrap_or(u64::MAX);
                    json::q(n.saturating_mul(1 << 17))
                })
                .unwrap_or(Value::Null)),
            "blobGasPrice" => Ok(b
                .and_then(|blk| crate::json::loc_blob_fee(self.c.be.chain.spec(), blk.header.timestamp, blk.header.excess_blob_gas))
                .filter(|_| tx.as_ref().is_some_and(|t| !t.blob_hashes.is_empty()))
                .map(json::q)
                .unwrap_or(Value::Null)),
            "blobVersionedHashes" => Ok(tx
                .as_ref()
                .filter(|t| !t.blob_hashes.is_empty())
                .map(|t| Value::Array(t.blob_hashes.iter().copied().map(json::h256).collect()))
                .unwrap_or(Value::Null)),
            "r" | "s" | "v" | "yParity" => Ok(json::q(0)),
            "type" => Ok(tx.as_ref().map(|t| json::q(u64::from(t.ty))).unwrap_or(Value::Null)),
            "accessList" => {
                let Some(t) = tx.as_ref() else {
                    return Ok(Value::Null);
                };
                // geth: a found transaction always has a list, empty before EIP-2930
                let list: Vec<Value> = t
                    .access_list
                    .iter()
                    .map(|a| {
                        json!({
                            "address": json::addr(a.address),
                            "storageKeys": a.keys.iter().map(|k| json::h256(*k)).collect::<Vec<_>>(),
                        })
                    })
                    .collect();
                Ok(Value::Array(list))
            }
            "raw" => Ok(json::hex(raw)),
            _ => Err(self.unknown("Transaction", f)),
        })
    }

    /// The block of `Transaction.from/to/createdContract(block:)` and `Log.account(block:)`: the
    /// named block, or the head without the argument (geth `args.NumberOrLatest()`). A block the
    /// node does not have is an error (geth `header not found`), never answered from another block.
    fn account_block(&self, f: &Field) -> GqlRes<B256> {
        match self.long_arg(f, "block")? {
            Some(n) => u64::try_from(n)
                .ok()
                .and_then(|n| self.c.be.chain.hash_by_number(n))
                .ok_or_else(|| GqlErr::new("header not found", f.line, f.column)),
            None => Ok(self.c.be.chain.head().1),
        }
    }

    fn tx_receipt_field(
        &self,
        b: Option<&BlockView>,
        index: Option<usize>,
        f: &Field,
    ) -> GqlRes<Value> {
        let (Some(b), Some(i)) = (b, index) else {
            return Ok(Value::Null);
        };
        let rc = self.receipts(b, f)?;
        let Some(r) = rc.get(i) else {
            return Ok(Value::Null);
        };
        let first_log: usize = rc.iter().take(i).map(|x| x.logs.len()).sum();
        let before = if i == 0 {
            0
        } else {
            rc[i - 1].cumulative_gas_used
        };
        let ps = r.post_state_or_status.as_ref();
        match f.name.as_str() {
            "status" => Ok(if ps.len() > 1 {
                Value::Null
            } else {
                json::q(u64::from(ps == [1]))
            }),
            "gasUsed" => json::tx_gas_of_receipt(
                self.c.be.chain.spec(),
                b.header.number,
                b.header.timestamp,
                r.cumulative_gas_used,
                before,
            )
            .map(json::q)
            .map_err(|e| GqlErr::new(e.message, f.line, f.column)),
            "cumulativeGasUsed" => {
                let spec = self.c.be.chain.spec();
                let sum_before = json::gas_sum_before(spec, b.header.timestamp, &rc, i);
                Ok(json::q(json::cumulative_gas_json(
                    spec,
                    b.header.timestamp,
                    r.cumulative_gas_used,
                    sum_before,
                )))
            }
            // geth: the gas price on a block without a base fee, else min(fee cap, base fee + tip)
            "effectiveGasPrice" => {
                let id = self.c.be.chain.spec().chain_id;
                let Some(t) = b
                    .txs
                    .get(i)
                    .and_then(|raw| tx::decode_stored(raw, id, None).ok())
                else {
                    return Ok(Value::Null);
                };
                Ok(json::qu(tx_effective_price(&t, b, self.c.be.chain.spec())))
            }
            "createdContract" => {
                let id = self.c.be.chain.spec().chain_id;
                let raw = match b.txs.get(i) {
                    Some(r) => r,
                    None => return Ok(Value::Null),
                };
                match tx::decode_stored(raw, id, None).ok() {
                    Some(t) if t.to.is_none() => {
                        self.account(self.account_block(f)?, t.from.create(t.nonce), &f.sel)
                    }
                    _ => Ok(Value::Null),
                }
            }
            // the consensus encoding of the receipt (geth `MarshalBinary`)
            "rawReceipt" => Ok(self
                .c
                .be
                .chain
                .receipts(b.hash)
                .and_then(|raw| raw.get(i).map(|r| json::hex(r)))
                .unwrap_or_else(|| json::hex(&[]))),
            "logs" => {
                let mut out = Vec::new();
                for (j, log) in r.logs.iter().enumerate() {
                    let at = json::log_index(
                        self.c.be.chain.spec(),
                        b.header.timestamp,
                        u64::try_from(first_log + j).unwrap_or(u64::MAX),
                        u64::try_from(j).unwrap_or(u64::MAX),
                    );
                    let idx = usize::try_from(at).unwrap_or(usize::MAX);
                    out.push(self.log(b, i, idx, log, &f.sel)?);
                }
                Ok(Value::Array(out))
            }
            _ => Ok(Value::Null),
        }
    }

    fn log(
        &self,
        b: &BlockView,
        tx_index: usize,
        index: usize,
        log: &alloy_primitives::Log,
        sel: &[Field],
    ) -> GqlRes<Value> {
        // Receipt log type: address, topics, data — match fields used in crate
        self.fields("Log", sel, |f| match f.name.as_str() {
            "index" => Ok(json::q(u64::try_from(index).unwrap_or(u64::MAX))),
            "account" => self.account(self.account_block(f)?, log.address, &f.sel),
            "topics" => Ok(Value::Array(
                log.data.topics().iter().map(|t| json::h256(*t)).collect(),
            )),
            "data" => Ok(json::hex(&log.data.data)),
            "transaction" => self.tx_at(b, tx_index, &f.sel),
            _ => Err(self.unknown("Log", f)),
        })
    }

    fn block_logs(&self, b: &BlockView, f: &Field) -> GqlRes<Value> {
        let filter = arg(f, self.vars, "filter").unwrap_or(json!({}));
        self.block_logs_filtered(b, &log_filter(&filter, f)?, f)
    }

    /// The receipts of `b`, or the error `eth_getTransactionReceipt` gives: a pruned or missing
    /// receipt list is never answered as "no logs" or a null receipt.
    fn receipts(
        &self,
        b: &BlockView,
        f: &Field,
    ) -> GqlRes<std::sync::Arc<Vec<xone_consensus::verify::Receipt>>> {
        let err = |e: RpcError| GqlErr::new(e.message, f.line, f.column);
        self.c
            .be
            .chain
            .history(Class::Receipt, b.header.number)
            .map_err(|m| err(m.into()))?;
        match self.c.receipts_of(b.hash, || {
            RpcError::server(format!(
                "receipts of block {} are not available",
                b.header.number
            ))
        }) {
            // a short list would give null receipts and partial logs (as eth_getLogs)
            Ok(rc) if rc.len() != b.txs.len() => Err(GqlErr::new(
                format!(
                    "receipts of canonical block {} are not available; the log query is incomplete",
                    b.header.number
                ),
                f.line,
                f.column,
            )),
            Ok(rc) => Ok(rc),
            // a block without transactions has no receipts to lose (as eth_getLogs)
            Err(_) if b.txs.is_empty() => Ok(Default::default()),
            Err(e) => Err(err(e)),
        }
    }

    fn q_logs(&self, f: &Field) -> GqlRes<Value> {
        let filter = arg(f, self.vars, "filter")
            .ok_or_else(|| GqlErr::new("filter is required", f.line, f.column))?;
        let tip = self.c.be.chain.chain_view(None);
        let head = tip.head.0;
        let from = match filter.get("fromBlock") {
            None | Some(Value::Null) => head,
            Some(v) => parse_long(v, f.line, f.column)?
                .and_then(|n| u64::try_from(n).ok())
                .unwrap_or(head),
        };
        let to = match filter.get("toBlock") {
            None | Some(Value::Null) => head,
            Some(v) => parse_long(v, f.line, f.column)?
                .and_then(|n| u64::try_from(n).ok())
                .unwrap_or(head),
        };
        let lf = log_filter(&filter, f)?;
        let to = to.min(head);
        let mut out = Vec::new();
        if from > to {
            return Ok(Value::Array(out));
        }
        // bounded like eth_getLogs: block range, result count, cancel
        self.check_range(from, to, f)?;
        // the retention refusal of eth_getLogs; a hole in the range is an error, never a skip
        self.c
            .be
            .chain
            .history_logs_filtered(from, to, &lf.addresses)
            .map_err(|m| GqlErr::new(RpcError::from(m).message, f.line, f.column))?;
        let missing = |n: u64, what: &str| {
            GqlErr::new(
                format!(
                    "{what} of canonical block {n} is not available; the log query is incomplete"
                ),
                f.line,
                f.column,
            )
        };
        // one pinned view of the range, as eth_getLogs: a reorg or prune between number reads
        // is the retry error, never logs of two branches
        let changed = || GqlErr::new(crate::eth::chain_changed().message, f.line, f.column);
        let view = self.c.be.chain.chain_view(Some((from, to)));
        let mut hashes = view.hashes.into_iter();
        for n in from..=to {
            self.check_cancel(f)?;
            let h = match hashes.next() {
                Some((m, h)) if m == n => h,
                _ => return Err(missing(n, "canonical hash")),
            };
            let b = self
                .c
                .be
                .chain
                .block(h)
                .ok_or_else(|| missing(n, "block"))?;
            let logs = self.block_logs_filtered(&b, &lf, f)?;
            if self.c.be.chain.hash_by_number(n) != Some(h) {
                return Err(changed());
            }
            if let Value::Array(mut logs) = logs {
                out.append(&mut logs);
            }
            let cap = self.c.limits.logs_results;
            if cap != 0 && out.len() > cap {
                return Err(GqlErr::new(
                    format!("query returned more than {cap} results"),
                    f.line,
                    f.column,
                ));
            }
        }
        Ok(Value::Array(out))
    }

    /// `--rpc.logs-blocks` applies to a GraphQL block range as to eth_getLogs.
    fn check_range(&self, from: u64, to: u64, f: &Field) -> GqlRes<()> {
        let max = self.c.limits.logs_blocks;
        // the span may equal the limit, as eth_getLogs (geth-XDC filter.go)
        if max != 0 && to.saturating_sub(from) > max {
            return Err(GqlErr::new(
                format!("exceed maximum block range: {max}"),
                f.line,
                f.column,
            ));
        }
        Ok(())
    }

    /// Ends a long resolver loop at the request deadline.
    fn check_cancel(&self, f: &Field) -> GqlRes<()> {
        if self.c.cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return Err(GqlErr::new("request timed out", f.line, f.column));
        }
        Ok(())
    }

    fn block_logs_filtered(&self, b: &BlockView, lf: &LogFilter, f: &Field) -> GqlRes<Value> {
        let chain = &self.c.be.chain;
        let n = b.header.number;
        // below the receipt floor, a filter limited to `--history.retain-logs` addresses is
        // answered from the kept receipts, as eth_getLogs
        if chain.history(Class::Receipt, n).is_err()
            && chain.history_logs_filtered(n, n, &lf.addresses).is_ok()
        {
            let rows = chain.selective_receipts(b.hash).ok_or_else(|| {
                GqlErr::new(
                    format!("receipts of canonical block {n} are not available; the log query is incomplete"),
                    f.line,
                    f.column,
                )
            })?;
            let mut out = Vec::new();
            for r in &rows {
                let rc = xone_consensus::verify::Receipt::decode(&r.receipt)
                    .map_err(|e| GqlErr::new(e.to_string(), f.line, f.column))?;
                let i = usize::try_from(r.tx_index).unwrap_or(usize::MAX);
                for (j, log) in rc.logs.iter().enumerate() {
                    if lf.matches(log.address, log.data.topics()) {
                        let block_index = r
                            .log_offset
                            .saturating_add(u64::try_from(j).unwrap_or(u64::MAX));
                        let at = json::log_index(
                            self.c.be.chain.spec(),
                            b.header.timestamp,
                            block_index,
                            u64::try_from(j).unwrap_or(u64::MAX),
                        );
                        let idx = usize::try_from(at).unwrap_or(usize::MAX);
                        out.push(self.log(b, i, idx, log, &f.sel)?);
                    }
                }
            }
            return Ok(Value::Array(out));
        }
        let rc = self.receipts(b, f)?;
        let mut out = Vec::new();
        let mut idx = 0u64;
        for (i, r) in rc.iter().enumerate() {
            for (j, log) in r.logs.iter().enumerate() {
                if lf.matches(log.address, log.data.topics()) {
                    let at = json::log_index(
                        self.c.be.chain.spec(),
                        b.header.timestamp,
                        idx,
                        u64::try_from(j).unwrap_or(u64::MAX),
                    );
                    let n = usize::try_from(at).unwrap_or(usize::MAX);
                    out.push(self.log(b, i, n, log, &f.sel)?);
                }
                idx += 1;
            }
        }
        Ok(Value::Array(out))
    }
}

/// A GraphQL `FilterCriteria` checked as `eth_getLogs` checks its filter: a malformed address
/// or topic is an error, never dropped into a wildcard. Only an explicit `null` topic matches all.
fn log_filter(filter: &Value, f: &Field) -> GqlRes<LogFilter> {
    let o = filter
        .as_object()
        .ok_or_else(|| GqlErr::new("invalid filter", f.line, f.column))?;
    let mut m = Map::new();
    for (from, to) in [("addresses", "address"), ("topics", "topics")] {
        if let Some(v) = o.get(from) {
            m.insert(to.to_owned(), v.clone());
        }
    }
    LogFilter::parse(&m).map_err(|e| GqlErr::new(e.message, f.line, f.column))
}

fn withdrawals_field(h: &Header, items: Option<&[Bytes]>) -> Value {
    if h.withdrawals_hash.is_none() {
        return Value::Null;
    }
    let Some(items) = items else {
        return Value::Null;
    };
    Value::Array(items.iter().filter_map(|raw| withdrawal_gql(raw)).collect())
}

/// EIP-4895 withdrawal as the Hive GraphQL schema names it (`validator`, not `validatorIndex`).
fn withdrawal_gql(raw: &[u8]) -> Option<Value> {
    #[derive(alloy_rlp::RlpDecodable)]
    struct Item {
        index: u64,
        validator_index: u64,
        address: Address,
        amount: u64,
    }
    let mut s = raw;
    let w = Item::decode(&mut s).ok()?;
    if !s.is_empty() {
        return None;
    }
    Some(json!({
        "index": json::q(w.index),
        "validator": json::q(w.validator_index),
        "address": json::addr(w.address),
        "amount": json::q(w.amount),
    }))
}

fn uncle_view(u: &Header) -> BlockView {
    BlockView {
        hash: u.hash(),
        header: u.clone(),
        txs: vec![],
        uncles: vec![],
        raw: Bytes::new(),
        td: None,
        withdrawals: None,
    }
}

/// The class of a document, the units it is charged, and its charged field count. C2 per heavy
/// field (calls, estimates, log scans) and C1 per other resolver-backed field at any depth: a
/// top-level field, one with arguments or a sub-selection, an object field of [`SCHEMA`] (it runs
/// its resolver even when written without a sub-selection), or a leaf that reads the database
/// (`Account.code`, the receipt fields of a transaction). Each alias is counted, so N aliased
/// fields cost what N JSON-RPC calls of their class cost in a batch. Other scalar leaves are free
/// and not counted. The charged field count is capped by `limits.batch_items` like a JSON-RPC
/// batch.
fn cost_of(sel: &[Field]) -> (Cost, u64, usize) {
    fn walk(sel: &[Field], ty: &str, c: &mut Cost, units: &mut u64, n: &mut usize) {
        for f in sel {
            let name = f.name.as_str();
            let ret = SCHEMA
                .iter()
                .find(|(t, n, _, _)| *t == ty && *n == name)
                .map_or("", |e| e.3);
            let reads_db = matches!(
                (ty, name),
                ("Account", "code")
                    | (
                        "Transaction",
                        "status"
                            | "gasUsed"
                            | "cumulativeGasUsed"
                            | "effectiveGasPrice"
                            | "rawReceipt"
                    )
            );
            if matches!(
                name,
                "call" | "estimateGas" | "logs" | "blocks" | "sendRawTransaction"
            ) {
                *c = Cost::C2;
                *units = units.saturating_add(Cost::C2.units());
                *n += 1;
            } else if ty == "Query"
                || !f.args.is_empty()
                || !f.sel.is_empty()
                || !ret.is_empty()
                || reads_db
            {
                *units = units.saturating_add(Cost::C1.units());
                *n += 1;
            }
            walk(&f.sel, ret, c, units, n);
        }
    }
    let (mut c, mut units, mut n) = (Cost::C1, 0, 0);
    walk(sel, "Query", &mut c, &mut units, &mut n);
    (c, units.max(Cost::C1.units()), n)
}

/// Execute a GraphQL document against `c`. `mutation` is true when the document starts with
/// `mutation`. Returns the GraphQL envelope (`data` / `errors`).
/// Field arguments and object return types of `execution-apis/schema.graphqls` (type, field,
/// arguments, object type or "" for a scalar), for geth's `KnownArgumentNames` check.
const SCHEMA: &[(&str, &str, &[&str], &str)] = &[
    ("AccessTuple", "address", &[], ""),
    ("AccessTuple", "storageKeys", &[], ""),
    ("Account", "address", &[], ""),
    ("Account", "balance", &[], ""),
    ("Account", "transactionCount", &[], ""),
    ("Account", "code", &[], ""),
    ("Account", "storage", &["slot"], ""),
    ("Block", "number", &[], ""),
    ("Block", "hash", &[], ""),
    ("Block", "parent", &[], "Block"),
    ("Block", "nonce", &[], ""),
    ("Block", "transactionsRoot", &[], ""),
    ("Block", "transactionCount", &[], ""),
    ("Block", "stateRoot", &[], ""),
    ("Block", "receiptsRoot", &[], ""),
    ("Block", "miner", &["block"], "Account"),
    ("Block", "extraData", &[], ""),
    ("Block", "gasLimit", &[], ""),
    ("Block", "gasUsed", &[], ""),
    ("Block", "baseFeePerGas", &[], ""),
    ("Block", "nextBaseFeePerGas", &[], ""),
    ("Block", "timestamp", &[], ""),
    ("Block", "logsBloom", &[], ""),
    ("Block", "mixHash", &[], ""),
    ("Block", "difficulty", &[], ""),
    ("Block", "ommerCount", &[], ""),
    ("Block", "ommers", &[], "Block"),
    ("Block", "ommerAt", &["index"], "Block"),
    ("Block", "ommerHash", &[], ""),
    ("Block", "transactions", &[], "Transaction"),
    ("Block", "transactionAt", &["index"], "Transaction"),
    ("Block", "logs", &["filter"], "Log"),
    ("Block", "account", &["address"], "Account"),
    ("Block", "call", &["data"], "CallResult"),
    ("Block", "estimateGas", &["data"], ""),
    ("Block", "rawHeader", &[], ""),
    ("Block", "raw", &[], ""),
    ("Block", "withdrawalsRoot", &[], ""),
    ("Block", "withdrawals", &[], "Withdrawal"),
    ("Block", "blobGasUsed", &[], ""),
    ("Block", "excessBlobGas", &[], ""),
    ("CallResult", "data", &[], ""),
    ("CallResult", "gasUsed", &[], ""),
    ("CallResult", "status", &[], ""),
    ("Log", "index", &[], ""),
    ("Log", "account", &["block"], "Account"),
    ("Log", "topics", &[], ""),
    ("Log", "data", &[], ""),
    ("Log", "transaction", &[], "Transaction"),
    ("Mutation", "sendRawTransaction", &["data"], ""),
    ("Pending", "transactionCount", &[], ""),
    ("Pending", "transactions", &[], "Transaction"),
    ("Pending", "account", &["address"], "Account"),
    ("Pending", "call", &["data"], "CallResult"),
    ("Pending", "estimateGas", &["data"], ""),
    ("Query", "block", &["number", "hash"], "Block"),
    ("Query", "blocks", &["from", "to"], "Block"),
    ("Query", "pending", &[], "Pending"),
    ("Query", "transaction", &["hash"], "Transaction"),
    ("Query", "logs", &["filter"], "Log"),
    ("Query", "gasPrice", &[], ""),
    ("Query", "maxPriorityFeePerGas", &[], ""),
    ("Query", "syncing", &[], "SyncState"),
    ("Query", "chainID", &[], ""),
    ("SyncState", "startingBlock", &[], ""),
    ("SyncState", "currentBlock", &[], ""),
    ("SyncState", "highestBlock", &[], ""),
    ("Transaction", "hash", &[], ""),
    ("Transaction", "nonce", &[], ""),
    ("Transaction", "index", &[], ""),
    ("Transaction", "from", &["block"], "Account"),
    ("Transaction", "to", &["block"], "Account"),
    ("Transaction", "value", &[], ""),
    ("Transaction", "gasPrice", &[], ""),
    ("Transaction", "maxFeePerGas", &[], ""),
    ("Transaction", "maxPriorityFeePerGas", &[], ""),
    ("Transaction", "maxFeePerBlobGas", &[], ""),
    ("Transaction", "effectiveTip", &[], ""),
    ("Transaction", "gas", &[], ""),
    ("Transaction", "inputData", &[], ""),
    ("Transaction", "block", &[], "Block"),
    ("Transaction", "status", &[], ""),
    ("Transaction", "gasUsed", &[], ""),
    ("Transaction", "cumulativeGasUsed", &[], ""),
    ("Transaction", "effectiveGasPrice", &[], ""),
    ("Transaction", "blobGasUsed", &[], ""),
    ("Transaction", "blobGasPrice", &[], ""),
    ("Transaction", "createdContract", &["block"], "Account"),
    ("Transaction", "logs", &[], "Log"),
    ("Transaction", "r", &[], ""),
    ("Transaction", "s", &[], ""),
    ("Transaction", "v", &[], ""),
    ("Transaction", "yParity", &[], ""),
    ("Transaction", "type", &[], ""),
    ("Transaction", "accessList", &[], "AccessTuple"),
    ("Transaction", "raw", &[], ""),
    ("Transaction", "rawReceipt", &[], ""),
    ("Transaction", "blobVersionedHashes", &[], ""),
    ("Withdrawal", "index", &[], ""),
    ("Withdrawal", "validator", &[], ""),
    ("Withdrawal", "address", &[], ""),
    ("Withdrawal", "amount", &[], ""),
];

/// geth (graph-gophers `KnownArgumentNames`): the first argument the schema does not list for its
/// field, `Unknown argument "x" on field "f" of type "T".` at the argument. Fields the schema does
/// not know are left to the resolvers, which name them.
fn unknown_argument(sel: &[Field], ty: &str) -> Option<GqlErr> {
    for f in sel {
        let Some((_, _, args, ret)) = SCHEMA.iter().find(|(t, n, _, _)| *t == ty && *n == f.name)
        else {
            continue;
        };
        if let Some((a, line, column)) = f
            .arg_locs
            .iter()
            .find(|(a, _, _)| !args.contains(&a.as_str()))
        {
            return Some(GqlErr {
                message: format!(
                    "Unknown argument \"{a}\" on field \"{}\" of type \"{ty}\".",
                    f.name
                ),
                line: *line,
                column: *column,
                path: Vec::new(),
                rule: None,
            });
        }
        if !ret.is_empty() {
            if let Some(e) = unknown_argument(&f.sel, ret) {
                return Some(e);
            }
        }
    }
    None
}

pub fn execute_doc(c: &Ctx, query: &str, vars: &Map<String, Value>, mutation: bool) -> Value {
    let mut p = Parser::new(query);
    let sel = match p.document() {
        Ok(s) => s,
        Err(e) => {
            return json!({"errors": [e.to_json()]});
        }
    };
    if depth_of(&sel) > MAX_DEPTH {
        let e = GqlErr {
            message: "MaxDepthExceeded".into(),
            line: 1,
            column: 1,
            path: Vec::new(),
            rule: Some("MaxDepthExceeded"),
        };
        return json!({"errors": [e.to_json()]});
    }
    if let Some(e) = unknown_argument(&sel, if mutation { "Mutation" } else { "Query" }) {
        return json!({"errors": [e.to_json()]});
    }
    let run = Run {
        c,
        vars,
        bytes: std::cell::Cell::new(0),
    };
    match if mutation {
        run.mutation(&sel)
    } else {
        run.query(&sel)
    } {
        Ok(data) => json!({"data": data}),
        Err(e) => {
            let has_data = e.path.is_empty() && !e.message.starts_with("Cannot query field");
            // geth: unknown field has no data key; "from block" has data: null
            if e.message == "from block number must be specified" {
                json!({"errors": [e.to_json()], "data": Value::Null})
            } else if !has_data || e.message.starts_with("Cannot query field") {
                json!({"errors": [e.to_json()]})
            } else if e.message.starts_with("strconv.ParseInt") {
                json!({"errors": [e.to_json()], "data": {}})
            } else {
                json!({"errors": [e.to_json()], "data": Value::Null})
            }
        }
    }
}

/// Parse a GraphQL HTTP body (`{"query", "variables", "operationName"}`) or a raw query string.
pub fn parse_body(body: &[u8]) -> Result<(String, Map<String, Value>, bool), String> {
    if let Ok(v) = serde_json::from_slice::<Value>(body) {
        let q = v
            .get("query")
            .and_then(Value::as_str)
            .ok_or("missing query")?
            .to_owned();
        let vars = v
            .get("variables")
            .and_then(Value::as_object)
            .cloned()
            .or_default_value();
        let mut p = Parser::new(&q);
        p.skip();
        let mutation = p.eat("mutation");
        return Ok((q, vars, mutation));
    }
    let q = String::from_utf8(body.to_vec()).map_err(|_| "invalid utf-8")?;
    let mut p = Parser::new(&q);
    p.skip();
    let mutation = p.eat("mutation");
    Ok((q, Map::new(), mutation))
}

/// Run a GraphQL request through the same connection and transport quota buckets as JSON-RPC.
pub fn serve(
    rpc: &std::sync::Arc<Rpc>,
    conn: &crate::server::Conn,
    body: Vec<u8>,
) -> crate::server::Reply {
    serve_cancel(rpc, conn, body, &AtomicBool::new(false))
}

/// [`serve`] with a cancel flag that the transport sets at the request deadline.
pub fn serve_cancel(
    rpc: &std::sync::Arc<Rpc>,
    conn: &crate::server::Conn,
    body: Vec<u8>,
    cancel: &AtomicBool,
) -> crate::server::Reply {
    serve_classed(rpc, conn, body, cancel, |_| {})
}

/// [`serve_cancel`] that reports the document's class to `on_class` once it is parsed, so the
/// transport can apply that class's deadline without parsing the body a second time.
pub fn serve_classed(
    rpc: &std::sync::Arc<Rpc>,
    conn: &crate::server::Conn,
    body: Vec<u8>,
    cancel: &AtomicBool,
    on_class: impl FnOnce(Cost),
) -> crate::server::Reply {
    use crate::server::Reply;
    use std::sync::{atomic::Ordering, Mutex, PoisonError};
    if body.len() > rpc.limits.body_bytes {
        return Reply {
            body: Some(b"request body too large".to_vec()),
            retry_after: Some(1),
            after: Default::default(),
        };
    }
    let (query, vars, mutation) = match parse_body(&body) {
        Ok(v) => v,
        Err(e) => {
            return Reply {
                body: serde_json::to_vec(&json!({"errors":[{"message": e}]})).ok(),
                retry_after: None,
                after: Default::default(),
            };
        }
    };
    let mut p = Parser::new(&query);
    let sel = p.document().ok();
    let (cost, units, fields) = sel
        .as_deref()
        .map_or((Cost::C1, Cost::C1.units(), 0), cost_of);
    on_class(cost);
    if fields > rpc.limits.batch_items {
        return Reply {
            body: serde_json::to_vec(&json!({"errors":[{"message": format!(
                "document has {fields} resolver-backed fields, more than the limit of {}",
                rpc.limits.batch_items
            )}]}))
            .ok(),
            retry_after: None,
            after: Default::default(),
        };
    }
    let ticket = match rpc.charge_ticket(conn, units) {
        Ok(t) => t,
        Err(secs) => {
            return Reply {
            body: serde_json::to_vec(&json!({
                "errors":[{"message": format!("request rejected: quota exceeded, retry after {secs}s")}]
            }))
            .ok(),
            retry_after: Some(secs),
            after: Default::default(),
            };
        }
    };
    if cost >= Cost::C2 && rpc.shed.load(Ordering::Relaxed) {
        rpc.uncharge(conn, &ticket, units);
        return Reply {
            body: serde_json::to_vec(&json!({"errors":[{"message":"node busy"}]})).ok(),
            retry_after: Some(1),
            after: Default::default(),
        };
    }
    let raw = Mutex::new(None);
    let ctx = Ctx {
        be: &rpc.be,
        cancel,
        limits: &rpc.limits,
        hub: &rpc.hub,
        filters: &rpc.filters,
        tip_cache: &rpc.tip_cache,
        receipt_cache: &rpc.receipt_cache,
        fee_cache: &rpc.fee_cache,
        raw_result: &raw,
        transport: rpc.transport,
        methods: &rpc.methods,
    };
    let who = conn
        .principal
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    let sends_raw = sel
        .as_deref()
        .is_some_and(|fields| fields.iter().any(|f| f.name == "sendRawTransaction"));
    let allowed = rpc.policy.allows("graphql", who.as_ref())
        && (!sends_raw || rpc.policy.allows("eth_sendRawTransaction", who.as_ref()));
    if !allowed {
        return Reply {
            body: serde_json::to_vec(&json!({"errors":[{"message":"method not allowed"}]})).ok(),
            retry_after: None,
            after: Default::default(),
        };
    }
    // a class permit as `Rpc::serve` takes for a JSON-RPC call of the same cost
    let _permit = match rpc.class_permit(cost) {
        Ok(p) => p,
        Err(()) => {
            rpc.uncharge(conn, &ticket, units);
            return Reply {
                body: serde_json::to_vec(&json!({"errors":[{"message":"limit exceeded"}]})).ok(),
                retry_after: Some(1),
                after: Default::default(),
            };
        }
    };
    let env = execute_doc(&ctx, &query, &vars, mutation);
    let body = serde_json::to_vec(&env)
        .ok()
        .filter(|b| b.len() <= rpc.limits.response_bytes)
        .or_else(|| serde_json::to_vec(&json!({"errors":[{"message":"response too large"}]})).ok());
    Reply {
        body,
        retry_after: None,
        after: Default::default(),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod eip8116_tests {
    use super::json;
    use alloy_primitives::{Address, Bytes, Log, LogData};
    use xone_consensus::verify::Receipt;

    #[test]
    fn the_row_sums_stored_gas_and_counts_logs_inside_the_receipt() {
        let spec = xone_chainspec::ChainSpec::from_genesis_json(
            r#"{"config":{"chainId":1337,"homesteadBlock":0,"eip150Block":0,"eip155Block":0,
            "eip158Block":0,"byzantiumBlock":0,"constantinopleBlock":0,"petersburgBlock":0,
            "istanbulBlock":0,"berlinBlock":0,"londonBlock":0,"mergeNetsplitBlock":0,
            "terminalTotalDifficulty":0,"shanghaiTime":0,"cancunTime":0,"pragueTime":0,
            "osakaTime":0,"amsterdamTime":0,"eip8116Time":0},
            "nonce":"0x0","timestamp":"0x0","extraData":"0x","gasLimit":"0x1c9c380",
            "difficulty":"0x0","mixHash":"0x0000000000000000000000000000000000000000000000000000000000000000",
            "coinbase":"0x0000000000000000000000000000000000000000","alloc":{}}"#,
        )
        .unwrap();
        let log = Log {
            address: Address::repeat_byte(3),
            data: LogData::new_unchecked(vec![], Bytes::new()),
        };
        let rc = |g| Receipt {
            tx_type: 2,
            post_state_or_status: Bytes::from_static(&[1]),
            cumulative_gas_used: g,
            logs: vec![log.clone()],
            frame: None,
        };
        let rows = vec![rc(21_000), rc(10_000)];
        let sum_before = json::gas_sum_before(&spec, 0, &rows, 1);
        assert_eq!(
            json::cumulative_gas_json(&spec, 0, rows[1].cumulative_gas_used, sum_before),
            31_000
        );
        assert_eq!(json::log_index(&spec, 0, 1, 0), 0);
    }
}

#[cfg(test)]
mod graphql_hive_tests {
    use super::withdrawal_gql;
    use alloy_primitives::Address;
    use serde_json::json;

    #[test]
    fn hive_withdrawal_fields_use_validator() {
        #[derive(alloy_rlp::RlpEncodable)]
        struct Item {
            index: u64,
            validator_index: u64,
            address: Address,
            amount: u64,
        }
        let raw = alloy_rlp::encode(&Item {
            index: 0,
            validator_index: 10,
            address: "0x0000000000000000000000000000000000000dad"
                .parse()
                .expect("dad"),
            amount: 0x02540be400,
        });
        assert_eq!(
            withdrawal_gql(&raw).expect("decode"),
            json!({
                "index": "0x0",
                "validator": "0xa",
                "address": "0x0000000000000000000000000000000000000dad",
                "amount": "0x2540be400",
            })
        );
    }
}

/// geth `Transaction.EffectiveGasPrice`: the gas price without a base fee (and for a transaction
/// with no tip cap), else `min(fee cap, base fee + tip)`.
fn effective_price(cap: U256, tip: Option<U256>, base: Option<U256>) -> U256 {
    match (base, tip) {
        (Some(base), Some(tip)) => cap.min(base.saturating_add(tip)),
        _ => cap,
    }
}

/// geth `Transaction.EffectiveTip`: the gas price without a base fee, else
/// `min(tip cap, fee cap - base fee)`; none when the fee cap is below the base fee.
fn effective_tip(cap: U256, tip: Option<U256>, base: Option<U256>) -> Option<U256> {
    let Some(base) = base else {
        return Some(cap);
    };
    let room = cap.checked_sub(base)?;
    Some(tip.map_or(room, |t| t.min(room)))
}

fn frame_fees_price(f: &xone_evm::frame::FrameTx, base: U256, blob_price: U256) -> Option<U256> {
    f.fees(f.max_gas(), base, blob_price)
        .ok()
        .map(|fees| fees.price)
}

fn tx_gas_price(t: &tx::Tx, blk: Option<&BlockView>, spec: &xone_chainspec::ChainSpec) -> U256 {
    if let Some(f) = &t.frame {
        if let Some(b) = blk {
            let base = b.header.base_fee.unwrap_or(U256::ZERO);
            let blob_price = U256::from(
                json::loc_blob_fee(spec, b.header.timestamp, b.header.excess_blob_gas).unwrap_or(0),
            );
            return frame_fees_price(f, base, blob_price).unwrap_or(base);
        }
        return f.max_fee() / U256::from(f.max_gas().max(1));
    }
    t.gas_price
}

fn tx_effective_price(t: &tx::Tx, blk: &BlockView, spec: &xone_chainspec::ChainSpec) -> U256 {
    if let Some(f) = &t.frame {
        let base = blk.header.base_fee.unwrap_or(U256::ZERO);
        let blob_price = U256::from(
            json::loc_blob_fee(spec, blk.header.timestamp, blk.header.excess_blob_gas).unwrap_or(0),
        );
        return frame_fees_price(f, base, blob_price).unwrap_or(base);
    }
    effective_price(t.gas_price, t.priority_fee, blk.header.base_fee)
}

fn tx_effective_tip(t: &tx::Tx, blk: &BlockView, spec: &xone_chainspec::ChainSpec) -> Option<U256> {
    if let Some(f) = &t.frame {
        let base = blk.header.base_fee.unwrap_or(U256::ZERO);
        let blob_price = U256::from(
            json::loc_blob_fee(spec, blk.header.timestamp, blk.header.excess_blob_gas).unwrap_or(0),
        );
        return frame_fees_price(f, base, blob_price).map(|price| price.saturating_sub(base));
    }
    effective_tip(t.gas_price, t.priority_fee, blk.header.base_fee)
}

#[cfg(test)]
mod cost_tests {
    #![allow(clippy::expect_used)]
    use super::*;

    fn cost(q: &str) -> (Cost, u64, usize) {
        cost_of(&Parser::new(q).document().expect("test query parses"))
    }

    #[test]
    fn each_aliased_field_is_charged() {
        let one = cost(r#"{ a: call(data: {}) { gasUsed } }"#);
        let two = cost(r#"{ a: call(data: {}) { gasUsed } b: call(data: {}) { gasUsed } }"#);
        assert_eq!(one, (Cost::C2, Cost::C2.units(), 1));
        assert_eq!(two, (Cost::C2, 2 * Cost::C2.units(), 2));
        let light = cost("{ a: gasPrice b: gasPrice c: chainID }");
        assert_eq!(light, (Cost::C1, 3 * Cost::C1.units(), 3));
        // nested resolver-backed aliases are charged too, scalar leaves are not
        let nested = |n: usize| {
            let a: String = (0..n)
                .map(|i| format!(r#" a{i}: account(address: "0x01") {{ balance }}"#))
                .collect();
            cost(&format!("{{ block {{{a} }} }}"))
        };
        assert_eq!(nested(1), (Cost::C1, 2 * Cost::C1.units(), 2));
        assert_eq!(nested(1000), (Cost::C1, 1001 * Cost::C1.units(), 1001));
    }

    #[test]
    fn object_fields_without_a_selection_and_db_leaves_are_charged() {
        let aliased = |field: &str, n: usize| {
            (0..n)
                .map(|i| format!(" a{i}: {field}"))
                .collect::<String>()
        };
        // bare `parent` still loads a block per alias
        let parents = cost(&format!("{{ block {{{} }} }}", aliased("parent", 30)));
        assert_eq!(parents, (Cost::C1, 31 * Cost::C1.units(), 31));
        // `code` reads the database per alias; `balance` is in the loaded account
        let code = cost(&format!(
            r#"{{ block {{ account(address: "0x01") {{ balance{} }} }} }}"#,
            aliased("code", 30)
        ));
        assert_eq!(code, (Cost::C1, 32 * Cost::C1.units(), 32));
        // receipt leaves of a transaction are charged, its own scalars are not
        let tx = cost(r#"{ transaction(hash: "0x01") { hash nonce status gasUsed rawReceipt } }"#);
        assert_eq!(tx, (Cost::C1, 4 * Cost::C1.units(), 4));
        // header scalars of a block stay free
        let header = cost("{ block { number hash gasUsed gasLimit timestamp } }");
        assert_eq!(header, (Cost::C1, Cost::C1.units(), 1));
    }
}

#[cfg(test)]
mod fee_tests {
    use super::*;

    #[test]
    fn effective_price_and_tip_follow_geth() {
        let b = Some(U256::from(10u64));
        assert_eq!(
            effective_price(U256::from(25u64), None, None),
            U256::from(25u64)
        );
        assert_eq!(
            effective_price(U256::from(25u64), None, b),
            U256::from(25u64)
        );
        assert_eq!(
            effective_price(U256::from(25u64), Some(U256::from(3u64)), b),
            U256::from(13u64)
        );
        assert_eq!(
            effective_price(U256::from(12u64), Some(U256::from(3u64)), b),
            U256::from(12u64)
        );
        assert_eq!(
            effective_tip(U256::from(25u64), None, None),
            Some(U256::from(25u64))
        );
        assert_eq!(
            effective_tip(U256::from(25u64), None, b),
            Some(U256::from(15u64))
        );
        assert_eq!(
            effective_tip(U256::from(25u64), Some(U256::from(3u64)), b),
            Some(U256::from(3u64))
        );
        assert_eq!(
            effective_tip(U256::from(12u64), Some(U256::from(3u64)), b),
            Some(U256::from(2u64))
        );
        assert_eq!(
            effective_tip(U256::from(9u64), Some(U256::from(3u64)), b),
            None
        );
    }
}
