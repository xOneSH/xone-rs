//! Error object, parameters and the input forms geth accepts.

use alloy_primitives::{Address, B256};
use serde_json::{json, Value};
use xone_sync::bootstrap::retention::{Class, Missing};

/// A JSON-RPC error object (geth `rpc/errors.go`, `rpc/json.go`).
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
}

pub type R = Result<Value, RpcError>;

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }
    /// geth `errcodeDefault`: any error a handler returns.
    pub fn server(message: impl Into<String>) -> Self {
        Self::new(-32000, message)
    }
    /// `rpc/errors.go:78-82`.
    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            -32601,
            format!("the method {method} does not exist/is not available"),
        )
    }
    pub fn invalid_params(message: impl Into<String>) -> Self {
        Self::new(-32602, message)
    }
    pub fn invalid_request(message: impl Into<String>) -> Self {
        Self::new(-32600, message)
    }
    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(-32603, message)
    }
    /// ADR-007 section 4: the reply for every quota reject; `data` is the seconds to wait or
    /// `"node busy"` under load shedding.
    pub fn limit(data: Value) -> Self {
        Self {
            code: -32005,
            message: "limit exceeded".into(),
            data: Some(data),
        }
    }
    pub fn to_value(&self) -> Value {
        match &self.data {
            Some(d) => json!({"code": self.code, "message": self.message, "data": d}),
            None => json!({"code": self.code, "message": self.message}),
        }
    }
}

/// The typed unsupported-history error as a geth-like error object, the typed facts in
/// `data`. Header, body and receipt reads below the cutoff are geth's `PrunedHistoryError`
/// (`4444 pruned history unavailable`); state below the window stays `-32000`.
impl From<Missing> for RpcError {
    fn from(m: Missing) -> Self {
        let Missing::UnsupportedHistory {
            class,
            block,
            floor,
            pivot,
        } = &m
        else {
            // a failed store read is a server error, never a default value
            return Self {
                code: -32000,
                message: m.to_string(),
                data: None,
            };
        };
        let pruned = matches!(class, Class::Header | Class::Body | Class::Receipt);
        Self {
            code: if pruned { 4444 } else { -32000 },
            message: if pruned {
                "pruned history unavailable".into()
            } else {
                format!("unsupported history: {m}")
            },
            data: Some(
                json!({"class": format!("{class:?}"), "block": block, "firstRetained": floor, "pivot": pivot}),
            ),
        }
    }
}

/// A block selector: a number or a hash (EIP-1898 object or a 32 byte string).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockRef {
    Number(u64),
    Hash(B256),
    /// EIP-1898 `{"blockHash": h, "requireCanonical": true}`: the block must be the canonical
    /// block at its height (geth `HeaderByNumberOrHash`, error `hash is not currently canonical`).
    CanonicalHash(B256),
    /// The unsealed next block: head plus executable pool transactions. Not a stored hash.
    Pending,
}

/// geth's error for a `requireCanonical` hash that is not the canonical block at its height.
pub fn not_canonical() -> RpcError {
    RpcError::server("hash is not currently canonical")
}

/// A block selector string resolved against the chain (geth-XDC `EthAPIBackend.HeaderByNumber`,
/// `eth/api_backend.go:125-160`): `latest` is the head; `pending` as a bare number also names
/// the head (block selectors use [`BlockRef::Pending`]); `finalized` is the Engine-API
/// finalized hash after `forkchoiceUpdated`, or else the latest QC-committed V2 block
/// (`HookCommitBlock` sets it, `eth/backend.go:433-436`), an error before either is set;
/// `safe` is the Engine-API safe hash after `forkchoiceUpdated`, else the same block as
/// `finalized`, and an error when neither is known (geth-XDC answers a block on mainnet;
/// its value is the finalized block of the last restart, which no client can match); `earliest` is the
/// first block whose body and receipts are kept (geth `HistoryPruningCutoff`), 0 with full history.
pub fn resolve_tag(
    s: &str,
    head: u64,
    finalized: Option<u64>,
    safe: Option<u64>,
    earliest: u64,
) -> Result<u64, RpcError> {
    match s {
        "latest" | "pending" => Ok(head),
        "finalized" | "committed" => {
            finalized.ok_or_else(|| RpcError::server("finalized block not found"))
        }
        "safe" => safe
            .or(finalized)
            .ok_or_else(|| RpcError::server("safe block not found")),
        "earliest" => Ok(earliest),
        _ => parse_quantity(s),
    }
}

/// A quantity that also accepts the geth tags, all mapped to `head` (an index, a gas amount or a
/// count, where no block is selected). Block selectors use [`resolve_tag`].
pub fn parse_tag(s: &str, head: u64) -> Result<u64, RpcError> {
    match s {
        "latest" | "pending" | "safe" | "finalized" | "committed" => Ok(head),
        "earliest" => Ok(0),
        _ => parse_quantity(s),
    }
}

/// `hexutil.Uint64`: `0x` and no leading zero.
pub fn parse_quantity(s: &str) -> Result<u64, RpcError> {
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| RpcError::invalid_params("hex string without 0x prefix"))?;
    if h.is_empty() {
        return Err(RpcError::invalid_params("hex string \"0x\""));
    }
    if h.len() > 1 && h.starts_with('0') {
        return Err(RpcError::invalid_params(
            "hex number with leading zero digits",
        ));
    }
    // from_str_radix takes a leading `+`; hexutil takes hex digits only
    if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(RpcError::invalid_params("invalid hex string"));
    }
    u64::from_str_radix(h, 16).map_err(|_| RpcError::invalid_params("hex number > 64 bits"))
}

/// hexutil takes hex digits only; `from_str_radix` takes `+` and `_`, `hex::decode` takes a second `0x`.
pub(crate) fn all_hex(s: &str) -> bool {
    s.bytes().all(|c| c.is_ascii_hexdigit())
}

/// A `u64` from hex digits only (`from_str_radix` takes `+` and `_`).
pub(crate) fn hex_u64(h: &str) -> Option<u64> {
    all_hex(h)
        .then(|| u64::from_str_radix(h, 16).ok())
        .flatten()
}

/// A `u64` from decimal digits only (`str::parse` takes a leading `+`).
pub(crate) fn dec_u64(s: &str) -> Option<u64> {
    (!s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()))
        .then(|| s.parse().ok())
        .flatten()
}

/// A `U256` quantity for the Engine, `xdpos` and `ops` helpers: one optional `0x`, hex digits only
/// (`from_str_radix` takes a leading `+`, and a second `0x` is not a digit).
pub(crate) fn parse_u256_hex(s: &str) -> Option<alloy_primitives::U256> {
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if h.is_empty() || !h.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    alloy_primitives::U256::from_str_radix(h, 16).ok()
}

/// geth `common.Address.UnmarshalText` (`common/types.go:695-707`): `0x`, `xdc` and `XDC`, case of
/// the hex digits free, exactly 20 bytes. The messages are those of `hexutil` and the JSON
/// decoder; [`Params::address`] adds the `invalid argument N: ` of the RPC layer.
pub fn parse_address(s: &str) -> Result<Address, RpcError> {
    let h = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .or_else(|| {
            s.get(..3)
                .filter(|p| p.eq_ignore_ascii_case("xdc"))
                .map(|_| &s[3..])
        })
        .ok_or_else(|| {
            RpcError::invalid_params(
                "json: cannot unmarshal hex string without 0x prefix into Go value of type common.Address",
            )
        })?;
    if h.len() != 40 {
        return Err(RpcError::invalid_params(format!(
            "hex string has length {}, want 40 for common.Address",
            h.len()
        )));
    }
    h.parse::<Address>().map_err(|_| {
        RpcError::invalid_params(
            "json: cannot unmarshal invalid hex string into Go value of type common.Address",
        )
    })
}

pub fn parse_hash(s: &str) -> Result<B256, RpcError> {
    let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) else {
        return Err(RpcError::invalid_params(
            "json: cannot unmarshal hex string without 0x prefix into Go value of type common.Hash",
        ));
    };
    if h.len() != 64 {
        return Err(RpcError::invalid_params(format!(
            "hex string has length {}, want 64 for common.Hash",
            h.len()
        )));
    }
    s.parse::<B256>().map_err(|_| {
        RpcError::invalid_params(
            "json: cannot unmarshal invalid hex string into Go value of type common.Hash",
        )
    })
}

/// The `invalid argument N: ` of geth's `parsePositionalArguments` in front of a decode error
/// (`-32602`); other errors, and one that already names an argument, are left as they are.
pub fn arg_err(i: usize, mut e: RpcError) -> RpcError {
    if e.code == -32602
        && !e.message.starts_with("invalid argument")
        && !e.message.starts_with("missing value")
    {
        e.message = format!("invalid argument {i}: {}", e.message);
    }
    e
}

/// `hexutil.Bytes`: `0x`-prefixed, even length; `"0x"` is empty bytes.
pub fn parse_bytes(s: &str) -> Result<Vec<u8>, RpcError> {
    let bytes_err = |why: &str| {
        RpcError::invalid_params(format!(
            "json: cannot unmarshal {why} into Go value of type hexutil.Bytes"
        ))
    };
    let raw = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .ok_or_else(|| bytes_err("hex string without 0x prefix"))?;
    if raw.len() % 2 != 0 {
        return Err(bytes_err("hex string of odd length"));
    }
    // hex::decode strips a second `0x`; hexutil takes hex digits only
    if !raw.bytes().all(|c| c.is_ascii_hexdigit()) {
        return Err(bytes_err("invalid hex string"));
    }
    alloy_primitives::hex::decode(raw).map_err(|_| bytes_err("invalid hex string"))
}

/// Positional parameters.
pub struct Params<'a> {
    pub v: &'a [Value],
    pub head: u64,
    /// Hash of `head`, captured in the same `ChainApi::head` call.
    pub head_hash: B256,
    /// The latest QC-committed or Engine-API finalized block (the `finalized` tag), read with `head`.
    pub finalized: Option<u64>,
    /// The Engine-API safe block (the `safe` tag), read with `head`. `None` until forkchoice sets it.
    pub safe: Option<u64>,
    /// The first block whose body and receipts are kept (the `earliest` tag).
    pub earliest: Earliest<'a>,
}

/// The `earliest` block of one request, read from the chain only when a method asks for it
/// (deriving the retention window on every call cost more than the call itself).
#[derive(Clone, Copy)]
pub enum Earliest<'a> {
    Known(u64),
    Lazy(
        &'a dyn crate::api::ChainApi,
        &'a std::cell::Cell<Option<u64>>,
    ),
}

impl Earliest<'_> {
    pub fn get(&self) -> u64 {
        match self {
            Earliest::Known(n) => *n,
            Earliest::Lazy(chain, cell) => cell.get().unwrap_or_else(|| {
                let n = chain.earliest();
                cell.set(Some(n));
                n
            }),
        }
    }
}

impl From<u64> for Earliest<'_> {
    fn from(n: u64) -> Self {
        Earliest::Known(n)
    }
}

impl Params<'_> {
    fn at(&self, i: usize) -> Option<&Value> {
        self.v.get(i).filter(|x| !x.is_null())
    }
    fn missing(i: usize) -> RpcError {
        RpcError::invalid_params(format!("missing value for required argument {i}"))
    }
    pub fn str(&self, i: usize) -> Result<&str, RpcError> {
        self.at(i)
            .ok_or_else(|| Self::missing(i))?
            .as_str()
            .ok_or_else(|| {
                RpcError::invalid_params(format!("invalid argument {i}: expected string"))
            })
    }
    pub fn address(&self, i: usize) -> Result<Address, RpcError> {
        parse_address(self.str(i)?).map_err(|e| arg_err(i, e))
    }
    pub fn hash(&self, i: usize) -> Result<B256, RpcError> {
        parse_hash(self.str(i)?).map_err(|e| arg_err(i, e))
    }
    pub fn bytes(&self, i: usize) -> Result<Vec<u8>, RpcError> {
        parse_bytes(self.str(i)?).map_err(|e| arg_err(i, e))
    }
    pub fn bool_or(&self, i: usize, d: bool) -> Result<bool, RpcError> {
        match self.at(i) {
            None => Ok(d),
            Some(v) => v.as_bool().ok_or_else(|| {
                RpcError::invalid_params(format!("invalid argument {i}: expected bool"))
            }),
        }
    }
    pub fn obj(&self, i: usize) -> Result<&serde_json::Map<String, Value>, RpcError> {
        self.at(i)
            .ok_or_else(|| Self::missing(i))?
            .as_object()
            .ok_or_else(|| {
                RpcError::invalid_params(format!("invalid argument {i}: expected object"))
            })
    }
    pub fn opt(&self, i: usize) -> Option<&Value> {
        self.at(i)
    }
    /// [`resolve_tag`] against this request's head and committed block.
    pub fn tag(&self, s: &str) -> Result<u64, RpcError> {
        let earliest = if s == "earliest" {
            self.earliest.get()
        } else {
            0
        };
        resolve_tag(s, self.head, self.finalized, self.safe, earliest)
    }
    /// A block number argument; absent or null is `latest` (geth `*rpc.BlockNumber` nil).
    pub fn number_or_latest(&self, i: usize) -> Result<u64, RpcError> {
        self.number_or_latest_inner(i).map_err(|e| arg_err(i, e))
    }
    fn number_or_latest_inner(&self, i: usize) -> Result<u64, RpcError> {
        match self.at(i) {
            None => Ok(self.head),
            Some(Value::String(s)) => self.tag(s),
            Some(Value::Number(n)) => n
                .as_u64()
                .ok_or_else(|| RpcError::invalid_params("invalid block number")),
            Some(_) => Err(RpcError::invalid_params("invalid block number")),
        }
    }
    /// `latest` / `pending` / omitted pin the head hash captured with `head`.
    pub fn pinned_number(&self, i: usize) -> Result<BlockRef, RpcError> {
        match self.at(i).and_then(Value::as_str) {
            None | Some("latest") => Ok(BlockRef::Hash(self.head_hash)),
            Some("pending") => Ok(BlockRef::Pending),
            _ => Ok(BlockRef::Number(self.number_or_latest(i)?)),
        }
    }
    /// True when `i` selected a tag that must name an existing block.
    /// `latest` or an omitted argument: the head, never `finalized` or `safe`.
    pub fn is_head_tag(&self, i: usize) -> bool {
        matches!(self.at(i).and_then(Value::as_str), None | Some("latest"))
    }
    pub fn is_pinned_tag(&self, i: usize) -> bool {
        matches!(
            self.at(i).and_then(Value::as_str),
            None | Some("latest")
                | Some("pending")
                | Some("finalized")
                | Some("committed")
                | Some("safe")
        )
    }
    /// A required block selector: tag, quantity, hash string or `{blockNumber|blockHash}`.
    pub fn block_ref(&self, i: usize) -> Result<BlockRef, RpcError> {
        self.block_ref_inner(i).map_err(|e| arg_err(i, e))
    }
    fn block_ref_inner(&self, i: usize) -> Result<BlockRef, RpcError> {
        match self.at(i).ok_or_else(|| Self::missing(i))? {
            Value::String(s) if s.len() == 66 && s.starts_with("0x") => {
                parse_hash(s).map(BlockRef::Hash)
            }
            Value::String(s) if s == "pending" => Ok(BlockRef::Pending),
            Value::String(s) => self.tag(s).map(BlockRef::Number),
            // EIP-1898 (geth `BlockNumberOrHash.UnmarshalJSON`): one of the two fields, and an
            // optional boolean `requireCanonical`.
            Value::Object(o) => {
                let canonical = match o.get("requireCanonical") {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => {
                        return Err(RpcError::invalid_params(
                            "invalid requireCanonical: expected bool",
                        ))
                    }
                };
                let field = |k: &str| o.get(k).filter(|v| !v.is_null());
                match (field("blockHash"), field("blockNumber")) {
                    (Some(_), Some(_)) => Err(RpcError::invalid_params(
                        "cannot specify both BlockHash and BlockNumber, choose one or the other",
                    )),
                    (Some(Value::String(h)), None) => parse_hash(h).map(if canonical {
                        BlockRef::CanonicalHash
                    } else {
                        BlockRef::Hash
                    }),
                    (None, Some(Value::String(n))) if n == "pending" => Ok(BlockRef::Pending),
                    (None, Some(Value::String(n))) => self.tag(n).map(BlockRef::Number),
                    // geth `BlockNumberOrHash.UnmarshalJSON`
                    (None, None) => Err(RpcError::invalid_params(
                        "must specify either BlockHash or BlockNumber",
                    )),
                    _ => Err(RpcError::invalid_params("invalid block selector")),
                }
            }
            _ => Err(RpcError::invalid_params("invalid block selector")),
        }
    }
    /// Like [`Self::block_ref`], `latest` when absent.
    pub fn block_ref_or_latest(&self, i: usize) -> Result<BlockRef, RpcError> {
        if self.at(i).is_none() {
            return Ok(BlockRef::Number(self.head));
        }
        self.block_ref(i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_prefixes() {
        let a = "0x0000000000000000000000000000000000000088";
        let want = parse_address(a).unwrap();
        for p in ["xdc", "XDC", "xDc"] {
            assert_eq!(parse_address(&format!("{p}{}", &a[2..])).unwrap(), want);
        }
        assert!(parse_address("0x88").is_err());
        assert!(parse_address("0000000000000000000000000000000000000088").is_err());
    }

    #[test]
    fn hex_digits_only() {
        // found by the rpc_params fuzz target: "0x0x" read as empty bytes, "0x+1" as 1
        assert!(parse_bytes("0x0x").is_err());
        assert!(parse_bytes("0x0xdead").is_err());
        assert!(parse_quantity("0x+1").is_err());
        assert_eq!(parse_bytes("0xDEad").unwrap(), [0xde, 0xad]);
        assert_eq!(parse_quantity("0xfF").unwrap(), 255);
        assert!(parse_u256_hex("0x+1").is_none());
        assert!(parse_u256_hex("0x0x1").is_none());
        assert_eq!(
            parse_u256_hex("0xfF").unwrap(),
            alloy_primitives::U256::from(255)
        );
    }

    #[test]
    fn quantity_rules() {
        assert_eq!(parse_quantity("0x0").unwrap(), 0);
        assert!(parse_quantity("0x00").is_err());
        assert!(parse_quantity("0x").is_err());
        assert!(parse_quantity("10").is_err());
        assert_eq!(parse_tag("earliest", 9).unwrap(), 0);
        assert_eq!(resolve_tag("latest", 105, Some(102), None, 0).unwrap(), 105);
        assert_eq!(
            resolve_tag("pending", 105, Some(102), None, 0).unwrap(),
            105
        );
        assert_eq!(
            resolve_tag("finalized", 105, Some(102), None, 0).unwrap(),
            102
        );
        assert!(resolve_tag("finalized", 105, None, None, 0).is_err());
        // geth-XDC `rpc.BlockNumber`: `committed` is an alias of `finalized`
        assert_eq!(
            resolve_tag("committed", 105, Some(102), None, 0).unwrap(),
            102
        );
        assert!(resolve_tag("committed", 105, None, None, 0).is_err());
        assert_eq!(parse_tag("committed", 9).unwrap(), 9);
        // no Engine-API safe hash: the XDPoS committed block, as geth-XDC answers a block
        assert_eq!(resolve_tag("safe", 105, Some(102), None, 0).unwrap(), 102);
        assert!(resolve_tag("safe", 105, None, None, 0).is_err());
        assert_eq!(
            resolve_tag("safe", 105, Some(102), Some(100), 0).unwrap(),
            100
        );
    }
}

#[cfg(test)]
mod storage_failure_tests {
    use super::*;

    #[test]
    fn a_failed_state_read_is_a_server_error_not_unsupported_history() {
        let e = RpcError::from(Missing::StorageFailure("state of block 0x01".into()));
        assert_eq!(e.code, -32000);
        assert_eq!(
            e.message,
            "a read of the state store failed: state of block 0x01"
        );
        assert!(e.data.is_none());
    }
}

#[cfg(test)]
mod strict_digits_tests {
    use super::{dec_u64, hex_u64};

    #[test]
    fn u64_helpers_take_digits_only() {
        assert_eq!(hex_u64("1f"), Some(31));
        assert_eq!(dec_u64("12"), Some(12));
        for s in ["", "+1", "1_0", "0x1"] {
            assert_eq!(hex_u64(s), None, "{s}");
        }
        for s in ["", "+2", "1_0"] {
            assert_eq!(dec_u64(s), None, "{s}");
        }
    }
}
