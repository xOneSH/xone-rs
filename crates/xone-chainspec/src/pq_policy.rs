//! The chain-bound post-quantum policy row `xonePqPolicy` of a genesis `config` ([`PQ_POLICY_KEY`]).
//!
//! The network owner names the PQ rules of the chain in one row: the consensus signature pair, the
//! account scheme ids a type `0x50` transaction may use, the lowest NIST security category and the
//! activation heights. The node checks the row against the scheme table of this build
//! ([`xone_primitives::pq_scheme::SCHEMES`]) when it loads the genesis and refuses to start when
//! the row names a scheme it does not know, so two builds cannot split the chain quietly.
//!
//! A row is never edited in place: a change is a new fork entry with a new `version` (not built
//! yet; this build knows version 1 only). [`PqPolicy::policy_hash`] is keccak256 of the canonical
//! encoding ([`PqPolicy::canonical`]); it is not part of any signed consensus message.

use alloy_primitives::{keccak256, B256};
use serde::Deserialize;
use serde_json::Value;
use xone_primitives::pq_scheme::{PqSchemeInfo, SCHEMES};

/// Custom genesis `config` key of the chain PQ policy (an xOne-only row).
pub const PQ_POLICY_KEY: &str = "xonePqPolicy";

/// The only policy version this build knows.
pub const PQ_POLICY_VERSION: u32 = 1;

/// Domain tag at the start of [`PqPolicy::canonical`].
pub const PQ_POLICY_DOMAIN: &[u8] = b"xonePqPolicy";

/// The NIST security categories a policy may name as its minimum.
pub const NIST_CATEGORIES: [u8; 4] = [1, 2, 3, 5];

/// The consensus signature pair of a policy: ECDSA and one PQ scheme, both required.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum PolicyPair {
    /// ECDSA and leanXMSS (scheme id `0x0006`, stateful, no NIST category).
    #[serde(rename = "ecdsa+leanxmss")]
    EcdsaLeanXmss,
    /// ECDSA and ML-DSA-65 (scheme id `0x0002`, category 3).
    #[serde(rename = "ecdsa+mldsa65")]
    EcdsaMlDsa65,
    /// ECDSA and ML-DSA-87 (scheme id `0x0003`, category 5). Consensus uses it only in a
    /// `pq-devnet` build, on a custom genesis that names it.
    #[serde(rename = "ecdsa+mldsa87")]
    EcdsaMlDsa87,
}

impl PolicyPair {
    /// The scheme id of the PQ half in [`SCHEMES`].
    pub const fn scheme_id(self) -> u16 {
        match self {
            Self::EcdsaLeanXmss => 0x0006,
            Self::EcdsaMlDsa65 => 0x0002,
            Self::EcdsaMlDsa87 => 0x0003,
        }
    }

    /// The name the genesis row uses.
    pub const fn name(self) -> &'static str {
        match self {
            Self::EcdsaLeanXmss => "ecdsa+leanxmss",
            Self::EcdsaMlDsa65 => "ecdsa+mldsa65",
            Self::EcdsaMlDsa87 => "ecdsa+mldsa87",
        }
    }
}

/// Hybrid (ECDSA and PQ, both verify) or PQ only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PolicyMode {
    Hybrid,
    /// Refused at load until the owner decides on a PQ-only stage.
    PqOnly,
}

impl PolicyMode {
    const fn code(self) -> u8 {
        match self {
            Self::Hybrid => 0,
            Self::PqOnly => 1,
        }
    }

    /// The name the genesis row uses.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Hybrid => "hybrid",
            Self::PqOnly => "pqOnly",
        }
    }
}

/// Whether the quorum certificate carries one aggregate proof instead of every signature.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum PolicyAggregate {
    None,
    /// Refused at load: the node has no aggregate prover or verifier.
    LeanVm,
}

impl PolicyAggregate {
    const fn code(self) -> u8 {
        match self {
            Self::None => 0,
            Self::LeanVm => 1,
        }
    }

    /// The name the genesis row uses.
    pub const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::LeanVm => "leanVm",
        }
    }
}

/// The consensus part of a policy: votes, timeouts, quorum certificates and seals.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConsensus {
    pub pair: PolicyPair,
    pub mode: PolicyMode,
    pub aggregate: PolicyAggregate,
}

/// The account part of a policy: the scheme ids a type `0x50` transaction may name.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyAccounts {
    /// Scheme ids of [`SCHEMES`], strictly ascending, at least one.
    pub schemes: Vec<u16>,
    pub mode: PolicyMode,
}

/// The activation heights of a policy on a running chain.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PolicyActivation {
    /// First block of the key registration window: an epoch start above the V2 switch block.
    pub registration: u64,
    /// First block of hybrid consensus: an epoch start at least two epochs after `registration`.
    pub hybrid: u64,
    /// First block of PQ-only consensus. Must be null or absent until the owner decides.
    #[serde(default)]
    pub pq_only: Option<u64>,
}

/// The chain PQ policy row. Every field is required (only `activation.pqOnly` may be absent) and an
/// unknown field is refused.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqPolicy {
    pub version: u32,
    pub consensus: PolicyConsensus,
    pub accounts: PolicyAccounts,
    pub min_category: u8,
    pub activation: PolicyActivation,
}

/// What the checks of a row need from the rest of the chain spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyContext {
    pub chain_id: u64,
    /// `XDPoS.epoch`; 0 refuses every height.
    pub epoch: u64,
    /// `XDPoS.v2.switchBlock`; `None` (no V2 section) refuses every height.
    pub v2_switch: Option<u64>,
}

/// Why a policy row is refused. Each message names the field and the value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("not allowed on chain id {0} (the owner has not lifted the hold for it)")]
    ChainRefused(u64),
    #[error("{0}")]
    Shape(String),
    #[error("version {0} is not known to this build (it knows version {PQ_POLICY_VERSION})")]
    Version(u32),
    #[error("{field}: scheme id {id:#06x} is not in this build's scheme table; this node refuses to start rather than follow a chain it cannot verify")]
    UnknownScheme { field: &'static str, id: u16 },
    #[error("accounts.schemes: scheme id {id:#06x} ({name}) is stateful and can never authorize a transaction")]
    Stateful { id: u16, name: &'static str },
    #[error(
        "accounts.schemes: scheme id {id:#06x} ({name}) is not an account scheme in this build"
    )]
    NotAccount { id: u16, name: &'static str },
    #[error("{field}: scheme id {id:#06x} ({name}) has no NIST category and minCategory is {min}; allowing it is an owner decision")]
    NoCategory {
        field: &'static str,
        id: u16,
        name: &'static str,
        min: u8,
    },
    #[error(
        "{field}: scheme id {id:#06x} ({name}) is category {category}, below minCategory {min}"
    )]
    BelowMinCategory {
        field: &'static str,
        id: u16,
        name: &'static str,
        category: u8,
        min: u8,
    },
    #[error("minCategory {0} (expected 1, 2, 3 or 5)")]
    MinCategory(u8),
    #[error("accounts.schemes is empty")]
    NoAccountSchemes,
    #[error("accounts.schemes must be strictly ascending without repeats (found {id:#06x} after {prev:#06x})")]
    NotAscending { prev: u16, id: u16 },
    #[error("{0} pqOnly is refused until the owner decides on a PQ-only stage")]
    PqOnly(&'static str),
    #[error(
        "consensus.aggregate leanVm is refused: this node has no aggregate prover or verifier"
    )]
    Aggregate,
    #[error("activation.{field} {height} is not an epoch start (epoch {epoch})")]
    NotEpochStart {
        field: &'static str,
        height: u64,
        epoch: u64,
    },
    #[error("activation.registration {registration} must be above the V2 switch block {switch:?}")]
    BeforeV2 {
        registration: u64,
        switch: Option<u64>,
    },
    #[error("activation.hybrid {hybrid} must be at least two epochs ({epoch} blocks each) after activation.registration {registration}")]
    Window {
        registration: u64,
        hybrid: u64,
        epoch: u64,
    },
}

impl PqPolicy {
    /// Reads and checks the row `v` against `table`, the scheme table of the build that runs it
    /// ([`Self::from_value`] passes [`SCHEMES`]). The same function runs at node start and in
    /// `xone pq policy-check`.
    pub fn from_value_with(
        v: &Value,
        ctx: PolicyContext,
        table: &[PqSchemeInfo],
    ) -> Result<Self, PolicyError> {
        if matches!(ctx.chain_id, 50 | 51) {
            return Err(PolicyError::ChainRefused(ctx.chain_id));
        }
        let p: Self =
            serde_json::from_value(v.clone()).map_err(|e| PolicyError::Shape(e.to_string()))?;
        p.check(ctx, table)?;
        Ok(p)
    }

    /// [`Self::from_value_with`] against this build's [`SCHEMES`].
    pub fn from_value(v: &Value, ctx: PolicyContext) -> Result<Self, PolicyError> {
        Self::from_value_with(v, ctx, &SCHEMES)
    }

    /// Every rule of the row, in a fixed order, so the first broken rule is the one reported.
    pub fn check(&self, ctx: PolicyContext, table: &[PqSchemeInfo]) -> Result<(), PolicyError> {
        if matches!(ctx.chain_id, 50 | 51) {
            return Err(PolicyError::ChainRefused(ctx.chain_id));
        }
        if self.version != PQ_POLICY_VERSION {
            return Err(PolicyError::Version(self.version));
        }
        if self.consensus.mode == PolicyMode::PqOnly {
            return Err(PolicyError::PqOnly("consensus.mode"));
        }
        if self.accounts.mode == PolicyMode::PqOnly {
            return Err(PolicyError::PqOnly("accounts.mode"));
        }
        if self.consensus.aggregate != PolicyAggregate::None {
            return Err(PolicyError::Aggregate);
        }
        let min = self.min_category;
        if !NIST_CATEGORIES.contains(&min) {
            return Err(PolicyError::MinCategory(min));
        }
        let find = |field: &'static str, id: u16| {
            table
                .iter()
                .find(|s| s.id == id)
                .ok_or(PolicyError::UnknownScheme { field, id })
        };
        let category = |field: &'static str, s: &PqSchemeInfo| match s.category {
            None => Err(PolicyError::NoCategory {
                field,
                id: s.id,
                name: s.name,
                min,
            }),
            Some(c) if c < min => Err(PolicyError::BelowMinCategory {
                field,
                id: s.id,
                name: s.name,
                category: c,
                min,
            }),
            Some(_) => Ok(()),
        };
        let pair = find("consensus.pair", self.consensus.pair.scheme_id())?;
        category("consensus.pair", pair)?;
        if self.accounts.schemes.is_empty() {
            return Err(PolicyError::NoAccountSchemes);
        }
        for w in self.accounts.schemes.windows(2) {
            if w[1] <= w[0] {
                return Err(PolicyError::NotAscending {
                    prev: w[0],
                    id: w[1],
                });
            }
        }
        for &id in &self.accounts.schemes {
            let s = find("accounts.schemes", id)?;
            if s.stateful {
                return Err(PolicyError::Stateful { id, name: s.name });
            }
            if !s.account || id >= 64 {
                return Err(PolicyError::NotAccount { id, name: s.name });
            }
            category("accounts.schemes", s)?;
        }
        let a = &self.activation;
        if a.pq_only.is_some() {
            return Err(PolicyError::PqOnly("activation.pqOnly"));
        }
        let epoch = ctx.epoch;
        for (field, height) in [("registration", a.registration), ("hybrid", a.hybrid)] {
            if epoch == 0 || height % epoch != 0 {
                return Err(PolicyError::NotEpochStart {
                    field,
                    height,
                    epoch,
                });
            }
        }
        if !ctx.v2_switch.is_some_and(|s| a.registration > s) {
            return Err(PolicyError::BeforeV2 {
                registration: a.registration,
                switch: ctx.v2_switch,
            });
        }
        if a.hybrid < a.registration.saturating_add(epoch.saturating_mul(2)) {
            return Err(PolicyError::Window {
                registration: a.registration,
                hybrid: a.hybrid,
                epoch,
            });
        }
        Ok(())
    }

    /// The canonical encoding, big-endian:
    /// `"xonePqPolicy" || u32 version || u16 consensus scheme id || u8 consensus mode || u8 aggregate
    /// || u16 n || n x u16 account scheme id || u8 accounts mode || u8 minCategory || u64 registration
    /// || u64 hybrid || u8 has_pq_only || [u64 pqOnly]`. Modes: 0 hybrid, 1 pqOnly; aggregate: 0
    /// none, 1 leanVm. JSON key order, spacing and number spelling do not change it.
    pub fn canonical(&self) -> Vec<u8> {
        let mut b = PQ_POLICY_DOMAIN.to_vec();
        b.extend_from_slice(&self.version.to_be_bytes());
        b.extend_from_slice(&self.consensus.pair.scheme_id().to_be_bytes());
        b.push(self.consensus.mode.code());
        b.push(self.consensus.aggregate.code());
        let n = u16::try_from(self.accounts.schemes.len()).unwrap_or(u16::MAX);
        b.extend_from_slice(&n.to_be_bytes());
        for id in self.accounts.schemes.iter().take(usize::from(n)) {
            b.extend_from_slice(&id.to_be_bytes());
        }
        b.push(self.accounts.mode.code());
        b.push(self.min_category);
        b.extend_from_slice(&self.activation.registration.to_be_bytes());
        b.extend_from_slice(&self.activation.hybrid.to_be_bytes());
        match self.activation.pq_only {
            None => b.push(0),
            Some(p) => {
                b.push(1);
                b.extend_from_slice(&p.to_be_bytes());
            }
        }
        b
    }

    /// keccak256 of [`Self::canonical`].
    pub fn policy_hash(&self) -> B256 {
        keccak256(self.canonical())
    }

    /// One bit per allowed account scheme id (every id of a checked row is below 64).
    pub fn account_mask(&self) -> u64 {
        self.accounts
            .schemes
            .iter()
            .filter(|&&id| id < 64)
            .fold(0, |m, &id| m | 1u64 << id)
    }

    /// Whether a type `0x50` transaction may name scheme `id` under this policy.
    pub fn allows_account(&self, id: u16) -> bool {
        id < 64 && self.account_mask() >> id & 1 == 1
    }

    /// The row as the RPC and the CLI show it, with `policyHash`.
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "version": self.version,
            "consensus": {
                "pair": self.consensus.pair.name(),
                "scheme": self.consensus.pair.scheme_id(),
                "mode": self.consensus.mode.name(),
                "aggregate": self.consensus.aggregate.name(),
            },
            "accounts": {
                "schemes": self.accounts.schemes,
                "mode": self.accounts.mode.name(),
            },
            "minCategory": self.min_category,
            "activation": {
                "registration": self.activation.registration,
                "hybrid": self.activation.hybrid,
                "pqOnly": self.activation.pq_only,
            },
            "policyHash": self.policy_hash(),
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code
mod tests {
    use super::*;
    use serde_json::json;

    const CTX: PolicyContext = PolicyContext {
        chain_id: 9933,
        epoch: 900,
        v2_switch: Some(900),
    };

    fn row() -> Value {
        json!({
            "version": 1,
            "consensus": { "pair": "ecdsa+mldsa65", "mode": "hybrid", "aggregate": "none" },
            "accounts": { "schemes": [2, 3], "mode": "hybrid" },
            "minCategory": 3,
            "activation": { "registration": 1800, "hybrid": 3600, "pqOnly": null }
        })
    }

    fn with(path: &[&str], v: Value) -> Value {
        let mut r = row();
        let mut cur = &mut r;
        for k in &path[..path.len() - 1] {
            cur = &mut cur[*k];
        }
        cur[path[path.len() - 1]] = v;
        r
    }

    fn err(v: Value) -> PolicyError {
        PqPolicy::from_value(&v, CTX).unwrap_err()
    }

    #[test]
    fn the_issue_example_is_accepted() {
        let p = PqPolicy::from_value(&row(), CTX).unwrap();
        assert_eq!(p.consensus.pair, PolicyPair::EcdsaMlDsa65);
        assert_eq!(p.accounts.schemes, [2, 3]);
        assert_eq!(p.account_mask(), 0b1100);
        assert!(p.allows_account(2) && p.allows_account(3));
        assert!(!p.allows_account(8) && !p.allows_account(9) && !p.allows_account(64));
        // pqOnly absent is the same row as pqOnly null
        let mut absent = row();
        absent["activation"]
            .as_object_mut()
            .unwrap()
            .remove("pqOnly");
        assert_eq!(PqPolicy::from_value(&absent, CTX).unwrap(), p);
    }

    /// The row is refused on chain ids 50 and 51 before anything else is read.
    #[test]
    fn chain_ids_50_and_51_refuse_the_row() {
        for id in [50, 51] {
            let ctx = PolicyContext {
                chain_id: id,
                ..CTX
            };
            assert_eq!(
                PqPolicy::from_value(&row(), ctx).unwrap_err(),
                PolicyError::ChainRefused(id)
            );
            assert_eq!(
                PqPolicy::from_value(&json!("garbage"), ctx).unwrap_err(),
                PolicyError::ChainRefused(id)
            );
        }
        for id in [1, 49, 52, 551, 5051] {
            let ctx = PolicyContext {
                chain_id: id,
                ..CTX
            };
            assert!(PqPolicy::from_value(&row(), ctx).is_ok(), "{id}");
        }
    }

    #[test]
    fn an_unknown_or_missing_field_and_an_unknown_value_are_refused() {
        assert!(matches!(
            err(with(&["extra"], json!(1))),
            PolicyError::Shape(_)
        ));
        assert!(matches!(
            err(with(&["consensus", "extra"], json!(1))),
            PolicyError::Shape(_)
        ));
        assert!(matches!(
            err(with(&["consensus", "pair"], json!("ecdsa+falcon512"))),
            PolicyError::Shape(_)
        ));
        assert!(matches!(
            err(with(&["consensus", "mode"], json!("classic"))),
            PolicyError::Shape(_)
        ));
        assert!(matches!(
            err(with(&["accounts", "schemes"], json!([2, 70000]))),
            PolicyError::Shape(_)
        ));
        let mut missing = row();
        missing.as_object_mut().unwrap().remove("minCategory");
        assert!(matches!(err(missing), PolicyError::Shape(_)));
        assert!(matches!(err(Value::Null), PolicyError::Shape(_)));
    }

    #[test]
    fn only_version_1_is_known() {
        assert_eq!(err(with(&["version"], json!(2))), PolicyError::Version(2));
        assert_eq!(err(with(&["version"], json!(0))), PolicyError::Version(0));
    }

    /// An id this build's table does not hold stops the load and names the id: a build that predates
    /// a scheme refuses to start instead of refusing that scheme's transactions later.
    #[test]
    fn an_id_missing_from_the_build_table_refuses_the_row_and_names_it() {
        let e = err(with(&["accounts", "schemes"], json!([2, 0x17])));
        assert_eq!(
            e,
            PolicyError::UnknownScheme {
                field: "accounts.schemes",
                id: 0x17
            }
        );
        assert!(e.to_string().contains("0x0017"), "{e}");
        assert_eq!(
            err(with(&["accounts", "schemes"], json!([1]))),
            PolicyError::UnknownScheme {
                field: "accounts.schemes",
                id: 1
            }
        );
        // the ML-KEM-768 id is reserved but not a signature scheme
        assert_eq!(
            err(with(&["accounts", "schemes"], json!([5]))),
            PolicyError::UnknownScheme {
                field: "accounts.schemes",
                id: 5
            }
        );
        // an older build: the same row against a table without ML-DSA-87
        let old: Vec<PqSchemeInfo> = SCHEMES.iter().copied().filter(|s| s.id != 3).collect();
        assert_eq!(
            PqPolicy::from_value_with(&row(), CTX, &old).unwrap_err(),
            PolicyError::UnknownScheme {
                field: "accounts.schemes",
                id: 3
            }
        );
        let no_pair: Vec<PqSchemeInfo> = SCHEMES.iter().copied().filter(|s| s.id != 2).collect();
        assert_eq!(
            PqPolicy::from_value_with(&row(), CTX, &no_pair).unwrap_err(),
            PolicyError::UnknownScheme {
                field: "consensus.pair",
                id: 2
            }
        );
    }

    #[test]
    fn a_stateful_scheme_is_refused_as_an_account_scheme() {
        let e = err(json!({
            "version": 1,
            "consensus": { "pair": "ecdsa+mldsa65", "mode": "hybrid", "aggregate": "none" },
            "accounts": { "schemes": [2, 6], "mode": "hybrid" },
            "minCategory": 1,
            "activation": { "registration": 1800, "hybrid": 3600 }
        }));
        assert!(matches!(e, PolicyError::Stateful { id: 6, .. }), "{e}");
    }

    /// Every scheme of the row has a category at or above `minCategory`, in consensus and accounts.
    #[test]
    fn a_scheme_below_min_category_is_refused() {
        // Falcon-512 and SLH-DSA-SHA2-128s are category 1, ML-DSA-44 category 2
        for (id, c) in [(9u16, 1u8), (4, 1), (8, 2), (0x0b, 1), (0x10, 1)] {
            let e = err(with(&["accounts", "schemes"], json!([2, id])));
            assert!(
                matches!(e, PolicyError::BelowMinCategory { id: i, category, min: 3, .. } if i == id && category == c),
                "{id:#06x}: {e}"
            );
        }
        // category 5 only: ML-DSA-65 as the consensus pair is refused
        let e = err(with(&["minCategory"], json!(5)));
        assert!(
            matches!(
                e,
                PolicyError::BelowMinCategory {
                    field: "consensus.pair",
                    id: 2,
                    category: 3,
                    min: 5,
                    ..
                }
            ),
            "{e}"
        );
        // category 1 admits every stateless scheme of the table
        let all: Vec<u16> = SCHEMES.iter().filter(|s| s.account).map(|s| s.id).collect();
        let mut low = with(&["minCategory"], json!(1));
        low["accounts"]["schemes"] = json!(all);
        let p = PqPolicy::from_value(&low, CTX).unwrap();
        assert_eq!(p.accounts.schemes.len(), 17);
        // category 5 admits ML-DSA-87, Falcon-1024 and the SLH-DSA 256-bit sets as accounts
        let mut high = with(&["minCategory"], json!(5));
        high["accounts"]["schemes"] = json!([3, 10, 14, 15, 20, 21]);
        assert!(matches!(
            PqPolicy::from_value(&high, CTX).unwrap_err(),
            PolicyError::BelowMinCategory {
                field: "consensus.pair",
                ..
            }
        ));
        for bad in [0, 4, 6, 255] {
            assert_eq!(
                err(with(&["minCategory"], json!(bad))),
                PolicyError::MinCategory(bad)
            );
        }
    }

    /// `ecdsa+mldsa87` (id 3, category 5) is accepted with `minCategory 5`; under it the
    /// ML-DSA-65 pair is refused on `consensus`, and account id 2 on `accounts.schemes`.
    #[test]
    fn the_mldsa87_pair_is_accepted_at_category_5() {
        let mut r = with(&["consensus", "pair"], json!("ecdsa+mldsa87"));
        r["minCategory"] = json!(5);
        r["accounts"]["schemes"] = json!([3]);
        let p = PqPolicy::from_value(&r, CTX).unwrap();
        assert_eq!(p.consensus.pair, PolicyPair::EcdsaMlDsa87);
        assert_eq!(p.consensus.pair.scheme_id(), 0x0003);
        assert_eq!(p.to_json()["consensus"]["pair"], json!("ecdsa+mldsa87"));
        assert_eq!(p.to_json()["consensus"]["scheme"], json!(3));
        // the pair id is in the canonical bytes: the hash differs from the ML-DSA-65 row's
        let mut q = p.clone();
        q.consensus.pair = PolicyPair::EcdsaMlDsa65;
        assert_ne!(p.policy_hash(), q.policy_hash());
        // ML-DSA-65 as the pair under minCategory 5
        let mut low = r.clone();
        low["consensus"]["pair"] = json!("ecdsa+mldsa65");
        assert!(matches!(
            err(low),
            PolicyError::BelowMinCategory {
                field: "consensus.pair",
                id: 2,
                category: 3,
                min: 5,
                ..
            }
        ));
        // accounts [2, 3] under minCategory 5: 0x0002 is refused
        let mut two = r.clone();
        two["accounts"]["schemes"] = json!([2, 3]);
        assert!(matches!(
            err(two),
            PolicyError::BelowMinCategory {
                field: "accounts.schemes",
                id: 2,
                category: 3,
                min: 5,
                ..
            }
        ));
        // every lower minCategory admits the category-5 pair too
        for min in [1, 2, 3] {
            let mut m = r.clone();
            m["minCategory"] = json!(min);
            assert!(PqPolicy::from_value(&m, CTX).is_ok(), "minCategory {min}");
        }
    }

    /// leanXMSS has no NIST category: as the consensus pair it waits for an owner decision.
    #[test]
    fn the_leanxmss_pair_has_no_category_and_is_refused() {
        for min in [1, 2, 3, 5] {
            let mut r = with(&["consensus", "pair"], json!("ecdsa+leanxmss"));
            r["minCategory"] = json!(min);
            r["accounts"]["schemes"] = json!([3]);
            let e = err(r);
            assert!(
                matches!(
                    e,
                    PolicyError::NoCategory {
                        field: "consensus.pair",
                        id: 6,
                        ..
                    }
                ),
                "{e}"
            );
        }
    }

    #[test]
    fn account_ids_are_a_non_empty_strictly_ascending_list() {
        assert_eq!(
            err(with(&["accounts", "schemes"], json!([]))),
            PolicyError::NoAccountSchemes
        );
        assert_eq!(
            err(with(&["accounts", "schemes"], json!([3, 2]))),
            PolicyError::NotAscending { prev: 3, id: 2 }
        );
        assert_eq!(
            err(with(&["accounts", "schemes"], json!([2, 2]))),
            PolicyError::NotAscending { prev: 2, id: 2 }
        );
    }

    #[test]
    fn pq_only_and_aggregation_wait_for_an_owner_decision() {
        assert_eq!(
            err(with(&["consensus", "mode"], json!("pqOnly"))),
            PolicyError::PqOnly("consensus.mode")
        );
        assert_eq!(
            err(with(&["accounts", "mode"], json!("pqOnly"))),
            PolicyError::PqOnly("accounts.mode")
        );
        assert_eq!(
            err(with(&["activation", "pqOnly"], json!(7200))),
            PolicyError::PqOnly("activation.pqOnly")
        );
        assert_eq!(
            err(with(&["consensus", "aggregate"], json!("leanVm"))),
            PolicyError::Aggregate
        );
    }

    /// Heights are epoch starts above the V2 switch block, in order, with a window of two epochs.
    #[test]
    fn activation_heights_are_epoch_starts_in_order() {
        assert_eq!(
            err(with(&["activation", "registration"], json!(1801))),
            PolicyError::NotEpochStart {
                field: "registration",
                height: 1801,
                epoch: 900
            }
        );
        assert_eq!(
            err(with(&["activation", "hybrid"], json!(3601))),
            PolicyError::NotEpochStart {
                field: "hybrid",
                height: 3601,
                epoch: 900
            }
        );
        // registration at or below the V2 switch block
        for reg in [0, 900] {
            assert!(
                matches!(
                    err(with(&["activation", "registration"], json!(reg))),
                    PolicyError::BeforeV2 { .. }
                ),
                "{reg}"
            );
        }
        // hybrid before, at, or one epoch after registration
        for hybrid in [900, 1800, 2700] {
            assert!(
                matches!(
                    err(with(&["activation", "hybrid"], json!(hybrid))),
                    PolicyError::Window { .. }
                ),
                "{hybrid}"
            );
        }
        // exactly two epochs is enough
        assert!(PqPolicy::from_value(&with(&["activation", "hybrid"], json!(3600)), CTX).is_ok());
        // no epoch or no V2 section refuses every height
        let ctx = PolicyContext { epoch: 0, ..CTX };
        assert!(matches!(
            PqPolicy::from_value(&row(), ctx).unwrap_err(),
            PolicyError::NotEpochStart { .. }
        ));
        let ctx = PolicyContext {
            v2_switch: None,
            ..CTX
        };
        assert!(matches!(
            PqPolicy::from_value(&row(), ctx).unwrap_err(),
            PolicyError::BeforeV2 { .. }
        ));
        // u64::MAX heights do not overflow
        let mut far = row();
        far["activation"] = json!({ "registration": 18_446_744_073_709_551_000u64, "hybrid": 18_446_744_073_709_551_000u64 });
        let ctx = PolicyContext { epoch: 1000, ..CTX };
        assert!(PqPolicy::from_value(&far, ctx).is_err());
    }

    /// The canonical bytes written out by hand, and the hash pinned: any change to the encoding
    /// changes this test.
    #[test]
    fn the_canonical_encoding_and_policy_hash_are_pinned() {
        let p = PqPolicy::from_value(&row(), CTX).unwrap();
        let mut want = b"xonePqPolicy".to_vec();
        want.extend_from_slice(&[0, 0, 0, 1]); // version
        want.extend_from_slice(&[0, 2, 0, 0]); // ML-DSA-65, hybrid, no aggregate
        want.extend_from_slice(&[0, 2, 0, 2, 0, 3]); // two ids: 2, 3
        want.extend_from_slice(&[0, 3]); // hybrid, minCategory 3
        want.extend_from_slice(&1800u64.to_be_bytes());
        want.extend_from_slice(&3600u64.to_be_bytes());
        want.push(0); // no pqOnly
        assert_eq!(p.canonical(), want);
        assert_eq!(p.policy_hash(), keccak256(&want));
        assert_eq!(format!("{:?}", p.policy_hash()), POLICY_HASH_EXAMPLE);
    }

    /// keccak256 of the canonical bytes of the example row above.
    const POLICY_HASH_EXAMPLE: &str =
        "0x49cb5a6441343a0d300ae9547a7a8c75154bf06efa8f1a488c5d91f2ff36a926";

    /// Key order, spacing and an absent `pqOnly` do not change the hash; every field does.
    #[test]
    fn the_policy_hash_is_deterministic_and_covers_every_field() {
        let base = PqPolicy::from_value(&row(), CTX).unwrap().policy_hash();
        let reordered: Value = serde_json::from_str(
            r#"{"activation":{"hybrid":3600,"registration":1800},"minCategory":3,
                "accounts":{"mode":"hybrid","schemes":[2,3]},
                "consensus":{"aggregate":"none","mode":"hybrid","pair":"ecdsa+mldsa65"},"version":1}"#,
        )
        .unwrap();
        assert_eq!(
            PqPolicy::from_value(&reordered, CTX).unwrap().policy_hash(),
            base
        );
        let mut seen = std::collections::HashSet::from([base]);
        for v in [
            with(&["accounts", "schemes"], json!([2])),
            with(&["accounts", "schemes"], json!([2, 3, 20])),
            with(&["minCategory"], json!(2)),
            with(
                &["activation"],
                json!({ "registration": 2700, "hybrid": 4500 }),
            ),
            with(&["activation", "hybrid"], json!(4500)),
        ] {
            let h = PqPolicy::from_value(&v, CTX).unwrap().policy_hash();
            assert!(seen.insert(h), "{v}");
        }
        // fields a checked row cannot carry still change the encoding
        let p = PqPolicy::from_value(&row(), CTX).unwrap();
        let mut q = p.clone();
        q.consensus.pair = PolicyPair::EcdsaLeanXmss;
        assert!(seen.insert(q.policy_hash()));
        let mut q = p.clone();
        q.activation.pq_only = Some(5400);
        assert!(seen.insert(q.policy_hash()));
        let mut q = p.clone();
        q.consensus.mode = PolicyMode::PqOnly;
        assert!(seen.insert(q.policy_hash()));
        let mut q = p;
        q.consensus.aggregate = PolicyAggregate::LeanVm;
        assert!(seen.insert(q.policy_hash()));
    }

    #[test]
    fn the_json_view_carries_the_hash() {
        let p = PqPolicy::from_value(&row(), CTX).unwrap();
        let j = p.to_json();
        assert_eq!(j["policyHash"], json!(p.policy_hash()));
        assert_eq!(j["consensus"]["scheme"], json!(2));
        assert_eq!(j["accounts"]["schemes"], json!([2, 3]));
        assert_eq!(j["activation"]["pqOnly"], Value::Null);
    }
}
