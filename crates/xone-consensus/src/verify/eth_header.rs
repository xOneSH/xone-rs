//! Ethereum header validation: pre-Merge difficulty, ommers and DAO extra-data, and post-Merge
//! ethereum/execution-specs `validate_header` (Paris to Osaka, plus the EIP-7840 BPO schedule).
//! Runs only under `ethereum_rules`;
//! the XDPoS path never calls it.

use alloy_primitives::{b256, B256, U256, U512};
use xone_chainspec::{eip7910::active_blob_schedule, ChainSpec};
use xone_evm::basefee::eip1559_next_base_fee;
use xone_primitives::Header;

use super::error::HeaderError;
use super::header::verify_gas_limit;

/// `keccak256(rlp([]))`, the ommers hash of every post-Merge block.
pub const EMPTY_OMMERS: B256 =
    b256!("1dcc4de8dec75d7aab85b567b6ccd41ad312451b948a7413f0a142fd40d49347");
/// EIP-1559 `INITIAL_BASE_FEE`, for the first London block.
const INITIAL_BASE_FEE: u64 = 1_000_000_000;
const GAS_PER_BLOB: u64 = 1 << 17;
/// EIP-7918 `BLOB_BASE_COST`.
const BLOB_BASE_COST: u64 = 1 << 13;
const MAX_EXTRA_DATA: usize = 32;
/// geth `params.MaxGasLimit`: `0x7fffffffffffffff`.
const MAX_GAS_LIMIT: u64 = 0x7fff_ffff_ffff_ffff;

// Each fork includes the ones before it, whichever rows the spec sets.
fn osaka_on(spec: &ChainSpec, n: u64, t: u64) -> bool {
    spec.is_osaka_at(n, t) || spec.is_amsterdam_at(n, t)
}

fn prague_on(spec: &ChainSpec, n: u64, t: u64) -> bool {
    spec.is_prague_at(n, t) || osaka_on(spec, n, t)
}

fn cancun_on(spec: &ChainSpec, n: u64, t: u64) -> bool {
    prague_on(spec, n, t) || spec.is_cancun_at(n, t)
}

/// The optional header fields each fork adds: `withdrawalsRoot` from Shanghai,
/// `parentBeaconBlockRoot` from Cancun and `requestsHash` from Prague; a header has a field
/// exactly when its fork is active (geth `verifyHeader`, execution-specs `Header` per fork).
fn fork_fields(spec: &ChainSpec, h: &Header) -> Result<(), HeaderError> {
    let (n, t) = (h.number, h.timestamp);
    let prague = prague_on(spec, n, t);
    let cancun = cancun_on(spec, n, t);
    let shanghai = cancun || spec.is_shanghai_at(n, t);
    match (shanghai, h.withdrawals_hash.is_some()) {
        (false, true) => return Err(HeaderError::WithdrawalsBeforeShanghai),
        (true, false) => return Err(HeaderError::WithdrawalsMissingAfterShanghai),
        _ => {}
    }
    if cancun != h.parent_beacon_root.is_some() {
        return Err(HeaderError::BeaconRootField);
    }
    if prague != h.requests_hash.is_some() {
        return Err(HeaderError::RequestsHashField);
    }
    Ok(())
}

/// EIP-7840 parameters in force at `time`: the chain's `blobSchedule` when it has one,
/// else the mainnet values of the fork (Cancun 3/6, Prague and later 6/9).
fn blob_params(spec: &ChainSpec, n: u64, time: u64) -> (u64, u64, u64) {
    if let Some(s) = spec
        .eip7910
        .as_ref()
        .and_then(|i| active_blob_schedule(i, time))
    {
        return (s.target, s.max, s.base_fee_update_fraction);
    }
    if prague_on(spec, n, time) {
        (6, 9, 5_007_716)
    } else {
        (3, 6, 3_338_477)
    }
}

/// EIP-4844 `fake_exponential(1, excess, fraction)`: the blob gas price in unbounded-width
/// integers, or some value of at least `cap` once the running sum has passed it. The sum only
/// grows, so stopping there decides every comparison against `cap`, and no term can leave 512
/// bits (each is below `cap * fraction * 2^64`). `None` for a zero `fraction`: the spec divides
/// by it and fails, so there is no price.
fn blob_gas_price(excess: u64, fraction: u64, cap: U512) -> Option<U512> {
    if fraction == 0 {
        return None;
    }
    let (f, num) = (U512::from(fraction), U512::from(excess));
    let (mut i, mut out, mut acc) = (U512::from(1u8), U512::ZERO, f);
    while !acc.is_zero() {
        out += acc;
        if out / f >= cap {
            break;
        }
        acc = acc * num / (f * i);
        i += U512::from(1u8);
    }
    Some(out / f)
}

/// EIP-4844 `calc_excess_blob_gas`, with the EIP-7918 reserve price from Osaka on. The reserve
/// cost `parent_base_fee * BLOB_BASE_COST` and the blob price are compared in unbounded-width
/// integers (neither fits 128 bits for a large parent base fee or excess). `None` where
/// execution-specs fails, so no child is accepted: the parent's excess plus blob gas used does not
/// fit 64 bits (the spec adds them as `U64`), the price has a zero update fraction, or the reserve
/// rule divides by a zero blob maximum.
fn calc_excess_blob_gas(
    parent: &Header,
    osaka: bool,
    (target, max, fraction): (u64, u64, u64),
) -> Option<u64> {
    let (excess, used) = (
        parent.excess_blob_gas.unwrap_or(0),
        parent.blob_gas_used.unwrap_or(0),
    );
    let sum = excess.checked_add(used)?;
    let target_gas = target.checked_mul(GAS_PER_BLOB)?;
    if sum < target_gas {
        return Some(0);
    }
    if !osaka {
        return Some(sum - target_gas);
    }
    let reserve = U512::from(BLOB_BASE_COST) * U512::from(parent.base_fee.unwrap_or(U256::ZERO));
    // `reserve > GAS_PER_BLOB * price` cannot hold once the price reaches this
    let cap = reserve / U512::from(GAS_PER_BLOB) + U512::from(1u8);
    if reserve > U512::from(GAS_PER_BLOB) * blob_gas_price(excess, fraction, cap)? {
        let grown = (u128::from(used) * u128::from(max.saturating_sub(target)))
            .checked_div(u128::from(max))?;
        // at most `used`, so the sum with `excess` fits 64 bits
        u64::try_from(u128::from(excess) + grown).ok()
    } else {
        Some(sum - target_gas)
    }
}

/// `excessBlobGas` of a child of `parent` at block `number` and `time`: the value
/// [`validate_header`] requires. Payload builders must use this so their blocks pass import.
/// A value no header can carry (beyond 64 bits) comes back as `u64::MAX`, which
/// [`validate_header`] refuses.
pub fn next_excess_blob_gas(spec: &ChainSpec, parent: &Header, number: u64, time: u64) -> u64 {
    calc_excess_blob_gas(
        parent,
        osaka_on(spec, number, time),
        blob_params(spec, number, time),
    )
    .unwrap_or(u64::MAX)
}

/// Gas used within the limit, the limit within 1/1024 of the parent's and at least 5000, and from
/// London on the EIP-1559 base fee; before London a header carries no base fee.
fn gas_and_base_fee(h: &Header, parent: &Header, london: bool) -> Result<(), HeaderError> {
    if h.gas_limit > MAX_GAS_LIMIT {
        return Err(HeaderError::GasLimitAboveMax(h.gas_limit));
    }
    // the limit's own bounds come before the gas used against it; both refuse the block
    if h.gas_limit < super::header::MIN_GAS_LIMIT {
        return Err(HeaderError::GasLimitTooLow(h.gas_limit));
    }
    if h.gas_used > h.gas_limit {
        return Err(HeaderError::GasUsedExceedsLimit {
            used: h.gas_used,
            limit: h.gas_limit,
        });
    }
    if !london {
        verify_gas_limit(parent.gas_limit, h.gas_limit)?;
        return match h.base_fee {
            None => Ok(()),
            Some(have) => Err(HeaderError::InvalidBaseFee {
                have: have.to_string(),
                want: "none before London".into(),
            }),
        };
    }
    // EIP-1559: the first London block doubles the parent's limit and starts at 1 gwei.
    let parent_limit = if parent.base_fee.is_some() {
        parent.gas_limit
    } else {
        parent.gas_limit * 2
    };
    verify_gas_limit(parent_limit, h.gas_limit)?;
    let Some(have) = h.base_fee else {
        return Err(HeaderError::MissingBaseFee);
    };
    let want = match parent.base_fee.map(u64::try_from) {
        Some(Ok(b)) => eip1559_next_base_fee(b, parent.gas_used, parent.gas_limit),
        Some(Err(_)) => {
            return Err(HeaderError::InvalidBaseFee {
                have: have.to_string(),
                want: format!("parent <= {}", u64::MAX),
            })
        }
        None => INITIAL_BASE_FEE,
    };
    if have != U256::from(want) {
        return Err(HeaderError::InvalidBaseFee {
            have: have.to_string(),
            want: want.to_string(),
        });
    }
    Ok(())
}

/// A `*Block` fork from the genesis config (the glacier forks have no field of their own).
fn config_block(spec: &ChainSpec, name: &str, n: u64) -> bool {
    spec.eip7910
        .as_ref()
        .is_some_and(|e| e.block_forks.iter().any(|(b, k)| k == name && n >= *b))
}

/// The bomb delay in force at block `n` (geth `calcDifficulty` order), or `None` before Byzantium.
fn bomb_delay(spec: &ChainSpec, n: u64) -> Option<u64> {
    if config_block(spec, "grayGlacierBlock", n) {
        Some(11_400_000) // EIP-5133
    } else if config_block(spec, "arrowGlacierBlock", n) {
        Some(10_700_000) // EIP-4345
    } else if spec.london.is_active(n) {
        Some(9_700_000) // EIP-3554
    } else if config_block(spec, "muirGlacierBlock", n) {
        Some(9_000_000) // EIP-2384
    } else if spec.constantinople.is_active(n) {
        Some(5_000_000) // EIP-1234
    } else if spec.byzantium.is_active(n) {
        Some(3_000_000) // EIP-649
    } else {
        None
    }
}

/// execution-specs `calculate_block_difficulty` (Frontier, Homestead, Byzantium and the bomb
/// delays after it): the proof-of-work difficulty `h` must carry.
pub fn calc_difficulty(spec: &ChainSpec, h: &Header, parent: &Header) -> U256 {
    let rule = match bomb_delay(spec, h.number) {
        Some(delay) => Rule::Byzantium {
            delay,
            ommers: parent.uncle_hash != EMPTY_OMMERS,
        },
        None if spec.homestead.is_active(h.number) => Rule::Homestead,
        None => Rule::Frontier,
    };
    difficulty(
        parent.difficulty,
        h.timestamp.saturating_sub(parent.timestamp),
        h.number,
        rule,
    )
}

/// The difficulty adjustment rule of a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    Frontier,
    Homestead,
    /// Byzantium and later: the bomb delay, and whether the parent has ommers.
    Byzantium {
        delay: u64,
        ommers: bool,
    },
}

/// [`calc_difficulty`] as arithmetic: the parent's difficulty, the time since the parent, the block number.
fn difficulty(parent: U256, dt: u64, number: u64, rule: Rule) -> U256 {
    const MINIMUM_DIFFICULTY: i128 = 131_072;
    let pd = i128::try_from(parent).unwrap_or(i128::MAX / 4);
    let dt = i128::from(dt);
    let n = i128::from(number);
    let step = pd / 2048;
    let (offset, delay) = match rule {
        Rule::Byzantium { delay, ommers } => {
            let ommers = if ommers { 2 } else { 1 };
            (step * (ommers - dt / 9).max(-99), i128::from(delay))
        }
        Rule::Homestead => (step * (1 - dt / 10).max(-99), 0),
        Rule::Frontier => (if dt < 13 { step } else { -step }, 0),
    };
    // saturating: a parent difficulty near i128::MAX overflowed here (panic in a debug build, a
    // wrap to the minimum in a release build); no real chain is within 2^100 of it
    let mut d = pd.saturating_add(offset);
    let periods = (n - delay).div_euclid(100_000) - 2;
    if periods >= 0 {
        d = d.saturating_add(1i128 << periods.min(120));
    }
    U256::from(u128::try_from(d.max(MINIMUM_DIFFICULTY)).unwrap_or(u128::MAX))
}

/// Validate a pre-Merge Ethereum `header` against `parent`: gas, base fee, timestamp, extra data
/// and the proof-of-work difficulty. The ethash seal is not checked (EEST `NoProof`); the ommers
/// are [`validate_ommers`].
pub fn validate_pre_merge(
    spec: &ChainSpec,
    h: &Header,
    parent: &Header,
) -> Result<(), HeaderError> {
    let london = spec.london.is_active(h.number) || spec.is_eip1559(h.number);
    gas_and_base_fee(h, parent, london)?;
    let want = calc_difficulty(spec, h, parent);
    if h.difficulty != want {
        return Err(HeaderError::PowDifficulty {
            have: h.difficulty,
            want,
        });
    }
    if h.timestamp <= parent.timestamp {
        return Err(HeaderError::EthTimestamp {
            time: h.timestamp,
            parent: parent.timestamp,
        });
    }
    if h.extra_data.len() > MAX_EXTRA_DATA {
        return Err(HeaderError::EthExtraData(h.extra_data.len()));
    }
    dao_extra(spec, h)?;
    fork_fields(spec, h)
}

/// geth `misc.VerifyDAOHeaderExtraData`: the fork block and the 9 after it carry `dao-hard-fork`
/// on a pro-fork chain and must not on a no-fork chain.
fn dao_extra(spec: &ChainSpec, h: &Header) -> Result<(), HeaderError> {
    use xone_chainspec::dao::{DAO_EXTRA, DAO_EXTRA_RANGE};
    let Some((fork, support)) = spec.dao_fork() else {
        return Ok(());
    };
    if h.number < fork || h.number >= fork.saturating_add(DAO_EXTRA_RANGE) {
        return Ok(());
    }
    match (support, h.extra_data.as_ref() == DAO_EXTRA) {
        (true, false) => Err(HeaderError::DaoExtra(h.number, "pro-fork")),
        (false, true) => Err(HeaderError::DaoExtra(h.number, "no-fork")),
        _ => Ok(()),
    }
}

/// A recent ancestor of a block, for [`validate_ommers`]: its header and the hashes of its ommers.
#[derive(Debug, Clone)]
pub struct Ancestor {
    pub header: Header,
    pub ommers: Vec<B256>,
}

/// Most ommers a block may carry.
const MAX_OMMERS: usize = 2;
/// Ancestors geth reads for the ommer rules: the parent and six more.
pub const OMMER_ANCESTORS: usize = 7;

/// geth `ethash.VerifyUncles` / execution-specs `validate_ommers` for a pre-Merge block.
/// `ancestors` is the parent first, up to [`OMMER_ANCESTORS`] in all; a missing ancestor ends
/// the list (geth stops at the first header or body it cannot read).
pub fn validate_ommers(
    spec: &ChainSpec,
    h: &Header,
    ommers: &[Header],
    ancestors: &[Ancestor],
) -> Result<(), HeaderError> {
    if ommers.is_empty() {
        return Ok(());
    }
    if ommers.len() > MAX_OMMERS {
        return Err(HeaderError::TooManyUncles(ommers.len()));
    }
    let ancestors = &ancestors[..ancestors.len().min(OMMER_ANCESTORS)];
    let mut seen: std::collections::HashSet<B256> = ancestors
        .iter()
        .flat_map(|a| a.ommers.iter().copied())
        .collect();
    seen.insert(h.hash());
    for o in ommers {
        let hash = o.hash();
        if !seen.insert(hash) {
            return Err(HeaderError::DuplicateUncle(hash));
        }
        if ancestors.iter().any(|a| a.header.hash() == hash) {
            return Err(HeaderError::UncleIsAncestor(hash));
        }
        let parent = ancestors
            .iter()
            .find(|a| a.header.hash() == o.parent_hash)
            .filter(|a| o.parent_hash != h.parent_hash && o.number == a.header.number + 1)
            .ok_or(HeaderError::DanglingUncle(hash))?;
        validate_pre_merge(spec, o, &parent.header)?;
    }
    Ok(())
}

/// Validate `header` against `parent` for a post-Merge Ethereum chain. The parent link is
/// the caller's check ([`super::HeaderVerifier`] runs it first).
pub fn validate_header(spec: &ChainSpec, h: &Header, parent: &Header) -> Result<(), HeaderError> {
    let n = h.number;
    gas_and_base_fee(h, parent, true)?;
    if h.timestamp <= parent.timestamp {
        return Err(HeaderError::EthTimestamp {
            time: h.timestamp,
            parent: parent.timestamp,
        });
    }
    if !h.difficulty.is_zero() {
        return Err(HeaderError::EthDifficulty);
    }
    if h.nonce.0 != [0u8; 8] {
        return Err(HeaderError::EthNonce);
    }
    if h.extra_data.len() > MAX_EXTRA_DATA {
        return Err(HeaderError::EthExtraData(h.extra_data.len()));
    }
    if h.uncle_hash != EMPTY_OMMERS {
        return Err(HeaderError::InvalidUncleHash);
    }
    fork_fields(spec, h)?;
    if spec.is_amsterdam_at(n, h.timestamp) != h.slot_number.is_some() {
        return Err(HeaderError::SlotNumberField);
    }
    // the blob fields cascade like `fork_fields`
    match (
        cancun_on(spec, n, h.timestamp),
        h.excess_blob_gas,
        h.blob_gas_used,
    ) {
        (false, None, None) => Ok(()),
        (true, Some(have), Some(used)) => {
            if used % GAS_PER_BLOB != 0 {
                return Err(HeaderError::InvalidBlobGasUsed(used));
            }
            let want = calc_excess_blob_gas(
                parent,
                osaka_on(spec, n, h.timestamp),
                blob_params(spec, n, h.timestamp),
            );
            // `u64::MAX` in the error stands for a value beyond 64 bits
            (want == Some(have))
                .then_some(())
                .ok_or(HeaderError::InvalidExcessBlobGas {
                    have,
                    want: want.unwrap_or(u64::MAX),
                })
        }
        _ => Err(HeaderError::BlobFields),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use xone_chainspec::EthereumNetwork;

    const OSAKA: u64 = 1_761_677_592; // Hoodi Osaka, before BPO1

    fn spec() -> ChainSpec {
        EthereumNetwork::Hoodi.spec().unwrap()
    }

    /// Row 51 counterexample (Kani, `difficulty_never_overflows`): a parent difficulty that fits
    /// i128 but sits near its top made `pd + offset` overflow: a panic in a debug build, a wrap to
    /// a negative value (then the minimum difficulty) in a release build. It now saturates.
    #[test]
    fn a_huge_parent_difficulty_saturates_instead_of_wrapping() {
        let top = U256::from(u128::try_from(i128::MAX).unwrap());
        for rule in [
            Rule::Frontier,
            Rule::Homestead,
            Rule::Byzantium {
                delay: 0,
                ommers: true,
            },
        ] {
            assert_eq!(difficulty(top, 0, 0, rule), top, "{rule:?}");
            assert_eq!(difficulty(top, 0, 30_000_000, rule), top, "{rule:?}");
        }
        // below the top nothing changes: parent + parent / 2048 (Frontier, dt < 13)
        let p = U256::from(1u128 << 100);
        assert_eq!(
            difficulty(p, 0, 0, Rule::Frontier),
            p + p / U256::from(2048u64)
        );
    }

    fn parent() -> Header {
        Header {
            number: 100,
            gas_limit: 30_000_000,
            gas_used: 15_000_000,
            timestamp: OSAKA + 100,
            base_fee: Some(U256::from(1_000_000_000u64)),
            uncle_hash: EMPTY_OMMERS,
            layout: xone_primitives::HeaderLayout::Ethereum,
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            withdrawals_hash: Some(B256::with_last_byte(1)),
            parent_beacon_root: Some(B256::ZERO),
            requests_hash: Some(B256::with_last_byte(2)),
            ..Default::default()
        }
    }

    /// A valid child of [`parent`].
    fn child() -> Header {
        let p = parent();
        Header {
            number: 101,
            timestamp: p.timestamp + 12,
            gas_used: 0,
            // gas_used == target, so the base fee does not move.
            base_fee: p.base_fee,
            ..p
        }
    }

    fn bad(f: impl FnOnce(&mut Header)) -> Result<(), HeaderError> {
        let mut h = child();
        f(&mut h);
        validate_header(&spec(), &h, &parent())
    }

    #[test]
    fn a_valid_child_passes() {
        assert_eq!(validate_header(&spec(), &child(), &parent()), Ok(()));
    }

    #[test]
    fn each_rule_has_a_negative() {
        let e = |r| r;
        assert!(matches!(
            bad(|h| h.base_fee = Some(U256::from(7))),
            Err(HeaderError::InvalidBaseFee { .. })
        ));
        assert_eq!(
            e(bad(|h| h.base_fee = None)),
            Err(HeaderError::MissingBaseFee)
        );
        assert!(matches!(
            bad(|h| h.gas_limit = 30_000_000 + 30_000_000 / 1024),
            Err(HeaderError::InvalidGasLimit { .. })
        ));
        assert!(matches!(
            bad(|h| h.gas_limit = 30_000_000 - 30_000_000 / 1024),
            Err(HeaderError::InvalidGasLimit { .. })
        ));
        assert!(matches!(
            bad(|h| h.gas_used = h.gas_limit + 1),
            Err(HeaderError::GasUsedExceedsLimit { .. })
        ));
        assert!(matches!(
            bad(|h| h.timestamp = parent().timestamp),
            Err(HeaderError::EthTimestamp { .. })
        ));
        assert_eq!(
            bad(|h| h.difficulty = U256::from(1)),
            Err(HeaderError::EthDifficulty)
        );
        assert_eq!(bad(|h| h.nonce.0[7] = 1), Err(HeaderError::EthNonce));
        assert_eq!(
            bad(|h| h.extra_data = vec![0; 33].into()),
            Err(HeaderError::EthExtraData(33))
        );
        assert_eq!(bad(|h| h.extra_data = vec![0; 32].into()), Ok(()));
        assert_eq!(
            bad(|h| h.uncle_hash = B256::ZERO),
            Err(HeaderError::InvalidUncleHash)
        );
        assert!(matches!(
            bad(|h| h.excess_blob_gas = Some(1)),
            Err(HeaderError::InvalidExcessBlobGas { have: 1, want: 0 })
        ));
        assert_eq!(
            bad(|h| h.blob_gas_used = Some(1)),
            Err(HeaderError::InvalidBlobGasUsed(1))
        );
        assert_eq!(
            bad(|h| h.blob_gas_used = None),
            Err(HeaderError::BlobFields)
        );
    }

    /// GasLimitHigherThan2p63m1, GasLimitIsZero and bcMergeToShanghai/shanghaiBeforeTransition.
    #[test]
    fn gas_limit_cap_and_fork_fields() {
        assert_eq!(
            bad(|h| h.gas_limit = 1 << 63),
            Err(HeaderError::GasLimitAboveMax(1 << 63))
        );
        assert_eq!(
            bad(|h| {
                h.gas_limit = 0;
                h.gas_used = 1;
            }),
            Err(HeaderError::GasLimitTooLow(0))
        );
        assert_eq!(
            bad(|h| h.withdrawals_hash = None),
            Err(HeaderError::WithdrawalsMissingAfterShanghai)
        );
        assert_eq!(
            bad(|h| h.parent_beacon_root = None),
            Err(HeaderError::BeaconRootField)
        );
        assert_eq!(
            bad(|h| h.requests_hash = None),
            Err(HeaderError::RequestsHashField)
        );
        // before Shanghai (a Paris block) the field is refused
        let mut s = spec();
        s.shanghai = xone_chainspec::ForkBlock::Never;
        s.cancun = xone_chainspec::ForkBlock::Never;
        s.prague = xone_chainspec::ForkBlock::Never;
        s.osaka = xone_chainspec::ForkBlock::Never;
        s.eip7910 = None;
        let p = Header {
            withdrawals_hash: None,
            parent_beacon_root: None,
            requests_hash: None,
            blob_gas_used: None,
            excess_blob_gas: None,
            ..parent()
        };
        let mut h = Header {
            number: 101,
            timestamp: p.timestamp + 12,
            gas_used: 0,
            ..p.clone()
        };
        assert_eq!(validate_header(&s, &h, &p), Ok(()));
        h.withdrawals_hash = Some(B256::ZERO);
        assert_eq!(
            validate_header(&s, &h, &p),
            Err(HeaderError::WithdrawalsBeforeShanghai)
        );
    }

    /// a spec with Prague but no Cancun row still demands the blob fields, as
    /// `fork_fields` demands the Cancun beacon root.
    #[test]
    fn blob_fields_cascade_from_a_later_fork() {
        let mut s = spec();
        s.cancun = xone_chainspec::ForkBlock::Never;
        if let Some(i) = s.eip7910.as_mut() {
            i.time_forks.retain(|(_, name)| name != "cancun");
        }
        assert!(!s.is_cancun_at(101, child().timestamp));
        assert_eq!(validate_header(&s, &child(), &parent()), Ok(()));
        let mut stripped = child();
        (stripped.blob_gas_used, stripped.excess_blob_gas) = (None, None);
        assert_eq!(
            validate_header(&s, &stripped, &parent()),
            Err(HeaderError::BlobFields)
        );
    }

    /// With no `blobSchedule` row, a spec that names only Amsterdam still gets the Prague blob
    /// parameters (the same cascade applied to `blob_params`).
    #[test]
    fn blob_params_cascade_from_amsterdam() {
        let mut s = spec();
        s.eip7910 = None;
        (s.prague, s.osaka) = (
            xone_chainspec::ForkBlock::Never,
            xone_chainspec::ForkBlock::Never,
        );
        s.amsterdam = xone_chainspec::ForkBlock::Never;
        assert_eq!(blob_params(&s, 1, 0), (3, 6, 3_338_477));
        s.amsterdam = xone_chainspec::ForkBlock::At(0);
        assert_eq!(blob_params(&s, 1, 0), (6, 9, 5_007_716));
    }

    #[test]
    fn slot_number_is_set_from_amsterdam_only() {
        assert_eq!(
            bad(|h| h.slot_number = Some(1)),
            Err(HeaderError::SlotNumberField)
        );
        let mut s = spec();
        s.amsterdam = xone_chainspec::ForkBlock::At(0);
        let mut h = child();
        assert_eq!(
            validate_header(&s, &h, &parent()),
            Err(HeaderError::SlotNumberField)
        );
        h.slot_number = Some(1);
        assert_ne!(
            validate_header(&s, &h, &parent()),
            Err(HeaderError::SlotNumberField)
        );
    }

    #[test]
    fn dao_fork_blocks_carry_the_dao_extra_data() {
        let mut s = spec();
        s.london = xone_chainspec::ForkBlock::Never;
        s.eip1559 = xone_chainspec::ForkBlock::Never;
        if let Some(e) = s.eip7910.as_mut() {
            e.block_forks.push((101, "daoForkBlock".into()));
            e.dao_fork_support = true;
        }
        assert_eq!(s.dao_fork(), Some((101, true)));
        let p = Header {
            base_fee: None,
            difficulty: U256::from(1),
            ..parent()
        };
        let at = |s: &ChainSpec, n: u64, extra: &'static [u8]| {
            let mut h = Header {
                number: n,
                timestamp: p.timestamp + 13,
                extra_data: extra.into(),
                ..p.clone()
            };
            h.difficulty = calc_difficulty(s, &h, &p);
            validate_pre_merge(s, &h, &p)
        };
        assert_eq!(at(&s, 101, b"dao-hard-fork"), Ok(()));
        assert_eq!(at(&s, 110, b"dao-hard-fork"), Ok(()));
        assert_eq!(
            at(&s, 101, b""),
            Err(HeaderError::DaoExtra(101, "pro-fork"))
        );
        assert_eq!(
            at(&s, 110, b"x"),
            Err(HeaderError::DaoExtra(110, "pro-fork"))
        );
        assert_eq!(at(&s, 111, b""), Ok(()));
        if let Some(e) = s.eip7910.as_mut() {
            e.dao_fork_support = false;
        }
        assert_eq!(
            at(&s, 105, b"dao-hard-fork"),
            Err(HeaderError::DaoExtra(105, "no-fork"))
        );
        assert_eq!(at(&s, 105, b""), Ok(()));
    }

    #[test]
    fn pre_merge_checks_gas_base_fee_time_and_extra_data() {
        let mut s = spec();
        s.london = xone_chainspec::ForkBlock::Never;
        s.eip1559 = xone_chainspec::ForkBlock::Never;
        let p = Header {
            base_fee: None,
            difficulty: U256::from(1),
            ..parent()
        };
        let mut ok = Header {
            number: 101,
            timestamp: p.timestamp + 13,
            ..p.clone()
        };
        ok.difficulty = calc_difficulty(&s, &ok, &p);
        let pre = |f: fn(&mut Header)| {
            let mut h = ok.clone();
            f(&mut h);
            validate_pre_merge(&s, &h, &p)
        };
        assert_eq!(pre(|_| ()), Ok(()));
        assert!(matches!(
            pre(|h| h.base_fee = Some(U256::from(1))),
            Err(HeaderError::InvalidBaseFee { .. })
        ));
        assert!(matches!(
            pre(|h| h.gas_used = h.gas_limit + 1),
            Err(HeaderError::GasUsedExceedsLimit { .. })
        ));
        assert!(matches!(
            pre(|h| h.gas_limit = 30_000_000 + 30_000_000 / 1024),
            Err(HeaderError::InvalidGasLimit { .. })
        ));
        assert!(matches!(
            pre(|h| h.timestamp -= 13),
            Err(HeaderError::EthTimestamp { .. })
        ));
        assert_eq!(
            pre(|h| h.extra_data = vec![0; 33].into()),
            Err(HeaderError::EthExtraData(33))
        );
        // A limit under 5000 is refused even inside the 1/1024 band (EEST below_minimum).
        let low = Header {
            gas_limit: 5_000,
            gas_used: 0,
            ..p.clone()
        };
        let mut h = Header {
            number: 101,
            timestamp: low.timestamp + 13,
            gas_limit: 4_999,
            ..low.clone()
        };
        assert_eq!(
            validate_pre_merge(&s, &h, &low),
            Err(HeaderError::GasLimitTooLow(4_999))
        );
        // The first London block doubles the parent's limit and must carry 1 gwei.
        s.london = xone_chainspec::ForkBlock::At(101);
        h.gas_limit = 9_995;
        assert_eq!(
            validate_pre_merge(&s, &h, &low),
            Err(HeaderError::MissingBaseFee)
        );
        h.base_fee = Some(U256::from(INITIAL_BASE_FEE));
        h.difficulty = calc_difficulty(&s, &h, &low);
        assert_eq!(validate_pre_merge(&s, &h, &low), Ok(()));
        h.difficulty += U256::from(1);
        assert!(matches!(
            validate_pre_merge(&s, &h, &low),
            Err(HeaderError::PowDifficulty { .. })
        ));
    }

    /// Mainnet (number, timestamp, difficulty, has no ommers) read from an archive node: the
    /// parent and the first block of each difficulty rule.
    const MAINNET: &[(u64, u64, u128, bool)] = &[
        (0, 0, 17_179_869_184, true),
        (1, 1_438_269_988, 17_171_480_576, true),
        (1_149_999, 1_457_981_342, 20_513_164_863_791, true),
        (1_150_000, 1_457_981_393, 20_473_100_089_179, true),
        (4_369_999, 1_508_131_303, 2_997_274_096_101_735, true),
        (4_370_000, 1_508_131_331, 2_994_347_070_619_309, true),
        (7_279_999, 1_551_383_501, 2_958_546_502_099_724, true),
        (7_280_000, 1_551_383_524, 2_957_101_900_364_072, true),
        (9_199_999, 1_577_953_806, 2_462_196_499_244_987, true),
        (9_200_000, 1_577_953_849, 2_458_589_766_091_800, true),
        (12_964_999, 1_628_166_812, 7_742_493_487_903_256, true),
        (12_965_000, 1_628_166_822, 7_742_494_561_645_080, true),
        (13_772_999, 1_639_079_715, 11_869_818_951_734_368, true),
        (13_773_000, 1_639_079_723, 11_875_615_030_204_850, true),
        (15_049_999, 1_656_586_434, 14_296_525_396_309_425, false),
        (15_050_000, 1_656_586_444, 14_303_523_301_469_775, true),
        (15_537_392, 1_663_224_156, 11_049_842_297_455_506, true),
        (15_537_393, 1_663_224_162, 11_055_787_484_078_698, true),
    ];

    #[test]
    fn mainnet_difficulty_matches_each_rule() {
        let s = EthereumNetwork::Mainnet.spec().unwrap();
        let h = |&(number, timestamp, d, empty): &(u64, u64, u128, bool)| Header {
            number,
            timestamp,
            difficulty: U256::from(d),
            uncle_hash: if empty { EMPTY_OMMERS } else { B256::ZERO },
            ..Default::default()
        };
        for pair in MAINNET.chunks(2) {
            let (parent, child) = (h(&pair[0]), h(&pair[1]));
            assert_eq!(
                calc_difficulty(&s, &child, &parent),
                child.difficulty,
                "block {}",
                child.number
            );
        }
    }

    fn ommer_chain() -> (ChainSpec, Vec<Header>) {
        let mut s = spec();
        s.london = xone_chainspec::ForkBlock::Never;
        s.eip1559 = xone_chainspec::ForkBlock::Never;
        // a proof-of-work chain: no Shanghai-or-later fork, so its headers carry no fork fields
        s.eip7910 = None;
        s.shanghai = xone_chainspec::ForkBlock::Never;
        s.cancun = xone_chainspec::ForkBlock::Never;
        s.prague = xone_chainspec::ForkBlock::Never;
        s.osaka = xone_chainspec::ForkBlock::Never;
        let mut chain = vec![Header {
            number: 0,
            gas_limit: 5_000_000,
            difficulty: U256::from(131_072),
            uncle_hash: EMPTY_OMMERS,
            layout: xone_primitives::HeaderLayout::Ethereum,
            ..Default::default()
        }];
        for i in 1..=8u64 {
            let p = chain.last().unwrap().clone();
            let mut h = Header {
                number: i,
                parent_hash: p.hash(),
                timestamp: p.timestamp + 10,
                ..p.clone()
            };
            h.difficulty = calc_difficulty(&s, &h, &p);
            chain.push(h);
        }
        (s, chain)
    }

    /// The ancestors of `chain[n]`, parent first.
    fn ancestors(chain: &[Header], n: usize) -> Vec<Ancestor> {
        chain[..n]
            .iter()
            .rev()
            .take(OMMER_ANCESTORS)
            .map(|h| Ancestor {
                header: h.clone(),
                ommers: vec![],
            })
            .collect()
    }

    /// A valid ommer of `chain[n]` whose parent is `chain[at]`.
    fn ommer(s: &ChainSpec, chain: &[Header], at: usize) -> Header {
        let p = &chain[at];
        let mut o = Header {
            number: p.number + 1,
            parent_hash: p.hash(),
            timestamp: p.timestamp + 11,
            coinbase: alloy_primitives::Address::repeat_byte(7),
            ..p.clone()
        };
        o.difficulty = calc_difficulty(s, &o, p);
        o
    }

    #[test]
    fn ommer_rules() {
        let (s, c) = ommer_chain();
        let n = 8;
        let a = ancestors(&c, n);
        let h = &c[n];
        let v = |o: &[Header], a: &[Ancestor]| validate_ommers(&s, h, o, a);
        assert_eq!(v(&[], &a), Ok(()));
        let (o2, o5) = (ommer(&s, &c, 2), ommer(&s, &c, 5));
        assert_eq!(v(std::slice::from_ref(&o5), &a), Ok(()));
        assert_eq!(v(&[o2.clone(), o5.clone()], &a), Ok(()));
        let o6 = ommer(&s, &c, 6);
        assert_eq!(
            v(&[o2.clone(), o5.clone(), o6], &a),
            Err(HeaderError::TooManyUncles(3))
        );
        assert_eq!(
            v(&[o5.clone(), o5.clone()], &a),
            Err(HeaderError::DuplicateUncle(o5.hash()))
        );
        // already an ommer of an ancestor
        let mut a2 = a.clone();
        a2[1].ommers.push(o5.hash());
        assert_eq!(
            v(std::slice::from_ref(&o5), &a2),
            Err(HeaderError::DuplicateUncle(o5.hash()))
        );
        // a canonical ancestor is not an ommer
        assert_eq!(
            v(std::slice::from_ref(&c[5]), &a),
            Err(HeaderError::UncleIsAncestor(c[5].hash()))
        );
        // a sibling of the block (same parent) and an ommer older than six blocks are dangling
        let sib = ommer(&s, &c, 7);
        assert_eq!(
            v(std::slice::from_ref(&sib), &a),
            Err(HeaderError::DanglingUncle(sib.hash()))
        );
        let old = ommer(&s, &c, 0);
        assert_eq!(
            v(std::slice::from_ref(&old), &a),
            Err(HeaderError::DanglingUncle(old.hash()))
        );
        // an ommer header must itself be valid against its parent
        let mut bad = ommer(&s, &c, 4);
        bad.difficulty += U256::from(1);
        assert!(matches!(
            v(&[bad], &a),
            Err(HeaderError::PowDifficulty { .. })
        ));
    }

    #[test]
    fn gas_limit_floor_is_5000() {
        let mut p = parent();
        p.gas_limit = 5_002;
        let mut h = child();
        h.gas_limit = 4_999;
        h.base_fee = Some(U256::from(eip1559_next_base_fee(
            1_000_000_000,
            15_000_000,
            5_100,
        )));
        assert_eq!(
            validate_header(&spec(), &h, &p),
            Err(HeaderError::GasLimitTooLow(4_999))
        );
    }

    /// EIP-7918: with a tiny blob price the reserve term applies, and the excess grows by
    /// `used * (max - target) / max` instead of `used - target_gas`. Hoodi at Osaka: 6/9.
    #[test]
    fn eip7918_reserve_price_vector() {
        let mut p = parent();
        p.blob_gas_used = Some(7 * GAS_PER_BLOB);
        let want = |p: &Header, osaka| calc_excess_blob_gas(p, osaka, (6, 9, 5_007_716));
        assert_eq!(want(&p, true), Some(7 * GAS_PER_BLOB * 3 / 9)); // 305_834
        assert_eq!(want(&p, true), Some(305_834));
        assert_eq!(want(&p, false), Some(7 * GAS_PER_BLOB - 6 * GAS_PER_BLOB)); // 131_072, pre-Osaka rule
                                                                                // A high blob price (excess 10M, price 7) is above the reserve: the old rule stands.
        p.base_fee = Some(U256::from(7));
        p.excess_blob_gas = Some(10_000_000);
        assert_eq!(
            want(&p, true),
            Some(10_000_000 + 7 * GAS_PER_BLOB - 6 * GAS_PER_BLOB)
        );
    }

    /// A payload built with `next_excess_blob_gas` passes import; the plain
    /// `excess + used - target` value (what the Engine API builder used) is refused under EIP-7918.
    #[test]
    fn builder_excess_blob_gas_is_the_importer_rule() {
        let mut p = parent();
        p.blob_gas_used = Some(7 * GAS_PER_BLOB);
        let mut h = child();
        let next = next_excess_blob_gas(&spec(), &p, h.number, h.timestamp);
        h.excess_blob_gas = Some(next);
        assert_eq!(validate_header(&spec(), &h, &p), Ok(()));
        let (target, _, _) = blob_params(&spec(), h.number, h.timestamp);
        let naive = (p.excess_blob_gas.unwrap_or(0) + 7 * GAS_PER_BLOB)
            .saturating_sub(target * GAS_PER_BLOB);
        assert_ne!(naive, next);
        h.excess_blob_gas = Some(naive);
        assert!(matches!(
            validate_header(&spec(), &h, &p),
            Err(HeaderError::InvalidExcessBlobGas { .. })
        ));
    }

    #[test]
    fn blob_gas_price_matches_eip4844_vectors() {
        let uncapped = U512::MAX;
        assert_eq!(
            blob_gas_price(0, 3_338_477, uncapped),
            Some(U512::from(1u8))
        );
        assert_eq!(
            blob_gas_price(10_000_000, 5_007_716, uncapped),
            Some(U512::from(7u8))
        );
    }

    /// XDC chains never reach this function: their headers go the XDPoS way.
    #[test]
    fn xdc_headers_skip_the_ethereum_rules() {
        let xdc = xone_chainspec::Network::Devnet.spec();
        assert!(!xdc.ethereum_rules);
        let mut h = child();
        h.difficulty = U256::from(1);
        let dummy = super::super::Context::V2(Default::default());
        let r = super::super::HeaderVerifier::new(&xdc).verify(&h, &parent(), 0, &dummy);
        assert!(!matches!(r, Err(HeaderError::EthDifficulty)));
    }

    #[test]
    fn oversized_parent_base_fee_is_rejected_not_clamped() {
        let mut p = parent();
        p.base_fee = Some(U256::from(u64::MAX) + U256::from(100));
        let mut h = child();
        h.base_fee = Some(U256::from(u64::MAX));
        assert!(matches!(
            validate_header(&spec(), &h, &p),
            Err(HeaderError::InvalidBaseFee { .. })
        ));
        // calc_excess_blob_gas preserves u128 precision above u64::MAX under Osaka reserve price.
        p.excess_blob_gas = Some(10_000_000);
        p.blob_gas_used = Some(7 * GAS_PER_BLOB);
        assert_eq!(
            calc_excess_blob_gas(&p, true, (6, 9, 5_007_716)),
            Some(10_000_000 + 7 * GAS_PER_BLOB * 3 / 9)
        );
    }

    /// The reserve price term `BLOB_BASE_COST * base_fee` is compared in full width: a parent base
    /// fee of 2^120 (or the largest 256-bit value) still takes the reserve branch and never
    /// wraps or panics.
    #[test]
    fn a_huge_parent_base_fee_takes_the_reserve_branch() {
        let mut p = parent();
        p.blob_gas_used = Some(7 * GAS_PER_BLOB);
        for fee in [U256::from(1u8) << 120, U256::MAX] {
            p.base_fee = Some(fee);
            assert_eq!(
                calc_excess_blob_gas(&p, true, (6, 9, 5_007_716)),
                Some(7 * GAS_PER_BLOB * 3 / 9)
            );
            assert_eq!(
                calc_excess_blob_gas(&p, false, (6, 9, 5_007_716)),
                Some(GAS_PER_BLOB)
            );
        }
    }

    /// A parent excess so large that the blob price has no 128-bit value: the price dwarfs the
    /// reserve, so the plain rule applies (execution-specs `fake_exponential` is unbounded).
    #[test]
    fn a_huge_parent_excess_keeps_the_plain_rule() {
        let mut p = parent();
        p.blob_gas_used = Some(7 * GAS_PER_BLOB);
        for excess in [5_000_000_000u64, u64::MAX / 4] {
            p.excess_blob_gas = Some(excess);
            assert_eq!(
                calc_excess_blob_gas(&p, true, (6, 9, 5_007_716)),
                Some(excess + GAS_PER_BLOB)
            );
        }
    }

    /// An excess beyond the 64-bit header field is refused, never wrapped: the child cannot carry
    /// the exact value, and a builder gets the value `validate_header` refuses.
    #[test]
    fn an_excess_beyond_the_header_field_is_refused() {
        let mut p = parent();
        p.blob_gas_used = Some(7 * GAS_PER_BLOB);
        p.excess_blob_gas = Some(u64::MAX - 1_000);
        assert_eq!(calc_excess_blob_gas(&p, true, (6, 9, 5_007_716)), None);
        let mut h = child();
        h.blob_gas_used = Some(7 * GAS_PER_BLOB);
        for have in [u64::MAX, 130] {
            h.excess_blob_gas = Some(have);
            assert_eq!(
                validate_header(&spec(), &h, &p),
                Err(HeaderError::InvalidExcessBlobGas {
                    have,
                    want: u64::MAX
                })
            );
        }
        assert_eq!(
            next_excess_blob_gas(&spec(), &p, h.number, h.timestamp),
            u64::MAX
        );
    }

    /// A blob schedule with a zero update fraction or no blob slots has no value where the spec
    /// divides by it: the child is refused, and nothing panics.
    #[test]
    fn a_degenerate_blob_schedule_is_refused_without_a_panic() {
        let mut p = parent();
        p.blob_gas_used = Some(7 * GAS_PER_BLOB);
        assert_eq!(calc_excess_blob_gas(&p, true, (6, 9, 0)), None);
        assert_eq!(calc_excess_blob_gas(&p, true, (0, 0, 5_007_716)), None);
        // before Osaka the price is never computed, so a zero fraction does not matter
        assert_eq!(
            calc_excess_blob_gas(&p, false, (6, 9, 0)),
            Some(GAS_PER_BLOB)
        );
    }

    /// The spec adds the parent's excess and blob gas used as 64-bit values: when the sum does
    /// not fit, no child is valid, even where the final value would fit (2^64 - 368,928 here)
    /// or where a wrapped sum would fall below the target (0).
    #[test]
    fn an_excess_plus_used_beyond_64_bits_has_no_child() {
        let mut p = parent();
        p.blob_gas_used = Some(7 * GAS_PER_BLOB);
        p.excess_blob_gas = Some(u64::MAX - 499_999);
        assert_eq!(calc_excess_blob_gas(&p, true, (6, 9, 5_007_716)), None);
        assert_eq!(calc_excess_blob_gas(&p, false, (6, 9, 5_007_716)), None);
        let mut h = child();
        h.blob_gas_used = Some(7 * GAS_PER_BLOB);
        for have in [u64::MAX - 368_927, 0] {
            h.excess_blob_gas = Some(have);
            assert_eq!(
                validate_header(&spec(), &h, &p),
                Err(HeaderError::InvalidExcessBlobGas {
                    have,
                    want: u64::MAX
                })
            );
        }
    }
}

/// Bounded proofs (`ci/kani.sh xone-consensus`), row 51 of `docs/assurance/invariants.tsv`.
#[cfg(kani)]
mod proofs {
    use super::*;

    fn any_rule() -> Rule {
        match kani::any::<u8>() % 3 {
            0 => Rule::Frontier,
            1 => Rule::Homestead,
            _ => Rule::Byzantium {
                delay: kani::any(),
                ommers: kani::any(),
            },
        }
    }

    /// Row 51. The difficulty arithmetic never overflows, for every parent difficulty below 2^128,
    /// every time gap, block number and rule; the result is at least the minimum difficulty.
    #[kani::proof]
    fn difficulty_never_overflows() {
        let pd = U256::from(kani::any::<u128>());
        let d = difficulty(pd, kani::any(), kani::any(), any_rule());
        // compared by limbs: a U256 comparison calls an LLVM intrinsic Kani does not model
        let l = d.as_limbs();
        assert!(l[2] == 0 && l[3] == 0 && (l[1] > 0 || l[0] >= 131_072));
    }
}
