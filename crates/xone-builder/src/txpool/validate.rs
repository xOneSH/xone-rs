//! Admission checks against the head. geth `core/txpool/validation.go` (`ValidateTransaction`,
//! `ValidateTransactionWithState`) as `legacypool.ValidateTxBasics` and `validateTx` call them.
//!
//! The checks run in geth's order, so a transaction that breaks two rules is refused for the same one.

use super::{tier_price, Error, Pool, PoolTx, TX_MAX_SIZE};
use alloy_primitives::{Address, KECCAK256_EMPTY, U256};
use xone_state::StateRead;

/// `params.MaxInitCodeSize`, `params/protocol_params.go:178`.
pub const MAX_INIT_CODE_SIZE: u64 = 2 * 24_576;
/// `params.MaxTxGas` (EIP-7825), `params/protocol_params.go:39`.
pub const MAX_TX_GAS: u64 = 1 << 24;
/// `params.MaxInitCodeSizeAmsterdam` (EIP-7954): twice the 64 KiB code limit.
pub const MAX_INIT_CODE_SIZE_AMSTERDAM: u64 = 2 * 65_536;
/// `common.LimitThresholdNonceInQueue`, `common/constants.go:18`: how far above the pending nonce
/// a transaction may be (`validation.go:234-236`).
pub const LIMIT_THRESHOLD_NONCE_IN_QUEUE: u64 = 10;
/// `common.DefaultMinGasPrice`, `common/constants.go:15`: the floor before the `Gas50x` tier.
pub const DEFAULT_MIN_GAS_PRICE: u128 = 250_000_000;

/// The gas price a regular transaction must offer for the next block (`validation.go:406-422`): the tier
/// price from `Gas50x` (12.5 gwei, 625 gwei from `Gas2500x`), `DEFAULT_MIN_GAS_PRICE` before. A special
/// transaction is exempt.
pub fn min_gas_price(spec: &xone_chainspec::ChainSpec, head: u64) -> u128 {
    let pending = head.saturating_add(1);
    if spec.effective.gas50x.is_active(pending) {
        tier_price(spec, pending)
    } else {
        DEFAULT_MIN_GAS_PRICE
    }
}

/// geth `CheckGasLimitCap`: the per-transaction gas cap at a head, EIP-8037's total under
/// Amsterdam, EIP-7825's [`MAX_TX_GAS`] from Osaka, none before.
pub fn gas_cap(spec: &xone_chainspec::ChainSpec, number: u64, time: u64) -> Option<u64> {
    if spec.is_amsterdam_at(number, time) {
        Some(xone_evm::gas::TX_MAX_TOTAL_GAS_LIMIT)
    } else {
        spec.is_osaka_at(number, time).then_some(MAX_TX_GAS)
    }
}

/// `ValidateTxBasics` (`legacypool.go:585-603`): everything that needs the head header but not the state.
pub fn basics(pool: &Pool, tx: &PoolTx) -> Result<(), Error> {
    let t = &tx.tx;
    let spec = &pool.spec;
    let head = &pool.head;
    if tx.size > TX_MAX_SIZE {
        return Err(Error::Oversized {
            size: tx.size,
            limit: TX_MAX_SIZE,
        });
    }
    // Type gates (`validation.go:88-99`). Types 3 and 4 never get here: the decoder does not know them.
    // Under XDC rules, type 1/2 wait for the `eip1559` row (not London). Under `ethereum_rules`,
    // type 1 is legal from Berlin and type 2 from London, even when `eip1559Block` is unset
    // (Hive execution-apis genesis sets londonBlock only).
    if t.ty != 0 {
        if !spec.berlin.is_active(head.number) {
            return Err(Error::TypeNotSupported(format!(
                "type {} rejected, pool not yet in Berlin",
                t.ty
            )));
        }
        if spec.ethereum_rules {
            if t.ty == 2 && !spec.london.is_active(head.number) {
                return Err(Error::TypeNotSupported(format!(
                    "type {} rejected, pool not yet in London",
                    t.ty
                )));
            }
        } else {
            if !spec.is_eip1559(head.number) {
                return Err(Error::TypeNotSupported(format!(
                    "type {} rejected, XDC pool not yet at EIP-1559",
                    t.ty
                )));
            }
            if t.ty == 2 && !spec.london.is_active(head.number) {
                return Err(Error::TypeNotSupported(format!(
                    "type {} rejected, pool not yet in London",
                    t.ty
                )));
            }
        }
    }
    // Type 3 is Ethereum-rules only, from Cancun: XDC does not admit blob transactions into the
    // pool. Type 4 is from Prague, on Ethereum rules or on an XDC devnet in Bogota (the
    // EIP-7702 same-address migration; no built-in XDC network sets `bogotaTime`).
    if t.ty == 3 && (!spec.ethereum_rules || !spec.is_cancun_at(head.number, head.time)) {
        return Err(Error::TypeNotSupported(
            "type 3 rejected, pool not yet in Cancun".into(),
        ));
    }
    if t.ty == 4 && !admits_set_code(spec, head.number, head.time) {
        return Err(Error::TypeNotSupported(
            "type 4 rejected, pool not yet in Prague".into(),
        ));
    }
    // EIP-8141 frame transactions (shape checked at decode): from Bogota, on Ethereum rules or on
    // an XDC devnet whose genesis sets `bogotaTime` (no built-in XDC network does).
    if t.ty == 6 && !spec.is_bogota_at(head.number, head.time) {
        return Err(Error::TypeNotSupported(
            "type 6 rejected, pool not yet in Bogota".into(),
        ));
    }
    if t.ty == 6 && !spec.ethereum_rules && !t.blob_hashes.is_empty() {
        return Err(Error::TypeNotSupported(
            "type 6 rejected, XDC frame transactions cannot name blob hashes".into(),
        ));
    }
    // EIP-7702 (geth `ValidateTransaction`): a set-code tx names a target and authorizes someone.
    if t.ty == 4 {
        if t.authorizations.is_empty() {
            return Err(Error::EmptyAuthList);
        }
        if t.to.is_none() {
            return Err(Error::SetCodeTxCreate);
        }
    }
    let amsterdam = spec.is_amsterdam_at(head.number, head.time);
    if t.to.is_none() && spec.is_eip3860(head.number) {
        let size = u64::try_from(t.data.len()).unwrap_or(u64::MAX);
        let limit = if amsterdam {
            MAX_INIT_CODE_SIZE_AMSTERDAM
        } else {
            MAX_INIT_CODE_SIZE
        };
        if size > limit {
            return Err(Error::MaxInitCodeSize { size, limit });
        }
    }
    if let Some(cap) = gas_cap(spec, head.number, head.time).filter(|&c| t.gas > c) {
        return Err(Error::GasLimitTooHigh { cap, gas: t.gas });
    }
    if head.gas_limit < t.gas {
        return Err(Error::GasLimit);
    }
    // at full width: `fee_cap()` / `tip_cap()` saturate above 2^128
    if tx.tx.tip_above_fee_cap() {
        return Err(Error::TipAboveFeeCap);
    }
    if t.nonce == u64::MAX {
        return Err(Error::NonceMax);
    }
    // The sender was recovered when the transaction was decoded.
    if tx.is_special() && !pool.authority.is_signer(&t.from) {
        return Err(Error::SpecialTxNotFromSigner(t.from));
    }
    // A frame transaction's intrinsic cost is outside its frame budgets; decode checked it.
    if t.ty == 6 {
        operator_caps(pool, tx)?;
        return min_tip(pool, tx);
    }
    // The fork gate and the route of a type 0x50, and its `pq_gas` with no registry words
    #[cfg(feature = "pq-devnet")]
    let pq = super::pq::basics_gas(pool, tx)?;
    #[cfg(not(feature = "pq-devnet"))]
    let pq = 0;
    let (intr, floor) = intrinsic(pool, tx);
    let (intr, floor) = (intr.saturating_add(pq), floor.saturating_add(pq));
    if t.gas < intr {
        return Err(Error::IntrinsicGas {
            gas: t.gas,
            need: intr,
        });
    }
    if spec.is_prague_at(head.number, head.time) && t.gas < floor {
        return Err(Error::FloorDataGas {
            gas: t.gas,
            need: floor,
        });
    }
    operator_caps(pool, tx)?;
    min_tip(pool, tx)
}

/// Operator caps: local policy, checked after every protocol rule so a protocol-invalid
/// transaction keeps its own (possibly permanent) error. Never for the validators' sign transactions.
fn operator_caps(pool: &Pool, tx: &PoolTx) -> Result<(), Error> {
    if tx.is_special() {
        return Ok(());
    }
    if tx.size > pool.cfg.max_tx_size {
        return Err(Error::OperatorSizeCap {
            size: tx.size,
            limit: pool.cfg.max_tx_size,
        });
    }
    if pool.cfg.max_tx_gas != 0 && tx.tx.gas > pool.cfg.max_tx_gas {
        return Err(Error::OperatorGasCap {
            cap: pool.cfg.max_tx_gas,
            gas: tx.tx.gas,
        });
    }
    Ok(())
}

fn min_tip(pool: &Pool, tx: &PoolTx) -> Result<(), Error> {
    // A special transaction is zero-priced by design (`validation.go:198-213`).
    let tip = tx.min_tip_value(pool.pending_base_fee(pool.head.number));
    if !tx.is_unpriced() && tip < pool.min_tip && !pool.is_local(&tx.from()) {
        return Err(Error::GasPriceTooLow {
            tip,
            min: pool.min_tip,
        });
    }
    Ok(())
}

/// The intrinsic gas and the EIP-7623 floor of `tx` at the pool head (a `0x50` as type 2, without
/// its `pq_gas`).
pub(crate) fn intrinsic(pool: &Pool, tx: &PoolTx) -> (u64, u64) {
    let t = &tx.tx;
    let head = &pool.head;
    let (accounts, keys) = access_list_counts(tx);
    head.gas.of_auth(
        &t.data,
        t.to.is_none(),
        accounts,
        keys,
        u64::try_from(t.authorizations.len()).unwrap_or(u64::MAX),
        u64::try_from(t.blob_hashes.len()).unwrap_or(u64::MAX),
        xone_evm::gas::eip2780(&head.rules, t.value, t.to == Some(t.from)),
    )
}

fn access_list_counts(tx: &PoolTx) -> (u64, u64) {
    let al = &tx.tx.access_list;
    let accounts = u64::try_from(al.len()).unwrap_or(u64::MAX);
    let keys = al
        .iter()
        .map(|i| u64::try_from(i.keys.len()).unwrap_or(u64::MAX))
        .sum();
    (accounts, keys)
}

/// The blacklist part of `validateTx` (`legacypool.go:640-655`): once the head is at or past the
/// denylist block, a listed sender, then a listed recipient, is refused.
pub fn denylist(spec: &xone_chainspec::ChainSpec, head: u64, tx: &PoolTx) -> Result<(), Error> {
    if !spec.is_denylist(head) {
        return Ok(());
    }
    let from = tx.from();
    if xone_chainspec::is_denylisted(&from) {
        return Err(Error::Denylisted {
            side: "sender",
            address: from,
        });
    }
    match tx.tx.to {
        Some(to) if xone_chainspec::is_denylisted(&to) => Err(Error::Denylisted {
            side: "recipient",
            address: to,
        }),
        _ => Ok(()),
    }
}

/// `validateTx` (`legacypool.go:640-698`) without the TRC21 part: the blacklist ([`denylist`]) first, then
/// nonce and balance against the head state with what the pool already holds for the sender, the tier
/// floor, and the limit on an account that has code. The balance is the low 256 bits, as
/// `StateDB.GetBalance` returns it. An apply-token call ([`super::ApplyProber`]) is then probed
/// and, as in geth, the delegation checks do not run for it.
pub fn with_state<S: StateRead>(pool: &mut Pool, state: &S, tx: &PoolTx) -> Result<(), Error> {
    denylist(&pool.spec, pool.head.number, tx)?;
    let from = tx.from();
    if refused_as_hybrid(pool, state, tx) {
        return Err(Error::HybridSender(from));
    }
    if refused_as_retired(pool, state, tx) {
        return Err(Error::RetiredKeySender(from));
    }
    let acct = state.account(from);
    let next = acct.as_ref().map_or(0, |a| a.nonce);
    if next > tx.tx.nonce {
        return Err(Error::NonceTooLow {
            next,
            tx: tx.tx.nonce,
        });
    }
    // XDC `ValidateTransactionWithState`: at most 10 above the pending nonce. Not an Ethereum
    // rule, so Ethereum-rules (Hive) chains keep geth's unbounded queue.
    if !pool.spec.ethereum_rules {
        let pending = pool.nonces.get(state, from);
        if pending.saturating_add(LIMIT_THRESHOLD_NONCE_IN_QUEUE) < tx.tx.nonce {
            return Err(Error::NonceTooHigh {
                pending,
                tx: tx.tx.nonce,
            });
        }
    }
    // EIP-8141: the validation prefix against the head, and the payer's balance for the fee
    // pre-charge. A frame transaction moves no value of its own and has no TRC21 path.
    if let Some(f) = tx.tx.frame.as_deref() {
        let head = pool.sim_head();
        let sim = pool
            .sim
            .as_deref()
            .map(|run| super::frame::Sim { run, head });
        let payer = super::frame::check_state(state, pool.head.time, f, sim)?;
        if !super::frame::pays_base_fee(pool, tx) {
            return super::frame::refuse_fee_floor();
        }
        return super::frame::check_limits(pool, state, tx, payer);
    }
    let mut balance = acct
        .as_ref()
        .map_or(U256::ZERO, |a| a.balance.to_u256().unwrap_or(U256::MAX));
    if pool.trc21.at != Some(pool.head.number) {
        pool.trc21 = super::Trc21Fees::read(&pool.spec, state, pool.head.number);
    }
    // geth-XDC `ValidateTransactionWithState`: to a registered TRC21 token, the token's fee
    // capacity adds to the balance and the cost is at the TRC21 gas price of the pending block.
    let cost = match (pool.trc21.cost(tx), tx.tx.to) {
        (Some((cap, cost)), Some(to)) => {
            if !xone_state::system_contracts::trc21_issuer::validate_trc21_tx(
                state,
                from,
                to,
                tx.tx.data.as_ref(),
            ) {
                return Err(Error::InsufficientFunds);
            }
            balance = balance.saturating_add(cap);
            cost.ok_or(Error::InsufficientFunds)?
        }
        _ => tx.cost().ok_or(Error::InsufficientFunds)?,
    };
    if balance < cost {
        return Err(Error::InsufficientFunds);
    }
    let list = pool.pending.get(&from);
    let spent = list.map_or(U256::ZERO, super::list::List::total_cost);
    let need = match list.and_then(|l| l.get(tx.tx.nonce)) {
        // A replacement: the old cost is already in `spent`.
        Some(prev) => spent
            .saturating_sub(prev.cost().unwrap_or(U256::MAX))
            .checked_add(cost),
        None => spent.checked_add(cost),
    };
    if need.is_none_or(|n| balance < n) {
        return Err(Error::InsufficientFunds);
    }
    // The 250 gwei / Gas50x floor is an XDC rule. Ethereum-rules (Hive) fixtures use ordinary
    // geth fees and must not be rejected by that tier.
    if !tx.is_unpriced()
        && !pool.spec.ethereum_rules
        && tx.fee_cap() < min_gas_price(&pool.spec, pool.head.number)
    {
        return Err(Error::UnderMinGasPrice);
    }
    // `validateTx`: an apply-token call returns the probes' verdict, before `validateAuth`
    if let Some(prober) = pool.apply_prober.as_deref() {
        if xone_executor::apply_token::is_apply_tx(&pool.spec, &tx.tx) {
            prober.probe(state, &tx.tx).map_err(Error::ApplyToken)?;
            return pq_last(pool, state, tx);
        }
    }
    check_delegation_limit(pool, state, acct.as_ref().map(|a| a.code_hash), from, tx)?;
    check_authorities(pool, state, tx)?;
    pq_last(pool, state, tx)
}

/// F13: the registry checks and the PQ verify of a type `0x50`, after every other rule.
#[cfg(feature = "pq-devnet")]
fn pq_last<S: StateRead>(pool: &mut Pool, state: &S, tx: &PoolTx) -> Result<(), Error> {
    super::pq::with_state(pool, state, tx)
}

/// Without `pq-devnet` the pool decodes no type `0x50`.
#[cfg(not(feature = "pq-devnet"))]
fn pq_last<S: StateRead>(_: &mut Pool, _: &S, _: &PoolTx) -> Result<(), Error> {
    Ok(())
}

/// every address a transaction names: the sender, the recipient, each EIP-7702 delegate
/// and recovered authority, and each access-list entry (Tempo `address_filter.rs` behaviour).
pub fn named_addresses(tx: &xone_executor::tx::Tx) -> Vec<Address> {
    let mut v = vec![tx.from];
    v.extend(tx.to);
    for a in &tx.authorizations {
        v.push(a.address);
        v.extend(authority(a));
    }
    v.extend(tx.access_list.iter().map(|i| i.address));
    v
}

/// The signer of one EIP-7702 authorization: `ecrecover(keccak(0x05 || rlp([chain_id, address,
/// nonce])), y, r, s)` with `y` in {0, 1} and a low `s`; `None` when it does not recover.
pub(crate) fn authority(a: &xone_executor::tx::Auth) -> Option<Address> {
    xone_executor::tx::recover_authority(a)
}

/// geth `validateAuth` (EIP-7702 authority reservation): an authority of a set-code tx may have
/// at most one transaction in the pool, so a delegation cannot strand a queue of its txs.
fn check_authorities<S: StateRead>(pool: &Pool, state: &S, tx: &PoolTx) -> Result<(), Error> {
    if tx.tx.ty != 4 {
        return Ok(());
    }
    for auth in tx.authorities() {
        // Devnet decision 2a: the block skips an authorization whose authority is a registered
        // (hybrid) account, so it delegates nothing and reserves nothing.
        #[cfg(feature = "pq-devnet")]
        if xone_executor::pq_devnet::refuses_secp256k1_authorization(
            &pool.head.next_rules,
            auth,
            |slot| state.storage(xone_primitives::pq_tx::PQ_REGISTRY_ADDRESS, slot),
        ) {
            continue;
        }
        #[cfg(not(feature = "pq-devnet"))]
        let _ = state;
        let count = pool.pending.get(&auth).map_or(0, super::list::List::len)
            + pool.queue.get(&auth).map_or(0, super::list::List::len);
        if count > 1 {
            return Err(Error::AuthorityReserved);
        }
    }
    Ok(())
}

/// A pool whose head is at `number` and `time` admits a set-code transaction (type 4): from Prague,
/// on Ethereum rules or on an XDC devnet in Bogota.
fn admits_set_code(spec: &xone_chainspec::ChainSpec, number: u64, time: u64) -> bool {
    spec.is_prague_at(number, time) && (spec.ethereum_rules || spec.is_bogota_at(number, time))
}

/// geth `pool.all.hasAuth`: some set-code tx in the pool names `a` as an authority.
fn has_pending_authorization(pool: &Pool, a: Address) -> bool {
    pool.all
        .values()
        .filter(|t| t.tx.ty == 4)
        .any(|t| t.authorities().contains(&a))
}

/// `checkDelegationLimit` (`legacypool.go:700-739`): an account with code (an EIP-7702 delegation) may have
/// one executable transaction in flight, and none out of order.
fn check_delegation_limit<S: StateRead>(
    pool: &mut Pool,
    state: &S,
    code_hash: Option<alloy_primitives::B256>,
    from: Address,
    tx: &PoolTx,
) -> Result<(), Error> {
    // No state object, or the empty code hash, and no pending authorization: nothing to limit.
    // An account a pending set-code tx delegates counts as delegated (`hasAuth`), on every
    // pool that admits set-code txs: Ethereum rules, or an XDC devnet in Bogota.
    if code_hash.is_none_or(|h| h == KECCAK256_EMPTY || h.is_zero())
        && !(admits_set_code(&pool.spec, pool.head.number, pool.head.time)
            && has_pending_authorization(pool, from))
    {
        return Ok(());
    }
    match pool.pending.get(&from) {
        None => {
            if pool.nonces.get(state, from) != tx.tx.nonce {
                return Err(Error::OutOfOrderTxFromDelegated);
            }
            Ok(())
        }
        Some(p) if p.contains(tx.tx.nonce) => Ok(()),
        Some(_) => Err(Error::InflightTxLimitReached),
    }
}

/// EIP-7851 (the XDC devnet row `setSelfDelegateBlock`): the next block refuses this
/// transaction because its sender holds `0xef0101 || delegate` in `state` (EIP-3607 on the EVM
/// route, `SpecialError::SenderKeyRetired` on the 0x89 and XDCx routes). An EIP-8141 frame
/// transaction is left to its own validation. Off before the row and without a
/// [`super::CodeReader`].
pub fn refused_as_retired<S: StateRead>(pool: &Pool, state: &S, tx: &PoolTx) -> bool {
    let next = pool.head.number.saturating_add(1);
    if pool.spec.ethereum_rules || !pool.retired_key_rule_on(next) || tx.tx.frame.is_some() {
        return false;
    }
    let Some(reader) = pool.code_reader.as_deref() else {
        return false;
    };
    state
        .account(tx.from())
        .map(|a| a.code_hash)
        .filter(|h| *h != KECCAK256_EMPTY && !h.is_zero())
        .and_then(|h| reader.code(h))
        .is_some_and(|c| xone_evm::special::holds_retired_key(&c))
}

/// PQ transaction type (`pq-tx-type.md` section 3 step 3): the next block refuses this classical transaction
/// because its sender has a PQ registry entry in `state` ([`xone_executor::hybrid`]). Off
/// unless the next block is at or past `pqTxBlock`.
pub fn refused_as_hybrid<S: StateRead>(pool: &Pool, state: &S, tx: &PoolTx) -> bool {
    let next = pool.head.number.saturating_add(1);
    xone_executor::hybrid::refuses_classical(
        xone_evm::spec::pq_tx_at(&pool.spec, next),
        xone_evm::route::route(&pool.head.rules, tx.tx.to) == xone_evm::route::Route::SignTx,
        tx.tx.ty,
        tx.from(),
        state,
    )
}
