#![allow(clippy::unwrap_used, clippy::expect_used)] // test code
//! `receiptGasFixBlock`: which EIP-8037 counter the receipt of a 0x89 sign transaction carries in
//! an Amsterdam block. Below the row (and with no row) it is the block gas `max(execution, state)`,
//! as QNet 5051 history has; from the row it is the receipt total, so `cumulativeGasUsed` never
//! goes down. The header `gasUsed` is the block gas under both rules. The QNet 5051 block 65,656
//! vector pins the receipt root of each rule.

mod support;

use alloy_primitives::{b256, keccak256, Address, Bytes, B256, U256};
use k256::ecdsa::SigningKey;
use support::World;
use xone_chainspec::{ChainSpec, ForkBlock};
use xone_consensus::verify::Body;
use xone_evm::special::{apply_sign_tx, Receipt};
use xone_executor::{execute_unsealed, BlockOutcome};
use xone_primitives::{Header, WideBalance};
use xone_state::Account;

const N: u64 = 10;
const FEE: u128 = 1_000_000_000_000;
const BLOCK_SIGNERS: Address = Address::with_last_byte(0x89);
/// PUSH1 1 PUSH1 0 SSTORE STOP: one new storage word, which pays EIP-8037 state gas.
const STORE: [u8; 6] = [0x60, 0x01, 0x60, 0x00, 0x55, 0x00];
const STORER: Address = Address::with_last_byte(0x99);

fn key() -> SigningKey {
    SigningKey::from_slice(&[7u8; 32]).unwrap()
}

fn sender() -> Address {
    let pk = key().verifying_key().to_encoded_point(false);
    Address::from_slice(&keccak256(&pk.as_bytes()[1..])[12..])
}

/// A signed EIP-155 legacy transaction with no value and no data.
fn signed(to: Address, nonce: u64, chain_id: u64) -> Bytes {
    #[derive(alloy_rlp::RlpEncodable)]
    struct L {
        nonce: u64,
        gas_price: u128,
        gas: u64,
        to: Address,
        value: U256,
        data: Bytes,
        v: U256,
        r: U256,
        s: U256,
    }
    let mut l = L {
        nonce,
        gas_price: FEE,
        gas: 500_000,
        to,
        value: U256::ZERO,
        data: Bytes::new(),
        v: U256::from(chain_id),
        r: U256::ZERO,
        s: U256::ZERO,
    };
    let (sig, rec) = key()
        .sign_prehash_recoverable(keccak256(alloy_rlp::encode(&l)).as_slice())
        .unwrap();
    let b = sig.to_bytes();
    l.v = U256::from(u64::from(rec.to_byte()) + 35 + chain_id * 2);
    l.r = U256::from_be_slice(&b[..32]);
    l.s = U256::from_be_slice(&b[32..]);
    alloy_rlp::encode(&l).into()
}

/// The devnet with Prague and Amsterdam from block 0, as QNet 5051 has from block 1,750, and
/// `row` as its `receiptGasFixBlock`.
fn spec(row: ForkBlock) -> ChainSpec {
    let mut s = xone_chainspec::devnet();
    s.eip1559 = ForkBlock::At(0);
    s.prague = ForkBlock::At(0);
    s.amsterdam = ForkBlock::At(0);
    s.receipt_gas_fix = row;
    s
}

/// Block `N`, the 65,656 shape: two sign transactions, a call that writes a new storage word,
/// then two more sign transactions.
fn run(spec: &ChainSpec) -> BlockOutcome {
    let mut w = World::default();
    w.accounts.insert(
        sender(),
        Account {
            balance: WideBalance::from(U256::from(10u128.pow(24))),
            ..Account::default()
        },
    );
    let code = Bytes::from_static(&STORE);
    w.accounts.insert(
        STORER,
        Account {
            nonce: 1,
            code_hash: keccak256(&code),
            ..Account::default()
        },
    );
    w.codes.insert(keccak256(&code), code);
    let base_fee = xone_evm::basefee::base_fee_for_block(spec, N).map(U256::from);
    let parent = Header {
        number: N - 1,
        gas_limit: 30_000_000,
        ..Header::default()
    };
    let header = Header {
        parent_hash: parent.hash(),
        number: N,
        gas_limit: 30_000_000,
        timestamp: N,
        base_fee,
        ..Header::default()
    };
    let id = spec.chain_id;
    let body = Body {
        transactions: vec![
            signed(BLOCK_SIGNERS, 0, id),
            signed(BLOCK_SIGNERS, 1, id),
            signed(STORER, 2, id),
            signed(BLOCK_SIGNERS, 3, id),
            signed(BLOCK_SIGNERS, 4, id),
        ],
        uncles: vec![],
        withdrawals: None,
    };
    execute_unsealed(spec, &w, &header, Address::ZERO, &body, &parent, &w)
        .expect("the block executes")
}

fn cumulative(out: &BlockOutcome) -> Vec<u64> {
    out.receipts.iter().map(|r| r.cumulative_gas_used).collect()
}

/// The counters of the shape: the call's receipt gas (the receipt total) and the block gas.
fn counters(out: &BlockOutcome) -> (u64, u64) {
    let (exec, state) = out.gas_dims.expect("an Amsterdam block");
    let total = out.receipts[2].gas_used;
    assert!(
        state > 0 && total > exec.max(state),
        "{total} {exec} {state}"
    );
    (total, exec.max(state))
}

/// Unit test 1 (legacy): below the row, the sign receipts after the call carry the block gas, so
/// `cumulativeGasUsed` goes down by the state-gas split, as block 65,656 of QNet 5051 has.
#[test]
fn below_the_row_a_sign_receipt_carries_the_block_gas() {
    let out = run(&spec(ForkBlock::At(N + 1)));
    let (total, block) = counters(&out);
    assert_eq!(cumulative(&out), vec![0, 0, total, block, block]);
    assert_eq!(out.gas_used, block);
}

/// Unit test 2 (fix): at the row the sign receipts carry the receipt total, `cumulativeGasUsed`
/// never goes down, and each sign receipt derives 0 gas. The header gas is unchanged.
#[test]
fn from_the_row_cumulative_gas_never_goes_down() {
    for row in [N, 0] {
        let out = run(&spec(ForkBlock::At(row)));
        let (total, block) = counters(&out);
        let c = cumulative(&out);
        assert_eq!(c, vec![0, 0, total, total, total], "row {row}");
        assert!(c.windows(2).all(|w| w[0] <= w[1]), "{c:?}");
        assert_eq!(out.gas_used, block, "row {row}");
        let legacy = run(&spec(ForkBlock::At(N + 1)));
        assert_eq!(legacy.gas_used, out.gas_used);
        assert_eq!(legacy.state_root, out.state_root);
        assert_ne!(legacy.receipt_root, out.receipt_root);
    }
}

/// Unit test 3: a chain with no row keeps the legacy rule (no change for any running network).
#[test]
fn without_the_row_the_legacy_rule_stays() {
    let none = run(&spec(ForkBlock::Never));
    let legacy = run(&spec(ForkBlock::At(N + 1)));
    assert_eq!(cumulative(&none), cumulative(&legacy));
    assert_eq!(none.receipt_root, legacy.receipt_root);
}

/// QNet 5051 block 65,656: sign transactions 0 to 3, a `setOpening(bytes32)` call to 0x90 with
/// receipt gas 125,977 (header `gasUsed` 97,920), then sign transactions 5 to 8. The live chain's
/// `receiptsRoot` is the legacy rule's; the monotonic rule gives the legacy validator's root.
#[test]
fn block_65656_receipt_roots_of_each_rule() {
    const TOTAL: u64 = 125_977;
    const BLOCK: u64 = 97_920;
    let spec = xone_chainspec::devnet();
    let root = |after: u64| {
        let receipts: Vec<Receipt> = (0..9u64)
            .map(|i| match i {
                0..=3 => apply_sign_tx(&spec, 1, i, i, 0).unwrap().1,
                4 => Receipt::new(0, true, TOTAL, TOTAL, vec![]),
                _ => apply_sign_tx(&spec, 1, i, i, after).unwrap().1,
            })
            .collect();
        let enc: Vec<Bytes> = receipts.iter().map(|r| Bytes::from(r.encode())).collect();
        alloy_trie::root::ordered_trie_root_encoded(&enc)
    };
    let live: B256 = b256!("5933fa41fd8df9c9e7cca69175a23768b90cfd7136a8dda775c3dbde32651135");
    let monotonic: B256 = b256!("dfd6a3939e069135c472ee298aaa728a349f29f6682587001b14647626ec95b8");
    assert_eq!(root(BLOCK), live, "legacy rule");
    assert_eq!(root(TOTAL), monotonic, "monotonic rule");
}
