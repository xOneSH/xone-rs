//! Map xone block and transaction error text to EEST exception names, as the
//! `client_clis/clis/*.py` exception mappers of execution-specs do for other clients.

/// `(text in the xone error, EEST exception name)`; one text may map to several names.
const MAP: &[(&str, &str)] = &[
    (
        "invalid excess blob gas",
        "BlockException.INCORRECT_EXCESS_BLOB_GAS",
    ),
    ("blob gas used", "BlockException.INCORRECT_BLOB_GAS_USED"),
    (
        "exceeds the fork cap",
        "TransactionException.TYPE_3_TX_MAX_BLOB_GAS_ALLOWANCE_EXCEEDED",
    ),
    (
        "too many blobs",
        "TransactionException.TYPE_3_TX_BLOB_COUNT_EXCEEDED",
    ),
    (
        "lack of funds",
        "TransactionException.INSUFFICIENT_ACCOUNT_FUNDS",
    ),
    (
        "fee wider than",
        "TransactionException.GASLIMIT_PRICE_PRODUCT_OVERFLOW",
    ),
    (
        "overflow payment",
        "TransactionException.GASLIMIT_PRICE_PRODUCT_OVERFLOW",
    ),
    (
        "call gas cost",
        "TransactionException.INTRINSIC_GAS_TOO_LOW",
    ),
    (
        "gas floor",
        "TransactionException.INTRINSIC_GAS_BELOW_FLOOR_GAS_COST",
    ),
    (
        "invalid transaction v, r, s",
        "TransactionException.INVALID_SIGNATURE_VRS",
    ),
    ("invalid chain id", "TransactionException.INVALID_CHAINID"),
    (
        "gas limit reached",
        "TransactionException.GAS_ALLOWANCE_EXCEEDED",
    ),
    ("deployed code", "TransactionException.SENDER_NOT_EOA"),
    (
        "blob version not supported",
        "TransactionException.TYPE_3_TX_INVALID_BLOB_VERSIONED_HASH",
    ),
    (
        "greater than the cap",
        "TransactionException.GAS_LIMIT_EXCEEDS_MAXIMUM",
    ),
    (
        "gas price is less than basefee",
        "TransactionException.INSUFFICIENT_MAX_FEE_PER_GAS",
    ),
    ("nonce overflow", "TransactionException.NONCE_IS_MAX"),
    (
        "initcode size limit",
        "TransactionException.INITCODE_SIZE_EXCEEDED",
    ),
    ("empty blobs", "TransactionException.TYPE_3_TX_ZERO_BLOBS"),
    (
        "priority fee is greater",
        "TransactionException.PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS",
    ),
    (
        "max priority fee per gas higher",
        "TransactionException.PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS",
    ),
    (
        "too low, expected",
        "TransactionException.NONCE_MISMATCH_TOO_LOW",
    ),
    (
        "too high, expected",
        "TransactionException.NONCE_MISMATCH_TOO_HIGH",
    ),
    (
        "greater than max fee per blob gas",
        "TransactionException.INSUFFICIENT_MAX_FEE_PER_BLOB_GAS",
    ),
    (
        "set-code transaction has no recipient",
        "TransactionException.TYPE_4_TX_CONTRACT_CREATION",
    ),
    (
        "blob transaction has no recipient",
        "TransactionException.TYPE_3_TX_CONTRACT_CREATION",
    ),
    (
        "empty authorization list",
        "TransactionException.TYPE_4_EMPTY_AUTHORIZATION_LIST",
    ),
    ("transaction rlp:", "BlockException.RLP_STRUCTURES_ENCODING"),
    ("does not decode", "BlockException.RLP_STRUCTURES_ENCODING"),
    (
        "a transaction does not decode",
        "TransactionException.TYPE_3_TX_WITH_FULL_BLOBS",
    ),
    (
        "over the size cap",
        "BlockException.RLP_BLOCK_LIMIT_EXCEEDED",
    ),
    ("requests hash", "BlockException.INVALID_REQUESTS"),
    ("deposit log", "BlockException.INVALID_DEPOSIT_EVENT_LAYOUT"),
    (
        "system call to",
        "BlockException.SYSTEM_CONTRACT_CALL_FAILED",
    ),
    (
        "withdrawals root",
        "BlockException.INVALID_WITHDRAWALS_ROOT",
    ),
    ("invalid gas limit", "BlockException.INVALID_GASLIMIT"),
    ("is below the minimum", "BlockException.INVALID_GASLIMIT"),
    ("invalid base fee", "BlockException.INVALID_BASEFEE_PER_GAS"),
    ("state root", "BlockException.INVALID_STATE_ROOT"),
    ("receipt root", "BlockException.INVALID_RECEIPTS_ROOT"),
    (": gas used ", "BlockException.INVALID_GAS_USED"),
    ("logs bloom", "BlockException.INVALID_LOGS_BLOOM"),
    (
        "access list hash",
        "BlockException.INVALID_BLOCK_ACCESS_LIST",
    ),
    // the texts below follow the execution-specs geth and reth mappers
    // (`client_clis/clis/{geth,reth}.py`), which read the same revm and geth-XDC errors.
    (
        "block access list exceeds size constraint",
        "BlockException.BLOCK_ACCESS_LIST_GAS_LIMIT_EXCEEDED",
    ),
    // The computed list hash differs from the header's: reth reports both names; a reordered
    // or duplicated account changes the hash the same way.
    ("access list hash Some(", "BlockException.INVALID_BAL_HASH"),
    (
        "access list hash Some(",
        "BlockException.INCORRECT_BLOCK_FORMAT",
    ),
    // A pre-Amsterdam header with the list hash is not that block: its hash differs (geth).
    (
        "access list hash set before Amsterdam",
        "BlockException.INVALID_BLOCK_HASH",
    ),
    ("has no code", "BlockException.SYSTEM_CONTRACT_EMPTY"),
    // EIP-7825 / EIP-8037: an intrinsic cost above the transaction gas cap (reth).
    ("gas floor (", "TransactionException.INTRINSIC_GAS_TOO_LOW"),
    (
        "slot number field does not match the fork",
        "BlockException.INCORRECT_BLOCK_FORMAT",
    ),
    (
        "non-canonical header encoding",
        "BlockException.INCORRECT_BLOCK_FORMAT",
    ),
    // revm refuses a typed transaction before its fork with `<Eip> is not supported`.
    (
        "Eip2930 is not supported",
        "TransactionException.TYPE_1_TX_PRE_FORK",
    ),
    (
        "Eip1559 is not supported",
        "TransactionException.TYPE_2_TX_PRE_FORK",
    ),
    (
        "Eip4844 is not supported",
        "TransactionException.TYPE_3_TX_PRE_FORK",
    ),
    (
        "Eip7702 is not supported",
        "TransactionException.TYPE_4_TX_PRE_FORK",
    ),
    (
        "blobs present but the header has no blob gas used",
        "TransactionException.TYPE_3_TX_PRE_FORK",
    ),
    (
        "blob gas fields do not match the fork",
        "BlockException.INCORRECT_BLOCK_FORMAT",
    ),
    // A post-Amsterdam header without its list hash is the shorter Osaka layout, which the
    // decoder refuses for that fork.
    (
        "non-canonical header encoding",
        "BlockException.INVALID_BAL_HASH",
    ),
    // A post-Cancun header without its blob fields ends early and fails to decode.
    ("block: overflow", "BlockException.INCORRECT_BLOCK_FORMAT"),
    // the header and body rules the ethereum/tests InvalidBlocks name (tests@v17 and the
    // legacy Cancun tree); each text is the xone rule that refuses exactly that field.
    (
        "uncle hash is not the empty-list hash",
        "BlockException.IMPORT_IMPOSSIBLE_UNCLES_OVER_PARIS",
    ),
    (
        "uncles are not allowed",
        "BlockException.IMPORT_IMPOSSIBLE_UNCLES_OVER_PARIS",
    ),
    // An uncle whose parent is not one of the 7 ancestors (geth `ErrDanglingUncle`).
    ("dangling uncle", "BlockException.UNCLE_PARENT_INCORRECT"),
    // wrong `dao-hard-fork` extra data in the 10 blocks from the DAO fork.
    ("bad DAO", "BlockException.EXTRA_DATA_INVALID_DAO"),
    (
        "difficulty is not zero after the Merge",
        "BlockException.IMPORT_IMPOSSIBLE_DIFFICULTY_OVER_PARIS",
    ),
    // `XToParisAtDiffN`: a proof-of-work block once the parent reached the TTD, and a
    // proof-of-stake block before it
    (
        "difficulty is not zero after the Merge",
        "BlockException.INVALID_DIFFICULTY",
    ),
    (
        "difficulty is not zero after the Merge",
        "BlockException.IMPORT_IMPOSSIBLE_PARIS_WRONG_POW",
    ),
    (
        "a proof-of-stake block before the terminal total difficulty",
        "BlockException.IMPORT_IMPOSSIBLE_PARIS_WRONG_POS",
    ),
    (
        "is not above parent",
        "BlockException.INVALID_BLOCK_TIMESTAMP_OLDER_THAN_PARENT",
    ),
    (", the limit is 32", "BlockException.EXTRA_DATA_TOO_BIG"),
    (
        "transaction root:",
        "BlockException.INVALID_TRANSACTIONS_ROOT",
    ),
    ("logs bloom", "BlockException.INVALID_LOG_BLOOM"),
    (
        "above the maximum 2^63-1",
        "BlockException.INVALID_GASLIMIT",
    ),
    (
        "above the maximum 2^63-1",
        "BlockException.GASLIMIT_TOO_BIG",
    ),
    ("exceeds gas limit", "BlockException.GAS_USED_OVERFLOW"),
    // the runner finds the parent by hash, so a refused parent link is a wrong number
    ("parent is not block", "BlockException.INVALID_BLOCK_NUMBER"),
    ("plus one", "BlockException.INVALID_BLOCK_NUMBER"),
    (
        "a withdrawal does not decode",
        "BlockException.RLP_INVALID_FIELD_OVERFLOW_64",
    ),
    (
        "a withdrawal does not decode",
        "BlockException.RLP_STRUCTURES_ENCODING",
    ),
    (
        "withdrawals missing in the body",
        "BlockException.RLP_WITHDRAWALS_NOT_READ",
    ),
    // ethereum/tests transition networks: a London header before London, a legacy one from London on
    (
        "want none before London",
        "BlockException.IMPORT_IMPOSSIBLE_LONDON_WRONG_PARENT",
    ),
    (
        "missing base fee",
        "BlockException.IMPORT_IMPOSSIBLE_LEGACY",
    ),
    (
        "missing base fee",
        "BlockException.IMPORT_IMPOSSIBLE_LEGACY_WRONG_PARENT",
    ),
    // revm `InvalidTransaction::Eip*NotSupported`: a typed transaction before its fork
    (
        "Eip2930 is not supported",
        "TransactionException.TYPE_NOT_SUPPORTED",
    ),
    (
        "Eip1559 is not supported",
        "TransactionException.TYPE_NOT_SUPPORTED",
    ),
    (
        "Eip4844 is not supported",
        "TransactionException.TYPE_NOT_SUPPORTED",
    ),
    (
        "Eip7702 is not supported",
        "TransactionException.TYPE_NOT_SUPPORTED",
    ),
    ("NotSupported", "TransactionException.TYPE_NOT_SUPPORTED"),
    // EIP-8141 frame transactions (Bogota)
    (
        "invalid frame format",
        "TransactionException.TYPE_6_INVALID_FRAME_FORMAT",
    ),
    (
        "invalid frame signature",
        "TransactionException.TYPE_6_INVALID_SIGNATURE",
    ),
    (
        "invalid frame execution",
        "TransactionException.TYPE_6_INVALID_FRAME_EXECUTION",
    ),
    (
        "frame max fee wider",
        "TransactionException.GASPRICE_OVERFLOW",
    ),
    (
        "frame priority fee wider",
        "TransactionException.PRIORITY_OVERFLOW",
    ),
    (
        "withdrawals root set before Shanghai",
        "BlockException.IMPORT_IMPOSSIBLE_SHANGHAI",
    ),
    (
        "withdrawals root missing at or after Shanghai",
        "BlockException.IMPORT_IMPOSSIBLE_PARIS_OVER_SHANGHAI",
    ),
];

/// True when the error text maps to at least one name in the `|`-separated `expected` list.
///
/// A name of the older ethereum/tests (retesteth) form, such as `TR_IntrinsicGas` or
/// `InvalidGasLimit2`, has no EEST mapper: as in geth's runner
/// (`tests/block_test_util.go` `insertBlocks`), any rejection of that block is the expected one.
pub fn matches(error: &str, expected: &str) -> bool {
    if expected.is_empty() || !expected.contains("Exception.") {
        return true;
    }
    MAP.iter()
        .any(|(text, name)| error.contains(text) && expected.split('|').any(|e| e.trim() == *name))
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[test]
    fn maps_error_text_to_expected_names() {
        let e = "transaction 0: transaction validation error: call gas cost (1) exceeds the gas limit (0)";
        assert!(matches(e, "TransactionException.INTRINSIC_GAS_TOO_LOW"));
        assert!(matches(
            e,
            "TransactionException.INSUFFICIENT_ACCOUNT_FUNDS|TransactionException.INTRINSIC_GAS_TOO_LOW"
        ));
        assert!(!matches(e, "BlockException.INVALID_STATE_ROOT"));
        // the executor's tip-above-fee-cap text (geth `preCheck` wording)
        assert!(matches(
            "transaction 0: max priority fee per gas higher than max fee per gas: address 0x1, maxPriorityFeePerGas: 1001, maxFeePerGas: 1000",
            "TransactionException.PRIORITY_GREATER_THAN_MAX_FEE_PER_GAS"
        ));
        // revm's gas-limit times gas-price overflow text
        assert!(matches(
            "transaction 0: transaction validation error: overflow payment in transaction",
            "TransactionException.INSUFFICIENT_ACCOUNT_FUNDS|TransactionException.GASLIMIT_PRICE_PRODUCT_OVERFLOW"
        ));
        // a retesteth name takes any rejection, as geth's runner does
        assert!(matches(
            "block 1: body: transaction root: header 0x1, computed 0x2",
            "TR_IntrinsicGas"
        ));
        assert!(matches("anything", "InvalidGasLimit2"));
        assert!(!matches(
            "unknown failure",
            "BlockException.INVALID_STATE_ROOT"
        ));
        assert!(matches(
            "block 1: state root 0x1 != header 0x2",
            "BlockException.INVALID_STATE_ROOT"
        ));
    }

    #[test]
    fn pre_fork_tx_types_and_blob_fields_map_to_their_names() {
        for (ty, n) in [
            ("Eip2930", 1),
            ("Eip1559", 2),
            ("Eip4844", 3),
            ("Eip7702", 4),
        ] {
            let e = format!("transaction 0: transaction validation error: {ty} is not supported");
            assert!(matches(
                &e,
                &format!("TransactionException.TYPE_{n}_TX_PRE_FORK")
            ));
        }
        assert!(!matches(
            "Eip1559 is not supported",
            "TransactionException.TYPE_1_TX_PRE_FORK"
        ));
        assert!(matches(
            "block 1: body: blobs present but the header has no blob gas used",
            "TransactionException.TYPE_3_TX_PRE_FORK|BlockException.INVALID_VERSIONED_HASHES"
        ));
        assert!(matches(
            "block 15: header: blob gas fields do not match the fork",
            "BlockException.INCORRECT_BLOCK_FORMAT"
        ));
        assert!(matches(
            "block: overflow",
            "BlockException.INCORRECT_BLOCK_FORMAT"
        ));
    }

    #[test]
    fn ethereum_tests_header_texts_map_to_their_names() {
        for (e, name) in [
            (
                "block 3: header: uncle hash is not the empty-list hash",
                "IMPORT_IMPOSSIBLE_UNCLES_OVER_PARIS",
            ),
            (
                "block 11: uncles: dangling uncle 0xcb10: its parent is not a recent ancestor",
                "UNCLE_PARENT_INCORRECT",
            ),
            (
                "block 5: header: block 5: bad DAO pro-fork extra-data",
                "EXTRA_DATA_INVALID_DAO",
            ),
            (
                "block 1: header: difficulty is not zero after the Merge",
                "IMPORT_IMPOSSIBLE_DIFFICULTY_OVER_PARIS",
            ),
            (
                "block 4: header: timestamp 3999 is not above parent 4000",
                "INVALID_BLOCK_TIMESTAMP_OLDER_THAN_PARENT",
            ),
            (
                "block 1: header: extra data is 33 bytes, the limit is 32",
                "EXTRA_DATA_TOO_BIG",
            ),
            (
                "block 1: body: transaction root: header 0x1, computed 0x2",
                "INVALID_TRANSACTIONS_ROOT",
            ),
            (
                "block 1: logs bloom does not match the header",
                "INVALID_LOG_BLOOM",
            ),
            (
                "block 1: header: gas limit 9223372036854775808 is above the maximum 2^63-1",
                "INVALID_GASLIMIT",
            ),
            (
                "block 1: header: gas limit 9223372036854775808 is above the maximum 2^63-1",
                "GASLIMIT_TOO_BIG",
            ),
            (
                "block 1: header: gas used 2000001 exceeds gas limit 2000000",
                "GAS_USED_OVERFLOW",
            ),
            (
                "block 0: header: block number 0 is not parent 0 plus one",
                "INVALID_BLOCK_NUMBER",
            ),
            (
                "block 2: body: a withdrawal does not decode: amount: overflow",
                "RLP_INVALID_FIELD_OVERFLOW_64",
            ),
            (
                "block 1: body: withdrawals missing in the body",
                "RLP_WITHDRAWALS_NOT_READ",
            ),
            (
                "block 4: header: invalid base fee: have 1000000000, want none before London",
                "IMPORT_IMPOSSIBLE_LONDON_WRONG_PARENT",
            ),
            (
                "block 6: header: missing base fee",
                "IMPORT_IMPOSSIBLE_LEGACY",
            ),
            (
                "block 4: header: withdrawals root set before Shanghai",
                "IMPORT_IMPOSSIBLE_SHANGHAI",
            ),
        ] {
            assert!(
                matches(e, &format!("BlockException.{name}")),
                "{e} -> {name}"
            );
        }
        assert!(matches(
            "transaction 3: transaction validation error: Eip1559 is not supported",
            "TransactionException.TYPE_NOT_SUPPORTED"
        ));
        assert!(!matches(
            "block 1: header: extra data is shorter than the 32 byte vanity",
            "BlockException.EXTRA_DATA_TOO_BIG"
        ));
    }

    #[test]
    fn amsterdam_texts_map_to_their_names() {
        let size = "block access list exceeds size constraint: items=25, limit=24";
        assert!(matches(
            size,
            "BlockException.BLOCK_ACCESS_LIST_GAS_LIMIT_EXCEEDED"
        ));
        let hash = "block 1: access list hash Some(0x01) != header Some(0x02)";
        assert!(matches(hash, "BlockException.INVALID_BAL_HASH"));
        assert!(matches(hash, "BlockException.INCORRECT_BLOCK_FORMAT"));
        let early = "block 1: body: block access list hash set before Amsterdam";
        assert!(matches(early, "BlockException.INVALID_BLOCK_HASH"));
        assert!(!matches(early, "BlockException.INVALID_BAL_HASH"));
        let empty = "transaction 0: system contract 0x00 has no code";
        assert!(matches(empty, "BlockException.SYSTEM_CONTRACT_EMPTY"));
        let cap = "transaction 0: transaction validation error: gas floor (16777240) exceeds the gas limit (16777216)";
        assert!(matches(cap, "TransactionException.INTRINSIC_GAS_TOO_LOW"));
        assert!(matches(
            cap,
            "TransactionException.INTRINSIC_GAS_BELOW_FLOOR_GAS_COST"
        ));
        assert!(!matches(cap, "BlockException.SYSTEM_CONTRACT_EMPTY"));
    }
}
