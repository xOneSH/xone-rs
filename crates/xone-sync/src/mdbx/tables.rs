//! The one list of the MDBX tables of `chain.mdbx` with the type of each key and value and the
//! codec that writes them (addendum A6). The table names are `xone_db::mdbx::T`; this
//! file says what is in a row. A table that is added to `T` and not listed here, or listed twice,
//! fails `the_list_has_every_table_once_and_matches_the_database`.
//!
//! Pinned byte vectors of every public stored codec live in `codec.rs` (`stored_encodings_match_the_pinned_vectors`).
//! A change of encoding fails that test.

use xone_db::mdbx::T;

/// One table: `key` and `value` name the types, `codec` the function or rule that encodes them.
#[derive(Debug, Clone, Copy)]
pub struct Table {
    pub t: T,
    pub key: &'static str,
    pub value: &'static str,
    pub codec: &'static str,
}

const fn row(t: T, key: &'static str, value: &'static str, codec: &'static str) -> Table {
    Table {
        t,
        key,
        value,
        codec,
    }
}

/// Every table, in the order of [`T::ALL`].
pub const TABLES: [Table; 36] = [
    row(
        T::Meta,
        "ascii name",
        "bytes (gen u64 LE, manifest 257 B, others)",
        "mdbx::meta_rows",
    ),
    row(
        T::CanonicalHeaders,
        "block u64 BE",
        "block hash B256",
        "raw",
    ),
    row(T::HeaderNumbers, "block hash B256", "block u64 BE", "raw"),
    row(
        T::SegIdx,
        "segment u8 || block u64 BE",
        "frame start offset u64 LE",
        "raw",
    ),
    row(
        T::PlainAccounts,
        "address 20 B",
        "account RLP (schema 1 only)",
        "Account RLP",
    ),
    row(
        T::PlainStorage,
        "address || slot (52 B)",
        "value 32 B (schema 1 only)",
        "raw",
    ),
    row(
        T::Bytecodes,
        "code hash B256",
        "code bytes or compressed record",
        "coderec::encode / decode (legacy bare code still reads)",
    ),
    row(
        T::CodeAnalysis,
        "code hash B256",
        "versioned jumpdest analysis (V2: padded length + bitmap); no longer read or written, kept so old datadirs open",
        "none (rows from older builds are ignored)",
    ),
    row(
        T::HashedAccounts,
        "keccak(address) B256",
        "account RLP with wide balance",
        "Account RLP",
    ),
    row(
        T::HashedStorages,
        "keccak(address) || keccak(slot) (64 B)",
        "value 32 B BE",
        "raw",
    ),
    row(
        T::Preimages,
        "hash B256",
        "address 20 B or slot 32 B",
        "raw",
    ),
    row(
        T::AccountChangeSets,
        "block u64 BE || keccak(address)",
        "0, or 1 || prior account RLP",
        "Account RLP",
    ),
    row(
        crate::mdbx::slotcs::TABLE,
        "block u64 BE || keccak(address) || keccak(slot)",
        "prior value, compact U256 (legacy 32-byte BE still reads)",
        "codec::enc_slot_value",
    ),
    row(
        T::BlockDiffs,
        "block u64 BE",
        "state diff",
        "codec::enc_diff (legacy enc_diff_v1 still reads)",
    ),
    row(
        T::Aux,
        "block u64 BE",
        "executor rows of the block (Record::aux)",
        "opaque bytes of the executor",
    ),
    row(
        T::SideBlocks,
        "block hash B256",
        "record: header, body, receipts, diff, aux",
        "codec::enc_record",
    ),
    row(
        T::Stateless,
        "block hash B256",
        "block stored without parent state",
        "codec::enc_block",
    ),
    row(
        T::ConsensusEpoch,
        "epoch switch block u64 BE",
        "epoch switch row",
        "xone-node services::hist::switch_row",
    ),
    row(
        T::ConsensusSnapshot,
        "block u64 BE",
        "consensus snapshot row",
        "services::core (snapshot row)",
    ),
    row(
        T::Stages,
        "stage name (ascii)",
        "checkpoint block u64 BE",
        "raw",
    ),
    row(
        T::StagedHeaders,
        "block u64 BE",
        "header RLP",
        "codec::header_rlp",
    ),
    row(
        T::StagedBodies,
        "block u64 BE",
        "body RLP",
        "codec::body_rlp",
    ),
    row(
        T::TxLookup,
        "transaction hash B256",
        "block u64 BE || index u32 BE",
        "raw",
    ),
    row(
        T::TrieNodes,
        "0 || nibbles, or 1 || keccak(address) || nibbles (one byte per nibble)",
        "node RLP",
        "raw",
    ),
    row(
        T::SnapProgress,
        "'p', or 1 || keccak(address)",
        "pivot root and cursors, or the storage cursor",
        "snapstate::enc_progress",
    ),
    row(
        T::AccountHistory,
        "keccak(address) || block u64 BE",
        "prior account row (as AccountChangeSets)",
        "Account RLP",
    ),
    row(
        T::StorageHistory,
        "keccak(address) || keccak(slot) || block u64 BE",
        "prior value, compact U256 (legacy 32-byte BE still reads)",
        "codec::enc_slot_value",
    ),
    row(
        T::TotalDifficulty,
        "block u64 BE",
        "total difficulty U256 BE, no leading zeros",
        "raw",
    ),
    row(
        T::LogIndex,
        "0 || address(20) || block u64 BE, or 1 || topic(32) || block u64 BE",
        "1",
        "raw",
    ),
    row(
        T::SelectiveReceipts,
        "block u64 BE || index u32 BE",
        "0xff || block hash(32) || tx hash(32) || log offset u64 BE || receipt MarshalBinary; or a bare receipt (old format)",
        "raw",
    ),
    row(
        T::AccountHistIdx,
        "keccak(address) || last block u64 BE",
        "packed change heights, u64 BE each",
        "histidx::enc_shard / dec_shard",
    ),
    row(
        T::StorageHistIdx,
        "keccak(address) || keccak(slot) || last block u64 BE",
        "packed change heights, u64 BE each",
        "histidx::enc_shard / dec_shard",
    ),
    row(
        T::TxStateHist,
        "block u64 BE",
        "TXH1 || count u32 LE || repeated (len u32 LE || enc_diff)",
        "codec::enc_tx_state / dec_tx_state",
    ),
    row(
        T::BlockAccessLists,
        "block u64 BE || block hash",
        "the block access list, consensus RLP (EIP-7928); its keccak is the header's blockAccessListHash",
        "none (raw RLP)",
    ),
    row(
        T::Witnesses,
        "block u64 BE || block hash",
        "WIT1 || the JSON of debug_executionWitness for that block (state, codes, keys, headers, and xdpos on XDC chains)",
        "xone_rpc::exec_witness::to_json / from_json",
    ),
    row(
        T::Rewards,
        "paying block u64 BE",
        "block hash B256 || reward record JSON",
        "xone-node services::core (reward row)",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_list_has_every_table_once_and_matches_the_database() {
        assert_eq!(TABLES.len(), T::ALL.len());
        for (row, t) in TABLES.iter().zip(T::ALL) {
            assert_eq!(row.t, t, "the list follows T::ALL order");
            assert!(!row.key.is_empty() && !row.value.is_empty() && !row.codec.is_empty());
        }
        let names: Vec<_> = TABLES.iter().map(|r| r.t.name()).collect();
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), names.len(), "a table is listed once");
        // the tables of an opened database are the listed ones, no more, no fewer
        let dir = std::env::temp_dir().join(format!("xone-tables-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let env = xone_db::mdbx::Env::open(&dir, &names).unwrap();
        let rd = env.read().unwrap();
        for n in &names {
            rd.stat_in(n).unwrap_or_else(|e| panic!("{n}: {e}"));
        }
        assert!(rd.stat_in("NotListed").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
