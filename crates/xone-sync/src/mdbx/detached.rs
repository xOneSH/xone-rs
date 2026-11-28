//! #2298: a snapshot export source that holds no chain lock.
//!
//! [`StoreReader::detached_export`] opens one MDBX read transaction and keeps it for the whole
//! export, so the export sees one consistent version of the tables while the node keeps committing
//! (MDBX readers never block the writer). The head is read from the manifest row of that same
//! transaction. On a disk-state store the state of the anchor comes from the flat tables and the
//! change sets ([`history`]); on a memory-state store the caller copies the anchor's rows under the
//! chain lock first (a short hold) and passes them in. Headers, bodies and receipts of canonical
//! blocks below a committed anchor do not change, so they are read through the reader's segments.

use alloy_primitives::{Bytes, B256, U256};
use xone_consensus::verify::Body;
use xone_db::{mdbx::Rd, segments::SegDir, MANIFEST_KEY};
use xone_primitives::Header;
use xone_state::{Account, Missing};

use super::{history, StoreReader, T};
use crate::bootstrap::export::Source;
use crate::store::{StateRows, StoreError};

/// See the module docs. Built by [`StoreReader::detached_export`].
pub struct DetachedExport<'r, D: SegDir> {
    reader: &'r StoreReader<D>,
    rd: Rd<'r>,
    head: (u64, B256),
    rows: Option<StateRows>,
}

impl<D: SegDir> StoreReader<D> {
    /// A detached export source. `rows`: the anchor's state rows for a memory-state store (any
    /// order); `None` reads the state from the tables (disk state).
    pub fn detached_export(
        &self,
        rows: Option<StateRows>,
    ) -> Result<DetachedExport<'_, D>, StoreError> {
        let rd = self
            .env
            .read()
            .map_err(|e| StoreError::Damaged(e.to_string()))?;
        let m = rd
            .get(T::Meta, MANIFEST_KEY)
            .map_err(|e| StoreError::Damaged(e.to_string()))?
            .and_then(|b| xone_db::Manifest::decode(&b).ok())
            .ok_or_else(|| StoreError::Damaged("no manifest row".into()))?;
        let rows = rows.map(|mut r| {
            r.accounts.sort_unstable_by_key(|(h, _)| *h);
            r.storage.sort_unstable_by_key(|(a, k, _)| (*a, *k));
            r
        });
        Ok(DetachedExport {
            reader: self,
            rd,
            head: (m.head_number, m.head_hash),
            rows,
        })
    }
}

impl<D: SegDir> DetachedExport<'_, D> {
    fn number(&self, hash: B256) -> Result<u64, Missing> {
        self.reader
            .number(hash)
            .ok()
            .flatten()
            .ok_or(Missing::Block(hash))
    }
}

fn read_failed(_: StoreError) -> Missing {
    Missing::ReadFailed
}

impl<D: SegDir> Source for DetachedExport<'_, D> {
    fn head(&self) -> (u64, B256) {
        self.head
    }

    fn canonical_hash(&self, number: u64) -> Option<B256> {
        self.reader.hash(number).ok().flatten()
    }

    fn header(&self, hash: B256) -> Option<Header> {
        let n = self.number(hash).ok()?;
        self.reader.header(n).ok().flatten()
    }

    fn body_receipts(&self, hash: B256) -> Option<(Body, Vec<Bytes>)> {
        let n = self.number(hash).ok()?;
        let body = self.reader.body(n, hash).ok().flatten()?;
        let receipts = self.reader.receipts(n, hash).ok().flatten()?;
        Some((body, receipts))
    }

    fn state_root_of_block(&self, hash: B256) -> Result<B256, Missing> {
        if let Some(r) = &self.rows {
            return Ok(xone_state::trie::root_of_sorted_rows(
                &r.accounts,
                &r.storage,
            ));
        }
        let n = self.number(hash)?;
        history::root_of_block(&self.rd, n, self.head.0).map_err(read_failed)
    }

    fn preimage(&self, hash: B256) -> Option<Bytes> {
        self.rd
            .get(T::Preimages, hash.as_slice())
            .ok()?
            .map(Bytes::from)
    }

    fn code(&self, hash: B256) -> Option<Bytes> {
        self.reader.code(hash).ok().flatten()
    }

    fn walk_hashed_accounts(
        &self,
        hash: B256,
        on_account: &mut dyn FnMut(B256, Account),
    ) -> Result<(), Missing> {
        if let Some(r) = &self.rows {
            for (h, a) in &r.accounts {
                on_account(*h, a.clone());
            }
            return Ok(());
        }
        let n = self.number(hash)?;
        history::walk_accounts_at(&self.rd, n, self.head.0, on_account).map_err(read_failed)
    }

    fn walk_hashed_slots(
        &self,
        hash: B256,
        on_slot: &mut dyn FnMut(B256, B256, U256),
    ) -> Result<(), Missing> {
        if let Some(r) = &self.rows {
            for (a, k, v) in &r.storage {
                on_slot(*a, *k, *v);
            }
            return Ok(());
        }
        let n = self.number(hash)?;
        history::walk_slots_at(&self.rd, n, self.head.0, on_slot).map_err(read_failed)
    }
}
