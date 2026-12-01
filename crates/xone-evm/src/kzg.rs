//! EIP-4844 blob KZG checks via `c-kzg` and the official trusted setup.
//! Callers must use this only under Ethereum rules; XDC has no blob ecosystem.

use alloy_primitives::B256;
pub use c_kzg::CELLS_PER_EXT_BLOB;
use c_kzg::{Blob, Bytes48, Cell};
use sha2::{Digest, Sha256};

/// Same precompute as revm's point-evaluation precompile (`kzg_point_evaluation.rs`).
const PRECOMPUTE: u64 = 8;

/// Load the official trusted setup so the first cell/blob check is not charged
/// against Hive's 100 ms disconnect window.
pub fn warmup() {
    let _ = c_kzg::ethereum_kzg_settings(PRECOMPUTE);
}

/// [`warmup`] on its own thread, for node start under Ethereum rules. Loading the trusted setup
/// takes about 2.5 s of one core (more on a loaded host); without this the first blob transaction
/// pays it inside its `eth_sendRawTransaction` call, which can exceed a 5 s client timeout (Hive
/// rpc-compat `send-blob-tx`). A check that arrives during the load waits for it to finish.
pub fn warmup_in_background() -> Option<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("kzg-setup".into())
        .spawn(warmup)
        .map_err(|e| eprintln!("kzg: trusted setup loads on first use: {e}"))
        .ok()
}

const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum KzgError {
    #[error("blob sidecar length mismatch")]
    Length,
    #[error("invalid blob kzg proof")]
    Proof,
    #[error("kzg: {0}")]
    Backend(String),
}

/// Verify EIP-4844 blob proofs and that each commitment hashes to the matching versioned hash.
pub fn verify_blobs(
    blobs: &[Vec<u8>],
    commitments: &[Vec<u8>],
    proofs: &[Vec<u8>],
    versioned_hashes: &[B256],
) -> Result<(), KzgError> {
    // EIP-7594 (Osaka) sidecar version 1: CELLS_PER_EXT_BLOB cell proofs per blob.
    if !blobs.is_empty() && proofs.len() == blobs.len() * CELLS_PER_EXT_BLOB {
        return verify_blob_cell_proofs(blobs, commitments, proofs, versioned_hashes);
    }
    if blobs.len() != commitments.len()
        || blobs.len() != proofs.len()
        || blobs.len() != versioned_hashes.len()
    {
        return Err(KzgError::Length);
    }
    let settings = c_kzg::ethereum_kzg_settings(PRECOMPUTE);
    for (((blob, commitment), proof), want) in blobs
        .iter()
        .zip(commitments)
        .zip(proofs)
        .zip(versioned_hashes)
    {
        let blob = Blob::from_bytes(blob).map_err(|e| KzgError::Backend(e.to_string()))?;
        let c = Bytes48::from_bytes(commitment).map_err(|e| KzgError::Backend(e.to_string()))?;
        let p = Bytes48::from_bytes(proof).map_err(|e| KzgError::Backend(e.to_string()))?;
        let ok = settings
            .verify_blob_kzg_proof(&blob, &c, &p)
            .map_err(|e| KzgError::Backend(e.to_string()))?;
        if !ok {
            return Err(KzgError::Proof);
        }
        if versioned_hash(commitment) != *want {
            return Err(KzgError::Proof);
        }
    }
    Ok(())
}

/// Version-1 sidecar (geth `BlobTxSidecar.ValidateBlobs`, v1): all cell proofs in one batch.
fn verify_blob_cell_proofs(
    blobs: &[Vec<u8>],
    commitments: &[Vec<u8>],
    proofs: &[Vec<u8>],
    versioned_hashes: &[B256],
) -> Result<(), KzgError> {
    if blobs.len() != commitments.len() || blobs.len() != versioned_hashes.len() {
        return Err(KzgError::Length);
    }
    let be = |e: c_kzg::Error| KzgError::Backend(e.to_string());
    let settings = c_kzg::ethereum_kzg_settings(PRECOMPUTE);
    let (mut comms, mut idx, mut cells) = (vec![], vec![], vec![]);
    for ((blob, commitment), want) in blobs.iter().zip(commitments).zip(versioned_hashes) {
        if versioned_hash(commitment) != *want {
            return Err(KzgError::Proof);
        }
        let c = Bytes48::from_bytes(commitment).map_err(be)?;
        let blob = Blob::from_bytes(blob).map_err(be)?;
        for (i, cell) in settings
            .compute_cells(&blob)
            .map_err(be)?
            .iter()
            .enumerate()
        {
            comms.push(c);
            idx.push(u64::try_from(i).map_err(|_| KzgError::Length)?);
            cells.push(*cell);
        }
    }
    let proofs = proofs
        .iter()
        .map(|p| Bytes48::from_bytes(p).map_err(be))
        .collect::<Result<Vec<_>, _>>()?;
    let ok = settings.verify_cell_kzg_proof_batch(&comms, &idx, &cells, &proofs);
    ok.map_err(be)?.then_some(()).ok_or(KzgError::Proof)
}

/// Verify EIP-7594 cell proofs for one transaction (geth `txpool.ValidateCells`).
///
/// `cells` is blob-major and then custody-index order. `proofs` is the full
/// per-blob cell-proof vector (`CELLS_PER_EXT_BLOB` proofs per commitment).
pub fn verify_cells(
    cells: &[Vec<u8>],
    commitments: &[Vec<u8>],
    proofs: &[Vec<u8>],
    indices: &[u64],
) -> Result<(), KzgError> {
    if commitments.is_empty() || indices.is_empty() {
        return Err(KzgError::Length);
    }
    if cells.len() != commitments.len() * indices.len() {
        return Err(KzgError::Length);
    }
    if proofs.len() != commitments.len() * CELLS_PER_EXT_BLOB {
        return Err(KzgError::Length);
    }
    let settings = c_kzg::ethereum_kzg_settings(PRECOMPUTE);
    // Verify one cell at a time so a corrupt delivery can be rejected within
    // Hive's 100 ms disconnect window (a 128-cell batch is too slow here).
    let mut i = 0;
    for (b, commitment) in commitments.iter().enumerate() {
        let comm = Bytes48::from_bytes(commitment).map_err(|e| KzgError::Backend(e.to_string()))?;
        for &idx in indices {
            let pi = usize::try_from(idx).map_err(|_| KzgError::Length)?;
            if pi >= CELLS_PER_EXT_BLOB {
                return Err(KzgError::Length);
            }
            let cell = Cell::from_bytes(&cells[i]).map_err(|e| KzgError::Backend(e.to_string()))?;
            let proof = Bytes48::from_bytes(&proofs[b * CELLS_PER_EXT_BLOB + pi])
                .map_err(|e| KzgError::Backend(e.to_string()))?;
            let ok = settings
                .verify_cell_kzg_proof_batch(&[comm], &[idx], &[cell], &[proof])
                .map_err(|e| KzgError::Backend(e.to_string()))?;
            if !ok {
                return Err(KzgError::Proof);
            }
            i += 1;
        }
    }
    Ok(())
}

/// The order of the cells of a multi-blob `Cells` answer (eth/72, EIP-8070, which does not fix it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellOrder {
    /// All requested cells of blob 0, then of blob 1, ... (geth `GetBlobCells`).
    BlobMajor,
    /// Cell index 0 of every blob, then index 1, ... (seen from mainnet eth/72 peers).
    IndexMajor,
}

/// [`verify_cells`] in blob-major order, then, when that fails on a proof and there is more than
/// one blob, the same cells read in index-major order. Every cell is still checked against its
/// own proof, so only the layout is tolerated, never a bad cell.
pub fn verify_cells_any_order(
    cells: &[Vec<u8>],
    commitments: &[Vec<u8>],
    proofs: &[Vec<u8>],
    indices: &[u64],
) -> Result<CellOrder, KzgError> {
    match verify_cells(cells, commitments, proofs, indices) {
        Ok(()) => Ok(CellOrder::BlobMajor),
        Err(KzgError::Proof) if commitments.len() > 1 => {
            let (nb, ni) = (commitments.len(), indices.len());
            let blob_major: Vec<Vec<u8>> = (0..nb)
                .flat_map(|b| (0..ni).map(move |k| k * nb + b))
                .map(|i| cells[i].clone())
                .collect();
            verify_cells(&blob_major, commitments, proofs, indices)?;
            Ok(CellOrder::IndexMajor)
        }
        Err(e) => Err(e),
    }
}

/// The `CELLS_PER_EXT_BLOB` EIP-7594 cells of one blob, in index order (no proofs: a v1 sidecar
/// already carries them). Feeds `engine_getBlobsV4`.
pub fn compute_cells(blob: &[u8]) -> Result<Vec<Vec<u8>>, KzgError> {
    let blob = Blob::from_bytes(blob).map_err(|e| KzgError::Backend(e.to_string()))?;
    let settings = c_kzg::ethereum_kzg_settings(PRECOMPUTE);
    let cells = settings
        .compute_cells(&blob)
        .map_err(|e| KzgError::Backend(e.to_string()))?;
    Ok(cells.iter().map(|c| c.to_bytes().to_vec()).collect())
}

/// The `CELLS_PER_EXT_BLOB` EIP-7594 cell proofs of one blob, in cell order (geth `ToV1`).
pub fn compute_cell_proofs(blob: &[u8]) -> Result<Vec<Vec<u8>>, KzgError> {
    let blob = Blob::from_bytes(blob).map_err(|e| KzgError::Backend(e.to_string()))?;
    let (_, proofs) = c_kzg::ethereum_kzg_settings(PRECOMPUTE)
        .compute_cells_and_kzg_proofs(&blob)
        .map_err(|e| KzgError::Backend(e.to_string()))?;
    Ok(proofs.iter().map(|p| p.to_bytes().to_vec()).collect())
}

/// EIP-4844 versioned hash of a KZG commitment (`sha256(commitment)` with version byte 0x01).
pub fn versioned_hash(commitment: &[u8]) -> B256 {
    let mut hash: [u8; 32] = Sha256::digest(commitment).into();
    hash[0] = VERSIONED_HASH_VERSION_KZG;
    B256::from(hash)
}

#[cfg(test)]
mod tests {
    use super::*;
    use c_kzg::{Blob, BYTES_PER_BLOB};

    #[test]
    fn background_warmup_loads_the_setup_used_by_checks() {
        let h = warmup_in_background().expect("spawn");
        h.join().expect("warmup thread");
        let t = std::time::Instant::now();
        let _ = c_kzg::ethereum_kzg_settings(PRECOMPUTE);
        assert!(t.elapsed() < std::time::Duration::from_millis(50));
    }

    #[test]
    fn a_check_during_the_background_load_waits_and_gets_the_same_result() {
        // a blob check that starts while the warm-up thread is still loading must block on the
        // same OnceLock and then verify normally, not see a half-built setup or fail
        let h = warmup_in_background().expect("spawn");
        let checks: Vec<_> = (0..4)
            .map(|_| {
                std::thread::spawn(|| {
                    let blob = Blob::new([0u8; BYTES_PER_BLOB]);
                    let s = c_kzg::ethereum_kzg_settings(PRECOMPUTE);
                    let c = s.blob_to_kzg_commitment(&blob).expect("commit");
                    let p = s
                        .compute_blob_kzg_proof(&blob, &c.to_bytes())
                        .expect("prove");
                    s.verify_blob_kzg_proof(&blob, &c.to_bytes(), &p.to_bytes())
                        .expect("verify")
                })
            })
            .collect();
        h.join().expect("warmup thread");
        for c in checks {
            assert!(c.join().expect("check thread"));
        }
    }

    #[test]
    fn version_1_sidecar_cell_proofs_verify() {
        let settings = c_kzg::ethereum_kzg_settings(PRECOMPUTE);
        // field element k is k (big-endian), so no two cells share a proof
        let mut raw = [0u8; BYTES_PER_BLOB];
        for (k, fe) in raw.chunks_mut(32).enumerate() {
            fe[30..].copy_from_slice(&u16::try_from(k).unwrap().to_be_bytes());
        }
        let blob = Blob::new(raw);
        let c = settings
            .blob_to_kzg_commitment(&blob)
            .unwrap()
            .to_bytes()
            .to_vec();
        let (_, proofs) = settings.compute_cells_and_kzg_proofs(&blob).unwrap();
        let mut proofs: Vec<Vec<u8>> = proofs.iter().map(|p| p.to_bytes().to_vec()).collect();
        let (blobs, hashes) = (vec![blob.to_vec()], vec![versioned_hash(&c)]);
        let cs = std::slice::from_ref(&c);
        verify_blobs(&blobs, cs, &proofs, &hashes).unwrap();
        proofs.swap(0, 1);
        assert_eq!(
            verify_blobs(&blobs, cs, &proofs, &hashes),
            Err(KzgError::Proof)
        );
    }

    #[test]
    fn computed_cells_verify_against_the_proofs() {
        let settings = c_kzg::ethereum_kzg_settings(PRECOMPUTE);
        let blob = Blob::new([3u8; BYTES_PER_BLOB]);
        let comm = settings
            .blob_to_kzg_commitment(&blob)
            .unwrap()
            .to_bytes()
            .to_vec();
        let (_, proofs) = settings.compute_cells_and_kzg_proofs(&blob).unwrap();
        let proofs: Vec<Vec<u8>> = proofs.iter().map(|p| p.to_bytes().to_vec()).collect();
        let cells = compute_cells(blob.as_ref()).unwrap();
        assert_eq!(cells.len(), CELLS_PER_EXT_BLOB);
        let idx = [0u64, 5, 127];
        let pick: Vec<Vec<u8>> = idx
            .iter()
            .map(|&i| cells[usize::try_from(i).unwrap()].clone())
            .collect();
        verify_cells(&pick, &[comm], &proofs, &idx).unwrap();
        assert!(compute_cells(&[0u8; 7]).is_err());
    }

    #[test]
    fn cells_of_two_blobs_verify_in_either_order_but_not_corrupt() {
        let settings = c_kzg::ethereum_kzg_settings(PRECOMPUTE);
        let (mut comms, mut proofs, mut all) = (Vec::new(), Vec::new(), Vec::new());
        for fill in [2u8, 4] {
            let blob = Blob::new([fill; BYTES_PER_BLOB]);
            comms.push(
                settings
                    .blob_to_kzg_commitment(&blob)
                    .unwrap()
                    .to_bytes()
                    .to_vec(),
            );
            let (cells, ps) = settings.compute_cells_and_kzg_proofs(&blob).unwrap();
            proofs.extend(ps.iter().map(|p| p.to_bytes().to_vec()));
            all.push(
                cells
                    .iter()
                    .map(|c| c.to_bytes().to_vec())
                    .collect::<Vec<_>>(),
            );
        }
        let idx = [1u64, 9, 64];
        let at = |b: usize, i: u64| all[b][usize::try_from(i).unwrap()].clone();
        let blob_major: Vec<Vec<u8>> = (0..2)
            .flat_map(|b| idx.iter().map(move |&i| (b, i)))
            .map(|(b, i)| at(b, i))
            .collect();
        let index_major: Vec<Vec<u8>> = idx
            .iter()
            .flat_map(|&i| (0..2).map(move |b| (b, i)))
            .map(|(b, i)| at(b, i))
            .collect();
        assert_eq!(
            verify_cells_any_order(&blob_major, &comms, &proofs, &idx),
            Ok(CellOrder::BlobMajor)
        );
        assert_eq!(
            verify_cells_any_order(&index_major, &comms, &proofs, &idx),
            Ok(CellOrder::IndexMajor)
        );
        let mut bad = index_major;
        bad[3][40] ^= 0x01;
        assert!(verify_cells_any_order(&bad, &comms, &proofs, &idx).is_err());
    }

    #[test]
    fn corrupt_cell_is_rejected() {
        let settings = c_kzg::ethereum_kzg_settings(PRECOMPUTE);
        let blob = Blob::new([1u8; BYTES_PER_BLOB]);
        let commitment = settings.blob_to_kzg_commitment(&blob).unwrap();
        let (cells, proofs) = settings.compute_cells_and_kzg_proofs(&blob).unwrap();
        let comm_bytes = commitment.to_bytes().to_vec();
        let proof_bytes: Vec<Vec<u8>> = proofs.iter().map(|p| p.to_bytes().to_vec()).collect();
        let cell_bytes: Vec<Vec<u8>> = cells.iter().map(|c| c.to_bytes().to_vec()).collect();
        let indices: Vec<u64> = (0..u64::try_from(CELLS_PER_EXT_BLOB).unwrap()).collect();
        verify_cells(
            &cell_bytes,
            std::slice::from_ref(&comm_bytes),
            &proof_bytes,
            &indices,
        )
        .unwrap();
        let mut bad = cell_bytes;
        bad[0][31] ^= 0x01;
        let err = verify_cells(&bad, &[comm_bytes], &proof_bytes, &indices).unwrap_err();
        assert!(
            matches!(err, KzgError::Proof | KzgError::Backend(_)),
            "{err:?}"
        );
    }
}
