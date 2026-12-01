# Hybrid signatures: interface and size impact

Groundwork only. Nothing here is active, and no consensus, wire or storage byte changes on XDC, Apothem or Ethereum.

## Interface

`xone_primitives::verify_hybrid` (in `crates/xone-primitives/src/crypto_hybrid.rs`) checks a `HybridSignature` (a classical secp256k1 signature and a PQ signature over the same digest) against a `HybridKey` (today's 20-byte address and the registered PQ public key).

- **Not active.** The caller passes the activation rule. The only rule in the crate is `never_active`, so every reserved id is refused with `CryptoError::Reserved` until the hard fork of the PQ fork activation plan defines one. `AlgorithmId::from_id` still refuses every reserved id.
- **AND rule.** Both parts must verify, so a hybrid signature is never weaker than ECDSA alone.
- **Domain binding.** The PQ part gets the `Domain` tag as its context string (FIPS 204 `ctx`).
- **No implementation.** No PQ code ships: a `PqVerifier` is supplied by the caller (a lab build now, a reviewed crate later).
- **Signature ids only.** ML-KEM-768 (`0x0005`) is key establishment and is never accepted as a signature id.

Encoding, all integers big-endian:

| Field | Bytes |
| --- | --- |
| version (`0x01`) | 1 |
| classical id (`0x0001`) | 2 |
| classical length (65) | 2 |
| classical `r s v` | 65 |
| PQ id | 2 |
| PQ length (exact FIPS size) | 4 |
| PQ signature | per id |

The decoder is strict. It refuses an unknown version, an inactive classical id, any length other than the FIPS one, an id that is not a reserved signature id, and trailing bytes.

## Size impact

These figures are pinned by `crates/xone-primitives/tests/pq_hybrid.rs::size_impact_of_a_hybrid_signature`. The PQ sizes are from FIPS 204 and FIPS 205 Table 2. The hybrid overhead over the PQ signature alone is 76 bytes: the classical signature plus the framing.

| | ECDSA today | Hybrid + ML-DSA-65 | Hybrid + ML-DSA-87 | Hybrid + SLH-DSA-SHA2-128s |
| --- | --- | --- | --- | --- |
| One signature | 65 B | 3,385 B (52.1x) | 4,703 B (72.4x) | 7,932 B (122.0x) |
| PQ public key registered per signer | none (recovered) | 1,952 B | 2,592 B | 32 B |
| 108-voter round (one vote each) | 7,020 B | 365,580 B | 507,924 B | 856,656 B |
| 21-signature parent QC per header | 1,365 B | 71,085 B | 98,763 B | 166,572 B |

At one header per 2 s, a 21-signature hybrid ML-DSA-65 QC adds about 3.07 GB a day of header growth. ECDSA today adds 59 MB. See the non-hybrid tables in [bandwidth-model.md](bandwidth-model.md), whose model this follows. Aggregation and a QC carried outside the header are the open design questions of the PQ hybrid handshake issue and the PQ masternode signatures issue. CPU per verify is in [lab-results-2026-11-11.md](lab-results-2026-11-11.md).
