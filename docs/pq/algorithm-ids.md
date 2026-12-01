# Algorithm ids and domain tags

`xone_primitives::crypto::AlgorithmId` is a stable `u16`. Nothing on the wire or in consensus carries it yet. Only `1` is active.

| Id | Scheme | Status | Source |
|---|---|---|---|
| `0` | none | invalid | |
| `1` | secp256k1 ECDSA, recoverable, over a Keccak-256 digest | **active** (all XDC signatures today) | SEC 2; geth `crypto.Ecrecover` |
| `2` | ML-DSA-65 | reserved, refused (`CryptoError::Reserved`) | FIPS 204, security category 3; NIST IR 8547 Table 3 |
| `3` | ML-DSA-87 | reserved, refused | FIPS 204, category 5; IR 8547 Table 3 |
| `4` | SLH-DSA-SHA2-128s | reserved, refused | FIPS 205, category 1; IR 8547 Table 3 |
| `5` | ML-KEM-768 | reserved, refused (key establishment, for the hybrid RLPx handshake in the PQ hybrid handshake issue) | FIPS 203, category 3; IR 8547 Table 5 |
| `6..=0xEFFF` | unassigned | refused (`UnknownAlgorithm`) | |
| `0xF000..=0xFFFF` | lab, test builds only | refused (`Experimental`) | `labs/pq` |

Rules:
- A verifier takes the algorithm from the tag on `Signature` and `PublicKey`, never from the byte length. A 3,309-byte payload is not ML-DSA-65 by length alone.
- `Verifier::recover` is for recoverable schemes only, which today means secp256k1. `Verifier::verify(domain, digest, key, sig)` is the path for non-recoverable schemes: it checks against a key that is already registered. For secp256k1 the key is the 20-byte address, and `verify` is `ecrecover` plus an address comparison, so no secp256k1 byte changes.
- `Domain::tag()` gives each signature use a unique ASCII tag of at most 255 bytes, ready to be the FIPS 204 context string. secp256k1 ignores it.
- An id moves from reserved to active only with a hard fork. Until then `AlgorithmId::from_id` refuses it in every build.

## Hash-choice review (2026-11-27)

Each reserved id was checked against Ethereum PQAI #1 ([standards.md](standards.md) section 9), which recommends the Keccak-f[1600] family and warns that SHA2-256 needs extra care.

| Id | Hash inside | Finding |
|---|---|---|
| `1` | Keccak-256 digest | aligned |
| `2`, `3` ML-DSA-65/87 | SHAKE128/SHAKE256 (FIPS 204) | aligned |
| `4` SLH-DSA-SHA2-128s | SHA2-256 with HMAC and MGF1 (FIPS 205 section 11.2) | **not aligned**. Recommend `SLH-DSA-SHAKE-128s` (FIPS 205 section 11.1). It has the same sizes (32 B public key, 7,856 B signature, category 1), and the cost lab (`lab-results-2026-11-11.md`) measured exactly it |
| `5` ML-KEM-768 | SHA3-256, SHA3-512, SHAKE (FIPS 203) | aligned with the Keccak family (SHA3 padding) |

Nothing is on the wire and every reserved id is refused, so the change costs nothing before a fork. The name string for `0x0004` in `xone_primitives::crypto` stays as it is in this review, because the leanXMSS aggregated-QC option issue changes no shipping crate. Renaming it to SHAKE is a separate one-line change, to be made before any activation.
