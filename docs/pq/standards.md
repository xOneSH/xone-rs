# PQ standards pins

Work item: the PQ standards register and cost lab issue, post-quantum track A. Research only. No activation, no security claim implied. Selecting a scheme for the protocol is a non-goal.

Wording rule. The NIST algorithms below are called "post-quantum" and are described only under stated assumptions, never as a guarantee. NIST itself says ML-KEM "is believed to be secure, even against adversaries who possess a quantum computer" [S1]. A FIPS algorithm name is not a validated module (see section 7).

Access date for every NIST page and file in this document: **2026-11-11**. Every PDF and spreadsheet was downloaded on that date and its SHA-256 is in section 9. Re-check each page whenever the pin is used. The errata spreadsheets say they list potential updates, not official changes.

## 1. Pin table

| Standard | Revision pinned | Status at access | Errata and notices at access | Parameter sets |
|---|---|---|---|---|
| FIPS 203, ML-KEM [S1] | Final, published 2024-08-13 (draft 2023-08-24) | Final. No revision after 2024-08-13 | Planning note dated 2025-11-17: an issue "will be corrected in a future update/revision". Errata spreadsheet: 2 entries (section 2) | ML-KEM-512, -768, -1024 |
| FIPS 204, ML-DSA [S2] | Final, published 2024-08-13 (draft 2023-08-24) | Final. No revision after 2024-08-13 | Planning note dated 2026-07-31: "several minor issues that will be corrected in a future update/revision". A note of 2025-01-31 points to the PQC FIPS FAQ. Errata spreadsheet (last updated 2026-07-31): 12 entries (section 2) | ML-DSA-44, -65, -87 |
| FIPS 205, SLH-DSA [S3] | Final, published 2024-08-13 (draft 2023-08-24) | Final. No revision after 2024-08-13 | None on the page: no planning note, no errata link. Related: SP 800-230 initial public draft (section 4) | 12 sets: SHA2 and SHAKE at 128, 192, 256 bits, each s and f |
| SP 800-208, LMS/HSS and XMSS/XMSS^MT [S4] | Final, published October 2020 (final 2020-10-29, draft 2019-12-11) | Final | None on the page | LMS, HSS, XMSS, XMSS^MT (stateful). Only needed if stateful signatures are considered for release signing |
| NIST IR 8547, transition [S5] | Final, published October 2026 (final 2026-10-27, draft 2024-11-12) | Final | None on the page | Not a scheme standard. Timeline in section 6 |

Pin rule. A document that names a standard says "FIPS 204 (2024-08-13), errata as of 2026-11-11" and cites this file. Changing a pin needs a new access date and a re-read of the errata.

## 2. Errata status (checked, not copied)

The counts in `threat-model.md` were re-checked by downloading both spreadsheets and reading every row. They are correct. Dates below are Excel serial dates converted to ISO.

**FIPS 203: 2 entries.** The sheet says corrections "DO NOT introduce new technical requirements" and "ARE NOT official changes".

| Identified | Location | Issue (short) |
|---|---|---|
| 2025-03-31 | Appendix A | Algorithms 9 and 10 use zeta for i = 1..127. Appendix A also lists the value 1 (i = 0). A clarifying sentence will be added |
| 2025-10-17 | Section 5.3, Algorithm 15, line 7 | Comment says "decode plaintext m from polynomial v". `v` is not used. It will read `w` |

**FIPS 204: 12 entries**, identified 2024-09-20 to 2026-07-31. Same wording about official changes.

| Identified | Location | Issue (short) |
|---|---|---|
| 2024-09-20 | Sec. 2.5, 7.5 | NTT text evaluates the polynomial `w` twice. It should be once |
| 2024-10-17 | Sec. 6.2, 6.3 | `M` should read `M'` (message after the context prefix) in two sentences |
| 2025-12-02 | Various | Broken intra-document links |
| 2025-12-02 | Sec. 2 | `AES` defined, never used. Some vectors not bold |
| 2025-12-02 | Sec. 3 | Footnote 2 notation. In Sec. 3.3 `c~` should be `mu \|\| w1`, as in the algorithms |
| 2025-12-02 | Sec. 5 | Algorithms 1, 2, 4 use "NULL" for RNG failure. Will be the bottom symbol |
| 2025-12-02 | Sec. 6 | "polynomial" should be "polynomial vector" in places. Pseudocode to use Power2Round |
| 2025-12-02 | Sec. 7 | Text above Algorithm 28 names the wrong callers of `w1Encode` |
| 2025-12-02 | App. A | Montgomery reduction text differs from the reference implementation. Appendix A will be rewritten to match it |
| 2026-02-23 | Sec. 5.3, Algorithm 3, step 2 | Return "false" instead of the error symbol |
| 2026-02-27 | Sec. 7.4, Algorithm 40 (`UseHint`) | Output bound should be `0 <= r1 <= (q-1)/(2 gamma2) - 1` |
| 2026-07-31 | Sec. 4, App. C | Repetition counts in Table 1 are not exact. They will read 4.36, 5.14 and 3.91 (now 4.25, 5.1, 3.85). The limit on loop iterations is also affected |

Consequence for this lab. The entries correct text and tables. None changes a public-key size or a signature size. The lab checks sizes from the libraries against Table 2 (section 3). The lab runs NIST ACVP sample vectors for ML-DSA, ML-KEM and SLH-DSA (`kat-sources.md`). It makes no claim that a library follows the errata. Each library's own vector statement is in `implementations.md`.

**FIPS 205: none.** The page lists two history entries (draft 2023-08-24, final 2024-08-13) and no notice.

**SP 800-208: none** on the page at access.

## 3. Parameter sets and sizes

Sizes are in bytes. All are from the FIPS PDFs read on 2026-11-11 (page numbers are PDF pages).

### ML-DSA (FIPS 204, Table 1 and Table 2, PDF pages 25-26)

| Set | Category | (k, l) | eta | tau | gamma1 | gamma2 | omega | Private key | Public key | Signature |
|---|---|---|---|---|---|---|---|---|---|---|
| ML-DSA-44 | 2 | (4,4) | 2 | 39 | 2^17 | (q-1)/88 | 80 | 2,560 | 1,312 | 2,420 |
| ML-DSA-65 | 3 | (6,5) | 4 | 49 | 2^19 | (q-1)/32 | 55 | 4,032 | 1,952 | 3,309 |
| ML-DSA-87 | 5 | (8,7) | 2 | 60 | 2^19 | (q-1)/32 | 75 | 4,896 | 2,592 | 4,627 |

q = 8,380,417 for all sets. Signing is a rejection loop; the expected repetitions in Table 1 are 4.25, 5.1 and 3.85 (to be 4.36, 5.14, 3.91 per the errata). So signing time varies by design. Signing takes a context string of at most 255 bytes. The seed `xi` (32 bytes) may be stored in place of the expanded private key: the NIST PQC FIPS FAQ (last revised 2026-06-16) allows this [S6]. IR 8547 Table 3 notes that ML-DSA-44 drops to category 1 if the approved RBG has less than 192 bits of security [S5].

### SLH-DSA (FIPS 205, Table 2, PDF page 53)

| Set (SHA2 or SHAKE) | Category | n | h | d | Public key | Signature |
|---|---|---|---|---|---|---|
| 128s | 1 | 16 | 63 | 7 | 32 | 7,856 |
| 128f | 1 | 16 | 66 | 22 | 32 | 17,088 |
| 192s | 3 | 24 | 63 | 7 | 48 | 16,224 |
| 192f | 3 | 24 | 66 | 22 | 48 | 35,664 |
| 256s | 5 | 32 | 64 | 8 | 64 | 29,792 |
| 256f | 5 | 32 | 68 | 17 | 64 | 49,856 |

Private key is 4n bytes. Each set is designed for at most 2^64 signatures per key. "s" means small signature and slow signing. "f" means fast signing and larger signature. SLH-DSA is stateless: no signature counter has to survive a restore. FIPS 205 is based on SPHINCS+ and "contains several minor modifications compared to Version 3" of the submission; Appendix A (PDF p. 61) lists them. A library that ships the submission variants (see `implementations.md`, R9 and R10) is not shown to implement FIPS 205.

#### SLH-DSA set rationale, one row per role

Our only reserved SLH-DSA set is id `4`, SLH-DSA-SHA2-128s (category 1). The docs name it, or the 128-bit level, in four roles. Statements of outside bodies are theirs and are not verified by us; read 2026-12-06 (sources S11 to S14 in section 10). The CNSA 2.0 and ASD ISM columns come from secondary reads on 2026-12-07 (S15, S16 in section 10). Sizes are from FIPS 205 Table 2 (above). "Arithmetic" means computed from those sizes.

| Role | Set and id | Category, signature | ECCG ACM v3.0 | BSI TR-02102-1 (2026-01) | Dutch handbook, 2nd ed. | NIST IR 8547 | CNSA 2.0 (NSA, Ver. 1.0, May 2025; not verified by us) | ASD ISM (reported; not verified by us) |
|---|---|---|---|---|---|---|---|---|
| Account default | none: the default is ML-DSA-65, id `2` ([pq-tx-type.md](pq-tx-type.md) section 5) | 3, 3,309 B | Section 5.2 Note 57 recommends "the highest possible standardised parameter size, either ML-DSA-87 or ML-DSA-65"; ML-DSA-65 is inside it | not verified by us (no ML-DSA-65 level statement taken from it) | Table 4.2: ML-DSA-65 "Acceptable", ML-DSA-87 "Recommended" | Table 3: category 3 | ML-DSA-87 is the only general signature row (reported). **Id 2 is outside it.** | ML-DSA-87 preferred (reported) |
| Cold accounts | SLH-DSA-SHA2-128s, id `4` | 1, 7,856 B | Section 5.2 Note 53: only FIPS 205 Table 2 sets at levels 3 and 5 are agreed. **Id 4 is outside it.** | Section 5.3.4.1, Table 5.6: sets of categories 3 and 5, hedged. **Id 4 is outside it.** | Section 4.2.1: "we consider security level 1 an acceptable instantiation of SLH-DSA" (Table 4.2: 128-bit sets "Acceptable") | Table 3: category 1 | SLH-DSA is not listed (reported). **Id 4 is outside it.** | ML-DSA-87 preferred (reported); no SLH-DSA statement seen |
| Release signing | SLH-DSA-SHA2-128s, id `4` ([proposals/bridges-release-signing.md](proposals/bridges-release-signing.md) section 3.1) | 1, 7,856 B | same as cold accounts | same as cold accounts | same as cold accounts | Table 3: category 1 | SLH-DSA is not listed (reported). **Id 4 is outside it.** | ML-DSA-87 preferred (reported); no SLH-DSA statement seen |
| Fallback if ML-DSA-65 is withdrawn (11.2 step 1, 11.3) | SLH-DSA-SHA2-128s, id `4` | 1, 7,856 B; the account default would move from category 3 to category 1 | same as cold accounts | same as cold accounts | same as cold accounts | Table 3: category 1 | SLH-DSA is not listed (reported). **Id 4 is outside it.** | ML-DSA-87 preferred (reported); no SLH-DSA statement seen |

SLH-DSA-SHAKE-192s is the category-3 set in FIPS 205 Table 2: signature 16,224 B, public key 48 B. Its signature is 8,368 B larger than 128s (arithmetic). It has no id: it is unreserved. Raw lab numbers for 192s are in [lab-results-2026-12-07-slh-dsa-192s.md](lab-results-2026-12-07-slh-dsa-192s.md); they are not a performance claim.

Scope. The ECCG document is guidance for the EUCC certification scheme. We know of no EUCC obligation for xOneRS, so this is a profile comparison. It reports the published categories of each set and makes no strength assessment of any set or of our construction.

#### Decision note: SLH-DSA level against ECCG Note 53

Decider: Anil. Decision recorded 2026-12-07 (delegated by the owner): **option B**.

- Option A (not taken): reserve an id for SLH-DSA-SHAKE-192s (category 3) for release signing and the fallback, and state whether cold accounts also move. Reserving an id needs Anil's written yes.
- Option B (taken): keep id `4` and record a deviation from ECCG ACM v3.0 Note 53 for id `4` in its cold-account role. Reserve no new id. Record the category 3 to category 1 drop for the release-signing and fallback roles (11.3). Name SLH-DSA-SHAKE-192s as the unreserved candidate if a category-3 hash-based set is wanted later.

Deviation text. Id `4` (SLH-DSA-SHA2-128s, category 1) is reserved, refused in every build, and used by no network or consensus byte. For cold accounts the reason is the one in [pq-tx-type.md](pq-tx-type.md) section 5: a hash-only assumption and a 32 B public key, for accounts that accept the 7.9 kB signature and slow signing. ECCG Note 53 and BSI Table 5.6 do not agree or recommend category 1 for SLH-DSA; the Dutch handbook calls it acceptable. A reviewer who follows ECCG or BSI should treat id `4` as outside their lists. No id changes status by this note.

CNSA 2.0 and ASD ISM deviations. The NSA PDF returned HTTP 403 and the ASD page timed out on 2026-12-07. We saw only secondary text, so each statement in those two columns is not verified by us. Neither profile binds xOneRS: we know of no obligation to follow either, so this is a profile comparison only. A reviewer who follows either profile should treat ids `2` and `4` as outside their lists.

- Account default, id `2` (ML-DSA-65): outside CNSA 2.0, which lists ML-DSA-87 (reported). The reason is the one in [pq-tx-type.md](pq-tx-type.md) section 5: the IR 8547 category-3 default with the smallest auth bytes of the three.
- Cold accounts, release signing and fallback, id `4` (SLH-DSA-SHA2-128s): outside CNSA 2.0, which does not list SLH-DSA (reported). The reason is the one above: a hash-only assumption and a 32 B public key, with no state to protect. CNSA 2.0 names LMS and XMSS for software signing (reported). We reject them for the state-reuse reason in section 5 of this file and in the "Not for releases" row of [bridges-release-signing.md](proposals/bridges-release-signing.md) section 3.1.

The CIRG statement logged in section 11.1 says to choose the highest security level each application can support. ML-DSA-87 (id `3`) is reserved. The default stays id `2`. A change of default needs the owner's written yes (section 11).

### ML-KEM (FIPS 203, Table 1 PDF page 24, Tables 2 and 3 PDF page 48)

| Set | Category | k | Encapsulation key | Decapsulation key | Ciphertext | Shared secret | Decapsulation failure rate |
|---|---|---|---|---|---|---|---|
| ML-KEM-512 | 1 | 2 | 800 | 1,632 | 768 | 32 | 2^-138.8 |
| ML-KEM-768 | 3 | 3 | 1,184 | 2,400 | 1,088 | 32 | 2^-164.8 |
| ML-KEM-1024 | 5 | 4 | 1,568 | 3,168 | 1,568 | 32 | 2^-174.8 |

ML-KEM is a key-encapsulation mechanism. It does not sign and does not authenticate a peer. IR 8547 Table 5 says NIST recommends ML-KEM-768 as the default set [S5]. It is not used in the lab: the lab measures signatures only.

## 4. SP 800-230 (draft), related to FIPS 205

NIST SP 800-230, "Additional SLH-DSA Parameter Sets for Limited-Signature Use Cases", initial public draft dated 2026-04-13 [S7]. Comments closed 2026-06-12; the page notes that the public comments are available (planning note 2026-07-01). It specifies six more parameter sets for categories 1, 3 and 5 with a limit of 2^24 signatures per key, "not approved for general-purpose use", aimed at software, firmware and certificate signing. It is a draft. It is not a pin for any use. It is listed because release signing may look at it.

## 5. SP 800-208: stateful hash-based signatures

Only for the case that a stateful scheme is considered for release or snapshot signing.

- The standard approves LMS and HSS, and XMSS and XMSS^MT. Published October 2020 [S4].
- Section 1.2 (PDF p. 10): an attacker who gets two signatures made with the same one-time key can forge signatures. The signer must "ensure that no individual OTS key is ever used to sign more than one message".
- Section 8.1 (PDF p. 37): implementations of key generation and signing "shall only be validated for use within hardware cryptographic modules" with FIPS 140-2 or 140-3 Level 3 or higher physical security. The module must not export private key material. Before it returns a signature it must increment the leaf index and store it in non-volatile storage [S4].
- Consequence. A software-only lab implementation of LMS or XMSS cannot be "SP 800-208 conformant". A datadir rollback or a restored backup of a signing host must never restore the leaf index (skill `xone-rs-durability-signer-gate`). No stateful scheme is benchmarked here.
- IR 8547 Table 3 lists LMS/HSS and XMSS/XMSS^MT at categories 3 (192-bit variants) and 5 [S5].

## 6. IR 8547 transition timeline

NIST IR 8547, "Transition to Post-Quantum Cryptography Standards", final, October 2026 (page: final 2026-10-27) [S5]. Section and table numbers are from the PDF.

| Item | Text in IR 8547 | Where |
|---|---|---|
| Quantum-vulnerable signatures | ECDSA and EdDSA (FIPS 186) and RSA: ECDSA at 112 bits or more classical strength, EdDSA at 128 bits or more, RSA at 112 bits or more. "Deprecated after 2030. Disallowed after 2035" | Table 2, PDF p. 22 |
| Quantum-vulnerable key establishment | Finite-field DH and MQV, elliptic-curve DH and MQV (SP 800-56A) at 112 bits or more: "Deprecated after 2030. Disallowed after 2035" | Table 4, PDF pp. 23-24 |
| Meaning | NIST "will deprecate quantum-vulnerable public-key cryptography after 2030 and disallow its use under NIST standards and guidelines after 2035". The window is for lower-risk systems. It does not change earlier federal deadlines | Section 4 intro, PDF p. 20 |
| Federal high-value and high-impact systems | Post-quantum key establishment by 2030-12-31 and digital signatures by 2031-12-31, under Executive Order 14412 and OMB Memorandum M-26-15 | Introduction and Section 4, PDF pp. 8 and 20 |
| Federal overall goal | National Security Memorandum 10: migration complete by 2035 | Section 4, PDF p. 20 |
| Approved PQ signatures | ML-DSA (FIPS 204), SLH-DSA (FIPS 205), LMS/HSS and XMSS/XMSS^MT (SP 800-208) | Table 3, PDF p. 23 |
| Approved PQ key establishment | ML-KEM (FIPS 203). HQC is selected, its FIPS is "under development" | Table 5, PDF p. 24 |
| Not yet a standard | A FIPS for a FALCON-derived signature is "under development" (not in Table 3) (decision: section 12) | PDF p. 11 |
| Hybrids | Hybrid solutions "may initially" be used. They add complexity. NIST "leaves the decision to each specific application" | Section 3.2, PDF pp. 17-18 |
| Security categories | 1: AES-128 key search. 2: collision search on SHA-256. 3: AES-192. 4: collision search on SHA3-384. 5: AES-256 | Table 1, PDF p. 22 |

The criteria for ending classical-only TLS sessions on our own endpoints are in [rpc-tls.md](../ops/rpc-tls.md#sunset-rule-for-classical-only-sessions).

Reading for XDC. These are NIST's dates for NIST standards and for federal systems. XDC is not bound by them. They tell when a deployed ECDSA-based product may stop being acceptable to NIST-following customers and auditors. They set no date for any XDC rule change; that decision belongs to Track B and governance.

## 7. What "FIPS" means for the libraries

- A FIPS number names an algorithm specification. A crate that says it "implements FIPS 204" has not thereby been validated. Algorithm conformance testing (CAVP) and module validation (CMVP, FIPS 140-3) are separate programs. The NIST PQC FAQ speaks of "CAVP testing" for the seed-based key formats [S6].
- No crate in the register states a CMVP certificate in the README and docs that were read. SP 800-208 section 8.1 (above) makes module validation a hard requirement for LMS and XMSS.
- A pure-Rust implementation is not module validation either.
- Decision (owner, 7 Dec 2026): xOneRS offers no FIPS 140-3 build of the TLS path. The shipping ML-KEM comes from the non-FIPS aws-lc-rs build. In the rustls aws-lc-rs provider (0.23.46) the `fips` feature removes X25519, and the hybrid group joins its two secrets outside the validated module, so a validated build would not be the same hybrid path. Release builds are musl targets built with cargo zigbuild, which keeps the FIPS module crate out of the binary. Reopen when a named operator states a validated-module requirement.

## 8. Open question Q1: truncated addresses

`threat-model.md` asks the PQ standards register and cost lab issue to source any statement about the 160-bit address (`keccak256(pubkey)[12:]`) before making it. What can be said from primary sources, and what cannot:

- NIST defines post-quantum security by reference primitives: key search on AES-128 for category 1, collision search on SHA-256 for category 2 (IR 8547 Table 1) [S5]. NIST assigns categories to full-length standardized hashes (Table 8). It does not assign one to a 160-bit truncation of Keccak-256. No NIST statement about a 160-bit truncated address was found.
- Arithmetic, not a finding. A generic search for a preimage of a 160-bit value takes 2^160 evaluations classically. Grover's algorithm needs about the square root of the search space, so 2^80 sequential iterations [S8]. A generic classical collision search on 160 bits takes about 2^80 evaluations (birthday bound). The quantum collision algorithm of Brassard, Hoyer and Tapp gives a cube-root speed-up in query count [S9]; its practical cost depends on memory assumptions that are disputed. These are query counts. They are not costs of a real machine and they do not include the cost of a Keccak circuit.
- Not answered here: the practical cost of a 2^80-iteration quantum search, and the effect on an address that has never been used to sign (its public key is hidden behind the hash). Track B must not state a security level for the 160-bit address until a primary source for that cost is added here. Owner of Q1: the pq-xdc tracker. Decision of 7 Dec 2026: `PQ_VERIFY` takes the full public key only and no PQ address is derived in the first activation, so no PQ design step depends on this answer.

## 9. Hash choice: Ethereum PQAI #1 (2026-11-24)

Ethereum recommends Keccak-256 for all of its hash-based cryptography [S10]. More precisely, it recommends one family on the Keccak-f[1600] permutation: Keccak-256 for hashing, Keccak-duplex for Fiat-Shamir, and SHAKE256 for pseudorandom output and key derivation. What the post says, and what it means for XDC:

- **SHA2-256 needs extra care.** It is a Merkle-Damgård hash, so length extension makes it distinguishable from a random oracle. The proofs of hash-based signatures and of their aggregation SNARGs model the hash as one. SLH-DSA-SHA2 patches this with HMAC and MGF1. The post also notes practical collisions on 35 of the 64 rounds of SHA-256, and a best collision attack on 38.
- **Keccak-256, not SHA3-256.** Both use the same permutation and differ only in padding. Ethereum keeps Keccak-256 because it is already the EVM opcode, and because two functions that differ by one padding byte invite integration bugs. The post states that FIPS approval of SHA3-256 would not make a non-FIPS signature scheme compliant.
- **EL clients need no new hash.** XDC already uses Keccak-256 for addresses, state and every signed digest (algorithm id `1`).
- **For XDC.** Prefer Keccak-family instances for every reserved PQ id. ML-DSA (FIPS 204) and ML-KEM (FIPS 203) use SHAKE internally already. For SLH-DSA, id `0x0004` is the SHA2-128s set (decision of 7 Dec 2026, to match the other designs of that week); the SHAKE sets have the same sizes (section 3) and are the ones the cost lab measured. The review of id `0x0004` is in [algorithm-ids.md](algorithm-ids.md). The leanVM pin of pq-devnet-0 uses Keccak inside leanXMSS and its proofs (the KECCAK rows in [lab-results-2026-11-27-leanvm.md](lab-results-2026-11-27-leanvm.md)).

## 10. Sources

All accessed 2026-11-11.

- [S1] NIST, FIPS 203 (final): https://csrc.nist.gov/pubs/fips/203/final (history, planning note 2025-11-17, abstract). PDF: https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.203.pdf (Tables 1-3). Errata: https://csrc.nist.gov/files/pubs/fips/203/final/docs/fips-203-potential-updates.xlsx
- [S2] NIST, FIPS 204 (final): https://csrc.nist.gov/pubs/fips/204/final (history, planning notes 2026-07-31 and 2025-01-31). PDF: https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.204.pdf (Tables 1-2). Errata: https://csrc.nist.gov/files/pubs/fips/204/final/docs/fips-204-potential-updates.xlsx
- [S3] NIST, FIPS 205 (final): https://csrc.nist.gov/pubs/fips/205/final. PDF: https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.205.pdf (Table 2).
- [S4] NIST, SP 800-208: https://csrc.nist.gov/pubs/sp/800/208/final. PDF: https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-208.pdf (Sections 1.2 and 8.1).
- [S5] NIST, IR 8547 (final): https://csrc.nist.gov/pubs/ir/8547/final. PDF: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- [S6] NIST, PQC FAQs (seed as key format, last revised 2026-06-16): https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs
- [S7] NIST, SP 800-230 (initial public draft): https://csrc.nist.gov/pubs/sp/800/230/ipd
- [S8] L. K. Grover, "A fast quantum mechanical algorithm for database search", https://arxiv.org/abs/quant-ph/9605043
- [S9] G. Brassard, P. Hoyer, A. Tapp, "Quantum Algorithm for the Collision Problem", https://arxiv.org/abs/quant-ph/9705002
- [S10] Ethereum Foundation, "PQAI #1: One hash to rule them all — Keccak-256 for Ethereum's post-quantum, post-AI era", 2026-11-24, https://blog.ethereum.org/2026/11/24/pqai-1 (accessed 2026-11-27)

Added 2026-12-06 (all read 2026-12-06; statements are theirs and not verified by us):

- [S11] ECCG, Agreed Cryptographic Mechanisms v3.0 (December 2026), section 5.2 Notes 53 and 57, section 5.4: https://certification.enisa.europa.eu/document/download/66de2afa-4863-4115-8253-855a557b6967_en?filename=202612-eccg-acm-3.0.pdf . Version 2.0 (April 2025, same rules as Notes 52 and 55): https://certification.enisa.europa.eu/document/download/a845662b-aee0-484e-9191-890c4cfa7aaa_en?filename=ECCG+Agreed+Cryptographic+Mechanisms+version+2.pdf
- [S12] BSI, TR-02102-1 (version 2026-01), section 5.3.4.1 and Table 5.6: https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.pdf
- [S13] AIVD, CWI and TNO, PQC Migration Handbook, 2nd edition (December 2024), section 4.2.1 and Table 4.2: https://ir.cwi.nl/pub/34604/34604D.pdf
- [S14] NIST, IR 8547 (final) Table 3 lists all 12 FIPS 205 sets (already S5).
- [S15] NSA, CNSA 2.0 (Ver. 1.0, May 2025): the PDF returned HTTP 403 on 2026-12-07; we used secondary text only (Wikipedia, CNSA 2.0 summary). Not verified by us.
- [S16] ASD, Information Security Manual (cryptography guidelines): the page timed out on 2026-12-07; we used a secondary Queensland government factsheet only. Not verified by us.

SHA-256 of the files read (for re-pinning):

| File | SHA-256 |
|---|---|
| nist.fips.203.pdf | `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac` |
| nist.fips.204.pdf | `57239b9f84c03227eda3ca0991204dc7764c79af9ce2e6824eda774918d46b6b` |
| nist.fips.205.pdf | `8ef34228276f3386d23cb0da8c14592b8cfb0db3358016bba64df7a004f8d13d` |
| NIST.SP.800-208.pdf | `9ac6bee3da878e883874847b40f80d2265d6268385d8201f866581437533465f` |
| NIST.IR.8547.pdf | `3049cdfdd7c20417cf588a3d55ace6e8813982d1499502b7ef69e9593b2dc280` |
| fips-203-potential-updates.xlsx | `edf899c89762449f43d7713883caeefc2e4ae9ae98d5a76b339547db22cb3ac7` |
| fips-204-potential-updates.xlsx | `5bc93ce63bc647e6d1d456cb2d3a171426c15aca4a7a0e0edd40d08b7a34c793` |

## 11. Cryptanalysis log and trigger rule

Lab and devnet only. Nothing here activates on XDC mainnet, Apothem or Ethereum. This section makes no claim that any scheme is quantum resistant, fast or secure. Every external statement below is taken from the linked page and is not independently verified by us. Beyond the README in the first row, we read the Lean statements of the formalization at commit `6bb031d7` (row 2) but did not build them or run Comparator. We did not read the paper PDFs.

### 11.1 Log

One row per event. Dates are UTC. "Verdict" is per reserved id from [algorithm-ids.md](algorithm-ids.md): 2 ML-DSA-65, 3 ML-DSA-87, 4 SLH-DSA-SHA2-128s, 5 ML-KEM-768, 6 `leanXMSS-Keccak256-2L16`. The last column is the verdict for ECDSA on secp256k1, the scheme in use today: "no change", "watch" or "review" (see the ECDSA watch item in 11.2). Falcon has no reserved id and no verifier (decision in [section 12](#12-falcon-decision)), so it has no verdict.

| Date | Event | Source | What it says about our ids | Verdict | ECDSA |
|---|---|---|---|---|---|
| 2026-11-30 | Four lattice papers; paper 1 gives a quasi-polynomial quantum algorithm for some module-lattice problems. The README says "The results are asymptotic, and the algorithms are not practical for the parameter sets of ML-KEM and ML-DSA." | the publisher's repository, `lattices/README.md` | Ids 2, 3 and 5 are module-lattice schemes at fixed standard parameters. Ids 4 and 6 are hash-based and are not covered. | 2, 3, 5: no change, watch. 4, 6: no change. | no change |
| 2026-12-02 (read 2026-12-05) | The Lean statements of paper 1 (`lattices/PaperDefs/P01/Cases.lean`, at commit `6bb031d7`) cover the ML-KEM and ML-DSA parameter sets carried to large degrees: ML-KEM-like key recovery for `n ≥ 2^29` (message recovery `n ≥ 2^30`) and ML-DSA-like recovery of `s₁` for `n ≥ 2^30`. The model treats the FIPS hash functions as random oracles and gives the matrix in full. Not built and not checked with Comparator by us. | the publisher's repository, `lattices/` directory | The standards fix `n = 256`, far below these thresholds. This is the watch item of trigger 1 in 11.2. | 2, 3, 5: no change, watch. | no change |
| 2026-12-01 | Independent review: ML-KEM, ML-DSA and FN-DSA "could be affected" in their security analyses; "Not yet" broken; "recommended post-quantum algorithms could change"; no immediate action. | https://blog.trailofbits.com/2026/12/01/ (post on the lattice cryptography results) | Same as the first row. | 2, 3, 5: no change, watch. | no change |
| 2026-11-30 | Cryptographers' initial assessment: against ML-KEM and ML-DSA the algorithm "requires vastly more computation than the best previously known attacks"; the asymptotic speedup applies as the ring degree grows, while the standards fix it. It recommends that adopters "choose the highest security level each application can support". | https://cirg.org/statements/1/ | Same as the first row. The security-level recommendation bears on keeping id 2 (category 3) as the default rather than id 3 (category 5); it is an input to that decision, not a trigger. | 2, 3, 5: no change, watch. | no change |
| 2026-12-01 | Coinbase note: a theoretical result, not a practical break of ML-DSA; it "warrants independent review". | https://www.coinbase.com/blog/ (post on the lattice research and crypto) | Same as the first row. | 2, 3: no change, watch. | no change |
| 2026-07 (secondary source) | HAWK, a lattice signature candidate, withdrawn from NIST's additional-signature process after a classical key-recovery attack. The same summary says the NTRU result does not treat key recovery and does not treat Falcon keys. | https://incidenture.com/2026/ (post on the lattice paper, ML-KEM and ML-DSA) (not primary) | HAWK has no id here. Falcon is NTRU-based and has no id. | No change. Re-check against a primary source. | no change |
| 2026-12-02 | NSA tells owners of national security systems to "immediately accelerate the transition to post-quantum cryptography" and to "Inventory cryptographic dependencies". The joint CISA/NSA/ONCD statement of the same day says recent advances "do not present an immediate and widespread threat to that cryptography". | NSA press release: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/ ; joint statement: https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities | No statement about a specific id. It supports the existing plan to inventory cryptographic dependencies. | No change. | no change |
| 2026-12-04 | Base roadmap cites both statements, plans NIST-standardized signatures first and gives cryptographic agility as the reason. | https://www.base.org/blog/post-quantum-roadmap | Context only. Our default (id 2) and transport KEM (id 5) are NIST-standardized. | No change. | no change |
| 2026-12-06 (read) | FIPS 207 (HQC, the backup KEM NIST selected on 2025-03-11): the NIST page `csrc.nist.gov/pubs/fips/207/ipd` returned HTTP 404; draft-preussmattsson-tls-hqckem-03 (2026-10-20) section 1 says "FIPS 207 has not been published, not even as an Initial Public Draft." Watch row: re-check weekly until the initial public draft appears. | https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption ; https://datatracker.ietf.org/doc/draft-preussmattsson-tls-hqckem/ (secondary; not verified by us) | HQC has no id here. Id 5 (ML-KEM-768) is the only NIST-approved PQ key establishment today (IR 8547 Table 5). | No change, watch. | no change |
| 2026-12-07 (read) | ECDLP resource estimates for a 256-bit curve: four papers from 2017 to 2026, listed with their cost models in [threat-model.md](threat-model.md) section 1. They are estimates, not dates, and are not like-for-like. | arXiv 1706.06752, 2306.08585, 2603.28846, 2609.05625 (abstracts; not verified by us) | No reserved PQ id is affected. They bear on the urgency of the ECDSA exposure in [threat-model.md](threat-model.md) section 3, not on any id. | No change for ids 2 to 6. | watch |

Open discrepancy, not assumed either way: Trail of Bits says the initial FIPS 206 draft "has not yet been published". Algorand's developer documentation calls FIPS 206 an initial public draft (https://dev.algorand.co/concepts/accounts/post-quantum/). Nothing in our ids depends on FIPS 206 today.

What the hybrid AND rule ([hybrid.md](hybrid.md)) does and does not give: a lattice failure cannot lower today's classical security. It would remove the quantum protection the hybrid was meant to add.

### 11.2 Trigger rule

Owner: Anil. A change of default, a freeze or a new reservation needs Anil's written yes. A trigger never applies a change by itself: it starts the preparation below, and nothing merges without that yes. An agent may prepare the change and may not apply it. Watcher: the weekly Q-Day watch lane, weekly until 2027-01-31 and monthly after (decision of 2026-12-07). Each check adds a dated row to 11.1, even when the verdict is "no change".

Any one of these events, for a parameter set of an id reserved in [algorithm-ids.md](algorithm-ids.md), is a trigger:

1. An independent attack (a peer-reviewed or widely reproduced result, not a single unreviewed claim) that lowers the claimed security of a parameter set we reserve. Concrete watch item for ids 2, 3 and 5: a result that brings the degree thresholds of row 2 in 11.1 (`n ≥ 2^29` for ML-KEM-like, `n ≥ 2^30` for ML-DSA-like) or their constants near `n = 256`, or that drops the random-oracle or full-matrix modelling.
2. A NIST statement that withdraws, deprecates or re-categorises a scheme or parameter set we reserve (for example a change to IR 8547 Table 3 or a FIPS erratum that changes parameters).
3. A standards-body or Ethereum Foundation deprecation of a scheme we reserve.

On a trigger, prepare in this order, for Anil's yes:

1. A draft change of the account default in [pq-tx-type.md](pq-tx-type.md) from id 2 to id 4 (id 3 is also a module-lattice scheme). This changes docs and lab defaults only.
2. Reserve no new lattice ids until Anil decides.
3. For an ML-KEM trigger (the TLS groups; id 5 stays reserved and refused), prepare the KEM step in 11.4. It names no backup KEM and reserves no id.
4. The action path is the emergency path issue (the pre-built emergency fork row and the fast-track activation runbook). For the affected id, use the retirement path asked for in the key rotation and retirement issue. That path is now specified in [pq-tx-type.md](pq-tx-type.md) section 3.2 (the same approval process, a freeze at the retirement height, and rotation with mode 3 before it). It is not implemented and not active anywhere, so the preparation ends at steps 1 to 3 until a fork row exists.

ECDSA watch item (decided 2026-12-07). Event: a new ECDLP resource estimate for a 256-bit prime curve that is below the lowest row of the table in [threat-model.md](threat-model.md) section 1, in the same cost model. Result: a "review" verdict in the ECDSA column of 11.1 and an update of that table. It gives a "review" verdict only: it starts no preparation step above and sets no date. Only the evidence rule in [proposals/governance-activation.md](proposals/governance-activation.md) section 5a starts the emergency path, and that rule is not yet approved by the owner. Other ECDLP estimates, and outside migration dates, get a log row with "watch" or "no change". Inputs to the migration time are in [timeline-inputs.md](timeline-inputs.md).

Not triggers by themselves: a paper that states its result is asymptotic or not practical at the standard parameters; a government advisory that names no scheme; a withdrawn candidate that we do not reserve; a peer project moving to hash-based defaults. These get a log row in 11.1 with "no change". Decided 2026-12-07: a peer project changing its default is a log row only, never a trigger. No default changes.

TLS step. On a trigger against any ML-KEM parameter set, also prepare, for Anil's yes, a change that refuses the opt-in TLS mode `MLKEM1024` alone (`--signer.tls.policy mlkem1024`, `--tls-policy mlkem1024`), and re-assess the default hybrid `X25519MLKEM768`. That mode has no classical share. It is a recorded deviation from ECCG ACM v3.0 section 5.4 note 62 and from BSI TR-02102-1 (2026-01); the record, its sources and the rule for when to prefer `X25519MLKEM768` are in [rpc-tls.md](../ops/rpc-tls.md#deviation-record-mlkem1024-alone).

TLS watch item. The reviewer of this register also watches for `SecP384r1MLKEM1024` (code point 0x11ED, RFC 10024) in a released rustls. When it ships, prepare, for Anil's yes, a change that replaces the stand-alone `MLKEM1024` mode with that hybrid.

Review cadence: re-check the sources above weekly while NIST and the authors' reviewers respond (monthly after 2027-01-31). Add the dated result as a row in 11.1.

#### Graded response (proposed, not adopted; owner decision D-14 open)

Nothing in this block is in force. The owner has not decided D-14 (whether this graded response is adopted, and who declares each tier). Until the owner does, every existing rule in this section applies unchanged (the trigger rule, the ECDSA watch item, the TLS step and the TLS watch item). The text above this block is unchanged.

The rule above has no step between "watch" and the emergency path. An attack that is used in secret may never become public evidence, so the evidence rule cannot fire on it. This block proposes one step between them, a precautionary tier. It sits below the emergency tier.

Outside statements that motivate it (quoted as theirs, not verified by us; the URLs and dates are those recorded in our migration plan, section 17.1):
- ONCD, NSA and CISA joint statement, 2 Dec 2026, https://www.whitehouse.gov/wp-content/uploads/2026/12/Encryption-Statement.pdf : AI companies disclosed "discoveries that impact the security of some cryptography currently in use"; the current assessment is that they "do not present an immediate and widespread threat". It does not say which scheme or curve.
- NSA press release, 2 Dec 2026: UNVERIFIED. Our fetch of the page returned HTTP 403. We know it only from secondary reports. Do not use it as a tier input.
- Justin Drake and Vitalik Buterin, 3 and 6 Dec 2026, posts on X (no URL recorded in the plan; not verified by us): they say elliptic curves may have been weakened classically, "not laptop-attackable but also no longer 128-bit", and they say their figures are speculation. They publish no attack.

| Tier | Inputs | Decider | Actions | Validity change |
|---|---|---|---|---|
| 0, watch | The ECDSA watch item above, unchanged. Also any statement that gets a log row with "no change" or "watch" in 11.1. | The watcher (the weekly Q-Day watch lane) records it. Nobody declares it. | A dated row in 11.1, on the existing review cadence of this section. | None. |
| 1, precautionary | Credible evidence of a weakness that has not been made public. Proposed entry rule (D-14 open): two independent inputs, and at least one of them objective. An objective input is a canary (c) or a public cryptanalysis result. Today (a) and (b) are subjective, so they cannot start tier 1 alone. Named inputs: (a) an agency statement that confirms a weakness without naming the scheme; (b) a statement by protocol researchers of a major chain. Proposed, not decided: the list may be extended only by the owner. Proposed for the owner to add, not in the list until the owner accepts it: (c) an objective key-compromise canary of [apothem-activation.md](apothem-activation.md) section 8.1 (a vote equivocation, an unexpected PQ registry write, a 0x88 `resign`, `withdraw`, `unvote` or owner-change event above `PQ_PARAM_CANARY_VALUE`, or any spend from the NUMS tripwire account). | Proposed, not chosen (D-14): the owner declares tier 1 in writing. Alternatives are listed in [proposals/governance-activation.md](proposals/governance-activation.md) section 5a; that section is the one place that lists them. | Plan K, R and H earlier (milestones of the migration plan: K is hybrid key exchange preferred by default, R is registry and `0x50` mode 0 enabled, H is hybrid votes required). Planning only: no fork row is set or added. Draft interim advice. Proposed planning artifacts, so that tier 1 has something to accelerate while the code hold is on: a release branch with `Unscheduled` rows (backup switch, 0x88 withdrawal pause) and no height set; approved advisory text; an operator runbook. Building and signing a release stays with the owner (release and publish). The advice is published only after the owner's written yes. | None. Tier 1 never changes which transactions are valid. It has no freeze and no fork row. |
| 2, emergency | The evidence rule in [proposals/governance-activation.md](proposals/governance-activation.md) section 5a, unchanged. | As in section 5a: the owner's written yes declares the client-side path; a network needs its own governance decision. | The emergency path in section 5a. | Only as section 5a says, after a recorded decision. |

Tier 1 rules:
1. Each input gets its own dated row in 11.1. The row records the tier (for example "tier 1 proposed" or "tier 0"), next to the verdict. The weekly watch row also records the current tier. Until D-14 is decided, the tier column reads "proposed" and no declaration exists.
2. An input of kind (a) or (b) is a candidate only. It becomes tier 1 when the decider declares it in writing. A watcher or an agent may log it and draft the actions. Neither may declare tier 1.
3. Tier 1 may start planning and drafts only. It does not freeze any account, add or set a fork row, or change which transactions are valid. A statement that names no scheme does not change a "verdict" for any reserved id.
4. Tier 1 ends (back to tier 0) when the decider records in writing that the inputs have been withdrawn, have been explained, or have been shown not to apply. Proposed: the decider also sets a fixed review date when declaring tier 1. At that date the decider either ends tier 1 or renews it in writing. Each entry and each exit is written to the convergence log ([pq-convergence-log.md](../plans/pq-convergence-log.md)). It moves to tier 2 only when the evidence rule in section 5a is met.
5. Interim advice is a draft until the owner says yes in writing, on the exact text. It makes no claim that any scheme is secure or quantum resistant.


### 11.3 If ML-DSA-65 (id 2) is withdrawn: what is missing

The prepared fallback in 11.2 step 1 moves the account default from category 3 (id 2) to category 1 (id 4). A signature goes from 3,309 B to 7,856 B (FIPS 204 Table 2 and FIPS 205 Table 2). ECCG ACM v3.0 Note 53 and BSI TR-02102-1 Table 5.6 do not list the category-1 SLH-DSA sets (rationale table in section 3). The unreserved category-3 alternative is SLH-DSA-SHAKE-192s.

| Fallback | What exists | What is missing today |
|---|---|---|
| Id 4 SLH-DSA-SHA2-128s, accounts | Reserved and refused in every build. Allowed as `pq_alg` in the draft transaction type for cold accounts. Size rows in [pq-tx-type.md](pq-tx-type.md) (7,921 auth bytes). Storable in the PQ keystore ([keystore.md](keystore.md)). Lab run in [lab-results-2026-11-11.md](lab-results-2026-11-11.md). | A hard fork to activate it. A decision on making it a default instead of "cold accounts with a written reason". Re-measured size and gas rows for default use. The key-retirement path (the key rotation and retirement issue). |
| Votes and timeouts, second family (id 4 as a dormant backup vote key) | Design only: a commitment `keccak256(alg_id_2 \|\| pk_2)` next to the primary vote key, registered at `R`, never counted before a switch, and a proposed switch rule at an epoch start, marked prepared, Unscheduled, owner decision. Caps by arithmetic. See [proposals/validators-qc-tc.md](proposals/validators-qc-tc.md) section 3.7. Lab model and pinned commitment vectors in `labs/pq/tests/backup_vote_key.rs`. No default change and no new id. | No registry code, no fork row, no devnet scenario. The design does not establish that id 4 votes are affordable (section 3.7 lists what is not established). A decision by the owner on the switch rule. |
| Id 6 `leanXMSS-Keccak256-2L16`, votes | Reserved and refused. Bound to one exact variant. Named for votes and timeouts only by a research option, [proposals/validators-qc-tc.md](proposals/validators-qc-tc.md) section 3.6 (A2-agg), which is not part of A2 and is measured in [lab-results-2026-11-27-leanvm.md](lab-results-2026-11-27-leanvm.md). | It is stateful, so it is not an account scheme and is not storable in the PQ keystore. The variant is a public draft with no independent audit found. Safe one-use-per-leaf handling for a signer is not built, including the signer-side highest-round persistence that section 3.6 requires. No adopted vote-signing design names it. |

### 11.4 If ML-KEM is withdrawn: what is missing (id 5 stays reserved and refused)

Lab and devnet only. Four surfaces use ML-KEM. After a withdrawal the residual protection of each is the classical part only (X25519), or none for `MLKEM1024` alone. Nothing here names a backup KEM, reserves an id or changes a default; that needs Anil's written yes, as in 11.2. The review runs in the weekly 11.2 check and on every rustls or aws-lc version bump. The signature side is 11.3.

| Surface | Residual protection after the trigger | Step to prepare (for Anil's yes) | What is missing today |
|---|---|---|---|
| TLS `Compatible`, `Tls13` and `PqOnly`: `X25519MLKEM768` (`crates/xone-tls/src/lib.rs`; first group in the first two, the only group in `PqOnly`) | X25519 only. The hybrid keeps today's classical security and loses the quantum part. | Draft a change that drops the hybrid group and, for `PqOnly`, refuses to start rather than fall back to a classical-only group. Log the downgrade once per endpoint (the code already does this for classical sessions). | A backup group in the pinned rustls and aws-lc (table below). A decision on what `PqOnly` means with no PQ group. |
| TLS `Mlkem1024` (`MLKEM1024` alone; see [rpc-tls.md](../ops/rpc-tls.md#deviation-record-mlkem1024-alone) and the 11.2 TLS step) | None. It has no classical share. | Refuse the mode (11.2 TLS step). | Nothing to add: the mode is already a recorded deviation. |
| RLPx v5, the BEP-708 lab design ([hybrid-kem.md](hybrid-kem.md)) | X25519 only, if the hybrid is kept. The design is lab only and is not offered on any network. | Mark the ML-KEM-768 part of the key schedule as withdrawn in the lab doc. Keep v4 as the only wire version. | A second KEM in the BEP-708 draft. Any KEM change is a protocol change, not a local one. |
| Keystore and registry id 5 ([algorithm-ids.md](algorithm-ids.md)) | None: id 5 is reserved and refused in every build, and is never a transaction id. | Keep it refused. Mark it withdrawn in the registry only with Anil's yes. | Nothing in the wire format depends on it. A replacement id would be a new reservation (Anil). |

Candidate backup KEMs. Every outside statement is not verified by us. All sources read 2026-12-06. "Offered" means a named group in the pinned `rustls 0.23.46`, `aws-lc-rs 1.19.0` and `aws-lc-sys 0.47.0` (versions from `Cargo.lock`). A text search of those sources on 2026-12-06 found no "hqc" and no "frodo"; the only hits were random base64 text in two `aws-lc-sys` test files. Re-check on each version bump.

| Candidate | Standing | Offered in the pinned versions |
|---|---|---|
| HQC | NIST selected it as the backup KEM on 2025-03-11 (https://www.nist.gov/news-events/news/2025/03/nist-selects-hqc-fifth-algorithm-post-quantum-encryption). IR 8547 section 4.1.2, Table 5: "After publication, HQC will also be an approved post-quantum key-establishment scheme." Wait for FIPS 207; no initial public draft as of 2026-12-06 (11.1). | none in pinned versions (2026-12-06) |
| FrodoKEM | BSI TR-02102-1 (v2026-01) section 2.4.1, Table 2.5: FrodoKEM-976 and FrodoKEM-1344, "the more conservative choice" (https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TG02102/BSI-TR-02102-1.html). ECCG ACM v3.0 section 5.4: recommended; Note 62 asks for hybrid use of LWE and MLWE KEMs; Note 64 recommends FrodoKEM-1344 or FrodoKEM-976 (https://certification.enisa.europa.eu/publications/eucc-guidelines-cryptography_en). ANSSI follow-up paper (2023-12-21) section 2: "valid and conservative". Not NIST approved. | none in pinned versions (2026-12-06) |
| Classic McEliece | Excluded. BSI note of 2026-09-29: do not use it in new developments; for key agreement use FrodoKEM, ML-KEM or HQC once published (https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Crypto/Notes_Classic_McEliece.pdf). | not searched; excluded |

Decision on record: no backup KEM is named or reserved. HQC is watched until FIPS 207 exists. FrodoKEM is recorded as the alternative that European bodies recommend. Related: the trigger rule above, the `MLKEM1024` trigger step in 11.2, and the RLPx v5 lab design.

Related open work: the hash-based-first issue (Starknet comparison), the Falcon decision issue, the key rotation and retirement issue, and the emergency path issue.

Retirement path: no document describes it yet. The key rotation and retirement work, when written, must link to 11.1 and 11.2 as its trigger source.

## 12. Falcon decision

Decided 2026-12-07, for the Falcon family (Falcon-512 and Falcon-1024, and the FN-DSA name of the FIPS draft). Lab and devnet only. This section makes no claim that any scheme is quantum resistant, fast or secure. Statements about Algorand are from its published pages and are not verified by us.

| Question | Decision | Reasons |
|---|---|---|
| (a) Reserved account scheme id | No. No id after 6 for Falcon. ML-DSA-44 is not reserved either. | Reserved ids stay 2 to 6 ([algorithm-ids.md](algorithm-ids.md)). A FIPS for the Falcon-derived signature is "under development" and is not in IR 8547 Table 3 (section 6, row "Not yet a standard"). Three byte-incompatible variants exist (NIST round 3, Keccak-PRNG as in EIP-8052, Algorand's deterministic variant), and none is the final standard. |
| (b) Verify precompile, including the devnet-only precompile row | No. No Falcon verifier is added to the devnet row; no second fork row. | Same standard-status reason. The per-scheme verify design stays with ML-DSA-65 and SLH-DSA. |
| (c) QC vote scheme candidate | No. | The vote-signature options in [proposals/validators-qc-tc.md](proposals/validators-qc-tc.md) do not list Falcon and stay as they are. |

Later change: the table above stays the decision for QC votes, the verify precompile and any mainnet or shipping id, but the devnet-only scheme registry now holds Falcon-512 (`0x0009`) and Falcon-1024 (`0x000a`) as reserved ids with in-tree, unaudited verifiers behind `pq-devnet`, so that devnets can compare sizes and costs. Both are refused by `AlgorithmId::from_id` in every build and are checked against the NIST round 3 KATs only. The "No Falcon-1024 lab work is started" sentence below is superseded by this note.

Kept: the Falcon-512 EIP-8052 lab verifier, its vectors and its timing rows ([precompile-lab.md](precompile-lab.md)), for measurement only. It is refused in every shipping build. No Falcon-1024 lab work is started.

Revisit when NIST publishes the FIPS for the Falcon-derived signature, or when the cryptanalysis log in section 11 records an event that moves the module-lattice default. The log in 11.1 is the single place for that event; this decision is not a trigger source by itself.
