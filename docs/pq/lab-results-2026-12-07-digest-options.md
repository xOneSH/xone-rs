# Lab results 2026-12-07: digest options A, B, C against outside vectors

**Research only. Lab, not a performance claim. Option A was decided on 7 Dec 2026 (see the decision record).** This note checks the three message rules of the [digest category decision record](hybrid.md#digest-category-decision-record) in `labs/pq`. It does not pick one itself, it changes no shipping crate and no reserved id, and nothing here is in `bin/xone` (`labs/pq/tests/no_ship.rs`). No timing was measured; every number below is arithmetic. No text here is a statement about security, quantum or otherwise: the tests show that the lab's construction of each option agrees with outside implementations, nothing more.

## The options as built

`labs/pq/src/digest_options.rs` builds the FIPS 204 `M'` for each option and signs or verifies it with `ml-dsa =0.1.2` `sign_internal` / `verify_internal` (FIPS 204 Algorithms 7 and 8). The `M'` rule is the lab's own code; the outside checks below test it.

| Option | `M'` (FIPS 204 Algorithm 2 line 10 or Algorithm 4 line 23) |
| --- | --- |
| A. Pure ML-DSA over the preimage | `0x00 \|\| len(ctx) \|\| ctx \|\| preimage` |
| B. HashML-DSA, SHA-512 | `0x01 \|\| len(ctx) \|\| ctx \|\| OID(2.16.840.1.101.3.4.2.3) \|\| SHA-512(preimage)` |
| B. HashML-DSA, SHAKE256 at 64 bytes | `0x01 \|\| len(ctx) \|\| ctx \|\| OID(2.16.840.1.101.3.4.2.12) \|\| SHAKE256(preimage, 64)` |
| C. Today: pure ML-DSA over the Keccak-256 digest | `0x00 \|\| len(ctx) \|\| ctx \|\| keccak256(preimage)` |

The preimage in the per-option tests is the V2 vote preimage (`VoteForSign` RLP), checked against the shipping `vote_digest` (`keccak256(preimage)` equals it), with the `Domain::VoteV2` tag and the empty context as `ctx`.

## Which option verifies against which outside implementation

CI runs `cargo test -p pq-lab` in the non-required `pq-lab` job of `.github/workflows/ci.yml`; the named ignored checks run in the `pq-lab-nightly` job.

`cargo test -p pq-lab --test digest_options`:

| Outside implementation or vectors | Pin | A | B (SHA-512) | B (SHAKE256-64) | C |
| --- | --- | --- | --- | --- | --- |
| NIST ACVP-Server ML-DSA sigGen, `external` / `pure` | `c719d09b` | 6 of 6 sigGen cases give the ACVP signature byte for byte (2 per parameter set) | n/a | n/a | same `M'` rule as A on a 32-byte message; covered by the A rows and by `fips204` below |
| NIST ACVP-Server ML-DSA sigGen / sigVer, `external` / `preHash` | `c719d09b` | n/a | 6 sigGen byte for byte, 3 sigVer (2 valid, 1 invalid: modified signature commitment) agree | 6 sigGen byte for byte, 3 sigVer (1 valid, 2 invalid: modified message, modified signature `z`) agree | n/a |
| NIST ACVP-Server ML-DSA `internal` / `externalMu` (the `mu` values as given) | `c719d09b` | checks the mu-only signer path every option would use: `ml-dsa` `verify_mu` agrees on all 21 cases and `sign_mu_deterministic` reproduces the 3 deterministic signatures. It does not check how an option derives `mu` | same | same | same |
| Lab `mu` derivation, `SHAKE256(SHAKE256(pk, 64) \|\| M', 64)` | ACVP pure rows for A; lab keys otherwise | from the 6 ACVP pure sigGen rows, the lab's `mu` verifies the ACVP signature (outside vectors) | lab round trip only: the lab's `mu` signed through `sign_mu_deterministic` equals the full deterministic signature, and verifies | same | lab round trip only, as B |
| `fips204 =0.5.0` (second implementation, its own API per option) | crates.io `=0.5.0` | `try_sign_with_seed` gives the same bytes; `verify` accepts | `try_hash_sign_with_seed` with the SHA-512 OID gives the same bytes; `hash_verify` accepts | same with the SHAKE256 OID | `try_sign_with_seed` over the 32-byte digest gives the same bytes |
| EIP-8355 lab precompile (`labs/pq/src/precompile.rs`, empty context) | lab rows 0x12-0x14 | verifies (1), all three parameter sets | does not verify (0), as `OID \|\| PH`, as `PH` or as the preimage | same | verifies (1) |
| EIP-8355 test case 1 (Wycheproof ML-DSA-44 verify tcId 1, already in `labs/pq/testdata/mldsa_wycheproof.tsv`) | as in [precompile-lab.md](precompile-lab.md) | verifies through the lab's option A verify; gas 6,506 | does not verify | n/a | n/a: its message is 11 bytes, not a 32-byte digest |
| AWS KMS `EXTERNAL_MU` | none | not used: we found no published test vectors (AWS KMS developer guide, "ML-DSA keys in AWS KMS", <https://docs.aws.amazon.com/kms/latest/developerguide/mldsa.html>, read 2026-12-07). The guide says, in AWS's words, that an externally computed mu gives the same signature as RAW mode (not verified by us). The ACVP external-mu row is the lab's stand-in | | | |

ACVP counts: the pre-hash subset is every SHA2-512 and SHAKE-256 case in the pinned sigGen and sigVer files (12 sigGen, 6 sigVer); the external-mu subset is 2 sigGen (one deterministic, one hedged; only the deterministic one is re-signed, the hedged one is verified) and 5 sigVer (one per reason class) per parameter set, 21 cases in all. The ACVP-Server repository publishes no licence file, so the vectors stay in the private tree; the generator and source-file hashes are next to them.

## Tamper and separation cases

For each parameter set, each option, and both contexts, these fail: one preimage bit flipped; another context (`xone/timeout-v2`); another key; one bit flipped at the first, middle and last signature byte; a signature one byte short (refused at decode); a context of 256 bytes (sign refuses, verify is false). On the same preimage, a signature made under one option does not verify under any of the other three. A valid ACVP HashML-DSA signature does not verify as pure ML-DSA over the same message, which the decision record said it had read from the text but not tested; this lab now tests it. Option C over a preimage builds the same `M'` as option A over that preimage's 32-byte digest, so a signature of either verifies as the other (tested both ways): the options are separate only when both are given the same preimage. In other words, C signs only the digest.

Mutation check (fail without the fix): with option B's domain byte changed from `0x01` to `0x00` in `message_prime`, `option_b_matches_acvp_prehash_sha512_and_shake256` and `each_option_round_trips_matches_fips204_and_rejects_tampering` fail; restored, they pass.

## Bytes and gas per option (arithmetic)

Signature and public key sizes do not depend on the option (FIPS 204 Table 2): ML-DSA-44 2,420 B / 1,312 B, ML-DSA-65 3,309 B / 1,952 B, ML-DSA-87 4,627 B / 2,592 B. `L` is the preimage length; a V2 vote preimage is 38 to 63 bytes (RLP widths of three `u64` fields, pinned by the test).

| | A | B (either hash) | C |
| --- | --- | --- | --- |
| Bytes the signature commits to after `ctx` | `L` | 75 (11-byte OID + 64-byte digest) | 32 |
| `M'` for the `xone/vote-v2` context (12 B) and a 63-byte vote | 77 B | 89 B | 46 B |
| Message an EIP-8355 verifier takes | `L` bytes | none: no pure address checks it | 32 bytes |
| EIP-8355 verify gas, `BASE + 6 * ceil(len(msg) / 32)` | `BASE + 6*ceil(L/32)` | n/a | `BASE + 6` |
| L = 38 or 63 (vote), ML-DSA-44 / -65 / -87 | 6,512 / 9,012 / 13,512 | n/a | 6,506 / 9,006 / 13,506 |
| L = 1,024, ML-DSA-44 / -65 / -87 | 6,692 / 9,192 / 13,692 | n/a | 6,506 / 9,006 / 13,506 |
| Hashing in the EVM before the call, preimage in memory | none | SHA-512 or SHAKE256: no opcode or precompile computes either; `0x02` is SHA-256 | `KECCAK256`, `30 + 6*ceil(L/32)`: 42 gas at L = 38 or 63, 222 at L = 1,024 |

BASE is 6,500 / 9,000 / 13,500 (EIP-8355 draft as pinned in [precompile-lab.md](precompile-lab.md); their numbers, which the EIP says "require benchmarking"). Calldata for the preimage under A is the caller's, and is not counted here. The decision record's own table (sizes, categories, EIP-8355 fit) is in [hybrid.md](hybrid.md#digest-category-decision-record); this note adds the verification results and the in-EVM hashing row.

## What this does not establish

- Which option to use: owner decision; not chosen.
- Whether Keccak-256 collision strength is category 2 under quantum cost models (the decision record's assumption, not tested here).
- Speed of any option: nothing was timed.
- Interoperability with any HSM or KMS: no vendor vectors were run.
