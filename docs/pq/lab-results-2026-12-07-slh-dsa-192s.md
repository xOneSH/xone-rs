# SLH-DSA-SHAKE-192s raw lab numbers (7 Dec 2026)

Lab only, not a performance claim. SLH-DSA-SHAKE-192s (FIPS 205 category 3) has no algorithm id and no consensus use. This note records raw dated numbers so the category-3 candidate in [standards.md](standards.md) section 3 has a measured reference beside the category-1 set. It makes no security claim.

| Item | Value | Source |
|---|---|---|
| Public key, secret key, signature | 48 B, 96 B, 16,224 B | FIPS 205 Table 2; asserted by the test |
| Signature size against 128s | 8,368 B larger | arithmetic (16,224 minus 7,856) |

Timings, one run, 7 Dec 2026. Library `fips205 =0.5.0`, feature `slh-dsa-shake-192s`, `--release`, hedged signing, empty context, CPU 13th Gen Intel Core i5-13500. The machine was shared and loaded by other builds, so the spread is wide and the numbers are an order of magnitude only.

| Operation | Raw result |
|---|---|
| Key generation | 2,205 ms (one) |
| Signing, five runs in order | 23,187 / 14,781 / 11,111 / 11,157 / 9,795 ms |
| Verification, mean of 100 | 7,370 us |

Method: `labs/pq/tests/slh_dsa_shake_192s.rs`, run as `cargo test --release -p pq-lab --test slh_dsa_shake_192s -- --ignored --nocapture`. The 128s numbers in [lab-results-2026-11-11.md](lab-results-2026-11-11.md) come from another run and another load, so the two sets are not a like-for-like comparison.
