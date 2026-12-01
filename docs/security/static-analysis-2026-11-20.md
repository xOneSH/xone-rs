# Static analysis pass

Commit reviewed: `main` of 2026-11-20. Toolchain 1.94.0. Command: `ci/static-analysis.sh` (one command; needs cargo-audit and cargo-deny).

| Check | Result |
|---|---|
| `cargo audit --deny warnings` (Cargo.lock, 631 crates, 1,555 advisories) | clean |
| `cargo audit bin` on a release binary (123 crates recovered; the binary is not built with `cargo auditable`) | clean |
| `cargo deny --locked check` (advisories, bans, licenses, sources) | clean |
| unsafe inventory (`ci/unsafe-audit.sh` against `docs/assurance/unsafe-ffi-audit-2026-11-11.md`) | 379 rows match |
| `cargo geiger` | not run: it does not build on this box (needs a system OpenSSL dev package); the inventory above is the cross-check named in `ci/unsafe-audit.sh` |
| `cargo clippy --workspace --all-targets -- -D warnings` | 0 |
| `cargo clippy --workspace --all-targets -W clippy::pedantic` | 4,477 distinct sites, classified below |

## Pedantic triage

Real defects: **0**. The rule crates already forbid `unsafe`, `unwrap`, `expect` and `as` casts (`docs/assurance/README.md`), so what pedantic adds is mostly documentation and style.

| Class | Lints (sites) | Verdict |
|---|---|---|
| Documentation and API style | missing_errors_doc 1172, must_use_candidate 865, doc_markdown 358, missing_panics_doc 35, return_self_not_must_use 34 | accepted: no security effect |
| Readability | unreadable_literal 250, many_single_char_names 149, similar_names 30, too_many_lines 120, redundant_closure_for_method_calls 136, default_trait_access 156, single_match_else 82, map_unwrap_or 91, semicolon_if_nothing_returned 103, items_after_statements 55, other style (about 400) | accepted: style |
| Allocation style | format_push_string 59, format_collect 16, assigning_clones 38, needless_pass_by_value 114 | accepted: performance only |
| Async size | large_futures 86 | accepted: stack use of boxed-on-spawn futures, no recursion; re-check in the next static-analysis pass |
| Numeric casts | cast_possible_truncation 140, cast_sign_loss 15, cast_possible_wrap 6, cast_precision_loss 29, cast_lossless 15 | every non-test site read: bounded by a prior check or by the type (segment header `dict_len` is capped by `DICT_MAX` before the read; the Kafka reply length is range-checked to 0..=1,000,000; `refunded()` is revm's own counter, annotated; float casts are local timers and geth float reproductions, annotated). Test, sim and fixture sites ignored |
| Float compare | float_cmp 3 | accepted: exact sentinel compare in the timeout curve (`v2/timer.rs`), deterministic soft-float |
| Time arithmetic | unchecked_time_subtraction 5 | accepted: test code and the sweep tool only (`Instant::now() - 1 s`) |
| Panic style | match_wild_err_arm 2, manual_assert 1 | accepted: a panic on a broken invariant in `into_store` and in a test |
| Other | the rest (about 120 sites, 1 each or few) | accepted: style |

Re-check: when the toolchain or `main` moves by more than a release. Raise a lint to `warn` in `[workspace.lints]` only with a fix for every site.
