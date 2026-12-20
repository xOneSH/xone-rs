# Process

| Document | Purpose |
|---|---|
| [engineering-philosophy.md](engineering-philosophy.md) | xOneRS against Lambda Class's engineering philosophy: ratings, evidence, issues |
| [ponytail-audit.md](ponytail-audit.md) | Whole-repo over-engineering audit: what to delete, reuse or replace |

## PR rule: the ponytail ladder

Every change applies the ladder of [ponytail](https://github.com/dietrichgebert/ponytail) (`skills/ponytail/SKILL.md`). Read the task and the code it touches first. Then stop at the first rung that holds:

1. Does it need to exist? A speculative need is not a need.
2. Is it already in the codebase? Reuse the helper, type or pattern.
3. Does `std` do it?
4. Does the platform do it (OS, MDBX, the database or protocol feature)?
5. Does a dependency that is already in `Cargo.lock` do it? Do not add a dependency for a few lines.
6. Can it be one line?
7. Only then: the minimum code that works.

No trait with one implementation, no config for a value that never changes, no scaffolding for later. Exceptions: a consensus rule, a gate of the gate DAG or an accepted interface item (for example the PQ track A crypto inventory and interfaces issue). Name the item in the PR.

Every PR description must state the rung its change sits on and why no lower rung holds, in the `## Ponytail rung` section of the PR template, for example: "Rung 3: `std::time::SystemTime` covers the timeout; no helper in the codebase does it". The reviewer checks that statement against the diff and blocks the PR when it is missing or does not hold. This is mandatory for every PR, including docs, test and CI changes. A PR with several changes states the highest rung any part reaches and lists the parts that sit on it.

A review may cite the ladder: "ponytail rung 3: `std::time::SystemTime` covers this". The author answers with the change or with the reason the rung does not hold.

The ladder does not shorten validation at trust boundaries, error handling that prevents data loss, signer safety, or tests. Risky logic keeps one test that fails when it breaks.

## `ponytail:` comments

Mark a deliberate shortcut with a known limit in the code, at the shortcut:

```rust
// ponytail: one global lock on the pool; per-sender locks if admission shows up in a profile.
```

The comment names the limit and the upgrade path. A review and an audit treat a marked shortcut as a decision, not as a finding, until the expected load crosses the limit. To list them: `grep -rn 'ponytail:' crates bin`.

## Review: two axes

Review a pull request on two separate axes, then merge the findings:

1. **Spec:** does the diff do what the linked issue's acceptance rows say, and nothing else?
2. **Standards:** does it follow CONTRIBUTING.md and this page? Does the PR description state its ponytail rung and why no lower rung holds? If not, block it. Check these smells as hints, not rules: duplicated logic, a primitive or a string that stands for a domain state, the same `match` or `if` chain in two places, one change that needs edits in many files, an abstraction the issue does not need, a function that only passes calls on.

A finding needs a concrete case: this input or this state gives this wrong result. Before you call code unused, search the whole tree, including tests, fixtures, config and string references.

## Fix at the owner

- Fix the code that produces a wrong value or state, not each consumer of it. Then delete the workarounds that the fix makes unnecessary.
- Check the sibling paths for the same fault before you close the issue.
- A value that is not known stays unknown (`Option`, an explicit `Unknown` state). Do not read it as absent, zero or valid.
- A lifecycle change covers stop and cancel during cleanup, not only during work.
- Before you add code for a rare race or attack, write its failure case, its likelihood and its cost in the issue, and get the owner's decision.

## Generated docs

A PR that adds or renames a docs page or a CLI command regenerates the indexes in the same PR: `python3 ci/check-operator-book.py --write`, then `python3 -I ci/check-book.py`, `python3 -I ci/check-operator-book.py`, `python3 -I ci/check-public-ids.py` and `python3 ci/check-onboarding.py` must pass. A change to a config field doc or a flag help runs `UPDATE_DOCS=1 cargo test -p xone --bin xone -- config_schema flags_doc command_pages`.
