# Contributing to xOneRS

Maintainer identity, trailers, titles and tool or generator attribution in a commit are checked by `ci/check-commits.sh` (`ci/test-check-commits.sh`). A squash merge must not keep a retired maintainer author email (the check fails it; `.mailmap` maps it for history tools). Commits merged before the rule are listed in `ci/check-commits.exceptions`; no history is rewritten. A pull request body carries no tool or generator attribution. Workflow pin rules are checked by `ci/check-workflows.sh`. The release stamp is checked by `ci/release.sh` and `ci/check-release-tree.sh`.

## Branches and pull requests

- One long-lived branch: `main`. There is no `master`, `develop` or release branch.
- Release tags (`vX.Y.Z`) go on `main`, on the merge commit of the version bump. The tag must equal `v<[workspace.package] version>` (`ci/release.sh`).
- Work is a short branch from `main`, one issue slice, merged by pull request.
- A fix branch is merged or closed within 14 days. Its commit stays reachable from the pull request.
- `Refs #n` leaves rows of the issue open. `Closes #n` is the pull request that makes the last row hold.
- Show the evidence for each acceptance row. On the final commit, run `make premerge` (with `PYTHON=` an interpreter that has pytest and fastjsonschema, if `python3` lacks them) and paste its output; it must end with `premerge: PASS`. It runs fmt, clippy `-D warnings` with `xone/evm2-backend` (a default feature of `xone`) and without it (`-p xone --no-default-features --features jemalloc`), both through `ci/gate.sh`, `cargo test -p xone-evm` with default features, with `--features pq-devnet` and with `--features pq-devnet,evm2-backend`, `ci/check-public-ids.py`, `ci/agent-text-inventory.py`, `ci/check-cbom.sh` (CBOM drift and CycloneDX 1.7 schema; `PYTHON` needs `fastjsonschema`), `pytest ci/tests` and `ci/check-commits.sh origin/main..HEAD`. Add the crate tests and checks of the pull request template for the crates you touch. While Actions is on hold, that log is the gate.
- A stale agent-text inventory fails `make premerge`. Run `make inventory` and commit the updated CSV. To view the Markdown report, run `python3 ci/agent-text-inventory.py --markdown`. The check leaves the CSV untouched.
- State the ponytail rung and why no lower rung holds (`docs/process/README.md`). The reviewer blocks a missing or false rung.
- No force-push to a branch that has a pull request open, and never to `main`.

## Licence

- xOneRS is AGPL-3.0-or-later, and xOneSH also offers it under a commercial license ([LICENSING.md](LICENSING.md)).
- A contribution from outside the maintainers needs the signed line from [CLA.md](CLA.md) in the first pull request. Without it the pull request cannot be merged.
- Do not add code copied from another project unless its license is permissive (MIT, Apache-2.0, BSD or similar) and the pull request names the source and the license. GPL, LGPL and AGPL code cannot be accepted.

## Dependencies

- Dependency bumps are a weekly maintainer batch after the local gates. A security advisory is not held for the batch. Security alerts stay on.

## Scope

- A pull request that changes `xone-chainspec`, `xone-consensus`, `xone-evm` or `xone-state` links its specification page and shows the differential result. The planning tier reviews every consensus pull request.
- Build only code that an XDC network executes today.
- Do not change a consensus RLP encoding, a header hash or a wire format.
- No C or C++ EVM through FFI, no JIT and no parallel EVM without a measurement and an owner decision. No git-revision tracking of an upstream branch for a consensus dependency.
- No direct push to `main`. The owner enables branch protection with `check` and `assurance` as required checks.
