# Contributing to xOneRS

## Branches and tags

- One long-lived branch: `main`. There is no `master`, `develop` or release branch.
- Release tags (`vX.Y.Z`) go on `main`, on the merge commit of the version bump. The tag must equal `v<[workspace.package] version>`. See `docs/ops/release.md`.
- Work happens on a short fix branch from `main`, one branch for one issue slice, merged by pull request.
- A fix branch is merged or closed within 14 days. A branch with no merge after 14 days is closed, and its commit stays reachable from the pull request.

## Pull requests

- Say `Refs #n` in a pull request that leaves rows of the issue open. Say `Closes #n` in the pull request that makes the last row hold.
- Show the evidence for each acceptance row: a test, a vector run or a report, linked or pasted in the body.
- Run the full gate once on the final commit (`cargo fmt --check`, `cargo clippy --locked --workspace --all-targets -- -D warnings`, `cargo test --locked --workspace`). While GitHub Actions is on hold, put the local log in the pull request body.
- A change under `.github/workflows/` also passes `ci/check-workflows.sh` with actionlint 1.7.7 (`go install github.com/rhysd/actionlint/cmd/actionlint@v1.7.7`, shellcheck on the path) and zizmor 1.33.1 (`pipx install zizmor==1.33.1`). Rule ignores go in `.github/zizmor.yml`, each with its workflow, line and reason.
- Apply the ponytail ladder in `docs/process/README.md`. Mark a deliberate shortcut with a `ponytail:` comment.

## Licence and CLA

- xOneRS is AGPL-3.0-or-later, and xOneSH also offers it under a commercial license ([LICENSING.md](LICENSING.md)).
- Every contribution from outside the maintainers needs the [Contributor License Agreement](CLA.md): put the signed line from `CLA.md` in the description of your first pull request. Without it the pull request can't be merged, because xOneSH could not offer that code under the commercial license.
- Don't add code copied from other projects unless its license is permissive (MIT, Apache-2.0, BSD or similar) and you name its source and license in the pull request. GPL, LGPL and AGPL code can't be accepted for the same reason.

## Commits

- **Maintainer commits** (author email of a maintainer identity): author and committer are `AnilChinchawale <29918376+AnilChinchawale@users.noreply.github.com>` or `Anil Chinchawale <anil@xdcindia.com>`. The trailers are exactly these three lines and no other trailer:
  - `Co-authored-by: AnilChinchawale <29918376+AnilChinchawale@users.noreply.github.com>`
  - `Co-authored-by: AnilChinchawaleXDC <270199611+AnilChinchawaleXDC@users.noreply.github.com>`
  - `Co-authored-by: MestryOmkar <36405230+MestryOmkar@users.noreply.github.com>`
  `anil24593@gmail.com` is also a maintainer address: the identity and trailer checks apply, and the script prints a warning rather than failing. A GitHub web-UI squash may have committer `GitHub <noreply@github.com>` only when the author already passes that check.
- **Outside contributors** use their own name and email and need no trailers; the signed CLA line in the pull request covers the contribution.
- A commit title must not start with `WIP` or `Draft`.
- `ci/check-commits.sh` checks this for every commit of a pull request (`ci/test-check-commits.sh` holds its failing fixtures).
- No AI or tool attribution in a commit message or a pull request body.
- No force-push to a branch that has a pull request open, and never to `main`.

## Dependency updates

- Automatic version-update pull requests are off. Dependency bumps for Cargo, GitHub Actions and the `Dockerfile` base are batched weekly into one maintainer commit that lands after the local gates (`cargo deny --locked check`, `cargo audit`, the full gate above).
- An urgent security advisory is not held for the weekly batch. Security alerts stay on in the repository settings.
- Workflow actions keep the 40-character hash pins that `ci/check-workflows.sh` requires.

## Version stamp

`xone --version` is the one version string: `xone/v<semver>-<commit8>[-dirty]-<DDMMYYYY>/<os>-<arch>/rustc<version>`. The p2p client name, `web3_clientVersion`, the ethstats `node` and `client` fields and the `xone_build_info` label read the same string. The word `unknown` must not appear in it. A release build refuses a stamp with `unknown` or `-dirty`. Before v0.3.0 the client name was `xOneRS`; the Engine `engine_getClientVersionV1` `name` is `xone` and its `code` stays `XR`.

## Scope and conduct

- A pull request that changes `xone-chainspec`, `xone-consensus`, `xone-evm` or `xone-state` links its specification page and shows the differential result (range, mismatches, commit). The planning tier reviews every consensus pull request (plan K3).
- Build only code that an XDC network executes today (plan K9).
- Do not change a consensus RLP encoding, a header hash or a wire format (plan B10, line 3).
- No C or C++ EVM through FFI, no JIT and no parallel EVM without a measurement and an owner decision. No git-revision tracking of an upstream branch for a consensus dependency (plan C13).
- No direct push to `main`. The owner enables branch protection with `check` and `assurance` as required checks.
