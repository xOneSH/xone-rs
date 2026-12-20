Closes #  <!-- or "Refs #" when rows of the issue stay open -->

## Evidence per acceptance row

| Row | Test, vector run or report |
|---|---|
|  |  |

## Ponytail rung

- Rung (1-7, see `docs/process/README.md`):
- Why no lower rung holds:

A PR with several changes states the highest rung any part reaches and lists the parts that sit on it.

## Merge danger

- Door: two-way (revert is safe) / one-way (data format, wire, consensus, public API)
- Blast radius: the callers, crates or operators the change reaches

## Gate (final commit)

```
make premerge PYTHON=<python with pytest>   # must end with "premerge: PASS"
cargo fmt --all --check
cargo clippy --locked -p <crates> --all-targets -- -D warnings
cargo test --locked -p <crates> -- --test-threads=1
ci/check-fixtures.sh
ci/check-case-paths.sh
ci/check-layering.sh
ci/check-commits.sh origin/main..HEAD
```

Paste the result line of each command.

## Consensus change (`xone-chainspec`, `xone-consensus`, `xone-evm`, `xone-state`)

- Specification page:
- Differential result (range, mismatches, commit):
- No change to a consensus RLP encoding, a header hash or a wire format: yes / no

## Contributor License Agreement (outside contributors)

First pull request only: paste this, with the name and email of your commits (see `CLA.md`).

```
I have read and agree to the xOneRS Contributor License Agreement (CLA.md, version 0.1).
Signed: <full name> <email>
```
