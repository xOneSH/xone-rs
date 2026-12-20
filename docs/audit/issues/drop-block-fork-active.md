# Remove the unused block-fork helper

Summary: `block_fork_active` has no caller. Header checks use a private copy of the same test.

## What

Remove `block_fork_active` from the EIP-7910 module. Leave `config_block` as it is.

## Why

The function is at `crates/xone-chainspec/src/eip7910.rs:127-131` before this change. A search of the tree for the name returns that definition only. The crate is not published.

Header checks use this private function instead:

```178:183:crates/xone-consensus/src/verify/eth_header.rs
fn config_block(spec: &ChainSpec, name: &str, n: u64) -> bool {
    spec.eip7910
        .as_ref()
        .is_some_and(|e| e.block_forks.iter().any(|(b, k)| k == name && n >= *b))
}
```

`*b <= number` and `n >= *b` are the same test. Deleting the unused function does not change `config_block`.

This cut is the unreferenced-item row of the half-cut plan (tracker 4623). It does not replace that plan.

## Proposed change

Delete the function and its doc comment. Do not edit `config_block`.

## Acceptance criteria

- A search for `block_fork_active` returns no hit.
- `cargo fmt --all --check` exits 0.
- `cargo clippy -p xone-chainspec --all-targets -- -D warnings` exits 0.
- `cargo test --locked -p xone-chainspec -- --test-threads=1` exits 0.
- `ci/check-commits.sh` on the branch exits 0.

The crate has no `evm2-backend` feature. The file is the same in a build with that feature and in a build without it.

## Risk and blast radius

Low. No flag, RPC method, config key or on-disk field uses this function. Callers of `config_block` do not change.

## Diagram

```mermaid
flowchart LR
  subgraph before [Before]
    H[header check] --> C[config_block]
    U[block_fork_active] -.-> N[no caller]
  end
  subgraph after [After]
    H2[header check] --> C2[config_block]
  end
```

## Verification steps

```
cargo fmt --all --check
cargo clippy -p xone-chainspec --all-targets -- -D warnings
cargo test --locked -p xone-chainspec -- --test-threads=1
bash ci/check-commits.sh origin/main..HEAD
```

## Out of scope

Do not fold `config_block` into a shared helper. That edit touches header checks. Tracker 4649 already owns copy-paste and has a remote branch.
