# xone db shadow-replay

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run stored blocks under a candidate chain spec and report what its rules would change (#2586). Each block runs on the same parent state with the datadir's spec (control, which must reproduce the stored receipts) and with the candidate; the control result is carried forward. Per transaction it compares status, halt reason, return data and logs, per block the net state change without the senders' and fee recipient's balances; gas-only differences are counted. Prints one JSON line per finding and a summary. With --expect, a finding that a rule of the expectations file matches is marked with that rule's id and counted as expected, every other finding is `unexplained`; the summary's findings counts the unexplained ones. Nothing is written. The node must be stopped.

Usage: xone db shadow-replay [OPTIONS] --candidate <file> --from <n> --to <n>

Options:
      --datadir <dir>


      --candidate <file>
          The candidate spec: a fork table of one network (--chainspec format) or a geth genesis JSON, for the datadir's chain id.

      --from <n>
          First block (at least 1).

      --to <n>
          Last block.

      --out <file>
          Also write the findings and the summary as one JSON file.

      --expect <file>
          Expectations of the fork (conformance/shadow/<fork>.toml): [[rule]] tables with an id and matchers kind, to, create, from_block, to_block, detail. A rule with no matcher is refused.

      --fail-on-unexplained
          Exit 1 when a finding is not explained by an expectation rule (every finding, without --expect).

      --genesis <file>
          Genesis JSON of a private chain (as --override.genesis).

      --chainspec <file>
          Fork table of a private chain (as --chainspec).

  -h, --help
          Print help
```
