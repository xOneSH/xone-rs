# xone sync-status

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Show a running node's sync progress over its RPC: empty, syncing (block, target, %), caught up or stale head, and why it is not progressing.

Usage: xone sync-status [OPTIONS]

Options:
      --rpc <url>
          The node RPC: http:// or https:// (the certificate is checked against the built-in web roots; a self-signed certificate is not accepted)

          [default: http://127.0.0.1:8545]

      --interval <secs>
          [default: 10]

      --count <n>
          Samples to print; 0 watches until interrupted (two or more detect no progress)

          [default: 1]

      --max-age <secs>
          A head older than this is stale

          [default: 60]

      --json
          One JSON object per sample: stage (empty, syncing, caught-up, stale-head, no-progress or unreachable), head, head_time, head_age_s, target, behind, peers

  -h, --help
          Print help
```
