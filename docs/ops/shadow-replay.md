# Shadow replay (`xone db shadow-replay`, #2586)

Run stored canonical blocks under a candidate chain spec, before its forks activate, and see what
the candidate rules would change on real traffic (Tempo `--shadow-replay`).

```
xone db shadow-replay --datadir <dir> --candidate candidate-forks.json --from N --to M [--out findings.json] [--expect rules.toml] [--fail-on-unexplained]
```

- The candidate is a fork table of one network (the `--chainspec` format) or a geth genesis JSON,
  for the datadir's chain id. Copy the current table and move the fork block you want to test.
- Each block runs on the same parent state twice: the **control** arm with the datadir's spec must
  reproduce the stored receipts (else the replay stops), and the **shadow** arm uses the
  candidate. The control result is carried into the next block, so one difference does not
  cause false later differences.
- Per transaction: `status`, `halt`, `output` (return data) and `logs` findings. Per block:
  `block` (the candidate refuses it) and `state` (net account or storage change, without the
  balances of the senders and the fee recipient). Gas-only differences are counted (`gasOnly`).
- Output: one JSON line per finding and a summary line; `--out` writes both as one file.
  Nothing is written to the datadir; stop the node first.

## Expectations (`--expect`)

A fork changes some behaviour on purpose. `--expect <file>` loads a TOML file of rules (one per fork, for
example `conformance/shadow/<fork>.toml`). A finding that a rule matches is `expected` and carries the rule id;
every other finding is `unexplained`.

```toml
[[rule]]
id = "eip-1153-tstore"          # required, unique
why = "Cancun adds TSTORE"      # documentation only
kind = "status"                 # block | status | halt | output | logs | state
create = true                   # creations only (false: not creations)
to = "0x..."                    # the transaction target
from_block = 100                # first block the rule applies to
to_block = 200                  # last block
detail = "shadow success true"  # text the finding's detail contains
```

All matchers given in a rule must hold, and the first matching rule wins. A rule with no matcher is refused,
because it would explain every finding. A block-level finding (`block`, `state`) has no target and is not a
creation, so `to` and `create` never match it; match those with `kind` and `detail`. A change often shows as
two findings (a creation that now succeeds is a `status` finding and the new account a `state` finding), so a
rule is usually needed for each.

Each finding line has `to` and `rule` (`unexplained` when no rule matches). The summary counts `findings`
(unexplained), `expected`, `byKind` (unexplained) and `byRule`. `--fail-on-unexplained` exits 1 when any finding
is unexplained: with a no-op candidate the acceptance is zero findings.

## Live mode (`--shadow-replay`)

```
xone --shadow-replay candidate-forks.json [--shadow-replay.expect rules.toml] ...
```

A follower (or any node) runs each new canonical block a second time under the candidate, on a worker thread, and
counts the differences. Import does not wait for it, and nothing is written to the datadir.

- The candidate and the rules are the same files as in the offline command, for the node's chain id. Both are read
  and checked at start: a bad file, a rule without a matcher, or `--shadow-replay.expect` without
  `--shadow-replay` stops the start.
- Per block the control arm still has to reproduce the block's receipts. If it does not, the live replay **stops**
  (`xone_shadow_stopped 1`, one log line) and the node carries on.
- The worker replays the newest queued block. When it is behind, older queued blocks are not replayed and
  count as `xone_shadow_skipped_total`; so does a block whose parent state the node no longer holds.
  A reorg is replayed as the new blocks arrive; the replaced ones are not unwound (nothing was written).
- Each block runs on its parent's post-state alone: the live replay does not carry the control diff from block to
  block as the offline run does, so a difference in one block cannot show in the next.
- The node logs each unexplained finding as `shadow-replay: {json}` (the offline finding line), at most 20 per
  window, and a summary line every 1,000 replayed blocks, with the number of lines left out.

| Metric | Meaning |
|---|---|
| `xone_shadow_blocks_total` | Blocks replayed under the candidate |
| `xone_shadow_findings_total{kind}` | Unexplained findings by kind (`block`, `status`, `halt`, `output`, `logs`, `state`) |
| `xone_shadow_expected_total` | Findings an expectation rule explains |
| `xone_shadow_gas_only_total` | Transactions that only use a different amount of gas |
| `xone_shadow_skipped_total` | New blocks not replayed |
| `xone_shadow_stopped` | 1 after a control-arm failure |

Alert on `increase(xone_shadow_findings_total[1h]) > 0` once the expectation file for the fork is complete, and on
`xone_shadow_stopped == 1` always.

Tests: `bin/xone/tests/dev_shadow_live.rs` runs a `--dev` chain with a Cancun candidate (a `status` and a `state`
finding, then both explained by rules) and replays a repriced MODEXP offline (Osaka, EIP-7883: a gas-only
difference and no finding). A candidate without a precompile the chain has (no Prague, so no BLS12-381 G1ADD
at 0x0b) gives a finding for the call to it.

Blocks where the candidate gives the chain's own EVM rules and precompile set (its fork is already active on the
chain, or not yet different) run the control arm only and count as `sameRules` in the summary, offline and live.
A datadir replayed with a `--chainspec` that is not the one it was made under is refused before any block; a
live control failure stops the replay and sets `xone_shadow_stopped`.

Not yet: a measured run over the last 100,000 Apothem blocks and a shipped `conformance/shadow/<fork>.toml`, both
need a live datadir and the fork's own rules. Within one block the shadow arm runs on its own earlier
transactions, not on the control's.
