# RPC send policy

`--rpc.send-policy <file>` limits what a guarded sender may submit through `eth_sendRawTransaction`
(and `eth_sendRawTransactionSync`). The check runs before the pool. The flag is off by default, and a
sender that the file does not list is not checked. The file is read at start; a bad file stops
the start.

The node reads the file again when its contents change (about once a second, including an atomic
replace) and on `SIGHUP` (`kill -HUP <pid>`). A good file replaces the rules at once and the node
logs `reloaded --rpc.send-policy on SIGHUP: <n> guarded senders` or `reloaded --rpc.send-policy
after the file changed: <n> guarded senders`. A bad or missing file on reload logs the error with
its line number and fails closed: every guarded sender of the last good file is refused, with an
error that says the rule file is unusable, until a later reload loads a valid file. Senders that
the last good file does not list are not affected. `--rpc.send-policy.warn-only` does not apply
while the file is unusable.

```
# payout key
from 0x1111111111111111111111111111111111111111
to   0x2222222222222222222222222222222222222222 5000000000000000000
token 0x3333333333333333333333333333333333333333
grant 0x4444444444444444444444444444444444444444
fee  100000000000000000
cap  20000000000000000000 86400
```

- `from <addr>` opens a guarded sender. The rules below it belong to that sender.
- `to <addr> [max wei]` allows a destination and, with a number, the largest value of one transaction.
  A guarded sender can send only to destinations listed by `to` or `token`.
- `token <addr>` allows calls to an ERC-20/XRC-20 contract, but only `transfer`, `transferFrom`,
  `approve` and `increaseAllowance` with no value attached, and only when the recipient (`transfer`,
  `transferFrom`) or spender (`approve`, `increaseAllowance`) is listed by `grant`. Any other call to
  that contract is refused. A `to` rule for the same address wins and allows any call to it.
- `grant <addr>` lists an allowed token recipient or spender, and an allowed EIP-7702 delegate. A
  type-4 transaction with an authorization signed by a guarded sender is refused unless the delegate is
  listed by that sender's `grant`. An authorization that delegates to the zero address (a revocation)
  needs no `grant`. A `grant` is not a destination: sending to it needs a `to` rule.
- `fee <max wei>` limits `gas * max fee` of one transaction.
- `cap <max wei> <seconds>` limits the sum of `value + gas * max fee` over the rolling window. An
  entry counts while its age is less than `seconds`. At exactly `seconds` it stops counting.
  Each accepted submission is appended to the journal so the window survives a restart. The same
  transaction hash is counted once. The journal is `--rpc.send-policy.journal`, or
  `<rule-file>.journal` beside the rule file when that flag is unset.
- Contract creation from a guarded sender is refused.
- `--rpc.send-policy.warn-only` logs the broken rule and still submits the transaction. The spend
  is still journaled.

Refusals identify the relevant line in the active rules. When a destination or delegate has no
matching rule, or a guarded sender attempts contract creation, the error points to the sender's
`from` line. For a token call missing a recipient or spender grant, it points to the `token` line.

`xone_rpc_send_policy_total{rule}` counts each broken rule by kind
(`unusable`, `create`, `destination`, `value`, `token`, `grant`, `fee`, `cap`), warn-only included.
