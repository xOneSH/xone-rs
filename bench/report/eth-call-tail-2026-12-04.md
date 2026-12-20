# eth_call tail under block production, local, 2026-12-04

Question: does a commit of a new block add to the `eth_call` p99? Local only: one
`--dev` node of main of 4 Dec 2026 (release build), one loopback HTTP connection per client,
`eth_call` to the identity precompile, 3,000 calls per client after 500 warm-up, the RPC token
bucket lifted. `--dev.period 60` is the idle case, `--dev.period 1` seals one block a second.
Three trials each. Driver: a throwaway Python script (not committed) that sends
`{"method":"eth_call","params":[{"to":"0x0000000000000000000000000000000000000004","data":"0x00"},"latest"]}`
over keep-alive HTTP and times each reply; the node was `xone --dev --dev.period N`. The host is shared and loaded by other builds, so the absolute values are noisy.

| clients | blocks | p50 ms (3 trials) | p99 ms (3 trials) |
|---|---|---|---|
| 1 | idle | 0.33 / 0.49 / 0.52 | 10.3 / 15.8 / 26.0 |
| 1 | 1 per second | 0.32 / 0.43 / 0.37 | 10.8 / 19.6 / 13.0 |
| 8 | idle | 2.71 / 2.65 / 2.05 | 16.9 / 16.0 / 16.6 |
| 8 | 1 per second | 2.90 / 2.05 / 1.99 | 19.1 / 12.7 / 15.5 |

Block production does not move the tail beyond the trial-to-trial spread. The root cause named in
the issue thread, `with_block` holding the store read lock and `History.inner` across the EVM run,
no longer exists on main: calls run on an owned view and
`import_is_not_blocked_by_a_long_eth_call` covers it. The p99 on the board came from a build of
1 December that predates those two changes, and its "baseline" is a single follower sample that
leaks through the `server!="A"` filter. Empty dev blocks are a weak load: this does not replace a
run of main on the Apothem validator.
