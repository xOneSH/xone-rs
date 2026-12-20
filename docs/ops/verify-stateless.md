# Stateless verification (`xone verify stateless`)

Check a range of blocks from RPC endpoints without holding the state. The tool needs no datadir and no sync.

```
xone verify stateless --rpc http://node:8545 --anchor 0x<hash of block FROM-1> --from 1000 --to 1999 \
  [--witness-rpc http://witness:8545] [--workers N] [--timeout 30] [--rps 20] [--report blocks.jsonl] \
  [--data-dir dir [--code-cache-mb 256]] [--tls-ca ca.pem] [--follow [--poll 2]] [--state witness|proofs] [--no-seal-check] [--network apothem | --genesis g.json --chainspec forks.json]

xone verify stateless --rpc http://node:8545 --block-list blocks.txt [--workers N] [--rps 20] [--report r.jsonl]
```

For each block, in parallel:

1. `debug_getRawBlock` gives the block (endpoints from `--rpc` are tried in order).
2. `debug_executionWitness` gives its witness (`--witness-rpc`, default `--rpc`).
3. `xone_executor::stateless::execute` runs the block on the witness only: the account and storage nodes it
   needs, the contract codes and the ancestor headers. A node the witness lacks stops the block with
   `missing_witness`; nothing is read from a database.
4. The executed state root, receipts root, gas used and bloom are compared with the header.
5. In block order, each block's parent hash must be the previous block's hash, and the first block's the
   `--anchor`. The anchor is the one value the operator trusts: give the hash of block `--from` minus 1.
6. Also in block order, the header's seal is checked (see below). A header that links but was not made by the
   validators is `seal_invalid`.

## State from proofs (`--state proofs`)

`--state witness` (the default) asks `--witness-rpc` for `debug_executionWitness`. An endpoint without it (geth-XDC)
can still be checked with `--state proofs`, which builds the witness itself. For each block:

1. **Trace first.** `debug_traceBlockByNumber` with the `prestateTracer` lists the accounts and slots the block
   accesses. The block's author and coinbase are added. If the trace is not served or not readable, this pass is
   empty and everything is fetched lazily (the report says `trace: unavailable: ...`).
2. **Batch.** `eth_getProof` for those accounts and slots at the parent block, in JSON-RPC batches of 20 accounts
   (64 slots a call), and `eth_getCode` for the contracts among them.
3. **Verify.** Every proof is checked against the parent's state root (an account) or the account's storage root (a
   slot), together with the account fields in the answer; every code against its code hash. An answer that does not
   verify is `proof_invalid` and none of its nodes is used. Nothing from the endpoint enters the witness unchecked.
4. **Execute, and fetch what is missing.** The block runs on the nodes and codes so gathered, with the parent header.
   A node, slot, code or ancestor header that the run reports missing is fetched one at a time (a lazy fetch) and the
   block runs again, at most 64 times. Each lazy fetch is counted in the line's `proofs.lazy` and in the summary's
   `proofs` object (`fetched` for the first pass, `lazy_fetches`, `blocks_without_trace`).

What proofs cannot give, so the block is `missing_witness` and `detail` names it:

- The XDPoS inputs of a block that needs them (masternodes, rewards at an epoch's last block). Use `--state witness`.
- A trie node that only a deletion exposes: when a delete leaves a branch with one child, the root needs that child,
  and no key names it (`eth_getProof` takes a key, not a node). Use `--state witness` for such a block: the
  xOneRS `debug_executionWitness` carries the paths of the nearest keys that remain, which hold that child.

Seal checks, resume, `--block-list` and `--rps` work as in witness mode; `--rps` counts every item of a batch. A
geth-XDC node that is not an archive serves proofs only for recent blocks, so an old range needs an archive endpoint
(not tested here: the tests run against the xOneRS dev node, which serves both forms).

## Progress file and resume (`--data-dir`)

With `--data-dir <dir>` the tool keeps `<dir>/progress.json`: `version`, `chain_id`, `verified_through` (a block),
`hash` (that block's) and `seal_checked`. It is written by temp file and rename, at most once a second and at the end.
The pointer moves only over a contiguous run of `ok` blocks from the anchor: the first block that is not `ok` stops it,
and blocks after it are verified and reported but do not move it. A run that finds the file needs no `--anchor` or
`--from`: it starts at `verified_through + 1` and uses `hash` as the anchor. The hash is checked against the endpoint
like any anchor, so an edited file is refused (exit 2), as is one for another chain. `--from` above the next block is
refused, because it would skip blocks. A resumed run with nothing left to do prints a summary with `blocks: 0` and
exits 0. A file written with `--no-seal-check` (`seal_checked: false`) is not trusted by a run that checks seals.
Without `--follow` a run ends at `--to` or the head it saw at start.

**The pointer does not pass an epoch switch the tool cannot verify.** With the seal check on, a V2 epoch switch
header (every 900 blocks on XDC), or a V1 checkpoint sealed by a masternode only its own list names, or one sealed by an old masternode whose list adds a masternode, names a key twice, keeps fewer than two distinct ones (unless the old list has one), or keeps fewer than two thirds of the anchor epoch's distinct masternodes, and is not the pinned list, is
`seal_unchecked` (see Seal checks), so the pointer stops just below it and the run exits 1. Resuming with the same
`--data-dir` starts from the same hash and stops at the same block every time, and an `--anchor` that differs from the
progress file is refused. To go on, move `progress.json` aside (or use a new `--data-dir`) and start again with
`--from N --anchor <hash of block N-1>`, where block N-1 is the switch block or one above it and the hash comes from a
source you trust. This is needed once per epoch until the tool can derive the switch list itself.

## Follow mode (`--follow`)

`--follow` (not with `--to` or `--block-list`) keeps the run going: when it reaches the head it polls
`eth_blockNumber` every `--poll` seconds (default 2) and verifies the new blocks. The seal check, the link check and
the progress pointer carry over from one pass to the next. Each pass prints one `follow` line (`from`,
`verified_through`, `blocks`, `failed`, `reorgs`).

- **A failure ends the run.** The first block that is not `ok` is printed and the run exits 1 after its pass, with the
  progress file at the last `ok` block. The headers after a refused one cannot be checked, so going on would only
  produce `seal_unchecked`; a restart with the same `--data-dir` retries that block.
- **An epoch switch ends the run.** With the seal check on, a V2 epoch switch is `seal_unchecked` (its list cannot
  be verified), so `--follow` stops there, every 900 blocks on XDC, and a restart with the same `--data-dir` stops at
  the same block. Start again from a new trusted anchor at or above the switch, as described under Progress file.
  With `--follow.derive-pool` (off by default) a switch whose gap block (switch minus `gap`, rounded down to the
  epoch) was checked in the same run is checked instead: the tool proves the 0x88 candidate pool at the gap block
  with `eth_getProof` of the first `--rpc` against that block's state root, removes the penalties the switch header
  lists, cuts to `maxMasternodes`, and the header must list exactly that. The penalties are the header's own (the
  switch's leader is trusted for them; the node recomputes them from the ending epoch), so this is a partial check. The run prints `penalties: header-trusted` to standard error when this check is on.
- **A reorg below the last block checked.** Each look at the head also compares the endpoint's block at that height
  with the hash the run accepted. If it differs, the run looks for the newest block of the last 256 that the endpoint
  still has with the same hash (the common block), prints a `reorg` line (`was_through`, `common`, `hash`), starts the
  seal check again from the common block, lowers the progress pointer to it, and verifies the blocks above it again.
  The `--report` file gets the `reorg` line, and the re-checked blocks come after it. With no shared block in the last
  256 the run stops with exit 2.
- **What it does not do.** It does not wait for finality: a block at the head is checked as soon as it is served, and
  a block whose witness is not ready yet is a failure that ends the run. A reorg that the endpoint hides (it serves the
  old block at that height) is not seen.
- The run ends only on a failure, an error or a signal. The progress file is written after every pass, so a signal
  loses at most the pass in flight.

## Block list (`--block-list`)

`--block-list <file>` verifies the listed blocks only (numbers or `a-b` ranges, separated by newlines, spaces or
commas; `#` starts a comment; sorted, no duplicates; block 0 is refused). It cannot be used with `--anchor`, `--from`,
`--to` or `--data-dir`. With no anchor there is nothing to link the headers to and nothing to take an epoch's
masternodes from: `linked` is `null`, `seal` is `off`, the summary says `"anchored": false` and a line on standard
error says so. An `ok` block then means "this block executes on its witness and matches its own header", not "the
validators made it". Use it to replay blocks of interest, or blocks that failed in a ranged run.

## Rate limit (`--rps`)

`--rps n` allows at most `n` RPC calls a second in all, shared by every worker (block, witness and header calls,
retries included). Without it only the endpoint's own limit applies.

## Seal checks

Unless `--no-seal-check` is given, the tool follows the headers from the anchor with `xone_sync::seal::SealChain`:

- At start it reads block `--from` minus 1 (`debug_getRawHeader`, else the header of `debug_getRawBlock`), requires its
  hash to be `--anchor` (else exit 2), and walks back by parent hash, each header checked against the hash the one
  above it names, to the header that opens its epoch: a V1 checkpoint (a multiple of the epoch), the V2 switch block,
  or a V2 epoch-switch header. Its masternode list is the epoch's. The walk reads at most one epoch of headers
  (900 on XDC) and stops at 4096.
- V1 blocks (geth `verifySeal`, through `xone_consensus::v1::turn`): the seal in the extra data must recover to a
  masternode of the epoch; the creator must not be the creator
  of the parent block (with more than one masternode, outside a checkpoint); and the difficulty must be the one the
  turn rule gives, `len - Hop(len, pre, cur)` over the parent epoch's list, so an out-of-turn block carries the
  difficulty of its place. The parent's creator is recovered from the parent's own seal (for the first block, from the
  anchor's). The checkpoint list becomes the next epoch's. A signer is taken to be a member of its epoch's list;
  geth's snapshot can also hold signers added by votes, which this check does not follow. Not checked in V1: the M2
  co-signature (double validation), the time rules, and that a checkpoint lists the masternodes a re-election gives.
  geth also accepts a checkpoint sealed by a masternode that only the checkpoint's own list names; the tool cannot
  tell that list from a forged one, so such a checkpoint is `seal_unchecked`, with every block after it. geth checks
  the list against the snapshot signers minus penalties (`checkSignersOnCheckpoint`), falling back to the contract
  signers, and skips the check at four fixed heights, which the tool cannot derive: else one old masternode key
  could seal a checkpoint listing only keys it made and forge the rest of the chain. So a checkpoint sealed by an
  old masternode is accepted only when its list is drawn from the old list, names no key twice, and keeps at least
  two thirds (rounded up) of the distinct masternodes of the epoch the run started in (or the old list's only one).
  The floor is fixed when the check starts, so later checkpoints cannot narrow step by step; it is a bound, not
  that recomputation. A colluding set of roughly four ninths of the anchor epoch's keys can still form a V2
  certificate of a list already narrowed to the floor (two thirds of two thirds); an exact-set rule, accepting only the
  old list, would close it. A checkpoint that adds a masternode (a new candidate or a comeback),
  names a key twice, leaves only one, or drops below that floor is `seal_unchecked`, with every block after it;
  start a new `--anchor` past it to check the next epoch.
- V2 blocks: the checks of the light client (`Light::apply_header`): the parent's quorum certificate has a quorum of
  the epoch's masternodes, round and gap number are right, and the header's validator signature is the leader of
  its round's, as coinbase. An epoch-switch header is signed by the leader of the list it carries, not by the old
  epoch's masternodes, and the tool cannot derive that list from candidates and penalties, so the list is not
  trusted: the first V2 block must list the switch block's masternodes (cut to `maxMasternodes`), and any later
  epoch switch inside the range is `seal_unchecked`, with every block after it. To check the next epoch, start a
  new run with an `--anchor` at or above the switch, from a source you trust, or use `--follow.derive-pool`
  (see the epoch-switch item under Follow mode).
- A refused header is not accepted. The headers after it have no accepted parent, so they are `seal_unchecked`
  (not `ok`) until the end of the run. A block whose header cannot be fetched, or does not link, has the same effect.

`--no-seal-check` is for a chain without XDPoS seals (a subnet, which the check refuses with exit 2) or to compare
with a run before this check existed. Blocks then prove only that their headers link.

The chain spec is a built-in network (`--network`) or a private chain (`--genesis` with `--chainspec`, as for the
node). The endpoint's `eth_chainId` must be the spec's, else the tool stops with exit 2.

## Verdicts

| Verdict | Meaning |
|---|---|
| `ok` | Executed on the witness; roots, gas and bloom equal the header; linked to the previous block |
| `root_mismatch` | The state root, receipts root, gas used, bloom or requests hash differs from the header |
| `missing_witness` | No witness, a witness that does not decode, or one without data the block reads |
| `fetch_timeout` | An endpoint timed out (`--timeout`, per call) |
| `fetch_error` | The block was not served by any `--rpc` |
| `exec_error` | The block does not decode, is not the block asked for, or does not execute |
| `chain_break` | The block is `ok` but its parent is not the previous block (or the anchor) |
| `seal_invalid` | The header links but no valid seal, certificate or leader signature makes it (the report's `seal` says why). It takes the place of any verdict except a fetch failure: executing a forged header proves nothing, and `detail` keeps what execution said |
| `proof_invalid` | `--state proofs`: a proof or a code from the endpoint does not verify against the parent state root, a storage root or a code hash |
| `seal_unchecked` | The block is `ok` otherwise, but a header before it was refused, missing or unlinked, or it is (or follows) a V2 epoch switch, or a V1 checkpoint sealed by a masternode only its own list names, or one sealed by an old masternode whose list adds a masternode, names a key twice, keeps fewer than two distinct ones (unless the old list has one), or keeps fewer than two thirds of the anchor epoch's distinct masternodes, and is not the pinned list, whose list cannot be verified, so its seal cannot be checked |

A busy endpoint (HTTP 429 or 503, or JSON-RPC error -32005 "limit exceeded", which the node's own debug limiter gives) is asked again up to eight times, with a wait that doubles from 100 ms to 2 s,
before the call counts as failed. A failed block is recorded and the run goes on.

## Output and exit code

`--report <file>` gets one JSON line per block, in block order: `block`, `hash`, `verdict`, `linked` (`true`,
`false`, or `null` when the previous block's hash is not known), `seal` (`ok`, `invalid: <why>`, `unchecked` or `off`), `detail` and `ms`. Standard output carries only the
lines of failed blocks and a final `summary` line (counts per verdict, workers, seconds). Exit 0: every block `ok`.
Exit 1: a block failed. Exit 2: a bad argument, a wrong chain, or an endpoint that cannot be used at all.

## What a verdict can and cannot say

- A header that does not match its seal is not `root_mismatch`. On XDC the block author, the EVM coinbase, is the
  seal signer. A header with a changed field has another signer, so the block usually needs state the witness does
  not hold (`missing_witness`), and the next block no longer names it as parent (`chain_break`). With the seal check
  on the block is reported `seal_invalid` first, with the execution result in `detail`.
- `root_mismatch` is what a difference in the rules or in the data gives: a verifier with other fork rules than the
  chain, a node that serves a witness for another execution, or a bug in either side. The test
  `rules_that_differ_from_the_chain_give_root_mismatch` uses the first.
- The verifier trusts the endpoints for the block and the witness only as far as the checks above go. With the seal
  check on, a chain of headers that links from the anchor but was not signed by the anchor epoch's masternodes is
  refused or, past a list the tool cannot verify, `seal_unchecked`; a later epoch is checked only as far as the list
  it inherits. Limits: the anchor epoch's masternodes are those of the header that opens it, which only the anchor's
  hash vouches for; a V1 checkpoint is followed only when its list is drawn from the old one, names no key twice, and keeps at least two thirds of the distinct masternodes of the epoch the run started in (or the old list's only one), or is pinned (no re-election check, and the floor then follows the pinned list);
  V2 epoch switches past the first V2 block are not followed; and the V1 rules not listed under Seal checks are not
  checked. Do not call a range "verified by consensus"
  on this output alone.

## https endpoints and a private CA (`--tls-ca`)

`--rpc` and `--witness-rpc` take `http://` or `https://` URLs (port 80 or 443 by default). TLS is rustls with the
aws-lc-rs provider, the same stack as the node's stats client and remote signer, so no OpenSSL is needed. The server
certificate is checked against the built-in web roots (webpki-roots) and the host name in the URL. `--tls-ca file.pem`
adds the CA certificates in that file for a private CA; it applies to the https endpoints only. A failed handshake is
a `fetch_error` that starts with `TLS handshake with host:port`. There is no client certificate and no way to turn
the check off.

## Several addresses and DNS changes

The client resolves the `--rpc` host once and keeps every address. A call tries them in order and uses the first that
connects, so a host that lists an unreachable IPv6 address first still works over IPv4. When no cached address
connects, the client resolves the host again once, keeps the new list and tries it once, so a long `--follow` run
survives an endpoint IP change.

## Contract-code cache (`--data-dir`, `--code-cache-mb`)

With `--state proofs` and `--data-dir`, every contract code fetched with `eth_getCode` is kept in
`<data-dir>/codes/<code hash>.code`, and the next block (or the next run) that needs it reads the file instead of
asking the endpoint. The report counts these as `code_cache_hits` next to `codes` (fetched). The cache is keyed by the
keccak256 of the code, and every read is checked against that hash: a file that does not hash to its name is deleted
and the code is fetched and checked again, so a damaged or planted file is never used. Files are written under a
temporary name and renamed. The total is capped by `--code-cache-mb` (default 256; 0 turns the cache off); when a
write takes it past the cap, the files read longest ago are deleted until it is at 90% of the cap, and one code over a
quarter of the cap is not stored. Files in the directory that are not `<64 hex>.code` are left alone. The witness mode
needs no cache: the codes come in the witness.

## Measured run: Apothem, 2026-11-26

One run on a real chain, read-only, from this tool's host over an SSH port-forward to the loopback RPC of an xOneRS
Apothem node (snap-synced, `--state.disk`, pivot 85,838,467, followed to the head; debug namespace on 127.0.0.1 only):

```
xone verify stateless --network apothem --rpc http://127.0.0.1:<port> --anchor <hash of 85875284> \
  --from 85875285 --to 85875315 --workers 1 --rps 5 --state proofs
```

- 31 blocks, 31 `ok`, every row `seal: ok` and `linked: true`; no `missing_witness`, `proof_invalid` or `root_mismatch`.
  That run predates the epoch-switch rule under Seal checks: with it, blocks 85,875,300 to 85,875,315 are
  `seal_unchecked` (the switch list is not trusted), and a second run anchored at block 85,875,300 checks them.
- The range holds the epoch switch at block 85,875,300 (900 x 95,417). Blocks 85,875,286 and 85,875,301 are the heavy ones:
  each took 126 to 129 lazy account fetches (one `eth_getProof` each) and about 38 s at 5 calls a second; the other
  blocks took 2.5 to 3.8 s.
- Whole run: 160 s, 441 lazy fetches (379 accounts, 62 slots) and 52 batched ones (50 proofs, 2 codes). The node's
  `debug_traceBlockByNumber` (`prestateTracer`) answered but named no account for most blocks, so almost everything
  was fetched lazily; with `--rps 5` that, not execution, sets the time.
- The hashes of blocks 85,875,285, 85,875,300 and 85,875,315 in the report are those of the public Apothem RPC.
- `--state witness` was not run on Apothem. On a `--state.disk` node `debug_executionWitness` answered
  `no state for block hash` for the head and for six older blocks that were tried. It re-executes on the parent's state
  rows, which that node does not hold for an imported block. `--witness.precompute <n>` and `--witness.keep <n>`
 make the witness through the same path, so by the same reading they cannot work on a `--state.disk` node
  either (inferred from the code, not tested). Witness mode needs an endpoint that holds memory state; none was run.

A block that needs more than 1,024 fetches (`ROUNDS`) is `missing_witness`; before 2026-11-26 the limit was 64, and the
heavy block above hit it (`still missing data after 64 fetches`).

## Not in this version

- Measurements of blocks per second per core and memory: none were taken (the run above is limited by `--rps`).
- A run in `--state witness` mode on a real chain (see above).
- `--workers` defaults to the logical cores that `available_parallelism` reports, not the physical cores.

## Tests

`bin/xone/tests/verify_stateless.rs` runs a `--dev` chain with a transfer, a creation that stores a slot, a precompile
call and a TSTORE creation: a clean range of six or more blocks is `ok` and the report has one linked line per block;
a later start with the previous block's hash is `ok`; a wrong anchor is refused with exit 2 (one `chain_break` with `--no-seal-check`); every clean row has `seal: ok`; a witness without state
nodes is `missing_witness`; a changed header is `seal_invalid` plus `chain_break`, and the blocks after it `seal_unchecked`; a header with a zeroed seal is `seal_invalid` (`no valid seal`); Cancun rules against a Shanghai
chain give `root_mismatch` with `invalid gas used`; bad arguments and a wrong chain are refused with exit 2.

The same file covers `--data-dir`, `--block-list` and `--rps`: a first run writes `progress.json`, the next run resumes
after it with no anchor and a run with nothing left is exit 0; the pointer stops before a failed block and the next
run starts there; a progress file with a wrong hash, another chain or no seal checks is refused; a block list runs
only its blocks, unanchored, and refuses block 0, a bad token and `--from` next to it; with `--rps 8` and four workers
the run lasts at least as long as its calls at that rate.

`crates/xone-sync/src/seal.rs` has unit tests with synthetic keys for both eras: V1 seals by a masternode, an outsider
and an unsigned header, the parent's creator again, a difficulty that does not match the turn, an out-of-turn
masternode with its difficulty, a single masternode sealing every block, a checkpoint that rotates the list, a walk back over a chain that does not link; and the V1 to
V2 switch, with a forged leader signature, a missing signature, and a certificate without a quorum.

For `--state proofs`: the same range gives the same verdicts as witness mode, with the trace's accounts counted and
the lazy fetches summed in the summary; a changed balance and a changed proof node each give `proof_invalid` at the
block that used them; a trace that is not readable makes every fetch lazy (`blocks_without_trace`) and changes no
verdict. `crates/xone-sync/src/proofs.rs` has unit tests of the verifier: changed fields, a changed node, a slot proof
for another slot, another root, an unanswered slot, an absent account, a code that does not match its hash.

For `--follow`: a run that starts below the head passes it and the pointer follows new blocks, and a restart resumes
after the pointer; a block that fails ends the run with exit 1 and the pointer before it; a reorg is simulated by an
endpoint that serves another block 6 twice (the probe and the search), after which the run reports the common block
5, checks block 6 again and goes on (block 6 is in the report twice).
