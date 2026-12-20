# xone verify stateless

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Check a range of blocks from RPC endpoints: fetch each block and its debug_executionWitness, execute it on the witness only, compare the state root, receipts root, gas used and bloom with the header, and check that the headers link by parent hash from a trusted anchor hash and that the validators made them (XDPoS V1 seals, V2 quorum certificates and leader signatures, from the masternodes of the anchor's epoch). One JSON line per block in --report; a failed block is recorded and the run goes on. Exit 0 when every block is ok, 1 when one failed, 2 on a bad argument or an unusable endpoint. No code cache or --follow yet.

Usage: xone verify stateless [OPTIONS] --rpc <url>

Options:
      --rpc <url>
          Endpoint that serves the blocks (repeatable; tried in order). http:// or https:// (certificate checked against the built-in web roots, plus --tls-ca).

      --witness-rpc <url>
          Endpoint that serves debug_executionWitness (repeatable; default: --rpc).

      --anchor <0xhash>
          Trusted hash of block --from minus 1; the first block must name it as its parent. Required on a first run (a progress file in --data-dir replaces it).

      --from <n>
          First block (at least 1). Required on a first run; a resumed run starts after the progress file.

      --to <n>
          Last block (default: the head of the first --rpc that answers).

      --data-dir <dir>
          Keep progress.json here (temp file and rename): the last block of a contiguous run of ok blocks and its hash. A run that finds it resumes after that block.

      --block-list <file>
          Verify only the blocks in this file (numbers or a-b ranges, separated by newlines, spaces or commas; # starts a comment). No anchor: the headers are not linked or sealed, and the summary says anchored false.

      --tls-ca <file.pem>
          Also trust the CA certificates in this PEM file for https endpoints (a private CA).

      --code-cache-mb <mb>
          With --data-dir and --state proofs: keep fetched contract code in <data-dir>/codes, at most this many MB (least recently used files go first); every file is checked against its code hash on read. 0 turns the cache off.

          [default: 256]

      --rps <n>
          At most n RPC calls per second in all, over every worker (default: no limit).

      --workers <n>
          Parallel workers (default: the cores of this machine).

      --timeout <secs>
          Per RPC call.

          [default: 30]

      --report <file.jsonl>
          Write one JSON line per block, in block order.

      --state <state>
          Where the witness comes from: witness (debug_executionWitness of --witness-rpc) or proofs (built from a prestateTracer trace, batched eth_getProof and eth_getCode of --witness-rpc at the parent block; every proof is checked against the parent state root; accesses the trace missed are fetched one by one and counted).

          [default: witness]
          [possible values: witness, proofs]

      --follow
          Keep going: when the run reaches the head, poll it (--poll) and verify new blocks as they come. Stops with exit 1 at the first block that is not ok, with the progress file at the last ok block. A reorg below the last block checked is found by hash; the run goes back to the last block both chains share (within 256 blocks), checks the new blocks and lowers the progress pointer.

      --follow.derive-pool
          Check a V2 epoch switch past the anchor's epoch instead of stopping there: its list must be the 0x88 candidate pool at its gap block (eth_getProof of the first --rpc, every proof checked against that block's state root) without the penalties the switch header lists, cut to maxMasternodes. The penalties are the header's own, not recomputed: they must name every member of the old list and every miner below the epoch minimum, no one at or above it, and no one outside the old list and the previous switch's penalties (the sign-tx comeback is not checked). Off by default.

      --poll <secs>
          With --follow: seconds between looks at the head (default 2).

      --no-seal-check
          Do not check the validators' seals and certificates on the headers (needed for a chain without XDPoS seals, such as a subnet; the blocks then prove only that their headers link).

      --network <network>
          Built-in XDC network (default: the node default).

          [possible values: mainnet, apothem, devnet, net2040]

      --genesis <file>
          Genesis file of a private chain.

      --chainspec <file>
          Fork table of a private chain (as --chainspec of the node).

  -h, --help
          Print help
```
