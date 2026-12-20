# xone pq status

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Read-only, in every build: for each candidate of the 0x88 contract (or each --address), whether its vote-role PQ key is registered in the registry 0x...5051 for one registry epoch (default targetEpoch()), with the algorithm id and valid_from_epoch, then the registered count against the proposed readiness minimum max(4, ceil(2/3 x current set)). The node does not apply that gate. A second line shows the chain PQ policy (xdc_pqPolicy: policyHash, account schemes, heights) or none. With --address the count covers only the given validators and is not judged against the minimum. All reads are pinned to the head block. Exit 2 when the node cannot be read, answers with an error (also for the size of the current set), or has no registry or no 0x88 contract.

Usage: xone pq status [OPTIONS]

Options:
      --rpc <url>
          RPC of a node of the chain: http:// or https://

          [default: http://127.0.0.1:8545]

      --epoch <n>
          Registry epoch to read (default: targetEpoch() of the registry, the first epoch a change sent now reaches)

      --address <addr>
          Read only this validator; repeat for more, a repeated address is read once (default: the active candidates of 0x88). The count is then not judged against the minimum

  -h, --help
          Print help
```
