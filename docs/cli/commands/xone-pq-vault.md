# xone pq vault

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Build PQOwnerVault calldata for one vault operation of a post-freeze newcomer, and print the statement digest the owner PQ key signs (bound to the chain id, the vault, its current vault nonce and the operation). Reads only; holds no key and sends nothing. Anyone may relay the signed calldata.

Usage: xone pq vault <COMMAND>

Commands:
  sweep       vaultSweepPQ: sweep the vault balance to --sweep-to.
  resign      vaultResignPQ: resign the vault's candidate on 0x88.
  withdraw    vaultWithdrawAndSweepPQ: withdraw one 0x88 stake record into the vault and sweep it to --sweep-to.
  vote        vaultVotePQ: vote for --target on 0x88 with the value sent along.
  unvote      vaultUnvotePQ: unvote up to --cap wei of the vault's vote for --target on 0x88.
  upload-kyc  vaultUploadKYCPQ: upload the KYC string of the vault's candidate on 0x88.
  help        Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
