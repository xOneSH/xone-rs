# xone account roles

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Report the node's identities without unlocking: the p2p node id (nodekey), the validator address and its keystore file, and the password file. Prints no secret.

Usage: xone account roles [OPTIONS]

Options:
      --etherbase <address>
          Configured validator address (--miner.etherbase); unset: a follower.

      --password <file>
          Configured password file; only its presence and mode are checked.

      --datadir <dir>


      --keydir <dir>
          Keystore directory (default <datadir>/keystore).

  -h, --help
          Print help
```
