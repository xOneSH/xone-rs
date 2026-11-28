# xone rpc

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Tools for an RPC endpoint.

Usage: xone rpc <COMMAND>

Commands:
  check  Read-only check of an RPC endpoint before an application uses it: chain id (--network or --chain-id), client version, modules, and each required method probed without parameters. A wrong chain is exit 2; an unreachable endpoint or a missing required method is exit 1 and no ready report. Credentials in the URL are neither sent nor printed (#621).
  help   Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
