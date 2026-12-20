# xone attach

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Connect a line REPL to a running node over IPC (default <datadir>/xone.ipc) or --rpc, mapping geth-console calls such as eth.blockNumber and XDPoS.getMasternodes() to JSON-RPC. No JavaScript engine: method calls and literals only. --exec runs one command and exits 1 on an RPC error.

Usage: xone attach [OPTIONS] [ipc-or-url]

Arguments:
  [ipc-or-url]
          IPC path or http:// or https:// URL; a self-signed certificate is not accepted (default: <datadir>/xone.ipc)

Options:
      --datadir <dir>
          Datadir whose xone.ipc is used when no endpoint is given (default: xone-data)

      --ipcpath <path>
          IPC socket path

      --rpc <url>
          HTTP JSON-RPC endpoint instead of IPC

      --exec <cmd>
          Run this command and exit

  -h, --help
          Print help
```
