# xone rpcdaemon

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Run a read-only JSON-RPC worker in a separate process against the node's authenticated pinned state service (#540). Killing this process does not stop the node. Remote access requires --rpc.state-token (or <datadir>/rpc-state.token). Stale view IDs after a reorg are refused.

Usage: xone rpcdaemon [OPTIONS] --rpc.state-url <addr-or-path>

Options:
      --rpc.state-url <addr-or-path>
          State service address (host:port) or Unix socket path

      --rpc.state-token <token>
          Shared token; default is <datadir>/rpc-state.token

      --datadir <dir>
          Datadir used to find rpc-state.token (default: xone-data)

      --http.addr <addr>
          HTTP listen address (default 127.0.0.1)

      --http.port <port>
          HTTP listen port (default 8545)

  -h, --help
          Print help
```
