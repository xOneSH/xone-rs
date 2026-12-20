# xone engine

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Engine API tools.

Usage: xone engine <COMMAND>

Commands:
  replay  Feed the engine_* calls recorded by --debug.engine-record to a node started on a COPY of a datadir, and print each response that differs from the recorded one. Give the node flags before `engine` (--chain or a network flag, --datadir <copy>, and free --authrpc.port, --http.port, --port when a node runs on this host); the node starts as a child process, without discovery or peers, and stops at the end. A datadir that another process uses is refused. Exit 1 when a response differs. No call is skipped or changed; getPayload answers can differ because a payload is built again.
  help    Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
