# xone exit

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Stop a running node gracefully, optionally waiting for a safe restart window with no upcoming validator turn or epoch switch.

Usage: xone exit [OPTIONS]

Options:
      --wait-for-restart-window
          Poll xone_restartWindow over IPC until idleSeconds >= --min-idle

      --min-idle <secs>
          Minimum idle seconds required before stopping a validator

          [default: 30]

      --timeout <secs>
          Maximum seconds to wait for a restart window

          [default: 600]

      --interval <secs>
          Polling interval in seconds

          [default: 1]

      --datadir <dir>
          Datadir containing xone.ipc (and xone.pid when --pidfile is not given)

          [default: xone-data]

      --pidfile <file>
          The node's --pidfile, read for the process id when the IPC reply has none (default: <datadir>/xone.pid)

      --ipcpath <path>
          IPC socket path (default: <datadir>/xone.ipc)

      --pid <pid>
          Override target process ID

      --dry-run
          Wait for the window and print it without sending SIGTERM

      --json
          Print machine-readable JSON output

  -h, --help
          Print help
```
