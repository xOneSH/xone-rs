# xone signer set-identity

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Load a local keystore or remote signer URL onto a running node over IPC

Usage: xone signer set-identity [OPTIONS] <keystore-or-url>

Arguments:
  <keystore-or-url>
          Local keystore v3 file path or remote signer http(s) URL

Options:
      --password <file>
          Password file (mode 0600) for a local keystore

      --address <0xADDR>
          Expected signer address when using a remote signer URL

      --handover <secs>
          Planned key handover: wait this many seconds (0 = none) instead of the quiet window; a signature of the key seen from another peer still closes the fence for the full window

      --datadir <dir>
          Datadir containing xone.ipc

          [default: xone-data]

      --ipcpath <path>
          IPC socket path (default: <datadir>/xone.ipc)

      --json
          Print machine-readable JSON output

  -h, --help
          Print help
```
