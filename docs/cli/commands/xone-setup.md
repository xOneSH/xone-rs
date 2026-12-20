# xone setup

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Guided first-follower setup: collect network, datadir and endpoints, render a config and the next commands, and write them only after confirmation. Cancellation leaves the previous configuration unchanged. A follower plan never enables --mine, so mainnet Gate D stays in force. --plain and NO_COLOR emit no cursor controls.

Usage: xone setup [OPTIONS]

Options:
      --network <network>
          Built-in network (default: apothem). Mainnet and the retired net2040 are not qualified and need --accept-unqualified.

          [possible values: mainnet, apothem, devnet, devnet551, net2040, qnet]

      --role <role>
          Node role. Only follower is accepted; start a producer with --mine (and --mine.mainnet on XDC mainnet).

          [default: follower]

      --install <install>
          How the follower will be installed and started.

          [default: bare]
          [possible values: bare, systemd, docker]

      --datadir <dir>
          Chain datadir (consensus storage lives under <datadir>/xone).

      --workspace <dir>
          Versioned operator workspace, outside consensus storage (default: ./xone-operator).

      --http-addr <addr>
          HTTP JSON-RPC bind address (default: 127.0.0.1).

      --http-port <port>
          HTTP JSON-RPC port (default: 8545).

      --yes
          Apply the rendered config without a confirmation prompt.

      --dry-run
          Render the config and next commands; write nothing.

      --plain
          Plain terminal output with no cursor controls (also implied by NO_COLOR).

      --events <path>
          Write versioned JSON-lines progress events to this file (`-` is stderr). Human output stays separate. Secrets never appear in events.

      --lang <en|hi|mr>
          Language for human setup guidance. Missing translations fall back to English. Command names, error text, JSON keys and --events output stay the same in every locale. The choice is kept in the operator workspace.

      --accept-unqualified
          Plan a follower on a network the support matrix marks not-qualified (mainnet and the retired net2040 today). Without this flag, xone setup refuses them.

  -h, --help
          Print help
```
