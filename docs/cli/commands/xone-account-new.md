# xone account new

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Create a new key and store it encrypted.

Usage: xone account new [OPTIONS]

Options:
      --password <file>
          File whose first line is the password (mode 0600). Without it the password is typed at the terminal, hidden (twice for a new password); a non-terminal input needs this flag.

      --lightkdf
          Light scrypt (N=4096, p=6) instead of geth's standard (N=262144, p=1).

      --datadir <dir>


      --keydir <dir>
          Keystore directory (default <datadir>/keystore).

  -h, --help
          Print help
```
