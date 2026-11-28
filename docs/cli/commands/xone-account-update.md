# xone account update

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Re-encrypt an account with a new password.

Usage: xone account update [OPTIONS] <address>

Arguments:
  <address>


Options:
      --password <file>
          File whose first line is the password (mode 0600). Without it the password is typed at the terminal, hidden (twice for a new password); a non-terminal input needs this flag.

      --new-password <file>
          File whose first line is the new password (mode 0600); without it, typed twice at the terminal.

      --lightkdf
          Light scrypt (N=4096, p=6) instead of geth's standard (N=262144, p=1).

      --datadir <dir>


      --keydir <dir>
          Keystore directory (default <datadir>/keystore).

  -h, --help
          Print help
```
