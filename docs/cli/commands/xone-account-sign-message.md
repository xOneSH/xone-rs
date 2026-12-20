# xone account sign-message

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Sign a text message (EIP-191 personal_sign, as geth `ethkey signmessage`) with a keystore key and print the address and the 65-byte r||s||v signature (v 27 or 28). Decrypts in memory only; the key and password are never printed.

Usage: xone account sign-message [OPTIONS] --keystore <file> <--msg <text>|--msgfile <file>>

Options:
      --keystore <file>
          Keystore file of the signing key.

      --password <file>
          File whose first line is the password (mode 0600). Without it the password is typed at the terminal, hidden (twice for a new password); a non-terminal input needs this flag.

      --msg <text>
          Message text.

      --msgfile <file>
          File whose bytes are the message.

      --json
          Print JSON.

  -h, --help
          Print help
```
