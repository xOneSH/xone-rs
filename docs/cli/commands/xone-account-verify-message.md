# xone account verify-message

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Check that a signature of `account sign-message` (EIP-191, 65 bytes, v 27 or 28, low S) over a message was made by an address (0x or xdc prefix). Prints valid or invalid; exits 1 when it does not match.

Usage: xone account verify-message <--msg <text>|--msgfile <file>> <address> <signature-hex>

Arguments:
  <address>


  <signature-hex>


Options:
      --msg <text>
          Message text.

      --msgfile <file>
          File whose bytes are the message.

  -h, --help
          Print help
```
