# xone account

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Manage keystore accounts: new, import, list, roles, export, verify-export, sign-message, verify-message, delete, update, safety-export, safety-import.

Usage: xone account <COMMAND>

Commands:
  list             Print the accounts of the keystore directory.
  roles            Report the node's identities without unlocking: the p2p node id (nodekey), the validator address and its keystore file, and the password file. Prints no secret.
  export           Copy keystore files (encrypted only) into a new backup directory with a manifest of addresses and digests. No password, no safety record, nothing decrypted.
  verify-export    Check a backup made by `account export` against its manifest.
  sign-message     Sign a text message (EIP-191 personal_sign, as geth `ethkey signmessage`) with a keystore key and print the address and the 65-byte r||s||v signature (v 27 or 28). Decrypts in memory only; the key and password are never printed.
  verify-message   Check that a signature of `account sign-message` (EIP-191, 65 bytes, v 27 or 28, low S) over a message was made by an address (0x or xdc prefix). Prints valid or invalid; exits 1 when it does not match.
  verify-backup    Check that a keystore file (a backup) unlocks with its password and holds the expected address. Decrypts in memory only; writes no key file, safety record or transaction.
  new              Create a new key and store it encrypted.
  import           Encrypt a hex private key file into the keystore.
  import-keystore  Copy an existing encrypted keystore file (V3) into the keystore unchanged, after checking it unlocks with --password and its address matches. No raw key needed; an address already present is refused.
  delete           Remove one keystore file after a verified backup, only when the node is stopped. Default is a dry run; --apply performs the removal. The signer safety record is not touched.
  update           Re-encrypt an account with a new password.
  safety-export    Write an EIP-3076-style XDC slashing-protection interchange document (`xdc-1`) from the datadir's signer safety record. No private keys or passwords are included.
  safety-import    Import an XDC slashing-protection interchange document into the datadir's signer safety record. Wrong genesis roots and lower history are refused; a successful import never weakens existing watermarks. Stop the node first.
  help             Print this message or the help of the given subcommand(s)

Options:
  -h, --help
          Print help
```
