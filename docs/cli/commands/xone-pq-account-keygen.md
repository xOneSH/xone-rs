# xone pq account-keygen

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Make one type 0x50 account key of any scheme the PQ keystore stores (ML-DSA-44, -65, -87 or one of the twelve SLH-DSA sets), from the operating-system random source, as an xone-pq-2 file (mode 0600) read back with its key pair check. An existing file is never overwritten. Prints the file, the scheme and the keccak256 of the public key; never the secret or the password. The file is what xone pq send --key reads.

Usage: xone pq account-keygen [OPTIONS] --scheme <id|name> --out <file> --password <file>

Options:
      --scheme <id|name>
          Account scheme: an id (8, 0x8, 0x15) or a name with case and dashes ignored (mldsa44, mldsa65, mldsa87, slh-dsa-sha2-128s ... slh-dsa-shake-256f)

      --out <file>
          The key file to write, mode 0600; an existing file is refused

      --password <file>
          Password file (mode 0600) that encrypts the key

      --lightkdf
          scrypt N = 2^12 instead of 2^18 (test keys only)

  -h, --help
          Print help
```
