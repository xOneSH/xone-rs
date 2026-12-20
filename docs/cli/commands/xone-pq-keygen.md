# xone pq keygen

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Make the validator's three role keys (seal, vote, timeout), ML-DSA-65 unless --scheme mldsa87, each from its own operating-system random seed, as <prefix>-seal.json, <prefix>-vote.json and <prefix>-timeout.json (xone-pq-2, mode 0600) under one password. No file is written if any of the three is already there. Prints each file and the keccak256 of its public key; never a seed or the password. The files are what xone pq register --pq.keyfile <prefix>-seal.json and --mine.pq-key read.

Usage: xone pq keygen [OPTIONS] --out <prefix> --password <file>

Options:
      --out <prefix>
          Path prefix of the three key files: <prefix>-seal.json, <prefix>-vote.json, <prefix>-timeout.json

      --scheme <scheme>
          Hybrid consensus scheme of the three keys: mldsa65 (id 0x0002, default; the keys xone pq register sends to the registry 0x...5051) or mldsa87 (id 0x0003, the ecdsa+mldsa87 pair; the registry does not take them, they go in the genesis)

          [default: mldsa65]
          [possible values: mldsa65, mldsa87]

      --password <file>
          Password file (mode 0600) that encrypts all three keys

      --lightkdf
          scrypt N = 2^12 instead of 2^18 (test keys only)

  -h, --help
          Print help
```
