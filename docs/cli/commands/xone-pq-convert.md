# xone pq convert

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Rewrite a PQ key file as xone-pq-2 under the same password: an xone-pq-1 file made by GP5 geth account pq-keygen, or an xone-pq-2 file. The MAC and the ML-DSA-65 key pair are checked first. The node reads both versions; this only moves a key to the current format.

Usage: xone pq convert [OPTIONS] --in <file> --out <file> --password <file>

Options:
      --in <file>
          The PQ key file to read (xone-pq-1 or xone-pq-2)

      --out <file>
          The xone-pq-2 file to write, mode 0600; an existing file is refused

      --password <file>
          Password file of the key; the new file uses the same password

      --lightkdf
          scrypt N = 2^12 instead of 2^18 (test keys only)

  -h, --help
          Print help
```
