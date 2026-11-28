# xone upgrade prepare

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Verify a release signature and checksum and stage the binary under <datadir>/upgrades/<name>/

Usage: xone upgrade prepare [OPTIONS] --at <block> <binary>

Arguments:
  <binary>
          Path to the new xone binary

Options:
      --at <block>
          Fork/halt block height for the switch

      --name <name>
          Upgrade name (default: block-<at>)

      --sig <file>
          Detached GPG signature (.sig/.asc) for the binary or --sums file

      --sums <SHA256SUMS>
          SHA256SUMS manifest covered by --sig

      --keyring <pub.gpg>
          Public key file to import into an isolated GPG keyring

      --sha256 <hex>
          Expected SHA-256 digest of <binary>

      --datadir <dir>
          Node datadir

          [default: xone-data]

      --force
          Replace an existing staged upgrade plan

      --json
          Print machine-readable JSON output

  -h, --help
          Print help
```
