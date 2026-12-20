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

      --sums <SHA256SUMS>
          Release SHA256SUMS manifest that lists <binary> (required unless --gpg)

      --sig <file>
          Signature of --sums: minisign (default <sums>.minisig), or with --gpg a detached GPG signature of --sums or the binary

      --pubkey <file>
          minisign public key file (default: the pinned release keys keys/xone-release.minisign.pub and keys/xone-release-2026-v1.minisign.pub, built in; a signature by either verifies)

      --gpg
          Verify a packager GPG signature (--sig, --keyring) instead of the minisign release signature

      --keyring <pub.gpg>
          With --gpg: public key file to import into an isolated GPG keyring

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
