# xone snapshot publish

Generated from the clap tree by the `command_pages_are_current` test; do not edit by hand.

```text
Stream an authenticated snapshot of the datadir to object storage, verify the uploaded bytes, then write catalog metadata and a latest pointer (#712). Importers must still pass the immutable archive URL and --checksum plus --pins; do not trust latest alone.

Usage: xone snapshot publish [OPTIONS] --datadir <dir> --endpoint <url> --bucket <name>

Options:
      --datadir <dir>


      --endpoint <url>
          S3-compatible endpoint (https:// preferred). Plaintext HTTP is allowed only on a loopback host, unless --allow-insecure-http is set.

      --bucket <name>


      --prefix <key>
          Key prefix under the bucket. Archives are stored as <prefix>/<network>/<genesis>/<block>-<hash>.xsnap.

      --region <name>
          Signing region (default us-east-1).

      --credentials-file <file>
          Access key and secret: a two-line file, or an AWS shared-credentials [default] profile. If omitted, credentials come from XONE_SNAPSHOT_ACCESS_KEY and XONE_SNAPSHOT_SECRET_KEY, or AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY (optional session token: XONE_SNAPSHOT_SESSION_TOKEN or AWS_SESSION_TOKEN). Secrets are never printed.

      --part-bytes <bytes>
          Multipart part size in bytes (default 8388608, minimum 5242880, the S3 minimum part size). An archive that needs more than 10,000 parts is refused; raise this for larger archives.

      --allow-insecure-http
          Allow plaintext HTTP to a non-loopback endpoint. Secrets then travel unencrypted.

      --at <block>


      --max-age <seconds>


      --network <network>
          [possible values: mainnet, apothem, devnet, devnet551, net2040]

      --genesis <file>
          Genesis JSON of a private chain (as --override.genesis)

      --chainspec <file>
          Fork table of a private chain (as --chainspec)

  -h, --help
          Print help
```
