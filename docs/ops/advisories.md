# Signed client security advisories (#535)

`ops/xone-advisory-check.sh <binary> <advisories-dir>` refuses an installed `xone` whose version is listed in a signed advisory.

- A missing or forged signature is a failure.
- An expired `expires` timestamp is a failure.
- An empty directory with no offline cache is a failure, not a pass.
- `ci/test-advisory-check.sh` covers those cases plus a known-affected `v0.1.0` fixture.

## Operator checklist

1. Publish advisories as `<id>.json` plus a minisign (or openssl) signature. Set `XONE_ADVISORY_PUBKEY` to the public key. Fixture `.sha256` + `unsigned:<digest>` signatures are only for the test corpus.
2. Mirror the signed files to an offline cache (`XONE_ADVISORY_CACHE`) on air-gapped operators.
3. Run the check against every release binary before it is installed on a follower or a signer host.
4. The project must still sign real advisories with the release key; this change does not invent those signatures.
