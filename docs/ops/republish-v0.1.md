# Republish v0.1.x as musl static binaries (#894)

The release gate in `ci/release.sh` requires a static musl tarball, SBOM, SHA256SUMS and a signature for every published tag. The v0.1.0 GitHub release assets do not meet that gate.

This document is the operator checklist. It does not invent digests or claim a republish already happened.

## Checklist

1. Check out the `v0.1.0` tag (or the later v0.1.x tag you are replacing) on a clean tree.
2. Build with the existing release script, which already targets
   `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`:

   ```
   ci/release.sh
   ```

   Optional: `XONE_TARGETS="x86_64-unknown-linux-musl aarch64-unknown-linux-musl"`.

3. Qualify the exact packaged bytes:

   ```
   ci/qualify-artifact.sh qualify ledger.txt dist/xone-*-linux-*-musl.tar.gz
   ```

4. Sign SHA256SUMS with the release key the project already uses (`ci/release.sh` writes SUMS and a `.sig` when the key is present).
5. Replace the GitHub release assets for that tag with the new musl tarballs, SBOM, SUMS and signature. Leave a release note that the previous glibc/dynamic assets are withdrawn.
6. Record the qualified digests from the ledger in the release notes. Do not publish a tarball whose digest is not in the ledger (`ci/qualify-artifact.sh publish`).

`ci/republish-v0.1.sh` is a thin wrapper around those steps; it still needs a human to attach assets to the GitHub release.
