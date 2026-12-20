# Release

GitHub Actions is on a billing hold, so every step runs locally with `ci/release.sh`; the commands and
their output are recorded in `docs/ops/release-rehearsal.md`. A CI job later runs the same script.

## Cut a release

1. `main` is green, the gate the release claims is recorded, the workspace version and `CHANGELOG.md` are bumped by PR, merged.
   - If the release changes the version of a consensus verify library (`ml-dsa`, `fips205`, `secp256k1` and its `secp256k1-sys`, `k256`), check that the change followed the [verdict-freeze rule](../pq/implementations.md#7b-verdict-freeze-rule-for-consensus-verify-libraries): identical verdicts on the full vector sets, and a verdict change only behind a fork row. `ci/check-verdict-freeze.sh` (in `make premerge`) must pass on the release commit.
2. The owner tags `vX.Y.Z` on the merge commit. The tag must equal `v<[workspace.package] version>`.
3. On a clean checkout of the tag: `XONE_MINISIGN_SECRET=<caller temp dir>/<secret key of the release key id> ci/release.sh` (or `make release`). Output in `dist/`:

| File | What |
|---|---|
| `xone-<v>-linux-<arch>-musl.tar.gz` (x86_64, aarch64) | static `xone`, `run-xone.sh`, `xone@.service`, `bootnodes/`, `LICENSE`; fixed file order, owner, mtime and gzip header |
| `xone-<v>.cdx.json` | SBOM, CycloneDX 1.5 (`cargo cyclonedx` 0.5.10) |
| `xone-<v>.cbom.json` | CBOM, CycloneDX 1.7 (`ci/gen-cbom.py`): the cryptographic assets of `ci/crypto-assets.toml` for the `cargo tree` of every built target, the default build and the `-pq` build (`--features pq-devnet,rlpx-pq`) together; `ci/check-cbom.sh` checks the same tree. The release stops on drift from that file. The file is checked against the vendored schema (`ci/validate-cbom.py`) when `fastjsonschema` is installed for `PYTHON`; otherwise the release warns and records the gap in the provenance file |
| `xone-<v>.provenance.json` | in-toto Statement v1, SLSA provenance v1 shape: builder id, commit, tag, toolchain, start and finish time, `SOURCE_DATE_EPOCH`, RUSTFLAGS, hashes of `Cargo.lock`, `rust-toolchain.toml` and `ci/release.sh`, subject digests, warnings |
| `SHA256SUMS` | over every file above |
| `xone-rs-v<v>-linux-<amd64,arm64>` | raw static binary for the installer, the same file as in the tarball |
| `xone-rs-v<v>-linux-<amd64,arm64>-pq` | raw static binary built with `--features pq-devnet,rlpx-pq` (in `target/pq`), the only build that runs XDC QNet (`--network qnet`, chain 5051); same static and stamp checks, and its own size budget `XONE_PQ_SIZE_BUDGET` (default 62925551 bytes, the 59929096-byte x86_64 musl -pq dry-run build plus 5 percent; the default artifacts keep `XONE_SIZE_BUDGET`); no tarball, package or image |
| `SHA256SUMS.minisig` | minisign signature of `SHA256SUMS` by the pinned release key (`XONE_PUBLISH_KEY_ID`, default `0284F88EE0FDBA19`), verified by the script with the pinned public key of that id |

Binaries are static (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`): no libc on the host is
needed, so they start on Ubuntu 20.04 and later and Debian 11 and later. The script builds with
`cargo zigbuild` (zig is the cross linker for both arches; set `XONE_TARGETS` to build fewer). Setup on the build host:
`rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl`,
`cargo install cargo-zigbuild --locked --version 0.23.0`, and `pip install ziglang` with a `zig` wrapper on
`PATH` (`exec python3 -m ziglang "$@"`). For aarch64, use cargo-zigbuild 0.23.0 or later so it filters
the `--fix-cortex-a53-843419` linker argument from rustc before invoking Zig. The script also refuses a
binary that is not static, has any `GLIBC` symbol (`objdump -T`), or is larger than the size budget
(`ci/release.sh` `XONE_SIZE_BUDGET`, default 60937733 bytes: the audited (`cargo auditable zigbuild`) x86_64 musl build at main of 7 Dec 2026, 58035936 bytes, plus 5 percent; `ci/check-release-tree.sh` keeps its own glibc budget of 52570056 bytes, the measured default-features glibc release of v0.2.7, 47790960 bytes, plus 10 percent. Before that it was 41101392, the 34251160-byte release after `profiling` moved off the default feature set, plus 20 percent. Between v0.2.0 and v0.2.7 the `.text` section grew from 28.9 MiB to 34.4 MiB (`cargo bloat --crates`), mostly in xone_executor (+1.2 MiB), xone_node (+1.2 MiB), revm (+1.1 MiB over handler, interpreter and context) and std (+0.8 MiB); `run_block` is built 14 times and the revm handler 26 times (generic copies), which is the next place to cut; `ci/check-release-tree.sh` builds `cargo build --locked --release -p xone` and checks the same number). The default release binary includes jemalloc (the system allocator kept freed memory, 5-7 GB RSS in a full sync) but not pprof; operators who want pprof build with `--features profiling`. Record the
stripped sizes (printed as `release: sizes ...` and stored under `xone:binarySizes` in the provenance file) in the release notes.

Run record, 7 Dec 2026 (dry run on a shared build host under load; `XONE_DRY_RUN=1 XONE_UNSIGNED=1 XONE_BUILD_IMAGE=0`, default `XONE_TARGETS`, scratch `XONE_DIST`, local tag `v0.2.13` that was never pushed; nothing signed, released or published). Head: main as built on 7 Dec 2026. rustc 1.100.1 (20ddd0171 2026-11-25), cargo-zigbuild 0.24.1, zig 0.17.1 (`pip install ziglang`). Both targets passed the static, no-`GLIBC` and size checks, and the stamp check for x86_64.

| Target | Stripped size (bytes) | sha256 | Margin to budget 60937733 |
| --- | --- | --- | --- |
| x86_64-unknown-linux-musl | 58264000 | 0c3c3b051926c3a6d9133bf5c2b6e8ddb2ba4599c80f6807ab6039780002f403 | 2673733 (4.4 percent) |
| aarch64-unknown-linux-musl | 47853616 | cefe34cfa445b7463410fc51f3c772514c4160a1b8914ecbe1b6f3efd5726fbb | not budgeted |

The audited size at the size-budget baseline (the audited x86_64 musl build the budget is set from) was 58035936 bytes, so the head is 228064 bytes (0.4 percent) larger. `cargo bloat --release --target x86_64-unknown-linux-musl -n 20 --crates` (unstripped binary, 86.3 MiB file, `.text` 42.6 MiB): std 6.5 MiB, xone_node 6.1, xone_executor 4.9, xone_evm 2.7, xone 2.3, xone_rpc 2.2, [Unknown] 1.9, xone_sync 1.7, evm2 1.6, aws_lc_sys 1.3, revm_handler 812 KiB, tokio 771 KiB, revm_interpreter 694 KiB, rustls 538 KiB, discv5 515 KiB, xone_state 454 KiB, xone_db 407 KiB, xone_net 392 KiB, xone_consensus 385 KiB, alloy_trie 378 KiB; 162 other crates 5.8 MiB.
Manual check of a tarball: `ldd xone` says "not a dynamic executable"; `objdump -T xone | grep GLIBC` prints nothing;
`docker run --rm -v $PWD:/x ubuntu:22.04 /x/xone --version`.

Not done yet: a `FROM scratch` image per arch, the `transfers` bench
comparison with the glibc build (10 percent limit), and the distro matrix with a 1,000-block import.

`make docker` wraps the checked tarball in an image (`Dockerfile`, base pinned by digest, uid 10001).
Image labels: `org.opencontainers.image.vendor=xOneSH`, `url=https://xone.sh`, `authors=xOneSH <hello@xone.sh>`,
`licenses=AGPL-3.0-or-later AND LGPL-3.0-or-later` (the licence in `LICENSE` and `Cargo.toml`, with the linked XDCx
precompiles component), a description with the xOneSH copyright, and `revision` (the commit). There is no
`source` label.

`ci/release.sh` builds the image itself after signing. With `docker buildx` installed it runs `ci/build-image.sh`: one OCI index for every platform `dist/` has a tarball for (linux/amd64 and linux/arm64), written to `xone-<version>.oci.tar` next to `dist/` with its digest in `xone-<version>.oci.tar.digest`; it checks that the index lists each platform, that each image config has that architecture, the non-root user (uid 10001) and the `xOneSH` vendor, `https://xone.sh` url and licence labels, and no source label; then it loads the host image as `xone:<version>` and runs `ci/verify-image.sh` on it (`--version` stamp, then `--dev` start: non-root, chain id 1337, RPC ready, head advances 3 blocks). Without buildx it builds and verifies the host image only, with a warning. `XONE_BUILD_IMAGE=1` makes a missing docker fatal, `XONE_BUILD_IMAGE=0` skips, and the default builds when docker works and otherwise ends with a `NO CONTAINER IMAGE` warning (a release machine without Docker, as for v0.2.13, must run `ci/build-image.sh --dist <dir> --version X.Y.Z` elsewhere; `make image` is the same for `dist/`). A dry run skips the image unless `XONE_BUILD_IMAGE=1`. Nothing is pushed by these steps; the push is `ci/publish.sh` or the `docker.yml` workflow, on the owner's go.

Published image: when the owner publishes a GitHub release of a `vX.Y.Z` tag with the whole signed `dist/` attached (every file in `SHA256SUMS`, the checksum list itself and its signatures), `.github/workflows/docker.yml` pushes `ghcr.io/xdcindia/xoners:X.Y.Z` (and `latest` for a non-pre-release) as one linux/amd64 + linux/arm64 index, using only `GITHUB_TOKEN`. It can also be started by hand (workflow_dispatch with the tag). The index digest is in the run summary. The linux/amd64 tarball is required; linux/arm64 is added only when the release has an `aarch64` tarball. A release without it (v0.2.11 to v0.2.13) gets a linux/amd64-only image and a warning in the run summary. Before this was allowed, the first step of the workflow failed on the missing `aarch64` tarball (`release v0.2.13 has no aarch64 tarball`, runs for v0.2.11, v0.2.12 and v0.2.13), so no image was pushed and the Docker Hub copy and the R2 upload, which come after it in the same job, were skipped. A release machine without Docker (v0.2.13) still needs `ci/build-image.sh` run elsewhere, as above.

Multi-arch image: there are two supported paths. `make image` (`ci/build-image.sh`) builds one OCI image index for `linux/amd64` and `linux/arm64` from `dist/` and checks it, as above; it never pushes. `make publish` (`ci/publish.sh`, below) checks `SHA256SUMS` and `SHA256SUMS.minisig` against the pinned release key and only then pushes the index to `docker.io/xonesh/xone`. Each platform copies the release tarball of its own architecture (`TARGETARCH` amd64 to `x86_64`, arm64 to `aarch64`) and checks it against `SHA256SUMS`. Every `RUN` is in the first stage, which runs on the build machine's own platform (`--platform=$BUILDPLATFORM`); the final stage only copies files, so the foreign platform needs no QEMU. Before the first run: `docker buildx create --use` (a docker-container builder), and check that the pinned `BASE` digest is the multi-arch index of the base image (`docker buildx imagetools inspect ubuntu:24.04` lists both platforms under that digest).

Local arm64 build (not a release): `make arm64` (`ci/build-arm64.sh`) builds `aarch64-unknown-linux-musl` with `cargo zigbuild` and the same flags as `ci/release.sh` (needs cargo-zigbuild 0.23.0 or newer, zig on `PATH` and `rustup target add aarch64-unknown-linux-musl`). It needs no tag and no key, checks that the binary is a static aarch64 ELF with no GLIBC symbols, and prints its size and sha256. `make arm64-image` then wraps that one binary in a `linux/arm64` image (scratch dist, OCI archive, version `X.Y.Z-dev.<sha>`) with `ci/build-image.sh`; it needs docker buildx and never pushes. `.github/workflows/arm64.yml` runs both on a manual dispatch or a pull request that changes the recipe; it has no credentials and publishes nothing. These outputs are unsigned (no `SHA256SUMS.minisig`), which `ci/publish.sh` refuses: the arm64 release assets still come from `ci/release.sh` with the owner's key.

## Publish without Actions

GitHub Actions is on a billing hold, so the first public download channel and the
Docker Hub image are published from a clean checkout of a tag, after `ci/release.sh`
has written `dist/`:

```
ci/publish.sh vX.Y.Z
```

`ci/release.sh` writes the final `SHA256SUMS` (tarballs, packages, the raw installer binaries
`xone-rs-vX.Y.Z-linux-amd64` and `-linux-arm64`, SBOM, CBOM and provenance) and signs it; `ci/publish.sh`
writes nothing into `dist/` (or `XONE_DIST`). It first checks `sha256sum -c SHA256SUMS` (every name a
plain file name) and `minisign -V` of `SHA256SUMS.minisig` with one pinned release key, chosen by key id: `XONE_PUBLISH_KEY_ID`, which defaults to `0284F88EE0FDBA19`. v0.2.20 is
signed with `0284F88EE0FDBA19`. The key is the pinned public key under `keys/` whose own key id is that value (read from
the key itself, not from its file name); the signature file must carry the same id. The backup key (`FBDFDB52E30E8421`)
is never accepted and no second signature (`SHA256SUMS.v2.minisig`) is. For v0.2.20 `XONE_PUBLISH_KEY_ID` stays unset, so the `0284F88EE0FDBA19` default applies. A later release that is signed by another
pinned key sets `XONE_PUBLISH_KEY_ID` on purpose. `XONE_MINISIGN_PUBKEY`, when set, must equal the pinned key. The
signed trusted comment of `SHA256SUMS.minisig` must name the same 40-hex commit as the provenance. Before any upload
or image push (not in `--dry-run`), it reads the public repository with `git ls-remote` (read-only, never a push) and
stops unless that commit is a branch tip or tag there; a network error, an empty answer or a missing commit stops the
publish and there is no override, so the public snapshot is pushed and tagged first. It stops
if either check fails, if the signature or the key is missing, if `SHA256SUMS` does not list `xone-X.Y.Z.cbom.json`, or if the directory is a `ci/release.sh` dry
run (`DRY-RUN-NOT-FOR-RELEASE`). There is no unsigned publish. Then it uploads every file listed in
`SHA256SUMS`, `SHA256SUMS` and `SHA256SUMS.minisig` unchanged, and last a `latest.json` (version, each
file and its sha256, made from `SHA256SUMS` in a temp directory) to

`https://dl.xone.sh/xone/vX.Y.Z/`

(`r2://$R2_BUCKET/xone/vX.Y.Z/`) and builds `docker.io/xonesh/xone:X.Y.Z` (and
`:latest` for a non-pre-release that has both platforms) as one `linux/amd64,linux/arm64` index, checking
both platforms with `docker buildx imagetools inspect`. `XONE_DOCKER_PLATFORMS=linux/amd64` pushes an amd64-only
image and checks exactly that platform; an image without `linux/arm64` never moves `:latest`
(`XONE_DOCKER_LATEST=auto`, the default; `0` never moves it, `1` forces it). No commit-SHA tag is pushed: the commit is in
the `org.opencontainers.image.revision` label, set to the public commit named in the provenance (the manual publish of the v0.2.10 build of 29 Nov 2026
also pushed a commit tag; this script does not repeat that). A darwin tarball is published only if
it is listed in the signed `SHA256SUMS`. `--dry-run` verifies and prints the plan; it does not need
credentials and does not touch the network. `--skip-docker` and `--skip-r2` skip one half.
`make publish VERSION=vX.Y.Z` is the same command; `DRY_RUN=1` passes `--dry-run`.
`python3 -I ci/tests/test_publish.py` covers the verify-and-refuse paths on a fake `dist/` (a bad
signature uses minisign's published signature of another file in `ci/fixtures/minisign`; the upload
plan uses a stub `minisign`; no key is made).

Credentials are read from the environment, never from this repository:

| Name | Used for |
|---|---|
| `R2_BUCKET` | Cloudflare R2 bucket name |
| `R2_ENDPOINT` | S3 API URL (`https://<accountid>.r2.cloudflarestorage.com`) |
| `R2_ACCESS_KEY_ID` | R2 access key |
| `R2_SECRET_ACCESS_KEY` | R2 secret key |
| `DOCKERHUB_USERNAME` | Docker Hub user that can push `xonesh/xone` |
| `DOCKERHUB_TOKEN` | Docker Hub access token (`docker login`) |
| `CLOUDFLARE_API_TOKEN` | optional; only if you switch the upload to `wrangler r2 object put` |
| `XONE_PUBLISH_KEY_ID` | the key id that `SHA256SUMS.minisig` must be by; leave unset for v0.2.20 (default `0284F88EE0FDBA19`). The pinned public key is the file under `keys/` that has that id |
| `XONE_MINISIGN_PUBKEY` | optional; when set it must equal the pinned public key of that id (a public value, not a credential) |

`ci/publish.sh --probe-r2` uploads one object under `xone/_dryrun-<id>/ping.txt` and
deletes only that object, to check the R2 keys without publishing a release.

A live check after the first publish:

```
curl -fsSLO https://dl.xone.sh/xone/vX.Y.Z/SHA256SUMS
curl -fsSLO https://dl.xone.sh/xone/vX.Y.Z/xone-rs-vX.Y.Z-linux-arm64
sha256sum -c --ignore-missing SHA256SUMS
docker buildx imagetools inspect docker.io/xonesh/xone:X.Y.Z | grep -E 'linux/(amd64|arm64)'
```

The xone.sh installer follow-up (a later change in the xone.sh site repository) points
`_redirects` `/bin/*` at `https://dl.xone.sh/xone/:splat` and adds a `linux-arm64`
case to `install.sh`.

When Actions billing is restored, `.github/workflows/docker.yml` also logs in to
Docker Hub with `DOCKERHUB_USERNAME` / `DOCKERHUB_TOKEN` and copies the GHCR index
to `docker.io/xonesh/xone`, and runs `ci/publish.sh --skip-docker` with the `R2_*`
secrets so the raw binaries and `latest.json` land on the same release. For that, the GitHub release
carries the whole signed `dist/`: every file listed in `SHA256SUMS`, the checksum list itself,
and `SHA256SUMS.minisig` (a release is signed by one pinned key, so there is no second signature file). The R2 step downloads
that set into its own directory. `ci/publish.sh` checks those files and verifies their signatures
with the pinned keys before uploading them unchanged.

The script refuses:
 a dirty tree; HEAD not at a tag; a tag that is not `v<workspace version>`; a stamp with
`unknown` or `-dirty`; a stamp that differs from tag, commit and commit date; a missing key; a build that
dirties the tree. The stamp date is the commit date (`SOURCE_DATE_EPOCH`), so the stamp is the same on
every rebuild of the tag.

Operators verify as in `ops/install.md` steps 2 to 5. The binary also carries its dependency list
(`cargo audit bin /opt/xone/xone`, section `.dep-v0`).

## Tool choices

| Need | Choice | Why |
|---|---|---|
| Signature | `minisign` 0.12 over `SHA256SUMS` | one small static tool, one public key line to pin; packager GPG signatures (`SHA256SUMS.sig`, a distro `.asc`) are deferred until a distro asks |
| Dependency list in the binary | `cargo auditable` 0.7.7, installed `--locked` | plain `cargo build` fallback with a warning in the provenance file if the install fails |
| SBOM | `cargo cyclonedx` 0.5.10, installed `--locked` | fallback is `cargo tree --locked` text, recorded as a gap in the provenance file |
| Timestamps and ordering | `SOURCE_DATE_EPOCH` = commit time; `tar --sort=name --mtime`, `gzip -n` | reproducible tarball |

## Reproducibility check (2026-11-20)

`ci/repro-check.sh [commit]` clones the commit twice, one clone two directories deeper than the other, builds `xone` in each with the flags of `ci/release.sh` (`--remap-path-prefix` for checkout, `CARGO_HOME` and sysroot, `-Wl,--build-id=none`, `SOURCE_DATE_EPOCH` from the commit, `cargo auditable build --release --locked`) and compares the sha256. It needs `cargo-auditable` and about 3 GB of disk, and takes 10 to 15 minutes.

Run on one box: both builds gave the same hash, `59245a02cb2fe...` for the tested commit (the earlier trial on another commit also matched, `429612c828e5...`). What this does not cover, and stays open in `docs/assurance/README.md`: a second machine, a clean container, and the musl `cargo zigbuild` release (zig is not on the box that ran this), so a release claims two-builder reproducibility in `xone:reproducible` only when a second builder's hash is given, as follows. `ci/release.sh` writes `xone:reproducible` with `ci/repro-note.py`: it claims that two builders produced the same x86_64 musl sha256 only when `XONE_SECOND_BUILDER_SHA256` is set to the second builder's sha256 and it equals the `xone-rs-v<v>-linux-amd64` binary of this build. Unset, the field says `single-builder; rebuild pending`; a different sha256 is recorded as a mismatch (`ci/repro-note.py` exit status 3) and adds a warning; a value that is not 64 hex digits, one set for a build with no x86_64 binary, or a binary that cannot be read (exit status 2) stops the release. `ci/tests/test_repro_note.py` runs the `ci/release.sh` block for each case.

`cargo audit bin` on the auditable build (491 crates recorded) with the policy of `audit.toml`: no finding. The only vulnerability it names is RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5 through `k256` 0.13), accepted in `audit.toml` and `deny.toml` with its reason. The binary list is wider than `cargo tree -p xone --target all` (491 against 402 crates, normal and build edges), and it names `chrono` and `derivative`, which the policy file says are not compiled. The extra crates were not traced; the claim in `audit.toml` rests on `cargo tree`.

Workflow actions are pinned by commit hash with minimal permissions, and `ci/check-workflows.sh` fails a movable tag.

## Key rotation (December 2026)

Two release keys are pinned in the tree and in every build from v0.2.14 on:

| File | Key id | Signs |
|---|---|---|
| `keys/xone-release.minisign.pub` | `B0E836A61C935FB1` (`RWSxX5McpjbosBVDqOjM9zU7uC1KVLs0K0QAZVGYrysa+EcgGOkVrg70`) | the primary key: pinned in every build from v0.2.14; no published release is signed with it yet |
| `keys/xone-release-2026-v1.minisign.pub` | `0284F88EE0FDBA19` (`RWQZuv3gjviEAqM/VzzO90gjXb9JxvMhb8hY90AuJb700OOIsfZEhZ2b`) | the first key: signed v0.2.11 to v0.2.13. It stays trusted, so those releases keep verifying, and it can sign a release alone |

`keys/xone-release.minisign.backup.pub` (`FBDFDB52E30E8421`) is the backup key: pinned for rotation only, it never signs, and
neither `xone upgrade` nor the installer trusts it.

`xone upgrade prepare` accepts a `SHA256SUMS.minisig` by either key (`--pubkey <file>` replaces both).
A build up to v0.2.13 trusts only the first key and cannot be told otherwise except with `--pubkey`.
**A release signed by the first key (`0284F88EE0FDBA19`) alone:** its `SHA256SUMS.minisig` is by that key and
there is no second signature file, so a v0.2.13 node accepts it by default. `ci/publish.sh` checks exactly that key by
default (`XONE_PUBLISH_KEY_ID`, see Publishing). `ci/release.sh` can build such a release as an unsigned stage
(`XONE_UNSIGNED=1`, no `XONE_DRY_RUN`): it writes the real artifacts and `SHA256SUMS`, no `SHA256SUMS.minisig` and no
dry-run marker, and prints an `UNSIGNED STAGE` line. The owner then signs `SHA256SUMS` with the first key on the build box
and `ci/publish.sh` verifies the signature. A bridge release with two signatures is no longer accepted by `ci/publish.sh`;
it needs a deliberate change to the script. The v0.2.13 release itself is not changed. The first
key stays in the tree for as long as releases signed by it exist; retire it only with an announcement.

## Release key: owner decision (open)

The owner makes and holds the release keys; nothing in this repository or its tests makes, reads or
stores one (the tests stop before signing and use an empty placeholder file). There are two minisign
keys besides the first one: `ci/release.sh` signs with the secret key of the release key id; the backup is pinned for rotation only and never signs.
`ci/release.sh` signs only when:

- `XONE_MINISIGN_SECRET` points at the secret key of the release key id (`XONE_PUBLISH_KEY_ID`, default `0284F88EE0FDBA19`) in a temp directory the caller made (mode
  0700, file mode 0600 or 0400, owned by the caller, outside the checkout and outside `XONE_DIST`);
  the caller wipes it afterwards. The script never copies, prints or traces it, and takes no
  passphrase argument (minisign asks on the terminal).
- the public key of that id is pinned: the file under `keys/` whose own key id is `XONE_PUBLISH_KEY_ID`, or
  `XONE_MINISIGN_PUBKEY` when its id is that id. The signature is written to a temporary file; its key id must
  equal `XONE_PUBLISH_KEY_ID` and `minisign -V` with the pinned public key must verify it, or nothing is written.
  There is no backup-key verify step; the script refuses the backup key id (`FBDFDB52E30E8421`) and a pinned key equal to
  the pinned backup (`keys/xone-release.minisign.backup.pub` or `XONE_MINISIGN_BACKUP_PUBKEY`).

`XONE_UNSIGNED=1` with `XONE_DRY_RUN=1` is a dry run: it needs a scratch `XONE_DIST` outside `dist/` and writes the
marker `DRY-RUN-NOT-FOR-RELEASE`. `XONE_UNSIGNED=1` without `XONE_DRY_RUN` is an unsigned stage build: real artifacts and
`SHA256SUMS`, no signature, no marker, an `UNSIGNED STAGE` line at the start and at the end. The rule that a release must be
signed is kept at publish time: `ci/publish.sh` refuses a `dist/` without a `SHA256SUMS.minisig` that verifies with the
pinned release key, so an unsigned stage cannot be published until it is signed.

**The public commit.** A non-dry run needs `XONE_PUBLIC_SHA`, the 40-hex commit of the public snapshot that is checked out
and tagged. It must equal `HEAD`, because the version stamp is built from `HEAD`. The checkout must have exactly the public
repository as its remote: every fetch and push URL of every remote, after `insteadOf` and `pushInsteadOf` are applied and
the URL is normalised (lower case, no scheme, user or port; scp-style, `ssh.github.com`, `.git` and a trailing slash
handled), must be `github.com/xOneSH/xone-rs`. A checkout with no remote, a `file://` or mirror URL, a host alias or any
other repository is refused, because it cannot be shown to be the public snapshot. That a commit is public is proved at
publish time (`ci/publish.sh`, see Publishing), not at stage time, when it may not be public yet. `ci/release.sh` writes this commit and nothing else into the provenance
(`gitCommit`, `xone:commit`, the invocation id), the minisign trusted comment, the engine client version
(`XONE_GIT_SHA`, which must be equal or unset) and the image revision. Without `XONE_PUBLIC_SHA` a non-dry run stops; a
dry run falls back to `HEAD` with a warning, and its output is never published. `ci/publish.sh` takes the image revision
from the provenance in the verified `SHA256SUMS`, never from the `HEAD` of its own checkout, and refuses a provenance that
has no consistent 40-hex commit and tag. The checks are in `ci/test-release-provenance.sh` (guards, no build) and
`ci/tests/test_publish.py`. Test mode (`XONE_RELEASE_TEST_MODE=1 ci/test-release.sh`, opt in, never for a release) does one dry-run build into the caller's `CARGO_TARGET_DIR` (run it under the shared cargo slot) and then the real refusal paths of `ci/release.sh` and `ci/publish.sh`; its output carries `TEST-MODE-NOT-FOR-RELEASE` and `"xone:testMode": true`, and `ci/release.sh` (reuse, signing) and `ci/publish.sh` refuse it, `ci/publish.sh` when the `xone:testMode` key is present with any value. `ci/publish.sh` reads the public repository through `XONE_PUBLIC_REPO_URL` only with `XONE_PUBLISH_SELFTEST=1` and both `--skip-r2` and `--skip-docker` (the test harness uses a local bare repository); nothing is uploaded under the override. A signing run (not an unsigned stage) uses the secret key given in `XONE_MINISIGN_SECRET`: the signature is written to a temporary file, its key id must equal `XONE_PUBLISH_KEY_ID` and it must verify with the pinned public key before it becomes `SHA256SUMS.minisig`. The image revision of `ci/build-image.sh` is `--revision` or `XONE_PUBLIC_SHA`, never the `HEAD` of the checkout (`make docker` refuses without a 40-hex `XONE_PUBLIC_SHA`). This is a classical signature; the post-quantum path is in
track Q. Image signatures (by digest, never by tag) stay a publish step outside `ci/release.sh`.

Signing status (December 2026): the first key `0284F88EE0FDBA19` signed `SHA256SUMS` for v0.2.11, v0.2.12 and v0.2.13; each `SHA256SUMS.minisig` verifies with `keys/xone-release-2026-v1.minisign.pub`. v0.2.14 to v0.2.19 were published with `SHA256SUMS` and no signature. The primary key `B0E836A61C935FB1` has not signed a published release yet. A release without `SHA256SUMS.minisig` is unsigned: its `SHA256SUMS` proves only that the files match each other, not who built them. The key ids are also listed in `SECURITY.md`.

## Follower soak before a producer

A producer runs a tag only after a follower has run it. Steps:

1. Start the tag on a net2040 follower and on an Apothem follower. Neither host holds a validator key.
2. Run each at least 24 h and across at least one epoch switch.
3. Pass rule, for each host: 0 refused blocks (`grep -c "refused" <log>` is 0 and `eth_syncing` is false at the end), the head is within 10 minutes of the tip, `xone --version` equals the tag, no restart that the operator did not start.
4. Record host, tag, start and end time, epoch switch block, refused-block count and result in the release notes and in `conformance/harness/RUNS.md`.
5. Only then upgrade a producer. A failed or missing soak blocks the upgrade; the owner decides on an exception in the issue.

## Reproducibility

`RUSTFLAGS="--remap-path-prefix=<checkout>=/build --remap-path-prefix=<CARGO_HOME>=/cargo --remap-path-prefix=<sysroot>=/rustc -C link-arg=-Wl,--build-id=none"`,
`--locked`, `SOURCE_DATE_EPOCH`. Result and method: `docs/ops/release-rehearsal.md` section 2. That record
shows two builds with the same hash on one host (two checkouts, `a` and `b`) and says the two-builder case
is "not tested" (the release gate "two builders reproduce the hash").

Two builders, musl release target (2026-11-24): a `main` commit of 22 Nov 2026, `cargo zigbuild --release --locked -p xone --target x86_64-unknown-linux-musl`, rustc 1.94.0, zig 0.17.1 (`ziglang` from PyPI), the flags above:

| builder | host | checkout path, CARGO_HOME | sha256 of `xone` |
|---|---|---|---|
| A | builder A (192.0.2.16) | `<dir-a>/repro/{one,two/deeper}/src`, `<cargo-home-a>` (two builds) | `aaac2baec87d36eacdb820a234e2c5a50fed7bf3625d66ace25e2c6cfb885d51` |
| B | dev box (another machine) | `<dir-b>/deeper/src`, `~/.cargo` | `aaac2baec87d36eacdb820a234e2c5a50fed7bf3625d66ace25e2c6cfb885d51` |

The same hash on two machines with different checkout paths and cargo homes. Not covered: the aarch64 binary, and a builder on a different distribution or user. That run used rustc 1.94.0; a builder must use the toolchain the commit pins in `rust-toolchain.toml` and the same zig version.

One builder, host target, after the toolchain moved to 1.100.1 (2026-12-06): `ci/repro-check.sh` on `main` of 6 Dec 2026, rustc 1.100.1 (20ddd0171 2026-11-25), cargo-auditable 0.7.8, on a fleet build host. The two builds (checkout depths `one/src` and `two/deeper/src`) gave the same sha256, `02bd65d2d2dfa4bb46812dab084d200194c415c1d65673747b7d43746e8e21db`: `repro-check: PASS`. This is the glibc host build of `ci/repro-check.sh`, not the musl zigbuild release binary. The two-builder musl run above has not been repeated at 1.100.1, so two-builder reproducibility of the release binary is proven only at 1.94.0. The host libc no longer
matters: the binary is static.

## Not covered here

CI on a tag (`.github/workflows/release.yml`, blocked by the billing hold); a run of the aarch64 binary (it is built and stamp-checked from its strings; no arm host or qemu here); the
the 15-minute timed install by a second person; the public installer (`one.sh`)
decision; the release key; image signing; SBOM and provenance signing beyond the
`SHA256SUMS` signature. Image push to Docker Hub and the R2 upload are in the section above.

## Release channels

`ops/release-channels.json` (version 1) lists each release with its channel (`stable` or
`preview`), datadir format, artifact per platform and qualification link. Update it with every
release. `ops/xone-channel.py resolve --channel stable` resolves only to a stable release with a
qualification link; while there is none, it exits 1 and never falls back to a preview. A preview
result is labelled `PREVIEW (not qualified)`. A platform without an artifact is reported before any
download. `--plan FILE` records the exact version and keeps it on later runs. `check` validates
the file (no stable entry without a qualification link).

See also `docs/ops/release-builds.md` for the optional `maxperf` profile, `target-cpu=x86-64-v3`, and PGO. Those artefacts are not what `ci/release.sh` ships.
