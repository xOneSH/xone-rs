# Release

GitHub Actions is on a billing hold, so every step runs locally with `ci/release.sh`; the commands and
their output are recorded in `docs/ops/release-rehearsal.md`. A CI job later runs the same script.

## Cut a release

1. `main` is green, the gate the release claims is recorded, the workspace version and `CHANGELOG.md` are bumped by PR, merged.
2. The owner tags `vX.Y.Z` on the merge commit. The tag must equal `v<[workspace.package] version>`.
3. On a clean checkout of the tag: `XONE_MINISIGN_SECRET=<caller temp dir>/<primary secret key> ci/release.sh` (or `make release`). Output in `dist/`:

| File | What |
|---|---|
| `xone-<v>-linux-<arch>-musl.tar.gz` (x86_64, aarch64) | static `xone`, `run-xone.sh`, `xone@.service`, `bootnodes/`, `LICENSE`; fixed file order, owner, mtime and gzip header |
| `xone-<v>.cdx.json` | SBOM, CycloneDX 1.5 (`cargo cyclonedx` 0.5.10) |
| `xone-<v>.provenance.json` | in-toto Statement v1, SLSA provenance v1 shape: builder id, commit, tag, toolchain, start and finish time, `SOURCE_DATE_EPOCH`, RUSTFLAGS, hashes of `Cargo.lock`, `rust-toolchain.toml` and `ci/release.sh`, subject digests, warnings |
| `SHA256SUMS` | over every file above |
| `xone-rs-v<v>-linux-<amd64,arm64>` | raw static binary for the installer, the same file as in the tarball |
| `SHA256SUMS.minisig` | minisign signature of `SHA256SUMS` by the primary release key, verified by the script with the pinned primary public key |

Binaries are static (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`): no libc on the host is
needed, so they start on Ubuntu 20.04 and later and Debian 11 and later. The script builds with
`cargo zigbuild` (zig is the cross linker for both arches; set `XONE_TARGETS` to build fewer). Setup on the build host:
`rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl`, `cargo install cargo-zigbuild --locked`,
and `pip install ziglang` with a `zig` wrapper on `PATH` (`exec python3 -m ziglang "$@"`). The script also refuses a
binary that is not static, has any `GLIBC` symbol (`objdump -T`), or is larger than the size budget
(`XONE_SIZE_BUDGET`, default 52570056 bytes: the measured default-features glibc release of v0.2.7, 47790960 bytes, plus 10 percent. Before that it was 41101392, the 34251160-byte release after `profiling` moved off the default feature set, plus 20 percent. Between v0.2.0 and v0.2.7 the `.text` section grew from 28.9 MiB to 34.4 MiB (`cargo bloat --crates`), mostly in xone_executor (+1.2 MiB), xone_node (+1.2 MiB), revm (+1.1 MiB over handler, interpreter and context) and std (+0.8 MiB); `run_block` is built 14 times and the revm handler 26 times (generic copies), which is the next place to cut; `ci/check-release-tree.sh` builds `cargo build --locked --release -p xone` and checks the same number). The default release binary includes jemalloc (the system allocator kept freed memory, 5-7 GB RSS in a full sync) but not pprof; operators who want pprof build with `--features profiling`. Record the
stripped sizes (printed as `release: sizes ...` and stored under `xone:binarySizes` in the provenance file) in the release notes.
Manual check of a tarball: `ldd xone` says "not a dynamic executable"; `objdump -T xone | grep GLIBC` prints nothing;
`docker run --rm -v $PWD:/x ubuntu:22.04 /x/xone --version`.

Not done yet: a `FROM scratch` image per arch, `mimalloc` for the musl allocator, the `transfers` bench
comparison with the glibc build (10 percent limit), and the distro matrix with a 1,000-block import.

`make docker` wraps the checked tarball in an image (`Dockerfile`, base pinned by digest, uid 10001).

Published image: when the owner publishes a GitHub release of a `vX.Y.Z` tag with the whole signed `dist/` attached (every file in `SHA256SUMS`, `SHA256SUMS` and `SHA256SUMS.minisig`), `.github/workflows/docker.yml` pushes `ghcr.io/xdcindia/xoners:X.Y.Z` (and `latest` for a non-pre-release) as one linux/amd64 + linux/arm64 index, using only `GITHUB_TOKEN`. It can also be started by hand (workflow_dispatch with the tag). The index digest is in the run summary.

Multi-arch image: `make docker-multiarch IMAGE=<registry>/xone PUSH=1` builds one OCI image
index for `linux/amd64` and `linux/arm64` with `docker buildx` and pushes it. Each platform copies the
release tarball of its own architecture (`TARGETARCH` amd64 to `x86_64`, arm64 to `aarch64`) and checks
it against `SHA256SUMS`. Before the first run: `docker buildx create --use` (a builder that can build
both platforms, with QEMU binfmt for the foreign one), log in to the registry, and check that the
pinned `BASE` digest is the multi-arch index of the base image (`docker buildx imagetools inspect
ubuntu:24.04` lists both platforms under that digest). Copy `containerimage.digest` from
`dist/image-metadata.json` into the release notes; operators pin the image by that digest. Without
`PUSH=1` the index stays in the buildx cache only. The registry and the CI job that runs this are
not chosen yet.

## Publish without Actions

GitHub Actions is on a billing hold, so the first public download channel and the
Docker Hub image are published from a clean checkout of a tag, after `ci/release.sh`
has written `dist/`:

```
XONE_MINISIGN_PUBKEY=<primary public key> ci/publish.sh vX.Y.Z
```

`ci/release.sh` writes the final `SHA256SUMS` (tarballs, packages, the raw installer binaries
`xone-rs-vX.Y.Z-linux-amd64` and `-linux-arm64`, SBOM and provenance) and signs it; `ci/publish.sh`
writes nothing into `dist/` (or `XONE_DIST`). It first checks `sha256sum -c SHA256SUMS` (every name a
plain file name) and `minisign -V` of `SHA256SUMS.minisig` with the pinned primary public key
(`keys/xone-release.minisign.pub`, or `XONE_MINISIGN_PUBKEY` until that file is published), and stops
if either fails, if the signature or the key is missing, or if the directory is a `ci/release.sh` dry
run (`DRY-RUN-NOT-FOR-RELEASE`). There is no unsigned publish. Then it uploads every file listed in
`SHA256SUMS`, `SHA256SUMS` and `SHA256SUMS.minisig` unchanged, and last a `latest.json` (version, each
file and its sha256, made from `SHA256SUMS` in a temp directory) to

`https://dl.xone.sh/xone/vX.Y.Z/`

(`r2://$R2_BUCKET/xone/vX.Y.Z/`) and builds `docker.io/xonesh/xone:X.Y.Z` (and
`:latest` for a non-pre-release) as one `linux/amd64,linux/arm64` index, checking
both platforms with `docker buildx imagetools inspect`. No commit-SHA tag is pushed: the commit is in
the `org.opencontainers.image.revision` label (the manual publish of the v0.2.10 build of 29 Nov 2026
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
| `XONE_MINISIGN_PUBKEY` | the pinned primary minisign public key, until `keys/xone-release.minisign.pub` is published (a public value, not a credential) |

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
carries the whole signed `dist/`: every file listed in `SHA256SUMS`, `SHA256SUMS` and
`SHA256SUMS.minisig`. The R2 step downloads exactly that set into its own directory, unchanged, and
`ci/publish.sh` verifies it with the pinned key (the `XONE_MINISIGN_PUBKEY` repository variable until
`keys/xone-release.minisign.pub` is published) before it uploads anything; a missing file, a missing
signature or a missing key stops the step.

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

Run on one box: both builds gave the same hash, `59245a02cb2fe...` for the tested commit (the earlier trial on another commit also matched, `429612c828e5...`). What this does not cover, and stays open in `docs/assurance/README.md`: a second machine, a clean container, and the musl `cargo zigbuild` release (zig is not on the box that ran this), so `xone:reproducible` in the provenance file still says that two builders have not compared hashes.

`cargo audit bin` on the auditable build (491 crates recorded) with the policy of `audit.toml`: no finding. The only vulnerability it names is RUSTSEC-2026-0387 (`crypto-bigint` 0.5.5 through `k256` 0.13), accepted in `audit.toml` and `deny.toml` with its reason. The binary list is wider than `cargo tree -p xone --target all` (491 against 402 crates, normal and build edges), and it names `chrono` and `derivative`, which the policy file says are not compiled. The extra crates were not traced; the claim in `audit.toml` rests on `cargo tree`.

Workflow actions are pinned by commit hash with minimal permissions, and `ci/check-workflows.sh` fails a movable tag.

## Release key: owner decision (open)

The owner makes and holds the release keys; nothing in this repository or its tests makes, reads or
stores one (the tests stop before signing and use an empty placeholder file). There are two minisign
keys: the primary signs every release alone; the backup is pinned for rotation only and never signs.
`ci/release.sh` signs only when:

- `XONE_MINISIGN_SECRET` points at the primary secret key in a temp directory the caller made (mode
  0700, file mode 0600 or 0400, owned by the caller, outside the checkout and outside `XONE_DIST`);
  the caller wipes it afterwards. The script never copies, prints or traces it, and takes no
  passphrase argument (minisign asks on the terminal).
- the primary public key is pinned: `keys/xone-release.minisign.pub` once it is published, otherwise
  `XONE_MINISIGN_PUBKEY`. After signing, the script runs `minisign -V` with that key and fails if it
  does not verify. There is no backup-key verify step; the script only refuses a primary key equal to
  the pinned backup (`keys/xone-release.minisign.backup.pub` or `XONE_MINISIGN_BACKUP_PUBKEY`).

`XONE_UNSIGNED=1` is accepted only with `XONE_DRY_RUN=1` and a scratch `XONE_DIST` outside `dist/`; a
non-dry run that would leave `SHA256SUMS` unsigned stops with `unsigned non-dry-run refused`. A dry run
writes the marker `DRY-RUN-NOT-FOR-RELEASE`. This is a classical signature; the post-quantum path is in
track Q. Image signatures (by digest, never by tag) stay a publish step outside `ci/release.sh`.

Signing note (2026-11-20): still no key, so no release has a signature to verify. The decisions the owner must take before the first release are the four above (custody, users, rotation and revocation, published key id). Until then `SHA256SUMS` proves only that the files match each other, not who built them.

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

The same hash on two machines with different checkout paths and cargo homes. Not covered: the aarch64 binary, and a builder on a different distribution or user. The same toolchain (`rust-toolchain.toml`, 1.94.0) and the same zig version are required. The host libc no longer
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
