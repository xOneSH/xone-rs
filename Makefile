# Release targets. Both run locally; no CI is needed.
#   make release   XONE_MINISIGN_SECRET=<path>     needs a clean checkout at a tag
#   make docker                                    wraps the tarball that `make release` wrote
#   make image                                     linux/amd64 + linux/arm64 index from dist/, checked, never pushed
#   make arm64                                     local linux/arm64 (aarch64-musl) binary: cargo-zigbuild, file/static checks, never signed
#   make arm64-image                               that binary in a linux/arm64 image (OCI archive, version X.Y.Z-dev.<sha>), never pushed
#   make premerge [PYTHON=<venv python>]           the required local gate before a merge (see CONTRIBUTING.md)
#   make inventory                                 regenerate the agent-text inventory snapshot (commit the result)
#   make test-release                              two-clone build, checksums, signature, provenance
#   make book [PUSH=1]                             operator book; PUSH=1 publishes gh-pages
#   make publish VERSION=vX.Y.Z [DRY_RUN=1]        R2 (dl.xone.sh) + Docker Hub
VERSION ?= $(shell python3 -I -c 'import tomllib;print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')

.PHONY: release docker image arm64 arm64-image premerge inventory test-release test-install ops-check check book publish
release:
	ci/release.sh

docker:
	@printf '%s' '$(XONE_PUBLIC_SHA)' | grep -qE '^[0-9a-f]{40}$$' || { echo 'make docker: set XONE_PUBLIC_SHA to the 40-hex public commit (the image label is never taken from a checkout HEAD)' >&2; exit 1; }
	docker build -f Dockerfile --build-arg VERSION=$(VERSION) --build-arg REVISION=$(XONE_PUBLIC_SHA) -t xone:$(VERSION) dist

# OCI archive xone-<version>.oci.tar next to dist/ and its digest; loads and verifies the host image
image:
	ci/build-image.sh --dist dist --version $(VERSION)

# Not a release: no tag, no signature, no upload (ci/release.sh is the release). Needs cargo-zigbuild
# 0.23.0+, zig and the aarch64-unknown-linux-musl rust target; arm64-image also needs docker buildx.
# CARGO_TARGET_DIR and ARM64_DIST move the build and the scratch dist (see ci/build-arm64.sh).
arm64:
	ci/build-arm64.sh

arm64-image:
	ci/build-arm64.sh --image

test-release:
	ci/test-release.sh

test-install:
	ci/test-xone-install.sh

# The required local gate before a merge, one command for every lane while Actions is on hold:
# fmt, clippy -D warnings with xone/evm2-backend (a default feature of xone, so the plain workspace
# run has it) and without it (xone with --no-default-features --features jemalloc), each through
# the ci/gate.sh disk guard, a clippy -D warnings build of the fuzz targets (xone-net-fuzz is not a
# default member, so the workspace runs skip it), the xone-evm tests with default features, with
# pq-devnet and with pq-devnet,evm2-backend (the geth-XDC oracle vectors, the PQ devnet precompile
# rows and the evm2 engine tests, which run only with evm2-backend), the public-id gate, the agent-text inventory snapshot, the CBOM drift and
# CycloneDX 1.7 schema check (ci/check-cbom.sh, needs fastjsonschema in PYTHON), every ci/tests test (pytest:
# PYTHON names an interpreter that has it), no #[allow] in an expect-only crate (ci/check-allow-attrs.py),
# no new test dir named from temp_dir() and the pid
# (ci/check-added-tests.py), the bug-map rows (a renamed or deleted test must not leave
# a stale row), the verdict-freeze record of the consensus verify libraries (ci/check-verdict-freeze.sh
# and the pq-lab verdict_freeze test), the NIST ACVP gate (ci/acvp.sh, debug profile) and the commit rules for BASE..HEAD. It only reads:
# a stale inventory fails with the regenerate command and is never rewritten here.
PYTHON ?= python3
BASE ?= origin/main
premerge:
	cargo fmt --all --check
	ci/gate.sh -- cargo clippy --locked --all-targets -- -D warnings
	ci/gate.sh -- cargo clippy --locked -p xone --no-default-features --features jemalloc --all-targets -- -D warnings
	ci/gate.sh -- cargo clippy --locked -p xone-net-fuzz --bins -- -D warnings
	ci/gate.sh -- cargo test --locked -p xone-evm
	ci/gate.sh -- cargo test --locked -p xone-evm --features pq-devnet
	ci/gate.sh -- cargo test --locked -p xone-evm --features pq-devnet,evm2-backend
	ci/gate.sh -- cargo test --locked -p xone-pq-profile
	ci/gate.sh -- cargo test --locked -p xone-chainspec --features pq-profiles-lab
	ci/gate.sh -- cargo test --locked -p xone-signer --features pq-profiles-lab
	ci/gate.sh -- cargo test --locked -p xone-primitives --features pq-profiles-lab
	ci/gate.sh -- cargo test --locked -p xone-consensus --features pq-profiles-lab
	ci/gate.sh -- cargo test --locked -p xone-node --lib --features pq-profiles-lab
	ci/gate.sh -- cargo test --locked -p pq-lab --test no_ship
	ci/gate.sh -- cargo test --locked -p pq-lab --test verdict_freeze
	if [ -f crates/xone-evm/tests/acvp_fips204_fips205.rs ]; then ACVP_PROFILE=debug ci/acvp.sh; else XONE_ACVP_PUBLIC_TREE=1 ci/acvp.sh; fi
	ci/check-verdict-freeze.sh
	ci/gate.sh -- ci/check-features.sh
	ci/gate.sh -- ci/check-release-tree.sh
	$(PYTHON) -I ci/check-advisory-review-dates.py
	cargo deny --locked check advisories licenses sources bans
	python3 -I ci/check-public-ids.py
	python3 -I ci/check-leanvm-deps.py
	if [ -f ci/agent-text-inventory.py ]; then python3 -I ci/agent-text-inventory.py; else echo "agent-text inventory: skipped, ci/agent-text-inventory.py is not in this tree"; fi
	PYTHON=$(PYTHON) ci/gate.sh -- ci/check-cbom.sh
	$(PYTHON) -m pytest -q ci/tests
	python3 -I ci/check-allow-attrs.py
	python3 -I ci/check-added-tests.py $(BASE)
	if [ -f docs/plans/bug-map.tsv ]; then ci/bug-map-check.sh; fi
	ci/check-commits.sh $(BASE)..HEAD
	@echo "premerge: PASS"

# Rewrites docs/audit/agent-text-inventory.csv from the tree; review and commit the diff.
inventory:
	@[ -f ci/agent-text-inventory.py ] || { echo "inventory: ci/agent-text-inventory.py is not in this tree"; exit 1; }
	python3 -I ci/agent-text-inventory.py --write

# Every ops unit test, a syntax check of every ops shell script, the build-deps check and the
# event-consumer example (needs Node) (no Docker or systemd needed).
ops-check:
	python3 -I -m unittest discover -s ci/tests -p 'test_ops_*.py'
	for f in ops/*.sh ops/tools/*.sh ops/tools/xone-ops; do bash -n $$f; done
	if command -v shellcheck >/dev/null; then shellcheck ops/tools/*.sh ops/tools/xone-ops; fi
	ci/test-check-build-deps.sh
	if command -v node >/dev/null; then ci/test-examples.sh; fi

# The ci.yml gates that need no build, for the local merge gate while Actions is on hold: every
# ci/tests unit test plus the book, upstream-ledger, fixture, formula, path, commit, qualify, layering,
# deny and reth-pin and CBOM checks. Left out while red: ci/check-public-ids.py and ci/loc.py (owner decision).
check:
	python3 -I -m unittest discover -s ci/tests -p 'test_*.py'
	python3 -I ci/test-devnet-liveness.py
	python3 -I ci/check-book.py
	python3 -I ci/check-operator-book.py
	python3 -I ci/check-upstream.py
	if [ -f verify/inventory.py ]; then python3 -I verify/inventory.py --check; else echo "inventory: skipped, verify/inventory.py is not in this tree"; fi
	ci/check-fixtures.sh
	if command -v ruby >/dev/null; then ci/check-formula.sh; else echo "check-formula: skipped, ruby is not installed"; fi
	ci/check-case-paths.sh
	ci/test-check-case-paths.sh
	ci/test-check-commits.sh
	if [ -f ci/test-devnet-manifest.sh ]; then ci/test-devnet-manifest.sh; else echo "devnet-manifest test: skipped, ci/test-devnet-manifest.sh is not in this tree"; fi
	ci/test-qualify.sh
	ci/check-layering.sh
	ci/check-layering.sh --fixtures
	ci/check-deny-fixtures.sh
	ci/check-tls-builders.sh
	ci/test-check-tls-builders.sh
	ci/check-reth-pin.sh
	PYTHON=$(PYTHON) ci/test-check-cbom.sh
	if [ -f docs/plans/bug-map.tsv ]; then ci/bug-map-check.sh && ci/test-bug-map-check.sh; else echo "bug-map: skipped, docs/plans/bug-map.tsv is absent"; fi

# link check and build of the operator book (target/operator-book); PUSH=1 force-pushes the
# build to the gh-pages branch, as .github/workflows/pages.yml does, without Actions.
book:
	ci/publish-operator-book.sh $(if $(PUSH),--push,)

# upload dist/ to R2 and push docker.io/xonesh/xone for linux/amd64,linux/arm64.
# Credentials stay in the environment (R2_*, DOCKERHUB_USERNAME, DOCKERHUB_TOKEN).
# It verifies SHA256SUMS and SHA256SUMS.minisig, uploads dist/ unchanged, and pushes only
# version and latest tags. DRY_RUN=1 verifies and prints the plan.
publish:
	ci/publish.sh $(VERSION) $(if $(DRY_RUN),--dry-run,)
