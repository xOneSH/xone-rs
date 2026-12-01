# Release targets. Both run locally; no CI is needed.
#   make release   XONE_MINISIGN_SECRET=<path>     needs a clean checkout at a tag
#   make docker                                    wraps the tarball that `make release` wrote
#   make docker-multiarch IMAGE=<registry>/xone [PUSH=1]
#                                                  one image index for linux/amd64 and linux/arm64
#   make test-release                              two-clone build, checksums, signature, provenance
#   make book [PUSH=1]                             operator book; PUSH=1 publishes gh-pages
#   make publish VERSION=vX.Y.Z [DRY_RUN=1]        R2 (dl.xone.sh) + Docker Hub
VERSION ?= $(shell python3 -I -c 'import tomllib;print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')

.PHONY: release docker docker-multiarch test-release test-install ops-check book publish
release:
	ci/release.sh

docker:
	docker build -f Dockerfile --build-arg VERSION=$(VERSION) -t xone:$(VERSION) dist

# both release tarballs in one OCI image index. Without PUSH=1 the result stays in the
# build cache (buildx cannot load an index into the local image store). The index digest is in
# dist/image-metadata.json (`containerimage.digest`): put it in the release notes.
IMAGE ?= xone
PLATFORMS ?= linux/amd64,linux/arm64
docker-multiarch:
	docker buildx build --platform $(PLATFORMS) -f Dockerfile --build-arg VERSION=$(VERSION) \
		--label org.opencontainers.image.revision=$$(git rev-parse HEAD) \
		-t $(IMAGE):$(VERSION) --metadata-file dist/image-metadata.json $(if $(PUSH),--push,) dist

test-release:
	ci/test-release.sh

test-install:
	ci/test-xone-install.sh

# Every ops unit test, a syntax check of every ops shell script, the build-deps check and the
# event-consumer example (needs Node) (no Docker or systemd needed).
ops-check:
	python3 -I -m unittest discover -s ci/tests -p 'test_ops_*.py'
	for f in ops/*.sh ops/tools/*.sh ops/tools/xone-ops; do bash -n $$f; done
	if command -v shellcheck >/dev/null; then shellcheck ops/tools/*.sh ops/tools/xone-ops; fi
	ci/test-check-build-deps.sh
	if command -v node >/dev/null; then ci/test-examples.sh; fi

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
