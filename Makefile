# Release targets (XB-26). Both run locally; no CI is needed.
#   make release   XONE_RELEASE_KEY=<gpg key id>   needs a clean checkout at a tag
#   make docker                                    wraps the tarball that `make release` wrote
#   make docker-multiarch IMAGE=<registry>/xone [PUSH=1]
#                                                  one image index for linux/amd64 and linux/arm64
#   make test-release                              two-clone build, checksums, signature, provenance
#   make book [PUSH=1]                             operator book; PUSH=1 publishes gh-pages (#2696)
#   make publish VERSION=vX.Y.Z [DRY_RUN=1]        R2 (dl.xone.sh) + Docker Hub (#3031)
VERSION ?= $(shell python3 -I -c 'import tomllib;print(tomllib.load(open("Cargo.toml","rb"))["workspace"]["package"]["version"])')

.PHONY: release docker docker-multiarch test-release test-install ops-check book publish
release:
	ci/release.sh

docker:
	docker build -f Dockerfile --build-arg VERSION=$(VERSION) -t xone:$(VERSION) dist

# #1514: both release tarballs in one OCI image index. Without PUSH=1 the result stays in the
# build cache (buildx cannot load an index into the local image store). The index digest is in
# dist/image-metadata.json (`containerimage.digest`): put it in the release notes.
IMAGE ?= xone
PLATFORMS ?= linux/amd64,linux/arm64
docker-multiarch:
	docker buildx build --platform $(PLATFORMS) -f Dockerfile --build-arg VERSION=$(VERSION) \
		-t $(IMAGE):$(VERSION) --metadata-file dist/image-metadata.json $(if $(PUSH),--push,) dist

test-release:
	ci/test-release.sh

test-install:
	ci/test-xone-install.sh

# Every ops unit test, a syntax check of every ops shell script, the build-deps check (#631) and the
# event-consumer example (#729, needs Node) (no Docker or systemd needed).
ops-check:
	python3 -I -m unittest discover -s ci/tests -p 'test_ops_*.py'
	for f in ops/*.sh ops/tools/*.sh ops/tools/xone-ops; do bash -n $$f; done
	if command -v shellcheck >/dev/null; then shellcheck ops/tools/*.sh ops/tools/xone-ops; fi
	ci/test-check-build-deps.sh
	if command -v node >/dev/null; then ci/test-examples.sh; fi

# #2696: link check and build of the operator book (target/operator-book); PUSH=1 force-pushes the
# build to the gh-pages branch, as .github/workflows/pages.yml does, without Actions.
book:
	ci/publish-operator-book.sh $(if $(PUSH),--push,)

# #3031: upload dist/ to R2 and push docker.io/xonesh/xone for linux/amd64,linux/arm64.
# Credentials stay in the environment (R2_*, DOCKERHUB_USERNAME, DOCKERHUB_TOKEN).
# DRY_RUN=1 prepares SHA256SUMS and latest.json and prints the plan.
publish:
	ci/publish.sh $(VERSION) $(if $(DRY_RUN),--dry-run,)
