# Image of the release artifact (XB-26). It contains the exact binary that ci/release.sh built,
# checksummed and signed; it does not compile anything. Build context is dist/:
#   make release && make docker
# Base: Ubuntu 24.04. The release binary is static (musl) and does not need it; a scratch image is a follow-up (#193).
# Pinned by digest; update the digest and the date together:
#   docker pull ubuntu:24.04 && docker image inspect ubuntu:24.04 --format '{{index .RepoDigests 0}}'
ARG BASE=ubuntu:24.04@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3

# One image per architecture (#1514): `docker buildx build --platform linux/amd64,linux/arm64`
# sets TARGETARCH per platform, and each platform takes the release tarball of its own arch.
# A plain `docker build` without BuildKit does not set it: amd64 is the default.
FROM ${BASE} AS unpack
ARG VERSION
ARG TARGETARCH=amd64
WORKDIR /unpack
COPY xone-${VERSION}-linux-*-musl.tar.gz SHA256SUMS ./
# Refuse an artifact that does not match SHA256SUMS (the signature is checked by the operator
# on the host, see docs/ops/release.md), and an architecture with no release tarball.
RUN case "${TARGETARCH}" in \
      amd64) arch=x86_64 ;; \
      arm64) arch=aarch64 ;; \
      *) echo "no xone release tarball for ${TARGETARCH}" >&2; exit 1 ;; \
    esac \
 && t="xone-${VERSION}-linux-${arch}-musl" \
 && grep " ${t}.tar.gz\$" SHA256SUMS | sha256sum -c - \
 && tar -xzf "${t}.tar.gz" \
 && mv "${t}" /opt-xone

FROM ${BASE}
ARG VERSION
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --home-dir /data --shell /usr/sbin/nologin xone \
 && install -d -o xone -g xone -m 0700 /data
COPY --from=unpack /opt-xone /opt/xone
ENV XONE_BIN=/opt/xone/xone DATADIR=/data
USER xone
VOLUME /data
# P2P (tcp+udp), HTTP-RPC, Engine API. Secrets (ETHSTATS_SECRET) are passed with `docker run --env-file`.
EXPOSE 30303 30303/udp 8545 8551
LABEL org.opencontainers.image.title="xone" org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later AND LGPL-3.0-or-later"
# #677: healthy only when the node's RPC answers on the container's own loopback (no published
# RPC port needed), it is on the expected chain and it is not syncing; a dead or hung process
# fails the probe. A syncing follower is reported unhealthy, never ready.
HEALTHCHECK --interval=30s --timeout=15s --start-period=60s --retries=3 \
  CMD /opt/xone/xone wait-ready --rpc "http://127.0.0.1:${HTTP_PORT:-8545}" --timeout 10 --interval 1 --json >/dev/null || exit 1
ENTRYPOINT ["/opt/xone/run-xone.sh"]
